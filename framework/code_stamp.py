"""Which code a run ran: a public commit, the local commits on top of it, and a dirty flag.

install.sh, `paramify update` and an image build work it out from git, once, and store it with a
fingerprint of the code. A run never calls git: `stamp()` reads what was stored and checks that the
fingerprint still matches (docs/envelope_guide.md).
Stdlib only, so `python3 -I framework/code_stamp.py` prints it for a container build.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Callable, Dict, Iterator, List, Optional, Tuple, Union

ENV_VAR = "PARAMIFY_CODE_STAMP"
STAMP_FILE = "framework/_code_stamp.json"
UNKNOWN = "unknown"
# Only these count for the fingerprint, dirty files and local commits.
CODE_PATHS = ("fetchers", "comparators", "framework")
_WRITE = "`python3 framework/code_stamp.py --write`"
# Names that are never code, at any depth. Discovery skips them too, and .dockerignore must drop no other code file.
_LITTER = {"__pycache__", ".git", ".DS_Store", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".terraform",
           ".idea", ".vscode", "secrets.json"}
# The clone this process's framework comes from.
_RUNNING = Path(__file__).resolve().parent.parent
_loaded: Optional[str] = None

_PUBLIC_URL = re.compile(r"(?:^|[@/])github\.com[:/]paramify/paramify-fetchers(?:\.git)?/?\Z", re.IGNORECASE)
# Paramify's own forms only, so a tag a user made (v1.0.0-ourbuild) never reaches the evidence.
# \Z, not $: $ also matches before a final newline, which a hand-set PARAMIFY_CODE_STAMP can carry.
_RELEASE_TAG = re.compile(r"^(?:paramify/)?(v\d+\.\d+\.\d+(?:-(?:alpha|beta|rc)(?:\.\d+)?)?)\Z")
_SHA = re.compile(r"^[0-9a-f]{40}\Z")
_FINGERPRINT = re.compile(r"^[0-9a-f]{64}\Z")
_TIMEOUT_SEC = 30


class _Unknown(Exception):
    pass


@dataclass(frozen=True)
class CodeStamp:
    commit: str = UNKNOWN
    local_commits: Union[int, str] = UNKNOWN
    dirty: Union[bool, str] = UNKNOWN
    tag: Optional[str] = None
    # Why it is unknown. Local only: never written to evidence.
    reason: Optional[str] = None
    # The code it was made for. Stored with the stamp, never written to evidence.
    fingerprint: Optional[str] = None

    @property
    def known(self) -> bool:
        return self.commit != UNKNOWN

    @property
    def note(self) -> Optional[str]:
        return None if self.known else f"code stamp unknown: {self.reason}"

    def fields(self) -> Dict[str, object]:
        out: Dict[str, object] = {
            "code_commit": self.commit, "code_local_commits": self.local_commits, "code_dirty": self.dirty,
        }
        if self.tag:
            out["code_tag"] = self.tag
        return out

    def record(self) -> Dict[str, object]:
        """The fields plus the reason, for `_run_metadata.json`."""
        return {**self.fields(), **({"reason": self.reason} if self.reason else {})}

    def stored(self) -> str:
        """The one line of JSON that the stamp file and PARAMIFY_CODE_STAMP hold."""
        return json.dumps({**self.fields(), "fingerprint": self.fingerprint})


def unknown(reason: str) -> CodeStamp:
    return CodeStamp(reason=reason)


def note_token(meta: dict) -> Optional[str]:
    """`code=<sha>[+N][-dirty]` from envelope metadata or a sidecar record; None for a run older than the stamp."""
    commit = meta.get("code_commit")
    if commit is None:
        return None
    n = meta.get("code_local_commits")
    plus = f"+{n}" if isinstance(n, int) and not isinstance(n, bool) and n > 0 else ""
    return f"code={commit}{plus}{'-dirty' if meta.get('code_dirty') is True else ''}"


def stamp(root: Path) -> CodeStamp:
    """The stored stamp for the code under `root`, if the code is still the one it was made for. Never raises."""
    try:
        raw, where = os.environ.get(ENV_VAR), ENV_VAR
        if not raw:
            path, where = Path(root) / STAMP_FILE, STAMP_FILE
            if not path.is_file():
                return unknown(f"no {ENV_VAR} and no {STAMP_FILE}; {_WRITE} writes the file")
            raw = path.read_text(encoding="utf-8")
        try:
            code = parse(raw)
        except ValueError as e:
            return unknown(f"{where} is not a code stamp ({e})")
        except RecursionError:
            return unknown(f"{where} is not a code stamp (nested too deeply)")
        if not code.known:
            return unknown(f"the image was built with an unknown {ENV_VAR}" if where == ENV_VAR
                           else f"{STAMP_FILE} says unknown; {_WRITE} says why")
        if fingerprint(root) != code.fingerprint:
            return CodeStamp(dirty=True, reason=f"the code has changed since it was stamped; {_WRITE} stamps it again")
        if _runs_other_code(Path(root)):
            return CodeStamp(dirty=True, reason="the running paramify is not this clone's code; "
                                                "restart it, or run this clone's .venv/bin/paramify")
        return code
    except Exception as e:  # noqa: BLE001 - a stamp never fails the run
        return unknown(f"the stamp could not be read ({type(e).__name__})")


def parse(raw: str) -> CodeStamp:
    """A stamp from the JSON `stored()` gives."""
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as e:
        # Python's own message can quote a character of the value.
        raise ValueError(f"not JSON at character {e.pos}") from None
    if not isinstance(data, dict):
        raise ValueError("not a JSON object")
    commit = data.get("code_commit")
    if commit == UNKNOWN:
        return CodeStamp()
    n, dirty, tag = data.get("code_local_commits"), data.get("code_dirty"), data.get("code_tag")
    code = data.get("fingerprint")
    if not (isinstance(commit, str) and _SHA.match(commit)):
        raise ValueError("code_commit is not a 40-hex commit")
    if isinstance(n, bool) or not isinstance(n, int) or n < 0:
        raise ValueError("code_local_commits is not a count")
    if not isinstance(dirty, bool):
        raise ValueError("code_dirty is not a boolean")
    if tag is not None and not (isinstance(tag, str) and tag.startswith("v") and _RELEASE_TAG.match(tag)):
        raise ValueError("code_tag is not a release tag")
    if not (isinstance(code, str) and _FINGERPRINT.match(code)):
        raise ValueError("fingerprint is not a sha256")
    return CodeStamp(commit, n, dirty, tag, fingerprint=code)


def remember_loaded() -> None:
    """Called when a process that outlives an update starts (the TUI): what its framework was then."""
    global _loaded
    try:
        _loaded = fingerprint(_RUNNING, ("framework",))
    except OSError:
        _loaded = UNKNOWN


def _runs_other_code(root: Path) -> bool:
    if _loaded is None and (root / "framework").resolve() == _RUNNING / "framework":
        return False
    return (_loaded or fingerprint(_RUNNING, ("framework",))) != fingerprint(root, ("framework",))


def is_litter(name: str) -> bool:
    return name in _LITTER or name.startswith(".env") or (name[0] == "." and name.endswith((".swp", ".swo", ".swx")))


def fingerprint(root: Path, tops: Tuple[str, ...] = CODE_PATHS) -> str:
    """A sha256 over the path and content of every code file, the same on any OS and in any folder."""
    total = hashlib.sha256()
    for name, path in sorted(_code_files(Path(root), tops)):
        with open(path, "rb") as f:
            # A Windows checkout may hold CRLF.
            content = hashlib.sha256(f.read().replace(b"\r\n", b"\n")).hexdigest()
        total.update(f"{name}\0{content}\n".encode("utf-8", "surrogateescape"))
    return total.hexdigest()


def _code_files(root: Path, tops: Tuple[str, ...] = CODE_PATHS) -> Iterator[Tuple[str, str]]:
    """(path under `root` with /, path to open) of each file that can run or that a run reads."""
    for top in tops:
        above: Dict[str, frozenset] = {}
        # A fetcher folder may be a symlink; the runner follows it too.
        for folder, dirs, files in os.walk(root / top, followlinks=True):
            linked = above.pop(folder, frozenset())
            keep = []
            for d in sorted(dirs):
                path = os.path.join(folder, d)
                if is_litter(d):
                    continue
                inside = linked
                if os.path.islink(path):
                    real = os.path.realpath(path)
                    if real in linked:  # a loop
                        continue
                    inside = linked | {real}
                above[path] = inside
                keep.append(d)
            dirs[:] = keep
            rel = os.path.relpath(folder, root).replace(os.sep, "/")
            for f in files:
                name, path = f"{rel}/{f}", os.path.join(folder, f)
                if is_litter(f) or name in (STAMP_FILE, STAMP_FILE + ".tmp"):
                    continue
                if os.path.isfile(path):
                    yield name, path


# --------------------------------------------------------------------------- #
# Making the stamp, from git: install.sh, `paramify update` and image builds only
# --------------------------------------------------------------------------- #

def compute(root: Path) -> CodeStamp:
    """The stamp git gives for the code under `root`, or "unknown" with the reason. Never raises."""
    try:
        root = Path(root)
        # exists(), not is_dir(): in a worktree .git is a file.
        if not (root / ".git").exists():
            raise _Unknown("no .git")
        # Before git looks, so an edit made in between reads as changed.
        code = fingerprint(root)
        run = _runner(root)
        made = _from_git(run)
        return replace(made, dirty=made.dirty or _has_untracked_code(run, root), fingerprint=code)
    except _Unknown as e:
        return unknown(str(e))
    except Exception as e:  # noqa: BLE001 - a stamp never fails an install or an update
        return unknown(f"git could not be read ({type(e).__name__})")


def _has_untracked_code(run: _Run, root: Path) -> bool:
    """Whether a file that counts isn't in git: new, ignored, or behind a symlink."""
    tracked = set(run("ls-files", "-z", "--", *CODE_PATHS).stdout.split("\0"))
    base = os.path.realpath(root)
    return any(name not in tracked
               or os.path.relpath(os.path.realpath(path), base).replace(os.sep, "/") not in tracked
               for name, path in _code_files(root))


def write(root: Path) -> CodeStamp:
    """Compute the stamp and store it for the runs that follow."""
    code = compute(root)
    path = Path(root) / STAMP_FILE
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(code.stored() + "\n", encoding="utf-8")
    os.replace(tmp, path)
    return code


def _remotes(config_out: str) -> List[Tuple[str, str]]:
    pairs = []
    for line in config_out.splitlines():
        key, _, url = line.partition(" ")
        if key.startswith("remote.") and key.endswith(".url"):
            pairs.append((key[len("remote."):-len(".url")], url.strip()))
    return pairs


_Run = Callable[..., "subprocess.CompletedProcess[str]"]


def _runner(root: Path) -> _Run:
    # A GIT_DIR or GIT_INDEX_FILE from a calling hook would point git at another repo. Nothing may prompt or fetch.
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_TERMINAL_PROMPT="0", GIT_NO_LAZY_FETCH="1")

    def run(*args: str) -> "subprocess.CompletedProcess[str]":
        return subprocess.run(
            ["git", "--no-optional-locks", "-C", str(root), *args], stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=_TIMEOUT_SEC, env=env, check=False,
        )
    return run


def _status(run: _Run) -> Tuple[Optional[str], Optional[str], bool]:
    """HEAD's commit, the tracked branch, and whether tracked files in CODE_PATHS changed."""
    status = run("status", "--porcelain=v2", "--branch", "--untracked-files=no", "--", *CODE_PATHS)
    if status.returncode != 0:
        raise _Unknown("git status failed")
    head, upstream, dirty = None, None, False
    for line in status.stdout.splitlines():
        if line.startswith("# branch.oid "):
            head = line.split()[2]
        elif line.startswith("# branch.upstream "):
            upstream = line.split(maxsplit=2)[2]
        elif line and not line.startswith("#"):
            dirty = True
    return head, upstream, dirty


def _from_git(run: _Run) -> CodeStamp:
    head, upstream, dirty = _status(run)
    if not (head and _SHA.match(head)):
        raise _Unknown("HEAD has no commit")

    remotes = _remotes(run("config", "--get-regexp", r"^remote\..*\.url$").stdout)
    public = [name for name, url in remotes if _PUBLIC_URL.search(url)]
    if not public:
        raise _Unknown("no remote is github.com/paramify/paramify-fetchers")
    public.sort(key=lambda name: name != "origin")
    # In a private copy, plain v* tags may be the copy's own; Paramify's arrive as paramify/v*.
    mirror = "origin" not in public
    refs = [f"refs/remotes/{upstream}"] if upstream and any(upstream.startswith(f"{r}/") for r in public) else []
    refs += [f"refs/remotes/{r}/main" for r in public]
    base = None
    for ref in dict.fromkeys(refs):
        out = run("merge-base", "HEAD", ref)
        if out.returncode == 0 and _SHA.match(out.stdout.strip()):
            base = out.stdout.strip()
            break
    if base is None:
        raise _Unknown("HEAD shares no fetched history with the public repo")

    local = 0
    if base != head:
        count = run("rev-list", "--count", f"{base}..HEAD", "--", *CODE_PATHS)
        if count.returncode != 0 or not count.stdout.strip().isdigit():
            raise _Unknown("git rev-list failed")
        # `merge -s ours` takes a release's history without its code, and rev-list counts nothing.
        local = int(count.stdout.strip()) or int(run("diff", "--quiet", base, "HEAD", "--", *CODE_PATHS).returncode != 0)

    return CodeStamp(base, local, dirty, _release_tag(run, mirror) if base == head else None)


def _release_tag(run: _Run, mirror: bool) -> Optional[str]:
    """The newest Paramify release tag at HEAD."""
    tags = run("-c", "versionsort.suffix=-", "tag", "--points-at", "HEAD", "--sort=-v:refname")
    for name in tags.stdout.split() if tags.returncode == 0 else []:
        match = _RELEASE_TAG.match(name)
        if match and (name.startswith("paramify/") or not mirror):
            return match.group(1)
    return None


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    if "--write" in sys.argv[1:]:
        code = write(root)
    else:
        # In an image there is no .git: print the stamp its runs will read.
        code = compute(root) if (root / ".git").exists() else stamp(root)
    if code.note:
        print(f"warning: {code.note}", file=sys.stderr)
    print(code.stored())
    return 0


if __name__ == "__main__":
    sys.exit(main())

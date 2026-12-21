"""Which code a run ran: a public commit, the local commits on top of it, and a dirty flag.

The runner writes it into every envelope and issue-report record (docs/envelope_guide.md).
Stdlib only, so `python3 -I framework/code_stamp.py` prints it for a container build.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple, Union

ENV_VAR = "PARAMIFY_CODE_STAMP"
UNKNOWN = "unknown"
# Dirty files and local commits count only under these.
CODE_PATHS = ("fetchers", "comparators", "framework")

_PUBLIC_URL = re.compile(r"(?:^|[@/])github\.com[:/]paramify/paramify-fetchers(?:\.git)?/?\Z", re.IGNORECASE)
# Paramify's own forms only, so a tag a user made (v1.0.0-ourbuild) never reaches the evidence.
# \Z, not $: $ also matches before a final newline, which a hand-set PARAMIFY_CODE_STAMP can carry.
_RELEASE_TAG = re.compile(r"^(?:paramify/)?(v\d+\.\d+\.\d+(?:-(?:alpha|beta|rc)(?:\.\d+)?)?)\Z")
_SHA = re.compile(r"^[0-9a-f]{40}\Z")
_TIMEOUT_SEC = 5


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
    # PARAMIFY_CODE_STAMP when the stamp came from it, not from git. Local only, too.
    source: Optional[str] = None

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
        """The fields plus the reason or the source, for `_run_metadata.json`."""
        extra = {"reason": self.reason, "source": self.source}
        return {**self.fields(), **{k: v for k, v in extra.items() if v}}


def unknown(reason: str) -> CodeStamp:
    return CodeStamp(reason=reason)


def note_token(meta: dict) -> Optional[str]:
    """`code=<sha>[+N][-dirty]` from envelope metadata or a sidecar record; None for a run older than the stamp."""
    commit = meta.get("code_commit")
    if commit is None:
        return None
    if commit == UNKNOWN:
        return f"code={UNKNOWN}"
    n = meta.get("code_local_commits")
    plus = f"+{n}" if isinstance(n, int) and not isinstance(n, bool) and n > 0 else ""
    return f"code={commit}{plus}{'-dirty' if meta.get('code_dirty') is True else ''}"


def stamp(root: Path) -> CodeStamp:
    """The stamp for the code under `root`: git's, else PARAMIFY_CODE_STAMP's, else "unknown". Never raises."""
    # None until git status finishes: nobody has looked for changes.
    dirty: Optional[bool] = None
    try:
        root = Path(root)
        # exists(), not is_dir(): in a worktree .git is a file.
        if not (root / ".git").exists():
            return _from_env()
        git = shutil.which("git")
        if git is None:
            raise _Unknown("git is not on PATH")
        run = _runner(root, git)
        head, upstream, dirty = _status(run)
        return _from_git(run, head, upstream, dirty)
    except _Unknown as e:
        why = str(e)
    except subprocess.TimeoutExpired:
        why = f"git took over {_TIMEOUT_SEC}s"
    except Exception as e:  # noqa: BLE001 - a stamp never fails the run
        why = f"the stamp could not be read ({type(e).__name__})"
    try:
        return _from_env(why, dirty)
    except Exception:  # noqa: BLE001 - as above
        return unknown(why)


def parse(raw: str) -> CodeStamp:
    """A stamp from the JSON `fields()` gives, as a container image carries it."""
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as e:
        # Python's own message can quote a character of the value.
        raise ValueError(f"not JSON at character {e.pos}") from None
    if not isinstance(data, dict):
        raise ValueError("not a JSON object")
    commit = data.get("code_commit")
    if commit == UNKNOWN:
        return unknown(f"the image was built with an unknown {ENV_VAR}")
    n, dirty, tag = data.get("code_local_commits"), data.get("code_dirty"), data.get("code_tag")
    if not (isinstance(commit, str) and _SHA.match(commit)):
        raise ValueError("code_commit is not a 40-hex commit")
    if isinstance(n, bool) or not isinstance(n, int) or n < 0:
        raise ValueError("code_local_commits is not a count")
    if not isinstance(dirty, bool) and dirty != UNKNOWN:
        raise ValueError("code_dirty is not a boolean")
    if tag is not None and not (isinstance(tag, str) and tag.startswith("v") and _RELEASE_TAG.match(tag)):
        raise ValueError("code_tag is not a release tag")
    return CodeStamp(commit, n, dirty, tag)


def _from_env(git_why: Optional[str] = None, git_dirty: Optional[bool] = None) -> CodeStamp:
    """The variable's stamp. `git_why` is why git couldn't tell; None when there is no .git."""
    raw = os.environ.get(ENV_VAR)
    if not raw:
        return unknown(git_why or f"no .git and no {ENV_VAR}")
    try:
        code = parse(raw)
    except ValueError as e:
        problem = f"{ENV_VAR} is not a code stamp ({e})"
    except RecursionError:
        problem = f"{ENV_VAR} is not a code stamp (nested too deeply)"
    else:
        if code.known:
            dirty = code.dirty
            if git_why and dirty is not True:
                # The variable's "clean" is about another checkout; only git can say it of this one.
                dirty = True if git_dirty else UNKNOWN if git_dirty is None else dirty
            return replace(code, dirty=dirty, source=ENV_VAR)
        problem = f"{ENV_VAR} says unknown" if git_why else str(code.reason)
    return unknown(f"{git_why}; {problem}" if git_why else problem)


def _remotes(config_out: str) -> List[Tuple[str, str]]:
    pairs = []
    for line in config_out.splitlines():
        key, _, url = line.partition(" ")
        if key.startswith("remote.") and key.endswith(".url"):
            pairs.append((key[len("remote."):-len(".url")], url.strip()))
    return pairs


_Run = Callable[..., "subprocess.CompletedProcess[str]"]


def _runner(root: Path, git: str) -> _Run:
    # A GIT_DIR or GIT_INDEX_FILE from a calling hook would point git at another repo. Nothing may prompt or fetch.
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_TERMINAL_PROMPT="0", GIT_NO_LAZY_FETCH="1")

    def run(*args: str) -> "subprocess.CompletedProcess[str]":
        return subprocess.run(
            [git, "--no-optional-locks", "-C", str(root), *args], stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=_TIMEOUT_SEC, env=env, check=False,
        )
    return run


def _status(run: _Run) -> Tuple[Optional[str], Optional[str], bool]:
    """HEAD's commit, the tracked branch, and whether CODE_PATHS hold changes."""
    status = run("status", "--porcelain=v2", "--branch", "--untracked-files=normal", "--", *CODE_PATHS)
    if status.returncode != 0:
        # The path git names stays out of the reason.
        refused = "safe.directory" in status.stderr or "dubious ownership" in status.stderr
        raise _Unknown("git refused the repo (safe.directory)" if refused else "git status failed")
    head, upstream, dirty = None, None, False
    for line in status.stdout.splitlines():
        if line.startswith("# branch.oid "):
            head = line.split()[2]
        elif line.startswith("# branch.upstream "):
            upstream = line.split(maxsplit=2)[2]
        elif line and not line.startswith("#"):
            dirty = True
    return head, upstream, dirty


def _from_git(run: _Run, head: Optional[str], upstream: Optional[str], dirty: bool) -> CodeStamp:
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
        # A shallow clone of a release: only a fetch makes HEAD a cut-off commit, so it is not a local one.
        tag = _release_tag(run, mirror) if len(public) == len(remotes) and _cut_off_at(run, head) else None
        if tag:
            return CodeStamp(head, 0, dirty, tag)
        raise _Unknown("HEAD shares no fetched history with the public repo")

    local = 0
    if base != head:
        count = run("rev-list", "--count", f"{base}..HEAD", "--", *CODE_PATHS)
        if count.returncode != 0 or not count.stdout.strip().isdigit():
            raise _Unknown("git rev-list failed")
        local = int(count.stdout.strip())

    return CodeStamp(base, local, dirty, _release_tag(run, mirror) if base == head else None)


def _release_tag(run: _Run, mirror: bool) -> Optional[str]:
    """The newest Paramify release tag at HEAD."""
    tags = run("-c", "versionsort.suffix=-", "tag", "--points-at", "HEAD", "--sort=-v:refname")
    for name in tags.stdout.split() if tags.returncode == 0 else []:
        match = _RELEASE_TAG.match(name)
        if match and (name.startswith("paramify/") or not mirror):
            return match.group(1)
    return None


def _cut_off_at(run: _Run, head: str) -> bool:
    """Whether a shallow fetch cut the history off at `head`."""
    out = run("rev-parse", "--path-format=absolute", "--git-path", "shallow")
    shallow = Path(out.stdout.strip())
    return out.returncode == 0 and shallow.is_file() and head in shallow.read_text().split()


def main() -> int:
    code = stamp(Path(__file__).resolve().parent.parent)
    if code.note:
        print(f"warning: {code.note}", file=sys.stderr)
    print(json.dumps(code.fields()))
    return 0


if __name__ == "__main__":
    sys.exit(main())

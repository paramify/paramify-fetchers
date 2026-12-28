#!/usr/bin/env python3
"""
KSI-PIY-GIV: GitLab Project Summary

Inventories configuration files (Terraform, Dockerfiles, YAML configs, etc.)
in a GitLab project repository — evidence of information resource inventory.
Also records which build inputs are pinned: base images, dependency lock files,
and Terraform version constraints, and the user that each Dockerfile's image runs as.

Single-target per invocation; fanout across multiple projects happens at the
runner layer (see fetcher.yaml: supports_targets: true).
"""

import json
import logging
import os
import re
import shlex
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple
from urllib.parse import quote

import requests
from dotenv import load_dotenv

# The shared failure-reporting helper lives in fetchers/_lib/ — the same import
# mechanism as a category `_shared` module, one directory up.
SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))

from fetcher_status import error_text, report_failure  # noqa: E402

logger = logging.getLogger("gitlab_project_summary")


DEFAULT_FILE_PATTERNS = [".tf", ".tfvars", ".yml", ".yaml", ".json", "Dockerfile", ".sh"]


# The runner kills a fetcher at 600 seconds and its evidence is lost, so no file read or wait starts after this.
COLLECTION_BUDGET_SECONDS = 480
RATE_LIMIT_RETRIES = 3
MAX_FILE_BYTES = 512 * 1024

DOCKERFILE_NAME = re.compile(
    r"(?:dockerfile|containerfile)(?:[._-].+)?|.+[._-](?:dockerfile|containerfile)", re.IGNORECASE
)
# Names such as dockerfile_lint.py or Dockerfile.dockerignore match the pattern but are not Dockerfiles.
NOT_A_DOCKERFILE = re.compile(
    r".+\.(?:dockerignore|py|sh|bash|ps1|md|txt|json|ya?ml|toml|ini|cfg|js|ts|go|rb|lock)", re.IGNORECASE
)
# Installed or vendored packages, each with its own manifest.
IGNORED_DIRECTORIES = {"node_modules", "vendor"}
TERRAFORM_LOCK = ".terraform.lock.hcl"
# (ecosystem, manifest file name, the lock files that can go with it)
DEPENDENCY_LOCKS: List[Tuple[str, "re.Pattern[str]", Tuple[str, ...]]] = [
    ("npm", re.compile(r"package\.json"),
     ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb")),
    ("python", re.compile(r"pyproject\.toml"), ("poetry.lock", "uv.lock", "pdm.lock", "pylock.toml")),
    ("python", re.compile(r"Pipfile"), ("Pipfile.lock",)),
    ("go", re.compile(r"go\.mod"), ("go.sum",)),
    ("ruby", re.compile(r"Gemfile"), ("Gemfile.lock",)),
    ("php", re.compile(r"composer\.json"), ("composer.lock",)),
    ("rust", re.compile(r"Cargo\.toml"), ("Cargo.lock",)),
    ("dotnet", re.compile(r".+\.(?:cs|fs|vb)proj"), ("packages.lock.json",)),
    ("gradle", re.compile(r"build\.gradle(?:\.kts)?"), ("gradle.lockfile",)),
    ("swift", re.compile(r"Package\.swift"), ("Package.resolved",)),
    ("cocoapods", re.compile(r"Podfile"), ("Podfile.lock",)),
    ("dart", re.compile(r"pubspec\.yaml"), ("pubspec.lock",)),
    ("elixir", re.compile(r"mix\.exs"), ("mix.lock",)),
]
REQUIREMENTS_NAME = re.compile(r"requirements.*\.txt")


def current_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"Missing required env var: {name}")
    return value


def http_get(url: str, headers: Dict[str, str], params: Optional[Dict[str, Any]] = None) -> requests.Response:
    return requests.get(url, headers=headers, params=params, timeout=30)


# --- file contents ---------------------------------------------------------------


class ContentReader:
    """Reads file contents by blob id, up to a number of files, a size and a time, and keeps a ledger of failures."""

    def __init__(self, project_url: str, headers: Dict[str, str], max_files: int, deadline: float) -> None:
        self.project_url = project_url
        self.headers = headers
        self.max_files = max_files
        self.deadline = deadline
        self.failures: List[Dict[str, Any]] = []
        self.statuses: List[str] = []
        self.cache: Dict[str, Tuple[Optional[str], str]] = {}  # identical files share a blob
        self.requests_made = 0
        self.out_of_time = False

    def read(self, item: Dict[str, Any]) -> Tuple[Optional[str], str]:
        """(text, "read"), or (None, why not): "failed", "too_large" or "limit_reached"."""
        blob, path = str(item.get("id")), str(item.get("path"))
        if blob not in self.cache:
            if self.requests_made >= self.max_files:
                self.statuses.append("limit_reached")
                return None, "limit_reached"
            self.cache[blob] = self._fetch(blob, path)
        self.statuses.append(self.cache[blob][1])
        return self.cache[blob]

    def fail(self, kind: str, message: str) -> Tuple[None, str]:
        self.failures.append({"operation": "read repository file", "type": kind, "message": message})
        return None, "failed"

    def _fetch(self, blob: str, path: str) -> Tuple[Optional[str], str]:
        if time.monotonic() >= self.deadline:
            if self.out_of_time:  # one entry covers every file skipped from here on
                return None, "failed"
            self.out_of_time = True
            return self.fail("TimeBudgetExceeded",
                              f"stopped at {path} after {COLLECTION_BUDGET_SECONDS} seconds; lower max_content_files")
        self.requests_made += 1
        url = f"{self.project_url}/repository/blobs/{quote(blob, safe='')}/raw"
        try:
            for attempt in range(RATE_LIMIT_RETRIES + 1):
                with requests.get(url, headers=self.headers, timeout=30, stream=True) as response:
                    if response.status_code == 200:
                        content = b""
                        for chunk in response.iter_content(65536):
                            content += chunk
                            if len(content) > MAX_FILE_BYTES:
                                return None, "too_large"
                        return content.decode("utf-8", errors="replace"), "read"
                    wait = retry_after_seconds(response, attempt)
                    if (response.status_code != 429 or attempt == RATE_LIMIT_RETRIES
                            or time.monotonic() + wait >= self.deadline):
                        return self.fail("HTTPError", f"{path}: {response.status_code} {response.text[:200]}")
                logger.warning("GitLab rate limit reached; retrying in %.0fs", wait)
                time.sleep(wait)
        except requests.exceptions.RequestException as e:
            return self.fail(type(e).__name__, f"{path}: {error_text(e)}")
        return self.fail("HTTPError", f"{path}: not read")


def retry_after_seconds(response: requests.Response, attempt: int) -> float:
    """GitLab's Retry-After in seconds, else 5, 10, 20... when the header is absent or not a number."""
    try:
        return max(0.0, float(response.headers.get("Retry-After", "")))
    except ValueError:
        return 5.0 * 2 ** attempt


# --- Dockerfiles -----------------------------------------------------------------

# BuildKit takes a heredoc only when a whole word is << and a name, so not in "<<EOF", $((1<<N)) or <<<. The name can
# hold - and . and be quoted.
HEREDOC = re.compile(r"\d*<<(-?)([^<\s]+)")
PARSER_DIRECTIVES = {"syntax", "escape", "check"}
VARIABLE = re.compile(r"\$(?:\{(?P<braced>\w+)(?:(?P<op>:?[-+])(?P<word>[^}]*))?\}|(?P<bare>\w+))")
FLAG_WORD = re.compile(r"""(?:"[^"]*"|'[^']*'|[^\s"'])+""")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}|sha384:[0-9a-f]{96}|sha512:[0-9a-f]{128}", re.IGNORECASE)


def arg_words(arguments: str) -> List[str]:
    """The words of an ARG line, with quotes removed, so `A="x y"` is one word."""
    lexer = shlex.shlex(arguments, posix=True)
    lexer.whitespace_split, lexer.commenters, lexer.escape = True, "", ""  # keep # and \ as written
    try:
        return list(lexer)
    except ValueError:  # an unclosed quote: split on space, as before
        return [word.replace('"', "").replace("'", "") for word in arguments.split()]


def heredoc_ends(keyword: str, arguments: str) -> List[Tuple[bool, str]]:
    """(whether leading tabs are dropped, the line that ends it) for each heredoc an instruction opens."""
    if keyword == "ONBUILD":
        keyword, _, arguments = arguments.partition(" ")
    if keyword.upper() not in ("RUN", "COPY", "ADD"):
        return []
    matches = [HEREDOC.fullmatch(word) for word in FLAG_WORD.findall(arguments)]
    return [(bool(m.group(1)), re.sub("[\"']", "", m.group(2))) for m in matches if m]


def dockerfile_instructions(text: str) -> Iterator[Tuple[int, str, str]]:
    """(line number, keyword, arguments) for each instruction, with continuations joined and heredocs skipped."""
    lines = text.lstrip("\ufeff").splitlines()
    escape = "\\"
    for line in lines:  # parser directives are the comments at the very top; any other comment ends them
        directive = re.match(r"#\s*(\w+)\s*=\s*(\S+)\s*$", line.strip())
        if not directive or directive.group(1).lower() not in PARSER_DIRECTIVES:
            break
        if directive.group(1).lower() == "escape":
            escape = directive.group(2)
    i = 0
    while i < len(lines):
        start, parts = i, []  # `start` moves past any comment above the instruction
        while i < len(lines):
            line = lines[i].rstrip()
            i += 1
            if line.lstrip().startswith("#") or (parts and not line):
                start = start if parts else i
                continue  # a comment or an empty line doesn't end a continuation
            # An escaped escape character at the end of a line is a character, not a continuation.
            if not line.endswith(escape) or line.endswith(escape * 2):
                parts.append(line)
                break
            parts.append(line[:-1])
        words = re.split(r"\s+", "".join(parts).strip(), maxsplit=1)  # a tab can follow the keyword
        keyword, arguments = words[0], words[1] if len(words) > 1 else ""
        if not keyword:
            continue
        for tabs_dropped, end in heredoc_ends(keyword.upper(), arguments):
            closing = next((n for n in range(i, len(lines))
                            if (lines[n].lstrip("\t") if tabs_dropped else lines[n]) == end), None)
            if closing is not None:  # with no end line it is not a heredoc that can build, so nothing is skipped
                i = closing + 1
        yield start + 1, keyword.upper(), arguments.strip()


def expand_arguments(text: str, values: Dict[str, Optional[str]]) -> Tuple[str, List[str], bool]:
    """(text with each ARG replaced by its default, the names used, whether every one had a value)."""
    used: List[str] = []
    resolved = True

    def replace(match: "re.Match[str]") -> str:
        nonlocal resolved
        name = match.group("braced") or match.group("bare")
        used.append(name)
        value, op, word = values.get(name), match.group("op") or "", match.group("word") or ""
        is_set = value is not None and (value != "" or not op.startswith(":"))
        if op.endswith("+"):
            return word if is_set else ""
        if op.endswith("-") and not is_set:
            return word
        if value is None:
            resolved = False
            return match.group(0)
        return value

    return VARIABLE.sub(replace, text), used, resolved


def split_image(reference: str) -> Tuple[str, Optional[str], Optional[str]]:
    """(image, tag, digest). A colon before the last slash is a registry port, not a tag."""
    name, _, digest = reference.partition("@")
    head, slash, last = name.rpartition("/")
    last, _, tag = last.partition(":")
    return head + slash + last, tag or None, digest or None


def copy_sources(keyword: str, arguments: str) -> Iterator[str]:
    """The value of `COPY --from=<value>`, and of `from=<value>` in each `RUN --mount`. Nothing else on the line."""
    for word in FLAG_WORD.findall(arguments):
        word = re.sub("[\"']", "", word)
        if not word.startswith("--") or word == "--":
            return  # flags come first; the rest is the command or the paths
        flag, _, value = word.partition("=")
        if keyword == "COPY" and flag == "--from" and value:
            yield value
        if keyword == "RUN" and flag == "--mount":
            for field in value.split(","):
                key, _, source = field.partition("=")
                if key.strip().lower() == "from" and source:
                    yield source


def describe_copy_source(line: int, keyword: str, reference: str, stages: Set[str]) -> Dict[str, Any]:
    """BuildKit looks for a stage first, and only COPY takes a stage's index. It refuses a variable here."""
    record: Dict[str, Any] = {
        "line": line, "instruction": keyword, "reference": reference, "source": "image",
        "image": None, "tag": None, "digest": None, "pinned_by_digest": None,
    }
    if reference.lower() in stages or (keyword == "COPY" and re.fullmatch(r"[+-]?\d+", reference)):
        record["source"] = "stage"
    elif reference.lower() == "scratch":
        record["source"] = "scratch"
    elif "$" not in reference:
        record["image"], record["tag"], record["digest"] = split_image(reference)
        record["pinned_by_digest"] = bool(record["digest"] and DIGEST.fullmatch(record["digest"]))
    return record


def parse_dockerfile(text: str) -> Dict[str, Any]:
    """The FROM lines with the ARG lines they use, and the sources of COPY --from and RUN --mount. Nothing else."""
    values: Dict[str, Optional[str]] = {}
    declared: Dict[str, Dict[str, Any]] = {}
    stages: Set[str] = set()
    references: List[Dict[str, Any]] = []
    sources: List[Tuple[int, str, str]] = []
    for line, keyword, arguments in dockerfile_instructions(text):
        if keyword == "ARG" and not references:  # only an ARG before the first FROM reaches a FROM
            for word in arg_words(arguments):
                name, has_default, default = word.partition("=")
                values[name] = expand_arguments(default, values)[0] if has_default else None
                declared[name] = {"line": line, "name": name, "default": default if has_default else None}
        if keyword in ("COPY", "RUN"):
            sources += [(line, keyword, source) for source in copy_sources(keyword, arguments)]
        if keyword != "FROM":
            continue
        words = arguments.split()
        platform = next((w.partition("=")[2] for w in words if w.startswith("--platform=")), None)
        words = [w for w in words if not w.startswith("--")]
        if not words:
            continue
        reference = words[0].strip("\"'")
        expanded, used, resolved = expand_arguments(reference, values)
        record: Dict[str, Any] = {
            "line": line,
            "reference": reference,
            "source": "image",
            "image": None, "tag": None, "digest": None, "pinned_by_digest": None,
            "platform": platform,
            "stage_name": words[2] if len(words) >= 3 and words[1].upper() == "AS" else None,
            "build_args": used,
            "resolved_from_arg_default": False,
        }
        if expanded.lower() in stages:
            record["source"] = "stage"
        elif expanded.lower() == "scratch":
            record["source"] = "scratch"
        elif "$" not in VARIABLE.sub("", expanded):  # else a form like ${X:?message}, which isn't expanded here
            record["image"], record["tag"], record["digest"] = split_image(expanded)
            if record["digest"] and DIGEST.fullmatch(record["digest"]):
                record["pinned_by_digest"] = True
            elif resolved:
                record["pinned_by_digest"] = False
            # else an ARG with no default: only the build knows the value, so it stays null
            # --build-arg can replace a default, so say when the image came from one.
            record["resolved_from_arg_default"] = bool(used) and resolved
        if record["stage_name"]:
            stages.add(record["stage_name"].lower())
        references.append(record)
    used_names = {name for r in references for name in r["build_args"]}
    used_names |= {n for a in used_names if a in declared
                   for n in expand_arguments(declared[a]["default"] or "", values)[1]}
    return {
        "from": references,
        "args": [a for name, a in declared.items() if name in used_names],
        # After the loop: BuildKit knows every stage's name by now, so a later stage's name isn't an image either.
        "copy_from": [describe_copy_source(*source, stages) for source in sources],
    }


# --- the user a container runs as --------------------------------------------------

# The accounts a USER instruction can name that have full rights in the container.
ROOT_USERS = {"root", "containeradministrator"}
# What a user name or uid looks like. Anything else (a template, a leftover comment, a form of variable that is not
# expanded here) is not known to be an account, so it is not known to be other than root.
ACCOUNT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*\$?")


def is_root(user: Optional[str]) -> Optional[bool]:
    """Whether a USER value is root: by name, by uid 0, or by an empty name, which runs as uid 0. None when the value
    is not known or is not an account name. The group is not read."""
    if user is None:
        return None
    name = user.partition(":")[0].strip()
    if not name or name.lower() in ROOT_USERS or re.fullmatch(r"[+-]?0+", name):
        return True
    return False if ACCOUNT.fullmatch(name) else None


# A value that is set but not known. The `$` keeps it unresolved wherever it is used, and `${X:-word}` does not take
# the word for it.
NOT_KNOWN = "$?"


def unquote(text: str) -> str:
    """A Dockerfile word without its quotes and backslashes, as the build reads it."""
    return re.sub(r"""["'\\]""", "", text)


def env_pairs(arguments: str) -> Iterator[Tuple[str, str]]:
    """(name, value) of an ENV line, in the `A=b C=d` form or the older `A b` form."""
    words = arg_words(arguments)
    if words and "=" in words[0]:
        for word in words:
            name, _, value = word.partition("=")
            yield name, value
    elif words:
        yield words[0], " ".join(words[1:])


def final_user(text: str) -> Dict[str, Any]:
    """The user that the last stage of a Dockerfile runs as: its last USER, else the one of the stage it builds on.
    `source` says where that came from. With no USER in that chain it is the base image's own user, which the file
    does not say, or root for an image built on `scratch`. The values of ENV and ARG lines are used to resolve a
    variable in a USER line and are not kept."""
    global_args: Dict[str, Optional[str]] = {}
    stages: List[Dict[str, Any]] = []
    unknown_user = {"line": None, "reference": None, "user": None, "resolved_from_arg_default": False}
    for line, keyword, arguments in dockerfile_instructions(text):
        stage = stages[-1] if stages else None
        if keyword == "FROM":
            words = [w for w in arguments.split() if not w.startswith("--")]
            if not words:
                continue
            reference, base_args, _ = expand_arguments(words[0].strip("\"'"), global_args)
            base = next((s for s in reversed(stages) if s["name"] == reference.lower()), None)
            # A stage starts with the user, the ENV and the ARG values of the stage it builds on.
            user = base and base["user"]
            if base and base["onbuild_user"]:  # an ONBUILD USER runs now, and which one wins is not worked out here
                user = unknown_user
            stages.append({
                "name": words[2].lower() if len(words) >= 3 and words[1].upper() == "AS" else None,
                "scratch": reference.lower() == "scratch" if base is None else base["scratch"],
                "user": dict(user, inherited=True, resolved_from_arg_default=user["resolved_from_arg_default"]
                             or bool(base_args)) if user else None,
                "values": dict(base["values"]) if base else {},
                "env_names": set(base["env_names"]) if base else set(),
                # The names whose value a --build-arg can replace: each ARG, and each ENV set from one.
                "replaceable": set(base["replaceable"]) if base else set(),
                "onbuild_user": False,
            })
        elif keyword == "ARG":
            for word in arg_words(arguments):
                name, has_default, default = word.partition("=")
                if stage is None:
                    global_args[name] = expand_arguments(default, global_args)[0] if has_default else None
                    continue
                value = expand_arguments(default, stage["values"])[0] if has_default else global_args.get(name)
                if value is None and name in stage["values"]:
                    continue  # declared again with no value: it keeps the one it has
                if name not in stage["env_names"]:
                    stage["values"][name] = value
                    stage["replaceable"].add(name)
                elif value is not None and value != stage["values"][name]:
                    # Docker's reference says that the ENV wins here, and BuildKit uses the later ARG.
                    stage["values"][name] = NOT_KNOWN
        elif keyword == "ENV" and stage is not None:
            known, replaceable = dict(stage["values"]), set(stage["replaceable"])  # as they were before this line
            for name, written in env_pairs(arguments):
                stage["values"][name], used, _ = expand_arguments(written, known)
                stage["env_names"].add(name)
                (stage["replaceable"].add if replaceable & set(used) else stage["replaceable"].discard)(name)
        elif keyword == "ONBUILD" and stage is not None:
            stage["onbuild_user"] |= arguments.split(maxsplit=1)[:1] != [] and arguments.split()[0].upper() == "USER"
        elif keyword == "USER" and stage is not None and arguments:
            value, used, resolved = expand_arguments(arguments, stage["values"])
            known_value = resolved and "$" not in value
            stage["user"] = {"line": line, "reference": arguments, "user": unquote(value) if known_value else None,
                             "resolved_from_arg_default": known_value and bool(stage["replaceable"] & set(used)),
                             "inherited": False}
    if not stages:
        return {"source": None, "runs_as_root": None, **unknown_user}
    last = stages[-1]
    if last["user"]:
        found = last["user"]
        return {"source": "earlier_stage" if found["inherited"] else "user_instruction", "line": found["line"],
                "reference": found["reference"], "user": found["user"], "runs_as_root": is_root(found["user"]),
                "resolved_from_arg_default": found["resolved_from_arg_default"]}
    return {**unknown_user, "source": "scratch" if last["scratch"] else "base_image",
            "runs_as_root": True if last["scratch"] else None}


def summarize_container_users(users: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Which Dockerfiles build an image that runs as root, and for which the file does not say."""
    complete = all(u["read_status"] == "read" for u in users)

    def paths(answer: Optional[bool]) -> List[str]:
        return [u["path"] for u in users if u["read_status"] == "read" and u["runs_as_root"] is answer]

    root, unknown = paths(True), paths(None)
    return {
        "all_dockerfiles_read": complete,
        "dockerfiles_count": len(users),
        "non_root_count": len(paths(False)) if complete else None,
        "root_count": len(root) if complete else None,
        "user_not_known_count": len(unknown) if complete else None,
        "root": root if complete or root else None,
        "user_not_known": unknown if complete or unknown else None,
        "dockerfiles": users,
    }


def collect_dockerfiles(files: List[Dict[str, Any]], reader: Optional[ContentReader]) -> Dict[str, Any]:
    if reader is None:
        return {"dockerfiles": None, "external_images": None, "container_users": None}
    dockerfiles = []
    users = []
    for item in files:
        name = str(item.get("name"))
        if not DOCKERFILE_NAME.fullmatch(name) or NOT_A_DOCKERFILE.fullmatch(name):
            continue
        text, status = reader.read(item)
        parsed = parse_dockerfile(text) if text is not None else {"from": None, "args": None, "copy_from": None}
        dockerfiles.append({"path": item.get("path"), "read_status": status, **parsed})
        users.append({"path": item.get("path"), "read_status": status, **final_user(text or "")})
    images = [
        {"path": d["path"], "line": r["line"], "instruction": r.get("instruction", "FROM"), "reference": r["reference"],
         "pinned_by_digest": r["pinned_by_digest"]}
        for d in dockerfiles
        for r in sorted((d["from"] or []) + (d["copy_from"] or []), key=lambda r: r["line"]) if r["source"] == "image"
    ]
    complete = all(d["read_status"] == "read" for d in dockerfiles)
    not_pinned = [
        {k: i[k] for k in ("path", "line", "instruction", "reference")} for i in images if i["pinned_by_digest"] is False
    ]
    return {
        "dockerfiles": dockerfiles,
        "external_images": {
            "all_dockerfiles_read": complete,
            "references_count": len(images) if complete else None,
            "pinned_count": sum(i["pinned_by_digest"] is True for i in images) if complete else None,
            "not_pinned_count": len(not_pinned) if complete else None,
            "unknown_count": sum(i["pinned_by_digest"] is None for i in images) if complete else None,
            "not_pinned": not_pinned if complete or not_pinned else None,
        },
        "container_users": summarize_container_users(users),
    }


# --- dependency lock files -------------------------------------------------------


def parent_directories(directory: str) -> Iterator[str]:
    while directory:
        directory = directory.rpartition("/")[0]
        yield directory


def collect_dependency_locks(files: List[Dict[str, Any]]) -> Dict[str, Any]:
    """From the file list alone. A workspace member often has its lock file in a parent directory, so that is shown."""
    by_directory: Dict[str, Set[str]] = {}
    for item in files:
        directory, _, name = str(item.get("path")).rpartition("/")
        by_directory.setdefault(directory, set()).add(name)
    lock_files: Dict[str, Set[str]] = {}
    without_lock = []
    requirements = []
    for directory, names in sorted(by_directory.items()):
        prefix = directory + "/" if directory else ""
        requirements += [prefix + name for name in sorted(names) if REQUIREMENTS_NAME.fullmatch(name)]
        for ecosystem, manifest, locks in DEPENDENCY_LOCKS:
            lock_files.setdefault(ecosystem, set()).update(prefix + lock for lock in locks if lock in names)
            for name in sorted(names):
                if not manifest.fullmatch(name) or any(lock in names for lock in locks):
                    continue
                above = next((f"{parent}/{lock}" if parent else lock for parent in parent_directories(directory)
                              for lock in locks if lock in by_directory.get(parent, ())), None)
                without_lock.append({"ecosystem": ecosystem, "path": prefix + name, "lock_file_in_parent": above})
    return {
        "lock_files": {ecosystem: sorted(paths) for ecosystem, paths in lock_files.items() if paths},
        "manifests_without_lock_file": without_lock,
        "requirements_files": requirements,
    }


# --- Terraform -------------------------------------------------------------------

HCL_TOKEN = re.compile(
    r"""(?P<skip>[ \t\r\n,]+ | (?:\#|//)[^\n]* | /\*.*?(?:\*/|\Z))
      | <<-?(?P<heredoc>[A-Za-z_][\w-]*)[^\n]*\n
      | (?P<name>[A-Za-z_][\w-]*)
      | (?P<quote>")
      | (?P<other>.)""",
    re.DOTALL | re.VERBOSE,
)


def hcl_string_end(text: str, start: int) -> int:
    """The index after the closing quote of the string that opens before `start`. A `${...}` can hold quotes."""
    i = start
    while i < len(text):
        if text[i] == "\\":
            i += 2
        elif text[i] == '"':
            return i + 1
        elif text.startswith(("$${", "%%{"), i):
            i += 3
        elif text.startswith(("${", "%{"), i):
            depth, i = 1, i + 2
            while i < len(text) and depth:
                if text[i] == '"':
                    i = hcl_string_end(text, i + 1)
                    continue
                depth += {"{": 1, "}": -1}.get(text[i], 0)
                i += 1
        else:
            i += 1
    return i


def hcl_tokens(text: str) -> List[Tuple[str, str]]:
    """("name" | "string" | "other", value), without comments and heredocs."""
    tokens, i = [], 0
    while i < len(text):
        match = HCL_TOKEN.match(text, i)
        assert match is not None  # `other` matches any character
        i = match.end()
        if match.group("heredoc"):
            end = re.compile(r"^[ \t]*" + re.escape(match.group("heredoc")) + r"[ \t]*\r?$", re.M).search(text, i)
            i = end.end() if end else len(text)
        elif match.group("quote"):
            end_of_string = hcl_string_end(text, i)
            tokens.append(("string", text[i:end_of_string - 1]))
            i = end_of_string
        elif match.group("name"):
            tokens.append(("name", match.group("name")))
        elif match.group("other"):
            tokens.append(("other", match.group("other")))
    return tokens


def hcl_body(tokens: List[Tuple[str, str]], start: int) -> Tuple[List[Tuple[str, str]], int]:
    """(the tokens inside the braces that open at `start`, the index after the closing one)."""
    depth = 0
    for i in range(start, len(tokens)):
        if tokens[i][0] == "other":
            depth += {"{": 1, "}": -1}.get(tokens[i][1], 0)
            if depth == 0:
                return tokens[start + 1:i], i + 1
    return tokens[start + 1:], len(tokens)


def hcl_entries(tokens: List[Tuple[str, str]]) -> Iterator[Tuple[str, Any]]:
    """(name, value) for each entry at the top of a body: a string, a list of tokens for a `{...}`, or None."""
    i = 0
    while i < len(tokens):
        kind, name = tokens[i]
        i += 1
        if kind == "other":
            if name == "{":  # an object inside some other expression
                _, i = hcl_body(tokens, i - 1)
            continue
        if i < len(tokens) and tokens[i] == ("other", "="):
            i += 1
            if i < len(tokens) and tokens[i] == ("other", "{"):
                body, i = hcl_body(tokens, i)
                yield name, body
            elif i < len(tokens) and tokens[i][0] == "string":
                yield name, tokens[i][1]
                i += 1
            else:
                yield name, None
            continue
        while i < len(tokens) and tokens[i][0] == "string":  # block labels
            i += 1
        if i < len(tokens) and tokens[i] == ("other", "{"):
            body, i = hcl_body(tokens, i)
            yield name, body


def parse_terraform(text: str) -> Tuple[List[str], List[Dict[str, Any]]]:
    """(required_version constraints, required_providers) of the `terraform` blocks. Nothing else is kept."""
    versions: List[str] = []
    providers: List[Dict[str, Any]] = []
    for name, block in hcl_entries(hcl_tokens(text)):
        if name != "terraform" or not isinstance(block, list):
            continue
        for key, value in hcl_entries(block):
            if key == "required_version" and isinstance(value, str):
                versions.append(value)
            if key != "required_providers" or not isinstance(value, list):
                continue
            for provider, settings in hcl_entries(value):
                fields = dict(hcl_entries(settings)) if isinstance(settings, list) else {"version": settings}
                providers.append({
                    "name": provider,
                    "source": fields.get("source") if isinstance(fields.get("source"), str) else None,
                    "version": fields.get("version") if isinstance(fields.get("version"), str) else None,
                })
    return versions, providers


def collect_terraform(files: List[Dict[str, Any]], reader: Optional[ContentReader]) -> List[Dict[str, Any]]:
    """One record for each directory with .tf files. Version blocks are usually in versions.tf, so that is read first."""
    directories: Dict[str, List[Dict[str, Any]]] = {}
    locks = set()
    for item in files:
        directory, _, name = str(item.get("path")).rpartition("/")
        if name == TERRAFORM_LOCK:
            locks.add(directory)
        elif name.endswith(".tf"):
            directories.setdefault(directory, []).append(item)

    first = ("versions.tf", "terraform.tf", "providers.tf", "main.tf")
    queue = sorted(
        ((directory, item) for directory, items in directories.items() for item in items),
        key=lambda pair: (first.index(pair[1]["name"]) if pair[1]["name"] in first else len(first), pair[1]["path"]),
    )
    found: Dict[str, Dict[str, Any]] = {d: {"versions": [], "providers": [], "unread": 0} for d in directories}
    for directory, item in queue if reader else []:
        text, _status = reader.read(item)
        if text is None:
            found[directory]["unread"] += 1
            continue
        try:
            versions, providers = parse_terraform(text)
        except RecursionError:
            reader.fail("RecursionError", f"{item.get('path')}: nested too deeply to parse")
            reader.statuses[-1] = "failed"
            found[directory]["unread"] += 1
            continue
        found[directory]["versions"] += versions
        found[directory]["providers"] += providers
    records = []
    for directory in sorted(directories):
        entry = found[directory]
        complete = reader is not None and not entry["unread"]
        records.append({
            "directory": directory or ".",
            "files_count": len(directories[directory]),
            "files_not_read_count": entry["unread"] if reader else len(directories[directory]),
            # An empty list means the files have no constraint. With a file unread, that isn't known, so it is null.
            "required_version": entry["versions"] if complete or entry["versions"] else None,
            "required_providers": entry["providers"] if complete or entry["providers"] else None,
            "lock_file_exists": directory in locks,
        })
    return records


def collect_pinned_inputs(all_items: List[Dict[str, Any]], reader: Optional[ContentReader]) -> Dict[str, Any]:
    files = sorted(
        (i for i in all_items
         if i.get("type") == "blob" and not IGNORED_DIRECTORIES & set(str(i.get("path")).split("/")[:-1])),
        key=lambda i: str(i.get("path")),
    )
    docker = collect_dockerfiles(files, reader)  # before Terraform, which can use up the file limit
    terraform = collect_terraform(files, reader)
    statuses = reader.statuses if reader else []
    return {
        "contents_status": "not_collected" if reader is None
        else "read" if all(s == "read" for s in statuses) else "incomplete",
        "content_limits": {
            "max_files": reader.max_files if reader else None,
            "max_file_bytes": MAX_FILE_BYTES,
            "files_found": len(statuses) if reader else None,
            "files_read": statuses.count("read") if reader else None,
            "files_over_the_limit": statuses.count("limit_reached") if reader else None,
            "files_too_large": statuses.count("too_large") if reader else None,
            "files_failed": statuses.count("failed") if reader else None,
            "limit_reached": ("limit_reached" in statuses or "too_large" in statuses) if reader else None,
        },
        "ignored_directories": sorted(IGNORED_DIRECTORIES),
        **docker,
        "dependency_locks": collect_dependency_locks(files),
        "terraform": terraform,
    }


def get_project_file_summary(
    gitlab_url: str,
    api_token: str,
    project_id: str,
    file_patterns: List[str],
    max_content_files: int = 200,
) -> Dict[str, Any]:
    deadline = time.monotonic() + COLLECTION_BUDGET_SECONDS
    api_endpoint = f"{gitlab_url.rstrip('/')}/api/v4"
    headers = {
        "PRIVATE-TOKEN": api_token,
        "Content-Type": "application/json",
    }

    encoded_project = quote(project_id, safe="")
    tree_url = f"{api_endpoint}/projects/{encoded_project}/repository/tree"
    params: Dict[str, Any] = {"recursive": "true", "per_page": 100, "page": 1}

    try:
        all_items: List[Dict[str, Any]] = []
        while True:
            for attempt in range(RATE_LIMIT_RETRIES + 1):
                response = http_get(tree_url, headers=headers, params=params)
                wait = retry_after_seconds(response, attempt)
                if (response.status_code != 429 or attempt == RATE_LIMIT_RETRIES
                        or time.monotonic() + wait >= deadline):
                    break
                logger.warning("GitLab rate limit reached; retrying in %.0fs", wait)
                time.sleep(wait)
            if response.status_code != 200:
                raise RuntimeError(f"API Error: {response.status_code} {response.text}")
            page_items = response.json()
            all_items.extend(page_items)
            next_page = response.headers.get("x-next-page") or response.headers.get("X-Next-Page")
            if next_page:
                params["page"] = int(next_page)
            else:
                break

        filtered_files: List[Dict[str, Any]] = []
        file_categories: Dict[str, List[Dict[str, Any]]] = {}

        for item in all_items:
            if item.get("type") != "blob":
                continue

            name = item.get("name", "")
            matched_category: Optional[str] = None
            for pattern in file_patterns:
                if name.endswith(pattern) or pattern in name:
                    matched_category = pattern
                    break
            if matched_category is None:
                continue

            file_info = {
                "name": name,
                "path": item.get("path"),
                "mode": item.get("mode"),
                "id": item.get("id"),
                "category": matched_category,
            }
            filtered_files.append(file_info)
            file_categories.setdefault(matched_category, []).append(file_info)

        reader = ContentReader(
            f"{api_endpoint}/projects/{encoded_project}", headers, max_content_files, deadline
        ) if max_content_files else None
        pinned_inputs = collect_pinned_inputs(all_items, reader)
        container_users = pinned_inputs.pop("container_users")

        total_files = sum(1 for f in all_items if f.get("type") == "blob")
        total_dirs = sum(1 for f in all_items if f.get("type") == "tree")

        return {
            "status": "success",
            "project_id": project_id,
            "total_items": len(all_items),
            "total_files": total_files,
            "total_directories": total_dirs,
            "filtered_files_count": len(filtered_files),
            "files_by_category": {
                category: {"count": len(files), "files": files}
                for category, files in file_categories.items()
            },
            "files": filtered_files,
            "analysis": {
                "has_terraform": any(".tf" in f["name"] for f in filtered_files),
                "has_ci_cd": any(f.get("name") == ".gitlab-ci.yml" for f in all_items if isinstance(f, dict)),
                "has_docker": any("Dockerfile" in (f.get("name") or "") for f in all_items if isinstance(f, dict)),
                "terraform_files": [f for f in filtered_files if ".tf" in f["name"]],
                "config_files": [f for f in filtered_files if any(ext in f["name"] for ext in [".yml", ".yaml"])],
            },
            "pinned_inputs": pinned_inputs,
            "container_users": container_users,
            "api_failures": reader.failures if reader else [],
            "retrieved_at": current_timestamp(),
        }
    except Exception as e:
        return {
            "status": "error",
            "message": error_text(e),
            "project_id": project_id,
            "retrieved_at": current_timestamp(),
        }


def sanitize_for_filename(value: str) -> str:
    sanitized = value.replace("/", "_").replace(" ", "_")
    return re.sub(r"[^a-zA-Z0-9_-]", "_", sanitized)


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    # Interim v0.x: fetcher loads .env itself. The framework's runner +
    # secret resolver will pass resolved values in and this block goes away.
    load_dotenv()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    output_dir.mkdir(parents=True, exist_ok=True)

    try:
        gitlab_url = get_env("GITLAB_URL")
        api_token = get_env("GITLAB_API_TOKEN")
        project_id = get_env("GITLAB_PROJECT_ID")
    except RuntimeError as e:
        report_failure(str(e), "bad_config")
        return 1

    patterns_env = os.environ.get("GITLAB_FILE_PATTERNS", "")
    file_patterns = [p.strip() for p in patterns_env.split(",") if p.strip()] if patterns_env else DEFAULT_FILE_PATTERNS

    max_files = os.environ.get("GITLAB_MAX_CONTENT_FILES", "").strip() or "200"
    if not max_files.isdigit():
        report_failure(f"GITLAB_MAX_CONTENT_FILES must be a whole number, 0 or more, not {max_files!r}", "bad_config")
        return 1

    result = get_project_file_summary(gitlab_url, api_token, project_id, file_patterns, int(max_files))
    api_failures = result.pop("api_failures", [])

    result_with_metadata = {
        "metadata": {
            "project_id": project_id,
            "project_name": project_id.split("/")[-1] if "/" in project_id else project_id,
            "project_group": project_id.split("/")[0] if "/" in project_id else "unknown",
            "gitlab_url": gitlab_url,
            "scan_timestamp": current_timestamp(),
            "partial_failure": bool(api_failures),
            "api_failures": api_failures,
        },
        **result,
    }

    output_path = output_dir / f"gitlab_project_summary_{sanitize_for_filename(project_id)}.json"
    with open(output_path, "w") as f:
        json.dump(result_with_metadata, f, indent=2, default=str)

    logger.info("Evidence saved to %s", output_path)
    # Last line on stderr wins: the runner reads its tail into the envelope's metadata.error.
    if result.get("status") != "success":
        reason = result.get("message", "unknown error")
        report_failure(reason)
        return 1
    if api_failures:
        report_failure(
            f"{len(api_failures)} repository file read(s) failed; the first: {api_failures[0]['message']}",
            "partial_failure",
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

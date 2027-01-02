"""Prove a Python AWS fetcher writes the evidence its bash version wrote.

tests/aws_cases/<fetcher>.py holds CASES: a name for each case and the AWS it runs
against (rules from tests/aws_fake.py). `record` runs the bash fetcher, taken from
git, over every case and saves what it did in tests/goldens/aws/<fetcher>.json.
tests/test_aws_parity.py then runs the Python fetcher over the same cases on every
CI run, and it must do the same: file name, every key in order, every value, exit
code, failure code, failed calls, and the requests sent.

    python -m tests.aws_parity record efs_encryption_status [...]   # needs bash and jq
    python -m tests.aws_parity check efs_encryption_status [...]

A fetcher that no longer writes what its bash wrote, because a bug was fixed, says
so in its case file: SINCE_BASH = "what changed". `record` then runs the Python
fetcher and names the cases whose recording changed. Each case is one line of the
recording, so a review shows every change of the evidence.

The clock is fixed at NOW on both sides, so ages and look-back windows compare too.
"""
from __future__ import annotations

import concurrent.futures
import contextlib
import importlib
import io
import json
import logging
import os
import re
import runpy
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from unittest import mock

import botocore.client

from tests.aws_fake import FakeAws, on

__all__ = ["on", "case", "ambient_cases", "NOW"]

REPO_ROOT = Path(__file__).resolve().parent.parent
GOLDENS = REPO_ROOT / "tests" / "goldens" / "aws"
SHARED = REPO_ROOT / "fetchers" / "aws" / "_shared"
#: The last commit of main with every fetcher still in bash.
BASH_BASE = "ef5bf03e"
#: Fetchers that joined main in bash after it: the last commit with their bash.
LATER_BASES = {"ses_email_identities": "7edfe2e8", "backup_recovery_high_availability": "f6f0a9a02"}
NOW = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)

_AWS = '#!/bin/sh\nexec "{python}" "{fake}" "$@"\n'
_DATE = f"""#!/bin/sh
case "$*" in
  *%s*) echo {int(NOW.timestamp())} ;;
  *T%H*) echo {NOW:%Y-%m-%dT%H:%M:%SZ} ;;
  *) echo "{NOW:%Y-%m-%d %H:%M:%S}" ;;
esac
"""


def case(*rules: dict, env: dict[str, str] | None = None, region: str = "us-gov-west-1",
         same_requests: bool = True, config: str = "") -> dict:
    """One case. Set same_requests=False, with a comment saying why, when the Python
    fetcher is meant to ask AWS differently (it reads one list the bash read twice).
    `config` is the text of the AWS config file."""
    environ = {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing"}
    if region:
        environ["AWS_DEFAULT_REGION"] = region
    return {"rules": list(rules), "env": environ | (env or {}), "same_requests": same_requests, "config": config}


#: A profile with its own key beside static keys, and one with only a region.
_PROFILES = """[profile audit]
aws_access_key_id = key-of-the-profile
aws_secret_access_key = testing
region = eu-west-1
[profile place]
region = eu-west-1
"""


def ambient_cases(like: dict) -> dict[str, dict]:
    """The AWS of the case `like`, with the identity and region taken from the
    environment instead of a target."""
    def ambient(**extra: str) -> dict:
        env = {k: v for k, v in like["env"].items() if k != "AWS_DEFAULT_REGION"}
        return like | {"env": env | extra, "config": _PROFILES}

    return {
        "aws_region_only": ambient(AWS_REGION="us-gov-west-1"),
        "profile_only": ambient(AWS_PROFILE="audit", AWS_ACCESS_KEY_ID="", AWS_SECRET_ACCESS_KEY=""),
        "profile_and_keys": ambient(AWS_PROFILE="audit"),
        "region_profile_and_keys": ambient(AWS_PROFILE="place"),
    }


def cases(fetcher: str) -> dict[str, dict]:
    return importlib.import_module(f"tests.aws_cases.{fetcher}").CASES


def since_bash(fetcher: str) -> str:
    """How the fetcher is meant to differ from its bash version, "" when it is not."""
    return getattr(importlib.import_module(f"tests.aws_cases.{fetcher}"), "SINCE_BASH", "")


def names() -> list[str]:
    return sorted(p.stem for p in (REPO_ROOT / "tests" / "aws_cases").glob("*.py") if p.stem != "__init__")


def _reason(text: str) -> str:
    """The failed calls of a reason, without what only the CLI says: its exit code,
    the prefix of its error text and the error text after ` -- `."""
    text = re.sub(r" ?\(?\bexit=\d+\)?|aws: \[ERROR\]: ", "", text.split(" -- ")[0])
    # The CLI's error text has line breaks around it, which some fetchers kept as spaces.
    return re.sub(r"\s+(?=[\s;]|$)", "", text)


def _evidence(text: str) -> Any:
    """The evidence, without the prefix the CLI puts before AWS's own error text."""
    def clean(value: Any) -> Any:
        if isinstance(value, dict):
            return {k: clean(v) for k, v in value.items()}
        if isinstance(value, list):
            return [clean(v) for v in value]
        if isinstance(value, str) and "aws: [ERROR]: " in value:
            return value.replace("aws: [ERROR]: ", "").strip()
        return value

    return clean(json.loads(text))


def _outcome(code: int, evidence: Path, status: Path, calls: list, unexpected: list, stderr: str) -> dict[str, Any]:
    files = {}
    for path in sorted(evidence.glob("*")) if evidence.is_dir() else []:
        try:
            files[path.name] = _evidence(path.read_text())
        except ValueError:
            files[path.name] = {"not JSON": path.read_text()}
    failure = json.loads(status.read_text()) if status.exists() else None
    if failure:
        failure = {"code": failure.get("code"), "error": _reason(failure["error"])}
    unique = sorted({json.dumps(c, sort_keys=True) for c in calls})
    return {"exit": code, "files": files, "failure": failure, "requests": [json.loads(c) for c in unique],
            "calls": len(calls),
            "unexpected": sorted(set(unexpected)), "stderr": stderr[-3000:]}


def _environ(spec: dict, tmp: Path) -> dict[str, str]:
    keep = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")}
    config = tmp / "aws-config"
    if spec["config"]:
        config.write_text(spec["config"])
    # An empty key is no key: a case can drop the ones every case has.
    env = {k: v for k, v in spec["env"].items() if v or k not in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY")}
    return keep | {"AWS_CONFIG_FILE": str(config), "AWS_SHARED_CREDENTIALS_FILE": str(tmp / "no-credentials"),
                   "AWS_EC2_METADATA_DISABLED": "true", "EVIDENCE_DIR": str(tmp / "evidence"),
                   "FETCHER_STATUS_FILE": str(tmp / "status.json")} | env


def run_python(fetcher: str, spec: dict, tmp: Path) -> dict[str, Any]:
    """Run fetcher.py in this process, as __main__, against the case's fake AWS."""
    entry = REPO_ROOT / "fetchers" / "aws" / fetcher / "fetcher.py"
    fake, stderr = FakeAws(spec["rules"]), io.StringIO()
    root, modules, path = logging.getLogger(), set(sys.modules), list(sys.path)
    handlers, level = list(root.handlers), root.level
    code = 0
    with mock.patch.dict(os.environ, _environ(spec, tmp), clear=True), \
            mock.patch.object(botocore.client.BaseClient, "_make_api_call", lambda c, n, p: fake.answer(c, n, p)), \
            mock.patch.object(sys, "argv", [str(entry)]), contextlib.chdir(tmp), contextlib.redirect_stderr(stderr):
        root.handlers = []
        sys.path.insert(0, str(SHARED))
        try:
            shared = importlib.import_module("aws_common")
            with mock.patch.object(shared, "utc_now", lambda: NOW), \
                    mock.patch.object(shared, "dotenv_path", lambda: None):
                runpy.run_path(str(entry), run_name="__main__")
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else int(exc.code is not None)
        finally:
            sys.path[:] = path
            root.handlers = handlers
            root.setLevel(level)
            # The next fetcher loads its shared modules again, as a new process would.
            for name in set(sys.modules) - modules:
                if str(REPO_ROOT / "fetchers") in str(getattr(sys.modules[name], "__file__", "")):
                    del sys.modules[name]
    return _outcome(code, tmp / "evidence", tmp / "status.json", fake.calls, fake.unexpected, stderr.getvalue())


def refused(fetcher: str, tmp: Path, *calls: tuple[str, str]) -> dict[str, Any]:
    """Run the `populated` case with these calls denied, given as (service, operation), or
    every call but the caller identity when none is given."""
    spec = cases(fetcher)["populated"]
    rules = [r for r in spec["rules"] if calls and (r["service"], r["operation"]) not in calls]
    return run_python(fetcher, spec | {"rules": rules + [on(*call, error="AccessDeniedException") for call in calls]}, tmp)


def reads_as_none(value: Any, path: str = "") -> list[str]:
    """The path of every [] and 0 in the evidence, which say that the account has none."""
    if isinstance(value, dict):
        return [found for key, item in value.items() for found in reads_as_none(item, f"{path}.{key}")]
    if isinstance(value, list) and value:
        return [found for item in value for found in reads_as_none(item, f"{path}[]")]
    return [path] if value == [] or value == "0" or (value == 0 and value is not False) else []


def bash_tree(base: str, dest: Path) -> Path:
    """fetchers/aws and fetchers/_lib as they are in commit `base`."""
    archive = subprocess.run(["git", "archive", base, "fetchers/aws", "fetchers/_lib"], cwd=REPO_ROOT,
                             check=True, capture_output=True).stdout
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        tar.extractall(dest, filter="data")
    return dest / "fetchers" / "aws"


def run_bash(tree: Path, fetcher: str, spec: dict, tmp: Path) -> dict[str, Any]:
    bin_dir = tmp / "bin"
    bin_dir.mkdir(parents=True)
    for name, text in (("aws", _AWS.format(python=sys.executable, fake=REPO_ROOT / "tests" / "aws_fake.py")),
                       ("date", _DATE), ("sleep", "#!/bin/sh\n")):
        (bin_dir / name).write_text(text)
        (bin_dir / name).chmod(0o755)
    (tmp / "rules.json").write_text(json.dumps(spec["rules"]))
    log = tmp / "calls.log"
    log.touch()
    env = _environ(spec, tmp) | {"PATH": f"{bin_dir}:{os.environ['PATH']}",
                                        "FAKE_AWS_RULES": str(tmp / "rules.json"), "FAKE_AWS_CALLS": str(log)}
    proc = subprocess.run(["bash", str(tree / fetcher / "fetcher.sh")], cwd=tmp, env=env,
                          capture_output=True, text=True, timeout=300)
    logged = [json.loads(line) for line in log.read_text().splitlines()]
    return _outcome(proc.returncode, tmp / "evidence", tmp / "status.json",
                    [c for entry in logged for c in entry["calls"]],
                    [c for entry in logged for c in entry["unexpected"]], proc.stderr)


def dump_golden(recorded: dict[str, Any]) -> str:
    """One line for each case: a recording changes as a whole, and the files stay short."""
    lines = (f"{json.dumps(name)}: {json.dumps(result, ensure_ascii=False, separators=(',', ':'))}"
             for name, result in recorded.items())
    return "{\n" + ",\n".join(lines) + "\n}\n"


def golden(fetcher: str) -> dict[str, Any]:
    return json.loads((GOLDENS / f"{fetcher}.json").read_text())


def differences(expected: dict, actual: dict, same_requests: bool) -> str:
    """What differs, as a diff of the two outcomes; "" when nothing does."""
    import difflib

    keys = ["exit", "failure", "files", "unexpected"] + (["requests"] if same_requests else [])
    # Dumped without sorting: the order of the keys is part of the evidence.
    old, new = (json.dumps({k: side[k] for k in keys}, indent=1, ensure_ascii=False).splitlines()
                for side in (expected, actual))
    return "\n".join(list(difflib.unified_diff(old, new, "bash", "python", lineterm="", n=4))[:120])


def committed(fetcher: str) -> dict[str, Any]:
    """The recording in the last commit: the file on disk can hold changes already."""
    shown = subprocess.run(["git", "show", f"HEAD:tests/goldens/aws/{fetcher}.json"], cwd=REPO_ROOT, capture_output=True, text=True)
    return json.loads(shown.stdout) if shown.returncode == 0 else {}


def record_python(fetcher: str) -> None:
    """Record a fetcher whose evidence was changed on purpose, and say what changed since the last commit."""
    before = committed(fetcher)
    out = {}
    for name, spec in cases(fetcher).items():
        with tempfile.TemporaryDirectory() as directory:
            result = run_python(fetcher, spec, Path(directory).resolve())
        out[name] = {k: v for k, v in result.items() if k not in ("stderr", "calls")}
        state = "new" if name not in before else "same" if json.dumps(before[name]) == json.dumps(out[name]) else "CHANGED"
        print(f"{fetcher} / {name}: {state}, exit {result['exit']}")
        if result["unexpected"]:
            print("   no rule for:", *result["unexpected"], sep="\n     ")
    for name in before.keys() - out.keys():
        print(f"{fetcher} / {name}: REMOVED")
    (GOLDENS / f"{fetcher}.json").write_text(dump_golden(out))


def record(fetchers: list[str]) -> None:
    for fetcher in filter(since_bash, fetchers):
        record_python(fetcher)
    fetchers = [f for f in fetchers if not since_bash(f)]
    if fetchers:
        record_bash(fetchers)


def record_bash(fetchers: list[str]) -> None:
    with tempfile.TemporaryDirectory() as directory, concurrent.futures.ThreadPoolExecutor(6) as pool:
        bases = {f: LATER_BASES.get(f, BASH_BASE) for f in fetchers}
        trees = {base: bash_tree(base, Path(directory) / base) for base in set(bases.values())}
        jobs = {(f, c): pool.submit(run_bash, trees[bases[f]], f, spec, Path(directory) / f / c)
                for f in fetchers for c, spec in cases(f).items()}
        GOLDENS.mkdir(parents=True, exist_ok=True)
        for fetcher in fetchers:
            out = {}
            for name in cases(fetcher):
                result = jobs[fetcher, name].result()
                stderr = result.pop("stderr")
                del result["calls"]
                out[name] = result
                print(f"{fetcher} / {name}: exit {result['exit']}, {len(result['requests'])} requests"
                      + (f", {result['failure']}" if result["failure"] else ""))
                if result["unexpected"]:
                    print("   no rule for:", *result["unexpected"], sep="\n     ")
                # A jq or shell fault is a broken case or a bug in the bash: look at it.
                for line in stderr.splitlines():
                    if re.search(r"jq: |line \d+:|fake aws|Traceback|Error: ", line) and "aws: [ERROR]" not in line:
                        print("   stderr:", line)
            (GOLDENS / f"{fetcher}.json").write_text(dump_golden(out))


def check(fetchers: list[str]) -> int:
    failed = 0
    for fetcher in fetchers:
        for name, spec in cases(fetcher).items():
            with tempfile.TemporaryDirectory() as directory:
                actual = run_python(fetcher, spec, Path(directory).resolve())
            diff = differences(golden(fetcher)[name], actual, spec["same_requests"])
            print(f"{fetcher} / {name}: {'DIFF' if diff else 'same'}")
            if diff:
                failed += 1
                print(diff, actual["stderr"], sep="\n")
    return 1 if failed else 0


if __name__ == "__main__":
    action, *chosen = sys.argv[1:]
    if action == "record":
        record(chosen or names())
    else:
        sys.exit(check(chosen or names()))

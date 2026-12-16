"""Golden (characterization) check: does a change alter a fetcher's evidence?

Runs each fetcher twice, as it is at a base git ref and as it is in the working tree,
against the same fake API in each scenario. It diffs the evidence file (with
`retrieved_at` masked), the exit code and the status file, and prints "same evidence,
same exit" or what changed. A refactor should print no change; a fix should print
only the changes it means to make. Exits 1 if any run changed, so "no change" can
be scripted.

A run counts only if it really ran: its output ends in the fake's `EXIT ...` line. A refused run, a run
that ended without that line (it crashed, or the fake couldn't start, such as one without its SDK, even
after printing something else), a run that took over 120 seconds (it's stopped, with any process it started),
a request the fake doesn't serve (`UNMODELED n` in that line), a run that reached no request where it should
have (`NOT_REACHED`), more than one evidence file, and a fetcher missing at both refs (a mistyped name) each
read the same at base and head, so any of them prints NOT COUNTED and fails the check. The other runs still go
ahead. The counters are read from the end of the line, so an exit message that holds `UNMODELED 0` can't stand
in for them, and an EXIT line that doesn't end in them doesn't count either.

POSIX only: each run gets its own session, and a timeout, Ctrl-C, SIGTERM or a closed terminal (SIGHUP) kills
that session whole (`os.killpg`), with any process the fetcher started. A signal ignored when the check starts
(SIGHUP under `nohup`) stays ignored.

Usage: python tools/evidence_diff.py --base origin/main datadog/agent_hosts datadog/containers
       python tools/evidence_diff.py --base origin/main --scenario happy --scenario list_403 azure/disk_encryption_status

Fakes: Datadog (tools/evidence_diff_datadog.py), Azure Resource Manager (tools/evidence_diff_azure.py)
and the paths the okta_iam_core fetchers read (tools/evidence_diff_okta.py); each lists its scenarios.
A fake may also name opt-in scenarios that run only with --scenario (Azure's `sandbox`, a read-only run
against a real subscription), scenarios that run only for the fetchers they change (APPLIES), env vars
passed through to it, keys to mask, and keys to read as their offset from the run's own clock stamp.
A sandbox run's output can name real resources: keep it out of PR descriptions and comments (the repo is public).

What it can't see:
- `.env`: every run sets PYTHON_DOTENV_DISABLED, so a change to how `.env` is found
  or when it is read prints no change. python-dotenv reads that switch from 1.2.0, so the
  tool stops on an older one rather than let a run read your `.env`.
- Log output and log levels: LOG_LEVEL is CRITICAL and logs aren't compared.
- Request counts and retry waits: printed after each run, never compared. When base
  and head differ, an `(info)` line under the run says so. The fake answers sleeps at
  once, so a change to how long a 429 waits prints no change.
- A clock stamp: `retrieved_at` and a fake's volatile keys read `<time>`. A window's ends read as their offset
  from the run's own stamp, to the hour, so a window off by days shows and one off by minutes doesn't.
- Anything the fake doesn't model: other endpoints, other status codes, other
  headers, slow responses.

An evidence file that isn't JSON stops the tool with a traceback rather than a verdict.
"""

from __future__ import annotations

import argparse
import contextlib
import importlib.metadata
import importlib.util
import io
import json
import os
import re
import signal
import subprocess
import sys
import tarfile
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

TOOLS = Path(__file__).resolve().parent
REPO = TOOLS.parent


VOLATILE = {"retrieved_at"}
DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


class Fake:
    """A fake's file and settings, loaded by path so `python -I` (no script dir on sys.path) works."""

    def __init__(self, path: Path) -> None:
        spec = importlib.util.spec_from_file_location(path.stem, path)
        assert spec is not None and spec.loader is not None, path
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.path, self.scenarios = path, module.SCENARIOS
        self.known = module.SCENARIOS + getattr(module, "EXTRA_SCENARIOS", [])
        self.pass_env = getattr(module, "PASS_ENV", [])
        self.required_env = getattr(module, "REQUIRED_ENV", [])  # for its opt-in scenarios
        self.volatile = frozenset(VOLATILE | set(getattr(module, "VOLATILE", ())))
        self.shifts = frozenset(getattr(module, "SHIFTS", ()))  # read as offsets from the run's CLOCK stamp
        self.clock = tuple(getattr(module, "CLOCK", ()))
        self.applies = getattr(module, "APPLIES", {})  # scenario -> the fetchers it changes; others run for all

    def runs(self, fetcher: str, asked: Optional[List[str]]) -> List[str]:
        """The scenarios to run for `category/name`: those asked for, or the default ones, that apply to it."""
        name = fetcher.split("/", 1)[-1]
        return [s for s in asked or self.scenarios if s not in self.applies or name in self.applies[s]]


FAKES = {category: Fake(TOOLS / f"evidence_diff_{category}.py") for category in ("datadog", "azure", "okta")}
ABSENT = "ABSENT (no fetcher.yaml)"
# What a fake prints after the exit code, then run()'s FILES, at the very end of the line.
COUNTERS = re.compile(r" REQUESTS (?P<REQUESTS>\d+) WAITED (?P<WAITED>\S+) UNMODELED (?P<UNMODELED>\d+)"
                      r"(?P<NOT_REACHED> NOT_REACHED)?(?: FILES (?P<FILES>\d+))?\Z")
SHOWN = 10  # changes printed per run; the count covers all of them
TIMEOUT = 120  # seconds a run may take


def instant(value: Any) -> Optional[datetime]:
    """An ISO 8601 timestamp as an aware datetime (UTC if it names no zone); None for anything else, a date included."""
    if not isinstance(value, str) or DATE.fullmatch(value):
        return None
    try:
        when = datetime.fromisoformat(value)
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def mask(obj: Any, volatile: frozenset = frozenset(VOLATILE), shifts: frozenset = frozenset(),
         clock: Optional[datetime] = None) -> Any:
    """`volatile` keys read `<time>`; `shifts` keys read as their offset from `clock` to the hour (`<clock -7d 00h>`),
    so a run a second later reads the same and a window that moved doesn't. A date with no time is kept as it is."""
    if isinstance(obj, dict):
        return {k: _masked(k, v, volatile, shifts, clock) for k, v in obj.items()}
    if isinstance(obj, list):
        return [mask(v, volatile, shifts, clock) for v in obj]
    return obj


def _masked(key: str, value: Any, volatile: frozenset, shifts: frozenset, clock: Optional[datetime]) -> Any:
    if key in volatile | shifts and isinstance(value, str) and DATE.fullmatch(value):
        return value
    if key in shifts:
        when = instant(value)
        if when is None or clock is None:
            return value
        hours = round((when - clock).total_seconds() / 3600)
        days, rest = divmod(abs(hours), 24)
        return f"<clock {'-' if hours < 0 else '+'}{days}d {rest:02d}h>"
    if key in volatile:
        return "<time>"
    return mask(value, volatile, shifts, clock)


def mask_evidence(evidence: Any, fake: Fake) -> Any:
    """`mask` with a fake's keys, offsets measured from the evidence's own clock stamp (the fake's CLOCK path)."""
    clock = evidence
    for key in fake.clock:
        clock = clock.get(key) if isinstance(clock, dict) else None
    return mask(evidence, fake.volatile, fake.shifts, instant(clock))


def evidence_files(out: Path, declared: str) -> List[Path]:
    """The declared output, or else every per-target file named after it (`<stem>_<target>.json`)."""
    path = out / declared
    if path.exists():
        return [path]
    return sorted(out.glob(f"{Path(declared).stem}_*{Path(declared).suffix}"))


def counters(tail: str) -> Tuple[str, Dict[str, str]]:
    """A run's exit (`EXIT 0`) and the counters after it, read from the end of its last line; none when it doesn't
    end in them."""
    found = COUNTERS.search(tail)
    if found is None:
        return tail, {}
    return tail[:found.start()], {k: v for k, v in found.groupdict().items() if v is not None}


def not_run(tail: str) -> Optional[str]:
    """Why a run doesn't count, or None."""
    if tail.startswith("REFUSED"):
        return "refused"
    if tail.startswith("CRASHED"):
        return "crashed"
    if tail.startswith("TIMED OUT"):
        return "timed out"
    if tail == ABSENT:
        return None
    if not tail.startswith("EXIT "):
        return "ended without an EXIT line"
    found = counters(tail)[1]
    if not found:
        return "ended without the fake's counters"
    if "NOT_REACHED" in found:
        return "no request reached the fake"
    if int(found.get("UNMODELED", 0)):
        return f"{found['UNMODELED']} request(s) the fake doesn't serve"
    return f"{found['FILES']} evidence files, and the check compares one" if "FILES" in found else None


def cost(base_tail: str, head_tail: str) -> Optional[str]:
    """The requests and waits that differ between two runs (`requests 4 -> 3, waited 0s -> 2s`), or None."""
    base, head = counters(base_tail)[1], counters(head_tail)[1]
    moved = [f"{word.lower()} {base[word]} -> {head[word]}" for word in ("REQUESTS", "WAITED")
             if word in base and word in head and base[word] != head[word]]
    return ", ".join(moved) or None


def dotenv_problem() -> Optional[str]:
    """Why a run could read the reviewer's `.env`, or None (python-dotenv reads PYTHON_DOTENV_DISABLED from 1.2.0)."""
    try:
        version = importlib.metadata.version("python-dotenv")
    except importlib.metadata.PackageNotFoundError:
        return None  # without python-dotenv, no fetcher reads .env
    if tuple(int(n) for n in re.findall(r"\d+", version)[:2]) >= (1, 2):
        return None
    return f"python-dotenv {version} ignores PYTHON_DOTENV_DISABLED, so a run could read your .env; install 1.2.0 or later"


def by_id(items: List[Any]) -> Optional[dict]:
    """A list's items keyed by `id`, when every item is an object with its own string or number id."""
    if not all(isinstance(item, dict) and isinstance(item.get("id"), (str, int)) for item in items):
        return None
    keyed = {item["id"]: item for item in items}
    return keyed if len(keyed) == len(items) else None


def diff(a: Any, b: Any, where: str = "") -> List[str]:
    """Every difference between two JSON values, one line each. A list whose length changed counts
    once; when every item has its own `id`, the ids removed and the ids added count once each (the
    first few named), and each change inside a kept item counts. Otherwise each differing element
    counts."""
    if type(a) is not type(b):
        return [f"{where or '/'}: {json.dumps(a)[:100]}  ->  {json.dumps(b)[:100]}"]
    if isinstance(a, dict):
        out: List[str] = []
        for k in sorted(set(a) | set(b)):
            if k not in a:
                out.append(f"{where}/{k}: added {json.dumps(b[k])[:100]}")
            elif k not in b:
                out.append(f"{where}/{k}: removed (was {json.dumps(a[k])[:60]})")
            else:
                out += diff(a[k], b[k], f"{where}/{k}")
        return out
    if isinstance(a, list) and len(a) != len(b):
        out = [f"{where}: {len(a)} items  ->  {len(b)} items"]
        old, new = by_id(a), by_id(b)
        if old is None or new is None:
            return out
        for word, ids in (("removed", [k for k in old if k not in new]), ("added", [k for k in new if k not in old])):
            if ids:
                named = ", ".join(json.dumps(k) for k in ids[:5]) + (", ..." if len(ids) > 5 else "")
                out.append(f"{where}: {len(ids)} {word} by id ({named})")
        return out + [d for k in old if k in new for d in diff(old[k], new[k], f"{where}[id={json.dumps(k)}]")]
    if isinstance(a, list):
        return [d for x, y in zip(a, b) for d in diff(x, y, where + "[]")]
    return [] if a == b else [f"{where}: {json.dumps(a)[:100]}  ->  {json.dumps(b)[:100]}"]


def checkout(ref: str, into: Path) -> Path:
    """`fetchers/` as it is at `ref`, extracted under `into`."""
    tar = subprocess.run(["git", "-C", str(REPO), "archive", "--format=tar", ref, "fetchers"],
                         check=True, capture_output=True).stdout
    with tarfile.open(fileobj=io.BytesIO(tar)) as archive:
        if hasattr(tarfile, "data_filter"):  # Python 3.11.4+ (and the 3.8-3.10 security backports)
            archive.extractall(into, filter="data")
        else:  # older Python: the archive is our own git tree, so no untrusted paths
            archive.extractall(into)
    return into


def run(tree: Path, fetcher: str, scenario: str) -> Tuple[str, Optional[Any], Optional[Any]]:
    fake = FAKES[fetcher.split("/")[0]]
    folder = tree / "fetchers" / fetcher
    if not (folder / "fetcher.yaml").exists():
        return ABSENT, None, None
    spec = yaml.safe_load((folder / "fetcher.yaml").read_text())
    with tempfile.TemporaryDirectory() as out:
        env = {"PATH": os.environ.get("PATH", ""), "HOME": out, "EVIDENCE_DIR": out,
               "FETCHER_STATUS_FILE": f"{out}/status.json", "LOG_LEVEL": "CRITICAL", "PYTHON_DOTENV_DISABLED": "1",
               **{k: os.environ[k] for k in fake.pass_env if k in os.environ}}
        argv = [sys.executable, "-I", str(fake.path), str(folder / spec["runtime"]["entry"]), scenario]
        with subprocess.Popen(argv, env=env, cwd=out, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                              start_new_session=True) as proc:
            try:
                stdout, stderr = proc.communicate(timeout=TIMEOUT)
            except BaseException as exc:  # a timeout, or a signal to the check (see exit_on_signals) the session doesn't get
                with contextlib.suppress(ProcessLookupError, PermissionError):  # the group may be gone already
                    os.killpg(proc.pid, signal.SIGKILL)  # the whole session: a process the fetcher started too
                proc.wait()
                if not isinstance(exc, subprocess.TimeoutExpired):
                    raise
                return f"TIMED OUT (over {TIMEOUT:g}s)", None, None
        crash = (stderr.strip().splitlines() or ["?"])[-1]
        tail = stdout.strip().splitlines()[-1] if stdout.strip() else f"CRASHED ({crash})"
        files = evidence_files(Path(out), spec["output"]["path"])
        if len(files) > 1:
            tail += f" FILES {len(files)}"
        evidence = mask_evidence(json.loads(files[0].read_text()), fake) if len(files) == 1 else None
        status_path = Path(out) / "status.json"
        status = json.loads(status_path.read_text()) if status_path.exists() else None
        return tail, evidence, status


def exit_on_signals() -> None:
    """SIGTERM and SIGHUP (a closed terminal) raise SystemExit, as Ctrl-C raises KeyboardInterrupt, so run() stops the
    run's session on the way out. One already ignored when the check starts (`nohup`) stays ignored, as Python leaves
    an ignored SIGINT."""
    for sig in (signal.SIGTERM, signal.SIGHUP):
        if signal.getsignal(sig) is not signal.SIG_IGN:
            signal.signal(sig, lambda signum, frame: sys.exit(128 + signum))


def main(argv: List[str]) -> int:
    problem = dotenv_problem()
    if problem:
        print(f"evidence_diff: {problem}", file=sys.stderr)
        return 2
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--base", required=True, help="git ref to compare the working tree against")
    parser.add_argument("--scenario", action="append", help="run only this scenario (repeatable); opt-in ones need it")
    parser.add_argument("fetchers", nargs="+", help="category/name, e.g. datadog/agent_hosts")
    args = parser.parse_args(argv)
    unsupported = [f for f in args.fetchers if f.split("/")[0] not in FAKES]
    if unsupported:
        parser.error(f"no fake for {unsupported}; fakes exist for {sorted(FAKES)}")
    for fetcher in args.fetchers:
        fake = FAKES[fetcher.split("/")[0]]
        unknown = sorted(set(args.scenario or []) - set(fake.known))
        if unknown:
            parser.error(f"{fetcher}: no scenario {unknown}; known: {fake.known}")
        opt_in = sorted(set(args.scenario or []) - set(fake.scenarios))
        missing = [v for v in fake.required_env if not os.environ.get(v)]
        if opt_in and missing:
            parser.error(f"{fetcher}: {opt_in} needs {' and '.join(missing)} set")
        if args.scenario and not fake.runs(fetcher, args.scenario):
            parser.error(f"{fetcher}: none of {args.scenario} applies to it")

    same = total = skipped = 0
    with tempfile.TemporaryDirectory() as tmp:
        base = checkout(args.base, Path(tmp))
        for fetcher in args.fetchers:
            for scenario in FAKES[fetcher.split("/")[0]].runs(fetcher, args.scenario):
                base_run, head_run = run(base, fetcher, scenario), run(REPO, fetcher, scenario)
                changes = compare(base_run, head_run)
                why = [f"{side} {reason}" for side, (tail, _, _) in (("base", base_run), ("head", head_run))
                       for reason in [not_run(tail)] if reason]
                if base_run[0] == head_run[0] == ABSENT:
                    why.append("no fetcher.yaml at either ref")
                total += 1
                skipped += bool(why)
                same += not changes and not why
                verdict = "same evidence, same exit" if not changes else f"{len(changes)} change(s)"
                verdict = f"NOT COUNTED ({'; '.join(why)})" if why else verdict
                print(f"## {fetcher} / {scenario}: {verdict}   [base {base_run[0]}; head {head_run[0]}]")
                for change in changes[:SHOWN]:
                    print("   ", change)
                if len(changes) > SHOWN:
                    print(f"    ... and {len(changes) - SHOWN} more")
                moved = cost(base_run[0], head_run[0])
                if moved:
                    print(f"    (info) {moved}; not compared")
    print(f"\n{same} of {total} runs unchanged (base {args.base}, head: the working tree)"
          + (f"; {skipped} not counted, and those fail the check" if skipped else ""))
    return 0 if same == total else 1


def compare(base: Tuple[str, Any, Any], head: Tuple[str, Any, Any]) -> List[str]:
    """What changed between two runs: the evidence, the exit code and the status file.
    Request counts, waits and UNMODELED are not compared (see `cost` and `not_run`)."""
    (t1, e1, s1), (t2, e2, s2) = base, head
    if ABSENT in (t1, t2):
        return [] if t1 == t2 else [f"fetcher: {t1}  ->  {t2}"]
    exit1, exit2 = counters(t1)[0], counters(t2)[0]
    return diff(e1, e2) + ([f"run: {exit1}  ->  {exit2}"] if exit1 != exit2 else []) \
        + ([f"status file: {s1}  ->  {s2}"] if s1 != s2 else [])


if __name__ == "__main__":
    exit_on_signals()
    sys.exit(main(sys.argv[1:]))

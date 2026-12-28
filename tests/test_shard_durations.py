"""--shard with --shard-durations (tests/conftest.py): the test job's shards on a pull request.

The test job splits its suite into shards of about equal run time, read from
tests/shard_durations.json. The 3.14 row on main records that file again with
--store-shard-durations. If the shards overlapped, a job would waste time; if
they missed a test, it would run nowhere and the job would still go green.

Each shard is collected in a subprocess, as CI runs it, over tests/test_ci_plan.py:
it is small and needs nothing outside the standard library.

Run: ``pytest tests/test_shard_durations.py``
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TARGET = "tests/test_ci_plan.py"


def _pytest(*args: str) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTEST_")}
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-p", "no:cacheprovider", *args],
        cwd=REPO_ROOT, env=env, capture_output=True, text=True, timeout=120,
    )


def _collect(*args: str) -> list:
    proc = _pytest("--collect-only", "-q", *args, TARGET)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    return [line for line in proc.stdout.splitlines() if "::" in line]


def _shards(durations: Path) -> list:
    return [_collect("--shard", f"{i}/3", "--shard-durations", str(durations)) for i in (1, 2, 3)]


def test_the_shards_run_every_test_once_and_follow_the_recorded_times(tmp_path):
    everything = _collect()
    slow = everything[len(everything) // 2]
    durations = tmp_path / "durations.json"
    durations.write_text(json.dumps({"modules": {TARGET: 0.5}, "tests": {slow: 100.0}}))

    shards = _shards(durations)

    assert sorted(t for shard in shards for t in shard) == sorted(everything)
    # The slow test outweighs all the others together, so it has a shard to itself.
    assert shards[0] == [slow]
    assert abs(len(shards[1]) - len(shards[2])) <= 1


def test_a_file_that_knows_none_of_the_tests_splits_them_by_count(tmp_path):
    durations = tmp_path / "durations.json"
    durations.write_text(json.dumps({"modules": {"tests/test_gone.py": 9.0}, "tests": {}}))

    sizes = [len(shard) for shard in _shards(durations)]

    assert max(sizes) - min(sizes) <= 1


def test_a_run_records_each_module_and_each_slow_test(tmp_path):
    durations = tmp_path / "durations.json"
    # Under xdist, as on main: only the controller sees every worker's reports.
    proc = _pytest("-q", "-n", "2", "--store-shard-durations", str(durations), TARGET)
    assert proc.returncode == 0, proc.stdout + proc.stderr

    recorded = json.loads(durations.read_text())

    assert set(recorded) == {"modules", "tests"}
    assert set(recorded["modules"]) | {t.split("::")[0] for t in recorded["tests"]} == {TARGET}
    assert all(seconds >= 1.0 for seconds in recorded["tests"].values())


def _merge_tool():
    import importlib.util

    spec = importlib.util.spec_from_file_location("merge_shard_durations", REPO_ROOT / "tools" / "merge_shard_durations.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_shards_of_main_merge_into_one_file():
    """Main records the deployed Python in two shards; a module split over both adds up."""
    first = {"modules": {"tests/test_a.py": 1.25, "tests/test_b.py": 2.0}, "tests": {"tests/test_a.py::slow": 3.0}}
    second = {"modules": {"tests/test_a.py": 0.75, "tests/test_c.py": 4.0}, "tests": {"tests/test_c.py::slow": 1.5}}

    merged = _merge_tool().merge([first, second])

    assert merged == {
        "modules": {"tests/test_a.py": 2.0, "tests/test_b.py": 2.0, "tests/test_c.py": 4.0},
        "tests": {"tests/test_a.py::slow": 3.0, "tests/test_c.py::slow": 1.5},
    }
    # The merged file is what --shard-durations reads.
    assert list(merged) == ["modules", "tests"]

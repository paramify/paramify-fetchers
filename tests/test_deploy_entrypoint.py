"""deploy/entrypoint.sh: loading secrets into the environment, and the cron snapshot.

The script runs from a copy whose /app and /tmp/container-env paths point into a
temp dir. Stubs first on PATH stand in for `aws`, `crontab` and `cron`, so no
AWS call is made and no crontab is touched.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "deploy" / "entrypoint.sh"
CRONTAB = REPO_ROOT / "deploy" / "crontab"

MULTI_LINE = "-----BEGIN TEST BLOCK-----\nfirstbodyline\nsecond body line\n-----END TEST BLOCK-----\n"

pytestmark = pytest.mark.skipif(shutil.which("jq") is None, reason="needs jq")


class Harness:
    def __init__(self, tmp_path: Path):
        self.app = tmp_path / "app"
        (self.app / "deploy").mkdir(parents=True)
        shutil.copy(CRONTAB, self.app / "deploy" / "crontab")
        self.secrets = tmp_path / "secrets"
        self.secrets.mkdir()
        self.tmp = tmp_path / "tmp"
        self.tmp.mkdir()
        self.snapshot = self.tmp / "container-env.sh"
        self.marker = tmp_path / "marker"

        self.script = tmp_path / "entrypoint.sh"
        text = SCRIPT.read_text()
        assert "/tmp/container-env" in text
        text = text.replace("/tmp/container-env", str(self.tmp / "container-env"))
        self.script.write_text(re.sub(r"/app\b", str(self.app), text))

        bindir = tmp_path / "bin"
        bindir.mkdir()
        stubs = {
            # aws secretsmanager get-secret-value --secret-id <id> ...
            "aws": f'cat "{self.secrets}/$4"',
            "crontab": "exit 0",
            "cron": "exit 0",
        }
        for name, body in stubs.items():
            (bindir / name).write_text(f"#!/bin/sh\n{body}\n")
            (bindir / name).chmod(0o755)
        self.env = {"PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}", "HOME": str(tmp_path)}

    def secret(self, name: str, value) -> None:
        (self.secrets / name).write_text(value if isinstance(value, str) else json.dumps(value))

    def run(self, *command: str, **env: str):
        return subprocess.run(["bash", str(self.script), *command],
                              env={**self.env, **env}, capture_output=True, text=True)

    def load(self, *values):
        """Run a command with these secrets loaded; return the process and its environment."""
        for i, value in enumerate(values):
            self.secret(f"s{i}", value)
        p = self.run(*PRINT_ENV, PARAMIFY_SECRETS_ID=", ".join(f"s{i}" for i in range(len(values))))
        out = p.stdout.rpartition("ENV:")[2]
        return p, json.loads(out) if p.returncode == 0 else {}

    def cron_job(self):
        """Run a job the way cron does: bare environment, bash, BASH_ENV naming the snapshot."""
        # The job starts a second bash, as run-and-upload.sh does.
        job = f"exec bash -c 'exec \"{sys.executable}\" \"{self.app}/print_env.py\"'"
        (self.app / "print_env.py").write_text(PRINT_ENV[-1])
        return subprocess.run(["/bin/bash", "-c", job], capture_output=True, text=True,
                              env={"PATH": "/usr/bin:/bin", "BASH_ENV": str(self.snapshot)})


PRINT_ENV = (sys.executable, "-c", "import json, os; print('ENV:' + json.dumps(dict(os.environ)))")


@pytest.fixture
def harness(tmp_path):
    return Harness(tmp_path)


# --- secrets ------------------------------------------------------------------

def test_values_reach_the_command_unchanged(harness):
    values = {
        "PLAIN": "value",
        "EMPTY": "",
        "QUOTES": """it's "quoted" `x` $(x) $HOME \\ end""",
        "SPACES": "  two  words  ",
        "BLOCK": MULTI_LINE,
        "UNICODE": "h\u00e9llo \u2603",
        "_lower9": "ok",
    }
    p, env = harness.load(values)
    assert p.returncode == 0, p.stderr
    assert {k: env.get(k) for k in values} == values
    assert p.stderr == ""


def test_numbers_booleans_and_null_become_their_json_text(harness):
    p, env = harness.load('{"N": 42, "F": 1.5, "T": true, "NO": false, "NIL": null}')
    assert p.returncode == 0, p.stderr
    assert [env[k] for k in ("N", "F", "T", "NO", "NIL")] == ["42", "1.5", "true", "false", "null"]


def test_a_later_secret_overrides_an_earlier_one(harness):
    p, env = harness.load({"A": "1", "B": "1"}, {}, {"B": "2"})
    assert p.returncode == 0, p.stderr
    assert (env["A"], env["B"]) == ("1", "2")


def test_a_key_is_never_run(harness):
    p, _ = harness.load({f"X=1; touch {harness.marker}; Y": "hidden-value"})
    assert not harness.marker.exists()
    assert p.returncode == 1
    assert "hidden-value" not in p.stdout + p.stderr


@pytest.mark.parametrize("name", ["OPTIND", "HISTCMD", "RANDOM"])
def test_a_value_is_never_run_as_arithmetic(harness, name):
    p, _ = harness.load({name: f"PATH[$(touch {harness.marker})]"})
    assert not harness.marker.exists()
    assert p.returncode == 1


@pytest.mark.parametrize("name", ["api-key", "api.key", "1KEY", "", "A B", "K\u00c9Y", "KEY\n", "A\nB"])
def test_an_invalid_name_is_refused_without_its_value(harness, name):
    p, _ = harness.load({"GOOD": "good-value", name: "hidden-value"})
    assert p.returncode == 1
    assert "not a valid variable name" in p.stderr
    assert "s0" in p.stderr
    assert "value" not in (p.stdout + p.stderr).replace("not a valid variable name", "")


def test_a_refused_name_is_shown_up_to_an_equals_sign(harness):
    p, _ = harness.load({"TOKEN=hidden-value": ""})
    assert p.returncode == 1
    assert "TOKEN" in p.stderr
    assert "hidden-value" not in p.stdout + p.stderr


@pytest.mark.parametrize("name", [
    "PATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "BASH_ENV", "ENV", "IFS", "SHELLOPTS",
    "PYTHONPATH", "PYTHONHOME", "UID",
])
def test_a_name_that_changes_how_programs_load_is_refused(harness, name):
    p, _ = harness.load({name: "hidden-value"})
    assert p.returncode == 1
    assert f"'s0' sets {name}," in p.stderr
    assert "hidden-value" not in p.stdout + p.stderr


@pytest.mark.parametrize("name", ["PYTHONUNBUFFERED", "GIT_CLONE_TOKEN", "ENVIRONMENT", "AWS_PROFILE", "PATHWAY", "MY_PATH"])
def test_similar_names_still_load(harness, name):
    p, env = harness.load({name: "1"})
    assert p.returncode == 0, p.stderr
    assert env[name] == "1"


@pytest.mark.parametrize("value", [
    '"hidden-value"', '["hidden-value"]', '{"A": {"B": "hidden-value"}}', '{"A": ["hidden-value"]}', "hidden-value",
])
def test_a_secret_that_is_not_a_flat_object_is_refused_without_its_value(harness, value):
    p, _ = harness.load(value)
    assert p.returncode == 1
    assert "must be a flat JSON object" in p.stderr
    assert "hidden-value" not in p.stdout + p.stderr


# --- cron snapshot --------------------------------------------------------------

def test_a_cron_job_gets_every_value_back(harness):
    values = {
        "QUOTES": """it's "quoted" `x` $(x) $HOME \\ end""",
        "INJECT": f"'; touch {harness.marker}; '",
        "BLOCK": MULTI_LINE,
        "TABS": "a\tb",
        "EMPTY": "",
    }
    harness.secret("s", {"FROM_SECRET": MULTI_LINE})
    p = harness.run("scheduler", PARAMIFY_SECRETS_ID="s", **values)
    assert p.returncode == 0, p.stderr
    job = harness.cron_job()
    assert job.returncode == 0, job.stderr
    assert job.stderr == ""
    env = json.loads(job.stdout.removeprefix("ENV:"))
    assert {k: env.get(k) for k in values} == values
    assert env["FROM_SECRET"] == MULTI_LINE
    assert not harness.marker.exists()
    assert "bodyline" not in p.stdout + p.stderr


def test_the_snapshot_is_private_and_replaces_an_older_one(harness, tmp_path):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.write_text("old")
    elsewhere.chmod(0o644)
    harness.snapshot.symlink_to(elsewhere)
    p = harness.run("scheduler", TOKEN="abc")
    assert p.returncode == 0, p.stderr
    assert elsewhere.read_text() == "old"
    assert not harness.snapshot.is_symlink()
    assert stat.S_IMODE(harness.snapshot.stat().st_mode) == 0o600
    assert [f.name for f in harness.tmp.iterdir()] == [harness.snapshot.name]


def test_the_crontab_reads_the_file_the_entrypoint_writes():
    path = re.search(r"^BASH_ENV=(\S+)$", CRONTAB.read_text(), re.M).group(1)
    assert re.search(rf"^\s*mv .*{re.escape(path)}$", SCRIPT.read_text(), re.M)

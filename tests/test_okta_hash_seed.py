"""The Okta fetchers write the same evidence whatever Python's hash seed, so no set order reaches the output."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
import yaml

TOOLS = Path(__file__).resolve().parent.parent / "tools"
_spec = importlib.util.spec_from_file_location("evidence_diff", TOOLS / "evidence_diff.py")
evidence_diff = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(evidence_diff)
OKTA = evidence_diff.FAKES["okta"]
SEEDS = (1, 5)
# -s -P is the golden check's -I without its -E, which would ignore PYTHONHASHSEED
FLAGS = ["-s", "-P"]
# Runs the fake as the golden check does, with extra System Log events: argv is fake, fetcher, scenario, events
DRIVER = """
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("okta_fake", sys.argv[1])
fake = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fake)
fake.EVENTS += [fake.event(11 + i, kind, fake.actor(who)) for i, (kind, who) in enumerate(json.loads(sys.argv[4]))]
sys.exit(fake.main(sys.argv[2], sys.argv[3]))
"""
# Several admins found by each System Log check: admin actions, strict admin activity (one user for two event types)
# and resource creators.
LOGGED_ADMINS = [("user.admin.privilege.grant", f"00u0004{n}") for n in range(1, 6)] + [
    ("user.admin.role.unassign", "00u00051"), ("user.admin.role.unassign", "00u00052"),
    ("system.config.update", "00u00052"), ("system.config.update", "00u00053")] + [
    ("group.lifecycle.create", f"00u0006{n}") for n in range(1, 6)]


def with_seed(seed: int, out: str) -> dict:
    return {"PATH": os.environ.get("PATH", ""), "HOME": out, "PYTHONHASHSEED": str(seed)}


def evidence(fetcher: str, scenario: str, seed: int, events: list) -> dict:
    """The fetcher's evidence from the Okta fake, run under this hash seed, with the golden check's masking."""
    folder = evidence_diff.REPO / "fetchers" / fetcher
    spec = yaml.safe_load((folder / "fetcher.yaml").read_text())
    with tempfile.TemporaryDirectory() as out:
        env = {**with_seed(seed, out), "EVIDENCE_DIR": out, "FETCHER_STATUS_FILE": f"{out}/status.json",
               "LOG_LEVEL": "CRITICAL", "PYTHON_DOTENV_DISABLED": "1"}
        argv = [str(OKTA.path), str(folder / spec["runtime"]["entry"]), scenario, json.dumps(events)]
        proc = subprocess.run([sys.executable, *FLAGS, "-c", DRIVER, *argv], env=env, cwd=out, capture_output=True,
                              text=True, timeout=120)
        files = evidence_diff.evidence_files(Path(out), spec["output"]["path"])
        assert len(files) == 1, proc.stdout[-500:] + proc.stderr[-2000:]
        return evidence_diff.mask(json.loads(files[0].read_text()), OKTA.volatile)


def set_order(seed: int) -> str:
    with tempfile.TemporaryDirectory() as out:
        return subprocess.run([sys.executable, *FLAGS, "-c", "print(list(set('abcdefgh')))"], env=with_seed(seed, out),
                              capture_output=True, text=True, check=True).stdout


def test_each_seed_fixes_the_set_order_and_the_two_seeds_differ():
    assert set_order(SEEDS[0]) == set_order(SEEDS[0]) != set_order(SEEDS[1])


@pytest.mark.parametrize("fetcher, events", [("okta/phishing_resistant_mfa", []),
                                             ("okta/least_privilege", LOGGED_ADMINS)])
def test_two_hash_seeds_write_the_same_evidence(fetcher, events):
    assert evidence(fetcher, "happy", SEEDS[0], events) == evidence(fetcher, "happy", SEEDS[1], events)

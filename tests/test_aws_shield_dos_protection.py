"""aws_shield_dos_protection records the Shield Advanced attack history.

The fake `aws` below answers the way Shield does. Each test runs the real
fetcher against it and reads the evidence it writes.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER = REPO_ROOT / "fetchers" / "aws" / "shield_dos_protection" / "fetcher.sh"

pytestmark = [pytest.mark.shell_only, pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq"
)]

# state: subscription ("ACTIVE", "INACTIVE", "none" for SubscriptionRequiredException,
# "denied"), protections, attack_pages (a list of pages), attacks_denied, and
# attacks_denied_from_page (refuse list-attacks from that page index on).
# Each call is appended to the file in FAKE_AWS_CALLS.
FAKE_AWS = r"""#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
op = " ".join(args[:2])
state = json.load(open(os.environ["FAKE_AWS_STATE"]))
with open(os.environ["FAKE_AWS_CALLS"], "a") as f:
    f.write(json.dumps(args) + "\n")
def deny(name):
    sys.stderr.write("An error occurred (AccessDeniedException) when calling the " + name +
                     " operation: User is not authorized to perform: shield:" + name + "\n")
    sys.exit(254)
if op == "sts get-caller-identity":
    print(json.dumps({"Account": "111111111111", "Arn": "arn:aws:iam::111111111111:role/example-reader"}))
    sys.exit(0)
if op == "shield get-subscription-state":
    sub = state["subscription"]
    if sub == "none":
        sys.stderr.write("An error occurred (SubscriptionRequiredException) when calling the "
                         "GetSubscriptionState operation: no subscription\n")
        sys.exit(254)
    if sub == "denied":
        deny("GetSubscriptionState")
    print(sub)
    sys.exit(0)
if op == "shield list-protections":
    print(json.dumps(state.get("protections", [])))
    sys.exit(0)
if op == "shield list-attacks":
    if state.get("attacks_denied"):
        deny("ListAttacks")
    pages = state.get("attack_pages", [[]])
    i = 0
    if "--starting-token" in args:
        i = int(args[args.index("--starting-token") + 1].split("-")[1])
    if "attacks_denied_from_page" in state and i >= state["attacks_denied_from_page"]:
        deny("ListAttacks")
    out = {"AttackSummaries": pages[i]}
    if i + 1 < len(pages):
        out["NextToken"] = "page-%d" % (i + 1)
    print(json.dumps(out))
    sys.exit(0)
sys.stderr.write("fake aws: no response for " + op + "\n")
sys.exit(254)
"""

PROTECTION = {
    "Id": "example-protection-1",
    "Name": "example-alb",
    "ResourceArn": "arn:aws:elasticloadbalancing:us-east-1:111111111111:loadbalancer/app/example/1",
    "ProtectionArn": "arn:aws:shield::111111111111:protection/example-protection-1",
}


def _attack(n: int, ended: bool = True) -> dict:
    a = {
        "AttackId": f"example-attack-{n}",
        "ResourceArn": PROTECTION["ResourceArn"],
        "StartTime": "2026-11-01T10:00:00+00:00",
        "AttackVectors": [{"VectorType": "SYN_FLOOD"}, {"VectorType": "UDP_TRAFFIC"}],
    }
    if ended:
        a["EndTime"] = "2026-11-01T10:30:00+00:00"
    return a


def run(tmp_path: Path, state: dict, extra_env: dict | None = None):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    exe = bin_dir / "aws"
    exe.write_text(FAKE_AWS)
    exe.chmod(0o755)
    state_file = tmp_path / "state.json"
    state_file.write_text(json.dumps(state))
    calls = tmp_path / "calls.jsonl"
    calls.write_text("")
    evidence = tmp_path / "evidence"
    env = {k: v for k, v in os.environ.items() if not k.startswith(("AWS_", "SHIELD_"))} | {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "FAKE_AWS_STATE": str(state_file),
        "FAKE_AWS_CALLS": str(calls),
        "EVIDENCE_DIR": str(evidence),
        "FETCHER_STATUS_FILE": str(tmp_path / "status.json"),
    } | (extra_env or {})
    # cwd is tmp_path so the fetcher's `[ -f .env ]` never sources the repo's.
    r = subprocess.run(["bash", str(FETCHER)], cwd=tmp_path, env=env, capture_output=True, text=True)
    outs = list(evidence.glob("*.json")) if evidence.exists() else []
    doc = json.loads(outs[0].read_text()) if outs else None
    call_list = [json.loads(line) for line in calls.read_text().splitlines()]
    status_file = tmp_path / "status.json"
    r.status = json.loads(status_file.read_text()) if status_file.exists() else {}
    return r, doc, call_list


def test_active_subscription_reads_attack_history(tmp_path):
    r, doc, calls = run(tmp_path, {
        "subscription": "ACTIVE",
        "protections": [PROTECTION],
        "attack_pages": [[_attack(1), _attack(2, ended=False)]],
    })
    assert r.returncode == 0, r.stderr
    res = doc["results"]
    # Old fields are unchanged.
    assert res["subscription_state"] == "ACTIVE"
    assert res["subscription_active"] is True
    assert res["protections"] == [{
        "id": "example-protection-1",
        "name": "example-alb",
        "resource_arn": PROTECTION["ResourceArn"],
        "protection_arn": PROTECTION["ProtectionArn"],
    }]
    hist = res["attack_history"]
    assert hist["status"] == "ok"
    assert hist["lookback_days"] == 365
    assert hist["window_start"].endswith("Z") and hist["window_end"].endswith("Z")
    assert hist["attack_count"] == 2
    assert hist["ongoing_attack_count"] == 1
    assert hist["attacks"][0] == {
        "attack_id": "example-attack-1",
        "resource_arn": PROTECTION["ResourceArn"],
        "start_time": "2026-11-01T10:00:00+00:00",
        "end_time": "2026-11-01T10:30:00+00:00",
        "attack_vectors": ["SYN_FLOOD", "UDP_TRAFFIC"],
    }
    assert hist["attacks"][1]["end_time"] is None
    (la,) = [c for c in calls if c[:2] == ["shield", "list-attacks"]]
    start = la[la.index("--start-time") + 1]
    lo, hi = (int(p.split("=")[1]) for p in start.split(","))
    assert hi - lo == 365 * 86400


def test_every_page_is_read(tmp_path):
    r, doc, calls = run(tmp_path, {
        "subscription": "ACTIVE",
        "attack_pages": [[_attack(1)], [_attack(2)], [_attack(3)]],
    })
    assert r.returncode == 0, r.stderr
    hist = doc["results"]["attack_history"]
    assert [a["attack_id"] for a in hist["attacks"]] == [
        "example-attack-1", "example-attack-2", "example-attack-3"]
    assert hist["attack_count"] == 3
    assert len([c for c in calls if c[:2] == ["shield", "list-attacks"]]) == 3


def test_no_attacks_is_an_empty_list(tmp_path):
    r, doc, _ = run(tmp_path, {"subscription": "ACTIVE", "attack_pages": [[]]})
    assert r.returncode == 0, r.stderr
    hist = doc["results"]["attack_history"]
    assert hist["status"] == "ok"
    assert hist["attacks"] == []
    assert hist["attack_count"] == 0
    assert hist["ongoing_attack_count"] == 0


@pytest.mark.parametrize("subscription", ["none", "INACTIVE"])
def test_not_subscribed_is_not_a_failure(tmp_path, subscription):
    r, doc, calls = run(tmp_path, {"subscription": subscription})
    assert r.returncode == 0, r.stderr
    res = doc["results"]
    assert res["subscription_state"] == "INACTIVE"
    assert res["subscription_active"] is False
    assert res["protections"] == []
    hist = res["attack_history"]
    assert hist["status"] == "not_subscribed"
    assert hist["attacks"] is None
    assert hist["attack_count"] is None
    assert hist["ongoing_attack_count"] is None
    assert not [c for c in calls if c[:2] == ["shield", "list-attacks"]]


def test_list_attacks_denied_keeps_old_evidence_and_fails(tmp_path):
    r, doc, _ = run(tmp_path, {
        "subscription": "ACTIVE",
        "protections": [PROTECTION],
        "attacks_denied": True,
    })
    assert r.returncode == 1
    assert "list-attacks" in r.status["error"]
    assert r.status["code"] == "not_authorized"
    res = doc["results"]
    assert res["subscription_active"] is True
    assert len(res["protections"]) == 1
    hist = res["attack_history"]
    assert hist["status"] == "failed"
    assert hist["attacks"] is None
    assert hist["attack_count"] is None
    assert hist["ongoing_attack_count"] is None


def test_subscription_state_denied_leaves_history_not_read(tmp_path):
    r, doc, calls = run(tmp_path, {"subscription": "denied"})
    assert r.returncode == 1
    hist = doc["results"]["attack_history"]
    assert hist["status"] == "not_read"
    assert hist["attacks"] is None
    assert not [c for c in calls if c[:2] == ["shield", "list-attacks"]]


def test_lookback_setting_sets_the_window(tmp_path):
    r, doc, calls = run(tmp_path, {"subscription": "ACTIVE"}, {"SHIELD_ATTACK_LOOKBACK_DAYS": "30"})
    assert r.returncode == 0, r.stderr
    assert doc["results"]["attack_history"]["lookback_days"] == 30
    (la,) = [c for c in calls if c[:2] == ["shield", "list-attacks"]]
    start = la[la.index("--start-time") + 1]
    lo, hi = (int(p.split("=")[1]) for p in start.split(","))
    assert hi - lo == 30 * 86400


@pytest.mark.parametrize("value", ["0", "3651", "abc", "-5", "00000", "12345678901234567890"])
def test_bad_lookback_is_bad_config(tmp_path, value):
    r, doc, calls = run(tmp_path, {"subscription": "ACTIVE"}, {"SHIELD_ATTACK_LOOKBACK_DAYS": value})
    assert r.returncode == 1
    assert r.status["code"] == "bad_config"
    assert "SHIELD_ATTACK_LOOKBACK_DAYS" in r.status["error"]
    assert not [c for c in calls if c[0] == "shield"]


@pytest.mark.parametrize("value,days", [("08", 8), ("0365", 365), ("030", 30)])
def test_leading_zero_lookback_is_read_as_decimal(tmp_path, value, days):
    # Bash reads a leading zero as octal: "08" used to stop the run with an empty
    # evidence file, and "0365" gave a 245-day window labelled 365.
    r, doc, calls = run(tmp_path, {"subscription": "ACTIVE"}, {"SHIELD_ATTACK_LOOKBACK_DAYS": value})
    assert r.returncode == 0, r.stderr
    assert doc["results"]["attack_history"]["lookback_days"] == days
    (la,) = [c for c in calls if c[:2] == ["shield", "list-attacks"]]
    lo, hi = (int(p.split("=")[1]) for p in la[la.index("--start-time") + 1].split(","))
    assert hi - lo == days * 86400


def test_refused_later_page_fails_the_whole_history(tmp_path):
    r, doc, calls = run(tmp_path, {
        "subscription": "ACTIVE",
        "protections": [PROTECTION],
        "attack_pages": [[_attack(1)], [_attack(2)], [_attack(3)]],
        "attacks_denied_from_page": 1,
    })
    assert r.returncode == 1
    assert r.status["code"] == "not_authorized"
    assert len([c for c in calls if c[:2] == ["shield", "list-attacks"]]) == 2
    hist = doc["results"]["attack_history"]
    assert hist["status"] == "failed"
    assert hist["attacks"] is None
    assert hist["attack_count"] is None
    assert len(doc["results"]["protections"]) == 1


def test_answer_that_cannot_be_rendered_fails_the_history(tmp_path):
    r, doc, _ = run(tmp_path, {
        "subscription": "ACTIVE",
        "protections": [PROTECTION],
        "attack_pages": [[_attack(1), "not-an-object"]],
    })
    assert r.returncode == 1
    assert "could not be rendered" in r.status["error"]
    res = doc["results"]
    assert res["subscription_active"] is True
    assert len(res["protections"]) == 1
    hist = res["attack_history"]
    assert hist["status"] == "failed"
    assert hist["attacks"] is None
    assert hist["attack_count"] is None

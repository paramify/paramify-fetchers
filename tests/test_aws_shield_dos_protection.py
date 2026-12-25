"""aws_shield_dos_protection records the Shield Advanced attack history.

The fake AWS below answers the way Shield does. Each test runs the real
fetcher against it and reads the evidence it writes.
"""
from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("boto3")

from tests import aws_parity  # noqa: E402
from tests.aws_fake import FakeAws, on  # noqa: E402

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


@pytest.fixture
def sent(monkeypatch):
    """Every request sent, each page of a list too: [operation, parameters]."""
    requests: list = []
    answer = FakeAws.answer

    def spy(fake, client, name, params):
        requests.append([name, dict(params)])
        return answer(fake, client, name, params)

    monkeypatch.setattr(FakeAws, "answer", spy)
    return requests


def rules(state: dict) -> list[dict]:
    """state: subscription ("ACTIVE", "INACTIVE", "none" for SubscriptionRequiredException,
    "denied"), protections, attack_pages, attacks_denied, and attacks_denied_from_page
    (refuse list-attacks from that page index on)."""
    errors = {"none": "SubscriptionRequiredException", "denied": "AccessDeniedException"}
    subscription = state["subscription"]
    pages = [{"AttackSummaries": page} for page in state.get("attack_pages", [[]])]
    denied_from = 0 if state.get("attacks_denied") else state.get("attacks_denied_from_page")
    return [
        on("shield", "get_subscription_state", {"SubscriptionState": subscription}, error=errors.get(subscription, "")),
        on("shield", "list_protections", {"Protections": state.get("protections", [])}),
        on("shield", "list_attacks", *pages, error="" if denied_from is None else "AccessDeniedException",
           on_page=denied_from or 0),
    ]


def run(tmp_path: Path, state: dict, extra_env: dict | None = None):
    r = aws_parity.run_python("shield_dos_protection", aws_parity.case(*rules(state), env=extra_env), tmp_path)
    docs = list(r["files"].values())
    return r, docs[0] if docs else None, r["requests"]


def window(calls: list) -> int:
    """The seconds between the start and the end of the one list-attacks request."""
    (la,) = [c for c in calls if c[:2] == ["shield", "list_attacks"]]
    start = la[3]["StartTime"]
    return int(start["ToExclusive"]) - int(start["FromInclusive"])


def test_active_subscription_reads_attack_history(tmp_path):
    r, doc, calls = run(tmp_path, {
        "subscription": "ACTIVE",
        "protections": [PROTECTION],
        "attack_pages": [[_attack(1), _attack(2, ended=False)]],
    })
    assert r["exit"] == 0, r["stderr"]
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
    assert window(calls) == 365 * 86400


def test_every_page_is_read(tmp_path, sent):
    r, doc, calls = run(tmp_path, {
        "subscription": "ACTIVE",
        "attack_pages": [[_attack(1)], [_attack(2)], [_attack(3)]],
    })
    assert r["exit"] == 0, r["stderr"]
    hist = doc["results"]["attack_history"]
    assert [a["attack_id"] for a in hist["attacks"]] == [
        "example-attack-1", "example-attack-2", "example-attack-3"]
    assert hist["attack_count"] == 3
    assert [name for name, _ in sent].count("ListAttacks") == 3


def test_no_attacks_is_an_empty_list(tmp_path):
    r, doc, _ = run(tmp_path, {"subscription": "ACTIVE", "attack_pages": [[]]})
    assert r["exit"] == 0, r["stderr"]
    hist = doc["results"]["attack_history"]
    assert hist["status"] == "ok"
    assert hist["attacks"] == []
    assert hist["attack_count"] == 0
    assert hist["ongoing_attack_count"] == 0


@pytest.mark.parametrize("subscription", ["none", "INACTIVE"])
def test_not_subscribed_is_not_a_failure(tmp_path, subscription):
    r, doc, calls = run(tmp_path, {"subscription": subscription})
    assert r["exit"] == 0, r["stderr"]
    res = doc["results"]
    assert res["subscription_state"] == "INACTIVE"
    assert res["subscription_active"] is False
    assert res["protections"] == []
    hist = res["attack_history"]
    assert hist["status"] == "not_subscribed"
    assert hist["attacks"] is None
    assert hist["attack_count"] is None
    assert hist["ongoing_attack_count"] is None
    assert not [c for c in calls if c[:2] == ["shield", "list_attacks"]]


def test_list_attacks_denied_keeps_old_evidence_and_fails(tmp_path):
    r, doc, _ = run(tmp_path, {
        "subscription": "ACTIVE",
        "protections": [PROTECTION],
        "attacks_denied": True,
    })
    assert r["exit"] == 1
    assert "list-attacks" in r["failure"]["error"]
    assert r["failure"]["code"] == "not_authorized"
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
    assert r["exit"] == 1
    hist = doc["results"]["attack_history"]
    assert hist["status"] == "not_read"
    assert hist["attacks"] is None
    assert not [c for c in calls if c[:2] == ["shield", "list_attacks"]]


def test_lookback_setting_sets_the_window(tmp_path):
    r, doc, calls = run(tmp_path, {"subscription": "ACTIVE"}, {"SHIELD_ATTACK_LOOKBACK_DAYS": "30"})
    assert r["exit"] == 0, r["stderr"]
    assert doc["results"]["attack_history"]["lookback_days"] == 30
    assert window(calls) == 30 * 86400


@pytest.mark.parametrize("value", ["0", "3651", "abc", "-5", "00000", "12345678901234567890"])
def test_bad_lookback_is_bad_config(tmp_path, value):
    r, doc, calls = run(tmp_path, {"subscription": "ACTIVE"}, {"SHIELD_ATTACK_LOOKBACK_DAYS": value})
    assert r["exit"] == 1
    assert r["failure"]["code"] == "bad_config"
    assert "SHIELD_ATTACK_LOOKBACK_DAYS" in r["failure"]["error"]
    assert not [c for c in calls if c[0] == "shield"]


@pytest.mark.parametrize("value,days", [("08", 8), ("0365", 365), ("030", 30)])
def test_leading_zero_lookback_is_read_as_decimal(tmp_path, value, days):
    # Bash reads a leading zero as octal: "08" used to stop the run with an empty
    # evidence file, and "0365" gave a 245-day window labelled 365.
    r, doc, calls = run(tmp_path, {"subscription": "ACTIVE"}, {"SHIELD_ATTACK_LOOKBACK_DAYS": value})
    assert r["exit"] == 0, r["stderr"]
    assert doc["results"]["attack_history"]["lookback_days"] == days
    assert window(calls) == days * 86400


def test_refused_later_page_fails_the_whole_history(tmp_path, sent):
    r, doc, calls = run(tmp_path, {
        "subscription": "ACTIVE",
        "protections": [PROTECTION],
        "attack_pages": [[_attack(1)], [_attack(2)], [_attack(3)]],
        "attacks_denied_from_page": 1,
    })
    assert r["exit"] == 1
    assert r["failure"]["code"] == "not_authorized"
    assert [name for name, _ in sent].count("ListAttacks") == 2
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
    assert r["exit"] == 1
    assert "list-attacks failed" in r["failure"]["error"]
    res = doc["results"]
    assert res["subscription_active"] is True
    assert len(res["protections"]) == 1
    hist = res["attack_history"]
    assert hist["status"] == "failed"
    assert hist["attacks"] is None
    assert hist["attack_count"] is None

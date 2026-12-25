#!/usr/bin/env python3
"""AWS Shield Advanced DoS protection.

The Shield Advanced subscription state, the protected resources and the attacks
that started in a look-back window. No active subscription is valid evidence
that Shield Advanced is not enabled, not a failure.

attack_history.status is "ok" (read), "not_subscribed" (Shield Advanced is not
active, so there is no history to read), "not_read" (the subscription state could
not be read, so the attacks were not asked for) or "failed". The attacks and the
counts are null unless the status is "ok".

Output: $EVIDENCE_DIR/aws_shield_dos_protection_<target>.json
Optional env: SHIELD_ATTACK_LOOKBACK_DAYS (1 to 3650, default 365)
Optional env (else the ambient identity; the region defaults to us-east-1): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import os
import re
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any, Dict

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def lookback_days() -> int:
    """The window, as a base-10 whole number: 08 is 8. A bad value stops the run
    before anything is collected."""
    text = os.environ.get("SHIELD_ATTACK_LOOKBACK_DAYS") or "365"
    if not re.fullmatch("[0-9]+", text):
        raise aws.Stop(f"SHIELD_ATTACK_LOOKBACK_DAYS must be a whole number, got '{text}'")
    if len(text) > 4:
        raise aws.Stop(f"SHIELD_ATTACK_LOOKBACK_DAYS must be 1 to 3650, got '{text}'")
    if not 1 <= int(text) <= 3650:
        raise aws.Stop(f"SHIELD_ATTACK_LOOKBACK_DAYS must be 1 to 3650, got '{int(text)}'")
    return int(text)


def attack_record(attack: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "attack_id": attack.get("AttackId"),
        "resource_arn": attack.get("ResourceArn"),
        "start_time": attack.get("StartTime"),
        # An attack with no end time is still ongoing.
        "end_time": attack.get("EndTime"),
        "attack_vectors": [vector.get("VectorType") for vector in attack.get("AttackVectors") or []],
    }


def read_attacks(run: aws.Run, start: int, end: int) -> Dict[str, Any]:
    """The part of attack_history that comes from AWS."""
    # The times go as text, epoch seconds, as the AWS CLI sends them.
    answer = run.call("shield", "list_attacks", StartTime={"FromInclusive": str(start), "ToExclusive": str(end)})
    if answer is not None and "AttackSummaries" not in answer:
        # An answer without the list does not say that there were no attacks.
        run.fail("aws shield list-attacks failed", message="the answer has no AttackSummaries")
        answer = None
    if answer is None:
        return {"status": "failed"}
    attacks = [attack_record(attack) for attack in answer["AttackSummaries"]]
    return {"status": "ok", "attacks": attacks, "attack_count": len(attacks),
            "ongoing_attack_count": sum(attack["end_time"] is None for attack in attacks)}


def collect(run: aws.Run) -> None:
    days = lookback_days()
    window_start = run.now - timedelta(days=days)
    history: Dict[str, Any] = {
        "status": "not_read",
        "lookback_days": days,
        "window_start": window_start.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "window_end": run.datetime,
        "attacks": None,
        "attack_count": None,
        "ongoing_attack_count": None,
    }
    protections: list[Dict[str, Any]] = []

    answer = run.call("shield", "get_subscription_state", label=False)
    if answer is not None:
        state = str(answer.get("SubscriptionState"))
    elif run.service_unavailable:
        # An account that never opted in answers SubscriptionRequiredException; one that
        # cancelled answers INACTIVE. Both mean "not enabled".
        state = "INACTIVE"
        # This path has always ended the run as a success, also when the caller's
        # identity could not be read.
        run.failures.clear()
    else:
        state = "UNKNOWN"
        run.fail("aws shield get-subscription-state failed")

    if state == "ACTIVE":
        listed = run.call("shield", "list_protections") or {}
        protections = [{"id": p.get("Id"), "name": p.get("Name"), "resource_arn": p.get("ResourceArn"),
                        "protection_arn": p.get("ProtectionArn")} for p in listed.get("Protections") or []]
        history.update(read_attacks(run, int(window_start.timestamp()), int(run.now.timestamp())))
    elif state != "UNKNOWN":
        history["status"] = "not_subscribed"
    run.results = {"subscription_state": state, "subscription_active": state == "ACTIVE",
                   "protections": protections, "attack_history": history}


if __name__ == "__main__":
    # Shield Advanced is a global service whose API is in us-east-1.
    sys.exit(aws.run_fetcher("aws_shield_dos_protection", collect, results={}, regional=False,
                             default_region="us-east-1"))

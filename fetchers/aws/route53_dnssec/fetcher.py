#!/usr/bin/env python3
"""AWS Route 53 DNSSEC signing.

The DNSSEC signing status and the key-signing keys of every public hosted zone
in the account. Private zones are counted and not read: DNSSEC signing applies
to public zones only.

Output: $EVIDENCE_DIR/aws_route53_dnssec_<target>.json
Optional env (else the ambient identity; for the region see `default_region`): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402


def key_record(key: Dict[str, Any]) -> Dict[str, Any]:
    """The public key and the DNSKEY record are left out; the DS record is kept
    because it is what the parent zone must publish."""
    return {
        "name": key.get("Name"),
        "status": key.get("Status"),
        "status_message": key.get("StatusMessage"),
        "flag": key.get("Flag"),
        "signing_algorithm": key.get("SigningAlgorithmMnemonic"),
        "signing_algorithm_type": key.get("SigningAlgorithmType"),
        "digest_algorithm": key.get("DigestAlgorithmMnemonic"),
        "digest_algorithm_type": key.get("DigestAlgorithmType"),
        "key_tag": key.get("KeyTag"),
        "ds_record": key.get("DSRecord"),
        "kms_arn": key.get("KmsArn"),
        "created_date": key.get("CreatedDate"),
        "last_modified_date": key.get("LastModifiedDate"),
    }


def zone_record(zone_id: str, zone: Dict[str, Any], dnssec: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """`dnssec` is None when it could not be read: the zone is then neither signing nor not signing."""
    status = (dnssec or {}).get("Status") or {}
    return {
        "id": zone_id,
        "name": zone["Name"],
        "record_count": zone.get("ResourceRecordSetCount"),
        "dnssec_readable": dnssec is not None,
        "serve_signature": status.get("ServeSignature"),
        "status_message": status.get("StatusMessage"),
        "key_signing_keys": None if dnssec is None else [key_record(k) for k in dnssec.get("KeySigningKeys") or []],
    }


def is_private(zone: Dict[str, Any]) -> bool:
    return bool((zone.get("Config") or {}).get("PrivateZone"))


def summarize(zones: List[Dict[str, Any]], private: int) -> Dict[str, Any]:
    readable = [z for z in zones if z["dnssec_readable"]]
    not_signing = [z["name"] for z in readable if z["serve_signature"] != "SIGNING"]
    unreadable = [z["name"] for z in zones if not z["dnssec_readable"]]
    return {
        "public_zones": len(zones),
        "private_zones_skipped": private,
        "zones_signing": len(readable) - len(not_signing),
        "zones_not_signing": len(not_signing),
        "zones_not_signing_names": not_signing,
        "zones_unreadable": len(unreadable),
        "zones_unreadable_names": unreadable,
    }


def collect(run: aws.Run) -> None:
    listed = run.call("route53", "list_hosted_zones")
    results: Optional[List[Dict[str, Any]]] = None
    # A zone list that could not be read whole is null, not an account with no zones.
    summary: Dict[str, Any] = dict.fromkeys(summarize([], 0))
    if listed is not None:
        zones = listed.get("HostedZones") or []
        results = []
        for zone in zones:
            if is_private(zone):
                continue
            zone_id = zone["Id"].removeprefix("/hostedzone/")
            dnssec = run.call("route53", "get_dnssec", HostedZoneId=zone_id,
                              label=f"aws route53 get-dnssec ({zone_id}) failed")
            results.append(zone_record(zone_id, zone, dnssec))
        results.sort(key=lambda z: (z["name"], z["id"]))
        summary = summarize(results, sum(map(is_private, zones)))
    run.evidence = {"metadata": run.metadata | run.failed_calls(), "summary": summary, "results": results}


def default_region() -> str:
    """The region when AWS_DEFAULT_REGION is not set. Route 53 is global, but the region
    picks the partition's endpoint (GovCloud: us-gov-west-1). So with a profile the
    profile's own region applies, and us-east-1 is only for when there is neither."""
    env_file = aws.dotenv_path()
    if env_file:
        load_dotenv(env_file)  # The profile may be set there.
    return os.environ.get("AWS_REGION") or ("" if os.environ.get("AWS_PROFILE") else "us-east-1")


if __name__ == "__main__":
    # No region in the file name: hosted zones are global, so one file per profile.
    sys.exit(aws.run_fetcher("aws_route53_dnssec", collect, results=None, regional=False,
                             default_region=default_region()))

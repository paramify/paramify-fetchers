#!/usr/bin/env python3
"""
GCP Cloud KMS Key Configuration

Every key ring and crypto key in one project, across every KMS location: purpose,
protection level, rotation schedule, primary version state, the grace period
before a destroyed version is really gone, and who holds IAM on the key and on its
ring. The data-at-rest evidence sets report which resources use a customer-managed
key; this reports whether the key itself is managed properly — `allUsers` on a key
or ring being the critical one, since it makes the CMEK on every resource
referencing that key decorative. Also every version of each key with its state and
times, so rotation and the retirement of old versions can be read. No key material
is read: cryptoKeys.list, cryptoKeyVersions.list and getIamPolicy return metadata
and policy only.

Ported from Prowler's GCP KMS service (Apache-2.0).
"""

import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from gcp_common import (  # noqa: E402
    Collector,
    basename,
    build_payload,
    coverage_percentage,
    credentials,
    dig_any,
    resolve_project,
    sanitize_for_filename,
    service_disabled,
    write_evidence,
    report_failure,
)

logger = logging.getLogger("gcp_kms_key_configuration")

# Cloud KMS has no read-only scope: its methods accept cloudkms or cloud-platform. The IAM role limits it to reads.
SCOPES = ["https://www.googleapis.com/auth/cloudkms"]

# The CIS rotation interval Prowler checks, applied to both halves of its rule:
# the configured rotation period and the distance to the next rotation.
_MAX_ROTATION_DAYS = 90

_SECONDS_PER_DAY = 24 * 3600

# The two members that mean "not access-controlled".
_PUBLIC_MEMBERS = frozenset({"allUsers", "allAuthenticatedUsers"})

# Only a symmetric encrypt/decrypt key can carry a rotation period; asymmetric
# and MAC keys rotate by new version, so "no rotation period" on one of those is
# the API's design, not a misconfiguration.
_ROTATABLE_PURPOSES = frozenset({"ENCRYPT_DECRYPT"})

# HSM holds key material in dedicated hardware; EXTERNAL* holds it outside Google.
_HSM_PROTECTION_LEVELS = frozenset({"HSM"})
_EXTERNAL_PROTECTION_LEVELS = frozenset({"EXTERNAL", "EXTERNAL_VPC"})

# Prowler's iam_role_kms_enforce_separation_of_duties role split, evaluated per
# key: whoever administers a key should not also be able to use it.
# How many versions of one key are written out: the newest. Every version is still
# read and counted, so the per-key counts cover the ones left out.
KEY_VERSION_LIST_LIMIT = 100

_ENABLED_STATE = "ENABLED"
# States in which a version can no longer be used: Google's own description of each.
# DISABLED and DESTROY_SCHEDULED still hold key material and can be brought back.
_RETIRED_VERSION_STATES = frozenset(
    {
        "DISABLED",
        "DESTROY_SCHEDULED",
        "DESTROYED",
        "PENDING_EXTERNAL_DESTRUCTION",
        "EXTERNAL_DESTRUCTION_FAILED",
    }
)

_KMS_ADMIN_ROLES = frozenset({"roles/cloudkms.admin"})
_KMS_USE_ROLES = frozenset(
    {
        "roles/cloudkms.cryptoKeyDecrypter",
        "roles/cloudkms.cryptoKeyEncrypter",
        "roles/cloudkms.cryptoKeyEncrypterDecrypter",
        "roles/cloudkms.signer",
        "roles/cloudkms.signerVerifier",
    }
)


# --- pure transforms ---

def parse_timestamp(value) -> datetime | None:
    """RFC3339 timestamp string → aware datetime, or None when absent/odd."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def duration_seconds(value) -> int | None:
    """A protobuf Duration in any of the shapes it serializes to → seconds.

    `to_dict()` renders a Duration as the string "7776000s"; off the message or
    out of captured JSON it can instead be {"seconds": 7776000}. Prowler assumes
    the string form and slices the trailing "s" by hand, crashing on the dict.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, dict):
        seconds = value.get("seconds")
        return int(seconds) if seconds is not None else None
    if isinstance(value, (int, float)):
        return int(value)
    text = str(value).strip()
    if text.endswith("s"):
        text = text[:-1]
    try:
        return int(float(text))
    except ValueError:
        return None


def duration_days(value) -> int | None:
    """A protobuf Duration → whole days, the unit rotation policy is written in."""
    seconds = duration_seconds(value)
    return seconds // _SECONDS_PER_DAY if seconds is not None else None


def duration_text(value) -> str | None:
    """A protobuf Duration, normalized to the API's own "<seconds>s" spelling.

    Either input shape then reads the same in the evidence, instead of leaking a
    Python dict repr into a field a validator might match on.
    """
    seconds = duration_seconds(value)
    if seconds is not None:
        return f"{seconds}s"
    return None if value is None else str(value)


def resource_segment(resource_name: str | None, key: str) -> str | None:
    """The segment following `key` in a KMS resource path.

    Location and key ring are read out of the name by label, not by index:
    Prowler takes `name.split("/")[3]`, which breaks the moment the path shape
    changes.
    """
    parts = (resource_name or "").split("/")
    if key in parts:
        index = parts.index(key) + 1
        if index < len(parts):
            return parts[index] or None
    return None


def iam_summary(bindings: list[dict] | None) -> dict:
    """Public exposure and separation of duties for one key or key ring policy."""
    bindings = bindings or []
    members = {m for b in bindings for m in (b.get("members") or [])}
    admins = {
        m
        for b in bindings
        if b.get("role") in _KMS_ADMIN_ROLES
        for m in (b.get("members") or [])
    }
    users = {
        m
        for b in bindings
        if b.get("role") in _KMS_USE_ROLES
        for m in (b.get("members") or [])
    }
    public = sorted(members & _PUBLIC_MEMBERS)
    return {
        "iam_bindings": sorted(
            (
                {"role": b.get("role"), "members": sorted(set(b.get("members") or []))}
                for b in bindings
            ),
            key=lambda b: b["role"] or "",
        ),
        "iam_member_count": len(members),
        "public_members": public,
        "publicly_accessible": bool(public),
        "kms_admin_members": sorted(admins),
        "kms_use_members": sorted(users),
        "separation_of_duties_members": sorted(admins & users),
        "separation_of_duties_violated": bool(admins & users),
    }


def _version_number(version_id) -> int:
    """Version ids are whole numbers counting up from 1; anything else sorts first."""
    try:
        return int(version_id)
    except (TypeError, ValueError):
        return -1


def key_version_record(version: dict, primary_name) -> dict:
    """Normalize one key version. `primary_name` is the resource name of the key's primary version, if it has one."""
    name = dig_any(version, "name")
    state = str(dig_any(version, "state") or "") or None
    key_name = (name or "").rsplit("/cryptoKeyVersions/", 1)[0] or None
    failure = (
        dig_any(version, "generation_failure_reason")
        or dig_any(version, "import_failure_reason")
        or dig_any(version, "external_destruction_failure_reason")
    )
    return {
        "name": name,
        "version_id": basename(name),
        "crypto_key": key_name,
        "key_id": resource_segment(name, "cryptoKeys"),
        "key_ring": resource_segment(name, "keyRings"),
        "location": resource_segment(name, "locations"),
        "is_primary": bool(name) and name == primary_name,
        "state": state,
        "enabled": state == _ENABLED_STATE,
        "retired": state in _RETIRED_VERSION_STATES,
        "algorithm": str(dig_any(version, "algorithm") or "") or None,
        "protection_level": str(dig_any(version, "protection_level") or "") or None,
        "create_time": dig_any(version, "create_time") or None,
        "generate_time": dig_any(version, "generate_time") or None,
        # Set while the version is DESTROY_SCHEDULED: when its key material will be destroyed.
        "destroy_time": dig_any(version, "destroy_time") or None,
        # Set once the version is DESTROYED: when its key material was destroyed.
        "destroy_event_time": dig_any(version, "destroy_event_time") or None,
        "import_job": dig_any(version, "import_job") or None,
        "import_time": dig_any(version, "import_time") or None,
        "failure_reason": failure or None,
    }


def _by_number(version: dict) -> tuple:
    return (_version_number(version["version_id"]), version["version_id"] or "")


def listed_versions(versions: list[dict]) -> list[dict]:
    """The versions written to the evidence: the KEY_VERSION_LIST_LIMIT newest of one key, oldest first.

    Cloud KMS numbers a key's versions in the order it creates them, so the newest are the highest numbers.
    """
    return sorted(sorted(versions, key=_by_number, reverse=True)[:KEY_VERSION_LIST_LIMIT], key=_by_number)


def key_version_facts(versions, has_primary: bool, now: datetime | None = None) -> dict:
    """The per-key version fields, counted over every version read. `versions` is None when the list was not read.

    The "non-primary" fields are None for a key with no primary version (asymmetric and MAC
    keys): there the caller names a version itself, so no version is "old" by position.
    """
    if versions is None:
        return {
            "versions_readable": False,
            "version_count": None,
            "versions_listed": None,
            "versions_truncated": None,
            "versions_by_state": None,
            "enabled_version_count": None,
            "non_primary_version_count": None,
            "non_primary_enabled_version_count": None,
            "oldest_enabled_non_primary_version_id": None,
            "oldest_enabled_non_primary_version_create_time": None,
            "oldest_enabled_non_primary_version_age_days": None,
            "non_primary_versions_all_retired": None,
        }
    states: dict[str, int] = {}
    for version in versions:
        state = version["state"] or "UNKNOWN"
        states[state] = states.get(state, 0) + 1
    old = [v for v in versions if not v["is_primary"]] if has_primary else None
    old_enabled = sorted((v for v in old or [] if v["enabled"]), key=_by_number)
    oldest = old_enabled[0] if old_enabled else None
    oldest_created_at = parse_timestamp(oldest["create_time"]) if oldest else None
    return {
        "versions_readable": True,
        "version_count": len(versions),
        "versions_listed": min(len(versions), KEY_VERSION_LIST_LIMIT),
        "versions_truncated": len(versions) > KEY_VERSION_LIST_LIMIT,
        "versions_by_state": dict(sorted(states.items())),
        "enabled_version_count": states.get(_ENABLED_STATE, 0),
        "non_primary_version_count": len(old) if old is not None else None,
        "non_primary_enabled_version_count": len(old_enabled) if old is not None else None,
        "oldest_enabled_non_primary_version_id": oldest["version_id"] if oldest else None,
        "oldest_enabled_non_primary_version_create_time": oldest["create_time"] if oldest else None,
        # Whole days since that version was created; None when there is none or its time is unreadable.
        "oldest_enabled_non_primary_version_age_days": (
            max((now - oldest_created_at).days, 0) if oldest_created_at and now else None
        ),
        # True only when the key has old versions and none of them can still be used.
        "non_primary_versions_all_retired": (bool(old) and all(v["retired"] for v in old)) if old is not None else None,
    }


def crypto_key_record(
    key: dict, bindings: list[dict] | None, now: datetime, versions: list[dict] | None = None
) -> dict:
    """Normalize one crypto key into an evidence record. `versions` are its key_version_record()s, None when not read."""
    name = dig_any(key, "name")
    purpose = dig_any(key, "purpose") or None
    rotation_period = dig_any(key, "rotation_period")
    rotation_days = duration_days(rotation_period)
    next_rotation = dig_any(key, "next_rotation_time") or None
    next_rotation_at = parse_timestamp(next_rotation)
    days_until = (next_rotation_at - now).days if next_rotation_at else None

    template_protection = dig_any(key, "version_template", "protection_level") or None
    primary = dig_any(key, "primary") or {}
    destroy_duration = dig_any(key, "destroy_scheduled_duration")
    primary_created_at = parse_timestamp(dig_any(primary, "create_time"))
    primary_age_days = max((now - primary_created_at).days, 0) if primary_created_at else None

    rotation_within = rotation_days is not None and rotation_days <= _MAX_ROTATION_DAYS
    next_within = days_until is not None and abs(days_until) <= _MAX_ROTATION_DAYS

    record = {
        "name": name,
        "key_id": basename(name),
        "key_ring": resource_segment(name, "keyRings"),
        "location": resource_segment(name, "locations"),
        "purpose": purpose,
        "create_time": dig_any(key, "create_time") or None,
        "rotation_supported": purpose in _ROTATABLE_PURPOSES,
        "rotation_enabled": rotation_period is not None,
        "rotation_period": duration_text(rotation_period),
        "rotation_period_days": rotation_days,
        "next_rotation_time": next_rotation,
        "days_until_next_rotation": days_until,
        "rotation_period_within_max_days": rotation_within,
        "next_rotation_within_max_days": next_within,
        # Prowler's kms_key_rotation_max_90_days: BOTH halves must hold.
        "meets_rotation_interval": rotation_within and next_within,
        "max_rotation_days": _MAX_ROTATION_DAYS,
        "protection_level": template_protection,
        "algorithm": dig_any(key, "version_template", "algorithm") or None,
        "hardware_backed": template_protection in _HSM_PROTECTION_LEVELS,
        "external_key": template_protection in _EXTERNAL_PROTECTION_LEVELS,
        "primary_version_id": basename(dig_any(primary, "name")),
        "primary_version_state": dig_any(primary, "state") or None,
        "primary_protection_level": dig_any(primary, "protection_level") or None,
        "primary_algorithm": dig_any(primary, "algorithm") or None,
        "primary_generate_time": dig_any(primary, "generate_time") or None,
        "primary_version_enabled": (dig_any(primary, "state") or None) == "ENABLED",
        # How long ago the primary version was created: what a rotation that really runs keeps low.
        "primary_create_time": dig_any(primary, "create_time") or None,
        "primary_version_age_days": primary_age_days,
        "primary_version_within_max_days": (
            primary_age_days <= _MAX_ROTATION_DAYS if primary_age_days is not None else None
        ),
        # How long a destroyed version can still be restored. 24h is the API floor.
        "destroy_scheduled_duration": duration_text(destroy_duration),
        "destroy_scheduled_days": duration_days(destroy_duration),
        "import_only": bool(dig_any(key, "import_only")),
        "crypto_key_backend": dig_any(key, "crypto_key_backend") or None,
    }
    record.update(key_version_facts(versions, has_primary=bool(dig_any(primary, "name")), now=now))
    record.update(iam_summary(bindings))
    return record


def key_ring_record(ring: dict, keys: list[dict], bindings: list[dict] | None) -> dict:
    """Normalize one key ring, with the count of keys under it."""
    name = dig_any(ring, "name")
    record = {
        "name": name,
        "key_ring_id": basename(name),
        "location": resource_segment(name, "locations"),
        "create_time": dig_any(ring, "create_time") or None,
        "crypto_key_count": len(keys),
        "crypto_keys": sorted(k["key_id"] or "" for k in keys),
    }
    record.update(iam_summary(bindings))
    return record


def _largest_known(ages: list) -> int | None:
    """The largest of `ages`, or None when there are none or any of them is unknown (None)."""
    if not ages or any(age is None for age in ages):
        return None
    return max(ages)


def summarize(
    rings: list[dict],
    keys: list[dict],
    locations: list[str],
    api_readable: bool = True,
    versions: list[dict] | None = None,
) -> dict:
    purposes: dict[str, int] = {}
    protection: dict[str, int] = {}
    states: dict[str, int] = {}
    for key in keys:
        purposes[key["purpose"] or "UNKNOWN"] = purposes.get(key["purpose"] or "UNKNOWN", 0) + 1
        level = key["protection_level"] or "UNKNOWN"
        protection[level] = protection.get(level, 0) + 1
        state = key["primary_version_state"] or "NONE"
        states[state] = states.get(state, 0) + 1

    # Compliance denominator: only ENCRYPT_DECRYPT keys can carry a rotation period.
    eligible = [k for k in keys if k["rotation_supported"]]
    compliant = [k for k in eligible if k["meets_rotation_interval"]]
    rotation_days = [
        k["rotation_period_days"] for k in keys if k["rotation_period_days"] is not None
    ]
    destroy_days = [
        k["destroy_scheduled_days"] for k in keys if k["destroy_scheduled_days"] is not None
    ]
    versions_read = [k for k in keys if k.get("versions_readable")]
    version_states: dict[str, int] = {}
    for key in versions_read:
        for state, count in key["versions_by_state"].items():
            version_states[state] = version_states.get(state, 0) + count
    # An age that could not be read is not left out: the largest of the others would then read as the answer.
    old_enabled_ages = [
        k["oldest_enabled_non_primary_version_age_days"]
        for k in versions_read
        if k["non_primary_enabled_version_count"]
    ]
    with_primary = [k for k in eligible if k["primary_version_id"]]
    primary_ages = [k.get("primary_version_age_days") for k in with_primary]

    return {
        # False means the Cloud KMS API is disabled or unreadable on this project,
        # not that the project has no keys.
        "kms_api_readable": api_readable,
        "locations_scanned": len(locations),
        "total_key_rings": len(rings),
        "total_crypto_keys": len(keys),
        "keys_by_purpose": dict(sorted(purposes.items())),
        "keys_by_protection_level": dict(sorted(protection.items())),
        "hsm_keys": sum(1 for k in keys if k["hardware_backed"]),
        "external_keys": sum(1 for k in keys if k["external_key"]),
        "rotation_eligible_keys": len(eligible),
        "rotation_enabled_keys": sum(1 for k in keys if k["rotation_enabled"]),
        "keys_without_rotation_period": sum(
            1 for k in eligible if not k["rotation_enabled"]
        ),
        "keys_meeting_rotation_interval": len(compliant),
        "rotation_interval_days": _MAX_ROTATION_DAYS,
        "rotation_compliance_percentage": coverage_percentage(len(compliant), len(eligible)),
        "shortest_rotation_period_days": min(rotation_days) if rotation_days else None,
        "longest_rotation_period_days": max(rotation_days) if rotation_days else None,
        "keys_with_overdue_next_rotation": sum(
            1
            for k in keys
            if k["days_until_next_rotation"] is not None and k["days_until_next_rotation"] < 0
        ),
        "primary_version_states": dict(sorted(states.items())),
        "keys_with_disabled_primary_version": sum(
            1
            for k in keys
            if k["primary_version_state"] and not k["primary_version_enabled"]
        ),
        "shortest_destroy_scheduled_days": min(destroy_days) if destroy_days else None,
        "publicly_accessible": any(
            r["publicly_accessible"] for r in rings + keys
        ),
        "publicly_accessible_keys": sum(1 for k in keys if k["publicly_accessible"]),
        "publicly_accessible_key_rings": sum(1 for r in rings if r["publicly_accessible"]),
        "keys_with_iam_bindings": sum(1 for k in keys if k["iam_bindings"]),
        "key_rings_with_iam_bindings": sum(1 for r in rings if r["iam_bindings"]),
        "keys_violating_separation_of_duties": sum(
            1 for k in keys if k["separation_of_duties_violated"]
        ),
        # --- key versions: counted over every version of the keys whose versions were read ---
        "keys_with_versions_read": len(versions_read),
        # Above 0 means the version counts below do not cover every key.
        "keys_with_versions_unread": len(keys) - len(versions_read),
        "total_key_versions": sum(k["version_count"] for k in versions_read),
        "key_version_list_limit_per_key": KEY_VERSION_LIST_LIMIT,
        "key_versions_listed": len(versions or []),
        "keys_with_truncated_version_list": sum(1 for k in versions_read if k["versions_truncated"]),
        "key_versions_by_state": dict(sorted(version_states.items())),
        "keys_with_multiple_enabled_versions": sum(
            1 for k in versions_read if k["enabled_version_count"] > 1
        ),
        "keys_with_enabled_non_primary_versions": sum(
            1 for k in versions_read if k["non_primary_enabled_version_count"]
        ),
        "keys_with_all_non_primary_versions_retired": sum(
            1 for k in versions_read if k["non_primary_versions_all_retired"]
        ),
        # None when no key has an enabled old version, and when the age of one of them could not be read.
        "oldest_enabled_non_primary_version_age_days": _largest_known(old_enabled_ages),
        # Rotation that happened, beside the rotation that is configured: keys that can
        # rotate on a schedule whose primary version is older than the interval.
        "keys_with_primary_version_older_than_max_days": sum(
            1 for k in eligible if k.get("primary_version_within_max_days") is False
        ),
        # Keys that can rotate and have a primary version whose creation time could not be read:
        # they are in neither count above, so above 0 means the two ages are not known for every key.
        "rotation_eligible_keys_with_unknown_primary_version_age": sum(1 for age in primary_ages if age is None),
        "oldest_primary_version_age_days": _largest_known(primary_ages),
    }


# --- collection ---

def policy_bindings(policy) -> list[dict]:
    """google.iam.v1.Policy → {role, members} dicts. Raw protobuf, not proto-plus:
    no to_dict(), and reading the two fields that matter beats json_format.
    """
    return [{"role": b.role, "members": list(b.members)} for b in policy.bindings]


def _client(creds):
    from google.cloud import kms

    return kms.KeyManagementServiceClient(credentials=creds)


def collect_locations(project, creds, collector: Collector) -> tuple[list[str], bool]:
    """Every KMS location the project can hold key rings in.

    keyRings.list has no wildcard location, so locations are enumerated first and
    the ring listing repeated per location — Prowler's walk. A project that never
    enabled cloudkms.googleapis.com 403s here with SERVICE_DISABLED, itself
    evidence, so it is tolerated and reported as an unreadable API.
    """
    def _list():
        client = _client(creds)
        # list_locations comes from the generic Locations mixin, not the KMS
        # surface: it returns a bare ListLocationsResponse, not a pager. Iterating
        # the response raises TypeError, so the page token is walked by hand.
        found, token = [], ""
        while True:
            response = client.list_locations(
                request={"name": f"projects/{project}", "page_token": token}
            )
            found.extend(
                loc.location_id or basename(loc.name) for loc in response.locations
            )
            token = response.next_page_token
            if not token:
                return sorted(found)

    locations = collector.guard(
        "cloudkms.projects.locations.list", _list, default=None, tolerate=service_disabled
    )
    return (locations or []), locations is not None


def collect_key_rings(
    project, creds, collector: Collector, locations: list[str], now: datetime
) -> tuple[list[dict], list[dict], list[dict]]:
    """Key rings, crypto keys and key versions across every location, with the IAM policies."""
    from google.cloud import kms

    client = collector.guard("cloudkms.client", lambda: _client(creds))
    if client is None:
        return [], [], []

    ring_records: list[dict] = []
    key_records: list[dict] = []
    version_records: list[dict] = []

    for location in locations:
        parent = f"projects/{project}/locations/{location}"

        def _rings(parent=parent):
            return [
                kms.KeyRing.to_dict(r, use_integers_for_enums=False)
                for r in client.list_key_rings(parent=parent)
            ]

        rings = collector.guard(f"cloudkms.keyRings.list ({location})", _rings, default=[])

        for ring in rings:
            ring_name = dig_any(ring, "name")

            def _keys(ring_name=ring_name):
                return [
                    kms.CryptoKey.to_dict(k, use_integers_for_enums=False)
                    for k in client.list_crypto_keys(parent=ring_name)
                ]

            # A RING binding inherits to every key in it — a public ring is a public key.
            def _ring_policy(ring_name=ring_name):
                return policy_bindings(client.get_iam_policy(request={"resource": ring_name}))

            raw_keys = collector.guard(
                f"cloudkms.cryptoKeys.list ({ring_name})", _keys, default=[]
            )
            ring_bindings = collector.guard(
                f"cloudkms.keyRings.getIamPolicy ({ring_name})", _ring_policy, default=[]
            )

            ring_keys = []
            for raw_key in raw_keys:
                key_name = dig_any(raw_key, "name")

                def _key_policy(key_name=key_name):
                    return policy_bindings(
                        client.get_iam_policy(request={"resource": key_name})
                    )

                # Every version, in the default view: no attestation, no key material.
                def _versions(key_name=key_name, primary_name=dig_any(raw_key, "primary", "name")):
                    return [
                        key_version_record(
                            kms.CryptoKeyVersion.to_dict(v, use_integers_for_enums=False), primary_name
                        )
                        for v in client.list_crypto_key_versions(parent=key_name)
                    ]

                key_bindings = collector.guard(
                    f"cloudkms.cryptoKeys.getIamPolicy ({key_name})", _key_policy, default=[]
                )
                # None when the list failed: the key's version counts are then None, not 0.
                key_versions = collector.guard(
                    f"cloudkms.cryptoKeyVersions.list ({key_name})", _versions, default=None
                )
                ring_keys.append(crypto_key_record(raw_key, key_bindings, now, key_versions))
                version_records += listed_versions(key_versions or [])

            key_records += ring_keys
            ring_records.append(key_ring_record(ring, ring_keys, ring_bindings))

    ring_records.sort(key=lambda r: (r["location"] or "", r["key_ring_id"] or ""))
    key_records.sort(
        key=lambda k: (k["location"] or "", k["key_ring"] or "", k["key_id"] or "")
    )
    version_records.sort(
        key=lambda v: (v["location"] or "", v["key_ring"] or "", v["key_id"] or "", *_by_number(v))
    )
    return ring_records, key_records, version_records


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    collector = Collector(logger)
    now = datetime.now(timezone.utc)

    proj = resolve_project(collector)
    project = proj["project"]
    creds = collector.guard("google.auth.default (credentials)", lambda: credentials(SCOPES))

    locations: list[str] = []
    rings: list[dict] = []
    keys: list[dict] = []
    versions: list[dict] = []
    api_readable = False
    if project and creds is not None:
        locations, api_readable = collect_locations(project, creds, collector)
        if locations:
            rings, keys, versions = collect_key_rings(project, creds, collector, locations, now)
    elif not project:
        collector.record(
            "resolve_project",
            RuntimeError("no project id (set GOOGLE_CLOUD_PROJECT or configure ADC)"),
        )

    evidence = build_payload(
        project=project,
        project_source=proj["project_source"],
        collector=collector,
        results={
            "locations": locations,
            "key_rings": rings,
            "crypto_keys": keys,
            "crypto_key_versions": versions,
        },
        summary=summarize(rings, keys, locations, api_readable=api_readable, versions=versions),
    )

    filename = f"gcp_kms_key_configuration_{sanitize_for_filename(project or 'unknown')}.json"
    path = write_evidence(output_dir, filename, evidence)

    if not collector.ok:
        reason, code = collector.failure_report()
        report_failure(reason, code)
        return 1
    logger.info("Evidence saved to %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())

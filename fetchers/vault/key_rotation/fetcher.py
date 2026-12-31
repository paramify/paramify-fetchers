#!/usr/bin/env python3
"""Vault transit keys: which rotate by themselves, how old the version in use is, and which can leave Vault."""

import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_shared"))
from vault_client import count, parse_time, run, tally  # noqa: E402

NAME = "vault_key_rotation"
CONFIG = {"max_key_age_days": "VAULT_MAX_KEY_AGE_DAYS"}
DAY = 86400
# Vault looks for keys that are due once an hour, so a key is late only after some slack.
ROTATION_SLACK_SECONDS = 2 * 3600


def key_row(mount, name, key, max_age_days, now):
    """One key; every setting is None when the key could not be read."""
    read = key is not None
    key = key or {}
    latest = key.get("latest_version")
    version = (key.get("keys") or {}).get(str(latest))
    created = parse_time(version.get("creation_time") if isinstance(version, dict) else version)
    age = None if created is None else (now - created).total_seconds()
    period, oldest_usable = key.get("auto_rotate_period"), key.get("min_decryption_version")
    return {
        "mount": mount,
        "name": name,
        "read": read,
        "type": key.get("type"),
        "auto_rotate_period_seconds": period,
        "auto_rotation": None if period is None else period > 0,
        "rotation_overdue": None if period is None or (period and age is None) else bool(period) and age > period + ROTATION_SLACK_SECONDS,
        "latest_version": latest,
        "latest_version_created": created and created.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "latest_version_age_days": None if age is None else round(age / DAY, 1),
        "over_max_age": None if age is None or max_age_days is None else age > max_age_days * DAY,
        "min_decryption_version": oldest_usable,
        "older_versions_decrypt": None if None in (latest, oldest_usable) else oldest_usable < latest,
        "exportable": key.get("exportable"),
        "allow_plaintext_backup": key.get("allow_plaintext_backup"),
        "deletion_allowed": key.get("deletion_allowed"),
        "imported": key.get("imported_key"),
    }


def build(mounts, transit, settings, now=None):
    """`mounts` is sys/mounts; `transit` is {mount: {key name: settings or None} or None}. None = could not be read."""
    now = now or datetime.now(timezone.utc)
    max_age = settings["max_key_age_days"]
    mount_rows = keys = complete = None
    if mounts is not None:
        mount_rows = [{"path": m, "keys_read": k is not None, "keys": None if k is None else len(k)} for m, k in sorted(transit.items())]
        keys = [key_row(m, n, k, max_age, now) for m, named in sorted(transit.items()) for n, k in sorted((named or {}).items())]
        complete = keys if all(m["keys_read"] for m in mount_rows) else None  # counts need every mount
    ages = [k["latest_version_age_days"] for k in complete or []]
    types = [m["type"] for m in (mounts or {}).values()]
    return {
        "summary": {
            "secrets_engines_by_type": None if mounts is None else {t: types.count(t) for t in sorted(set(types))},
            "transit_mounts_total": None if mount_rows is None else len(mount_rows),
            "transit_mounts_unread": count(mount_rows, "keys_read", False),
            "keys_total": None if complete is None else len(complete),
            "keys_by_type": tally(complete, "type"),
            "keys_with_auto_rotation": count(complete, "auto_rotation"),
            "keys_without_auto_rotation": count(complete, "auto_rotation", False),
            "keys_rotation_overdue": count(complete, "rotation_overdue"),
            "oldest_latest_version_age_days": max(ages) if ages and None not in ages else None,
            "max_key_age_days": max_age,
            "keys_over_max_age": None if max_age is None else count(complete, "over_max_age"),
            "keys_with_older_versions_usable": count(complete, "older_versions_decrypt"),
            "keys_exportable": count(complete, "exportable"),
            "keys_allow_plaintext_backup": count(complete, "allow_plaintext_backup"),
            "keys_deletion_allowed": count(complete, "deletion_allowed"),
        },
        "transit_mounts": mount_rows,
        "keys": keys,
    }


def collect(client, settings):
    mounts = client.get("sys/mounts")
    transit = {}
    for path in (p for p, m in sorted((mounts or {}).items()) if m.get("type") == "transit"):
        names = client.list(f"{path}keys")
        transit[path] = None if names is None else {n: client.get(f"{path}keys/{n}") for n in names}
    return build(mounts, transit, settings)


if __name__ == "__main__":
    sys.exit(run(NAME, collect, lambda settings: build(None, {}, settings), CONFIG))

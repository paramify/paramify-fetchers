#!/usr/bin/env python3
"""Vault audit devices: how many record requests, what each one writes in clear, and how the Vault is sealed."""

import posixpath
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_shared"))
from vault_client import count, run, tally  # noqa: E402

NAME = "vault_audit_devices"
TRUE, FALSE = {"1", "t", "true"}, {"0", "f", "false"}


def flag(options, name, default):
    """An audit option, which Vault keeps as text; None for a value that is neither true nor false."""
    value = str(options.get(name, "") or default).strip().lower()
    return True if value in TRUE else False if value in FALSE else None


def destination(kind, options):
    """Where the entries go, without the path or address."""
    target = str(options.get("file_path") or options.get("path") or "")
    if kind != "file":
        return kind
    target = target.strip().lower()
    return "discarded" if target in ("discard", "/dev/null") else "stdout" if target == "stdout" else "file"


def place(device):
    """What tells one destination from another; used to count them, and never copied."""
    kind, options = device.get("type"), device.get("options") or {}
    where = destination(kind, options)
    if where == "file":
        return where, posixpath.normpath(str(options.get("file_path") or options.get("path") or "").strip())
    return where, str(options.get("address") or "") if kind == "socket" else ""


def records_every_entry(where, options):
    """A filter drops entries, and a fallback device gets only the entries that the filters of the others drop."""
    if where == "discarded" or options.get("filter"):
        return False
    fallback = flag(options, "fallback", "false")
    return None if fallback is None else not fallback


def device_row(path, device):
    options = device.get("options") or {}
    where = destination(device.get("type"), options)
    return {
        "path": path,
        "type": device.get("type"),
        "local": bool(device.get("local")),
        "destination": where,
        "records_every_entry": records_every_entry(where, options),
        "log_raw": flag(options, "log_raw", "false"),
        "hmac_accessor": flag(options, "hmac_accessor", "true"),
        "elide_list_responses": flag(options, "elide_list_responses", "false"),
        "filtered": bool(options.get("filter")),
        "excludes_fields": bool(options.get("exclude")),
        "fallback": flag(options, "fallback", "false"),
    }


def build(devices, seal):
    """`devices` is sys/audit and `seal` is sys/seal-status, each None when unread."""
    rows = None if devices is None else [device_row(p, d) for p, d in sorted(devices.items())]
    full = count(rows, "records_every_entry")
    if full is not None:
        full = len({place(devices[r["path"]]) for r in rows if r["records_every_entry"]})
    seal = seal or {}
    kind = seal.get("type") or None
    return {
        "summary": {
            "audit_devices_total": None if rows is None else len(rows),
            "audit_destinations_with_every_entry": full,
            "audit_devices_by_type": tally(rows, "type"),
            "audit_devices_local": count(rows, "local"),
            "audit_devices_log_raw": count(rows, "log_raw"),
            "audit_devices_accessor_in_clear": count(rows, "hmac_accessor", False),
            "audit_devices_filtered": count(rows, "filtered"),
            "audit_devices_excluding_fields": count(rows, "excludes_fields"),
            "seal_type": kind,
            "auto_unseal": None if kind is None else kind != "shamir",
            "key_shares": seal.get("n"),
            "key_threshold": seal.get("t"),
            "storage_type": seal.get("storage_type") or None,
        },
        "audit_devices": rows,
    }


def collect(client, _settings):
    seal = client.status("sys/seal-status")
    return build(client.get("sys/audit", "read and sudo"), seal)


if __name__ == "__main__":
    sys.exit(run(NAME, collect, lambda _settings: build(None, None)))

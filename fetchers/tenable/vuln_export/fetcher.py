#!/usr/bin/env python3
"""
Tenable VM Vulnerability Export: bulk-export all vulnerabilities via POST /vulns/export
and write them as a flat CSV — one row per finding, no nested objects.

Steps:
  1. POST /vulns/export  — initiate export, receive export_uuid.
  2. Poll GET /vulns/export/{uuid}/status until status == "FINISHED".
  3. GET /vulns/export/{uuid}/chunks  — list of available chunk IDs.
  4. GET /vulns/export/{uuid}/chunks/{chunk_id}  — download each chunk (JSON array).
  5. Flatten every vulnerability record and write as CSV.

Flattening rules (no data loss):
  - Nested dicts  → underscore-joined keys  (e.g. asset.ipv4 → asset_ipv4)
  - Arrays of scalars → comma-joined string  (e.g. ["CVE-1","CVE-2"] → "CVE-1, CVE-2")
  - Arrays of dicts  → JSON string           (e.g. plugin.xrefs)

Output: $EVIDENCE_DIR/tenable_vuln_export.csv
Required env: TENABLE_ACCESS_KEY, TENABLE_SECRET_KEY
Optional env: TENABLE_API_BASE_URL, TENABLE_SSL_VERIFY, TENABLE_EXPORT_TIMEOUT_SECONDS,
              TENABLE_EXPORT_POLL_SECONDS
"""
from __future__ import annotations

import csv
import json
import logging
import os
import sys
import time
from pathlib import Path

import requests
from dotenv import load_dotenv

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "_lib"))

from fetcher_status import report_failure  # noqa: E402
from tenable_export import (  # noqa: E402
    TenableError,
    base_url,
    install_sigterm_handler,
    run_main,
    send,
    ssl_verify,
)

NAME = "tenable_vuln_export"
logger = logging.getLogger(NAME)

DEFAULT_EXPORT_TIMEOUT = 3600
DEFAULT_POLL_SECONDS = 15
MAX_EXPORT_TIMEOUT = 7200

# Named columns that always appear first in the CSV for readability.
LEADING_COLUMNS = [
    "finding_id",
    "state",
    "severity",
    "severity_id",
    "first_found",
    "last_found",
    "last_fixed",
    "asset_uuid",
    "asset_hostname",
    "asset_ipv4",
    "asset_ipv6",
    "asset_fqdn",
    "asset_netbios_name",
    "asset_operating_system",
    "asset_device_type",
    "asset_mac_address",
    "asset_network_id",
    "plugin_id",
    "plugin_name",
    "plugin_family",
    "plugin_synopsis",
    "plugin_description",
    "plugin_solution",
    "plugin_risk_factor",
    "plugin_cvss_base_score",
    "plugin_cvss3_base_score",
    "plugin_vpr_score",
    "plugin_exploit_available",
    "plugin_patch_publication_date",
    "plugin_publication_date",
    "plugin_modification_date",
    "port_port",
    "port_protocol",
    "port_service",
    "scan_uuid",
    "scan_started_at",
    "scan_completed_at",
    "output",
]


def _headers() -> dict:
    access_key = os.environ.get("TENABLE_ACCESS_KEY", "").strip()
    secret_key = os.environ.get("TENABLE_SECRET_KEY", "").strip()
    if not access_key or not secret_key:
        raise TenableError(
            "TENABLE_ACCESS_KEY and TENABLE_SECRET_KEY must both be set", "bad_config"
        )
    return {
        "X-ApiKeys": f"accessKey={access_key}; secretKey={secret_key}",
        "Accept": "application/json",
        "Content-Type": "application/json",
        "User-Agent": f"Integration/1.0 (Paramify; paramify-fetchers; {NAME})",
    }


def _timeout() -> float:
    raw = os.environ.get("TENABLE_EXPORT_TIMEOUT_SECONDS", "").strip()
    if not raw:
        return DEFAULT_EXPORT_TIMEOUT
    try:
        value = float(raw)
    except ValueError:
        value = -1.0
    if not value > 0 or value > MAX_EXPORT_TIMEOUT:
        raise TenableError(
            f"TENABLE_EXPORT_TIMEOUT_SECONDS must be a positive number up to "
            f"{MAX_EXPORT_TIMEOUT} (got {raw!r})",
            "bad_config",
        )
    return value


def _poll() -> float:
    raw = os.environ.get("TENABLE_EXPORT_POLL_SECONDS", "").strip()
    if not raw:
        return DEFAULT_POLL_SECONDS
    try:
        value = float(raw)
    except ValueError:
        value = -1.0
    if not value > 0:
        raise TenableError(
            f"TENABLE_EXPORT_POLL_SECONDS must be a positive number (got {raw!r})",
            "bad_config",
        )
    return value


def _check(resp: requests.Response, what: str) -> None:
    if resp.status_code == 200:
        return
    if resp.status_code == 401:
        raise TenableError(
            f"{what}: Tenable rejected the API keys (HTTP 401). Check that "
            "TENABLE_API_BASE_URL matches your platform (fedcloud vs cloud).",
            "auth_failed",
        )
    if resp.status_code == 403:
        raise TenableError(
            f"{what}: access denied (HTTP 403). The API key user needs the "
            "vulnerability export permission.",
            "not_authorized",
        )
    try:
        body = " ".join(resp.text[:300].split())
    except Exception:  # noqa: BLE001
        body = "<unreadable>"
    raise TenableError(f"{what} failed (HTTP {resp.status_code}): {body}")


# ------------------------------------------------------------------ flattening

def _collapse_newlines(s: str) -> str:
    """Replace newlines and carriage returns with a space so each row stays one line."""
    return " ".join(s.splitlines())


def _flatten_value(value) -> str:
    """Stringify a leaf value with no data loss."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return str(value).lower()
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return _collapse_newlines(value)
    if isinstance(value, list):
        # Scalars only → human-readable join; any dict in the list → JSON.
        if all(isinstance(i, (str, int, float, bool, type(None))) for i in value):
            return ", ".join(str(i) for i in value if i is not None)
        return _collapse_newlines(json.dumps(value))
    if isinstance(value, dict):
        return _collapse_newlines(json.dumps(value))
    return str(value)


def _flatten_record(record: dict, prefix: str = "", sep: str = "_") -> dict[str, str]:
    """Recursively flatten a nested dict into {column: str_value}."""
    out: dict[str, str] = {}
    for k, v in record.items():
        key = f"{prefix}{sep}{k}" if prefix else k
        if isinstance(v, dict):
            out.update(_flatten_record(v, key, sep))
        else:
            out[key] = _flatten_value(v)
    return out


def _column_order(all_keys: set[str]) -> list[str]:
    """Leading columns first (if present), then remaining columns sorted."""
    leading = [c for c in LEADING_COLUMNS if c in all_keys]
    rest = sorted(all_keys - set(leading))
    return leading + rest


# ------------------------------------------------------------------ API calls

def initiate_export(api: str, headers: dict, verify) -> str:
    resp = send("POST", f"{api}/vulns/export", "vuln export initiation", headers,
                verify=verify, json={"num_assets": 500})
    _check(resp, "vuln export initiation")
    try:
        export_uuid = resp.json().get("export_uuid", "")
    except ValueError:
        raise TenableError("vuln export initiation: response is not JSON")
    if not export_uuid:
        raise TenableError("vuln export initiation: response has no export_uuid")
    logger.info("Export initiated: uuid=%s", export_uuid)
    return export_uuid


def wait_for_export(api: str, headers: dict, verify, uuid: str,
                    timeout: float, poll: float) -> list[int]:
    deadline = time.monotonic() + timeout
    url = f"{api}/vulns/export/{uuid}/status"
    while True:
        resp = send("GET", url, "vuln export status", headers, verify=verify)
        _check(resp, "vuln export status")
        try:
            body = resp.json()
        except ValueError:
            raise TenableError("vuln export status: response is not JSON")
        status = body.get("status", "")
        chunks = body.get("chunks_available", [])
        logger.info("Export %s status=%s chunks_available=%d", uuid, status, len(chunks))
        if status == "FINISHED":
            return chunks
        if status in {"ERROR", "CANCELLED"}:
            raise TenableError(f"vuln export {uuid} failed with status {status!r}")
        if time.monotonic() + poll > deadline:
            raise TenableError(
                f"vuln export {uuid} did not finish within {timeout:g} seconds",
                "target_unreachable",
            )
        time.sleep(poll)


def download_chunks(api: str, headers: dict, verify, uuid: str,
                    chunk_ids: list[int]) -> list[dict]:
    vulns: list[dict] = []
    for chunk_id in chunk_ids:
        url = f"{api}/vulns/export/{uuid}/chunks/{chunk_id}"
        resp = send("GET", url, f"vuln chunk {chunk_id}", headers, verify=verify)
        _check(resp, f"vuln chunk {chunk_id}")
        try:
            chunk = resp.json()
        except ValueError:
            raise TenableError(f"vuln chunk {chunk_id}: response is not JSON")
        if not isinstance(chunk, list):
            raise TenableError(
                f"vuln chunk {chunk_id}: expected a list, got {type(chunk).__name__}"
            )
        vulns.extend(chunk)
        logger.info("Downloaded chunk %d: %d vulnerabilities", chunk_id, len(chunk))
    return vulns


# ------------------------------------------------------------------ CSV writer

def vulns_to_csv(vulns: list[dict], dest: Path) -> int:
    """Flatten all vulnerability records and write to dest as CSV.

    Writes to <dest>.part and renames on completion so a failed run never
    leaves a truncated file.
    """
    flat = [_flatten_record(v) for v in vulns]
    all_keys: set[str] = set()
    for row in flat:
        all_keys.update(row.keys())
    columns = _column_order(all_keys)

    tmp = dest.with_name(dest.name + ".part")
    try:
        with tmp.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=columns, restval="",
                                    extrasaction="ignore")
            writer.writeheader()
            for row in flat:
                writer.writerow(row)
        tmp.replace(dest)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return len(flat)


# ------------------------------------------------------------------ entry point

def collect(output_dir: Path) -> Path:
    api = base_url()
    headers = _headers()
    verify = ssl_verify()
    timeout = _timeout()
    poll = _poll()

    uuid = initiate_export(api, headers, verify)
    chunk_ids = wait_for_export(api, headers, verify, uuid, timeout, poll)

    if not chunk_ids:
        logger.warning("Export %s returned no chunks — no vulnerabilities found", uuid)

    vulns = download_chunks(api, headers, verify, uuid, chunk_ids)
    logger.info("Total vulnerabilities exported: %d", len(vulns))

    output_dir.mkdir(parents=True, exist_ok=True)
    dest = output_dir / f"{NAME}.csv"
    rows = vulns_to_csv(vulns, dest)
    logger.info("Evidence saved to %s (%d rows)", dest, rows)
    return dest


def main() -> int:
    return run_main(collect)


if __name__ == "__main__":
    install_sigterm_handler()
    raise SystemExit(main())

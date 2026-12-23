#!/usr/bin/env python3
"""Qualys SSL Labs API v4 TLS/SSL grade, certificate expiry, and vulnerability scan."""

import json
import logging
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests
from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
from fetcher_status import report_failure  # noqa: E402

logger = logging.getLogger("ssllabs_tls_scan")

API_V4_URL = "https://api.ssllabs.com/api/v4/analyze"
POLL_INTERVAL_SECS = 30
MAX_POLL_ATTEMPTS = 40  # ~20 minutes max per host
INITIAL_REQUEST_CAPACITY_RETRIES = 3
INITIAL_REQUEST_BACKOFF_SECS = (45, 90, 180)

FORWARD_SECRECY_LABELS = {
    1: "With some browsers (WEAK)",
    2: "With modern browsers",
    4: "Yes (with most browsers) ROBUST",
}

# Lower rank is stronger; overall_grade picks the weakest endpoint grade.
GRADE_RANK = {
    "A+": 0,
    "A": 1,
    "A-": 2,
    "B": 3,
    "C": 4,
    "D": 5,
    "E": 6,
    "F": 7,
    "T": 8,
    "M": 9,
}


def current_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"Missing required env var: {name}")
    return value


def _api_error_messages_from_json(data: Any) -> Optional[str]:
    if not isinstance(data, dict):
        return None
    errs = data.get("errors")
    if not isinstance(errs, list):
        return None
    parts = [str(item["message"]) for item in errs if isinstance(item, dict) and item.get("message")]
    return " ".join(parts) if parts else None


def describe_ssl_labs_http_error(status_code: int, response: requests.Response) -> str:
    api_msg = None
    try:
        api_msg = _api_error_messages_from_json(response.json())
    except (json.JSONDecodeError, ValueError):
        pass
    snippet = (response.text or "").strip()[:400]

    if status_code == 529:
        core = (
            "Qualys SSL Labs returned HTTP 529 (service at capacity). Their public scan API is temporarily "
            "overloaded; this is not caused by your certificates or credentials."
        )
        return f"{core} {api_msg}".strip() if api_msg else core
    if status_code == 429:
        core = (
            "HTTP 429 from SSL Labs (too many requests). Wait several minutes, reduce how many hosts you scan "
            "at once, or run again later."
        )
        return f"{core} Details: {api_msg}" if api_msg else core
    if status_code == 503:
        core = "HTTP 503 from SSL Labs (service unavailable). Try again later."
        return f"{core} {api_msg}".strip() if api_msg else core

    if api_msg:
        return f"HTTP {status_code}: {api_msg}"
    if snippet:
        return f"HTTP {status_code}: {snippet}"
    return f"HTTP {status_code} (no response body)"


def _failure_code_for_status(http_status: Optional[int], status: str) -> str:
    if http_status in (429, 529):
        return "rate_limited"
    if http_status == 400:
        return "bad_config"
    if http_status in (401, 403):
        return "auth_failed"
    if http_status == 503 or status == "timeout":
        return "target_unreachable"
    return "partial_failure"


def analyze_host(host: str, email: str) -> Dict[str, Any]:
    headers = {"email": email}
    params = {
        "host": host,
        "publish": "off",
        "startNew": "on",
        "all": "done",
        "ignoreMismatch": "on",
    }

    response: Optional[requests.Response] = None
    for attempt in range(INITIAL_REQUEST_CAPACITY_RETRIES + 1):
        try:
            response = requests.get(API_V4_URL, params=params, headers=headers, timeout=30)
        except requests.exceptions.RequestException as e:
            return {"status": "error", "host": host, "message": str(e), "error_type": type(e).__name__}

        if response.status_code in (200, 400):
            break

        if response.status_code in (429, 529, 503) and attempt < INITIAL_REQUEST_CAPACITY_RETRIES:
            wait = INITIAL_REQUEST_BACKOFF_SECS[min(attempt, len(INITIAL_REQUEST_BACKOFF_SECS) - 1)]
            logger.warning(
                "%s: temporary SSL Labs API limit (HTTP %d); waiting %ds before retry %d/%d",
                host,
                response.status_code,
                wait,
                attempt + 1,
                INITIAL_REQUEST_CAPACITY_RETRIES,
            )
            time.sleep(wait)
            continue

        msg = describe_ssl_labs_http_error(response.status_code, response)
        return {
            "status": "error",
            "host": host,
            "message": msg,
            "http_status": response.status_code,
            "error_type": "HTTPError",
        }

    assert response is not None
    try:
        data = response.json()
    except (json.JSONDecodeError, ValueError) as e:
        return {
            "status": "error",
            "host": host,
            "message": f"Invalid JSON from SSL Labs (HTTP {response.status_code}): {e}",
            "http_status": response.status_code,
            "error_type": type(e).__name__,
        }

    if "errors" in data:
        api_msg = _api_error_messages_from_json(data) or str(data["errors"])
        return {
            "status": "error",
            "host": host,
            "message": api_msg,
            "http_status": response.status_code,
            "error_type": "APIError",
        }

    params.pop("startNew")
    attempts = 0
    while data.get("status") not in ("READY", "ERROR") and attempts < MAX_POLL_ATTEMPTS:
        time.sleep(POLL_INTERVAL_SECS)
        attempts += 1

        try:
            response = requests.get(API_V4_URL, params=params, headers=headers, timeout=30)
        except requests.exceptions.RequestException as e:
            return {"status": "error", "host": host, "message": str(e), "error_type": type(e).__name__}

        if response.status_code in (429, 529, 503):
            logger.warning("%s: poll hit HTTP %d; waiting %ds", host, response.status_code, POLL_INTERVAL_SECS)
            time.sleep(POLL_INTERVAL_SECS)
            continue

        if response.status_code != 200:
            msg = describe_ssl_labs_http_error(response.status_code, response)
            return {
                "status": "error",
                "host": host,
                "message": msg,
                "http_status": response.status_code,
                "error_type": "HTTPError",
            }

        try:
            data = response.json()
        except (json.JSONDecodeError, ValueError) as e:
            return {
                "status": "error",
                "host": host,
                "message": f"Invalid JSON during poll (HTTP {response.status_code}): {e}",
                "http_status": response.status_code,
                "error_type": type(e).__name__,
            }

        if "errors" in data:
            api_msg = _api_error_messages_from_json(data) or str(data["errors"])
            return {
                "status": "error",
                "host": host,
                "message": api_msg,
                "http_status": response.status_code,
                "error_type": "APIError",
            }

    if data.get("status") == "ERROR":
        return {
            "status": "error",
            "host": host,
            "message": data.get("statusMessage") or "SSL Labs reported scan ERROR",
            "error_type": "ScanError",
        }

    if data.get("status") != "READY":
        return {
            "status": "timeout",
            "host": host,
            "message": "Scan did not complete in time",
            "error_type": "TimeoutError",
        }

    return data


def summarize_endpoint(ep: Dict[str, Any]) -> Dict[str, Any]:
    details = ep.get("details") or {}
    supported_protocols = {
        f"{p['name']} {p['version']}"
        for p in details.get("protocols", [])
        if isinstance(p, dict) and p.get("name") and p.get("version")
    }
    fs_val = details.get("forwardSecrecy", 0)

    return {
        "ip": ep.get("ipAddress"),
        "grade": ep.get("grade"),
        "has_warnings": ep.get("hasWarnings", False),
        "forward_secrecy": FORWARD_SECRECY_LABELS.get(fs_val, str(fs_val)),
        "vulnerabilities": {
            "heartbleed": details.get("heartbleed", False),
            "poodle_ssl": details.get("poodle", False),
            "poodle_tls": details.get("poodleTls", 1) != 1,
            "beast": details.get("vulnBeast", False),
            "freak": details.get("freak", False),
            "drown": details.get("drownVulnerable", False),
            "open_ssl_ccs": details.get("openSslCcs", 1) != 1,
            "lucky_minus20": details.get("openSSLLuckyMinus20", 1) != 1,
        },
        "rc4": {
            "supports_rc4": details.get("supportsRc4", False),
            "rc4_with_modern": details.get("rc4WithModern", False),
            "rc4_only": details.get("rc4Only", False),
        },
        "protocols": {
            "tls_1_3": "TLS 1.3" in supported_protocols,
            "tls_1_2": "TLS 1.2" in supported_protocols,
            "tls_1_1_insecure": "TLS 1.1" in supported_protocols,
            "tls_1_0_insecure": "TLS 1.0" in supported_protocols,
            "ssl_3_0_insecure": "SSL 3.0" in supported_protocols,
            "ssl_2_0_insecure": "SSL 2.0" in supported_protocols,
        },
    }


def cert_expiry_date(data: Dict[str, Any]) -> Optional[str]:
    certs = data.get("certs") or []
    if not certs:
        return None
    not_after = certs[0].get("notAfter")
    if not not_after:
        return None
    # SSL Labs returns 13-digit epoch milliseconds.
    return datetime.fromtimestamp(float(str(not_after)[:10]), timezone.utc).strftime("%Y-%m-%d")


def endpoint_passes(ep_summary: Dict[str, Any]) -> bool:
    if ep_summary.get("grade", "?") not in ("A", "A+", "A-"):
        return False
    vulns = ep_summary.get("vulnerabilities", {})
    if any(vulns.values()):
        return False
    protocols = ep_summary.get("protocols", {})
    if (
        protocols.get("tls_1_0_insecure")
        or protocols.get("ssl_3_0_insecure")
        or protocols.get("ssl_2_0_insecure")
    ):
        return False
    return True


def worst_grade(grades: List[str]) -> str:
    if not grades:
        return "?"
    return max(grades, key=lambda g: GRADE_RANK.get(g, 99))


def run_scan(hosts: List[str], email: str) -> Tuple[Dict[str, Any], Optional[str]]:
    host_results: List[Dict[str, Any]] = []
    api_failures: List[Dict[str, Any]] = []
    failure_code: Optional[str] = None
    hosts_passing = 0
    hosts_failing = 0

    for host in hosts:
        raw = analyze_host(host, email)

        if raw.get("status") in ("error", "timeout"):
            msg = raw.get("message") or "Unknown SSL Labs error"
            api_failures.append(
                {
                    "operation": f"analyze {host}",
                    "type": raw.get("error_type") or "ScanError",
                    "message": msg,
                }
            )
            if failure_code is None:
                failure_code = _failure_code_for_status(raw.get("http_status"), raw["status"])
            host_results.append({"host": host, "status": raw["status"], "message": msg})
            continue

        expiry = cert_expiry_date(raw)
        endpoints = [summarize_endpoint(ep) for ep in raw.get("endpoints", [])]
        grades = [ep["grade"] for ep in endpoints if ep.get("grade")]
        overall_grade = worst_grade(grades)
        host_pass = bool(endpoints) and all(endpoint_passes(ep) for ep in endpoints)

        if host_pass:
            hosts_passing += 1
        else:
            hosts_failing += 1

        host_results.append(
            {
                "host": host,
                "status": "success",
                "pass": host_pass,
                "overall_grade": overall_grade,
                "cert_expiry": expiry,
                "endpoints": endpoints,
            }
        )

    partial_failure = bool(api_failures)
    all_pass = (not partial_failure) and (hosts_failing == 0) and (hosts_passing == len(hosts))
    if partial_failure:
        overall_status = "error"
    elif all_pass:
        overall_status = "success"
    else:
        overall_status = "issues_found"

    summary = {
        "total_hosts": len(hosts),
        "hosts_scanned_ok": None if partial_failure else (hosts_passing + hosts_failing),
        "hosts_passing": None if partial_failure else hosts_passing,
        "hosts_failing": None if partial_failure else hosts_failing,
        "hosts_with_errors": len(api_failures),
        "all_hosts_pass": None if partial_failure else all_pass,
    }

    evidence = {
        "status": overall_status,
        "hosts_scanned": len(hosts),
        "results": host_results,
        "analysis": {
            "all_hosts_pass": all_pass,
            "grades": {r["host"]: r.get("overall_grade") for r in host_results},
            "cert_expiries": {r["host"]: r.get("cert_expiry") for r in host_results},
            "failing_hosts": [r["host"] for r in host_results if not r.get("pass", False)],
        },
        "summary": summary,
        "metadata": {
            "partial_failure": partial_failure,
            "api_failures": api_failures,
        },
        "retrieved_at": current_timestamp(),
    }
    return evidence, failure_code


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    output_dir.mkdir(parents=True, exist_ok=True)

    try:
        email = get_env("SSLLABS_EMAIL")
        hosts_raw = get_env("SSLLABS_HOSTS")
    except RuntimeError as e:
        report_failure(str(e), "bad_config")
        return 1

    hosts = [h.strip() for h in hosts_raw.split(",") if h.strip()]
    if not hosts:
        msg = "SSLLABS_HOSTS is empty"
        report_failure(msg, "bad_config")
        return 1

    evidence, failure_code = run_scan(hosts, email)

    output_path = output_dir / "ssllabs_tls_scan.json"
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(evidence, f, indent=2, default=str)
    logger.info("Evidence saved to %s", output_path)

    api_failures = evidence["metadata"]["api_failures"]
    if api_failures:
        detail = "; ".join(f"{f['operation']}: {f['message']}" for f in api_failures[:3])
        msg = f"{len(api_failures)} SSL Labs scan failure(s): {detail}"
        report_failure(msg, failure_code or "partial_failure")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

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

logger = logging.getLogger("web_tls_scan")

API_V4_URL = "https://api.ssllabs.com/api/v4/analyze"
API_V4_INFO_URL = "https://api.ssllabs.com/api/v4/info"
TERMS_URL = "https://www.ssllabs.com/downloads/Qualys_SSL_Labs_Terms_of_Use.pdf"
POLL_INTERVAL_SECS = 30
MAX_POLL_ATTEMPTS = 40  # ~20 minutes max per host
REQUEST_TIMEOUT_SECS = 30
# runtime.timeout is 1800 s, and the runner kills the fetcher there with no evidence written. Stop
# scanning early enough for a last slow request (connect, then read) and the evidence write.
RUN_BUDGET_SECS = 1710
# A fresh scan takes at least about a minute, so don't start one with less time than this left.
MIN_SCAN_SECS = 60
INITIAL_REQUEST_CAPACITY_RETRIES = 3
INITIAL_REQUEST_BACKOFF_SECS = (45, 90, 180)

_monotonic = time.monotonic

# forwardSecrecy is a bitmask; the highest bit set is the strongest support seen.
FORWARD_SECRECY_LABELS = {
    0: "No",
    1: "With some browsers (WEAK)",
    2: "With modern browsers",
    4: "Yes (with most browsers) ROBUST",
}

# SSL Labs reports these tests as numbers. Every value not listed (0 unknown, -1 test failed,
# -2 TLS not supported, -3 timeout) is inconclusive and recorded as null.
POODLE_TLS_RESULTS = {1: False, 2: True}
# 2 is "possibly vulnerable, but not exploitable", which still counts as a finding.
OPENSSL_CCS_RESULTS = {1: False, 2: True, 3: True}
LUCKY_MINUS20_RESULTS = {1: False, 2: True}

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


def _scan_failure(
    host: str,
    message: str,
    error_type: str,
    *,
    status: str = "error",
    http_status: Optional[int] = None,
    code: Optional[str] = None,
) -> Dict[str, Any]:
    return {
        "status": status,
        "host": host,
        "message": message,
        "error_type": error_type,
        "code": code or _failure_code_for_status(http_status, status),
    }


def _network_failure(host: str, exc: requests.exceptions.RequestException) -> Dict[str, Any]:
    unreachable = isinstance(exc, (requests.exceptions.ConnectionError, requests.exceptions.Timeout))
    return _scan_failure(
        host, str(exc), type(exc).__name__, code="target_unreachable" if unreachable else None
    )


def _http_failure(host: str, response: requests.Response) -> Dict[str, Any]:
    return _scan_failure(
        host,
        describe_ssl_labs_http_error(response.status_code, response),
        "HTTPError",
        http_status=response.status_code,
    )


def _scan_timeout(host: str, message: str, last_poll_failure: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """A scan that never finished, with the reason its last poll failed, if it did."""
    if last_poll_failure:
        message = f"{message}; the last poll failed: {last_poll_failure['message']}"
    code = last_poll_failure["code"] if last_poll_failure else None
    return _scan_failure(host, message, "TimeoutError", status="timeout", code=code)


def _read_response(host: str, response: requests.Response) -> Tuple[Dict[str, Any], Optional[Dict[str, Any]]]:
    """The JSON object in a response, or the failure it reports."""
    try:
        data = response.json()
    except (json.JSONDecodeError, ValueError) as e:
        return {}, _scan_failure(
            host,
            f"Invalid JSON from SSL Labs (HTTP {response.status_code}): {e}",
            type(e).__name__,
            http_status=response.status_code,
        )
    if "errors" in data:
        api_msg = _api_error_messages_from_json(data) or str(data["errors"])
        return {}, _scan_failure(host, api_msg, "APIError", http_status=response.status_code)
    return data, None


def _get_with_retries(
    subject: str, url: str, params: Optional[Dict[str, str]], headers: Dict[str, str], deadline: float
) -> Tuple[Optional[requests.Response], Optional[Dict[str, Any]]]:
    """A 200 or 400 response, or the failure left once capacity and network errors were retried."""
    for attempt in range(INITIAL_REQUEST_CAPACITY_RETRIES + 1):
        try:
            response = requests.get(url, params=params, headers=headers, timeout=REQUEST_TIMEOUT_SECS)
        except requests.exceptions.RequestException as e:
            failure = _network_failure(subject, e)
            reason = type(e).__name__
        else:
            if response.status_code in (200, 400):
                return response, None
            failure = _http_failure(subject, response)
            if response.status_code not in (429, 529, 503):
                return None, failure
            reason = f"HTTP {response.status_code}"

        if attempt == INITIAL_REQUEST_CAPACITY_RETRIES:
            break
        wait = INITIAL_REQUEST_BACKOFF_SECS[min(attempt, len(INITIAL_REQUEST_BACKOFF_SECS) - 1)]
        if _monotonic() + wait > deadline:
            break
        logger.warning(
            "%s: SSL Labs request failed (%s); waiting %ds before retry %d/%d",
            subject,
            reason,
            wait,
            attempt + 1,
            INITIAL_REQUEST_CAPACITY_RETRIES,
        )
        time.sleep(wait)
    return None, failure


def _notice(text: str) -> None:
    print(f"NOTICE: {' '.join(text.split())}", flush=True)


def show_terms_and_messages(email: str, deadline: float) -> Optional[Dict[str, Any]]:
    """Print what the SSL Labs terms require an open source tool to show before it submits a scan.

    That is the terms, the fact that Qualys runs the scan and receives the data, and every message
    from the info request. `paramify run` shows a fetcher's stdout line only when it starts with
    NOTICE. Returns the failure if the messages could not be read: then no scan may be submitted.
    """
    _notice(f"This fetcher uses the Qualys SSL Labs API. Its terms and conditions apply: {TERMS_URL}")
    _notice("Scan only hosts whose owners have given you permission.")
    _notice(
        "It works by sending assessment requests to remote SSL Labs servers. Your information, such as "
        "the host names you scan and your registered email address, is shared with Qualys."
    )
    response, failure = _get_with_retries("info", API_V4_INFO_URL, None, {"email": email}, deadline)
    if response is None:
        return failure
    info, failure = _read_response("info", response)
    if failure:
        return failure
    messages = info.get("messages") or []
    for message in messages:
        _notice(f"Message from SSL Labs: {message}")
    if not messages:
        _notice("SSL Labs sent no service messages.")
    return None


def analyze_host(host: str, email: str, deadline: float) -> Dict[str, Any]:
    if _monotonic() + MIN_SCAN_SECS > deadline:
        return _scan_failure(
            host, "Not scanned: the time limit for the run was reached", "TimeoutError", status="timeout"
        )

    headers = {"email": email}
    params = {
        "host": host,
        "publish": "off",
        "startNew": "on",
        "all": "done",
        "ignoreMismatch": "on",
    }

    response, failure = _get_with_retries(host, API_V4_URL, params, headers, deadline)
    if response is None:
        assert failure is not None
        return failure
    data, read_failure = _read_response(host, response)
    if read_failure:
        return read_failure

    params.pop("startNew")
    attempts = 0
    last_poll_failure: Optional[Dict[str, Any]] = None
    while data.get("status") not in ("READY", "ERROR") and attempts < MAX_POLL_ATTEMPTS:
        if _monotonic() + POLL_INTERVAL_SECS > deadline:
            return _scan_timeout(
                host, "Scan did not complete before the time limit for the run", last_poll_failure
            )
        time.sleep(POLL_INTERVAL_SECS)
        attempts += 1

        # The scan keeps running at Qualys whatever happens to one poll, so try again at the next one.
        try:
            response = requests.get(API_V4_URL, params=params, headers=headers, timeout=REQUEST_TIMEOUT_SECS)
        except requests.exceptions.RequestException as e:
            last_poll_failure = _network_failure(host, e)
            logger.warning("%s: poll failed (%s); trying again at the next poll", host, type(e).__name__)
            continue

        if response.status_code in (429, 529, 503):
            last_poll_failure = _http_failure(host, response)
            logger.warning("%s: poll hit HTTP %d; trying again at the next poll", host, response.status_code)
            continue

        if response.status_code != 200:
            return _http_failure(host, response)

        data, read_failure = _read_response(host, response)
        if read_failure:
            return read_failure
        last_poll_failure = None

    if data.get("status") == "ERROR":
        return _scan_failure(host, data.get("statusMessage") or "SSL Labs reported scan ERROR", "ScanError")

    if data.get("status") != "READY":
        return _scan_timeout(host, "Scan did not complete in time", last_poll_failure)

    return data


def forward_secrecy_label(value: Optional[int]) -> Optional[str]:
    if value is None:
        return None
    return FORWARD_SECRECY_LABELS[max((bit for bit in (1, 2, 4) if value & bit), default=0)]


def endpoint_tested(ep: Dict[str, Any]) -> bool:
    """Whether SSL Labs finished testing this endpoint. A host can be READY while one endpoint is not."""
    return ep.get("statusMessage") == "Ready" and bool((ep.get("details") or {}).get("protocols"))


def summarize_endpoint(ep: Dict[str, Any], certs: List[Dict[str, Any]]) -> Dict[str, Any]:
    """One endpoint's results. A value SSL Labs did not establish is null, never false."""
    tested = endpoint_tested(ep)
    details = (ep.get("details") or {}) if tested else {}
    supported_protocols = {
        f"{p['name']} {p['version']}"
        for p in details.get("protocols", [])
        if isinstance(p, dict) and p.get("name") and p.get("version")
    }

    def offers(protocol: str) -> Optional[bool]:
        return protocol in supported_protocols if tested else None

    drown = details.get("drownVulnerable")
    if not drown and details.get("drownErrors"):
        drown = None

    return {
        "ip": ep.get("ipAddress"),
        "status_message": ep.get("statusMessage"),
        "tested": tested,
        "grade": ep.get("grade"),
        "has_warnings": ep.get("hasWarnings") if tested else None,
        "cert_expiry": cert_expiry_date(details, certs),
        "forward_secrecy": forward_secrecy_label(details.get("forwardSecrecy")),
        "vulnerabilities": {
            "heartbleed": details.get("heartbleed"),
            "poodle_ssl": details.get("poodle"),
            "poodle_tls": POODLE_TLS_RESULTS.get(details.get("poodleTls")),
            "beast": details.get("vulnBeast"),
            "freak": details.get("freak"),
            "drown": drown,
            "open_ssl_ccs": OPENSSL_CCS_RESULTS.get(details.get("openSslCcs")),
            "lucky_minus20": LUCKY_MINUS20_RESULTS.get(details.get("openSSLLuckyMinus20")),
        },
        "rc4": {
            "supports_rc4": details.get("supportsRc4"),
            "rc4_with_modern": details.get("rc4WithModern"),
            "rc4_only": details.get("rc4Only"),
        },
        "protocols": {
            "tls_1_3": offers("TLS 1.3"),
            "tls_1_2": offers("TLS 1.2"),
            "tls_1_1_insecure": offers("TLS 1.1"),
            "tls_1_0_insecure": offers("TLS 1.0"),
            "ssl_3_0_insecure": offers("SSL 3.0"),
            "ssl_2_0_insecure": offers("SSL 2.0"),
        },
    }


def cert_expiry_date(details: Dict[str, Any], certs: List[Dict[str, Any]]) -> Optional[str]:
    """The earliest expiry among the server certificates an endpoint presents.

    An endpoint has one chain per certificate (RSA and ECDSA, say), each listed server certificate
    first. A noSni chain is only served to clients that don't name the host, so it is left out.
    """
    not_after = {c.get("id"): c.get("notAfter") for c in certs}
    leaf_ids = [
        chain["certIds"][0]
        for chain in details.get("certChains") or []
        if chain.get("certIds") and not chain.get("noSni")
    ]
    expiries = [not_after[i] for i in leaf_ids if not_after.get(i)]
    if not expiries:
        return None
    # SSL Labs returns epoch milliseconds.
    return datetime.fromtimestamp(min(expiries) / 1000, timezone.utc).strftime("%Y-%m-%d")


def endpoint_passes(ep_summary: Dict[str, Any]) -> bool:
    """The baseline for a tested endpoint. An inconclusive (null) vulnerability test is not a finding."""
    if ep_summary["grade"] not in ("A", "A+", "A-"):
        return False
    if any(ep_summary["vulnerabilities"].values()):
        return False
    return not any(offered for name, offered in ep_summary["protocols"].items() if name.endswith("_insecure"))


def worst_grade(grades: List[str]) -> str:
    if not grades:
        return "?"
    return max(grades, key=lambda g: GRADE_RANK.get(g, 99))


def run_scan(hosts: List[str], email: str) -> Tuple[Dict[str, Any], Optional[str]]:
    deadline = _monotonic() + RUN_BUDGET_SECS
    info_failure = show_terms_and_messages(email, deadline)
    host_results: List[Dict[str, Any]] = []
    api_failures: List[Dict[str, Any]] = []
    failure_code: Optional[str] = None
    hosts_passing = 0
    hosts_failing = 0

    for host in hosts:
        if info_failure:
            reason = f"Not scanned: could not read the SSL Labs service messages first: {info_failure['message']}"
            raw = {**info_failure, "host": host, "message": reason}
        else:
            raw = analyze_host(host, email, deadline)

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
                failure_code = raw["code"]
            host_results.append({"host": host, "status": raw["status"], "message": msg})
            continue

        certs = raw.get("certs") or []
        endpoints = [summarize_endpoint(ep, certs) for ep in raw.get("endpoints") or []]
        tested = [ep for ep in endpoints if ep["tested"]]
        untested = [ep for ep in endpoints if not ep["tested"]]
        result: Dict[str, Any] = {
            "host": host,
            "status": "success",
            "pass": all(endpoint_passes(ep) for ep in tested),
            "overall_grade": worst_grade([ep["grade"] for ep in tested if ep["grade"]]),
            "cert_expiry": min((ep["cert_expiry"] for ep in tested if ep["cert_expiry"]), default=None),
            "endpoints": endpoints,
        }
        host_results.append(result)

        if untested or not endpoints:
            msg = "; ".join(
                f"endpoint {ep['ip']} was not tested: {ep['status_message'] or 'no details returned'}"
                for ep in untested
            ) or "SSL Labs returned no endpoints"
            api_failures.append({"operation": f"analyze {host}", "type": "EndpointNotTested", "message": msg})
            failure_code = failure_code or "partial_failure"
            # A tested endpoint that fails settles the host. Otherwise the result is unknown.
            result.update(status="incomplete", message=msg, overall_grade=None)
            result["pass"] = None if result["pass"] else False
        elif result["pass"]:
            hosts_passing += 1
        else:
            hosts_failing += 1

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
            "all_hosts_pass": summary["all_hosts_pass"],
            "grades": {r["host"]: r.get("overall_grade") for r in host_results},
            "cert_expiries": {r["host"]: r.get("cert_expiry") for r in host_results},
            "failing_hosts": [r["host"] for r in host_results if r.get("pass") is False],
            "error_hosts": [r["host"] for r in host_results if r["status"] != "success"],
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
        email = get_env("WEB_TLS_SCAN_EMAIL")
        hosts_raw = get_env("WEB_TLS_SCAN_HOSTS")
    except RuntimeError as e:
        report_failure(str(e), "bad_config")
        return 1

    hosts = [h.strip() for h in hosts_raw.split(",") if h.strip()]
    if not hosts:
        msg = "WEB_TLS_SCAN_HOSTS is empty"
        report_failure(msg, "bad_config")
        return 1

    evidence, failure_code = run_scan(hosts, email)

    output_path = output_dir / "web_tls_scan.json"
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

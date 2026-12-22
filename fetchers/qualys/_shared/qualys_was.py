"""Qualys WAS findings: the settings, the client and the complete read that the WAS reports share."""

from __future__ import annotations

import json
import logging
import os
import re
import time
from dataclasses import dataclass
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Callable

import requests

from qualys_client import QualysError, normalize_api_url
from qualys_report_client import env_bool, env_int, report_failure

SEARCH = "/qps/rest/3.0/search/was/finding"
COUNT = "/qps/rest/3.0/count/was/finding"
GET_ONE = "/qps/rest/3.0/get/was/finding/"
STATUSES = {"NEW", "ACTIVE", "REOPENED", "PROTECTED", "FIXED"}
TYPES = {"VULNERABILITY", "SENSITIVE_CONTENT", "INFORMATION_GATHERED"}
MAX_BODY = 64 * 1024 * 1024

# responseCode values that are not worth retrying, by fetcher status code.
FAILURES = {
    "INVALID_CREDENTIALS": "auth_failed",
    "UNAUTHORIZED": "not_authorized",
    "INVALID_REQUEST": "bad_config",
    "INVALID_URL": "bad_config",
    "NOT_FOUND": "bad_config",
    "OBJECT_NOT_FOUND": "bad_config",
}
# Platform-wide host limits (fetchers/_categories/qualys.yaml), env name to config key. They select hosts, not web apps.
HOST_LIMITS = {"QUALYS_HOST_IDS": "host_ids", "QUALYS_ASSET_GROUP_IDS": "asset_group_ids",
               "QUALYS_INCLUDE_TAGS": "include_tags", "QUALYS_EXCLUDE_TAGS": "exclude_tags"}


def keyword_list(name: str, raw: str, allowed: set[str]) -> list[str]:
    items = [v.strip().upper() for v in raw.split(",") if v.strip()]
    if not items or any(v not in allowed for v in items):
        raise QualysError(f"{name} must list values from {sorted(allowed)}", "bad_config")
    return sorted(set(items))


def tag_list(raw: str) -> list[str]:
    if not raw.strip():
        return []
    items = [v.strip() for v in raw.split(",") if v.strip()]
    if not items or any(not re.fullmatch(r"[1-9]\d*", v) for v in items):
        raise QualysError("QUALYS_WAS_TAG_IDS must be comma-separated tag IDs", "bad_config")
    return sorted(set(items), key=int)


def refuse_host_limits() -> None:
    limits = [f"{key} ({env})" for env, key in HOST_LIMITS.items() if os.environ.get(env, "").strip()]
    if limits:
        raise QualysError(f"Host limits select hosts, not web applications: {', '.join(limits)}. Set each to \"\" "
                          "in this fetcher's manifest config, which keeps them for the other Qualys fetchers, and "
                          "narrow web applications with webapp_tag_ids", "bad_config")


def count_of(value, what: str) -> int:
    if isinstance(value, bool) or not str(value).isdigit():
        raise QualysError(f"Qualys {what} has no numeric count")
    return int(value)


def criteria(statuses, types, tags) -> list[dict]:
    result = [
        {"field": "status", "operator": "IN", "value": ",".join(statuses)},
        {"field": "type", "operator": "IN", "value": ",".join(types)},
    ]
    if tags:
        result.append({"field": "webApp.tags.id", "operator": "IN", "value": ",".join(tags)})
    return result


def ignored(item: dict) -> bool:
    return str(item["Finding"].get("isIgnored", "false")).lower() == "true"


class WasClient:
    def __init__(self, base_url, username, password, *, private_host="", retries=3,
                 interval=1, session=None, sleep=None):
        self.base_url = normalize_api_url(base_url, private_host)
        if not username or not password:
            raise QualysError("QUALYS_USERNAME and QUALYS_PASSWORD are required", "bad_config")
        self.retries = retries
        self.interval = interval
        self.session = session or requests.Session()
        self.session.auth = (username, password)
        self.session.headers.update({
            "X-Requested-With": "paramify-fetchers",
            "Accept": "application/json",
            "Content-Type": "application/json",
        })
        self.sleep = sleep or time.sleep
        self._last = None

    def close(self):
        self.session.close()

    def post(self, path: str, body: dict) -> dict:
        return self._call(path, self.session.post, data=json.dumps(body))

    def get(self, path: str) -> dict:
        return self._call(path, self.session.get, headers={"Content-Type": None})

    def _call(self, path: str, send: Callable, **kwargs) -> dict:
        for attempt in range(self.retries + 1):
            if self._last is not None:
                self.sleep(max(0, self.interval - (time.monotonic() - self._last)))
            self._last = time.monotonic()
            headers, retry_code, cause = {}, "partial_failure", ""
            try:
                with send(self.base_url + path, timeout=(10, 300), allow_redirects=False, stream=True,
                          **kwargs) as resp:
                    headers = resp.headers
                    raw = read_bounded(resp)
                    if resp.status_code == 401:
                        raise QualysError(f"Qualys rejected the credentials at {path}", "auth_failed")
                    if resp.status_code == 403:
                        raise QualysError(f"Qualys refused access at {path}", "not_authorized")
                    if resp.status_code in {409, 429, 500, 502, 503, 504}:
                        retry_code = "rate_limited" if resp.status_code in {409, 429} else "partial_failure"
                        cause = f"HTTP {resp.status_code}"
                    elif resp.status_code != 200:
                        raise QualysError(f"Qualys request failed at {path} (HTTP {resp.status_code})",
                                          "bad_config" if resp.status_code == 400 else "partial_failure")
                    else:
                        payload = parse(raw, path)
                        code = payload.get("responseCode", "")
                        if code == "SUCCESS":
                            return payload
                        raise QualysError(f"Qualys returned {code or 'no responseCode'} at {path}",
                                          FAILURES.get(code, "partial_failure"))
            except requests.RequestException as exc:
                retry_code = "target_unreachable"
                cause = type(exc).__name__
            if attempt == self.retries:
                raise QualysError(f"Qualys request failed after {attempt + 1} attempt(s) at {path} ({cause})",
                                  retry_code)
            wait = max(2**attempt, retry_after(headers))
            if wait > 60:
                raise QualysError("Qualys retry delay exceeds 60 seconds; retry the run later", retry_code)
            logging.warning("Retrying Qualys %s in %.0f seconds (%s)", path, wait, retry_code)
            self.sleep(wait)
        raise AssertionError("unreachable")


def read_bounded(resp) -> bytes:
    chunks, size = [], 0
    for chunk in resp.iter_content(1024 * 1024):
        size += len(chunk)
        if size > MAX_BODY:
            raise QualysError("Qualys page exceeds 64 MiB; lower page_size")
        chunks.append(chunk)
    return b"".join(chunks)


def parse(raw: bytes, path: str) -> dict:
    try:
        payload = json.loads(raw.decode("utf-8-sig"))["ServiceResponse"]
    except (UnicodeError, ValueError, KeyError, TypeError):
        raise QualysError(f"Qualys returned a response that is not ServiceResponse JSON at {path}") from None
    if not isinstance(payload, dict):
        raise QualysError(f"Qualys returned a malformed ServiceResponse at {path}")
    return payload


def retry_after(headers) -> float:
    wait = 0.0
    for name in ("Retry-After", "X-RateLimit-ToWait-Sec"):
        raw = headers.get(name)
        if raw is None:
            continue
        try:
            wait = max(wait, float(raw))
        except ValueError:
            try:
                wait = max(wait, parsedate_to_datetime(raw).timestamp() - time.time())
            except (TypeError, ValueError, OverflowError):
                pass
    return wait


def collect(client: WasClient, filters: list[dict], page_size: int, max_pages: int,
            max_records: int) -> tuple[list[dict], int]:
    expected = count_of(client.post(COUNT, {"ServiceRequest": {"filters": {"Criteria": filters}}}).get("count"),
                        "count response")
    findings, seen, last_id = [], set(), 0
    for number in range(1, max_pages + 1):
        page_filters = filters + ([{"field": "id", "operator": "GREATER", "value": str(last_id)}] if last_id else [])
        page = client.post(SEARCH, {"ServiceRequest": {
            "filters": {"Criteria": page_filters},
            "preferences": {"verbose": "true", "limitResults": str(page_size)},
        }})
        data = page.get("data", [])
        if not isinstance(data, list):
            raise QualysError(f"Qualys search page {number} has no list of findings")
        if "count" in page and count_of(page["count"], f"search page {number}") != len(data):
            raise QualysError(f"Qualys search page {number} says {page['count']} findings but holds {len(data)}")
        for item in data:
            finding = item.get("Finding") if isinstance(item, dict) else None
            fid = finding.get("id") if isinstance(finding, dict) else None
            if fid is None or not str(fid).isdigit():
                raise QualysError("Qualys returned a finding without a numeric id")
            if int(fid) in seen:
                raise QualysError("Qualys returned the same finding twice")
            seen.add(int(fid))
            findings.append(item)
            if len(findings) > max_records:
                raise QualysError("Qualys finding count exceeds max_records; no report written")
        more = str(page.get("hasMoreRecords", "")).lower()
        if more not in {"true", "false"}:
            if len(data) >= page_size:
                raise QualysError(f"Qualys search page {number} is full but does not say whether more follow")
            more = "false"
        if more == "false":
            break
        next_id = page.get("lastId")
        if next_id is None or not str(next_id).isdigit() or int(next_id) <= last_id:
            raise QualysError("Qualys paging cursor did not advance")
        last_id = int(next_id)
    else:
        raise QualysError("Qualys page limit reached; no complete report written")
    if len(findings) != expected:
        raise QualysError(f"Qualys counted {expected} findings but the search returned {len(findings)}; "
                          "a scan may have finished mid-run, so retry")
    findings.sort(key=lambda item: int(item["Finding"]["id"]))
    return findings, expected


def refuse_empty(findings: list[dict], allow_empty: bool, read: int = 0) -> None:
    if not findings and not allow_empty:
        # A complete read that found nothing; a read that failed raised before this.
        why = f"all {read} findings read are ignored" if read else "Qualys counted and returned 0 findings"
        raise QualysError(f"{why}; check the API user sees every web app, then set allow_empty only "
                          "if an empty report should resolve every open issue", "bad_config")


def publish(dest: Path, text: str) -> None:
    """Write a new report by rename, so a partial one never has its name."""
    if dest.exists():
        raise QualysError(f"{dest.name} already exists; use a fresh output directory", "internal_error")
    tmp = dest.with_name(f".{dest.name}.part")
    try:
        tmp.write_bytes(text.encode("utf-8"))
        os.replace(tmp, dest)
    finally:
        tmp.unlink(missing_ok=True)


@dataclass(frozen=True)
class Query:
    statuses: list[str]
    types: list[str]
    tags: list[str]
    include_ignored: bool


def query_from_env() -> Query:
    refuse_host_limits()
    return Query(
        keyword_list("QUALYS_WAS_STATUSES", os.environ.get("QUALYS_WAS_STATUSES", "NEW,ACTIVE,REOPENED,PROTECTED"), STATUSES),
        keyword_list("QUALYS_WAS_FINDING_TYPES", os.environ.get("QUALYS_WAS_FINDING_TYPES", "VULNERABILITY"), TYPES),
        tag_list(os.environ.get("QUALYS_WAS_TAG_IDS", "").strip()),
        env_bool("QUALYS_WAS_INCLUDE_IGNORED", True),
    )


def run(output: str, write: Callable) -> int:
    """Read every finding the settings select, then call write(dest, findings, read, query, client). Returns the exit code."""
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(levelname)s %(message)s")
    client = None
    try:
        query = query_from_env()
        client = WasClient(
            os.environ.get("QUALYS_API_URL", ""), os.environ.get("QUALYS_USERNAME", ""),
            os.environ.get("QUALYS_PASSWORD", ""),
            private_host=os.environ.get("QUALYS_PRIVATE_CLOUD_HOST", ""),
            retries=env_int("QUALYS_RETRIES", 3, 0, 10),
            interval=env_int("QUALYS_MIN_REQUEST_INTERVAL", 1, 0, 60),
        )
        # WAS returns at most 1,000 findings a page; the platform page_size allows more for VMDR.
        findings, _ = collect(client, criteria(query.statuses, query.types, query.tags),
                              min(env_int("QUALYS_PAGE_SIZE", 1000, 1, 10000), 1000),
                              env_int("QUALYS_MAX_PAGES", 10000, 1, 100000),
                              env_int("QUALYS_MAX_RECORDS", 500000, 1, 10000000))
        read = len(findings)
        if not query.include_ignored:
            findings = [item for item in findings if not ignored(item)]
        logging.info("Qualys counted and returned %d WAS findings; %d kept", read, len(findings))
        dest = Path(os.environ.get("EVIDENCE_DIR", "./evidence")) / output
        dest.parent.mkdir(parents=True, exist_ok=True)
        write(dest, findings, read, query, client)
        logging.info("Wrote %d WAS findings to %s", len(findings), dest)
        return 0
    except QualysError as exc:
        report_failure(str(exc), exc.code)
        return 1
    except Exception as exc:
        logging.exception("Unexpected WAS collection or file-write failure")
        report_failure(f"Unexpected WAS collection or file-write failure ({type(exc).__name__})", "internal_error")
        return 1
    finally:
        if client is not None:
            client.close()

#!/usr/bin/env python3
"""Latest result of every Paramify validator carrying a chosen custom tag, on each evidence set it is paired with."""

import json
import logging
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

import requests
from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
import ver_common as vc  # noqa: E402
from fetcher_status import error_text, report_failure  # noqa: E402

logger = logging.getLogger("paramify_validator_results")

OUTPUT_NAME = "paramify_validator_results.json"
OWN_REFERENCE_ID = "EVD-PARAMIFY-TAGGED-VALIDATOR-RESULTS"
DEFAULT_BASE_URL = "https://app.paramify.com/api/v0"
DEFAULT_STALE_AFTER_DAYS = 30
FREQUENCY_DAYS = {"DAILY": 1, "THREE_DAY": 3, "WEEKLY": 7, "BIWEEKLY": 14, "MONTHLY": 31,
                  "QUARTERLY": 92, "BIANNUAL": 183, "ANNUAL": 366}
STALE_GRACE_DAYS = 1
API_RESULTS = ("PASS", "FAIL", "NOT_SET", "ERROR")
RESULT_KINDS = ("PASS", "FAIL", "ERROR", "NOT_SET", "PENDING", "NOT_RUN", "NO_ARTIFACT", "UNREAD")
DECIDED = ("PASS", "FAIL", "ERROR")
FAILING = ("FAIL", "ERROR")
UNDETERMINED = ("NOT_SET", "PENDING", "NOT_RUN", "NO_ARTIFACT")
RETRY_ATTEMPTS = 3
RETRY_STATUSES = (429, 502, 503, 504)
MAX_RETRY_DELAY = 30.0
sleep = time.sleep
MAX_PAGES = 1000
# Worst first: a pair's result is the worst across the artifacts it is judged on.
SEVERITY = ("FAIL", "ERROR", "UNREAD", "NOT_SET", "PENDING", "NOT_RUN", "PASS")
# No endpoint read here documents paging. A page-numbered response is walked; a cursor marker isn't understood.
_PAGING_KEYS = ("next", "nextCursor", "nextPageToken", "nextPage", "cursor", "hasMore", "has_more")

LIMITATIONS = [
    "Results are the ones Paramify recorded on each evidence set's latest upload: the newest artifact, every "
    "artifact in its batch, and the newest artifact of each other file still within the set's collection "
    "frequency. Artifacts uploaded with or after this run are not evaluated yet, so the results lag by one run.",
    "Which validators carry the tag is the workspace's choice; this evidence does not show that every "
    "security-relevant validator is tagged.",
    "A PASS shows the validator's rules held on that artifact; it does not re-check the artifact or show the "
    "rules are sufficient.",
    "Only the newest artifact of each file is read, so a failure that has since passed is not counted, and a "
    "file no longer uploaded drops out once it is stale. URL artifacts count only for validators listed on them.",
    "A stale PASS counts as passing: an evidence set that stopped receiving uploads still reads PASS on its last "
    "upload. stale_results counts those pairs, but the validator does not read it.",
    "NOT_SET, PENDING, NOT_RUN or NO_ARTIFACT results are counted but are not failing.",
]


class ReadError(Exception):
    def __init__(self, operation: str, type_: str, message: str, status: Optional[int] = None) -> None:
        super().__init__(message)
        self.operation, self.type, self.message, self.status = operation, type_, message, status

    def as_failure(self) -> Dict[str, str]:
        return {"operation": self.operation, "type": self.type, "message": self.message}


def get_json(base_url: str, token: str, path: str, params: Dict[str, Any]) -> Any:
    """GET with up to RETRY_ATTEMPTS tries on a refusal or gateway error, honouring Retry-After."""
    for attempt in range(1, RETRY_ATTEMPTS + 1):
        try:
            return vc.paramify_get(base_url, token, path, params)
        except requests.HTTPError as exc:
            status = exc.response.status_code if exc.response is not None else None
            if status not in RETRY_STATUSES or attempt == RETRY_ATTEMPTS:
                raise
            header = exc.response.headers.get("Retry-After") if exc.response is not None else None
            try:
                delay = float(header) if header else 2.0 ** attempt
            except ValueError:
                delay = 2.0 ** attempt
            sleep(min(max(delay, 0.0), MAX_RETRY_DELAY))
    raise AssertionError("unreachable")


def get_page(base_url: str, token: str, path: str, params: Dict[str, Any], operation: str) -> Any:
    try:
        return get_json(base_url, token, path, params)
    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else None
        hint = {401: "the Paramify API key was rejected", 403: "the API key cannot read this"}.get(status or 0, "")
        text = (exc.response.text or "")[:200] if exc.response is not None else ""
        raise ReadError(operation, f"HTTP {status}", "; ".join(p for p in (hint, text) if p) or str(exc),
                        status) from exc
    except requests.RequestException as exc:
        raise ReadError(operation, type(exc).__name__, error_text(exc)) from exc
    except ValueError as exc:
        raise ReadError(operation, "InvalidResponse", "the response body is not JSON") from exc


def get_list(base_url: str, token: str, path: str, key: str) -> List[Any]:
    """Every row of a list, walking page=2.. only when the first response reports more pages."""
    out: List[Any] = []
    params: Dict[str, Any] = {}
    page = 1
    while True:
        operation = f"GET {path}" + (f" page {page}" if page > 1 else "")
        body = get_page(base_url, token, path, params, operation)
        rows = body.get(key) if isinstance(body, dict) else None
        if not isinstance(rows, list):
            raise ReadError(operation, "InvalidResponse", f"the response has no {key} list")
        markers = [k for k in _PAGING_KEYS if body.get(k) not in (None, False, "", 0, [])]
        if markers:
            raise ReadError(operation, "UnexpectedPaging",
                            f"returned {len(rows)} {key} with a {markers[0]} marker this fetcher can't follow")
        out.extend(rows)
        pagination = body.get("pagination")
        if not isinstance(pagination, dict):
            return out
        try:
            total_pages = int(pagination.get("totalPages") or 1)
            page_size = int(pagination.get("pageSize") or len(rows) or 100)
        except (TypeError, ValueError) as exc:
            raise ReadError(operation, "InvalidResponse", f"unreadable pagination {pagination!r}") from exc
        if not rows or page >= total_pages:
            return out
        page += 1
        if page > MAX_PAGES:
            raise ReadError(operation, "UnexpectedPaging", f"more than {MAX_PAGES} pages of {key}")
        params = {"page": page, "pageSize": page_size}


def parse_time(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def created(artifact: Dict[str, Any]) -> datetime:
    return parse_time(artifact.get("createdAt")) or datetime.min.replace(tzinfo=timezone.utc)


def age_days(artifact: Dict[str, Any], now: datetime) -> Optional[float]:
    when = parse_time(artifact.get("createdAt"))
    return round((now - when).total_seconds() / 86400, 1) if when else None


def lists_validator(artifact: Dict[str, Any], validator_id: str) -> bool:
    return any(isinstance(v, dict) and v.get("id") == validator_id for v in artifact.get("validators") or [])


def latest_upload(artifacts: List[Dict[str, Any]], validator_id: str, limit_days: int,
                  now: datetime) -> Tuple[List[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """The artifacts a pair is judged on, oldest first, and the newest of them.

    A run's targets share one batch, and each channel or direct upload is its own stream of files, so the newest
    artifact alone would drop the others: take the newest artifact of each file, and keep it when it is the newest,
    shares the newest's batch, or is still fresh. A URL artifact counts only when the validator is listed on it.
    """
    rows = [a for a in artifacts if not a.get("isUrl") or lists_validator(a, validator_id)]
    if not rows:
        return [], None
    newest = max(rows, key=created)
    per_file: Dict[Any, Dict[str, Any]] = {}
    for artifact in rows:
        key = artifact.get("originalFileName") or artifact.get("title") or artifact.get("id")
        if key not in per_file or created(artifact) > created(per_file[key]):
            per_file[key] = artifact
    batch = newest.get("batchId")

    def fresh(artifact: Dict[str, Any]) -> bool:
        age = age_days(artifact, now)
        return age is not None and age <= limit_days

    judged = [a for a in per_file.values() if a is newest or (batch and a.get("batchId") == batch) or fresh(a)]
    if not any(a is newest for a in judged):
        judged.append(newest)
    return sorted(judged, key=lambda a: (created(a), a.get("id") or "")), newest


def result_on(artifact: Dict[str, Any], validator_id: str) -> Tuple[str, Optional[str]]:
    """The validator's result kind on the artifact, and the raw value when the API sent one it doesn't document."""
    entry = next((v for v in artifact.get("validators") or []
                  if isinstance(v, dict) and v.get("id") == validator_id), None)
    if entry is None:
        return "NOT_RUN", None
    raw = entry.get("result")
    if raw is None:
        return "PENDING", None
    if raw in API_RESULTS:
        return raw, None
    return "UNREAD", str(raw)


def path_id(value: Any) -> str:
    """The id as one segment of a request path, or "" for an id that can't be one (missing, `.` or `..`)."""
    text = "" if value is None else str(value)
    return "" if text in (".", "..") else quote(text, safe="")


def stale_limit(frequency: Any, stale_after_days: int) -> int:
    days = FREQUENCY_DAYS.get(frequency) if isinstance(frequency, str) else None
    return days + STALE_GRACE_DAYS if days else stale_after_days


def build_record(evidence_set: Dict[str, Any], validator: Dict[str, Any], newest: Optional[Dict[str, Any]],
                 judged: Optional[List[Dict[str, Any]]], results: List[str], result: str, now: datetime,
                 limit_days: int) -> Dict[str, Any]:
    age = age_days(newest, now) if newest else None
    return {
        "validator_id": validator.get("id"),
        "validator_name": validator.get("name"),
        "validator_type": validator.get("type"),
        "evidence_set_id": evidence_set.get("id"),
        "evidence_set_reference_id": evidence_set.get("referenceId"),
        "evidence_set_name": evidence_set.get("name"),
        "evidence_set_frequency": evidence_set.get("frequency"),
        "latest_artifact_id": newest.get("id") if newest else None,
        "latest_artifact_created_at": newest.get("createdAt") if newest else None,
        "latest_artifact_age_days": age,
        "artifacts_judged": None if judged is None else len(judged),
        "artifact_results": None if judged is None else [
            {"artifact_id": a.get("id"), "original_file_name": a.get("originalFileName") or a.get("title"),
             "created_at": a.get("createdAt"), "batch_id": a.get("batchId"), "result": r}
            for a, r in zip(judged, results)],
        "result": result,
        "stale": None if age is None else age > limit_days,
    }


def empty_summary(tag: Optional[str], tag_status: str, stale_after_days: int) -> Dict[str, Any]:
    return {
        "validator_tag": tag, "tag_status": tag_status, "workspace_validators": None, "tagged_validators": None,
        "validator_tags_unread": None, "unpaired_tagged_validators": None, "pairs_checked": None,
        "own_set_pairs_skipped": None, "results_by_kind": None, "decided_results": None,
        "undetermined_results": None, "stale_results": None, "stale_after_days": stale_after_days,
        "failing_results": None, "limitations": LIMITATIONS,
    }


class Collection:
    def __init__(self, base_url: str, token: str, wanted_tag: str, stale_after_days: int, now: datetime) -> None:
        self.base_url, self.token, self.now = base_url, token, now
        self.wanted = wanted_tag.strip()
        self.stale_after_days = stale_after_days
        self.failures: List[Dict[str, str]] = []
        self.list_read_failed = False
        self.last_status: Optional[int] = None
        self.results: Optional[List[Dict[str, Any]]] = None
        self.unpaired: Optional[List[Dict[str, Any]]] = None
        self.summary = empty_summary(self.wanted or None, "not_configured" if not self.wanted else "unread",
                                     stale_after_days)

    def _get(self, path: str, key: str, *, whole_list: bool = False) -> Optional[List[Any]]:
        try:
            return get_list(self.base_url, self.token, path, key)
        except ReadError as exc:
            self.failures.append(exc.as_failure())
            # A list that couldn't be fetched at all; a malformed or unfollowable answer is a partial failure.
            if whole_list and exc.type not in ("InvalidResponse", "UnexpectedPaging"):
                self.list_read_failed = True
            self.last_status = exc.status
            return None

    def run(self) -> None:
        if not self.wanted:
            return
        workspace_tags = self._get("/custom-tags", "customTags", whole_list=True)
        if workspace_tags is None:
            return
        tag = next((t for t in workspace_tags if isinstance(t, str) and t.strip().casefold() == self.wanted.casefold()),
                   None)
        if tag is None:
            self.summary["tag_status"] = "not_in_workspace"
            return
        self.summary.update(validator_tag=tag, tag_status="found")
        validators = self._get("/validators", "validators", whole_list=True)
        if validators is None:
            return
        validators = [v for v in validators if isinstance(v, dict)]
        tagged = self._tagged(validators, tag)
        sets: List[Any] = []
        if tagged:
            got = self._get("/evidence", "evidences", whole_list=True)
            if got is None:
                return
            sets = [s for s in got if isinstance(s, dict)]
        self._results(sets, tagged)

    def _tagged(self, validators: List[Dict[str, Any]], tag: str) -> Dict[str, Dict[str, Any]]:
        tagged: Dict[str, Dict[str, Any]] = {}
        unread = 0
        stopped = False
        for validator in validators:
            vid = validator.get("id")
            segment = path_id(vid)
            if stopped or not segment:
                unread += 1
                if not segment:
                    self.failures.append({"operation": "GET /validators", "type": "InvalidResponse",
                                          "message": f"validator {validator.get('name')!r} has no usable id"})
                continue
            tags = self._get(f"/custom-tags/validators/{segment}", "customTags")
            if tags is None:
                unread += 1
                # A deleted validator answers 404; anything else would fail every remaining read the same way.
                stopped = self.last_status != 404
                continue
            if any(isinstance(t, str) and t.strip().casefold() == tag.casefold() for t in tags):
                tagged[vid] = validator
        self.summary.update(workspace_validators=len(validators), tagged_validators=len(tagged),
                            validator_tags_unread=unread)
        return tagged

    def _results(self, sets: List[Dict[str, Any]], tagged: Dict[str, Dict[str, Any]]) -> None:
        own_skipped = 0
        paired: set = set()
        by_set: Dict[str, Tuple[Dict[str, Any], List[str]]] = {}
        for evidence_set in sets:
            for pair in evidence_set.get("validators") or []:
                vid = pair.get("id") if isinstance(pair, dict) else None
                if vid not in tagged:
                    continue
                paired.add(vid)
                if evidence_set.get("referenceId") == OWN_REFERENCE_ID:
                    own_skipped += 1
                elif path_id(evidence_set.get("id")):
                    by_set.setdefault(evidence_set["id"], (evidence_set, []))[1].append(vid)
                else:
                    self.failures.append({"operation": "GET /evidence", "type": "InvalidResponse",
                                          "message": f"evidence set {evidence_set.get('name')!r} has no usable id"})

        records: List[Dict[str, Any]] = []
        stopped = False
        for set_id, (evidence_set, vids) in by_set.items():
            artifacts = None if stopped else self._get(f"/evidence/{path_id(set_id)}/artifacts", "artifacts")
            if artifacts is None:
                stopped = stopped or self.last_status != 404
            limit_days = stale_limit(evidence_set.get("frequency"), self.stale_after_days)
            for vid in vids:
                judged: Optional[List[Dict[str, Any]]] = None
                newest = None
                results: List[str] = []
                if artifacts is None:
                    result = "UNREAD"
                else:
                    judged, newest = latest_upload([a for a in artifacts if isinstance(a, dict)], vid, limit_days,
                                                   self.now)
                    for artifact in judged:
                        kind, raw = result_on(artifact, vid)
                        results.append(kind)
                        if raw is not None:
                            self.failures.append({"operation": f"GET /evidence/{set_id}/artifacts",
                                                  "type": "InvalidResponse",
                                                  "message": f"validator {vid} has an undocumented result {raw!r} "
                                                             f"on artifact {artifact.get('id')}"})
                    result = min(results, key=SEVERITY.index) if results else "NO_ARTIFACT"
                records.append(build_record(evidence_set, tagged[vid], newest, judged, results, result, self.now,
                                            limit_days))

        records.sort(key=lambda r: ((r["validator_name"] or "").casefold(), r["validator_id"] or "",
                                    r["evidence_set_reference_id"] or r["evidence_set_name"] or ""))
        self.results = records
        self.unpaired = sorted(({"validator_id": vid, "validator_name": v.get("name"), "validator_type": v.get("type")}
                                for vid, v in tagged.items() if vid not in paired),
                               key=lambda r: ((r["validator_name"] or "").casefold(), r["validator_id"]))
        counts = {kind: 0 for kind in RESULT_KINDS}
        for record in records:
            counts[record["result"]] += 1
        decided = sum(counts[k] for k in DECIDED)
        self.summary.update(
            unpaired_tagged_validators=len(self.unpaired), pairs_checked=len(records),
            own_set_pairs_skipped=own_skipped, results_by_kind=counts, decided_results=decided,
            undetermined_results=sum(counts[k] for k in UNDETERMINED),
            stale_results=sum(1 for r in records if r["stale"]),
            failing_results=sum(counts[k] for k in FAILING) if decided and not self.failures else None,
        )

    def evidence(self) -> Dict[str, Any]:
        return {
            "metadata": {
                "datetime": vc.current_timestamp(),
                "paramify_api_base_url": self.base_url,
                "partial_failure": bool(self.failures),
                "api_failures": self.failures,
            },
            "results": self.results,
            "unpaired_tagged_validators": self.unpaired,
            "summary": self.summary,
        }

    def failure_code(self) -> str:
        types = {f["type"] for f in self.failures}
        for http_type, code in (("HTTP 401", "auth_failed"), ("HTTP 403", "not_authorized"),
                                ("HTTP 429", "rate_limited")):
            if http_type in types:
                return code
        return "target_unreachable" if self.list_read_failed else "partial_failure"


def resolve_stale_after_days() -> Optional[int]:
    raw = os.environ.get("PARAMIFY_STALE_AFTER_DAYS", "").strip()
    if not raw:
        return DEFAULT_STALE_AFTER_DAYS
    try:
        value = int(raw)
    except ValueError:
        return None
    return value if value >= 1 else None


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()

    token = (os.environ.get("PARAMIFY_API_TOKEN") or os.environ.get("PARAMIFY_UPLOAD_API_TOKEN") or "").strip()
    if not token:
        report_failure("Missing required env var: PARAMIFY_API_TOKEN (or PARAMIFY_UPLOAD_API_TOKEN)", "bad_config")
        return 1
    stale_after_days = resolve_stale_after_days()
    if stale_after_days is None:
        report_failure("PARAMIFY_STALE_AFTER_DAYS must be a whole number of days, 1 or more", "bad_config")
        return 1
    base_url = os.environ.get("PARAMIFY_API_BASE_URL") or DEFAULT_BASE_URL
    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    output_dir.mkdir(parents=True, exist_ok=True)

    collection = Collection(base_url, token, os.environ.get("PARAMIFY_VALIDATOR_TAG", ""), stale_after_days,
                            datetime.now(timezone.utc))
    collection.run()
    output_path = output_dir / OUTPUT_NAME
    with open(output_path, "w") as f:
        json.dump(collection.evidence(), f, indent=2, sort_keys=True)

    s = collection.summary
    logger.info("Evidence saved to %s (tag %s: %s tagged validators, %s pairs, %s failing)", output_path,
                s["tag_status"], s["tagged_validators"], s["pairs_checked"], s["failing_results"])

    if s["tag_status"] == "not_configured":
        report_failure("validator_tag (PARAMIFY_VALIDATOR_TAG) is not set, so no validator was checked", "bad_config")
        return 1
    if s["tag_status"] == "not_in_workspace":
        report_failure(f"No custom tag named {collection.wanted!r} exists in the workspace, so no validator was checked",
                       "bad_config")
        return 1
    if collection.failures:
        detail = "; ".join(f"{f['operation']}: {f['type']}: {f['message']}" for f in collection.failures[:3])
        report_failure(f"{len(collection.failures)} Paramify API failure(s); the tagged validator results are "
                       f"incomplete and failing_results is null: {detail}", collection.failure_code())
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

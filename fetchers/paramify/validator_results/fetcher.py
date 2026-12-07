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

import requests
from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
import ver_common as vc  # noqa: E402
from fetcher_status import report_failure  # noqa: E402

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
# None of these endpoints documents paging; a response carrying a marker holds more than it returned.
_PAGING_KEYS = ("next", "nextCursor", "nextPageToken", "nextPage", "cursor", "hasMore", "has_more")

LIMITATIONS = [
    "Results are the ones Paramify recorded on the latest artifact of each evidence set; artifacts uploaded "
    "with or after this run are not evaluated yet, so the results lag by one run.",
    "Which validators carry the tag is the workspace's choice; this evidence does not show that every "
    "security-relevant validator is tagged.",
    "A PASS shows the validator's rules held on that artifact; it does not re-check the artifact or show the "
    "rules are sufficient.",
    "Only the latest artifact of each set is read, so a failure that has since passed is not counted.",
    "Stale results and NOT_SET, PENDING, NOT_RUN or NO_ARTIFACT results are counted but are not failing.",
]


class ReadError(Exception):
    def __init__(self, operation: str, type_: str, message: str, status: Optional[int] = None) -> None:
        super().__init__(message)
        self.operation, self.type, self.message, self.status = operation, type_, message, status

    def as_failure(self) -> Dict[str, str]:
        return {"operation": self.operation, "type": self.type, "message": self.message}


def get_json(base_url: str, token: str, path: str) -> Any:
    """GET with up to RETRY_ATTEMPTS tries on a refusal or gateway error, honouring Retry-After."""
    for attempt in range(1, RETRY_ATTEMPTS + 1):
        try:
            return vc.paramify_get(base_url, token, path, {})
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


def get_list(base_url: str, token: str, path: str, key: str) -> List[Any]:
    operation = f"GET {path}"
    try:
        body = get_json(base_url, token, path)
    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else None
        hint = {401: "the Paramify API key was rejected", 403: "the API key cannot read this"}.get(status or 0, "")
        text = (exc.response.text or "")[:200] if exc.response is not None else ""
        raise ReadError(operation, f"HTTP {status}", "; ".join(p for p in (hint, text) if p) or str(exc),
                        status) from exc
    except requests.RequestException as exc:
        raise ReadError(operation, type(exc).__name__, str(exc)) from exc
    except ValueError as exc:
        raise ReadError(operation, "InvalidResponse", "the response body is not JSON") from exc
    rows = body.get(key) if isinstance(body, dict) else None
    if not isinstance(rows, list):
        raise ReadError(operation, "InvalidResponse", f"the response has no {key} list")
    pagination = body.get("pagination")
    more = isinstance(pagination, dict) and (
        (pagination.get("totalPages") or 1) > 1 or (pagination.get("totalCount") or 0) > len(rows))
    markers = [k for k in _PAGING_KEYS if body.get(k) not in (None, False, "", 0, [])]
    if more or markers:
        raise ReadError(operation, "UnexpectedPaging",
                        f"returned {len(rows)} {key} with paging markers; one page is not the whole list")
    return rows


def parse_time(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def latest_artifact(artifacts: List[Any]) -> Optional[Dict[str, Any]]:
    rows = [a for a in artifacts if isinstance(a, dict)]
    if not rows:
        return None
    floor = datetime.min.replace(tzinfo=timezone.utc)
    return max(rows, key=lambda a: parse_time(a.get("createdAt")) or floor)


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


def stale_limit(frequency: Any, stale_after_days: int) -> int:
    days = FREQUENCY_DAYS.get(frequency) if isinstance(frequency, str) else None
    return days + STALE_GRACE_DAYS if days else stale_after_days


def build_record(evidence_set: Dict[str, Any], validator: Dict[str, Any], artifact: Optional[Dict[str, Any]],
                 result: str, now: datetime, stale_after_days: int) -> Dict[str, Any]:
    created = parse_time(artifact.get("createdAt")) if artifact else None
    age_days = round((now - created).total_seconds() / 86400, 1) if created else None
    stale = None if age_days is None else age_days > stale_limit(evidence_set.get("frequency"), stale_after_days)
    return {
        "validator_id": validator.get("id"),
        "validator_name": validator.get("name"),
        "validator_type": validator.get("type"),
        "evidence_set_id": evidence_set.get("id"),
        "evidence_set_reference_id": evidence_set.get("referenceId"),
        "evidence_set_name": evidence_set.get("name"),
        "evidence_set_frequency": evidence_set.get("frequency"),
        "artifact_id": artifact.get("id") if artifact else None,
        "artifact_created_at": artifact.get("createdAt") if artifact else None,
        "artifact_age_days": age_days,
        "result": result,
        "stale": stale,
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
            self.list_read_failed = self.list_read_failed or whole_list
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
            if stopped or not vid:
                unread += 1
                if not vid:
                    self.failures.append({"operation": "GET /validators", "type": "InvalidResponse",
                                          "message": f"validator {validator.get('name')!r} has no id"})
                continue
            tags = self._get(f"/custom-tags/validators/{vid}", "customTags")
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
                elif evidence_set.get("id"):
                    by_set.setdefault(evidence_set["id"], (evidence_set, []))[1].append(vid)
                else:
                    self.failures.append({"operation": "GET /evidence", "type": "InvalidResponse",
                                          "message": f"evidence set {evidence_set.get('name')!r} has no id"})

        records: List[Dict[str, Any]] = []
        stopped = False
        for set_id, (evidence_set, vids) in by_set.items():
            artifacts = None if stopped else self._get(f"/evidence/{set_id}/artifacts", "artifacts")
            if artifacts is None:
                stopped = stopped or self.last_status != 404
            latest = latest_artifact(artifacts) if artifacts is not None else None
            for vid in vids:
                if artifacts is None:
                    result = "UNREAD"
                elif latest is None:
                    result = "NO_ARTIFACT"
                else:
                    result, raw = result_on(latest, vid)
                    if raw is not None:
                        self.failures.append({"operation": f"GET /evidence/{set_id}/artifacts", "type": "InvalidResponse",
                                              "message": f"validator {vid} has an undocumented result {raw!r}"})
                records.append(build_record(evidence_set, tagged[vid], latest, result, self.now, self.stale_after_days))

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

    token = os.environ.get("PARAMIFY_API_TOKEN") or os.environ.get("PARAMIFY_UPLOAD_API_TOKEN")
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

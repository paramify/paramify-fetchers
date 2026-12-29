"""Unit tests for fetchers/sentinelone/activities."""

from __future__ import annotations

import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

import pytest
import requests

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER_PATH = REPO_ROOT / "fetchers" / "sentinelone" / "activities" / "fetcher.py"


def _load_fetcher():
    spec = importlib.util.spec_from_file_location("sentinelone_activities_fetcher", FETCHER_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _resp(status_code: int, payload: dict | None = None) -> MagicMock:
    r = MagicMock(spec=requests.Response)
    r.status_code = status_code
    if payload is not None:
        r.json.return_value = payload
    else:
        r.json.side_effect = ValueError("not json")
    return r


def test_happy_path_extracts_verdicts_status_changes_and_aging(assert_summary_documented):
    mod = _load_fetcher()
    now = datetime(2026, 12, 17, 12, 0, 0, tzinfo=timezone.utc)

    activities_page = {
        "data": [
            {"id": "a1", "activityType": 153, "createdAt": "2026-12-10T00:00:00Z", "primaryDescription": "Token rotated"},
            {
                "id": "a2",
                "activityType": 2030,
                "createdAt": "2026-12-12T10:00:00Z",
                "threatId": "t-1",
                "userId": "u-1",
                "accountName": "Acct",
                "siteName": "SiteA",
                "primaryDescription": "Verdict changed",
                "data": {
                    "username": "analyst@example.com",
                    "fileDisplayName": "sample.bin",
                    "oldAnalystVerdict": "undefined",
                    "oldAnalystVerdictTitle": "Undefined",
                    "newAnalystVerdict": "false_positive",
                    "newAnalystVerdictTitle": "False positive",
                },
            },
            {
                "id": "a3",
                "activityType": 2028,
                "createdAt": "2026-12-12T10:05:00Z",
                "threatId": "t-1",
                "userId": "u-1",
                "accountName": "Acct",
                "siteName": "SiteA",
                "primaryDescription": "Status changed",
                "data": {
                    "username": "analyst@example.com",
                    "fileDisplayName": "sample.bin",
                    "oldIncidentStatus": "unresolved",
                    "oldIncidentStatusTitle": "Unresolved",
                    "newIncidentStatus": "resolved",
                    "newIncidentStatusTitle": "Resolved",
                },
            },
            {
                "id": "a4",
                "activityType": 22001,
                "createdAt": "2026-12-15T08:00:00Z",
                "data": {"user_name": "soc@example.com", "incident_name": "INC-9", "old_status": "NEW", "status": "IN_PROGRESS"},
            },
            {
                "id": "a5",
                "activityType": 22002,
                "createdAt": "2026-12-15T08:01:00Z",
                "data": {"user_name": "soc@example.com", "incident_name": "INC-9", "old_analyst_verdict": "UNDEFINED", "analyst_verdict": "TRUE_POSITIVE"},
            },
        ],
        "pagination": {"nextCursor": None, "totalItems": 5},
    }

    threats_page = {
        "data": [
            {
                "id": "t-old",
                "threatInfo": {
                    "threatName": "old.exe",
                    "incidentStatus": "unresolved",
                    "analystVerdict": "undefined",
                    "confidenceLevel": "malicious",
                    "createdAt": "2026-12-01T12:00:00Z",  # 16 days old (> 7)
                },
                "agentRealtimeInfo": {"agentComputerName": "host-1", "siteName": "SiteA"},
            },
            {
                "id": "t-fresh",
                "threatInfo": {
                    "threatName": "fresh.exe",
                    "incidentStatus": "in_progress",
                    "analystVerdict": "undefined",
                    "confidenceLevel": "suspicious",
                    "createdAt": "2026-12-15T12:00:00Z",  # 2 days old (<= 7)
                },
                "agentRealtimeInfo": {"agentComputerName": "host-2", "siteName": "SiteA"},
            },
        ],
        "pagination": {"nextCursor": None, "totalItems": 2},
    }

    cloud_alerts_page = {
        "data": [
            {
                "id": "ca-old",
                "alertInfo": {
                    "incidentStatus": "UNRESOLVED",
                    "analystVerdict": "UNDEFINED",
                    "severity": "HIGH",
                    "createdAt": "2026-12-07T00:00:00Z",  # 10.5 days old (> 7)
                },
                "ruleInfo": {"name": "Suspicious Shell"},
                "agentRealtimeInfo": {"name": "host-3"},
            },
            {
                "id": "ca-nots",
                "alertInfo": {"incidentStatus": "UNRESOLVED"},
                "ruleInfo": {"name": "No Timestamp"},
            },
        ],
        "pagination": {"nextCursor": None, "totalItems": 2},
    }

    def fake_get(url, headers, params=None):
        if url.endswith("/activities"):
            return _resp(200, activities_page)
        if url.endswith("/threats"):
            return _resp(200, threats_page)
        if url.endswith("/cloud-detection/alerts"):
            return _resp(200, cloud_alerts_page)
        raise AssertionError(f"Unexpected URL: {url}")

    mod.http_get = fake_get
    result, code = mod.get_activities("https://example.invalid", "tok", review_window_days=7, now=now)

    assert code is None
    assert result["status"] == "success"
    assert result["record_count"] == 5
    assert result["metadata"]["partial_failure"] is False
    assert len(result["alert_status_changes"]) == 2
    assert len(result["analyst_verdicts"]) == 2
    assert result["analysis"]["alert_status_change_counts"] == {"resolved": 1, "IN_PROGRESS": 1}
    assert result["analysis"]["analyst_verdict_counts"] == {"false_positive": 1, "TRUE_POSITIVE": 1}
    assert [a["id"] for a in result["unresolved_alerts_overdue"]] == ["t-old", "ca-old"]
    assert result["summary"] == {
        "review_window_days": 7,
        "total_activities": 5,
        "alert_status_changes_count": 2,
        "analyst_verdicts_count": 2,
        "unresolved_alerts_total": 4,
        "unresolved_alerts_in_progress": 1,
        "unresolved_alerts_within_window": 0,
        "unresolved_alerts_older_than_window": 2,
        "unresolved_alerts_missing_timestamp": 1,
    }
    assert_summary_documented("sentinelone/activities", result["summary"])


def test_partial_failure_sets_only_affected_summary_fields_null():
    mod = _load_fetcher()

    def fake_get(url, headers, params=None):
        if url.endswith("/activities"):
            return _resp(200, {"data": [], "pagination": {"nextCursor": None}})
        if url.endswith("/threats"):
            return _resp(403)
        if url.endswith("/cloud-detection/alerts"):
            return _resp(200, {"data": [], "pagination": {"nextCursor": None}})
        raise AssertionError(f"Unexpected URL: {url}")

    mod.http_get = fake_get
    result, code = mod.get_activities("https://example.invalid", "tok", review_window_days=5)

    assert code == "not_authorized"
    assert result["status"] == "error"
    assert result["metadata"]["partial_failure"] is True
    assert result["summary"]["review_window_days"] == 5
    assert result["summary"]["total_activities"] == 0
    assert result["summary"]["unresolved_alerts_total"] is None
    assert result["summary"]["unresolved_alerts_older_than_window"] is None


def test_invalid_review_window_reports_bad_config(monkeypatch, tmp_path):
    mod = _load_fetcher()
    monkeypatch.setattr(mod, "load_dotenv", lambda *a, **kw: False)
    status_file = tmp_path / "status.json"
    monkeypatch.setenv("SENTINELONE_API_URL", "https://example.invalid")
    monkeypatch.setenv("SENTINELONE_API_TOKEN", "tok")
    monkeypatch.setenv("SENTINELONE_REVIEW_WINDOW_DAYS", "0")
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(status_file))
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))

    assert mod.main() == 1
    assert json.loads(status_file.read_text())["code"] == "bad_config"


def test_network_error_does_not_leak_token(monkeypatch):
    mod = _load_fetcher()

    def boom(url, headers, params=None):
        raise requests.exceptions.ConnectionError("failed with ApiToken super-secret-token")

    mod.http_get = boom
    result, code = mod.get_activities("https://example.invalid", "super-secret-token")
    assert code == "target_unreachable"
    assert "super-secret-token" not in json.dumps(result)


NOW = datetime(2026, 12, 17, 12, 0, 0, tzinfo=timezone.utc)
OLD = "2026-12-01T12:00:00Z"


def _page(data: list, cursor: str | None = None) -> MagicMock:
    return _resp(200, {"data": data, "pagination": {"nextCursor": cursor}})


def _threat(id_: str, status: str | None, created_at: str | None = OLD) -> dict:
    return {"id": id_, "threatInfo": {"incidentStatus": status, "createdAt": created_at}}


def _cloud_alert(id_: str, status: str | None, created_at: str | None = OLD) -> dict:
    return {"id": id_, "alertInfo": {"incidentStatus": status, "createdAt": created_at}}


def _collect(responses: dict[str, list]) -> tuple[dict, str | None, list]:
    """Run get_activities with the responses queued per endpoint; an endpoint with none queued is empty."""
    mod = _load_fetcher()
    queues = {path: list(queued) for path, queued in responses.items()}
    calls = []

    def fake_get(url, headers, params=None):
        path = url.split("/web/api/v2.1/", 1)[1]
        calls.append((path, dict(params)))
        return queues[path].pop(0) if path in queues else _page([])

    mod.http_get = fake_get
    result, code = mod.get_activities("https://example.invalid", "tok", review_window_days=7, now=NOW)
    return result, code, calls


def test_resolved_records_are_left_out_when_the_api_ignores_the_filter():
    result, code, _ = _collect(
        {
            "threats": [_page([_threat("t-open", "unresolved"), _threat("t-closed", "resolved")])],
            "cloud-detection/alerts": [_page([_cloud_alert("ca-closed", "RESOLVED"), _cloud_alert("ca-open", "UNRESOLVED")])],
        }
    )

    assert code is None
    assert {a["id"] for a in result["unresolved_alerts"]} == {"t-open", "ca-open"}
    assert {a["id"] for a in result["unresolved_alerts_overdue"]} == {"t-open", "ca-open"}
    assert result["summary"]["unresolved_alerts_total"] == 2
    assert result["summary"]["unresolved_alerts_older_than_window"] == 2


def test_in_progress_alerts_are_counted_but_never_overdue_for_review():
    result, _, _ = _collect(
        {
            "threats": [_page([_threat("t-wip", "in_progress"), _threat("t-wip-no-date", "in_progress", None)])],
            "cloud-detection/alerts": [_page([_cloud_alert("ca-wip", "IN_PROGRESS")])],
        }
    )

    assert result["unresolved_alerts_overdue"] == []
    assert len(result["unresolved_alerts"]) == 3
    assert result["summary"]["unresolved_alerts_total"] == 3
    assert result["summary"]["unresolved_alerts_in_progress"] == 3
    assert result["summary"]["unresolved_alerts_within_window"] == 0
    assert result["summary"]["unresolved_alerts_older_than_window"] == 0
    assert result["summary"]["unresolved_alerts_missing_timestamp"] == 0


def test_alert_with_no_status_still_counts_as_awaiting_review():
    result, _, _ = _collect({"threats": [_page([_threat("t-unknown", None)])]})

    assert result["summary"]["unresolved_alerts_older_than_window"] == 1


def test_every_page_is_read():
    result, code, calls = _collect(
        {
            "activities": [_page([{"id": "a1", "activityType": 153}], "c2"), _page([{"id": "a2", "activityType": 153}])],
            "threats": [_page([_threat("t1", "unresolved")], "c2"), _page([_threat("t2", "unresolved")])],
        }
    )

    assert code is None
    assert result["metadata"]["partial_failure"] is False
    assert [r["id"] for r in result["data"]] == ["a1", "a2"]
    assert result["summary"]["total_activities"] == 2
    assert result["summary"]["unresolved_alerts_total"] == 2
    threat_params = [params for path, params in calls if path == "threats"]
    assert [p.get("cursor") for p in threat_params] == [None, "c2"]
    assert all(p["resolved"] == "false" for p in threat_params)


def test_repeated_cursor_stops_and_fails():
    result, code, _ = _collect(
        {"threats": [_page([_threat("t1", "unresolved")], "c2"), _page([_threat("t2", "unresolved")], "c2")]}
    )

    assert code == "internal_error"
    assert len(result["unresolved_alerts"]) == 2
    assert result["metadata"]["partial_failure"] is True
    assert result["metadata"]["api_failures"][0]["message"] == "pagination cursor repeated"
    assert result["summary"]["unresolved_alerts_total"] is None


@pytest.mark.parametrize(
    "response, expected_code",
    [
        (_resp(200), "internal_error"),  # the body is not JSON
        (_resp(200, {"errors": [{"title": "bad"}], "data": []}), "internal_error"),
        (_resp(400), "internal_error"),
        (_resp(429), "rate_limited"),
        (_resp(503), "target_unreachable"),
    ],
)
def test_failure_on_the_second_page_is_a_partial_failure(response, expected_code):
    result, code, _ = _collect({"activities": [_page([{"id": "a1", "activityType": 153}], "c2"), response]})

    assert code == expected_code
    assert result["status"] == "error"
    assert result["record_count"] == 1
    assert result["metadata"]["partial_failure"] is True
    assert result["summary"]["total_activities"] is None
    assert result["summary"]["unresolved_alerts_total"] == 0

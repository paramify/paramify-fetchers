"""The VER reports cover every issue they should, not just the open ones.

GET /issues returns only OPEN issues unless a status is sent, filters by whole
days, and answers one page at a time. The fake API here does all three, so a fetcher that forgets one loses issues
in these tests the way it would against Paramify.

Run: ``pytest tests/test_ver_issue_coverage.py``
"""

from __future__ import annotations

import importlib.util
import logging
from pathlib import Path

import pytest
import requests

PARAMIFY = Path(__file__).resolve().parent.parent / "fetchers" / "paramify"
IN_PERIOD, BEFORE_PERIOD = "2026-10-15T00:00:00.000Z", "2026-01-15T00:00:00.000Z"
TRUST_CENTER = "https://trust.example.com/acme/deliverables/cpo/download"


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def vc():
    return _load(PARAMIFY / "_shared" / "ver_common.py", "ver_common_coverage")


class _Api:
    """GET /issues as the v0 spec describes it: OPEN by default, then paged."""

    def __init__(self, issues, page=1000):
        self.issues, self.page, self.calls = issues, page, []

    def __call__(self, base_url, token, path, params):
        self.calls.append(dict(params))
        statuses = params.get("status", ["OPEN"])
        first, last = params.get("statusDateStart", ""), params.get("statusDateEnd", "9999")
        matches = [i for i in self.issues if i["status"] in statuses and first <= i["statusDate"][:10] <= last]
        start = int(params.get("cursor", 0))
        end = start + min(self.page, params.get("limit", 500))
        more = end < len(matches)
        return {"issues": matches[start:end],
                "pagination": {"hasMore": more, "nextCursor": str(end) if more else None}}


def _issue(issue_id, status="OPEN", status_date=IN_PERIOD, deviation=None):
    deviations = [{"type": deviation, "deviationMetadata": {"status": "ACCEPTED"}}] if deviation else []
    return {"id": issue_id, "poamId": issue_id, "status": status, "statusDate": status_date,
            "createdAt": BEFORE_PERIOD, "deviations": deviations, "milestones": []}


def _fetch(vc, monkeypatch, api):
    monkeypatch.setattr(vc, "paramify_get", api)
    failures = []
    issues = vc.fetch_all_issues("https://api.test", "token", "project", "2026-10-01", "2026-10-31", failures)
    return issues, failures


def test_issues_closed_in_the_period_are_reported_as_remediated(vc, monkeypatch):
    api = _Api([_issue("open"), _issue("closed", "CLOSED"), _issue("closed-earlier", "CLOSED", BEFORE_PERIOD)])
    issues, failures = _fetch(vc, monkeypatch, api)
    details = {i["id"]: vc.map_vulnerability_detail(i) for i in issues}
    assert set(details) == {"open", "closed"} and failures == []
    assert details["closed"]["finalDisposition"] == "Remediated"


@pytest.mark.parametrize("fetcher, active, accepted", [
    ("vulnerability_detail_report", "vulnerabilities", None),
    ("accepted_vulnerabilities", None, "acceptedVulnerabilities"),
    ("historical_ver_activity", "activeVulnerabilities", "acceptedVulnerabilities"),
])
def test_each_report_places_closed_and_accepted_issues(vc, monkeypatch, fetcher, active, accepted):
    # An issue keeps its accepted deviation after it is closed; it is remediated all the same.
    closed = [_issue(kind, "CLOSED", deviation=kind) for kind in vc.ACCEPTED_DEVIATION_TYPES]
    api = _Api([_issue("open"), _issue("closed", "CLOSED"), *closed,
                _issue("accepted", "ACCEPTED", BEFORE_PERIOD, "ACCEPTED_VULNERABILITY")])
    issues, _ = _fetch(vc, monkeypatch, api)
    module = _load(PARAMIFY / fetcher / "fetcher.py", f"{fetcher}_coverage")
    period = ("2026-10-01",) if fetcher == "historical_ver_activity" else ("2026-10-01", "2026-10-31")
    report = module.build_report(issues, TRUST_CENTER, *period)
    if active:
        assert [v["providerTrackingId"] for v in report[active]] == ["open", "closed", *vc.ACCEPTED_DEVIATION_TYPES]
        assert all(v["finalDisposition"] == "Remediated" for v in report[active][1:])
    if accepted:
        assert [a["vulnerabilityDetail"]["providerTrackingId"] for a in report[accepted]] == ["accepted"]


def test_an_old_false_positive_is_not_kept_as_ongoing(vc, monkeypatch):
    api = _Api([_issue("old", "ACCEPTED", BEFORE_PERIOD, "FALSE_POSITIVE"),
                _issue("new", "ACCEPTED", IN_PERIOD, "FALSE_POSITIVE")])
    issues, _ = _fetch(vc, monkeypatch, api)
    assert [i["id"] for i in issues] == ["new"]
    assert not vc.is_accepted(issues[0])
    assert vc.map_vulnerability_detail(issues[0])["finalDisposition"] == "False Positive"


def test_every_page_is_read(vc, monkeypatch):
    api = _Api([_issue(str(n)) for n in range(5)], page=2)
    issues, failures = _fetch(vc, monkeypatch, api)
    assert [i["id"] for i in issues] == ["0", "1", "2", "3", "4"] and failures == []
    ongoing = [c for c in api.calls if c["status"] == ["OPEN", "ACCEPTED"]]
    assert [c.get("cursor") for c in ongoing] == [None, "2", "4"]
    assert all(c["projectId"] == "project" for c in api.calls)


def test_only_closed_issues_are_asked_for_by_date(vc, monkeypatch):
    api = _Api([_issue("no-date", status_date=""),
                _issue("first-moment", "CLOSED", "2026-10-01T00:00:00.000Z"),
                _issue("last-moment", "CLOSED", "2026-10-31T23:59:59.000Z"),
                _issue("day-before", "CLOSED", "2026-09-30T23:59:59.000Z"),
                _issue("day-after", "CLOSED", "2026-11-01T00:00:00.000Z")])
    issues, _ = _fetch(vc, monkeypatch, api)
    assert [i["id"] for i in issues] == ["no-date", "first-moment", "last-moment"]
    ongoing, closed = api.calls
    assert "statusDateStart" not in ongoing and "statusDateEnd" not in ongoing
    assert closed["status"] == ["CLOSED"]


def test_an_issue_closed_between_the_two_calls_is_reported_once(vc, monkeypatch):
    api = _Api([_issue("moving")])

    def closes_after_the_first_call(*args):
        page = api(*args)
        api.issues = [_issue("moving", "CLOSED")]
        return page

    issues, _ = _fetch(vc, monkeypatch, closes_after_the_first_call)
    assert [(i["id"], i["status"]) for i in issues] == [("moving", "CLOSED")]


def test_a_failed_closed_call_fails_the_report(vc, monkeypatch):
    api = _Api([_issue("open")])

    def flaky(base_url, token, path, params):
        if params["status"] == ["CLOSED"]:
            raise requests.exceptions.ConnectionError("down")
        return api(base_url, token, path, params)

    issues, failures = _fetch(vc, monkeypatch, flaky)
    assert issues == [] and [f["query"] for f in failures] == ["all_issues"]


def test_a_failed_later_page_fails_the_report_instead_of_shortening_it(vc, monkeypatch):
    api = _Api([_issue(str(n)) for n in range(4)], page=2)

    def flaky(base_url, token, path, params):
        if "cursor" in params:
            raise requests.exceptions.ConnectionError("down")
        return api(base_url, token, path, params)

    issues, failures = _fetch(vc, monkeypatch, flaky)
    assert issues == [] and [f["query"] for f in failures] == ["all_issues"]


@pytest.mark.parametrize("response", [
    {"error": "x"}, [], {"issues": None},
    {"issues": [], "pagination": {"hasMore": True, "nextCursor": None}},
    {"issues": [], "pagination": {"hasMore": True, "nextCursor": "same"}},
])
def test_an_unreadable_response_is_a_failure_not_an_empty_report(vc, monkeypatch, response):
    issues, failures = _fetch(vc, monkeypatch, lambda *args: response)
    assert issues == [] and [f["type"] for f in failures] == ["ValueError"]


@pytest.mark.parametrize("uri", [
    "https://acme-docs.s3.us-east-1.amazonaws.com/cpo.json?X-Amz-Signature=not-a-real-one",
    "https://s3.amazonaws.com/acme-docs/cpo.json",
    "https://acme-docs.s3-us-west-2.amazonaws.com/cpo.json",
    "https://storage.googleapis.com/acme-docs/cpo.json",
    "https://acme.blob.core.windows.net/docs/cpo.json",
])
def test_a_storage_address_is_warned_about_without_printing_it(vc, caplog, uri):
    with caplog.at_level(logging.WARNING):
        vc.warn_storage_uri(uri)
    assert "Trust Center" in caplog.text
    assert "acme" not in caplog.text and "Signature" not in caplog.text


@pytest.mark.parametrize("uri", [
    TRUST_CENTER, "https://s3.example.com/cpo.json", "https://abc.execute-api.us-east-1.amazonaws.com/cpo",
    "https://[broken", "not a url",
])
def test_other_addresses_are_not_warned_about(vc, caplog, uri):
    with caplog.at_level(logging.WARNING):
        vc.warn_storage_uri(uri)
    assert caplog.text == ""

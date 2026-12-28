"""gitlab_issue_records lists tracked issues by label, with the day each was due, late closes and approvals.

FakeGitLab stands in for requests.get. It applies the state, label and updated_after filters as GitLab does, because
which issues the list leaves out is the point: an open issue that nobody touched must still be read.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import unquote, urlparse

import pytest
import requests

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER = REPO_ROOT / "fetchers" / "gitlab" / "issue_records" / "fetcher.py"
BASE = "https://gitlab.example.com"
PROJECT = "group/example-project"
SECRET_PROSE = "unrelated prose that must not be kept"
LABELS = ("security-defect", "directive", "maintenance", "approved", "severity::high", "severity::critical")
NOW = datetime.now(timezone.utc)


def _module():
    spec = importlib.util.spec_from_file_location("gitlab_issue_records_under_test", FETCHER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


records_fetcher = _module()
gitlab_api = sys.modules["gitlab_api"]


def ago(days, hour=12):
    return (NOW - timedelta(days=days)).strftime(f"%Y-%m-%dT{hour:02d}:00:00.000Z")


def day(days_ago):
    return (NOW - timedelta(days=days_ago)).strftime("%Y-%m-%d")


class FakeGitLab:
    def __init__(self, issues, routes=None, page_size=100):
        self.issues, self.routes, self.page_size, self.calls = issues, routes or {}, page_size, []

    def get(self, url, headers=None, params=None, timeout=None):
        assert headers == {"PRIVATE-TOKEN": "fake"}
        path = unquote(urlparse(url).path).split(f"/api/v4/projects/{PROJECT}", 1)[1].lstrip("/") or "project"
        params = params or {}
        self.calls.append((path, dict(params)))
        if path in self.routes:
            route = self.routes[path]
        elif path == "project":
            route = {"permissions": {"project_access": {"access_level": 20}, "group_access": None}}
        elif path == "labels":
            route = [{"id": n, "name": name} for n, name in enumerate(LABELS)]
        elif path == "issues":
            route = sorted(
                (i for i in self.issues
                 if params["labels"] in i["labels"] and params["state"] in ("all", i["state"])
                 and i["updated_at"] >= params["updated_after"]),
                key=lambda i: i["updated_at"], reverse=True)
        elif path.rsplit("/", 1)[-1] in ("links", "closed_by", "resource_label_events"):
            route = []
        else:
            route = (404, {"message": "404 Not Found"})
        status, body = route if isinstance(route, tuple) else (200, route)
        out = {}
        if isinstance(body, list):
            page = int(params.get("page", 1))
            size = min(self.page_size, int(params.get("per_page", 20)))
            out["X-Next-Page"] = str(page + 1) if page * size < len(body) else ""
            body = body[(page - 1) * size: page * size]
        response = requests.Response()
        response.status_code, response._content = status, json.dumps(body).encode()
        response.headers.update(out)
        return response

    def count(self, suffix):
        return sum(1 for path, _ in self.calls if path.endswith(suffix))


def user(name):
    return {"id": 1, "name": name.title(), "username": name}


def issue(iid, labels, created=40, closed=None, updated=None, due_date=None, confidential=False, description=""):
    """`created`, `closed` and `updated` are days ago."""
    updated = updated if updated is not None else (closed if closed is not None else created)
    return {
        "id": 1000 + iid, "iid": iid, "title": f"Title of {iid}", "state": "opened" if closed is None else "closed",
        "issue_type": "issue", "severity": "UNKNOWN", "confidential": confidential, "author": user("example-user"),
        "assignees": [user("example-admin")], "created_at": ago(created), "updated_at": ago(updated),
        "closed_at": None if closed is None else ago(closed),
        "closed_by": None if closed is None else user("example-admin"), "labels": list(labels),
        "description": description, "due_date": due_date, "user_notes_count": 1,
        "web_url": f"{BASE}/{PROJECT}/-/issues/{iid}",
    }


def event(label, action, at, by="example-approver"):
    return {"id": 1, "user": user(by), "created_at": at, "label": {"id": 1, "name": label}, "action": action}


ENV = {"GITLAB_ISSUE_LABELS": "security-defect,directive,maintenance"}
WINDOWS = {**ENV, "GITLAB_ISSUE_SEVERITY_LABEL_PREFIX": "severity::",
           "GITLAB_ISSUE_DAYS_ALLOWED_BY_SEVERITY": "critical=15, High=30"}


@pytest.fixture
def run(monkeypatch, tmp_path):
    def _run(fake, env=ENV):
        for name in ("LABELS", "APPROVAL_LABEL", "SEVERITY_LABEL_PREFIX", "DAYS_ALLOWED_BY_SEVERITY", "DAYS_BACK",
                     "MAX_RESULTS", "SECTION_HEADINGS", "SECTION_MAX_CHARS"):
            monkeypatch.delenv(f"GITLAB_ISSUE_{name}", raising=False)
        for name, value in {
            "GITLAB_URL": BASE, "GITLAB_API_TOKEN": "fake", "GITLAB_PROJECT_ID": PROJECT,
            "EVIDENCE_DIR": str(tmp_path), "FETCHER_STATUS_FILE": str(tmp_path / "status" / "s"), **env,
        }.items():
            monkeypatch.setenv(name, value)
        monkeypatch.setattr(gitlab_api, "load_dotenv", lambda: None)
        monkeypatch.setattr(requests, "get", fake.get)
        code = records_fetcher.main()
        files = list(tmp_path.glob("*.json"))
        text = files[0].read_text() if files else ""
        return code, json.loads(text) if text else None, text
    return _run


def by_iid(evidence):
    return {r["iid"]: r for r in evidence["issue_records"]}


def status_file(tmp_path):
    return json.loads((tmp_path / "status" / "s").read_text())


def test_due_dates_and_counts_by_kind(run, assert_summary_documented):
    fake = FakeGitLab([
        issue(1, ["security-defect", "severity::high"], created=40, closed=5),       # 30 days allowed, took 35
        issue(2, ["security-defect", "severity::high"], created=40, closed=20),      # took 20
        issue(3, ["security-defect", "severity::critical"], created=20),             # open, 15 allowed
        issue(4, ["directive"], created=30, closed=10, due_date=day(12)),            # two days late
        issue(5, ["directive"], created=30, due_date=day(-5)),                       # open, due in five days
        issue(6, ["security-defect"], created=3),                                    # no severity, no due date
        issue(7, ["other"], created=3),
    ])
    code, evidence, _ = run(fake, WINDOWS)
    assert code == 0 and evidence["metadata"]["api_failures"] == []
    records = by_iid(evidence)
    assert sorted(records) == [1, 2, 3, 4, 5, 6]
    assert (records[1]["due_by"], records[1]["due_by_source"]) == (day(10), "severity_window")
    assert records[1]["severity"] == "high" and "closed_late" in records[1]["findings"]
    assert records[2]["closed_late"] is False and records[2]["past_due"] is None
    assert "closed_late" not in records[2]["findings"]
    assert records[3]["past_due"] is True and records[3]["closed_late"] is None
    assert records[4]["due_by_source"] == "due_date" and "closed_late" in records[4]["findings"]
    assert records[5]["past_due"] is False and records[5]["findings"] == []
    assert (records[6]["due_by"], records[6]["past_due"], records[6]["closed_late"]) == (None, None, None)
    summary = evidence["summary"]
    assert (summary["total"], summary["open"], summary["closed"]) == (6, 3, 3)
    assert (summary["open_past_due"], summary["closed_late"], summary["without_due_by"]) == (1, 2, 1)
    assert summary["by_kind"]["directive"] == {
        "total": 2, "open": 1, "closed": 1, "open_past_due": 0, "closed_late": 1, "without_due_by": 0,
        "without_severity_window": 2, "severity_lowered": 0, "closed_as_moved_or_duplicate": 0,
        "closed_without_merged_merge_request": 1, "missing_sections": {}, "closed_without_approval": None,
        "approved_after_close": None, "self_approved": None, "median_days_to_close": 20.0}
    assert summary["kinds_with_no_issues"] == ["maintenance"] and summary["truncated"] is False
    assert_summary_documented("gitlab/issue_records", summary)
    assert summary["without_severity_window"] == 3 and summary["confidential_issues_visible"] is True


def test_label_events_are_read_only_when_something_needs_them(run):
    fake = FakeGitLab([issue(1, ["directive"])])
    run(fake)
    assert fake.count("/resource_label_events") == 0


def test_an_open_issue_nobody_touched_is_still_read(run):
    # The list goes by last update. An open issue older than days_back is the one most likely to be overdue.
    fake = FakeGitLab([issue(1, ["directive"], created=400, due_date=day(380)),
                       issue(2, ["directive"], created=400, closed=390)])
    code, evidence, _ = run(fake)
    assert code == 0 and sorted(by_iid(evidence)) == [1]  # 2 was closed outside the period
    assert evidence["summary"]["open_past_due"] == 1


@pytest.mark.parametrize("own_due, expected, source", [
    (5, 10, "severity_window"),  # a due date later than the window does not extend it
    (15, 15, "due_date"),
    (10, 10, "due_date"),
])
def test_the_earlier_day_counts(run, own_due, expected, source):
    fake = FakeGitLab([issue(1, ["security-defect", "severity::high"], created=40, due_date=day(own_due))])
    _, evidence, _ = run(fake, WINDOWS)
    assert (by_iid(evidence)[1]["due_by"], by_iid(evidence)[1]["due_by_source"]) == (day(expected), source)


@pytest.mark.parametrize("closed_at, late", [
    ("2026-03-10T23:59:59.000Z", False),          # closed on the due day
    ("2026-03-11T00:00:00.000Z", True),
    ("2026-03-11T01:00:00.000+02:00", False),     # still March 10 in UTC
])
def test_the_due_day_is_a_whole_day_in_utc(run, closed_at, late):
    item = issue(1, ["directive"], closed=1, due_date="2026-03-10")
    item["closed_at"] = closed_at
    _, evidence, _ = run(FakeGitLab([item]))
    assert by_iid(evidence)[1]["closed_late"] is late


def test_an_open_issue_due_today_is_not_past_due(run):
    _, evidence, _ = run(FakeGitLab([issue(1, ["directive"], due_date=datetime.now(timezone.utc).strftime("%Y-%m-%d"))]))
    assert by_iid(evidence)[1]["past_due"] is False


def test_an_unreadable_close_date_is_unknown_not_on_time(run):
    item = issue(1, ["directive"], closed=1, due_date=day(30))
    item["closed_at"] = None
    _, evidence, _ = run(FakeGitLab([item]))
    record = by_iid(evidence)[1]
    assert record["closed_late"] is None and record["unknown"] == ["close_date_not_read"]
    assert evidence["summary"]["closed_late"] is None


def test_approvals_are_counted_for_each_kind(run):
    fake = FakeGitLab(
        [issue(1, ["maintenance", "approved"], closed=5), issue(2, ["maintenance"], closed=5),
         issue(3, ["security-defect"], closed=5), issue(4, ["maintenance", "approved"], closed=5),
         issue(5, ["maintenance", "approved"], closed=5)],
        {"issues/1/resource_label_events": [event("approved", "add", ago(10))],
         "issues/4/resource_label_events": [event("approved", "add", ago(2))],
         "issues/5/resource_label_events": [event("approved", "add", ago(10), by="example-user")]})
    code, evidence, _ = run(fake, {**ENV, "GITLAB_ISSUE_APPROVAL_LABEL": "approved"})
    assert code == 0
    records = by_iid(evidence)
    assert records[1]["approved_by"] == "example-approver" and "self_approved" not in records[1]["findings"]
    assert "closed_without_approval" in records[2]["findings"]
    assert "approved_after_close" in records[4]["findings"]
    assert records[5]["self_approved"] is True and "self_approved" in records[5]["findings"]
    maintenance = evidence["summary"]["by_kind"]["maintenance"]
    assert (maintenance["closed_without_approval"], maintenance["approved_after_close"]) == (1, 1)
    assert maintenance["self_approved"] == 1
    assert evidence["summary"]["closed_without_approval"] == 2  # the defect counts here too, so by_kind is the one to use


def test_an_unread_approval_is_null_only_where_it_matters(run, tmp_path):
    fake = FakeGitLab([issue(1, ["maintenance"], closed=5), issue(2, ["directive"], closed=5)],
                      {"issues/1/resource_label_events": (403, {"message": "403 Forbidden"})})
    code, evidence, _ = run(fake, {**ENV, "GITLAB_ISSUE_APPROVAL_LABEL": "approved"})
    assert code == 1 and status_file(tmp_path)["code"] == "partial_failure"
    assert by_iid(evidence)[1]["unknown"] == ["approval_not_read"] and by_iid(evidence)[1]["self_approved"] is None
    summary = evidence["summary"]
    assert summary["closed_without_approval"] is None
    assert summary["by_kind"]["maintenance"]["closed_without_approval"] is None
    assert summary["by_kind"]["directive"]["closed_without_approval"] == 1


def test_confidential_and_linked_titles_and_other_prose_are_not_kept(run):
    description = f"## Notes\n{SECRET_PROSE}\n\n## Work done\nReplaced the runtime.\n"
    link = {"id": 9, "iid": 9, "title": SECRET_PROSE, "state": "opened", "labels": [], "link_type": "relates_to",
            "description": SECRET_PROSE, "due_date": None, "confidential": True,
            "web_url": f"{BASE}/group/other/-/issues/9"}
    merge_request = {"iid": 12, "title": SECRET_PROSE, "description": SECRET_PROSE, "state": "merged",
                     "merged_at": ago(5), "web_url": f"{BASE}/{PROJECT}/-/merge_requests/12"}
    item = issue(1, ["security-defect"], closed=5, confidential=True, description=description)
    item["title"] = SECRET_PROSE
    fake = FakeGitLab([item, issue(2, ["security-defect"])],
                      {"issues/1/links": [link], "issues/1/closed_by": [merge_request]})
    _, evidence, text = run(fake, {**ENV, "GITLAB_ISSUE_SECTION_HEADINGS": "Work done"})
    assert SECRET_PROSE not in text
    record = by_iid(evidence)[1]
    assert record["title"] is None and record["confidential"] is True
    assert by_iid(evidence)[2]["title"] == "Title of 2"
    assert record["sections"]["Work done"]["text"] == "Replaced the runtime."
    assert record["linked_issues"] == [{
        "project_path": "group/other", "iid": 9, "state": "opened", "labels": [], "link_type": "relates_to",
        "due_date": None, "closed_at": None}]
    assert record["closing_merge_requests"][0]["iid"] == 12


def test_every_page_is_read_and_the_limit_is_reported(run):
    issues = [issue(n, ["directive"], updated=n) for n in range(1, 8)]
    _, evidence, _ = run(FakeGitLab(issues, page_size=2))
    assert evidence["summary"]["total"] == 7 and evidence["summary"]["truncated"] is False
    _, evidence, _ = run(FakeGitLab(issues, page_size=2), {**ENV, "GITLAB_ISSUE_MAX_RESULTS": "3"})
    assert evidence["summary"]["total"] == 3 and evidence["summary"]["truncated"] is True


def test_no_issues_is_a_normal_result(run):
    code, evidence, _ = run(FakeGitLab([]))
    assert code == 0 and evidence["issue_records"] == [] and evidence["summary"]["total"] == 0
    assert evidence["summary"]["kinds_with_no_issues"] == ["security-defect", "directive", "maintenance"]


def test_a_misspelt_label_fails_the_run(run, tmp_path):
    code, evidence, _ = run(FakeGitLab([issue(1, ["directive"])]), {"GITLAB_ISSUE_LABELS": "directive,maintenence"})
    assert code == 1 and evidence["metadata"]["api_failures"][0]["type"] == "LabelNotFound"
    assert evidence["summary"]["total"] == 1


@pytest.mark.parametrize("status, code_name", [(401, "auth_failed"), (403, "not_authorized"), (404, "not_authorized")])
def test_an_unread_issues_list_is_null_not_empty(run, tmp_path, status, code_name):
    code, evidence, _ = run(FakeGitLab([], {"issues": (status, {"message": "no"})}))
    assert code == 1 and evidence["issue_records"] is None and evidence["summary"] is None
    assert status_file(tmp_path)["code"] == code_name


def test_unread_links_are_null_and_fail_the_run(run):
    code, evidence, _ = run(FakeGitLab([issue(1, ["directive"])], {"issues/1/links": (500, {"message": "boom"})}))
    assert code == 1 and by_iid(evidence)[1]["linked_issues"] is None
    assert by_iid(evidence)[1]["unknown"] == ["linked_issues_not_read"]


@pytest.mark.parametrize("env, named", [
    ({}, "GITLAB_ISSUE_LABELS"),
    ({**WINDOWS, "GITLAB_ISSUE_DAYS_ALLOWED_BY_SEVERITY": "high"}, "GITLAB_ISSUE_DAYS_ALLOWED_BY_SEVERITY"),
    ({**WINDOWS, "GITLAB_ISSUE_DAYS_ALLOWED_BY_SEVERITY": "high=0"}, "GITLAB_ISSUE_DAYS_ALLOWED_BY_SEVERITY"),
    ({**WINDOWS, "GITLAB_ISSUE_DAYS_ALLOWED_BY_SEVERITY": "high=3,HIGH=9"}, "GITLAB_ISSUE_DAYS_ALLOWED_BY_SEVERITY"),
    ({**WINDOWS, "GITLAB_ISSUE_DAYS_ALLOWED_BY_SEVERITY": "high=99999999999"}, "GITLAB_ISSUE_DAYS_ALLOWED_BY_SEVERITY"),
    ({**WINDOWS, "GITLAB_ISSUE_DAYS_ALLOWED_BY_SEVERITY": "high=\u00b2"}, "GITLAB_ISSUE_DAYS_ALLOWED_BY_SEVERITY"),
    ({**ENV, "GITLAB_ISSUE_DAYS_ALLOWED_BY_SEVERITY": "high=3"}, "GITLAB_ISSUE_SEVERITY_LABEL_PREFIX"),
    ({**ENV, "GITLAB_ISSUE_DAYS_BACK": "-1"}, "GITLAB_ISSUE_DAYS_BACK"),
])
def test_unusable_settings_are_bad_config(run, tmp_path, env, named):
    fake = FakeGitLab([])
    code, evidence, _ = run(fake, env)
    assert code == 1 and evidence is None and fake.calls == []
    assert status_file(tmp_path)["code"] == "bad_config" and named in status_file(tmp_path)["error"]


@pytest.mark.parametrize("labels", [["security-defect", "severity::moderate"], ["security-defect"]])
def test_a_severity_without_a_window_is_unknown_even_with_a_far_due_date(run, labels):
    # Without this, a due date next year makes an old defect read as on time.
    _, evidence, _ = run(FakeGitLab([issue(1, labels, created=200, due_date=day(-300))]), WINDOWS)
    record = by_iid(evidence)[1]
    assert record["severity_window_found"] is False and "severity_window_not_found" in record["unknown"]
    assert evidence["summary"]["by_kind"]["security-defect"]["without_severity_window"] == 1


def test_a_label_in_another_case_fails_the_run(run):
    # GitLab's filter compares case, so this label would match nothing and every count would be 0.
    code, evidence, _ = run(FakeGitLab([issue(1, ["directive"], created=300, due_date=day(200))]),
                            {"GITLAB_ISSUE_LABELS": "Directive"})
    assert code == 1 and evidence["metadata"]["api_failures"][0]["type"] == "LabelNotFound"


@pytest.mark.parametrize("permissions, visible, code", [
    ({"project_access": {"access_level": 10}, "group_access": None}, False, 1),   # Guest
    ({"project_access": {"access_level": 10}, "group_access": {"access_level": 40}}, True, 0),
    ({"project_access": {"access_level": 15}, "group_access": None}, True, 0),    # Planner
    ({"project_access": None, "group_access": None}, None, 0),
])
def test_a_role_that_hides_confidential_issues_fails_the_run(run, permissions, visible, code):
    exit_code, evidence, _ = run(FakeGitLab([issue(1, ["directive"])], {"project": {"permissions": permissions}}))
    assert exit_code == code and evidence["summary"]["confidential_issues_visible"] is visible


def test_an_unread_role_is_null_and_fails_the_run(run):
    code, evidence, _ = run(FakeGitLab([issue(1, ["directive"])], {"project": (500, {"message": "boom"})}))
    assert code == 1 and evidence["summary"]["confidential_issues_visible"] is None and evidence["summary"]["total"] == 1


def test_moved_and_duplicate_closes_are_not_plain_closes(run):
    moved, duplicate, done = (issue(n, ["security-defect"], closed=5) for n in (1, 2, 3))
    moved["moved_to_id"] = 555
    duplicate["_links"] = {"closed_as_duplicate_of": f"{BASE}/api/v4/projects/1/issues/9"}
    done["moved_to_id"], done["_links"] = None, {"closed_as_duplicate_of": None}
    merged = {"iid": 12, "state": "merged", "merged_at": ago(5), "web_url": f"{BASE}/{PROJECT}/-/merge_requests/12"}
    _, evidence, _ = run(FakeGitLab([moved, duplicate, done], {
        "issues/3/closed_by": [merged], "issues/2/closed_by": [{**merged, "state": "opened", "merged_at": None}]}))
    records = by_iid(evidence)
    assert records[1]["moved"] is True and records[2]["duplicate"] is True and records[3]["findings"] == []
    assert evidence["summary"]["closed_as_moved_or_duplicate"] == 2
    assert evidence["summary"]["closed_without_merged_merge_request"] == 2


def test_the_strictest_of_several_severity_labels_counts(run):
    _, evidence, _ = run(FakeGitLab([issue(1, ["security-defect", "severity::high", "severity::critical"], created=20)]),
                         WINDOWS)
    assert by_iid(evidence)[1]["severity"] == "critical" and by_iid(evidence)[1]["past_due"] is True


def test_a_lowered_severity_is_reported(run):
    items = [issue(1, ["security-defect", "severity::high"], created=20), issue(2, ["security-defect", "severity::critical"])]
    fake = FakeGitLab(items, {
        "issues/1/resource_label_events": [event("severity::critical", "add", ago(20)),
                                           event("severity::critical", "remove", ago(1)),
                                           event("severity::high", "add", ago(1))],
        "issues/2/resource_label_events": [event("severity::high", "remove", ago(1)),
                                           event("severity::critical", "add", ago(1))]})
    _, evidence, _ = run(fake, WINDOWS)
    records = by_iid(evidence)
    assert "severity_lowered" in records[1]["findings"] and "severity_lowered" not in records[2]["findings"]
    assert [e["action"] for e in records[1]["severity_changes"]] == ["add", "remove", "add"]
    assert evidence["summary"]["severity_lowered"] == 1


def test_an_approval_by_an_unnamed_user_is_not_known_to_be_independent(run):
    deleted = {**event("approved", "add", ago(10)), "user": None}
    _, evidence, _ = run(FakeGitLab([issue(1, ["maintenance", "approved"], closed=5)],
                                    {"issues/1/resource_label_events": [deleted]}),
                         {**ENV, "GITLAB_ISSUE_APPROVAL_LABEL": "approved"})
    assert by_iid(evidence)[1]["self_approved"] is None and evidence["summary"]["self_approved"] is None


def test_closed_issues_without_a_required_section_are_counted(run):
    items = [issue(1, ["maintenance"], closed=5, description="## Work done\nPatched.\n"),
             issue(2, ["maintenance"], closed=5, description="## Work done\nTBD\n"),
             issue(3, ["maintenance"], closed=5), issue(4, ["maintenance"])]
    _, evidence, _ = run(FakeGitLab(items), {**ENV, "GITLAB_ISSUE_SECTION_HEADINGS": "Work done"})
    assert evidence["summary"]["by_kind"]["maintenance"]["missing_sections"] == {"Work done": 2}

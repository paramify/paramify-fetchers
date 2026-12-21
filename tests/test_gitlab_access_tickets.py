"""gitlab_access_tickets lists issues with any configured access label, with approval dates, links and closing MRs.

FakeGitLab stands in for requests.get. It filters the issues list by labels (every label named) and issue_type as
GitLab does, and pages every list.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from urllib.parse import unquote, urlparse

import pytest
import requests

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER = REPO_ROOT / "fetchers" / "gitlab" / "access_tickets" / "fetcher.py"
BASE = "https://gitlab.example.com"
PROJECT = "group/example-project"
SECRET_PROSE = "unrelated prose that must not be kept"


def _module():
    spec = importlib.util.spec_from_file_location("gitlab_access_tickets_under_test", FETCHER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


tickets = _module()
gitlab_api = sys.modules["gitlab_api"]


# The labels that exist in the fake project and its groups, besides the ones on its issues.
PROJECT_LABELS = ("access-request", "access-removal", "access-approved", "incident", "post-incident-review",
                  "corrective-action")


class FakeGitLab:
    """issues: every issue in the project. routes: path under the project -> a list (paged) or (status, body).
    An unknown path answers 404, as GitLab does. `labels` lists PROJECT_LABELS and every label on an issue."""

    def __init__(self, issues, routes=None, page_size=100):
        self.issues, self.routes, self.page_size, self.calls = issues, routes or {}, page_size, []

    def get(self, url, headers=None, params=None, timeout=None):
        assert headers == {"PRIVATE-TOKEN": "fake"}
        path = unquote(urlparse(url).path).split(f"/api/v4/projects/{PROJECT}/", 1)[1]
        params = params or {}
        self.calls.append((path, dict(params)))
        if path == "labels" and path not in self.routes:
            assert params.get("include_ancestor_groups") == "true"
            names = dict.fromkeys([*PROJECT_LABELS, *(label for i in self.issues for label in i["labels"])])
            route = [{"id": n, "name": name} for n, name in enumerate(names)]
        elif path == "issues":
            route = [i for i in self.issues
                     if all(label in i["labels"] for label in filter(None, params.get("labels", "").split(",")))
                     and params.get("issue_type", i["issue_type"]) == i["issue_type"]]
            assert (params["order_by"], params["sort"], params["state"]) == ("updated_at", "desc", "all")
            route.sort(key=lambda i: i["updated_at"], reverse=True)
        else:
            route = self.routes.get(path, (404, {"message": "404 Not Found"}))
        status, body = route if isinstance(route, tuple) else (200, route)
        headers = {}
        if isinstance(body, list):
            page = int(params.get("page", 1))
            size = min(self.page_size, int(params.get("per_page", 20)))
            headers["X-Next-Page"] = str(page + 1) if page * size < len(body) else ""
            body = body[(page - 1) * size: page * size]
        response = requests.Response()
        response.status_code, response._content = status, json.dumps(body).encode()
        response.headers.update(headers)
        return response

    def count(self, suffix):
        return sum(1 for path, _ in self.calls if path.endswith(suffix))


def user(name):
    return {"id": 1, "name": name.title(), "username": name}


def issue(iid, labels, closed_at=None, description="", updated="2026-12-01T00:00:00.000Z", confidential=False):
    return {
        "id": 1000 + iid, "iid": iid, "title": f"Access {iid}", "state": "closed" if closed_at else "opened",
        "issue_type": "issue", "confidential": confidential, "author": user("example-user"), "assignees": [user("example-admin")],
        "created_at": "2026-11-01T00:00:00.000Z", "updated_at": updated, "closed_at": closed_at,
        "closed_by": user("example-admin") if closed_at else None, "labels": list(labels),
        "description": description, "user_notes_count": 2, "web_url": f"{BASE}/{PROJECT}/-/issues/{iid}",
    }


def event(label, action, at, by="example-approver"):
    return {"id": 1, "user": user(by), "created_at": at, "resource_type": "Issue", "resource_id": 1,
            "label": {"id": 1, "name": label}, "action": action}


def linked(iid, labels=(), project="group/other-project"):
    return {"id": 2000 + iid, "iid": iid, "title": f"Linked {iid}", "state": "opened", "labels": list(labels),
            "description": SECRET_PROSE, "due_date": None, "link_type": "relates_to",
            "web_url": f"{BASE}/{project}/-/issues/{iid}"}


def merge_request(iid):
    return {"id": 3000 + iid, "iid": iid, "state": "merged", "merged_at": "2026-11-02T00:00:00.000Z",
            "description": SECRET_PROSE, "web_url": f"{BASE}/{PROJECT}/-/merge_requests/{iid}"}


def routes_for(issues, **per_issue):
    """A healthy GitLab's per-issue lists; `per_issue` overrides one list for every issue."""
    routes = {}
    for item in issues:
        base = f"issues/{item['iid']}"
        routes |= {f"{base}/resource_label_events": [], f"{base}/links": [], f"{base}/closed_by": []}
        routes |= {f"{base}/{name}": route for name, route in per_issue.items()}
    return routes


ENV = {"GITLAB_ACCESS_LABELS": "access-request,access-removal", "GITLAB_ACCESS_APPROVAL_LABEL": "access-approved"}


@pytest.fixture
def run(monkeypatch, tmp_path):
    def _run(fake, env=ENV):
        for name in ("LABELS", "APPROVAL_LABEL", "DAYS_BACK", "MAX_RESULTS", "SECTION_HEADINGS", "SECTION_MAX_CHARS"):
            monkeypatch.delenv(f"GITLAB_ACCESS_{name}", raising=False)
        for name, value in {
            "GITLAB_URL": BASE, "GITLAB_API_TOKEN": "fake", "GITLAB_PROJECT_ID": PROJECT,
            "EVIDENCE_DIR": str(tmp_path), "FETCHER_STATUS_FILE": str(tmp_path / "status" / "s"), **env,
        }.items():
            monkeypatch.setenv(name, value)
        monkeypatch.setattr(gitlab_api, "load_dotenv", lambda: None)
        monkeypatch.setattr(requests, "get", fake.get)
        code = tickets.main()
        files = list(tmp_path.glob("*.json"))
        return code, json.loads(files[0].read_text()) if files else None, files[0].read_text() if files else ""
    return _run


def status_file(tmp_path):
    return json.loads((tmp_path / "status" / "s").read_text())


DESCRIPTION = f"""## Summary
{SECRET_PROSE}

## Justification
Needs read access for on-call.

## Access requested
- [x] Read only
- [ ] Admin
"""


def normal_project():
    issues = [
        issue(1, ["access-request", "access-approved"], "2026-11-05T00:00:00.000Z", DESCRIPTION),
        issue(2, ["access-removal"], "2026-11-03T00:00:00.000Z"),
        issue(3, ["access-request"]),
        issue(4, ["access-request", "access-approved"], "2026-11-02T00:00:00.000Z"),
        issue(5, ["bug"], "2026-11-02T00:00:00.000Z"),
    ]
    routes = routes_for(issues)
    routes["issues/1/resource_label_events"] = [
        event("access-request", "add", "2026-11-01T00:00:00.000Z", by="example-user"),
        event("access-approved", "add", "2026-11-02T00:00:00.000Z"),
        event("access-approved", "remove", "2026-11-03T00:00:00.000Z"),
        event("access-approved", "add", "2026-11-04T00:00:00.000Z", by="example-other"),
    ]
    routes["issues/4/resource_label_events"] = [event("access-approved", "add", "2026-11-03T00:00:00.000Z")]
    routes["issues/1/links"] = [linked(9, ["access-review"])]
    routes["issues/1/closed_by"] = [merge_request(12)]
    return FakeGitLab(issues, routes)


def test_access_tickets_with_their_approval(run, assert_summary_documented):
    code, evidence, text = run(normal_project(), {**ENV, "GITLAB_ACCESS_SECTION_HEADINGS": "Justification,Access requested"})
    assert code == 0 and evidence["status"] == "success" and evidence["metadata"]["api_failures"] == []
    records = {r["iid"]: r for r in evidence["access_tickets"]}
    assert sorted(records) == [1, 2, 3, 4]  # issue 5 has no access label
    first = records[1]
    assert first["kinds"] == ["access-request"]
    assert first["author"] == "example-user" and first["assignees"] == ["example-admin"]
    assert first["closed_by"] == "example-admin" and first["days_to_close"] == 4.0 and first["note_count"] == 2
    # The label was added, removed and added again: the add that was still in place at the close is the approval.
    assert first["approved_at"] == "2026-11-04T00:00:00.000Z" and first["approved_by"] == "example-other"
    assert first["approved_before_close"] is True and first["findings"] == [] and first["unknown"] == []
    assert first["self_approved"] is False and first["confidential"] is False
    assert [e["action"] for e in first["label_events"]] == ["add", "add", "remove", "add"]
    assert first["linked_issues"] == [{
        "project_path": "group/other-project", "iid": 9, "title": "Linked 9", "state": "opened",
        "labels": ["access-review"], "link_type": "relates_to", "due_date": None, "closed_at": None}]
    assert first["closing_merge_requests"] == [
        {"project_path": PROJECT, "iid": 12, "state": "merged", "merged_at": "2026-11-02T00:00:00.000Z"}]
    assert records[2]["findings"] == ["closed_without_approval"] and records[2]["approved_before_close"] is False
    assert records[3]["approved_before_close"] is None and records[3]["findings"] == []  # still open
    assert records[4]["findings"] == ["approved_after_close"] and records[4]["approved_before_close"] is False
    summary = evidence["summary"]
    assert summary == {
        "total": 4, "open": 1, "closed": 3, "by_kind": {"access-request": 3, "access-removal": 1},
        "closed_without_approval": 1, "approved_after_close": 1, "self_approved": 0, "median_days_to_close": 2.0,
        "truncated": False,
    }
    assert SECRET_PROSE not in text
    assert_summary_documented("gitlab/access_tickets", summary)


def test_only_configured_sections_are_kept(run):
    code, evidence, text = run(normal_project(), {
        **ENV, "GITLAB_ACCESS_SECTION_HEADINGS": "Justification,Access requested,Expiry",
        "GITLAB_ACCESS_SECTION_MAX_CHARS": "10"})
    assert code == 0
    sections = next(r for r in evidence["access_tickets"] if r["iid"] == 1)["sections"]
    assert sorted(sections) == ["Access requested", "Expiry", "Justification"]
    assert sections["Justification"]["present"] is True
    assert sections["Justification"]["text"] == "Needs read" and sections["Justification"]["truncated"] is True
    # A task list is content: its lines stay in the text, and the ticked ones are in selected too.
    assert sections["Access requested"]["selected"] == ["Read only"]
    assert sections["Access requested"]["text"] == "- [x] Read" and sections["Access requested"]["filled_in"] is True
    assert sections["Expiry"]["present"] is False and sections["Expiry"]["text"] is None
    assert SECRET_PROSE not in text and "Summary" not in text


def test_no_section_headings_keeps_no_description(run):
    _, evidence, text = run(normal_project())
    assert all(r["sections"] == {} for r in evidence["access_tickets"])
    assert "on-call" not in text


def test_no_access_tickets_is_a_normal_result(run, tmp_path):
    code, evidence, _ = run(FakeGitLab([issue(5, ["bug"])]))
    assert code == 0 and not (tmp_path / "status" / "s").exists()
    assert evidence["access_tickets"] == []
    assert evidence["summary"] == {
        "total": 0, "open": 0, "closed": 0, "by_kind": {"access-request": 0, "access-removal": 0},
        "closed_without_approval": 0, "approved_after_close": 0, "self_approved": 0, "median_days_to_close": None,
        "truncated": False,
    }


def test_without_an_approval_label_the_approval_fields_are_null(run):
    code, evidence, _ = run(normal_project(), {"GITLAB_ACCESS_LABELS": "access-request,access-removal"})
    assert code == 0
    assert all(r["approved_before_close"] is None and r["approved_at"] is None for r in evidence["access_tickets"])
    assert evidence["summary"]["closed_without_approval"] is None
    assert evidence["summary"]["approved_after_close"] is None
    assert evidence["summary"]["self_approved"] is None
    assert all(r["self_approved"] is None for r in evidence["access_tickets"])


def test_a_ticket_with_two_access_labels_is_read_once(run):
    fake = FakeGitLab([issue(1, ["access-request", "access-removal"], "2026-11-03T00:00:00.000Z")],
                      routes_for([issue(1, [])]))
    code, evidence, _ = run(fake)
    assert code == 0 and [r["iid"] for r in evidence["access_tickets"]] == [1]
    assert evidence["access_tickets"][0]["kinds"] == ["access-request", "access-removal"]
    assert evidence["summary"]["total"] == 1
    assert evidence["summary"]["by_kind"] == {"access-request": 1, "access-removal": 1}
    # One list call for each label, as GitLab's labels filter needs every label it names.
    assert [p["labels"] for path, p in fake.calls if path == "issues"] == ["access-request", "access-removal"]
    assert fake.count("/links") == 1


def test_every_page_is_read(run):
    issues = [issue(i, ["access-request"], updated=f"2026-12-{i:02d}T00:00:00.000Z") for i in range(1, 6)]
    routes = routes_for(issues)
    routes["issues/5/resource_label_events"] = [
        event("access-approved", "add", "2026-11-01T00:00:00.000Z"), event("access-request", "add", "2026-11-02T00:00:00.000Z"),
        event("access-approved", "remove", "2026-11-03T00:00:00.000Z")]
    fake = FakeGitLab(issues, routes, page_size=2)
    code, evidence, _ = run(fake)
    assert code == 0 and [r["iid"] for r in evidence["access_tickets"]] == [5, 4, 3, 2, 1]
    assert [(p["labels"], p["page"]) for path, p in fake.calls if path == "issues"] == [
        ("access-request", 1), ("access-request", 2), ("access-request", 3), ("access-removal", 1)]
    assert len(evidence["access_tickets"][0]["label_events"]) == 3
    assert fake.count("issues/5/resource_label_events") == 2


def test_max_results_cuts_and_flags(run):
    issues = [issue(i, ["access-request"], updated=f"2026-12-{i:02d}T00:00:00.000Z") for i in range(1, 6)]
    fake = FakeGitLab(issues, routes_for(issues), page_size=2)
    code, evidence, _ = run(fake, {**ENV, "GITLAB_ACCESS_MAX_RESULTS": "3"})
    assert code == 0 and [r["iid"] for r in evidence["access_tickets"]] == [5, 4, 3]
    assert evidence["summary"]["truncated"] is True and evidence["summary"]["total"] == 3
    assert fake.count("/links") == 3


def test_denied_reads_are_null_and_recorded_and_keep_the_rest(run, tmp_path):
    fake = normal_project()
    fake.routes["issues/1/links"] = (403, {"message": "403 Forbidden"})
    fake.routes["issues/2/resource_label_events"] = (403, {"message": "403 Forbidden"})
    code, evidence, _ = run(fake)
    assert code == 1 and status_file(tmp_path)["code"] == "partial_failure"
    assert evidence["status"] == "success" and evidence["metadata"]["partial_failure"] is True
    assert [(f["operation"], f["type"]) for f in evidence["metadata"]["api_failures"]] == [
        ("list issue links", "HTTPError"), ("list issue resource_label_events", "HTTPError")]
    records = {r["iid"]: r for r in evidence["access_tickets"]}
    assert records[1]["linked_issues"] is None and records[1]["unknown"] == ["linked_issues_not_read"]
    assert records[1]["closing_merge_requests"] is not None and records[1]["approved_before_close"] is True
    assert records[2]["label_events"] is None and records[2]["approved_before_close"] is None
    assert records[2]["findings"] == [] and records[2]["unknown"] == ["approval_not_read", "label_events_not_read"]
    # One closed ticket's approval is unknown, so the counts are too.
    assert evidence["summary"]["closed_without_approval"] is None
    assert evidence["summary"]["approved_after_close"] is None
    assert evidence["summary"]["self_approved"] is None
    assert evidence["summary"]["total"] == 4


@pytest.mark.parametrize("answer, kind", [
    (requests.exceptions.ConnectTimeout("slow"), "ConnectTimeout"),
    ({"message": "not a list"}, "TypeError"),
    ((500, {"message": "boom"}), "HTTPError"),
])
def test_other_per_issue_failures_are_recorded(run, answer, kind):
    fake = normal_project()
    if isinstance(answer, Exception):
        real_get = fake.get

        def get(url, **kwargs):
            if url.endswith("/closed_by"):
                raise answer
            return real_get(url, **kwargs)
        fake.get = get
    else:
        for item in fake.issues:
            fake.routes[f"issues/{item['iid']}/closed_by"] = answer
    code, evidence, _ = run(fake)
    assert code == 1 and {f["type"] for f in evidence["metadata"]["api_failures"]} == {kind}
    assert all(r["closing_merge_requests"] is None for r in evidence["access_tickets"])


def test_a_failed_issues_list_is_a_failed_run(run, tmp_path):
    fake = FakeGitLab([])
    fake.get = lambda url, **kw: FakeGitLab.get(fake, url, **kw) if "/issues" not in url else _denied()
    code, evidence, _ = run(fake)
    assert code == 1 and status_file(tmp_path)["code"] == "not_authorized"
    assert evidence["status"] == "error" and evidence["access_tickets"] is None and evidence["summary"] is None
    assert evidence["metadata"]["api_failures"][0]["operation"] == "list issues labels=access-request"


def _denied():
    response = requests.Response()
    response.status_code, response._content = 403, b'{"message": "403 Forbidden"}'
    return response


def test_rate_limit_waits_for_retry_after(run, monkeypatch):
    waits = []
    monkeypatch.setattr(gitlab_api.time, "sleep", waits.append)
    fake = normal_project()
    real_get, answers = fake.get, [429]

    def get(url, **kwargs):
        if url.endswith("issues/1/links") and answers:
            answers.pop()
            response = requests.Response()
            response.status_code, response._content = 429, b"{}"
            response.headers["Retry-After"] = "7"
            return response
        return real_get(url, **kwargs)
    fake.get = get
    code, evidence, _ = run(fake)
    assert code == 0 and waits == [7.0]


@pytest.mark.parametrize("env, name", [
    ({"GITLAB_ACCESS_LABELS": " , "}, "GITLAB_ACCESS_LABELS"),
    ({**ENV, "GITLAB_ACCESS_DAYS_BACK": "0"}, "GITLAB_ACCESS_DAYS_BACK"),
    ({**ENV, "GITLAB_ACCESS_MAX_RESULTS": "many"}, "GITLAB_ACCESS_MAX_RESULTS"),
])
def test_unusable_setting_is_bad_config(run, tmp_path, env, name):
    fake = FakeGitLab([])
    code, evidence, _ = run(fake, env)
    assert code == 1 and evidence is None and fake.calls == []
    assert status_file(tmp_path)["code"] == "bad_config" and name in status_file(tmp_path)["error"]


# --- the approval is the state of the label at the close ----------------------------

CLOSED = "2026-11-10T00:00:00.000Z"


def day(n):
    return f"2026-11-{n:02d}T00:00:00.000Z"


@pytest.mark.parametrize("events, has_label_now, expected", [
    # Added on day 2 and removed on day 3: the approval was taken back before the close on day 10.
    ([("add", 2), ("remove", 3)], False, (None, None, False, ["closed_without_approval"], [])),
    # Added, removed and added again before the close: the add still in place is the approval.
    ([("add", 2), ("remove", 3), ("add", 4, "example-other")], True,
     (day(4), "example-other", True, [], [])),
    # Removed after the close: the label was in place at the close.
    ([("add", 2), ("remove", 12)], False, (day(2), "example-approver", True, [], [])),
    # Taken back before the close and added again after it.
    ([("add", 2), ("remove", 3), ("add", 12, "example-other")], True,
     (day(12), "example-other", False, ["approved_after_close"], [])),
    # Added for the first time after the close.
    ([("add", 12)], True, (day(12), "example-approver", False, ["approved_after_close"], [])),
    # Never added.
    ([], False, (None, None, False, ["closed_without_approval"], [])),
    # The ticket has the label now, but no event adds it (for example, a label renamed since): unknown, not a finding.
    ([], True, (None, None, None, [], ["approval_event_missing"])),
    ([("add", 2), ("remove", 3)], True, (None, None, None, [], ["approval_event_missing"])),
])
def test_approval_is_the_label_state_at_the_close(run, events, has_label_now, expected):
    labels = ["access-request"] + (["access-approved"] if has_label_now else [])
    tickets_ = [issue(1, labels, CLOSED)]
    routes = routes_for(tickets_)
    routes["issues/1/resource_label_events"] = [
        event("access-approved", e[0], day(e[1]), by=e[2] if len(e) > 2 else "example-approver") for e in events]
    code, evidence, _ = run(FakeGitLab(tickets_, routes))
    assert code == 0
    record = evidence["access_tickets"][0]
    approved_at, approved_by, before, findings, unknown = expected
    assert (record["approved_at"], record["approved_by"], record["approved_before_close"]) == (
        approved_at, approved_by, before)
    assert record["findings"] == findings and record["unknown"] == unknown
    summary = evidence["summary"]
    if unknown:
        assert summary["closed_without_approval"] is None and summary["approved_after_close"] is None
    else:
        assert summary["closed_without_approval"] == findings.count("closed_without_approval")
        assert summary["approved_after_close"] == findings.count("approved_after_close")


def test_an_open_ticket_has_the_approval_now_in_place(run):
    tickets_ = [issue(1, ["access-request", "access-approved"])]
    routes = routes_for(tickets_)
    routes["issues/1/resource_label_events"] = [
        event("access-approved", "add", day(2)), event("access-approved", "remove", day(3)),
        event("access-approved", "add", day(4), by="example-other")]
    _, evidence, _ = run(FakeGitLab(tickets_, routes))
    record = evidence["access_tickets"][0]
    assert (record["approved_at"], record["approved_by"], record["approved_before_close"]) == (
        day(4), "example-other", None)
    assert record["findings"] == []


def test_an_open_ticket_with_the_label_but_no_add_event_has_an_unknown_approver(run):
    tickets_ = [issue(1, ["access-request", "access-approved"])]
    _, evidence, _ = run(FakeGitLab(tickets_, routes_for(tickets_)))
    record = evidence["access_tickets"][0]
    assert record["approved_at"] is None and record["self_approved"] is None and record["findings"] == []
    assert record["unknown"] == ["approval_event_missing"]
    assert evidence["summary"]["self_approved"] is None
    assert evidence["summary"]["closed_without_approval"] == 0  # no closed ticket


def test_a_ticket_approved_by_its_author_is_counted(run):
    tickets_ = [issue(1, ["access-request", "access-approved"], CLOSED), issue(2, ["access-request", "access-approved"])]
    routes = routes_for(tickets_)
    routes["issues/1/resource_label_events"] = [event("access-approved", "add", day(2), by="example-user")]
    routes["issues/2/resource_label_events"] = [event("access-approved", "add", day(2), by="example-user")]
    _, evidence, _ = run(FakeGitLab(tickets_, routes))
    records = {r["iid"]: r for r in evidence["access_tickets"]}
    assert records[1]["self_approved"] is True and records[1]["findings"] == ["self_approved"]
    assert records[1]["approved_before_close"] is True
    assert records[2]["self_approved"] is True and records[2]["findings"] == ["self_approved"]  # open, but approved
    assert evidence["summary"]["self_approved"] == 2


def test_a_confidential_ticket_says_so(run):
    tickets_ = [issue(1, ["access-request"], confidential=True)]
    _, evidence, _ = run(FakeGitLab(tickets_, routes_for(tickets_)))
    assert evidence["access_tickets"][0]["confidential"] is True


def test_a_configured_label_that_does_not_exist_fails_the_run(run, tmp_path):
    fake = normal_project()
    code, evidence, _ = run(fake, {"GITLAB_ACCESS_LABELS": "access-request,acess-removal",
                                   "GITLAB_ACCESS_APPROVAL_LABEL": "Access-Approved"})
    assert code == 1 and status_file(tmp_path)["code"] == "partial_failure"
    assert evidence["status"] == "success" and evidence["summary"]["by_kind"]["acess-removal"] == 0
    # Label names don't depend on case, so "Access-Approved" exists.
    assert [(f["operation"], f["type"], f["message"]) for f in evidence["metadata"]["api_failures"]] == [
        ("check labels", "LabelNotFound",
         "no label named 'acess-removal' in the project or its groups; check the spelling")]
    assert fake.count("labels") == 1


def test_a_label_list_that_cannot_be_read_is_recorded(run, tmp_path):
    fake = normal_project()
    fake.routes["labels"] = (403, {"message": "403 Forbidden"})
    code, evidence, _ = run(fake)
    assert code == 1 and evidence["status"] == "success" and evidence["summary"]["total"] == 4
    assert [(f["operation"], f["type"]) for f in evidence["metadata"]["api_failures"]] == [
        ("list labels", "HTTPError")]

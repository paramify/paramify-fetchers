"""gitlab_merge_request_summary records each merge request's change record, and never reads a failed call as "none".

FakeGitLab stands in for requests.get. Its answers copy the shapes in GitLab's API docs and source: an approval has
`approved_at` from GitLab 18.4, `related_issues` answers 404 before 17.1, and an external tracker's issue has only an
id and a title.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from urllib.parse import unquote, urlparse

import pytest
import requests

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER = REPO_ROOT / "fetchers" / "gitlab" / "merge_request_summary" / "fetcher.py"
BASE = "https://gitlab.example.com"
MRS = "example-group/app/merge_requests"
MERGED = "2026-03-10T12:00:00.000Z"
SECRET_PROSE = "unrelated prose that must not be kept"

FULL = f"""# Change Request
- [x] Emergency Change (add the justification below)

## Summary
{SECRET_PROSE}

## Change Classification
- [ ] C1: High impact
- [x] C3: Low impact

## Security Impact Analysis
No new data flows.
<!-- template help -->

### Emergency Justification
The service was down.
"""
EMPTY = """- [ ] Emergency Change

## Change Classification
- [ ] C1: High impact

## Security Impact Analysis
N/A
"""
HEADINGS = {
    "GITLAB_MR_CLASSIFICATION_HEADING": "Change Classification",
    "GITLAB_MR_IMPACT_ANALYSIS_HEADING": "Security Impact Analysis",
    "GITLAB_MR_EMERGENCY_CHECKBOX": "Emergency Change",
    "GITLAB_MR_EMERGENCY_JUSTIFICATION_HEADING": "Emergency Justification",
}


def _module():
    spec = importlib.util.spec_from_file_location("gitlab_merge_request_summary_under_test", FETCHER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


mrs = _module()


class FakeGitLab:
    """routes: path under /api/v4/projects/ -> a list (paged), a dict, (status, body[, headers]), or a list of
    those wrapped in `Sequence`. An unknown path answers 404, as GitLab does."""

    def __init__(self, routes):
        self.routes, self.calls, self.sequences = routes, [], {}

    def get(self, url, headers=None, params=None, timeout=None):
        path = unquote(urlparse(url).path).split("/api/v4/projects/", 1)[1]
        page, per_page = int((params or {}).get("page", 1)), int((params or {}).get("per_page", 20))
        self.calls.append((path, page))
        route = self.routes.get(path, (404, {"error": "404 Not Found"}))
        if isinstance(route, Exception):
            raise route
        if isinstance(route, Sequence):
            route = route.next()
        status, body, extra = (*route, {})[:3] if isinstance(route, tuple) else (200, route, {})
        if isinstance(body, list):
            more = page * per_page < len(body)
            extra = {"X-Next-Page": str(page + 1) if more else "", **extra}
            body = body[(page - 1) * per_page: page * per_page]
        response = requests.Response()
        response.status_code, response._content = status, json.dumps(body).encode()
        response.headers.update(extra)
        return response

    def count(self, suffix):
        return sum(1 for path, _ in self.calls if path.endswith(suffix))


class Sequence:
    """One answer per call; the last repeats."""

    def __init__(self, *answers):
        self.answers = list(answers)

    def next(self):
        return self.answers.pop(0) if len(self.answers) > 1 else self.answers[0]


def user(name):
    return {"id": 1, "name": name.title(), "username": name}


def mr(iid, description="", labels=(), merged_at=MERGED):
    return {
        "iid": iid, "title": f"Change {iid}", "state": "merged" if merged_at else "opened", "author": user("author"),
        "created_at": "2026-03-10T08:00:00.000Z", "updated_at": MERGED, "merged_at": merged_at,
        "description": description, "labels": list(labels), "source_branch": "fix", "target_branch": "main",
        "web_url": f"{BASE}/example-group/app/-/merge_requests/{iid}",
    }


def issue(iid, project="example-group/app", state="closed"):
    return {"id": 1000 + iid, "iid": iid, "project_id": 1, "title": f"Issue {iid}", "state": state,
            "description": SECRET_PROSE, "web_url": f"{BASE}/{project}/-/issues/{iid}"}


def event(name, action, at, by="lead"):
    return {"id": 1, "user": user(by), "created_at": at, "label": {"name": name} if name else None, "action": action}


def note(body, at, by="reviewer", system=True):
    return {"id": 1, "body": body, "system": system, "author": user(by), "created_at": at}


def routes_for(merge_requests, **per_mr):
    """Every route a healthy GitLab has for these merge requests; `per_mr` overrides one resource for all of them."""
    routes = {MRS: merge_requests}
    for item in merge_requests:
        base = f"{MRS}/{item['iid']}"
        routes |= {
            f"{base}/approvals": {"approved": False, "approved_by": []}, f"{base}/approval_state": {"rules": []},
            f"{base}/discussions": [], f"{base}/changes": {"changes": []}, f"{base}/closes_issues": [],
            f"{base}/related_issues": [], f"{base}/resource_label_events": [], f"{base}/notes": [],
        }
        routes |= {f"{base}/{name}": route for name, route in per_mr.items()}
    return routes


@pytest.fixture
def run(monkeypatch, tmp_path):
    def _run(routes, env=None, url=BASE):
        fake = FakeGitLab(routes)
        for name in ("COLLECT_CHANGE_RECORDS", "CLASSIFICATION_HEADING", "IMPACT_ANALYSIS_HEADING",
                     "EMERGENCY_CHECKBOX", "EMERGENCY_JUSTIFICATION_HEADING", "POST_APPROVAL_LABEL",
                     "SECTION_MAX_CHARS", "STATE", "DAYS_BACK", "MAX_RESULTS", "EMERGENCY_NOTIFICATION_HEADING",
                     "EMERGENCY_NOTIFICATION_LABEL", "UNDECIDED_AFTER_DAYS"):
            monkeypatch.delenv(f"GITLAB_MR_{name}", raising=False)
        for name, value in {
            "GITLAB_URL": url, "GITLAB_API_TOKEN": "fake", "GITLAB_PROJECT_ID": "example-group/app",
            "EVIDENCE_DIR": str(tmp_path), "FETCHER_STATUS_FILE": str(tmp_path / "status" / "s"), **(env or {}),
        }.items():
            monkeypatch.setenv(name, value)
        monkeypatch.setattr(mrs, "load_dotenv", lambda: None)
        monkeypatch.setattr(mrs.requests, "get", fake.get)
        code = mrs.main()
        files = list(tmp_path.glob("*.json"))
        return code, json.loads(files[0].read_text()) if files else None, fake
    return _run


def status_file(tmp_path):
    return json.loads((tmp_path / "status" / "s").read_text())


def test_a_complete_change_record(run):
    routes = routes_for(
        [mr(7, FULL, ["production", "retro-approved"])],
        approvals={"approved": True, "approved_by": [
            {"user": user("reviewer"), "approved_at": "2026-03-10T11:00:00.000Z"}]},
        closes_issues=[issue(3)],
        related_issues=[issue(3), issue(4, "example-group/ops", "opened"), {"id": "PROJ-12", "title": "Tracker item"}],
        resource_label_events=[
            event("production", "add", "2026-03-10T09:00:00.000Z"),
            event("production", "remove", "2026-03-10T09:10:00.000Z"),
            event("production", "add", "2026-03-10T09:20:00.000Z", "author"),
            event(None, "add", "2026-03-10T09:30:00.000Z"),
            event("retro-approved", "add", "2026-03-11T09:00:00.000Z"),
        ],
    )
    code, evidence, fake = run(routes, {**HEADINGS, "GITLAB_MR_POST_APPROVAL_LABEL": "Retro-Approved"})
    assert code == 0
    assert evidence["metadata"]["partial_failure"] is False and evidence["metadata"]["api_failures"] == []
    (record,) = evidence["merge_requests"]
    assert record["linked_issues"] == {
        "has_linked_issue": True, "has_closing_issue": True, "closes_status": "read", "references_status": "read",
        "closes": [{"project_path": "example-group/app", "iid": 3, "external_id": None, "title": "Issue 3",
                    "issue_state": "closed"}],
        "references": [
            {"project_path": "example-group/ops", "iid": 4, "external_id": None, "title": "Issue 4",
             "issue_state": "opened"},
            {"project_path": None, "iid": None, "external_id": "PROJ-12", "title": "Tracker item",
             "issue_state": None}],
    }
    assert record["label_records"] == {"dates_status": "read", "items": [
        {"name": "production", "added_at": "2026-03-10T09:20:00.000Z", "added_by": "author",
         "added_after_merge": False},
        {"name": "retro-approved", "added_at": "2026-03-11T09:00:00.000Z", "added_by": "lead",
         "added_after_merge": True}]}
    assert record["approval_records"] == {"dates_status": "read", "items": [
        {"name": "Reviewer", "username": "reviewer", "approved_at": "2026-03-10T11:00:00.000Z",
         "approved_at_source": "approvals_api", "approved_after_merge": False}]}
    assert fake.count("/notes") == 0  # the approvals API gave the date
    assert record["approval_after_merge"] == {"recorded": True, "source": "label"}
    sections = record["description_sections"]
    assert sections["classification"] == {
        "configured": True, "found_as": "heading", "filled_in": True, "selected": ["C3: Low impact"], "text": None,
        "truncated": False}
    assert sections["security_impact_analysis"]["text"] == "No new data flows."
    assert sections["emergency_change"]["declared"] is True
    assert sections["emergency_change"]["justification"]["text"] == "The service was down."
    assert SECRET_PROSE not in json.dumps(evidence)
    for name in ("without_linked_issue", "without_classification", "without_security_impact_analysis",
                 "emergency_without_justification", "emergency_without_approval_after_merge"):
        assert evidence["change_records"][name] == {
            "evaluation": "evaluated", "count": 0, "iids": [], "unknown_iids": []}, name
    assert evidence["change_records"]["emergency_changes"]["iids"] == [7]


def test_a_validator_can_list_every_gap(run):
    emergency = "- [X] Emergency Change"
    _, evidence, _ = run(routes_for([mr(1, EMPTY), mr(2, ""), mr(3, emergency), mr(4, "", merged_at=None)]), HEADINGS)
    records = evidence["change_records"]
    assert records["without_linked_issue"]["iids"] == [1, 2, 3]  # 4 is not merged
    assert records["without_classification"]["iids"] == [1, 2, 3]
    assert records["without_security_impact_analysis"]["iids"] == [1, 2, 3]
    assert records["emergency_changes"]["iids"] == [3]
    assert records["emergency_without_justification"]["iids"] == [3]
    assert records["emergency_without_approval_after_merge"]["iids"] == [3]
    first = evidence["merge_requests"][0]["description_sections"]
    assert first["classification"]["found_as"] == "heading" and first["classification"]["filled_in"] is False
    # A placeholder is kept as written, but isn't an answer.
    assert first["security_impact_analysis"]["text"] == "N/A" and first["security_impact_analysis"]["filled_in"] is False
    second = evidence["merge_requests"][1]["description_sections"]
    assert second["classification"]["found_as"] is None
    assert second["emergency_change"]["checkbox_present"] is False
    assert evidence["merge_requests"][3]["approval_after_merge"]["recorded"] is None


def test_no_configured_heading_keeps_no_text(run):
    code, evidence, _ = run(routes_for([mr(7, FULL)]))
    assert code == 0
    sections = evidence["merge_requests"][0]["description_sections"]
    assert sections["classification"] == {"configured": False}
    assert sections["emergency_change"] == {"configured": False, "justification": {"configured": False}}
    assert "The service was down" not in json.dumps(evidence)
    assert evidence["change_records"]["without_classification"] == {
        "evaluation": "not_configured", "count": None, "iids": None, "unknown_iids": None}


@pytest.mark.parametrize("description, expected", [
    ("**Change Classification:** Major", {"found_as": "inline", "text": "Major", "selected": []}),
    ("- [x] Change classification: major", {"found_as": "checkbox", "text": None,
                                          "selected": ["Change classification: major"]}),
    ("- [ ] Change classification: major", {"found_as": "checkbox", "text": None, "selected": []}),
    # A section nested under this one is its own section, and an empty sub-heading says nothing.
    ("# Change Classification\n\n## Security Impact Analysis\nNone expected.",
     {"found_as": "heading", "text": None, "selected": []}),
    ("# Change Classification\n\n## Scope\nOne service.",
     {"found_as": "heading", "text": "## Scope\nOne service.", "selected": []}),
])
def test_section_forms(description, expected):
    settings = mrs.Settings(classification_heading="Change Classification",
                            impact_analysis_heading="Security Impact Analysis")
    section = mrs.read_description(description, settings)["classification"]
    assert {k: section[k] for k in expected} == expected
    assert section["filled_in"] is bool(expected["text"] or expected["selected"])


README_SETTINGS = {
    "GITLAB_MR_CLASSIFICATION_HEADING": "Impact",
    "GITLAB_MR_IMPACT_ANALYSIS_HEADING": "Impact and Security Analysis",
    "GITLAB_MR_EMERGENCY_CHECKBOX": "Emergency Change",
}


def test_a_missing_section_is_not_read_from_a_longer_heading(run):
    # The README's settings for the change-request template, on a description with no "### Impact" heading.
    description = "- [ ] Emergency Change\n\n### Impact and Security Analysis *(`impactAnalysis`)*\nNo new data flows.\n"
    code, evidence, _ = run(routes_for([mr(1, description)]), README_SETTINGS)
    assert code == 0
    sections = evidence["merge_requests"][0]["description_sections"]
    assert sections["classification"]["found_as"] is None and sections["classification"]["filled_in"] is False
    assert sections["security_impact_analysis"]["found_as"] == "heading"
    assert sections["security_impact_analysis"]["text"] == "No new data flows."
    assert evidence["change_records"]["without_classification"]["iids"] == [1]


def test_each_section_reads_its_own_heading_in_the_template(run):
    description = ("### Impact\n- [ ] C1: High Impact\n- [x] C3: Low Impact\n\n"
                   "### Impact and Security Analysis *(`impactAnalysis`)*\nNo new data flows.\n")
    _, evidence, _ = run(routes_for([mr(1, description)]), README_SETTINGS)
    sections = evidence["merge_requests"][0]["description_sections"]
    assert sections["classification"]["selected"] == ["C3: Low Impact"]
    assert sections["classification"]["text"] is None
    assert sections["security_impact_analysis"]["text"] == "No new data flows."


def test_an_exact_heading_wins_over_an_earlier_partial_match():
    settings = mrs.Settings(classification_heading="Change Classification")
    description = "## Change Classification Notes\nSee the wiki.\n\n## Change Classification\n- [x] C2\n"
    section = mrs.read_description(description, settings)["classification"]
    assert section["selected"] == ["C2"] and section["text"] is None


def test_a_heading_or_rule_in_a_code_block_does_not_end_or_start_a_section():
    settings = mrs.Settings(classification_heading="Change Classification",
                            impact_analysis_heading="Security Impact Analysis")
    description = ("~~~\n## Change Classification\n~~~\n\n## Security Impact Analysis\nThe check:\n\n```sh\n"
                   "# no new ports\n---\n```\n\nNo new data flows.\n\n## Change Classification\n- [x] C3\n")
    sections = mrs.read_description(description, settings)
    assert sections["security_impact_analysis"]["text"] == (
        "The check:\n\n```sh\n# no new ports\n---\n```\n\nNo new data flows.")
    assert sections["classification"]["selected"] == ["C3"]


@pytest.mark.parametrize("key, filled_in", [
    ("classification", False), ("security_impact_analysis", True), ("emergency_justification", True)])
def test_none_answers_an_analysis_but_not_a_classification(key, filled_in):
    settings = mrs.Settings(classification_heading="Change Classification",
                            impact_analysis_heading="Security Impact Analysis",
                            emergency_checkbox="Emergency Change",
                            emergency_justification_heading="Emergency Justification")
    description = ("- [x] Emergency Change\n## Change Classification\nNone\n"
                   "## Security Impact Analysis\nNone\n## Emergency Justification\nNone\n")
    sections = mrs.read_description(description, settings)
    section = sections["emergency_change"]["justification"] if key == "emergency_justification" else sections[key]
    assert section["filled_in"] is filled_in and section["text"] == "None"


def test_emergency_changes_with_no_approval_at_all(run):
    emergency = "- [x] Emergency Change"
    approved = {"approved": True, "approved_by": [
        {"user": user("reviewer"), "approved_at": "2026-03-10T11:00:00.000Z"}]}  # before the merge
    routes = routes_for([mr(1, emergency), mr(2, emergency), mr(3, emergency, ["retro-approved"]), mr(4, emergency)])
    routes[f"{MRS}/2/approvals"] = approved
    routes[f"{MRS}/4/approvals"] = (500, {"message": "boom"})
    _, evidence, _ = run(routes, {**HEADINGS, "GITLAB_MR_POST_APPROVAL_LABEL": "retro-approved"})
    records = evidence["change_records"]
    assert records["emergency_without_any_approval"] == {
        "evaluation": "incomplete", "count": None, "iids": [1], "unknown_iids": [4]}
    # The list that needs an approval after the merge still names 2, which was approved only before it.
    assert 2 in records["emergency_without_approval_after_merge"]["iids"]


def test_long_section_is_cut_and_flagged(run):
    _, evidence, _ = run(routes_for([mr(1, "## Change Classification\n" + "word " * 50)]),
                         {**HEADINGS, "GITLAB_MR_SECTION_MAX_CHARS": "10"})
    section = evidence["merge_requests"][0]["description_sections"]["classification"]
    assert section["text"] == "word word " and section["truncated"] is True


def test_approval_date_comes_from_the_system_note_on_an_older_gitlab(run):
    notes = [note("a comment", "2026-03-10T11:59:00.000Z", system=False)] * 100 + [
        note("approved this merge request", "2026-03-10T11:40:00.000Z", system=False),  # a person typed it
        note("approved this merge request", "2026-03-10T11:30:00.000Z"),
        note("unapproved this merge request", "2026-03-10T11:20:00.000Z"),
        note("approved this merge request", "2026-03-10T11:10:00.000Z"),
    ]
    code, evidence, fake = run(routes_for(
        [mr(1)], approvals={"approved": True, "approved_by": [{"user": user("reviewer")}]}, notes=notes))
    assert code == 0
    (item,) = evidence["merge_requests"][0]["approval_records"]["items"]
    assert item["approved_at"] == "2026-03-10T11:30:00.000Z" and item["approved_at_source"] == "system_note"
    assert fake.count("/notes") == 2  # it was on the second page
    assert evidence["merge_requests"][0]["compliance_checks"]["approved_before_merge"] is None  # unchanged


def test_every_page_of_linked_issues_is_read(run):
    _, evidence, fake = run(routes_for([mr(1)], related_issues=[issue(i) for i in range(1, 151)]))
    assert len(evidence["merge_requests"][0]["linked_issues"]["references"]) == 150
    assert fake.count("/related_issues") == 2


def test_related_issues_missing_from_an_older_gitlab_is_not_a_failure(run):
    routes = routes_for([mr(1), mr(2)])
    routes[f"{MRS}/2/closes_issues"] = [issue(3)]
    del routes[f"{MRS}/1/related_issues"], routes[f"{MRS}/2/related_issues"]
    code, evidence, _ = run(routes)
    assert code == 0 and evidence["metadata"]["api_failures"] == []
    linked = evidence["merge_requests"][0]["linked_issues"]
    assert linked["references"] is None and linked["references_status"] == "not_available"
    assert linked["closes"] == [] and linked["has_linked_issue"] is None
    assert evidence["merge_requests"][1]["linked_issues"]["has_linked_issue"] is True
    assert evidence["change_records"]["without_closing_issue"]["iids"] == [1]
    assert evidence["change_records"]["without_linked_issue"] == {
        "evaluation": "incomplete", "count": None, "iids": [], "unknown_iids": [1]}


def test_denied_reads_are_null_and_recorded_and_keep_the_rest(run, tmp_path):
    denied = (403, {"message": "403 Forbidden"})
    code, evidence, _ = run(routes_for(
        [mr(1, "- [x] Emergency Change", ["retro-approved"])],
        approvals={"approved": True, "approved_by": [{"user": user("reviewer")}]},
        closes_issues=denied, related_issues=[issue(4)], resource_label_events=denied, notes=denied,
    ), {**HEADINGS, "GITLAB_MR_POST_APPROVAL_LABEL": "retro-approved"})
    assert code == 1 and status_file(tmp_path)["code"] == "partial_failure"
    assert evidence["status"] == "success" and evidence["metadata"]["partial_failure"] is True
    assert {f["operation"] for f in evidence["metadata"]["api_failures"]} == {
        "list merge request closes_issues", "list merge request resource_label_events", "list merge request notes"}
    record = evidence["merge_requests"][0]
    assert record["approvals"]["approvers"] == ["Reviewer"]  # the old evidence is still there
    linked = record["linked_issues"]
    assert linked["closes"] is None and linked["references"] is None and linked["has_linked_issue"] is None
    assert record["label_records"]["items"][0]["added_at"] is None and record["label_records"]["dates_status"] == "failed"
    assert record["approval_records"]["items"][0]["approved_at"] is None
    assert record["approval_records"]["dates_status"] == "failed"
    assert record["approval_after_merge"] == {"recorded": None, "source": None}
    assert evidence["change_records"]["emergency_without_approval_after_merge"]["unknown_iids"] == [1]
    assert evidence["change_records"]["emergency_without_approval_after_merge"]["count"] is None


@pytest.mark.parametrize("answer, kind", [
    (requests.exceptions.ConnectTimeout("slow"), "ConnectTimeout"),
    ({"message": "not a list"}, "TypeError"),
    ((500, {"message": "boom"}), "HTTPError"),
])
def test_other_failures_never_lose_the_old_evidence(run, answer, kind):
    code, evidence, _ = run(routes_for([mr(1)], closes_issues=answer))
    assert code == 1 and evidence["status"] == "success" and evidence["metrics"]["merged_count"] == 1
    assert [f["type"] for f in evidence["metadata"]["api_failures"]] == [kind]
    assert evidence["merge_requests"][0]["linked_issues"]["closes"] is None


def test_failed_approvals_call_is_recorded(run):
    code, evidence, _ = run(routes_for([mr(1)], approvals=(403, {"message": "403 Forbidden"})))
    assert code == 1
    record = evidence["merge_requests"][0]
    assert record["approval_records"] == {"dates_status": "failed", "items": None}
    assert record["approval_after_merge"]["recorded"] is None
    assert evidence["metadata"]["api_failures"][0]["operation"] == "get merge request approvals"


def test_failed_approvals_read_is_null_in_the_old_fields_and_left_out_of_the_rates(run):
    routes = routes_for([mr(1), mr(2)])
    routes[f"{MRS}/1/approvals"] = (500, {"message": "boom"})
    routes[f"{MRS}/2/approvals"] = {"approved": True, "approvals_required": 1, "approved_by": [
        {"user": user("reviewer"), "approved_at": "2026-03-10T11:00:00.000Z"}]}
    code, evidence, _ = run(routes)
    assert code == 1
    unread, read = evidence["merge_requests"]
    assert unread["approvals"] == {"required": None, "received": None, "approvers": None, "approved": None}
    assert unread["compliance_checks"]["has_approvals"] is None
    assert unread["compliance_checks"]["approved_before_merge"] is None
    assert read["approvals"]["received"] == 1 and read["compliance_checks"]["approved_before_merge"] is True
    assert evidence["metrics"]["approval_rate"] == 100.0 and evidence["metrics"]["compliance_rate"] == 100.0
    assert evidence["metrics"]["average_approvals"] == 1


def test_every_approvals_read_failing_leaves_the_rates_unknown(run):
    code, evidence, _ = run(routes_for([mr(1)], approvals=(500, {"message": "boom"})))
    assert code == 1
    assert evidence["metrics"]["approval_rate"] is None and evidence["metrics"]["compliance_rate"] is None
    summary = evidence["compliance_summary"]
    assert summary["approval_process_enabled"] is None and summary["meets_minimum_review"] is None
    assert summary["findings"] == []


def test_failed_discussions_and_changes_reads_are_recorded(run, tmp_path):
    code, evidence, _ = run(routes_for(
        [mr(1)], discussions=(500, {"message": "boom"}), changes=(403, {"message": "403 Forbidden"})))
    assert code == 1 and status_file(tmp_path)["code"] == "partial_failure"
    assert {f["operation"] for f in evidence["metadata"]["api_failures"]} == {
        "list merge request discussions", "get merge request changes"}
    record = evidence["merge_requests"][0]
    assert record["discussions"] == {"count": 0, "resolved": 0}  # the old values stay as they were
    assert record["changes"] == {"files_changed": 0, "additions": 0, "deletions": 0}


@pytest.mark.parametrize("status", [403, 404])
def test_approval_state_refused_by_gitlab_free_is_not_a_failure(run, status):
    code, evidence, _ = run(routes_for([mr(1)], approval_state=(status, {"message": "not available"})))
    assert code == 0 and evidence["metadata"]["api_failures"] == []


def test_every_page_of_discussions_is_read(run):
    thread = {"id": "d", "notes": [{"resolved": True}]}
    code, evidence, fake = run(routes_for([mr(1)], discussions=[thread] * 150))
    assert code == 0 and fake.count("/discussions") == 2
    assert evidence["merge_requests"][0]["discussions"] == {"count": 150, "resolved": 150}


def test_rate_limit_waits_for_retry_after(run, monkeypatch):
    waits = []
    monkeypatch.setattr(mrs.time, "sleep", waits.append)
    limited = (429, {"message": "Too Many Requests"}, {"Retry-After": "7"})
    code, evidence, _ = run(routes_for([mr(1)], closes_issues=Sequence(limited, [issue(3)])))
    assert code == 0 and waits == [7.0]
    assert evidence["merge_requests"][0]["linked_issues"]["has_closing_issue"] is True


def test_rate_limit_longer_than_the_budget_is_recorded_without_waiting(run, monkeypatch):
    monkeypatch.setattr(mrs.time, "sleep", lambda s: pytest.fail("waited past the budget"))
    code, evidence, _ = run(routes_for(
        [mr(1)], closes_issues=(429, {"message": "Too Many Requests"}, {"Retry-After": "3600"})))
    assert code == 1 and "429" in evidence["metadata"]["api_failures"][0]["message"]


def test_time_budget_skips_change_records_with_one_ledger_entry(run, monkeypatch):
    monkeypatch.setattr(mrs, "COLLECTION_BUDGET_SECONDS", 0)
    code, evidence, fake = run(routes_for([mr(1, labels=["a"]), mr(2)]))
    assert code == 1 and fake.count("/closes_issues") == 0 and fake.count("/approvals") == 2
    assert [f["type"] for f in evidence["metadata"]["api_failures"]] == ["TimeBudgetExceeded"]
    assert evidence["change_records"]["without_linked_issue"]["unknown_iids"] == [1, 2]


def test_turned_off_makes_only_the_old_calls(run):
    code, evidence, fake = run(routes_for([mr(1, FULL, ["production"])], approvals={
        "approved": True, "approved_by": [{"user": user("reviewer")}]}),
        {**HEADINGS, "GITLAB_MR_COLLECT_CHANGE_RECORDS": "false"})
    assert code == 0
    assert [path.rsplit("/", 1)[1] for path, _ in fake.calls] == [
        "merge_requests", "approvals", "approval_state", "discussions", "changes"]
    record = evidence["merge_requests"][0]
    assert record["linked_issues"]["closes"] is None and record["linked_issues"]["closes_status"] == "not_collected"
    assert record["label_records"]["dates_status"] == "not_collected"
    assert record["approval_records"]["dates_status"] == "not_collected"
    assert record["description_sections"]["classification"]["filled_in"] is True  # needs no call
    assert evidence["change_records"]["without_linked_issue"]["evaluation"] == "not_collected"


def test_project_path_under_a_relative_url_root(run):
    routes = routes_for([mr(1)], closes_issues=[{**issue(3), "web_url": f"{BASE}/gitlab/a/b/c/-/work_items/3"}])
    _, evidence, _ = run(routes, url=f"{BASE}/gitlab/")
    assert evidence["merge_requests"][0]["linked_issues"]["closes"][0]["project_path"] == "a/b/c"


@pytest.mark.parametrize("name, value", [
    ("GITLAB_MR_COLLECT_CHANGE_RECORDS", "maybe"), ("GITLAB_MR_SECTION_MAX_CHARS", "0")])
def test_unusable_setting_is_bad_config(run, tmp_path, name, value):
    code, evidence, fake = run({}, {name: value})
    assert code == 1 and evidence is None and fake.calls == []
    assert status_file(tmp_path)["code"] == "bad_config" and name in status_file(tmp_path)["error"]


RULES = {"approval_rules_overwritten": False, "rules": [{
    "id": 1, "name": "Security", "rule_type": "regular", "approvals_required": 1, "approved": True,
    "eligible_approvers": [user("reviewer"), user("lead")], "approved_by": [user("reviewer")],
    "contains_hidden_groups": False, "groups": [{"id": 1, "name": "x"}], "users": [user("reviewer")]}]}


def test_reviewers_and_approval_rules(run):
    item = {**mr(1), "reviewers": [user("reviewer")], "assignees": [user("author")], "draft": False}
    code, evidence, _ = run(routes_for([item], approval_state=RULES))
    record = evidence["merge_requests"][0]
    assert code == 0
    assert (record["reviewers"], record["assignees"], record["draft"]) == (["reviewer"], ["author"], False)
    assert record["approval_rules"] == {"status": "read", "items": [{
        "name": "Security", "rule_type": "regular", "approvals_required": 1, "approved": True,
        "eligible_approvers": ["reviewer", "lead"], "approved_by": ["reviewer"], "contains_hidden_groups": False}]}


@pytest.mark.parametrize("answer, status, code", [
    ((403, {"message": "403 Forbidden"}), "not_available", 0), ((404, {}), "not_available", 0),
    ((500, {"message": "boom"}), "failed", 1),
])
def test_unread_approval_rules_are_null_not_empty(run, answer, status, code):
    exit_code, evidence, _ = run(routes_for([mr(1)], approval_state=answer))
    assert exit_code == code
    assert evidence["merge_requests"][0]["approval_rules"] == {"status": status, "items": None}


NOTIFIED = "- [x] Emergency Change\n\n## Notifications Sent\nCustomers mailed 2026-03-11.\n"
NOTIFY = {**HEADINGS, "GITLAB_MR_EMERGENCY_NOTIFICATION_HEADING": "Notifications Sent",
          "GITLAB_MR_EMERGENCY_NOTIFICATION_LABEL": "Notified"}


def test_emergency_changes_with_no_notification_recorded(run):
    emergency = "- [x] Emergency Change"
    items = [mr(1, NOTIFIED), mr(2, emergency, ["notified"]), mr(3, emergency),
             mr(4, emergency + "\n\n## Notifications Sent\nTBD\n"), mr(5, "")]
    code, evidence, _ = run(
        routes_for(items, resource_label_events=[event("notified", "add", "2026-03-11T09:00:00.000Z")]), NOTIFY)
    assert code == 0
    assert evidence["change_records"]["emergency_without_notification"] == {
        "evaluation": "evaluated", "count": 2, "iids": [3, 4], "unknown_iids": []}
    records = {r["iid"]: r["emergency_notification"] for r in evidence["merge_requests"]}
    assert records[1]["section"]["text"] == "Customers mailed 2026-03-11." and records[1]["label"] is None
    assert records[2]["label"]["added_at"] == "2026-03-11T09:00:00.000Z" and records[2]["recorded"] is True
    assert records[5]["recorded"] is False


def test_no_notification_setting_is_not_configured(run):
    _, evidence, _ = run(routes_for([mr(1, NOTIFIED)]), HEADINGS)
    assert evidence["change_records"]["emergency_without_notification"]["evaluation"] == "not_configured"
    assert evidence["merge_requests"][0]["emergency_notification"]["recorded"] is None
    assert "Customers mailed" not in json.dumps(evidence)


class OpenFake(FakeGitLab):
    """Answers the open list by its own filters, as GitLab does, beside the main list."""

    open_list = ()

    def get(self, url, headers=None, params=None, timeout=None):
        if url.endswith("/merge_requests") and (params or {}).get("created_before"):
            assert params["state"] == "opened"
            answer = self.open_list
            if not isinstance(answer, tuple):
                answer = [m for m in answer if m["created_at"] < params["created_before"]]
            saved, self.routes = self.routes, {**self.routes, MRS: answer}
            try:
                return super().get(url, headers, params, timeout)
            finally:
                self.routes = saved
        return super().get(url, headers, params, timeout)


@pytest.fixture
def run_open(run, monkeypatch):
    def _run(open_list, approvals, env=None):
        monkeypatch.setitem(globals(), "FakeGitLab", type("F", (OpenFake,), {"open_list": open_list}))
        return run({**routes_for([mr(50)]), **{f"{MRS}/{i}/approvals": a for i, a in approvals.items()}},
                   {"GITLAB_MR_UNDECIDED_AFTER_DAYS": "14", **(env or {})})
    return _run


def opened(iid, days, **extra):
    from datetime import datetime, timedelta, timezone
    created = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    return {**mr(iid, merged_at=None), "created_at": created, "reviewers": [user("lead")], **extra}


NOT_APPROVED = {"approved": False, "approved_by": []}
APPROVED = {"approved": True, "approved_by": [{"user": user("lead")}]}


def test_open_merge_requests_left_without_a_decision(run_open):
    code, evidence, _ = run_open(
        [opened(1, 90), opened(2, 20), opened(3, 20), opened(4, 5), opened(5, 60, draft=True)],
        # GitLab answers approved: true with nobody's approval when none is required. That is not a decision.
        {1: NOT_APPROVED, 2: APPROVED, 3: {"approved": True, "approved_by": []}})
    undecided = evidence["undecided_changes"]
    assert code == 0 and undecided["evaluation"] == "evaluated" and undecided["count"] == 2
    assert [(i["iid"], i["days_open"]) for i in undecided["items"]] == [(1, 90), (3, 20)]
    assert undecided["items"][0]["reviewers"] == ["lead"] and undecided["drafts_excluded"] == 1
    assert [r["iid"] for r in evidence["merge_requests"]] == [50]  # the main list is unchanged


def test_undecided_is_null_when_one_could_not_be_checked(run_open):
    code, evidence, _ = run_open([opened(1, 90), opened(2, 90)], {1: NOT_APPROVED, 2: (500, {"message": "boom"})})
    undecided = evidence["undecided_changes"]
    assert code == 1 and undecided["evaluation"] == "incomplete" and undecided["count"] is None
    assert undecided["unknown_iids"] == [2] and [i["iid"] for i in undecided["items"]] == [1]


def test_undecided_is_null_when_the_list_was_cut(run_open):
    _, evidence, _ = run_open([opened(1, 90), opened(2, 80)], {1: NOT_APPROVED, 2: NOT_APPROVED},
                              {"GITLAB_MR_MAX_RESULTS": "1"})
    assert evidence["undecided_changes"]["truncated"] is True and evidence["undecided_changes"]["count"] is None


def test_an_unread_open_list_fails_the_run_and_keeps_the_rest(run_open):
    code, evidence, _ = run_open((403, {"message": "403 Forbidden"}), {})
    assert code == 1 and evidence["undecided_changes"]["evaluation"] == "failed"
    assert evidence["undecided_changes"]["count"] is None and len(evidence["merge_requests"]) == 1


def test_undecided_is_off_by_default_and_makes_no_call(run):
    _, evidence, fake = run(routes_for([mr(1)]))
    assert evidence["undecided_changes"]["evaluation"] == "not_configured"
    assert fake.count("/merge_requests") == 1


def test_an_unusable_undecided_setting_is_bad_config(run, tmp_path):
    code, evidence, _ = run({}, {"GITLAB_MR_UNDECIDED_AFTER_DAYS": "two weeks"})
    assert code == 1 and evidence is None and status_file(tmp_path)["code"] == "bad_config"


@pytest.mark.parametrize("events, env, evaluation, count", [
    ([event("notified", "add", "2026-03-09T09:00:00.000Z")], {}, "evaluated", 1),  # before the merge: not "afterward"
    ([], {}, "incomplete", None),                                                   # no event says when
    ((500, {"message": "boom"}), {}, "incomplete", None),
    ([], {"GITLAB_MR_COLLECT_CHANGE_RECORDS": "false"}, "incomplete", None),
])
def test_a_notification_label_counts_only_when_added_after_the_merge(run, events, env, evaluation, count):
    _, evidence, _ = run(routes_for([mr(1, "- [x] Emergency Change", ["notified"])], resource_label_events=events),
                         {**NOTIFY, **env})
    found = evidence["change_records"]["emergency_without_notification"]
    assert (found["evaluation"], found["count"]) == (evaluation, count)


@pytest.mark.parametrize("body, recorded", [
    ("No", False), ("Not yet sent", False), ("Pending", False), ("(list who was told and when)", False),
    ("- [x] Not required", False), ("No\nCustomers mailed on 11 March", True), ("- [x] Customers mailed", True),
])
def test_a_section_that_says_nothing_was_sent_is_no_record(run, body, recorded):
    description = f"- [x] Emergency Change\n\n## Notifications Sent\n{body}\n"
    _, evidence, _ = run(routes_for([mr(1, description)]), NOTIFY)
    assert evidence["merge_requests"][0]["emergency_notification"]["recorded"] is recorded


def test_the_emergency_checkbox_does_not_stand_in_for_the_notification_section(run):
    _, evidence, _ = run(routes_for([mr(1, "- [x] Emergency Change (complete Notifications Sent below)")]), NOTIFY)
    assert evidence["change_records"]["emergency_without_notification"]["iids"] == [1]


@pytest.mark.parametrize("body", [{"rules": [None]}, {"rules": [{"eligible_approvers": [None]}]}, {"message": "odd"}])
def test_an_odd_approval_state_costs_only_the_rules(run, body):
    code, evidence, _ = run(routes_for([mr(1)], approval_state=body))
    assert code == 1 and evidence["status"] == "success"
    assert evidence["merge_requests"][0]["approval_rules"] == {"status": "failed", "items": None}


def test_an_odd_open_merge_request_costs_only_the_undecided_list(run_open):
    code, evidence, _ = run_open([{**opened(1, 90), "created_at": "1999-not-a-date"}], {1: NOT_APPROVED})
    assert code == 1 and evidence["status"] == "success" and len(evidence["merge_requests"]) == 1
    assert evidence["undecided_changes"]["evaluation"] == "failed" and evidence["undecided_changes"]["count"] is None


@pytest.mark.parametrize("days", ["1000000", "\u00b2"])
def test_an_unusable_number_of_undecided_days_is_bad_config(run, tmp_path, days):
    code, evidence, _ = run({}, {"GITLAB_MR_UNDECIDED_AFTER_DAYS": days})
    assert code == 1 and evidence is None and status_file(tmp_path)["code"] == "bad_config"

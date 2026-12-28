"""gitlab_incidents lists incidents with severity, close times, linked reviews and corrective actions, and sections.

The fake GitLab is the one in test_gitlab_access_tickets: it filters the issues list by labels and issue_type as
GitLab does, and pages every list.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest
import requests

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_gitlab_access_tickets import (  # noqa: E402
    BASE,
    PROJECT,
    SECRET_PROSE,
    FakeGitLab,
    event,
    linked,
    status_file,
    user,
)

FETCHER = Path(__file__).resolve().parent.parent / "fetchers" / "gitlab" / "incidents" / "fetcher.py"


def _module():
    spec = importlib.util.spec_from_file_location("gitlab_incidents_under_test", FETCHER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


incidents = _module()
gitlab_api = sys.modules["gitlab_api"]

DESCRIPTION = f"""## Summary
{SECRET_PROSE}

## Root cause
A certificate expired.

## Timeline
- 10:00 alert
- 10:30 fixed

## Impact
TBD
"""


def incident(iid, labels=(), closed_at=None, description="", issue_type="incident", severity="UNKNOWN",
             updated="2026-12-01T00:00:00.000Z"):
    return {
        "id": 1000 + iid, "iid": iid, "title": f"Incident {iid}", "state": "closed" if closed_at else "opened",
        "issue_type": issue_type, "severity": severity, "author": user("example-user"), "assignees": [],
        "created_at": "2026-11-01T00:00:00.000Z", "updated_at": updated, "closed_at": closed_at,
        "closed_by": user("example-user") if closed_at else None, "labels": list(labels),
        "description": description, "user_notes_count": 0, "web_url": f"{BASE}/{PROJECT}/-/issues/{iid}",
    }


def action(iid, due_date, state="opened", closed_at=None):
    return {**linked(iid, ["corrective-action"], project=PROJECT), "due_date": due_date, "state": state,
            "closed_at": closed_at}


def routes_for(items, **per_issue):
    routes = {}
    for item in items:
        routes |= {f"issues/{item['iid']}/resource_label_events": [], f"issues/{item['iid']}/links": []}
        routes |= {f"issues/{item['iid']}/{name}": route for name, route in per_issue.items()}
    return routes


ENV = {
    "GITLAB_INCIDENT_LABELS": "incident",
    "GITLAB_INCIDENT_REVIEW_LABEL": "post-incident-review",
    "GITLAB_INCIDENT_ACTION_LABEL": "corrective-action",
    "GITLAB_INCIDENT_SEVERITY_LABEL_PREFIX": "severity::",
}


@pytest.fixture
def run(monkeypatch, tmp_path):
    def _run(fake, env=ENV):
        for name in ("LABELS", "REVIEW_LABEL", "ACTION_LABEL", "SEVERITY_LABEL_PREFIX", "DAYS_BACK", "MAX_RESULTS",
                     "SECTION_HEADINGS", "SECTION_MAX_CHARS"):
            monkeypatch.delenv(f"GITLAB_INCIDENT_{name}", raising=False)
        for name, value in {
            "GITLAB_URL": BASE, "GITLAB_API_TOKEN": "fake", "GITLAB_PROJECT_ID": PROJECT,
            "EVIDENCE_DIR": str(tmp_path), "FETCHER_STATUS_FILE": str(tmp_path / "status" / "s"), **env,
        }.items():
            monkeypatch.setenv(name, value)
        monkeypatch.setattr(gitlab_api, "load_dotenv", lambda: None)
        monkeypatch.setattr(requests, "get", fake.get)
        code = incidents.main()
        files = list(tmp_path.glob("*.json"))
        return code, json.loads(files[0].read_text()) if files else None, files[0].read_text() if files else ""
    return _run


def normal_project():
    items = [
        incident(1, ["sev-review-done"], "2026-11-03T00:00:00.000Z", DESCRIPTION, severity="HIGH"),
        incident(2, ["incident", "severity::1"], "2026-11-05T00:00:00.000Z", issue_type="issue"),
        incident(3, ["severity::2"]),
        incident(4, ["bug"], "2026-11-02T00:00:00.000Z", issue_type="issue"),  # not an incident
    ]
    routes = routes_for(items)
    routes["issues/1/resource_label_events"] = [event("sev-review-done", "add", "2026-11-02T00:00:00.000Z")]
    routes["issues/1/links"] = [linked(7, ["post-incident-review"], project=PROJECT),
                                action(8, "2026-11-10", state="closed", closed_at="2026-11-09T00:00:00.000Z")]
    routes["issues/3/links"] = [action(9, "2026-01-01"), action(10, "2099-01-01"), linked(11, ["bug"])]
    return FakeGitLab(items, routes)


def test_incidents_with_reviews_and_corrective_actions(run, assert_summary_documented):
    code, evidence, text = run(normal_project())
    assert code == 0 and evidence["status"] == "success" and evidence["metadata"]["api_failures"] == []
    records = {r["iid"]: r for r in evidence["incidents"]}
    assert sorted(records) == [1, 2, 3]
    first = records[1]
    assert (first["severity"], first["severity_source"]) == ("high", "field")
    assert first["labels_added"] == [
        {"name": "sev-review-done", "added_at": "2026-11-02T00:00:00.000Z", "added_by": "example-approver"}]
    assert [r["iid"] for r in first["review_issues"]] == [7]
    assert first["corrective_actions"] == [{
        "project_path": PROJECT, "iid": 8, "title": "Linked 8", "state": "closed", "due_date": "2026-11-10",
        "closed_at": "2026-11-09T00:00:00.000Z", "past_due": False}]
    assert first["findings"] == [] and first["days_to_close"] == 2.0
    assert (records[2]["severity"], records[2]["severity_source"]) == ("1", "label")
    assert records[2]["findings"] == ["closed_without_review"]
    assert [a["past_due"] for a in records[3]["corrective_actions"]] == [True, False]
    assert records[3]["findings"] == ["open_corrective_actions_past_due"]
    summary = evidence["summary"]
    assert summary == {
        "total": 3, "open": 1, "closed": 2, "by_severity": {"high": 1, "1": 1, "2": 1},
        "closed_without_review": 1,
        "missing_sections": {"Root cause": 2, "Timeline": 2, "Impact": 3, "Corrective actions": 3},
        "open_corrective_actions_past_due": 1, "median_days_to_close": 3.0, "truncated": False,
    }
    assert SECRET_PROSE not in text
    assert_summary_documented("gitlab/incidents", summary)


def test_only_configured_sections_are_kept(run):
    _, evidence, text = run(normal_project())
    sections = next(r for r in evidence["incidents"] if r["iid"] == 1)["sections"]
    assert sorted(sections) == ["Corrective actions", "Impact", "Root cause", "Timeline"]
    assert sections["Root cause"]["text"] == "A certificate expired." and sections["Root cause"]["filled_in"] is True
    assert sections["Timeline"]["text"] == "- 10:00 alert\n- 10:30 fixed"
    assert sections["Impact"]["present"] is True and sections["Impact"]["filled_in"] is False  # a placeholder
    assert sections["Corrective actions"]["present"] is False and sections["Corrective actions"]["text"] is None
    assert SECRET_PROSE not in text and "## Summary" not in text


def test_section_headings_can_be_turned_off(run):
    _, evidence, text = run(normal_project(), {**ENV, "GITLAB_INCIDENT_SECTION_HEADINGS": ""})
    assert all(r["sections"] == {} for r in evidence["incidents"])
    assert evidence["summary"]["missing_sections"] == {}
    assert "certificate" not in text


def test_no_incidents_is_a_normal_result(run, tmp_path):
    code, evidence, _ = run(FakeGitLab([incident(4, ["bug"], issue_type="issue")]))
    assert code == 0 and not (tmp_path / "status" / "s").exists()
    assert evidence["incidents"] == []
    assert evidence["summary"] == {
        "total": 0, "open": 0, "closed": 0, "by_severity": {}, "closed_without_review": 0,
        "missing_sections": {"Root cause": 0, "Timeline": 0, "Impact": 0, "Corrective actions": 0},
        "open_corrective_actions_past_due": 0, "median_days_to_close": None, "truncated": False,
    }


def test_without_review_and_action_labels_those_fields_are_null(run):
    code, evidence, _ = run(normal_project(), {"GITLAB_INCIDENT_LABELS": "incident"})
    assert code == 0
    assert all(r["review_issues"] is None and r["corrective_actions"] is None for r in evidence["incidents"])
    assert evidence["summary"]["closed_without_review"] is None
    assert evidence["summary"]["open_corrective_actions_past_due"] is None
    severities = {r["iid"]: r["severity"] for r in evidence["incidents"]}
    assert severities == {1: "high", 2: None, 3: None}  # no prefix set; UNKNOWN is no severity


def test_an_incident_with_an_incident_label_is_read_once(run):
    fake = FakeGitLab([incident(1, ["incident"], "2026-11-03T00:00:00.000Z")], routes_for([incident(1)]))
    code, evidence, _ = run(fake)
    assert code == 0 and [r["iid"] for r in evidence["incidents"]] == [1] and evidence["summary"]["total"] == 1
    assert [p.get("issue_type") or p.get("labels") for path, p in fake.calls if path == "issues"] == [
        "incident", "incident"]
    assert fake.count("/links") == 1


def test_an_incident_without_labels_needs_no_label_events_call(run):
    fake = FakeGitLab([incident(1)], routes_for([incident(1)]))
    code, evidence, _ = run(fake)
    assert code == 0 and evidence["incidents"][0]["labels_added"] == []
    assert fake.count("/resource_label_events") == 0


def test_every_page_is_read(run):
    items = [incident(i, updated=f"2026-12-{i:02d}T00:00:00.000Z") for i in range(1, 6)]
    routes = routes_for(items)
    routes["issues/5/links"] = [action(20 + i, "2026-01-01") for i in range(3)]
    fake = FakeGitLab(items, routes, page_size=2)
    code, evidence, _ = run(fake)
    assert code == 0 and [r["iid"] for r in evidence["incidents"]] == [5, 4, 3, 2, 1]
    assert [p["page"] for path, p in fake.calls if path == "issues" and "issue_type" in p] == [1, 2, 3]
    assert len(evidence["incidents"][0]["corrective_actions"]) == 3 and fake.count("issues/5/links") == 2
    assert evidence["summary"]["open_corrective_actions_past_due"] == 3


def test_denied_reads_are_null_and_recorded_and_keep_the_rest(run, tmp_path):
    fake = normal_project()
    fake.routes["issues/2/links"] = (403, {"message": "403 Forbidden"})
    fake.routes["issues/1/resource_label_events"] = (403, {"message": "403 Forbidden"})
    code, evidence, _ = run(fake)
    assert code == 1 and status_file(tmp_path)["code"] == "partial_failure"
    assert evidence["status"] == "success" and evidence["metadata"]["partial_failure"] is True
    assert [(f["operation"], f["type"]) for f in evidence["metadata"]["api_failures"]] == [
        ("list issue resource_label_events", "HTTPError"), ("list issue links", "HTTPError")]
    records = {r["iid"]: r for r in evidence["incidents"]}
    assert records[1]["labels_added"] is None and records[1]["unknown"] == ["label_dates_not_read"]
    assert records[1]["review_issues"] is not None  # its links were read
    second = records[2]
    assert second["linked_issues"] is None and second["review_issues"] is None and second["corrective_actions"] is None
    assert second["findings"] == [] and second["unknown"] == ["linked_issues_not_read"]
    assert evidence["summary"]["closed_without_review"] is None
    assert evidence["summary"]["open_corrective_actions_past_due"] is None
    assert evidence["summary"]["total"] == 3


def test_a_failed_issues_list_is_a_failed_run(run, tmp_path):
    fake = FakeGitLab([])
    real_get = fake.get

    def get(url, **kwargs):
        if url.endswith("/issues"):
            raise requests.exceptions.ConnectionError("no route")
        return real_get(url, **kwargs)
    fake.get = get
    code, evidence, _ = run(fake)
    assert code == 1 and status_file(tmp_path)["code"] == "target_unreachable"
    assert evidence["status"] == "error" and evidence["incidents"] is None and evidence["summary"] is None
    assert evidence["metadata"]["api_failures"][0]["type"] == "ConnectionError"


@pytest.mark.parametrize("name", ["GITLAB_INCIDENT_DAYS_BACK", "GITLAB_INCIDENT_SECTION_MAX_CHARS"])
def test_unusable_setting_is_bad_config(run, tmp_path, name):
    fake = FakeGitLab([])
    code, evidence, _ = run(fake, {**ENV, name: "-1"})
    assert code == 1 and evidence is None and fake.calls == []
    assert status_file(tmp_path)["code"] == "bad_config" and name in status_file(tmp_path)["error"]


# --- task lists and code blocks in a section ------------------------------------------

def sections_of(run, description, headings=None):
    env = {**ENV, "GITLAB_INCIDENT_SECTION_HEADINGS": headings} if headings is not None else ENV
    items = [incident(1, description=description)]
    _, evidence, text = run(FakeGitLab(items, routes_for(items)), env)
    return evidence["incidents"][0]["sections"], evidence["summary"], text


def test_a_task_list_is_the_content_of_its_section(run):
    sections, summary, _ = sections_of(run, "## Corrective actions\n- [ ] Rotate the key\n- [ ] Add an alert\n")
    actions = sections["Corrective actions"]
    assert actions["present"] is True and actions["filled_in"] is True
    assert actions["text"] == "- [ ] Rotate the key\n- [ ] Add an alert" and actions["selected"] == []
    assert summary["missing_sections"]["Corrective actions"] == 0


def test_an_empty_task_list_is_not_content(run):
    sections, _, _ = sections_of(run, "## Corrective actions\n- [ ]\n- [ ] TBD\n")
    assert sections["Corrective actions"]["present"] is True and sections["Corrective actions"]["filled_in"] is False


def test_a_checkbox_does_not_stand_in_for_a_missing_section(run):
    sections, summary, _ = sections_of(
        run, "## Root cause\nA disk filled.\n\n- [x] Notify impacted customers\n- [x] Update the status page timeline\n")
    for heading in ("Impact", "Timeline"):
        assert sections[heading]["present"] is False and sections[heading]["filled_in"] is False
        assert sections[heading]["text"] is None and summary["missing_sections"][heading] == 1
    # The checkboxes are in the Root cause section, so they are kept there.
    assert sections["Root cause"]["text"] == (
        "A disk filled.\n\n- [x] Notify impacted customers\n- [x] Update the status page timeline")


@pytest.mark.parametrize("fence", ["```", "~~~", "````"])
def test_a_heading_or_rule_in_a_code_block_does_not_end_the_section(run, fence):
    description = (f"## Root cause\nThe worker hung.\n\n{fence}bash\n# restart the worker\nsystemctl restart worker\n"
                   f"---\n## not a heading\n{fence}\n\nThe queue then drained.\n\n## Impact\nNo data lost.\n")
    sections, _, _ = sections_of(run, description)
    root = sections["Root cause"]
    assert root["text"] == (f"The worker hung.\n\n{fence}bash\n# restart the worker\nsystemctl restart worker\n"
                            f"---\n## not a heading\n{fence}\n\nThe queue then drained.")
    assert root["truncated"] is False
    assert sections["Impact"]["text"] == "No data lost."


def test_a_heading_in_a_code_block_is_not_a_section(run):
    sections, _, _ = sections_of(run, "Steps:\n\n```\n## Impact\nnone\n```\n", "Impact")
    assert sections["Impact"]["present"] is False and sections["Impact"]["filled_in"] is False


def test_a_configured_incident_label_that_does_not_exist_fails_the_run(run, tmp_path):
    fake = normal_project()
    # The review and action labels are on linked issues, which can be in other projects, so they are not checked.
    code, evidence, _ = run(fake, {**ENV, "GITLAB_INCIDENT_LABELS": "incident,incidnet",
                                   "GITLAB_INCIDENT_REVIEW_LABEL": "review-in-another-project"})
    assert code == 1 and status_file(tmp_path)["code"] == "partial_failure"
    assert [(f["operation"], f["type"]) for f in evidence["metadata"]["api_failures"]] == [
        ("check labels", "LabelNotFound")]
    assert "'incidnet'" in evidence["metadata"]["api_failures"][0]["message"]


def test_without_incident_labels_no_label_list_is_read(run):
    fake = normal_project()
    code, _, _ = run(fake, {k: v for k, v in ENV.items() if k != "GITLAB_INCIDENT_LABELS"})
    assert code == 0 and fake.count("labels") == 0


def test_a_confidential_incident_says_so(run):
    items = [{**incident(1), "confidential": True}]
    _, evidence, _ = run(FakeGitLab(items, routes_for(items)))
    assert evidence["incidents"][0]["confidential"] is True

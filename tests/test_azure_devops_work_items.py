"""azure_devops_work_items, driven without Azure DevOps.

FakeADO stands in for requests.Session and serves one organization with one
project: its work item types and states, a WIQL query, the work items batch,
each item's updates and comments, and TFVC changesets. Bodies follow the Azure
DevOps REST 7.1 reference samples.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import unquote, urlsplit

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER_DIR = REPO_ROOT / "fetchers" / "azure" / "devops_work_items"
spec = importlib.util.spec_from_file_location("azure_devops_work_items_under_test", FETCHER_DIR / "fetcher.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
dr = sys.modules["devops_rest"]

ORG = "https://dev.azure.com/contoso"
P = "p-web"
NOW = datetime.now(timezone.utc)
COMMENT_TEXT = "<div>Approved by the change board, ticket CAB-42</div>"


def ago(**kw):
    return (NOW - timedelta(**kw)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def later(**kw):
    return (NOW + timedelta(**kw)).strftime("%Y-%m-%dT%H:%M:%SZ")


class Resp:
    def __init__(self, status=200, body=None, headers=None):
        self.status_code, self._body = status, body
        self.headers = headers or {}
        self.text = json.dumps(body)
        self.reason = "OK" if status < 400 else "Error"

    def json(self):
        return self._body


def err(status, message, type_key="Exception"):
    return Resp(status, {"$id": "1", "message": message, "typeKey": type_key, "errorCode": 0})


def who(name):
    return {"displayName": name.split("@")[0].title(), "uniqueName": name, "id": f"id-{name}",
            "descriptor": f"aad.{name.split('@')[0]}"}


def states(*pairs):
    return [{"name": n, "color": "000000", "category": c} for n, c in pairs]


TYPES = [
    {"name": "Change Request", "states": states(("Proposed", "Proposed"), ("Approved", "InProgress"),
                                                ("Active", "InProgress"), ("Closed", "Completed"))},
    {"name": "Bug", "states": states(("New", "Proposed"), ("Active", "InProgress"), ("Resolved", "Resolved"),
                                     ("Closed", "Completed"), ("Removed", "Removed"))},
    {"name": "Task", "states": states(("To Do", "Proposed"), ("Doing", "InProgress"), ("Done", "Completed"))},
]


def item(wid, kind, state, tags="", relations=None, **fields):
    base = {"System.WorkItemType": kind, "System.State": state, "System.Title": f"Item {wid}",
            "System.Reason": "New", "System.AreaPath": "Web", "System.IterationPath": "Web\\Sprint 1",
            "System.CreatedDate": ago(days=40), "System.CreatedBy": who("alice@example.com"),
            "System.ChangedDate": ago(days=2), "System.ChangedBy": who("alice@example.com"), "System.Tags": tags}
    return {"id": wid, "rev": 3, "fields": {**base, **fields}, "relations": relations or [],
            "url": f"{ORG}/_apis/wit/workItems/{wid}"}


def artifact(url, name):
    return {"rel": "ArtifactLink", "url": url, "attributes": {"name": name}}


ITEMS = {
    # Approved in its state history, then a changeset made after approval by someone else.
    101: item(101, "Change Request", "Closed", relations=[
        artifact("vstfs:///VersionControl/Changeset/501", "Fixed in Changeset"),
        {"rel": "System.LinkTypes.Hierarchy-Reverse", "url": f"{ORG}/_apis/wit/workItems/100", "attributes": {}},
        {"rel": "Hyperlink", "url": "https://wiki.example.com/cab", "attributes": {}},
    ], **{"Microsoft.VSTS.Common.ClosedDate": ago(days=3), "Microsoft.VSTS.Common.ClosedBy": who("bob@example.com"),
          "Microsoft.VSTS.Common.Priority": 2}),
    # Approved by a comment, but its changeset predates the approval and is by the approver.
    102: item(102, "Change Request", "Active", relations=[
        artifact("vstfs:///VersionControl/Changeset/502", "Fixed in Changeset"),
        artifact("vstfs:///Build/Build/9001", "Integrated in build"),
    ], **{"System.AssignedTo": who("carol@example.com")}),
    # Finished with no approval and nothing linked.
    103: item(103, "Change Request", "Closed", **{"Microsoft.VSTS.Common.ClosedDate": ago(days=1)}),
    # Security bug: open, overdue, high severity, unassigned, fixed in Git.
    201: item(201, "Bug", "Active", tags="Security; Web", relations=[
        artifact("vstfs:///Git/Commit/p-web%2Frepo-1%2Fabc123", "Fixed in Commit"),
        artifact("vstfs:///Git/PullRequestId/p-web%252Frepo-1%252F77", "Pull Request"),
    ], **{
        "Microsoft.VSTS.Common.Priority": 3, "Microsoft.VSTS.Common.Severity": "2 - High",
        "Microsoft.VSTS.Scheduling.DueDate": ago(days=5)}),
    # Security task: open, not yet due, assigned, no priority.
    202: item(202, "Task", "Doing", tags="security", **{
        "System.AssignedTo": who("dave@example.com"), "Microsoft.VSTS.Scheduling.TargetDate": later(days=10)}),
    # Security bug, done.
    203: item(203, "Bug", "Closed", tags="Security", **{"Microsoft.VSTS.Common.Priority": 1,
                                                        "Microsoft.VSTS.Scheduling.DueDate": ago(days=20)}),
}


def update(n, old, new, at, by="bob@example.com", **fields):
    changed = {"System.State": {"oldValue": old, "newValue": new}, "System.ChangedDate": {"newValue": at}}
    return {"id": n, "rev": n, "revisedBy": who(by), "revisedDate": at, "fields": {**changed, **fields}}


UPDATES = {
    101: [{"id": 1, "rev": 1, "revisedBy": who("alice@example.com"), "fields": {"System.Title": {"newValue": "x"}}},
          update(2, "Proposed", "Approved", ago(days=20)), update(3, "Approved", "Closed", ago(days=3))],
    102: [update(1, "Proposed", "Active", ago(days=15), by="carol@example.com")],
    103: [update(1, "Proposed", "Closed", ago(days=1))],
    201: [update(1, "New", "Active", ago(days=30))],
    202: [],
    203: [update(1, "New", "Closed", ago(days=25))],
}

COMMENTS = {
    102: [{"id": 1, "text": "<p>Looks fine to me</p>", "createdBy": who("erin@example.com"),
           "createdDate": ago(days=14), "isDeleted": False},
          {"id": 2, "text": COMMENT_TEXT, "createdBy": who("carol@example.com"), "createdDate": ago(days=12),
           "isDeleted": False},
          {"id": 3, "text": "Approved", "createdBy": who("erin@example.com"), "createdDate": ago(days=13),
           "isDeleted": True}],
    101: [{"id": 1, "text": "Not approved yet", "createdBy": who("erin@example.com"), "createdDate": ago(days=25),
           "isDeleted": False}],
}

CHANGESETS = {
    501: {"changesetId": 501, "author": who("dave@example.com"), "checkedInBy": who("dave@example.com"),
          "createdDate": ago(days=10), "comment": "fix config for the change board"},
    502: {"changesetId": 502, "author": who("carol@example.com"), "checkedInBy": who("carol@example.com"),
          "createdDate": ago(days=13), "comment": "hotfix"},
}


class FakeADO:
    """Routes by host, method and path; a route is a Resp or a callable taking (params, json)."""

    def __init__(self):
        self.calls = []
        # Classification nodes the project has, below its root area and iteration.
        self.nodes = {"areas", "iterations", "iterations/security and compliance",
                      "iterations/security and compliance/sc sprint 9"}
        self.routes = {
            ("GET", "/contoso/_apis/connectionData"): Resp(body={"authenticatedUser": {
                "id": "u0", "providerDisplayName": "Evidence Reader",
                "properties": {"Account": {"$type": "System.String", "$value": "reader@example.com"}}}}),
            ("GET", "/contoso/_apis/projects"): Resp(body={"value": [{"id": P, "name": "Web"}]}),
            ("GET", f"/contoso/{P}/_apis/wit/workitemtypes"): Resp(body={"count": len(TYPES), "value": TYPES}),
            ("POST", f"/contoso/{P}/_apis/wit/wiql"): Resp(body={"queryType": "flat", "workItems": [
                {"id": i, "url": f"{ORG}/_apis/wit/workItems/{i}"} for i in ITEMS]}),
            ("POST", f"/contoso/{P}/_apis/wit/workitemsbatch"): lambda params, body: Resp(body={
                "count": len(body["ids"]), "value": [ITEMS[i] for i in body["ids"] if i in ITEMS]}),
        }
        for wid in ITEMS:
            self.routes[("GET", f"/contoso/{P}/_apis/wit/workItems/{wid}/updates")] = \
                lambda params, body, wid=wid: Resp(body={"count": len(UPDATES[wid]), "value": UPDATES[wid][
                    int(params.get("$skip", 0)):int(params.get("$skip", 0)) + int(params["$top"])]})
            self.routes[("GET", f"/contoso/{P}/_apis/wit/workItems/{wid}/comments")] = Resp(body={
                "totalCount": len(COMMENTS.get(wid, [])), "count": len(COMMENTS.get(wid, [])),
                "comments": COMMENTS.get(wid, [])})
        for cid, body in CHANGESETS.items():
            self.routes[("GET", f"/contoso/_apis/tfvc/changesets/{cid}")] = Resp(body=body)

    def request(self, method, url, headers=None, params=None, timeout=None, allow_redirects=True, json=None):
        params = dict(params or {})
        parts = urlsplit(url)
        assert parts.netloc == "dev.azure.com", url
        self.calls.append((method, parts.path, params, json))
        route = self.routes.get((method, parts.path))
        if route is None and "/_apis/wit/classificationnodes/" in parts.path:
            node = unquote(parts.path.split("/classificationnodes/")[1]).lower()
            return Resp(body={"name": node}) if node in self.nodes else \
                err(404, "VS402485: The node name or path does not exist.")
        if route is None:
            raise AssertionError(f"unexpected request {method} {parts.path} {params}")
        return route(params, json) if callable(route) else route


@pytest.fixture(autouse=True)
def env(monkeypatch, tmp_path):
    for name in (mod.TYPES_ENV, mod.TAGS_ENV, mod.LOOKBACK_ENV, mod.APPROVAL_STATES_ENV, mod.APPROVAL_PATTERN_ENV,
                 mod.APPROVAL_TYPES_ENV, mod.APPROVAL_MENTIONS_ENV, mod.APPROVAL_FIELD_ENV, mod.APPROVAL_SOURCE_ENV,
                 mod.APPROVAL_FIELD_FROM_ENV, mod.APPROVAL_BEFORE_FIELD_ENV, mod.EMERGENCY_TYPES_ENV,
                 mod.INCLUSIONS_ENV, mod.SECURITY_TYPES_ENV, mod.SECURITY_AREAS_ENV, mod.SECURITY_ITERATIONS_ENV,
                 mod.SLA_FIELD_ENV, mod.SLA_DAYS_ENV, mod.STALE_DAYS_ENV, mod.EMERGENCY_DAYS_ENV,
                 mod.REVIEW_STATES_ENV, mod.REVIEW_TYPES_ENV, "AZURE_DEVOPS_PROJECTS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("AZURE_DEVOPS_ORG_URL", ORG)
    monkeypatch.setenv("AZURE_DEVOPS_PAT", "pat-do-not-write")
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    monkeypatch.setattr(dr.time, "sleep", lambda s: None)


def run(tmp_path, fake=None):
    fake = fake or FakeADO()
    code = dr.run_org(fetcher=mod.NAME, logger=mod.logger, collect=mod.collect, session=fake)
    text = (tmp_path / "azure_devops_work_items_contoso.json").read_text()
    status = tmp_path / "status.json"
    return code, json.loads(text), json.loads(status.read_text()) if status.exists() else None, fake, text


def work_item(evidence, wid):
    return next(i for i in evidence["results"]["work_items"] if i["id"] == wid)


def with_items(fake, extra, updates=None, comments=None):
    """Adds work items to the query and the batch, with their updates and comments."""
    everything = {**ITEMS, **extra}
    fake.routes[("POST", f"/contoso/{P}/_apis/wit/wiql")] = Resp(body={"workItems": [{"id": i} for i in everything]})
    fake.routes[("POST", f"/contoso/{P}/_apis/wit/workitemsbatch")] = lambda params, body: Resp(body={
        "value": [everything[i] for i in body["ids"]]})
    for wid in extra:
        fake.routes[("GET", f"/contoso/{P}/_apis/wit/workItems/{wid}/updates")] = Resp(body={
            "value": (updates or {}).get(wid, [])})
        fake.routes[("GET", f"/contoso/{P}/_apis/wit/workItems/{wid}/comments")] = Resp(body={
            "comments": (comments or {}).get(wid, [])})
    return fake


def test_fetcher_yaml_follows_the_shape():
    spec_ = yaml.safe_load((FETCHER_DIR / "fetcher.yaml").read_text())
    assert spec_["name"] == mod.NAME and spec_["version"] == "0.9.0" and spec_["category"] == "azure"
    assert spec_["ksis"] == ["KSI-CMT-LMC", "KSI-PIY-RES", "KSI-CMT-RVP", "KSI-PIY-RSD"]
    assert spec_["evidence_set"]["reference_id"] == "EVD-AZURE-DEVOPS-WORK-ITEMS"
    config = spec_["config_schema"]
    assert {k: v["env"] for k, v in config.items()} == {
        "work_item_types": mod.TYPES_ENV, "work_item_tags": mod.TAGS_ENV, "lookback_days": mod.LOOKBACK_ENV,
        "approval_states": mod.APPROVAL_STATES_ENV, "approval_pattern": mod.APPROVAL_PATTERN_ENV,
        "approval_types": mod.APPROVAL_TYPES_ENV, "approval_mentions": mod.APPROVAL_MENTIONS_ENV,
        "approval_field": mod.APPROVAL_FIELD_ENV, "approval_source": mod.APPROVAL_SOURCE_ENV,
        "approval_field_from": mod.APPROVAL_FIELD_FROM_ENV, "approval_before_field": mod.APPROVAL_BEFORE_FIELD_ENV,
        "emergency_types": mod.EMERGENCY_TYPES_ENV, "emergency_approval_days": mod.EMERGENCY_DAYS_ENV,
        "code_review_states": mod.REVIEW_STATES_ENV, "code_review_types": mod.REVIEW_TYPES_ENV,
        "changeset_inclusions": mod.INCLUSIONS_ENV, "security_types": mod.SECURITY_TYPES_ENV, "security_area_paths": mod.SECURITY_AREAS_ENV,
        "security_iteration_paths": mod.SECURITY_ITERATIONS_ENV, "security_sla_field": mod.SLA_FIELD_ENV,
        "security_sla_days": mod.SLA_DAYS_ENV, "security_stale_days": mod.STALE_DAYS_ENV}
    assert config["security_sla_field"]["default"] == "priority" and config["security_stale_days"]["type"] == "integer"
    assert all("default" not in config[k] for k in ("security_types", "security_area_paths",
                                                     "security_iteration_paths", "security_sla_days",
                                                     "security_stale_days"))
    inclusions = config["changeset_inclusions"]
    assert (inclusions["type"], inclusions["prefixes"], inclusions["bare"], inclusions["globs"],
            inclusions["exclusion"]) == ("patterns", ["path"], False, False, False) and "default" not in inclusions
    assert config["approval_source"]["default"] == mod.HISTORY == config["approval_before_field"]["default"]
    assert "default" not in config["approval_field"] and "default" not in config["emergency_types"]
    assert "default" not in config["code_review_states"] and "default" not in config["code_review_types"]
    assert config["approval_mentions"]["default"] is False and config["approval_mentions"]["type"] == "boolean"
    assert config["work_item_types"]["default"] == ",".join(mod.DEFAULT_TYPES)
    assert config["work_item_tags"]["default"] == ",".join(mod.DEFAULT_TAGS)
    assert config["lookback_days"]["default"] == mod.DEFAULT_LOOKBACK_DAYS
    assert config["approval_states"]["default"] == ",".join(mod.DEFAULT_APPROVAL_STATES)
    assert config["approval_pattern"]["default"] == mod.DEFAULT_APPROVAL_PATTERN
    assert spec_["secrets"][0]["env"] == "AZURE_DEVOPS_PAT" and spec_["secrets"][0]["required"] is False
    summary_fields = [line.split(" — ")[0].strip("- ").strip()
                      for line in spec_["evidence_set"]["instructions"].split("Summary fields:")[1].splitlines()
                      if line.startswith("- ")]
    selection = mod.Selection([], [], [], mod.approval_pattern(), [], False)
    assert summary_fields == list(mod.summarize([], [], True, selection, 1))


def test_every_summary_field_is_documented(tmp_path, assert_summary_documented):
    _, evidence, _, _, _ = run(tmp_path)
    assert_summary_documented("azure/devops_work_items", evidence["summary"])


def test_collects_change_and_security_items_and_exits_zero(tmp_path):
    code, evidence, status, _, _ = run(tmp_path)
    assert code == 0 and status is None and evidence["metadata"]["partial_failure"] is False
    s = evidence["summary"]
    assert (s["work_item_types"], s["work_item_tags"], s["lookback_days"]) == (["Change Request"], ["Security"], 90)
    assert s["projects_collected"] == 1 and s["work_item_types_missing"] == []
    assert s["work_items_total"] == 6 and s["work_items_by_type"] == {"Bug": 2, "Change Request": 3, "Task": 1}
    assert s["work_items_by_state_category"] == {"Completed": 3, "InProgress": 3}
    assert s["work_item_states_undefined"] == []
    assert s["work_items_open"] == 3 and s["approval_history_collected"] is True
    assert (s["change_items"], s["change_items_finished"], s["change_items_approved"]) == (3, 2, 2)
    # Every selected type needs an approval when approval_types is empty.
    assert s["approval_types"] == ["Change Request"]
    # Only finished items are judged: 102 is approved but still open, so it's left out.
    assert (s["finished_change_items_needing_approval"], s["finished_change_items_needing_approval_approved"]) == (2, 1)
    assert s["finished_change_items_approved_percentage"] == 50
    assert s["finished_change_items_without_approval"] == [103] and s["change_items_approved_by_requester"] == []
    assert s["change_items_with_linked_changes"] == 2
    assert s["finished_change_items_without_linked_change"] == [103]
    assert s["change_items_linked_changes_checked"] == 2
    assert s["change_items_changed_before_approval"] == [102]
    assert s["change_items_approved_by_change_author"] == [102]
    assert s["tagged_items_open"] == 2 and s["tagged_items_open_by_priority"] == {"3": 1, "unset": 1}
    assert s["tagged_items_overdue"] == [201] and s["tagged_items_overdue_high_priority"] == [201]
    assert s["tagged_items_open_unassigned"] == [201] and s["tagged_items_open_without_planned_date"] == 0
    assert set(s["not_collected"]) == set(mod.NOT_COLLECTED)


def test_approval_comes_from_the_state_history_or_a_matching_comment(tmp_path):
    _, evidence, _, _, text = run(tmp_path)
    by_state = work_item(evidence, 101)
    assert by_state["approval"]["source"] == "state" and by_state["approval"]["state"] == "Approved"
    assert by_state["approval"]["by"] == {"display_name": "Bob", "login": "bob@example.com"}
    assert by_state["state_history"][0]["from"] == "Proposed" and len(by_state["state_history"]) == 2
    assert by_state["changed_before_approval"] is False and by_state["approved_by_change_author"] is False
    # "Not approved yet" doesn't start with "approved"; a deleted comment never counts.
    assert by_state["comments"] == 1
    by_comment = work_item(evidence, 102)
    assert by_comment["approval"] == {"at": by_comment["approval"]["at"], "by": {"display_name": "Carol",
                                      "login": "carol@example.com"}, "source": "comment", "state": None}
    assert by_comment["comments"] == 2 and by_comment["changed_before_approval"] is True
    assert "change board" not in text and "CAB-42" not in text and "Looks fine" not in text
    assert "pat-do-not-write" not in text


def test_an_item_carries_its_fields_and_links(tmp_path):
    _, evidence, _, _, _ = run(tmp_path)
    cr = work_item(evidence, 102)
    assert cr["links"]["changesets"] == [502] and cr["links"]["builds"] == [9001]
    assert cr["assigned_to"]["login"] == "carol@example.com" and cr["selected_by"] == ["type"]
    assert cr["first_linked_change"] == evidence["results"]["changesets"][1]["created_date"]
    closed = work_item(evidence, 101)
    assert closed["links"]["parent"] == 100 and closed["links"]["hyperlinks"] == 1
    assert closed["closed_by"]["login"] == "bob@example.com" and closed["closed_date"] and closed["open"] is False
    bug = work_item(evidence, 201)
    assert bug["links"]["commits"] == [{"repository_id": "repo-1", "commit": "abc123"}]
    assert bug["links"]["pull_requests"] == [{"repository_id": "repo-1", "id": 77}]
    assert bug["tags"] == ["Security", "Web"] and bug["selected_by"] == ["tag"]
    assert bug["planned_date"] == bug["due_date"] and bug["overdue"] is True and bug["high_priority"] is True
    task = work_item(evidence, 202)
    assert task["planned_date"] == task["target_date"] and task["overdue"] is False and task["high_priority"] is None
    assert {c["id"] for c in evidence["results"]["changesets"]} == {501, 502}
    assert "comment" not in evidence["results"]["changesets"][0]


def test_the_query_selects_types_tags_the_window_and_open_states(tmp_path):
    _, _, _, fake, _ = run(tmp_path)
    wiql = next(body["query"] for method, path, _, body in fake.calls if path.endswith("/wiql"))
    assert "[System.TeamProject] = 'Web'" in wiql
    assert "[System.WorkItemType] IN ('Change Request')" in wiql and "[System.Tags] CONTAINS 'Security'" in wiql
    assert "[System.ChangedDate] >= @Today - 90" in wiql
    assert "[System.State] IN ('active', 'approved', 'doing', 'new', 'proposed', 'resolved', 'to do')" in wiql
    batch = next(body for method, path, _, body in fake.calls if path.endswith("/workitemsbatch"))
    assert batch["$expand"] == "Relations" and batch["errorPolicy"] == "Omit"
    assert all(method == "GET" for method, path, _, _ in fake.calls if "/wiql" not in path and "batch" not in path)


def test_configured_types_tags_and_approval(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.TYPES_ENV, "Task, Release")
    monkeypatch.setenv(mod.TAGS_ENV, "none")
    monkeypatch.setenv(mod.APPROVAL_STATES_ENV, "none")
    monkeypatch.setenv(mod.APPROVAL_PATTERN_ENV, r"\bcab ok\b")
    monkeypatch.setenv(mod.LOOKBACK_ENV, "30")
    fake = FakeADO()
    fake.routes[("POST", f"/contoso/{P}/_apis/wit/wiql")] = Resp(body={"workItems": [{"id": 202}]})
    COMMENTS_202 = [{"id": 1, "text": "<b>CAB OK</b>", "createdBy": who("erin@example.com"),
                     "createdDate": ago(days=1), "isDeleted": False}]
    fake.routes[("GET", f"/contoso/{P}/_apis/wit/workItems/202/comments")] = Resp(body={"comments": COMMENTS_202})
    _, evidence, _, fake, _ = run(tmp_path, fake)
    wiql = next(body["query"] for _, path, _, body in fake.calls if path.endswith("/wiql"))
    assert "IN ('Task')" in wiql and "CONTAINS" not in wiql and "@Today - 30" in wiql
    s = evidence["summary"]
    assert s["work_item_types_missing"] == ["Release"] and s["change_items"] == 1 and s["tagged_items_open"] == 0
    assert work_item(evidence, 202)["approval"]["source"] == "comment"
    assert evidence["results"]["selection"]["approval_states"] == []


def test_no_selected_type_and_no_tag_skips_the_query(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.TYPES_ENV, "Release")
    monkeypatch.setenv(mod.TAGS_ENV, "none")
    code, evidence, _, fake, _ = run(tmp_path)
    assert code == 0 and not any(path.endswith("/wiql") for _, path, _, _ in fake.calls)
    assert evidence["summary"]["work_items_total"] == 0 and evidence["summary"]["work_item_types_missing"] == ["Release"]


@pytest.mark.parametrize("env_name, value", [(mod.APPROVAL_PATTERN_ENV, "(unclosed"), (mod.LOOKBACK_ENV, "soon"),
                                             (mod.TYPES_ENV, "none"), (mod.APPROVAL_MENTIONS_ENV, "sometimes")])
def test_bad_config_fails_with_bad_config(tmp_path, monkeypatch, env_name, value):
    monkeypatch.setenv(env_name, value)
    if env_name == mod.TYPES_ENV:
        monkeypatch.setenv(mod.TAGS_ENV, "none")
    code, _, status, _, _ = run(tmp_path)
    assert code == 1 and status["code"] == "bad_config"


def test_updates_and_comments_are_paged(tmp_path, monkeypatch):
    monkeypatch.setattr(mod, "UPDATES_PAGE", 1)
    fake = FakeADO()
    fake.routes[("GET", f"/contoso/{P}/_apis/wit/workItems/102/comments")] = lambda params, body: Resp(body={
        "comments": COMMENTS[102][:1], "continuationToken": "c2"} if "continuationToken" not in params else {
        "comments": COMMENTS[102][1:], "continuationToken": None})
    _, evidence, _, fake, _ = run(tmp_path, fake)
    skips = [p["$skip"] for _, path, p, _ in fake.calls if path.endswith("/101/updates")]
    assert skips == [0, 1, 2, 3]
    assert len(work_item(evidence, 101)["state_history"]) == 2
    assert work_item(evidence, 102)["approval"]["source"] == "comment"


def test_unread_history_leaves_the_approval_figures_unknown(tmp_path):
    fake = FakeADO()
    fake.routes[("GET", f"/contoso/{P}/_apis/wit/workItems/103/updates")] = err(500, "boom")
    code, evidence, status, _, _ = run(tmp_path, fake)
    assert code == 1 and status["code"] == "internal_error"
    s = evidence["summary"]
    assert s["approval_history_collected"] is False and s["change_items_approved"] is None
    assert s["finished_change_items_without_approval"] is None and s["change_items_changed_before_approval"] is None
    assert s["change_items"] == 3 and s["tagged_items_overdue"] == [201]
    assert work_item(evidence, 103)["state_history"] is None and work_item(evidence, 103)["approval_read"] is False


def test_an_unread_changeset_leaves_the_change_order_unknown(tmp_path):
    fake = FakeADO()
    # TFVC answers 500, not 403, when an item in the changeset can't be read.
    fake.routes[("GET", "/contoso/_apis/tfvc/changesets/502")] = err(
        500, "TF14098: Access Denied: User x needs Read permission(s) for at least one item in changeset 502.")
    code, evidence, status, fake, _ = run(tmp_path, fake)
    assert code == 1 and status["code"] == "not_authorized" and "Code (Read)" in status["error"]
    assert sum(1 for _, path, _, _ in fake.calls if path.endswith("/changesets/502")) == 1
    assert work_item(evidence, 102)["changed_before_approval"] is None
    assert evidence["summary"]["change_items_changed_before_approval"] is None
    assert evidence["summary"]["change_items_with_linked_changes"] == 2
    # Without changeset_inclusions a refused changeset is a failure, never left out.
    assert evidence["results"]["excluded"] == [] and evidence["summary"]["not_readable_changesets"] is None


def test_an_item_the_batch_omits_is_a_failure_and_leaves_the_counts_unknown(tmp_path):
    fake = FakeADO()
    # errorPolicy "Omit" answers null for an item deleted since the query.
    fake.routes[("POST", f"/contoso/{P}/_apis/wit/workitemsbatch")] = lambda params, body: Resp(body={
        "count": len(body["ids"]), "value": [None if i == 103 else ITEMS[i] for i in body["ids"]]})
    code, evidence, status, _, _ = run(tmp_path, fake)
    assert code == 1 and evidence["metadata"]["partial_failure"] is True and status["code"] == "internal_error"
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["wit.workitemsbatch(Web/103)"]
    assert "work item 103" in evidence["metadata"]["api_failures"][0]["message"]
    s = evidence["summary"]
    assert s["projects_collected"] == 0 and s["work_items_total"] is None
    assert s["finished_change_items_without_approval"] is None and s["change_items"] is None


def test_a_change_linked_only_to_git_leaves_the_change_checks_unknown(tmp_path):
    git_only = item(104, "Change Request", "Closed", relations=[
        artifact("vstfs:///Git/Commit/p-web%2Frepo-1%2Fdef456", "Fixed in Commit"),
        artifact("vstfs:///Git/PullRequestId/p-web%252Frepo-1%252F78", "Pull Request")])
    fake = with_items(FakeADO(), {104: git_only}, updates={104: [
        update(1, "Proposed", "Approved", ago(days=9)), update(2, "Approved", "Closed", ago(days=1))]})
    code, evidence, _, _, _ = run(tmp_path, fake)
    assert code == 0
    git = work_item(evidence, 104)
    assert git["approval"]["source"] == "state"
    assert git["changed_before_approval"] is None and git["approved_by_change_author"] is None
    s = evidence["summary"]
    assert s["change_items_with_linked_changes"] == 3 and s["change_items_linked_changes_checked"] == 2
    assert s["change_items_changed_before_approval"] is None and s["change_items_approved_by_change_author"] is None


@pytest.mark.parametrize("text, approves", [
    ("<blockquote>Approved</blockquote><div>I don't think this should be approved yet.</div>", False),
    ("<blockquote><div>x</div><blockquote>Approved</blockquote>y</blockquote>Not yet", False),
    ("&gt; Approved<br>Not yet", False),
    ("> Approved\n\nNot yet", False),
    ("<div>Approved?</div>", False),
    ("Approved, right?", False),
    ("<div>Checked the plan.</div><div>Approved - deploy Friday</div>", True),
    ("APPROVED", True),
])
def test_quoted_text_and_questions_are_not_approval(text, approves):
    assert bool(mod.approval_pattern().search(mod.comment_text(text))) is approves


def test_a_comment_approval_skips_quotes_and_questions_and_flags_the_requester(tmp_path):
    def comment(n, text, by, days):
        return {"id": n, "text": text, "createdBy": who(by), "createdDate": ago(days=days), "isDeleted": False}
    # alice@example.com created both items.
    fake = with_items(FakeADO(), {104: item(104, "Change Request", "Closed"), 105: item(105, "Change Request", "Active")},
                      updates={104: [update(1, "Proposed", "Closed", ago(days=1))]},
                      comments={104: [comment(1, "<blockquote>Approved</blockquote><div>I don't think this should "
                                                 "be approved yet.</div>", "alice@example.com", 5),
                                      comment(2, "Approved?", "erin@example.com", 4)],
                                105: [comment(1, "<div>Approved</div>", "alice@example.com", 3)]})
    code, evidence, _, _, _ = run(tmp_path, fake)
    assert code == 0
    assert work_item(evidence, 104)["approval"] is None and work_item(evidence, 104)["approved_by_requester"] is None
    assert work_item(evidence, 105)["approval"]["by"]["login"] == "alice@example.com"
    assert work_item(evidence, 105)["approved_by_requester"] is True
    assert work_item(evidence, 101)["approved_by_requester"] is False
    s = evidence["summary"]
    assert s["finished_change_items_without_approval"] == [103, 104] and s["change_items_approved_by_requester"] == [105]


def rejected(n, old, new, at, reason="Rejected"):
    return update(n, old, new, at, **{"System.Reason": {"oldValue": "Approved", "newValue": reason}})


@pytest.mark.parametrize("moves, approving", [
    # Back to Proposed, marked Rejected.
    ([update(1, "Proposed", "Approved", ago(days=9)), rejected(2, "Approved", "Proposed", ago(days=6)),
      update(3, "Proposed", "Closed", ago(days=1))], None),
    # Into a Rejected state.
    ([update(1, "Proposed", "Approved", ago(days=9)), rejected(2, "Approved", "Rejected", ago(days=6)),
      update(3, "Rejected", "Closed", ago(days=1))], None),
    # Back before the approval state after work started, with no reason naming rejection.
    ([update(1, "Proposed", "Approved", ago(days=9)), update(2, "Approved", "Active", ago(days=8)),
      rejected(3, "Active", "Proposed", ago(days=6), reason="Returned"), update(4, "Proposed", "Closed", ago(days=1))],
     None),
    # Approved again after the reversal: the later approval is the one in effect.
    ([update(1, "Proposed", "Approved", ago(days=9)), rejected(2, "Approved", "Proposed", ago(days=6)),
      update(3, "Proposed", "Approved", ago(days=4)), update(4, "Approved", "Closed", ago(days=1))], 2),
    # Moving on from Approved isn't a reversal.
    ([update(1, "Proposed", "Approved", ago(days=9)), update(2, "Approved", "Active", ago(days=8)),
      update(3, "Active", "Closed", ago(days=1))], 0),
])
def test_a_withdrawn_approval_does_not_count(tmp_path, moves, approving):
    fake = with_items(FakeADO(), {104: item(104, "Change Request", "Closed")}, updates={104: moves})
    types = [dict(t) for t in TYPES]
    types[0] = {**types[0], "states": types[0]["states"] + states(("Rejected", "Removed"))}
    fake.routes[("GET", f"/contoso/{P}/_apis/wit/workitemtypes")] = Resp(body={"value": types})
    _, evidence, _, _, _ = run(tmp_path, fake)
    approval = work_item(evidence, 104)["approval"]
    s = evidence["summary"]
    if approving is None:
        assert approval is None and s["finished_change_items_without_approval"] == [103, 104]
        assert s["change_items_approved"] == 2
    else:
        assert approval["at"] == work_item(evidence, 104)["state_history"][approving]["at"]
        assert s["finished_change_items_without_approval"] == [103] and s["change_items_approved"] == 3


def test_a_removed_item_is_not_finished_and_an_undefined_state_is_named(tmp_path):
    fake = FakeADO()
    types = [dict(t) for t in TYPES]
    types[0] = {**types[0], "states": types[0]["states"] + states(("Removed", "Removed"))}
    fake.routes[("GET", f"/contoso/{P}/_apis/wit/workitemtypes")] = Resp(body={"value": types})
    with_items(fake, {104: item(104, "Change Request", "Removed"), 105: item(105, "Change Request", "Awaiting Sign-off")})
    code, evidence, _, _, _ = run(tmp_path, fake)
    s = evidence["summary"]
    assert code == 0 and (s["change_items"], s["change_items_finished"]) == (5, 2)
    assert s["finished_change_items_without_approval"] == [103]
    assert s["finished_change_items_without_linked_change"] == [103]
    assert s["work_items_by_state_category"] == {"Completed": 3, "InProgress": 3, "Removed": 1, "unknown": 1}
    assert s["work_item_states_undefined"] == ["Change Request: Awaiting Sign-off"] and s["work_items_open"] == 3
    assert work_item(evidence, 104)["open"] is False and work_item(evidence, 105)["open"] is None
    project = evidence["results"]["projects"][0]
    assert project["undefined_states"] == ["Change Request: Awaiting Sign-off"]
    assert list(project["states_by_type"]) == ["Bug", "Change Request", "Task"]
    assert project["states_by_type"]["Change Request"] == {"Proposed": "Proposed", "Approved": "InProgress",
                                                           "Active": "InProgress", "Closed": "Completed",
                                                           "Removed": "Removed"}


@pytest.mark.parametrize("route", [("POST", f"/contoso/{P}/_apis/wit/wiql"),
                                   ("GET", f"/contoso/{P}/_apis/wit/workitemtypes"),
                                   ("POST", f"/contoso/{P}/_apis/wit/workitemsbatch"),
                                   ("GET", "/contoso/_apis/projects")])
def test_an_unlisted_project_leaves_every_count_unknown(tmp_path, route):
    fake = FakeADO()
    fake.routes[route] = err(403, "TF401019: no access")
    code, evidence, status, _, _ = run(tmp_path, fake)
    s = evidence["summary"]
    assert code == 1 and status["code"] == "not_authorized"
    assert s["work_items_total"] is None and s["tagged_items_overdue"] is None and s["change_items"] is None
    assert s["approval_history_collected"] is False


@pytest.mark.parametrize("projects,named,code_", [
    (Resp(body={"value": []}), None, "not_authorized"),
    (Resp(body={"value": []}), "Web", "not_authorized"),
    (err(403, "VS403403: denied"), None, "not_authorized"),
    (err(403, "VS403403: denied"), "Web", "not_authorized"),
    (Resp(body={"value": [{"id": "p-other", "name": "Other"}]}), "Web", "bad_config")])
def test_without_a_project_in_scope_the_run_fails_and_every_figure_is_null(tmp_path, monkeypatch, projects, named, code_):
    if named:
        monkeypatch.setenv("AZURE_DEVOPS_PROJECTS", named)
    fake = FakeADO()
    fake.routes[("GET", "/contoso/_apis/projects")] = projects
    code, evidence, status, _, _ = run(tmp_path, fake)
    assert code == 1 and status["code"] == code_ and len(evidence["metadata"]["api_failures"]) == 1
    r, s = evidence["results"], evidence["summary"]
    assert [r[k] for k in ("projects", "work_items", "changesets", "excluded")] == [None] * 4
    assert r["selection"]["work_item_types"] == s["work_item_types"] == ["Change Request"]
    # What stays is a setting, or says that the history wasn't collected.
    assert {k for k, v in s.items() if v is not None} == {
        "lookback_days", "work_item_types", "work_item_tags", "approval_types", "approval_mentions", "approval_source",
        "emergency_types", "changeset_inclusion_patterns", "approval_history_collected", "code_review_states",
        "code_review_types", "security_types", "security_area_paths", "security_iteration_paths", "not_collected"}
    assert s["approval_history_collected"] is False


def test_links_reads_every_kind():
    found = mod.links([
        artifact("vstfs:///VersionControl/Changeset/12", "Fixed in Changeset"),
        artifact("vstfs:///Git/Ref/p%2Fr%2FGBmain", "Branch"),
        {"rel": "System.LinkTypes.Hierarchy-Forward", "url": f"{ORG}/_apis/wit/workItems/7"},
        {"rel": "System.LinkTypes.Related", "url": f"{ORG}/_apis/wit/workItems/8"},
        {"rel": "System.LinkTypes.Dependency-Forward", "url": f"{ORG}/_apis/wit/workItems/9"},
        {"rel": "AttachedFile", "url": "https://dev.azure.com/contoso/_apis/wit/attachments/x"},
        "not a relation",
    ])
    assert found["changesets"] == [12] and found["other_artifacts"] == 1
    assert (found["children"], found["related"], found["other_work_items"], found["attachments"]) == ([7], [8], 1, 1)


@pytest.mark.parametrize("value, expected", [
    ({"displayName": "Ann", "uniqueName": "ann@example.com"}, {"display_name": "Ann", "login": "ann@example.com"}),
    ("Ann Lee <ann@example.com>", {"display_name": "Ann Lee", "login": "ann@example.com"}),
    ("Build Service", {"display_name": "Build Service", "login": None}),
    ({}, None), ("", None), (None, None),
])
def test_person(value, expected):
    assert mod.person(value) == expected


def mention(name, guid="1b2c3d4e-0000-4000-8000-000000000001"):
    return f'<a href="#" data-vss-mention="version:2.0,{guid}">@{name}</a>'


MENTION_CASES = [
    (f"<div>{mention('Jane Doe')} approved</div>", True),
    (f"<div>{mention('Ann Lee')} {mention('Bo Li')} approved</div>", True),
    (f"<div>{mention('Jane Doe')}, approved</div>", True),
    (f"<div>{mention('Jane Doe')}&nbsp;Approved - deploy Friday</div>", True),
    (f"<div>Checked the plan.</div><div>{mention('Jane Doe')} approved</div>", True),
    ("@jane approved", True),
    ("@jane.doe, @bo-li: approved", True),
    ("@<1B2C3D4E-0000-4000-8000-000000000001> approved", True),
    (f"<div>{mention('Jane Doe')} not approved</div>", False),
    (f"<div>{mention('Jane Doe')} approved?</div>", False),
    (f"<div>{mention('Jane Doe')} please approve</div>", False),
    ("approved by nobody yet?", False),
    (f"<blockquote>{mention('Jane Doe')} approved</blockquote><div>Not yet</div>", False),
    ("&gt; @jane approved<br>Not yet", False),
    ("Hi @jane approved", False),
    # Typed without the picker, a mention is one word long, so the rest of a name stays text.
    ("@Jane Doe approved", False),
    ("jane@example.com approved", False),
]


@pytest.mark.parametrize("text, approves", MENTION_CASES)
def test_with_mentions_on_a_line_starting_with_mentions_then_approved_is_approval(text, approves):
    assert bool(mod.approval_pattern().search(mod.comment_text(text, True))) is approves


@pytest.mark.parametrize("text", [text for text, _ in MENTION_CASES if not text.startswith("@<")])
def test_with_mentions_off_no_mention_line_is_approval(text):
    assert not mod.approval_pattern().search(mod.comment_text(text))


def test_with_mentions_off_a_markdown_mention_still_reads_as_before():
    # Its @<id> is stripped as a tag, leaving "@", which the default pattern skips; so it counted before the setting.
    assert mod.comment_text("@<1B2C3D4E-0000-4000-8000-000000000001> approved") == "@  approved"


def test_mentions_read_as_one_token_only_when_on():
    raw = f"<div>{mention('Jane Doe')} and @bo, mail jane@example.com</div>"
    assert mod.comment_text(raw, True).split() == ["and", "@mention,", "mail", "jane@example.com"]
    assert mod.comment_text(raw).split() == ["@Jane", "Doe", "and", "@bo,", "mail", "jane@example.com"]


def test_an_unclosed_mention_link_does_not_swallow_the_text_after_it():
    raw = "<div><a data-vss-mention=\"v\">@X please</div><div>hold, <a href='y'>doc</a> approved</div>"
    assert not mod.approval_pattern().search(mod.comment_text(raw, True))
    # Only the attribute counts, not the words inside another attribute's value.
    assert "@mention" not in mod.comment_text('<a title="data-vss-mention">@X</a> approved', True)


def comment(n, text, by, days):
    return {"id": n, "text": text, "createdBy": who(by), "createdDate": ago(days=days), "isDeleted": False}


@pytest.mark.parametrize("setting", ["true", "false", None])
def test_a_mention_approval_counts_only_when_on_and_a_later_rejection_withdraws_it(tmp_path, monkeypatch, setting):
    if setting is not None:
        monkeypatch.setenv(mod.APPROVAL_MENTIONS_ENV, setting)
    approving = f"<div>{mention('Erin Example')} approved</div>"
    fake = with_items(FakeADO(), {104: item(104, "Change Request", "Closed"), 105: item(105, "Change Request", "Closed")},
                      updates={104: [update(1, "Proposed", "Closed", ago(days=1))],
                               105: [rejected(1, "Proposed", "Rejected", ago(days=6)),
                                     update(2, "Rejected", "Closed", ago(days=1))]},
                      comments={104: [comment(1, approving, "frank@example.com", 4)],
                                105: [comment(1, approving, "frank@example.com", 9)]})
    types = [dict(t) for t in TYPES]
    types[0] = {**types[0], "states": types[0]["states"] + states(("Rejected", "Removed"))}
    fake.routes[("GET", f"/contoso/{P}/_apis/wit/workitemtypes")] = Resp(body={"value": types})
    code, evidence, _, _, text = run(tmp_path, fake)
    on = setting == "true"
    assert code == 0 and "Erin" not in text
    assert evidence["results"]["selection"]["approval_mentions"] is on and evidence["summary"]["approval_mentions"] is on
    approval = work_item(evidence, 104)["approval"]
    if on:
        assert approval["source"] == "comment" and approval["by"]["login"] == "frank@example.com"
    else:
        assert approval is None
    assert work_item(evidence, 105)["approval"] is None
    s = evidence["summary"]
    assert s["finished_change_items_without_approval"] == ([103, 105] if on else [103, 104, 105])
    assert (s["finished_change_items_needing_approval"],
            s["finished_change_items_needing_approval_approved"]) == (4, 2 if on else 1)
    assert s["finished_change_items_approved_percentage"] == (50 if on else 25)


@pytest.mark.parametrize("mentions, pattern, approves", [
    # On, a pattern of its own matches what follows the mentions, and never sees a name.
    ("true", r"^\W*cab ok\b", True),
    ("true", r"jane", False),
    # Off, the line is matched as today, name included.
    (None, r"^\W*cab ok\b", False),
    (None, r"jane", True),
])
def test_a_custom_pattern_with_mentions_on_and_off(tmp_path, monkeypatch, mentions, pattern, approves):
    monkeypatch.setenv(mod.APPROVAL_PATTERN_ENV, pattern)
    if mentions:
        monkeypatch.setenv(mod.APPROVAL_MENTIONS_ENV, mentions)
    fake = with_items(FakeADO(), {104: item(104, "Change Request", "Active")},
                      comments={104: [comment(1, f"<div>{mention('Jane Doe')} CAB OK</div>", "erin@example.com", 2)]})
    _, evidence, _, _, _ = run(tmp_path, fake)
    assert (work_item(evidence, 104)["approval"] is not None) is approves
    assert evidence["results"]["selection"]["approval_pattern"] == pattern


def test_only_approval_types_count_toward_the_percentage(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.TYPES_ENV, "Normal Change, Emergency Change, Standard Change")
    monkeypatch.setenv(mod.TAGS_ENV, "none")
    monkeypatch.setenv(mod.APPROVAL_TYPES_ENV, "normal change ,EMERGENCY CHANGE, Normal Change")
    extra = {301: item(301, "Normal Change", "Closed"), 302: item(302, "Normal Change", "Active"),
             303: item(303, "Emergency Change", "Closed"), 304: item(304, "Emergency Change", "Closed"),
             305: item(305, "Standard Change", "Closed")}
    fake = with_items(FakeADO(), extra,
                      updates={301: [update(1, "Proposed", "Approved", ago(days=5))]},
                      comments={303: [comment(1, "Approved", "erin@example.com", 3)],
                                305: [comment(1, "Approved", "erin@example.com", 3)]})
    types = [{"name": n, "states": TYPES[0]["states"]} for n in ("Normal Change", "Emergency Change", "Standard Change")]
    fake.routes[("GET", f"/contoso/{P}/_apis/wit/workitemtypes")] = Resp(body={"value": types})
    fake.routes[("POST", f"/contoso/{P}/_apis/wit/wiql")] = Resp(body={"workItems": [{"id": i} for i in extra]})
    code, evidence, _, _, _ = run(tmp_path, fake)
    assert code == 0
    assert [work_item(evidence, i)["approval_required"] for i in extra] == [True, True, True, True, False]
    s = evidence["summary"]
    assert s["approval_types"] == ["Normal Change", "Emergency Change"]
    assert evidence["results"]["selection"]["approval_types"] == ["Normal Change", "Emergency Change"]
    # The approved standard change counts in change_items_approved but not toward the percentage, nor does open 302.
    assert (s["change_items"], s["change_items_approved"]) == (5, 3)
    assert (s["finished_change_items_needing_approval"], s["finished_change_items_needing_approval_approved"]) == (3, 2)
    assert s["finished_change_items_approved_percentage"] == 66


def test_a_tag_only_item_never_needs_approval(tmp_path):
    _, evidence, _, _, _ = run(tmp_path)
    assert [work_item(evidence, i)["approval_required"] for i in (101, 201, 202)] == [True, False, False]


@pytest.mark.parametrize("types, approval_types", [("Change Request", "Change Request, Release"),
                                                   ("none", "Change Request")])
def test_an_approval_type_that_is_not_selected_is_bad_config(tmp_path, monkeypatch, types, approval_types):
    monkeypatch.setenv(mod.TYPES_ENV, types)
    monkeypatch.setenv(mod.APPROVAL_TYPES_ENV, approval_types)
    code, _, status, fake, _ = run(tmp_path)
    assert code == 1 and status["code"] == "bad_config"
    assert mod.APPROVAL_TYPES_ENV in status["error"] and not any(p.endswith("/wiql") for _, p, _, _ in fake.calls)


def test_no_item_needing_approval_reads_zero_percent(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.TYPES_ENV, "Change Request, Release")
    monkeypatch.setenv(mod.APPROVAL_TYPES_ENV, "Release")
    _, evidence, _, _, _ = run(tmp_path)
    s = evidence["summary"]
    assert (s["change_items"], s["finished_change_items_needing_approval"]) == (3, 0)
    assert (s["finished_change_items_needing_approval_approved"], s["finished_change_items_approved_percentage"]) == (0, 0)


def test_unread_history_leaves_the_percentage_unknown_not_zero(tmp_path):
    fake = FakeADO()
    fake.routes[("GET", f"/contoso/{P}/_apis/wit/workItems/101/comments")] = err(500, "boom")
    code, evidence, _, _, _ = run(tmp_path, fake)
    s = evidence["summary"]
    assert code == 1 and s["approval_history_collected"] is False
    assert s["finished_change_items_needing_approval"] == 2
    assert s["finished_change_items_needing_approval_approved"] is None
    assert s["finished_change_items_approved_percentage"] is None


def test_an_unlisted_project_leaves_the_percentage_unknown(tmp_path):
    fake = FakeADO()
    fake.routes[("POST", f"/contoso/{P}/_apis/wit/wiql")] = err(403, "TF401019: no access")
    _, evidence, _, _, _ = run(tmp_path, fake)
    s = evidence["summary"]
    assert s["finished_change_items_needing_approval"] is None and s["finished_change_items_approved_percentage"] is None


def test_a_refused_finished_item_is_left_out_of_the_percentage(tmp_path):
    def finished(wid, state, reason):
        return item(wid, "Change Request", state, **{"System.Reason": reason})
    fake = with_items(FakeADO(), {104: finished(104, "Closed", "Rejected"), 105: finished(105, "Rejected", "Rejected"),
                                  106: finished(106, "Removed", "Cut"), 107: finished(107, "Closed", "Completed")})
    types = [dict(t) for t in TYPES]
    # A process whose Rejected and Removed states finish the item (Completed category).
    types[0] = {**types[0], "states": types[0]["states"] + states(("Rejected", "Completed"), ("Removed", "Completed"))}
    fake.routes[("GET", f"/contoso/{P}/_apis/wit/workitemtypes")] = Resp(body={"value": types})
    code, evidence, _, _, _ = run(tmp_path, fake)
    s = evidence["summary"]
    assert code == 0 and s["change_items_finished"] == 6
    # Refused 104-106 are still listed as finished without approval, but only 101, 103 and 107 are judged.
    assert s["finished_change_items_without_approval"] == [103, 104, 105, 106, 107]
    assert (s["finished_change_items_needing_approval"], s["finished_change_items_needing_approval_approved"]) == (3, 1)
    assert s["finished_change_items_approved_percentage"] == 33


# The approval field: a person (identity) field holding the approver.
FIELD = "Custom.ChangeApprover"
GUID = "d291b0c4-a05c-4ea6-8df1-4b41d5f39eff"


def identity(name, login):
    """An identity field's value as workitemsbatch returns it."""
    return {"displayName": name, "url": f"https://spsprodcus1.vssps.visualstudio.com/A0/_apis/Identities/{GUID}",
            "_links": {"avatar": {"href": f"{ORG}/_apis/GraphProfile/MemberAvatars/aad.ZmFrZQ"}},
            "id": GUID, "uniqueName": login, "imageUrl": f"{ORG}/_apis/GraphProfile/MemberAvatars/aad.ZmFrZQ",
            "descriptor": "aad.ZmFrZQ"}


FRANK = identity("Frank Approver", "frank@example.com")
GRACE = identity("Grace Approver", "grace@example.com")


def filled(n, at, value, old=None, by="bob@example.com"):
    """An update that sets the approval field, or clears it when value is None."""
    change = {**({"oldValue": old} if old else {}), **({"newValue": value} if value else {})}
    return {"id": n, "rev": n, "revisedBy": who(by), "revisedDate": at,
            "fields": {"System.ChangedDate": {"newValue": at}, FIELD: change}}


def iso_ago(**kw):
    return (NOW - timedelta(**kw)).strftime("%Y-%m-%dT%H:%M:%SZ")


def with_field_types(fake, missing=(), names=("Change Request", "Bug", "Task")):
    """Type listings that name their fields, the approval field on every type but the missing ones."""
    base = {t["name"]: t for t in TYPES}
    types = [{**base.get(n, TYPES[0]), "name": n, "fields": [{"referenceName": "System.Id", "name": "ID"}] + (
        [] if n in missing else [{"referenceName": FIELD, "name": "Change Approver"}])} for n in names]
    fake.routes[("GET", f"/contoso/{P}/_apis/wit/workitemtypes")] = Resp(body={"value": types})
    return fake


def field_fake():
    """104: approved only by the field, filled 8 days ago; 105: filled, emptied, filled again; 106: emptied since."""
    fake = with_items(FakeADO(), {
        104: item(104, "Change Request", "Closed", **{FIELD: FRANK}),
        105: item(105, "Change Request", "Closed", **{FIELD: GRACE}),
        106: item(106, "Change Request", "Closed")},
        updates={104: [{"id": 1, "rev": 1, "revisedBy": who("alice@example.com"),
                        "fields": {"System.Title": {"newValue": "x"}}},
                       filled(2, ago(days=8), FRANK), update(3, "Proposed", "Closed", ago(days=1))],
                 105: [filled(1, ago(days=10), FRANK), filled(2, ago(days=9), None, old=FRANK),
                       filled(3, ago(days=6), FRANK), filled(4, ago(days=5), GRACE, old=FRANK)],
                 106: [filled(1, ago(days=10), FRANK), filled(2, ago(days=9), None, old=FRANK)]})
    return with_field_types(fake)


@pytest.mark.parametrize("source", [None, "field", "both"])
def test_the_approval_field_counts_by_approval_source(tmp_path, monkeypatch, source):
    monkeypatch.setenv(mod.APPROVAL_FIELD_ENV, FIELD)
    if source:
        monkeypatch.setenv(mod.APPROVAL_SOURCE_ENV, source)
    code, evidence, _, _, text = run(tmp_path, field_fake())
    assert code == 0
    by_field = work_item(evidence, 104)
    # Who it names now, from the first update that filled it; the rest of the identity isn't written.
    assert by_field["field_approval"] == {"at": iso_ago(days=8), "by": {"display_name": "Frank Approver",
                                          "login": "frank@example.com"},
                                          "set_by": {"display_name": "Bob", "login": "bob@example.com"},
                                          "source": "field", "state": None}
    assert "aad.ZmFrZQ" not in text and GUID not in text
    # Emptied, filled again, then given another person: the approval runs from when it got the person it names now.
    assert work_item(evidence, 105)["field_approval"]["at"] == iso_ago(days=5)
    assert work_item(evidence, 105)["field_approval"]["by"]["login"] == "grace@example.com"
    # Emptied since: no approval.
    assert work_item(evidence, 106)["field_approval"] is None
    s = evidence["summary"]
    assert s["approval_field"] == FIELD and s["approval_source"] == (source or "states_and_comments")
    assert evidence["results"]["selection"]["approval_field"] == FIELD
    if source is None:
        # Read and recorded, but only states and comments count, as before.
        assert by_field["approval"] is None and work_item(evidence, 101)["approval"]["source"] == "state"
        assert (s["change_items_approved"], s["change_items_approved_by_field"]) == (2, 0)
        assert s["finished_change_items_without_approval"] == [103, 104, 105, 106]
    elif source == "field":
        assert by_field["approval"] == by_field["field_approval"] and by_field["approval_route"] == "field"
        # The state approval of 101 and the comment approval of 102 no longer count.
        assert work_item(evidence, 101)["approval"] is None and work_item(evidence, 102)["approval"] is None
        assert (s["change_items_approved"], s["change_items_approved_by_field"]) == (2, 2)
        assert s["finished_change_items_without_approval"] == [101, 103, 106]
        assert s["finished_change_items_approved_percentage"] == 40
    else:
        assert by_field["approval"]["source"] == "field" and work_item(evidence, 101)["approval"]["source"] == "state"
        assert (s["change_items_approved"], s["change_items_approved_by_field"]) == (4, 2)
        assert s["finished_change_items_without_approval"] == [103, 106]


def test_a_self_filled_field_approves_only_from_when_the_approver_was_named(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.APPROVAL_FIELD_ENV, FIELD)
    monkeypatch.setenv(mod.APPROVAL_SOURCE_ENV, "field")
    alice = identity("Alice Requester", "alice@example.com")
    # 104: the requester names herself, a changeset follows, then the approver puts his own name in; a later
    # rewrite naming the same person doesn't move it. 105: values without logins, matched by display name.
    fake = with_items(FakeADO(), {
        104: item(104, "Change Request", "Closed", relations=[
            artifact("vstfs:///VersionControl/Changeset/503", "Fixed in Changeset")], **{FIELD: FRANK}),
        105: item(105, "Change Request", "Closed", **{FIELD: "Grace Approver"})},
        updates={104: [filled(1, ago(days=10), alice, by="alice@example.com"),
                       filled(2, ago(days=5), FRANK, old=alice, by="frank@example.com"),
                       filled(3, ago(days=2), FRANK, old=FRANK, by="frank@example.com")],
                 105: [filled(1, ago(days=10), "Alice Requester"),
                       filled(2, ago(days=4), "Grace Approver", old="Alice Requester")]})
    fake.routes[("GET", "/contoso/_apis/tfvc/changesets/503")] = Resp(body={
        "changesetId": 503, "author": who("alice@example.com"), "checkedInBy": who("alice@example.com"),
        "createdDate": ago(days=8)})
    code, evidence, _, _, _ = run(tmp_path, with_field_types(fake))
    assert code == 0
    w = work_item(evidence, 104)
    assert w["field_approval"]["at"] == iso_ago(days=5) and w["approval"]["by"]["login"] == "frank@example.com"
    # Approved after its change, and not by the requester.
    assert w["changed_before_approval"] is True and w["approved_by_requester"] is False
    assert 104 in evidence["summary"]["change_items_changed_before_approval"]
    assert work_item(evidence, 105)["field_approval"]["at"] == iso_ago(days=4)
    # Frank filled in his own name on 104; 105's field was set by bob, not by Grace whom it names.
    assert w["field_approval"]["set_by"]["login"] == "frank@example.com"
    assert evidence["summary"]["change_items_approval_field_set_by_someone_else"] == [105]


def test_a_field_someone_else_filled_in_is_listed_and_unknown_setters_leave_the_list_unknown(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.APPROVAL_FIELD_ENV, FIELD)
    monkeypatch.setenv(mod.APPROVAL_SOURCE_ENV, "field")
    # 104: the requester types the approver's name in, so the item reads as approved by Frank but not by the
    # requester; only set_by shows who filled it.
    fake = with_items(FakeADO(), {104: item(104, "Change Request", "Closed", **{FIELD: FRANK})},
                      updates={104: [filled(1, ago(days=5), FRANK, by="alice@example.com")]})
    code, evidence, _, _, _ = run(tmp_path, with_field_types(fake))
    w = work_item(evidence, 104)
    assert code == 0 and w["approved_by_requester"] is False
    assert (w["approval"]["by"]["login"], w["approval"]["set_by"]["login"]) == ("frank@example.com", "alice@example.com")
    assert evidence["summary"]["change_items_approval_field_set_by_someone_else"] == [104]
    # The field is filled, but no update read shows who filled it: the list is unknown, not empty.
    fake = with_items(FakeADO(), {104: item(104, "Change Request", "Closed", **{FIELD: FRANK})},
                      updates={104: [update(1, "Proposed", "Closed", ago(days=1))]})
    _, evidence, _, _, _ = run(tmp_path, with_field_types(fake))
    assert work_item(evidence, 104)["approval"]["set_by"] is None
    assert evidence["summary"]["change_items_approval_field_set_by_someone_else"] is None


def test_with_both_the_earlier_approval_is_in_effect(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.APPROVAL_FIELD_ENV, "custom.changeapprover")
    monkeypatch.setenv(mod.APPROVAL_SOURCE_ENV, "both")
    fake = with_items(FakeADO(), {104: item(104, "Change Request", "Closed", **{FIELD: FRANK}),
                                  105: item(105, "Change Request", "Closed", **{FIELD: FRANK})},
                      updates={104: [update(1, "Proposed", "Approved", ago(days=9)), filled(2, ago(days=5), FRANK)],
                               105: [filled(1, ago(days=9), FRANK), update(2, "Proposed", "Approved", ago(days=5))]})
    _, evidence, _, _, _ = run(tmp_path, with_field_types(fake))
    assert work_item(evidence, 104)["approval"]["source"] == "state"
    # The reference name matches without regard to case.
    assert work_item(evidence, 105)["approval"] == {"at": iso_ago(days=9), "by": {
        "display_name": "Frank Approver", "login": "frank@example.com"},
        "set_by": {"display_name": "Bob", "login": "bob@example.com"}, "source": "field", "state": None}


def test_with_both_an_approval_of_unknown_time_comes_after_one_of_known_time(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.APPROVAL_FIELD_ENV, FIELD)
    monkeypatch.setenv(mod.APPROVAL_SOURCE_ENV, "both")
    # The field is filled, but no update read shows it filled.
    fake = with_items(FakeADO(), {104: item(104, "Change Request", "Closed", **{FIELD: FRANK})},
                      updates={104: [update(1, "Proposed", "Approved", ago(days=5))]})
    _, evidence, _, _, _ = run(tmp_path, with_field_types(fake))
    assert work_item(evidence, 104)["field_approval"]["at"] is None
    assert work_item(evidence, 104)["approval"]["source"] == "state"


@pytest.mark.parametrize("before", [None, "states_and_comments", "both", "exclude"])
def test_items_finished_before_the_field_follow_approval_before_field(tmp_path, monkeypatch, before):
    monkeypatch.setenv(mod.APPROVAL_FIELD_ENV, FIELD)
    monkeypatch.setenv(mod.APPROVAL_SOURCE_ENV, "field")
    since = (NOW - timedelta(days=2)).replace(hour=0, minute=0, second=0, microsecond=0)
    monkeypatch.setenv(mod.APPROVAL_FIELD_FROM_ENV, since.strftime("%Y-%m-%d"))
    if before:
        monkeypatch.setenv(mod.APPROVAL_BEFORE_FIELD_ENV, before)
    old, closed = {"System.CreatedDate": ago(days=50)}, "Microsoft.VSTS.Common.ClosedDate"
    # Every extra item was created before the date. 104 finished after it, 107 exactly at it, 106 and 109 are open
    # (109 in a state its type no longer defines): the field judges them. 105 finished before the date, and 108 too,
    # by when it entered its state, though it changed after.
    fake = with_items(FakeADO(), {
        104: item(104, "Change Request", "Closed", **old, **{FIELD: FRANK, closed: ago(days=1)}),
        105: item(105, "Change Request", "Closed", **old, **{FIELD: FRANK, closed: ago(days=5)}),
        106: item(106, "Change Request", "Active", **old, **{FIELD: FRANK}),
        107: item(107, "Change Request", "Closed", **old, **{
            FIELD: FRANK, closed: since.strftime("%Y-%m-%dT%H:%M:%SZ")}),
        108: item(108, "Change Request", "Closed", **old),
        109: item(109, "Change Request", "Retired", **old, **{"System.ChangedDate": ago(days=5)})},
        updates={104: [filled(1, ago(days=4), FRANK)], 105: [filled(1, ago(days=3), FRANK)],
                 106: [filled(1, ago(days=3), FRANK)], 107: [filled(1, ago(days=6), FRANK)],
                 108: [update(1, "Proposed", "Closed", ago(days=5))]})
    code, evidence, _, _, _ = run(tmp_path, with_field_types(fake))
    assert code == 0
    route = {w: work_item(evidence, w)["approval_route"] for w in (101, 102, 103, 104, 105, 106, 107, 108, 109)}
    older = before or "states_and_comments"
    # 101 closed 3 days ago, 103 a day ago, and 102 is open.
    assert route == {101: older, 102: "field", 103: "field", 104: "field", 105: older, 106: "field", 107: "field",
                     108: older, 109: "field"}
    for w in (104, 106, 107):
        assert work_item(evidence, w)["approval"]["source"] == "field"
    # The approval the older route finds, for a change made before the date: 102's comment, 106's field with both.
    prior = {w: work_item(evidence, w)["before_field_approval"] for w in (102, 106)}
    assert (prior[102] or {}).get("source") == (None if before == "exclude" else "comment")
    assert (prior[106] or {}).get("source") == ("field" if before == "both" else None)
    s = evidence["summary"]
    assert s["approval_field_from"] == since.strftime("%Y-%m-%dT00:00:00Z") and s["approval_before_field"] == older
    assert s["change_items_left_out_of_approval"] == (3 if before == "exclude" else 0)
    if before == "exclude":
        assert all(work_item(evidence, w)["approval"] is None for w in (101, 105, 108))
        # Judged finished items: 103, 104 and 107.
        assert s["finished_change_items_without_approval"] == [103]
        assert (s["finished_change_items_needing_approval"], s["finished_change_items_approved_percentage"]) == (3, 66)
    else:
        # Items finished before the date keep their state approvals, and the field counts on them only with both.
        assert work_item(evidence, 101)["approval"]["source"] == "state"
        assert bool(work_item(evidence, 105)["approval"]) is (before == "both")
        assert s["finished_change_items_without_approval"] == ([103, 108] if before == "both" else [103, 105, 108])


def test_without_approval_field_from_every_item_follows_approval_source(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.APPROVAL_FIELD_ENV, FIELD)
    monkeypatch.setenv(mod.APPROVAL_SOURCE_ENV, "field")
    _, evidence, _, _, _ = run(tmp_path, field_fake())
    s = evidence["summary"]
    assert s["approval_field_from"] is None and s["approval_before_field"] is None
    assert s["change_items_left_out_of_approval"] == 0 and work_item(evidence, 101)["approval_route"] == "field"
    assert "before_field_approval" not in work_item(evidence, 101)


@pytest.mark.parametrize("emergency", [None, "emergency change", "none"])
def test_an_emergency_type_approved_after_its_change_is_listed_apart(tmp_path, monkeypatch, emergency):
    monkeypatch.setenv(mod.TYPES_ENV, "Change Request, Emergency Change")
    if emergency:
        monkeypatch.setenv(mod.EMERGENCY_TYPES_ENV, emergency)
    fake = with_items(FakeADO(), {104: item(104, "Emergency Change", "Closed", relations=[
        artifact("vstfs:///VersionControl/Changeset/503", "Fixed in Changeset")])},
        updates={104: [update(1, "Proposed", "Approved", ago(days=3))]})
    fake.routes[("GET", f"/contoso/{P}/_apis/wit/workitemtypes")] = Resp(body={
        "value": TYPES + [{"name": "Emergency Change", "states": TYPES[0]["states"]}]})
    fake.routes[("GET", "/contoso/_apis/tfvc/changesets/503")] = Resp(body={
        "changesetId": 503, "author": who("dave@example.com"), "checkedInBy": who("dave@example.com"),
        "createdDate": ago(days=6)})
    code, evidence, _, _, _ = run(tmp_path, fake)
    on = emergency == "emergency change"
    hot = work_item(evidence, 104)
    assert code == 0 and hot["changed_before_approval"] is True and hot["emergency_type"] is on
    assert work_item(evidence, 102)["emergency_type"] is False
    s = evidence["summary"]
    assert s["emergency_types"] == (["Emergency Change"] if on else [])
    assert evidence["results"]["selection"]["emergency_types"] == s["emergency_types"]
    assert s["change_items_changed_before_approval"] == ([102] if on else [102, 104])
    assert s["emergency_items_approved_after_change"] == ([104] if on else [])
    # Still a change item needing an approval.
    assert s["finished_change_items_needing_approval_approved"] == 2


def test_an_approval_type_without_the_field_is_named(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.TYPES_ENV, "Change Request, Bug")
    monkeypatch.setenv(mod.APPROVAL_FIELD_ENV, FIELD)
    _, evidence, _, _, _ = run(tmp_path, with_field_types(FakeADO(), missing=("Bug",)))
    assert evidence["summary"]["approval_field_types_missing"] == ["Bug"]
    assert evidence["results"]["projects"][0]["approval_field_types_missing"] == ["Bug"]
    monkeypatch.setenv(mod.APPROVAL_TYPES_ENV, "Change Request")
    _, evidence, _, _, _ = run(tmp_path, with_field_types(FakeADO(), missing=("Bug",)))
    assert evidence["summary"]["approval_field_types_missing"] == []


def test_the_field_check_is_unknown_without_the_setting_or_a_field_listing(tmp_path, monkeypatch):
    _, evidence, _, _, _ = run(tmp_path, with_field_types(FakeADO()))
    assert evidence["summary"]["approval_field_types_missing"] is None
    monkeypatch.setenv(mod.APPROVAL_FIELD_ENV, FIELD)
    # The default fake's type listing doesn't name fields.
    _, evidence, _, _, _ = run(tmp_path)
    assert evidence["summary"]["approval_field_types_missing"] is None


def test_a_field_approval_of_unknown_time_leaves_the_change_order_unknown(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.APPROVAL_FIELD_ENV, FIELD)
    monkeypatch.setenv(mod.APPROVAL_SOURCE_ENV, "both")
    # Filled, but no update read shows it being filled.
    fake = with_items(FakeADO(), {104: item(104, "Change Request", "Closed", relations=[
        artifact("vstfs:///VersionControl/Changeset/501", "Fixed in Changeset")], **{FIELD: FRANK})})
    code, evidence, _, _, _ = run(tmp_path, with_field_types(fake))
    unknown = work_item(evidence, 104)
    assert code == 0 and unknown["approval"]["at"] is None and unknown["approval"]["source"] == "field"
    assert unknown["changed_before_approval"] is None and unknown["approved_by_change_author"] is False
    s = evidence["summary"]
    assert s["change_items_linked_changes_checked"] == 2
    assert s["change_items_changed_before_approval"] is None and s["emergency_items_approved_after_change"] is None


def test_unread_updates_leave_the_field_approval_figures_unknown(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.APPROVAL_FIELD_ENV, FIELD)
    monkeypatch.setenv(mod.APPROVAL_SOURCE_ENV, "field")
    fake = field_fake()
    fake.routes[("GET", f"/contoso/{P}/_apis/wit/workItems/104/updates")] = err(500, "boom")
    code, evidence, _, _, _ = run(tmp_path, fake)
    assert code == 1 and work_item(evidence, 104)["field_approval"]["at"] is None
    s = evidence["summary"]
    assert s["change_items_approved_by_field"] is None and s["finished_change_items_approved_percentage"] is None


@pytest.mark.parametrize("settings", [
    {mod.APPROVAL_SOURCE_ENV: "field"},
    {mod.APPROVAL_SOURCE_ENV: "both"},
    {mod.APPROVAL_SOURCE_ENV: "approvals", mod.APPROVAL_FIELD_ENV: FIELD},
    {mod.APPROVAL_FIELD_ENV: "Change Approver"},
    {mod.APPROVAL_FIELD_ENV: FIELD, mod.APPROVAL_SOURCE_ENV: "field", mod.APPROVAL_FIELD_FROM_ENV: "last week"},
    {mod.APPROVAL_FIELD_ENV: FIELD, mod.APPROVAL_FIELD_FROM_ENV: "2026-01-31"},
    {mod.APPROVAL_FIELD_ENV: FIELD, mod.APPROVAL_SOURCE_ENV: "field", mod.APPROVAL_BEFORE_FIELD_ENV: "skip"},
    {mod.APPROVAL_FIELD_ENV: FIELD, mod.APPROVAL_SOURCE_ENV: "field", mod.APPROVAL_BEFORE_FIELD_ENV: "exclude"},
    {mod.APPROVAL_FIELD_ENV: FIELD, mod.APPROVAL_SOURCE_ENV: "both", mod.APPROVAL_BEFORE_FIELD_ENV: "both"},
    {mod.EMERGENCY_TYPES_ENV: "Emergency Change"},
])
def test_bad_approval_field_settings_fail_with_bad_config(tmp_path, monkeypatch, settings):
    for name, value in settings.items():
        monkeypatch.setenv(name, value)
    code, _, status, fake, _ = run(tmp_path)
    assert code == 1 and status["code"] == "bad_config" and not any(p.endswith("/wiql") for _, p, _, _ in fake.calls)
    assert any(name in status["error"] for name in settings)


def test_by_default_no_field_is_read_and_approval_is_as_before(tmp_path):
    _, evidence, _, _, _ = run(tmp_path, field_fake())
    s = evidence["summary"]
    assert (s["approval_source"], s["approval_field"], s["approval_field_from"]) == ("states_and_comments", None, None)
    assert (s["approval_before_field"], s["emergency_types"], s["approval_field_types_missing"]) == (None, [], None)
    assert work_item(evidence, 104)["field_approval"] is None and work_item(evidence, 104)["approval"] is None
    assert work_item(evidence, 101)["approval_route"] == "states_and_comments"
    assert (s["change_items_approved"], s["change_items_approved_by_field"]) == (2, 0)


# --------------------------------------------------------------------------- #
# changeset_inclusions: only changesets under the included TFVC paths are in scope.
# --------------------------------------------------------------------------- #

INCLUDED = "$/ProjectA/Production"
LATEST = {INCLUDED.lower(): 900}
TF14098 = "TF14098: Access Denied: User x needs Read permission(s) for at least one item in changeset {}."


def change(path, source=None):
    found = {"item": {"version": 1, "path": path}, "changeType": "edit"}
    return {**found, "sourceServerItem": source} if source else found


def scoped(fake, files, latest=None, more=()):
    """Serves the included paths' latest changesets and each linked changeset's changed files."""
    latest = LATEST if latest is None else latest

    def history(params, body):
        if params["searchCriteria.itemPath"].lower() not in latest:
            return err(404, f"VS403405: The item {params['searchCriteria.itemPath']} does not exist on the server, "
                            "or you do not have permission to access it.", "ItemNotFoundException")
        return Resp(body={"count": 1, "value": [{"changesetId": latest[params["searchCriteria.itemPath"].lower()]}]})

    fake.routes[("GET", "/contoso/_apis/tfvc/changesets")] = history
    for cid in set(latest.values()):
        fake.routes[("GET", f"/contoso/_apis/tfvc/changesets/{cid}")] = Resp(body={
            "changesetId": cid, "author": who("dave@example.com"), "createdDate": ago(days=1)})
    for cid, found in files.items():
        fake.routes[("GET", f"/contoso/_apis/tfvc/changesets/{cid}")] = found if isinstance(found, Resp) else \
            Resp(body={**CHANGESETS[cid], "changes": found, **({"hasMoreChanges": True} if cid in more else {})})
    return fake


def include(monkeypatch, *patterns):
    monkeypatch.setenv(mod.INCLUSIONS_ENV, ",".join(patterns or (f"path:{INCLUDED}",)))


def run_without_evidence(tmp_path, fake):
    code = dr.run_org(fetcher=mod.NAME, logger=mod.logger, collect=mod.collect, session=fake)
    return code, json.loads((tmp_path / "status.json").read_text()), fake


def test_included_paths_are_read_first_and_a_refused_changeset_is_left_out(tmp_path, monkeypatch):
    include(monkeypatch)
    fake = scoped(FakeADO(), {501: [change(f"{INCLUDED}/app/config.json")],
                              502: err(500, TF14098.format(502))})
    code, evidence, status, fake, _ = run(tmp_path, fake)
    assert code == 0 and status is None and evidence["metadata"]["partial_failure"] is False
    results, s = evidence["results"], evidence["summary"]
    assert results["changeset_inclusion_checks"] == [
        {"pattern": f"path:{INCLUDED}", "path": INCLUDED, "readable": True, "latest_changeset": 900}]
    assert results["excluded"] == [{"kind": "changeset", "name": None, "pattern": None, "reason": "not_readable",
                                    "id": 502, "work_items": [102], "detail": (
        "not readable; the included paths were readable this run, so it is outside them or in a sub-folder the app "
        "can't read")}]
    assert results["selection"]["changeset_inclusions"] == [f"path:{INCLUDED}"]
    assert [c["id"] for c in results["changesets"]] == [501]
    refused = work_item(evidence, 102)
    assert (refused["changed_before_approval"], refused["approved_by_change_author"],
            refused["first_linked_change"]) == (None, None, None)
    assert work_item(evidence, 101)["changed_before_approval"] is False
    assert (s["in_scope_changesets"], s["not_included_changesets"], s["not_readable_changesets"]) == (1, 0, 1)
    assert s["changeset_inclusion_patterns"] == [f"path:{INCLUDED}"]
    # 102 has no in-scope change left to check, so it doesn't hold the change-order lists unknown.
    assert s["change_items_linked_changes_checked"] == 1 and s["change_items_changed_before_approval"] == []
    assert s["change_items_approved_by_change_author"] == [] and s["change_items_with_linked_changes"] == 2
    assert (refused["unreadable_linked_changesets"], work_item(evidence, 101)["unreadable_linked_changesets"]) == (
        True, False)
    assert s["change_items_with_unreadable_changesets"] == [102]
    paths = [path for _, path, _, _ in fake.calls]
    assert paths.index("/contoso/_apis/tfvc/changesets") < paths.index("/contoso/_apis/projects")
    check = next(params for _, path, params, _ in fake.calls if path == "/contoso/_apis/tfvc/changesets")
    assert (check["searchCriteria.itemPath"], check["$top"]) == (INCLUDED, 1)
    read = next(params for _, path, params, _ in fake.calls if path.endswith("/changesets/501"))
    assert (read["maxChangeCount"], read["includeSourceRename"]) == (100, "true")


def test_an_item_linking_a_refused_changeset_is_flagged_beside_its_change_order(tmp_path, monkeypatch):
    include(monkeypatch)
    # 101 links 501, made after its approval, and 503, which is refused.
    fake = with_items(FakeADO(), {101: item(101, "Change Request", "Closed", relations=[
        artifact("vstfs:///VersionControl/Changeset/501", "Fixed in Changeset"),
        artifact("vstfs:///VersionControl/Changeset/503", "Fixed in Changeset")])},
        updates={101: UPDATES[101]}, comments={101: COMMENTS[101]})
    fake = scoped(fake, {501: [change(f"{INCLUDED}/a.cs")], 502: [change(f"{INCLUDED}/b.cs")],
                         503: err(500, TF14098.format(503))})
    code, evidence, status, _, _ = run(tmp_path, fake)
    assert code == 0 and status is None
    flagged, s = work_item(evidence, 101), evidence["summary"]
    assert (flagged["changed_before_approval"], flagged["unreadable_linked_changesets"]) == (False, True)
    assert work_item(evidence, 102)["unreadable_linked_changesets"] is False
    # The change-order lists stay known, and the new list names the item they can't fully cover.
    assert s["change_items_linked_changes_checked"] == 2 and s["change_items_changed_before_approval"] == [102]
    assert s["change_items_with_unreadable_changesets"] == [101]
    assert (s["in_scope_changesets"], s["not_readable_changesets"]) == (2, 1)
    assert [(e["id"], e["work_items"]) for e in evidence["results"]["excluded"]] == [(503, [101])]


def test_a_refused_changeset_has_the_included_paths_read_again_at_the_end(tmp_path, monkeypatch):
    include(monkeypatch)
    fake = scoped(FakeADO(), {501: [change(f"{INCLUDED}/a.cs")], 502: err(500, TF14098.format(502))})
    code, evidence, status, fake, _ = run(tmp_path, fake)
    assert code == 0 and status is None
    assert evidence["results"]["changeset_inclusion_recheck"] == [
        {"pattern": f"path:{INCLUDED}", "path": INCLUDED, "readable": True, "latest_changeset": 900}]
    assert evidence["summary"]["changeset_inclusions_rechecked"] is True
    paths = [path for _, path, _, _ in fake.calls]
    checks = [n for n, path in enumerate(paths) if path == "/contoso/_apis/tfvc/changesets"]
    assert len(checks) == 2 and checks[1] > paths.index("/contoso/_apis/tfvc/changesets/502")


@pytest.mark.parametrize("lost", ["path", "latest"])
def test_a_recheck_that_no_longer_reads_withholds_the_evidence(tmp_path, monkeypatch, lost):
    include(monkeypatch)
    fake = scoped(FakeADO(), {501: [change(f"{INCLUDED}/a.cs")], 502: err(500, TF14098.format(502))})
    if lost == "path":  # the path itself answers as missing the second time
        route = ("GET", "/contoso/_apis/tfvc/changesets")
        refusal = err(404, f"VS403405: The item {INCLUDED} does not exist on the server, or you do not have "
                           "permission to access it.", "ItemNotFoundException")
    else:  # its latest changeset is refused the second time
        route, refusal = ("GET", "/contoso/_apis/tfvc/changesets/900"), err(500, TF14098.format(900))
    first, seen = fake.routes[route], []

    def answer(params, body):
        seen.append(1)
        if len(seen) > 1:
            return refusal
        return first(params, body) if callable(first) else first
    fake.routes[route] = answer
    code, status, fake = run_without_evidence(tmp_path, fake)
    assert code == 1 and status["code"] == "not_authorized" and "tfvc.inclusion_recheck" in status["error"]
    assert not (tmp_path / "azure_devops_work_items_contoso.json").exists()


def test_a_changeset_with_no_file_under_an_included_path_is_not_included(tmp_path, monkeypatch):
    include(monkeypatch)
    fake = scoped(FakeADO(), {501: [change("$/ProjectA/Production2/app.cs"), change("$/ProjectB/Production/a.cs")],
                              502: [change("$/projecta/PRODUCTION/hotfix.cs")]})
    code, evidence, _, _, _ = run(tmp_path, fake)
    assert code == 0
    assert evidence["results"]["excluded"] == [{"kind": "changeset", "name": None, "pattern": None,
                                                "reason": "not_included", "id": 501, "work_items": [101]}]
    left_out = work_item(evidence, 101)
    assert (left_out["changed_before_approval"], left_out["first_linked_change"]) == (None, None)
    assert work_item(evidence, 102)["changed_before_approval"] is True
    s = evidence["summary"]
    assert (s["in_scope_changesets"], s["not_included_changesets"], s["not_readable_changesets"]) == (1, 1, 0)
    assert s["change_items_changed_before_approval"] == [102] and s["change_items_linked_changes_checked"] == 1
    assert s["finished_change_items_without_linked_change"] == [103]
    # Nothing was refused, so the paths aren't read again.
    assert evidence["results"]["changeset_inclusion_recheck"] is None and s["changeset_inclusions_rechecked"] is False


def outside(count, start=0):
    return [change(f"$/ProjectB/Main/f{n}.cs") for n in range(start, start + count)]


def change_list(fake, cid, found, per_page=None):
    """Serves a changeset's /changes by $skip and $top, at most per_page a page when the server caps it."""
    def page(params, body):
        skip, top = int(params["$skip"]), min(int(params["$top"]), per_page or int(params["$top"]))
        return Resp(body={"count": len(found[skip:skip + top]), "value": found[skip:skip + top]})
    fake.routes[("GET", f"/contoso/_apis/tfvc/changesets/{cid}/changes")] = page


def test_a_long_change_list_is_paged_until_an_included_path_or_its_end(tmp_path, monkeypatch):
    include(monkeypatch)
    fake = scoped(FakeADO(), {501: outside(100), 502: outside(100)}, more=(501,))
    change_list(fake, 501, outside(100) + [change(f"{INCLUDED}/late.cs")])
    change_list(fake, 502, outside(103))
    code, evidence, _, fake, _ = run(tmp_path, fake)
    assert code == 0
    assert [c["id"] for c in evidence["results"]["changesets"]] == [501]
    assert [(e["id"], e["reason"]) for e in evidence["results"]["excluded"]] == [(502, "not_included")]
    # Paging starts from the first change, and ends only on an empty page.
    skips = [(path.split("/")[-2], params["$skip"]) for _, path, params, _ in fake.calls if path.endswith("/changes")]
    assert skips == [("501", 0), ("501", 100), ("502", 0), ("502", 100), ("502", 103)]


def test_paging_reads_from_the_start_when_the_change_list_comes_in_another_order(tmp_path, monkeypatch):
    include(monkeypatch)
    fake = scoped(FakeADO(), {501: outside(100), 502: [change(f"{INCLUDED}/a.cs")]}, more=(501,))
    # The included file is 51st in /changes but wasn't among the 100 the changeset read listed.
    change_list(fake, 501, outside(50, 100) + [change(f"{INCLUDED}/x.cs")] + outside(49, 150) + outside(100))
    code, evidence, _, _, _ = run(tmp_path, fake)
    assert code == 0 and evidence["results"]["excluded"] == []
    assert {c["id"] for c in evidence["results"]["changesets"]} == {501, 502}


def test_paging_goes_past_a_short_page(tmp_path, monkeypatch):
    include(monkeypatch)
    fake = scoped(FakeADO(), {501: outside(100), 502: [change(f"{INCLUDED}/a.cs")]}, more=(501,))
    # The server answers 50 at a time, and the included file is the 152nd change.
    change_list(fake, 501, outside(151) + [change(f"{INCLUDED}/deep.cs")], per_page=50)
    code, evidence, _, _, _ = run(tmp_path, fake)
    assert code == 0 and evidence["results"]["excluded"] == []
    assert {c["id"] for c in evidence["results"]["changesets"]} == {501, 502}


@pytest.mark.parametrize("read, pages", [
    ({}, []),  # no changes key, and an empty change list
    ({"changes": []}, {"count": 0}),  # an empty list, and a page without value
    ({"changes": outside(100), "hasMoreChanges": True}, {"count": 0}),  # truncated, then a page without value
    ({"changes": [{"changeType": "edit"}]}, [{"changeType": "edit"}]),  # changes that name no path
])
def test_change_data_without_every_path_keeps_the_changeset_in_scope(tmp_path, monkeypatch, read, pages):
    include(monkeypatch)
    fake = scoped(FakeADO(), {501: [change(f"{INCLUDED}/a.cs")],
                              502: Resp(body={**CHANGESETS[502], **read})})
    fake.routes[("GET", "/contoso/_apis/tfvc/changesets/502/changes")] = Resp(
        body=pages if isinstance(pages, dict) else {"count": len(pages), "value": pages})
    code, evidence, _, fake, _ = run(tmp_path, fake)
    assert code == 0 and evidence["results"]["excluded"] == []
    assert {c["id"] for c in evidence["results"]["changesets"]} == {501, 502}
    assert any(path.endswith("/changesets/502/changes") for _, path, _, _ in fake.calls)


def test_a_change_list_that_cant_be_read_to_its_end_counts_as_in_scope(tmp_path, monkeypatch):
    include(monkeypatch)
    fake = scoped(FakeADO(), {501: outside(100), 502: [change(f"{INCLUDED}/a.cs")]})
    # $skip ignored: the same page every time, so the rest can't be reached.
    fake.routes[("GET", "/contoso/_apis/tfvc/changesets/501/changes")] = Resp(body={"value": outside(100, 100)})
    code, evidence, _, _, _ = run(tmp_path, fake)
    assert code == 0 and evidence["results"]["excluded"] == []
    assert {c["id"] for c in evidence["results"]["changesets"]} == {501, 502}


@pytest.mark.parametrize("failure", ["missing", "empty", "latest_refused", "latest_forbidden"])
def test_an_included_path_that_cant_be_read_fails_closed(tmp_path, monkeypatch, failure):
    include(monkeypatch, f"path:{INCLUDED}", "path:$/ProjectA/Docs")
    fake = scoped(FakeADO(), {}, latest={} if failure == "missing" else {**LATEST, "$/projecta/docs": 901})
    if failure == "empty":
        fake.routes[("GET", "/contoso/_apis/tfvc/changesets")] = Resp(body={"count": 0, "value": []})
    elif failure == "latest_refused":
        fake.routes[("GET", "/contoso/_apis/tfvc/changesets/900")] = err(500, TF14098.format(900))
    elif failure == "latest_forbidden":
        fake.routes[("GET", "/contoso/_apis/tfvc/changesets/900")] = err(403, "Forbidden")
    code, status, fake = run_without_evidence(tmp_path, fake)
    assert code == 1 and status["code"] == "not_authorized" and INCLUDED in status["error"]
    assert not (tmp_path / "azure_devops_work_items_contoso.json").exists()
    assert not any(path.endswith("/_apis/projects") or "/wit/" in path for _, path, _, _ in fake.calls)


def test_an_included_path_read_timeout_fails_closed_with_its_own_code(tmp_path, monkeypatch):
    import requests

    include(monkeypatch)
    fake = scoped(FakeADO(), {})

    def timeout(params, body):
        raise requests.ReadTimeout("read timed out")
    fake.routes[("GET", "/contoso/_apis/tfvc/changesets")] = timeout
    code, status, _ = run_without_evidence(tmp_path, fake)
    assert code == 1 and status["code"] == "target_unreachable"
    assert not (tmp_path / "azure_devops_work_items_contoso.json").exists()


@pytest.mark.parametrize("failure", ["timeout", "server_error", "change_list"])
def test_with_inclusions_other_errors_still_fail(tmp_path, monkeypatch, failure):
    import requests

    include(monkeypatch)
    fake = scoped(FakeADO(), {501: [change(f"{INCLUDED}/a.cs")], 502: outside(100)})

    def timeout(params, body):
        raise requests.ReadTimeout("read timed out")
    if failure == "timeout":
        fake.routes[("GET", "/contoso/_apis/tfvc/changesets/502")] = timeout
    elif failure == "server_error":
        fake.routes[("GET", "/contoso/_apis/tfvc/changesets/502")] = err(500, "VS402371: an internal error occurred")
    else:
        fake.routes[("GET", "/contoso/_apis/tfvc/changesets/502/changes")] = err(500, "an internal error occurred")
    code, evidence, status, _, _ = run(tmp_path, fake)
    assert code == 1 and evidence["metadata"]["partial_failure"] is True
    assert status["code"] == ("target_unreachable" if failure == "timeout" else "internal_error")
    assert evidence["results"]["excluded"] == []
    if failure == "change_list":  # a change list that couldn't be read leaves the changeset in scope
        assert {c["id"] for c in evidence["results"]["changesets"]} == {501, 502}
    else:
        assert work_item(evidence, 102)["changed_before_approval"] is None
        assert evidence["summary"]["change_items_changed_before_approval"] is None
        assert evidence["summary"]["in_scope_changesets"] is None


def test_without_inclusions_the_evidence_only_gains_the_new_keys(tmp_path):
    code, evidence, _, fake, _ = run(tmp_path)
    assert code == 0
    results, s = evidence["results"], evidence["summary"]
    assert (results["changeset_inclusion_checks"], results["excluded"]) == ([], [])
    assert results["changeset_inclusion_recheck"] is None and s["changeset_inclusions_rechecked"] is None
    assert results["selection"]["changeset_inclusions"] == [] and s["changeset_inclusion_patterns"] == []
    assert (s["in_scope_changesets"], s["not_included_changesets"], s["not_readable_changesets"]) == (2, None, None)
    assert s["change_items_with_unreadable_changesets"] is None
    assert {i["unreadable_linked_changesets"] for i in results["work_items"]} == {None}
    tfvc = [(path, params) for _, path, params, _ in fake.calls if "/tfvc/" in path]
    assert tfvc == [("/contoso/_apis/tfvc/changesets/501", {"api-version": "7.1"}),
                    ("/contoso/_apis/tfvc/changesets/502", {"api-version": "7.1"})]


def test_one_path_listed_twice_is_read_once(tmp_path, monkeypatch):
    include(monkeypatch, f"path:{INCLUDED}", f"path:{INCLUDED}/")
    fake = scoped(FakeADO(), {501: [change(f"{INCLUDED}/a.cs")], 502: [change("$/ProjectA/Docs/b.md")]})
    code, evidence, _, fake, _ = run(tmp_path, fake)
    assert code == 0
    assert [(c["pattern"], c["path"]) for c in evidence["results"]["changeset_inclusion_checks"]] == [
        (f"path:{INCLUDED}", INCLUDED), (f"path:{INCLUDED}/", INCLUDED)]
    assert sum(1 for _, path, _, _ in fake.calls if path == "/contoso/_apis/tfvc/changesets") == 1
    assert [(e["id"], e["reason"]) for e in evidence["results"]["excluded"]] == [(502, "not_included")]


@pytest.mark.parametrize("pattern", ["$/ProjectA/Production", "path:ProjectA/Production", "repo:$/ProjectA",
                                     "path:", "path:$/ProjectA/*", "path:$/Project?/Production"])
def test_a_pattern_that_cant_name_a_tfvc_path_is_bad_config(tmp_path, monkeypatch, pattern):
    monkeypatch.setenv(mod.INCLUSIONS_ENV, pattern)
    code, _, status, fake, _ = run(tmp_path)
    assert code == 1 and status["code"] == "bad_config" and mod.INCLUSIONS_ENV in status["error"]
    assert not any("/tfvc/" in path or path.endswith("/_apis/projects") for _, path, _, _ in fake.calls)


@pytest.mark.parametrize("pattern, path, included", [
    ("path:$/ProjectA/Production", "$/ProjectA/Production", True),
    ("path:$/ProjectA/Production", "$/ProjectA/Production/src/app.cs", True),
    ("path:$/ProjectA/Production/", "$/projecta/PRODUCTION/app.cs", True),
    ("path:$/ProjectA/Production", "$/ProjectA/Production2/app.cs", False),
    ("path:$/ProjectA/Production", "$/ProjectA", False),
    ("path:$/ProjectA", "$/ProjectAB/app.cs", False),
    ("path:$/A/[Legacy]", "$/A/[Legacy]/app.cs", True),
    ("path:$/A/[Legacy]", "$/A/L/app.cs", False),
    ("path:$/", "$/Anything/at/all.cs", True),
])
def test_an_inclusion_takes_in_its_path_and_everything_under_it(pattern, path, included):
    assert mod.ChangesetScope([pattern]).includes(path) is included


def test_a_rename_counts_its_source_path():
    renamed = [change("$/ProjectB/Archive/app.cs", source=f"{INCLUDED}/app.cs")]
    assert mod.changed_paths(renamed) == ["$/ProjectB/Archive/app.cs", f"{INCLUDED}/app.cs"]
    assert any(mod.ChangesetScope([f"path:{INCLUDED}"]).includes(p) for p in mod.changed_paths(renamed))


SECURITY_SPRINT = {
    # Security work in an iteration and its sprint, without a tag; 302 has a space in its path.
    301: item(301, "Task", "Doing", **{"System.IterationPath": "Web\\Security and Compliance\\SC Sprint 9"}),
    302: item(302, "Bug", "New", **{"System.IterationPath": "web\\security and compliance",
                                    "Microsoft.VSTS.Common.Priority": 2}),
    # A sibling iteration whose name starts the same isn't under the path.
    303: item(303, "Task", "Doing", **{"System.IterationPath": "Web\\Security and Compliance Archive"}),
}


def test_an_iteration_path_selects_its_items_and_the_sprints_under_it(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.SECURITY_ITERATIONS_ENV, "Web/Security and Compliance, Other\\Sec")
    fake = with_items(FakeADO(), SECURITY_SPRINT)
    _, evidence, _, fake, _ = run(tmp_path, fake)
    wiql = next(body["query"] for _, path, _, body in fake.calls if path.endswith("/wiql"))
    assert "[System.IterationPath] UNDER 'Web\\Security and Compliance'" in wiql and "Other" not in wiql
    assert work_item(evidence, 301)["selected_by"] == ["iteration"] and work_item(evidence, 301)["security"] is True
    assert work_item(evidence, 302)["security"] is True and work_item(evidence, 303)["security"] is False
    s = evidence["summary"]
    assert s["security_iteration_paths"] == ["Web\\Security and Compliance", "Other\\Sec"]
    assert s["security_paths_unmatched"] == ["Other\\Sec"]
    # The tagged items count too: 201, 202 and 203 by tag, 301 and 302 by iteration.
    assert s["security_items"] == 5 and s["security_items_open"] == 4
    assert s["security_items_open_unassigned"] == [201, 301, 302] and s["security_items_overdue"] == [201]
    assert s["tagged_items_open"] == 2
    assert evidence["results"]["selection"]["security_iteration_paths"] == s["security_iteration_paths"]


def test_an_area_path_selects_items_of_any_type(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.SECURITY_AREAS_ENV, "Web")
    _, evidence, _, fake, _ = run(tmp_path)
    wiql = next(body["query"] for _, path, _, body in fake.calls if path.endswith("/wiql"))
    assert "[System.AreaPath] UNDER 'Web'" in wiql
    assert evidence["summary"]["security_items"] == 6 and evidence["summary"]["security_paths_unmatched"] == []
    assert work_item(evidence, 101)["selected_by"] == ["type", "area"]


def test_paths_alone_select_work_items(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.TYPES_ENV, "none")
    monkeypatch.setenv(mod.TAGS_ENV, "none")
    monkeypatch.setenv(mod.SECURITY_ITERATIONS_ENV, "Web\\Security and Compliance")
    code, evidence, _, fake, _ = run(tmp_path, with_items(FakeADO(), SECURITY_SPRINT))
    wiql = next(body["query"] for _, path, _, body in fake.calls if path.endswith("/wiql"))
    assert code == 0 and "WorkItemType" not in wiql and "Tags" not in wiql and "IterationPath] UNDER" in wiql


def test_a_path_the_project_doesnt_have_is_left_out_and_listed_unmatched(tmp_path, monkeypatch):
    _, before, _, _, _ = run(tmp_path)
    monkeypatch.setenv(mod.SECURITY_ITERATIONS_ENV, "Web\\Security and Compliance, Web\\No Such Sprint")
    fake = with_items(FakeADO(), SECURITY_SPRINT)
    listed = fake.routes[("POST", f"/contoso/{P}/_apis/wit/wiql")]
    # As ADO does, a query naming a path the project doesn't have fails.
    fake.routes[("POST", f"/contoso/{P}/_apis/wit/wiql")] = lambda params, body: err(
        400, "TF51011: The specified iteration path does not exist.") if "No Such Sprint" in body["query"] else listed
    code, evidence, _, fake, _ = run(tmp_path, fake)
    wiql = next(body["query"] for _, path, _, body in fake.calls if path.endswith("/wiql"))
    assert code == 0 and "UNDER 'Web\\Security and Compliance'" in wiql and "No Such Sprint" not in wiql
    assert any(path.endswith("/classificationnodes/Iterations/No%20Such%20Sprint") for _, path, _, _ in fake.calls)
    s = evidence["summary"]
    assert s["security_paths_unmatched"] == ["Web\\No Such Sprint"] and evidence["metadata"]["api_failures"] == []
    assert [s[k] for k in CHANGE_FIGURES] == [before["summary"][k] for k in CHANGE_FIGURES] == [3, 50, [103], [103]]
    # Security work from the good path (301, 302) and the tags (201, 202, 203) only.
    assert s["security_items"] == 5 and s["security_items_open_unassigned"] == [201, 301, 302]


def test_a_path_check_that_fails_keeps_the_path_in_the_query(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.SECURITY_AREAS_ENV, "Web\\Ops")
    fake = FakeADO()
    fake.routes[("GET", f"/contoso/{P}/_apis/wit/classificationnodes/Areas/Ops")] = err(500, "boom")
    _, evidence, _, fake, _ = run(tmp_path, fake)
    wiql = next(body["query"] for _, path, _, body in fake.calls if path.endswith("/wiql"))
    assert "[System.AreaPath] UNDER 'Web\\Ops'" in wiql
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["wit.classificationnodes(Web\\Ops)"]


def test_a_security_type_makes_its_items_security_work(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.SECURITY_TYPES_ENV, "bug")
    monkeypatch.setenv(mod.TAGS_ENV, "none")
    _, evidence, _, fake, _ = run(tmp_path)
    wiql = next(body["query"] for _, path, _, body in fake.calls if path.endswith("/wiql"))
    assert "[System.WorkItemType] IN ('Change Request') OR [System.WorkItemType] IN ('Bug')" in wiql
    s = evidence["summary"]
    assert s["security_types"] == ["bug"] and s["security_types_missing"] == []
    assert s["security_items"] == 2 and s["tagged_items_open"] == 0 and s["change_items"] == 3
    assert work_item(evidence, 201)["selected_by"] == ["security_type"] and work_item(evidence, 201)["security"]
    assert not work_item(evidence, 101)["security"]


CHANGE_FIGURES = ("change_items", "finished_change_items_approved_percentage",
                  "finished_change_items_without_approval", "finished_change_items_without_linked_change")


def test_a_security_type_outside_the_change_types_enters_no_change_figure(tmp_path, monkeypatch):
    _, before, _, _, _ = run(tmp_path)
    monkeypatch.setenv(mod.SECURITY_TYPES_ENV, "Bug")
    _, after, _, _, _ = run(tmp_path)
    assert [after["summary"][k] for k in CHANGE_FIGURES] == [3, 50, [103], [103]]
    assert [before["summary"][k] for k in CHANGE_FIGURES] == [3, 50, [103], [103]]
    assert work_item(after, 203)["selected_by"] == ["tag", "security_type"]
    assert not work_item(after, 203)["approval_required"]


def test_a_type_named_in_both_settings_is_change_and_security_work(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.TYPES_ENV, "Change Request,Bug")
    monkeypatch.setenv(mod.SECURITY_TYPES_ENV, "Bug")
    _, evidence, _, _, _ = run(tmp_path)
    assert work_item(evidence, 203)["selected_by"] == ["type", "tag", "security_type"]
    assert evidence["summary"]["change_items"] == 5


def test_a_security_type_no_project_defines_is_listed_not_bad_config(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.TYPES_ENV, "none")
    monkeypatch.setenv(mod.TAGS_ENV, "none")
    monkeypatch.setenv(mod.SECURITY_TYPES_ENV, "Vulnerability, Bug")
    code, evidence, _, fake, _ = run(tmp_path)
    wiql = next(body["query"] for _, path, _, body in fake.calls if path.endswith("/wiql"))
    assert code == 0 and "[System.WorkItemType] IN ('Bug')" in wiql and "Vulnerability" not in wiql
    assert evidence["summary"]["security_types_missing"] == ["Vulnerability"]
    assert evidence["summary"]["change_items"] == 0 and evidence["summary"]["security_items"] == 2


def test_selection_defaults_are_not_shared():
    one, two = (mod.Selection([], [], [], mod.approval_pattern(), [], False) for _ in range(2))
    assert one.sla_days is not two.sla_days and one.security_paths is not two.security_paths


def test_age_based_sla_by_priority(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.SLA_DAYS_ENV, "1=10, 3=30")
    _, evidence, _, _, _ = run(tmp_path)
    s = evidence["summary"]
    assert (s["security_sla_field"], s["security_sla_days"]) == ("priority", {"1": 10, "3": 30})
    # 201: priority 3, open 40 days. 202: no priority. 203: priority 1, closed 15 days after it was created.
    assert s["security_items_open_past_sla"] == [201] and s["security_items_open_without_sla"] == 1
    assert s["security_items_finished_past_sla"] == [203]
    assert (work_item(evidence, 201)["age_days"], work_item(evidence, 201)["sla_days"]) == (40, 30)
    assert work_item(evidence, 203)["age_days"] == 15 and work_item(evidence, 203)["past_sla"] is True
    # A change item outside the security work gets no SLA.
    assert work_item(evidence, 101)["sla_days"] is None and work_item(evidence, 101)["past_sla"] is None


def test_a_removed_security_item_is_not_finished_past_its_sla(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.SLA_DAYS_ENV, "1=10, 3=30")
    removed = item(204, "Bug", "Removed", tags="Security", **{"Microsoft.VSTS.Common.Priority": 1})
    _, evidence, _, _, _ = run(tmp_path, with_items(FakeADO(), {204: removed}, {204: [update(1, "New", "Removed", ago(days=5))]}))
    s = evidence["summary"]
    # 204 is a Removed bug aged past its SLA: cancelled, not finished.
    assert work_item(evidence, 204)["past_sla"] is True and s["security_items_finished_past_sla"] == [203]


def test_age_based_sla_by_severity_matches_the_leading_number_or_the_whole_value(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.SLA_FIELD_ENV, "Severity")
    monkeypatch.setenv(mod.SLA_DAYS_ENV, "2=60")
    _, evidence, _, _, _ = run(tmp_path)
    assert work_item(evidence, 201)["sla_days"] == 60 and evidence["summary"]["security_items_open_past_sla"] == []
    assert mod.sla_for("High", {"high": 5}) == 5 and mod.sla_for("2 - High", {"2": 9}) == 9
    assert mod.sla_for("4 - Low", {"2": 9}) is None and mod.sla_for(None, {"2": 9}) is None


def test_without_sla_days_the_sla_fields_read_null(tmp_path):
    _, evidence, _, _, _ = run(tmp_path)
    s = evidence["summary"]
    assert s["security_sla_field"] is s["security_sla_days"] is s["security_items_open_past_sla"] is None
    assert s["security_items_finished_past_sla"] is s["security_items_open_without_sla"] is None
    assert s["security_stale_days"] is s["security_items_open_stale"] is None


@pytest.mark.parametrize("days, stale", [("35", [202]), ("25", [201, 202])])
def test_stale_items_go_without_a_state_change_and_never_moved_counts_from_creation(tmp_path, monkeypatch, days,
                                                                                     stale):
    monkeypatch.setenv(mod.STALE_DAYS_ENV, days)
    _, evidence, _, _, _ = run(tmp_path)
    # 201 last moved 30 days ago; 202 never moved and was created 40 days ago.
    assert evidence["summary"]["security_items_open_stale"] == stale
    assert work_item(evidence, 202)["days_since_state_change"] == 40
    assert work_item(evidence, 201)["days_since_state_change"] == 30


def test_an_unread_history_leaves_stale_unknown(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.STALE_DAYS_ENV, "10")
    fake = FakeADO()
    fake.routes[("GET", f"/contoso/{P}/_apis/wit/workItems/201/updates")] = err(500, "boom")
    _, evidence, _, _, _ = run(tmp_path, fake)
    assert work_item(evidence, 201)["last_state_change"] is None
    assert evidence["summary"]["security_items_open_stale"] is None


@pytest.mark.parametrize("settings", [
    {mod.SLA_DAYS_ENV: "1:30"}, {mod.SLA_DAYS_ENV: "1=0"}, {mod.SLA_DAYS_ENV: "=30"},
    {mod.SLA_FIELD_ENV: "risk", mod.SLA_DAYS_ENV: "1=30"}, {mod.STALE_DAYS_ENV: "0"}, {mod.STALE_DAYS_ENV: "soon"},
    {mod.EMERGENCY_DAYS_ENV: "0"}, {mod.EMERGENCY_DAYS_ENV: "2.5"},
    {mod.SECURITY_ITERATIONS_ENV: "Web\\\\Security"},
])
def test_bad_security_settings_fail_with_bad_config(tmp_path, monkeypatch, settings):
    for name, value in settings.items():
        monkeypatch.setenv(name, value)
    code, _, status, _, _ = run(tmp_path)
    assert code == 1 and status["code"] == "bad_config"


def test_open_change_items_without_an_owner_or_past_their_date_are_listed(tmp_path):
    _, evidence, _, _, _ = run(tmp_path)
    s = evidence["summary"]
    assert (s["change_items_open"], s["change_items_open_unassigned"], s["change_items_overdue"]) == (1, [], [])
    fake = with_items(FakeADO(), {
        104: item(104, "Change Request", "Active", **{"Microsoft.VSTS.Scheduling.DueDate": ago(days=2)}),
        105: item(105, "Change Request", "Closed", **{"Microsoft.VSTS.Scheduling.DueDate": ago(days=9)})})
    _, evidence, _, _, _ = run(tmp_path, fake)
    s = evidence["summary"]
    # A finished item past its date isn't overdue, and the security lists keep to security items.
    assert (s["change_items_open"], s["change_items_open_unassigned"], s["change_items_overdue"]) == (2, [104], [104])
    assert s["tagged_items_open_unassigned"] == [201]


def test_an_open_overdue_unassigned_security_type_item_stays_out_of_the_change_lists(tmp_path, monkeypatch):
    # 201 is an open Bug, unassigned and past its due date.
    monkeypatch.setenv(mod.SECURITY_TYPES_ENV, "Bug")
    _, evidence, _, _, _ = run(tmp_path)
    s = evidence["summary"]
    assert (s["change_items_open"], s["change_items_open_unassigned"], s["change_items_overdue"]) == (1, [], [])
    assert s["security_items_open_unassigned"] == [201] and s["security_items_overdue"] == [201]
    # Named in work_item_types as well, the Bug is a change item by choice.
    monkeypatch.setenv(mod.TYPES_ENV, "Change Request,Bug")
    _, evidence, _, _, _ = run(tmp_path)
    s = evidence["summary"]
    assert (s["change_items_open"], s["change_items_open_unassigned"], s["change_items_overdue"]) == (2, [201], [201])


def test_change_item_ownership_reads_null_when_items_couldnt_be_listed(tmp_path):
    fake = FakeADO()
    fake.routes[("POST", f"/contoso/{P}/_apis/wit/wiql")] = err(500, "boom")
    _, evidence, _, _, _ = run(tmp_path, fake)
    s = evidence["summary"]
    assert s["change_items_open"] is None and s["change_items_open_unassigned"] is None
    assert s["change_items_overdue"] is None


def emergency_fake():
    """104 approved 3 days after its changeset of 6 days ago; 105 never approved, its changeset 10 days old."""
    fake = with_items(FakeADO(), {
        104: item(104, "Emergency Change", "Closed", relations=[
            artifact("vstfs:///VersionControl/Changeset/503", "Fixed in Changeset")]),
        105: item(105, "Emergency Change", "Active", relations=[
            artifact("vstfs:///VersionControl/Changeset/504", "Fixed in Changeset")])},
        updates={104: [update(1, "Proposed", "Approved", ago(days=3))]})
    fake.routes[("GET", f"/contoso/{P}/_apis/wit/workitemtypes")] = Resp(body={
        "value": TYPES + [{"name": "Emergency Change", "states": TYPES[0]["states"]}]})
    for cid, days in ((503, 6), (504, 10)):
        fake.routes[("GET", f"/contoso/_apis/tfvc/changesets/{cid}")] = Resp(body={
            "changesetId": cid, "author": who("dave@example.com"), "checkedInBy": who("dave@example.com"),
            "createdDate": ago(days=days)})
    return fake


@pytest.mark.parametrize("days, late", [(None, None), ("2", [104, 105]), ("5", [105]), ("20", [])])
def test_emergency_items_approved_late_or_unapproved_past_the_window_are_listed(tmp_path, monkeypatch, days, late):
    monkeypatch.setenv(mod.TYPES_ENV, "Change Request, Emergency Change")
    monkeypatch.setenv(mod.EMERGENCY_TYPES_ENV, "Emergency Change")
    if days:
        monkeypatch.setenv(mod.EMERGENCY_DAYS_ENV, days)
    code, evidence, _, _, _ = run(tmp_path, emergency_fake())
    s = evidence["summary"]
    assert code == 0 and s["emergency_approval_days"] == (int(days) if days else None)
    assert evidence["results"]["selection"]["emergency_approval_days"] == s["emergency_approval_days"]
    assert s["emergency_items_approval_late"] == late
    assert work_item(evidence, 105)["emergency_approval_late"] is (None if late is None else 105 in late)
    # Other types are never judged.
    assert work_item(evidence, 101)["emergency_approval_late"] is None
    assert s["emergency_items_approved_after_change"] == [104]


def test_emergency_lateness_is_unknown_when_a_linked_change_isnt_read(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.TYPES_ENV, "Change Request, Emergency Change")
    monkeypatch.setenv(mod.EMERGENCY_TYPES_ENV, "Emergency Change")
    monkeypatch.setenv(mod.EMERGENCY_DAYS_ENV, "5")
    fake = emergency_fake()
    fake.routes[("GET", "/contoso/_apis/tfvc/changesets/504")] = Resp(body={
        "changesetId": 504, "author": who("dave@example.com"), "checkedInBy": who("dave@example.com")})
    _, evidence, _, _, _ = run(tmp_path, fake)
    assert work_item(evidence, 105)["emergency_approval_late"] is None
    assert evidence["summary"]["emergency_items_approval_late"] is None


def test_emergency_lateness_is_unknown_when_a_linked_change_has_no_date(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.TYPES_ENV, "Change Request, Emergency Change")
    monkeypatch.setenv(mod.EMERGENCY_TYPES_ENV, "Emergency Change")
    monkeypatch.setenv(mod.EMERGENCY_DAYS_ENV, "5")
    fake = emergency_fake()
    # 104 also links 505, read without a date, which may be older than 503 and start the window earlier.
    fake.routes[("GET", "/contoso/_apis/tfvc/changesets/505")] = Resp(body={
        "changesetId": 505, "author": who("dave@example.com"), "checkedInBy": who("dave@example.com")})
    raw = fake.routes[("POST", f"/contoso/{P}/_apis/wit/workitemsbatch")]
    undated = artifact("vstfs:///VersionControl/Changeset/505", "Fixed in Changeset")
    fake.routes[("POST", f"/contoso/{P}/_apis/wit/workitemsbatch")] = lambda params, body: Resp(body={"value": [
        {**w, "relations": w["relations"] + [undated]} if w["id"] == 104 else w
        for w in raw(params, body).json()["value"]]})
    _, evidence, _, _, _ = run(tmp_path, fake)
    assert work_item(evidence, 104)["links"]["changesets"] == [503, 505]
    assert work_item(evidence, 104)["first_linked_change"] is not None
    assert work_item(evidence, 104)["emergency_approval_late"] is None
    assert work_item(evidence, 105)["emergency_approval_late"] is True
    assert evidence["summary"]["emergency_items_approval_late"] is None


def test_without_emergency_types_the_window_lists_nothing(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.EMERGENCY_DAYS_ENV, "5")
    _, evidence, _, _, _ = run(tmp_path)
    s = evidence["summary"]
    assert s["emergency_types"] == [] and s["emergency_approval_days"] == 5
    assert s["emergency_items_approval_late"] == []


# --------------------------------------------------------------------------- #
# code_review_states: items with an in-scope changeset went through a review state, and whoever moved them forward out
# of it (the reviewer) didn't make or check in one of those changesets.
# --------------------------------------------------------------------------- #

REVIEW_FIELDS = ("code_review_items", "code_review_items_not_reviewed", "code_review_items_in_review",
                 "code_review_items_moved_out", "code_review_items_reviewed_by_change_author",
                 "code_review_items_reviewer_unknown", "code_review_items_moved_by_service_account",
                 "code_review_history_collected")


def review_fake(extra=True):
    """101 reviewed by bob, not its changeset's author; 102 sent back out of review by carol, who made 502; 104 and
    the security bug 106 never reviewed; 105 moved into review by dave, who made 504, back by erin, and in again now.
    Code Review comes last among the InProgress states, so a move from it to Active is a move back."""
    fake = FakeADO()
    reviewing = [{**t, "states": t["states"] + states(("Code Review", "InProgress"))} if t["name"] == "Change Request"
                 else t for t in TYPES]
    fake.routes[("GET", f"/contoso/{P}/_apis/wit/workitemtypes")] = Resp(body={"value": reviewing})
    moves = {
        101: UPDATES[101][:2] + [update(3, "Approved", "Code Review", ago(days=9), by="erin@example.com"),
                                 update(4, "Code Review", "Closed", ago(days=3))],
        102: UPDATES[102] + [update(2, "Active", "Code Review", ago(days=11), by="erin@example.com"),
                             update(3, "Code Review", "Active", ago(days=10), by="carol@example.com")],
    }
    for wid, found in moves.items():
        fake.routes[("GET", f"/contoso/{P}/_apis/wit/workItems/{wid}/updates")] = Resp(body={"value": found})
    if not extra:
        return fake

    def linked(wid, kind, state, cid, **fields):
        return item(wid, kind, state, relations=[
            artifact(f"vstfs:///VersionControl/Changeset/{cid}", "Fixed in Changeset")], **fields)

    with_items(fake, {104: linked(104, "Change Request", "Active", 503),
                      105: linked(105, "Change Request", "Code Review", 504),
                      106: linked(106, "Bug", "Closed", 505, **{"System.Tags": "Security"})}, updates={
        104: [update(1, "Proposed", "Active", ago(days=8))],
        105: [update(1, "Active", "Code Review", ago(days=7), by="dave@example.com"),
              update(2, "Code Review", "Active", ago(days=6), by="erin@example.com"),
              update(3, "Active", "Code Review", ago(days=5), by="dave@example.com")],
        106: [update(1, "New", "Closed", ago(days=8))]})
    for cid, by in ((503, "frank@example.com"), (504, "dave@example.com"), (505, "frank@example.com")):
        fake.routes[("GET", f"/contoso/_apis/tfvc/changesets/{cid}")] = Resp(body={
            "changesetId": cid, "author": who(by), "checkedInBy": who(by), "createdDate": ago(days=4)})
    return fake


def test_by_default_code_review_judges_nothing(tmp_path):
    code, evidence, _, _, _ = run(tmp_path, review_fake())
    s, selection = evidence["summary"], evidence["results"]["selection"]
    assert code == 0 and (s["code_review_states"], s["code_review_types"]) == ([], [])
    assert (selection["code_review_states"], selection["code_review_types"]) == ([], [])
    assert [s[f] for f in REVIEW_FIELDS] == [None] * 8
    assert not any("code_review" in i for i in evidence["results"]["work_items"])
    assert not any("by_service_account" in h for i in evidence["results"]["work_items"] for h in i["state_history"])


@pytest.mark.parametrize("types, judged", [
    (None, [5, [102, 104, 106], 1, 1, [], [], [], True]),
    ("change request", [4, [102, 104], 1, 1, [], [], [], True]),
    ("Bug, Task", [1, [106], 0, 0, [], [], [], True]),
])
def test_the_reviewer_is_whoever_moves_an_item_forward_out_of_review(tmp_path, monkeypatch, types, judged):
    monkeypatch.setenv(mod.REVIEW_STATES_ENV, "code review, Peer Review")
    if types:
        monkeypatch.setenv(mod.REVIEW_TYPES_ENV, types)
    code, evidence, _, _, _ = run(tmp_path, review_fake())
    s = evidence["summary"]
    assert code == 0 and s["code_review_states"] == ["code review", "Peer Review"]
    assert s["code_review_types"] == evidence["results"]["selection"]["code_review_types"] == \
        ([t.strip() for t in types.split(",")] if types else [])
    assert [s[f] for f in REVIEW_FIELDS] == judged
    if types == "Bug, Task":
        assert work_item(evidence, 101)["code_review"] is None
        return
    reviewed = work_item(evidence, 101)["code_review"]
    assert reviewed == {"changesets_read": True, "linked_authors_read": True, "entered": True, "in_review": False,
                        "moved_forward": True, "reviewed_by_change_author": False, "reviewer_unknown": False,
                        "moved_by_service_account": False,
                        "exits": [{"from": "Code Review", "to": "Closed", "at": reviewed["exits"][0]["at"],
                                   "by": {"display_name": "Bob", "login": "bob@example.com"}, "forward": True,
                                   "by_change_author": False, "by_service_account": False}]}
    # Sent back by the author of its changeset: a move back is no one's review, so it is listed as not reviewed.
    sent_back = work_item(evidence, 102)["code_review"]
    assert [(m["forward"], m["by_change_author"]) for m in sent_back["exits"]] == [(False, True)]
    assert (sent_back["moved_forward"], sent_back["reviewed_by_change_author"]) == (False, None)
    # Moved into review by its author, sent back, and now in review again: neither is a failure.
    in_review = work_item(evidence, 105)["code_review"]
    assert (in_review["in_review"], in_review["moved_forward"], in_review["reviewer_unknown"]) == (True, False, False)
    assert work_item(evidence, 104)["code_review"]["entered"] is False
    assert work_item(evidence, 104)["code_review"]["reviewed_by_change_author"] is None
    # No linked changeset (103), or only Git (201): not judged.
    assert work_item(evidence, 103)["code_review"] is None and work_item(evidence, 201)["code_review"] is None


@pytest.mark.parametrize("wid, entered", [(104, None), (105, True)])
def test_unread_history_leaves_the_review_lists_unknown(tmp_path, monkeypatch, wid, entered):
    monkeypatch.setenv(mod.REVIEW_STATES_ENV, "Code Review")
    fake = review_fake()
    fake.routes[("GET", f"/contoso/{P}/_apis/wit/workItems/{wid}/updates")] = err(500, "boom")
    code, evidence, _, _, _ = run(tmp_path, fake)
    review = work_item(evidence, wid)["code_review"]
    assert code == 1 and (review["entered"], review["exits"], review["reviewer_unknown"]) == (entered, None, None)
    assert [evidence["summary"][f] for f in REVIEW_FIELDS] == [5, None, 1, None, None, None, None, False]


def test_an_unread_changeset_leaves_the_review_figures_unknown(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.REVIEW_STATES_ENV, "Code Review")
    fake = review_fake()
    fake.routes[("GET", "/contoso/_apis/tfvc/changesets/502")] = err(500, "boom")
    code, evidence, _, _, _ = run(tmp_path, fake)
    review = work_item(evidence, 102)["code_review"]
    assert code == 1 and review["changesets_read"] is False and review["reviewed_by_change_author"] is None
    assert [evidence["summary"][f] for f in REVIEW_FIELDS] == [None] * 7 + [False]


def test_a_reviewer_without_a_login_is_listed_as_unknown(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.REVIEW_STATES_ENV, "Code Review")
    fake = review_fake()
    system = {"displayName": "Microsoft.TeamFoundation.System", "descriptor": "s2s.c3lzdGVt"}
    anonymous = {**update(4, "Code Review", "Closed", ago(days=3)), "revisedBy": system}
    fake.routes[("GET", f"/contoso/{P}/_apis/wit/workItems/101/updates")] = Resp(body={
        "value": UPDATES[101][:2] + [update(3, "Approved", "Code Review", ago(days=9)), anonymous]})
    _, evidence, _, _, _ = run(tmp_path, fake)
    review = work_item(evidence, 101)["code_review"]
    assert (review["reviewed_by_change_author"], review["reviewer_unknown"]) == (None, True)
    # The author list stays known for every other item.
    assert [evidence["summary"][f] for f in REVIEW_FIELDS] == [5, [102, 104, 106], 1, 1, [], [101], [101], True]



def test_a_move_out_of_review_in_an_unknown_direction_is_not_a_review(tmp_path, monkeypatch):
    # Legacy isn't a state the type defines now, so the move can't be told forward or back.
    monkeypatch.setenv(mod.REVIEW_STATES_ENV, "Code Review")
    fake = review_fake()
    fake.routes[("GET", f"/contoso/{P}/_apis/wit/workItems/101/updates")] = Resp(body={"value": UPDATES[101][:2] + [
        update(3, "Approved", "Code Review", ago(days=9)), update(4, "Code Review", "Legacy", ago(days=3))]})
    _, evidence, _, _, _ = run(tmp_path, fake)
    review = work_item(evidence, 101)["code_review"]
    assert (review["exits"][0]["forward"], review["moved_forward"], review["reviewer_unknown"]) == (None, False, True)
    assert [evidence["summary"][f] for f in REVIEW_FIELDS] == [5, [101, 102, 104, 106], 1, 0, [], [101], [], True]

@pytest.mark.parametrize("revised_by, listed", [
    ({"displayName": "Project Collection Build Service (contoso)", "uniqueName": "Build\\0a1b",
      "descriptor": "svc.MGExYg"}, [101]),
    ({"displayName": "Pipeline", "uniqueName": "pipeline@example.com", "descriptor": "aadsp.cGlwZQ"}, [101]),
    (who("bob@example.com"), []),
    # Without a descriptor, whether it's a service account can't be told.
    ({"displayName": "Bob", "uniqueName": "bob@example.com"}, None),
])
def test_moves_by_service_accounts_are_listed_by_their_descriptor(tmp_path, monkeypatch, revised_by, listed):
    monkeypatch.setenv(mod.REVIEW_STATES_ENV, "Code Review")
    fake = review_fake()
    moved = {**update(4, "Code Review", "Closed", ago(days=3)), "revisedBy": revised_by}
    fake.routes[("GET", f"/contoso/{P}/_apis/wit/workItems/101/updates")] = Resp(body={
        "value": UPDATES[101][:2] + [update(3, "Approved", "Code Review", ago(days=9)), moved]})
    _, evidence, _, _, _ = run(tmp_path, fake)
    s = evidence["summary"]
    assert s["code_review_items_moved_by_service_account"] == listed
    # Evidence only: a service account isn't a changeset author, so the item passes the author check.
    assert (s["code_review_items_reviewed_by_change_author"], s["code_review_items_reviewer_unknown"]) == ([], [])


def test_an_item_whose_changesets_are_out_of_scope_is_not_judged(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.REVIEW_STATES_ENV, "Code Review")
    include(monkeypatch)
    fake = scoped(review_fake(extra=False), {501: [change(f"{INCLUDED}/a.cs")], 502: [change("$/ProjectA/Docs/b.md")]})
    code, evidence, _, _, _ = run(tmp_path, fake)
    assert code == 0 and work_item(evidence, 102)["code_review"] is None
    assert [evidence["summary"][f] for f in REVIEW_FIELDS] == [1, [], 0, 1, [], [], [], True]


def linking_both(fake, reviewer):
    """101 links 502 as well as 501, and reviewer moves it out of review."""
    raw = fake.routes[("POST", f"/contoso/{P}/_apis/wit/workitemsbatch")]
    both = artifact("vstfs:///VersionControl/Changeset/502", "Fixed in Changeset")
    fake.routes[("POST", f"/contoso/{P}/_apis/wit/workitemsbatch")] = lambda params, body: Resp(body={"value": [
        {**w, "relations": w["relations"] + [both]} if w["id"] == 101 else w
        for w in (raw(params, body) if callable(raw) else raw).json()["value"]]})
    fake.routes[("GET", f"/contoso/{P}/_apis/wit/workItems/101/updates")] = Resp(body={"value": UPDATES[101][:2] + [
        update(3, "Approved", "Code Review", ago(days=9)), update(4, "Code Review", "Closed", ago(days=3), by=reviewer)]})
    return fake


def test_a_reviewer_who_made_a_changeset_outside_the_included_paths_is_listed(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.REVIEW_STATES_ENV, "Code Review")
    include(monkeypatch)
    fake = scoped(linking_both(review_fake(extra=False), "carol@example.com"),
                  {501: [change(f"{INCLUDED}/a.cs")], 502: [change("$/ProjectA/Docs/b.md")]})
    code, evidence, _, _, _ = run(tmp_path, fake)
    assert code == 0 and work_item(evidence, 101)["code_review"]["reviewed_by_change_author"] is True
    assert evidence["summary"]["code_review_items_reviewed_by_change_author"] == [101]
    # The changeset outside the included paths keeps its authors, so the evidence shows the match.
    left = evidence["results"]["excluded"]
    assert [(e["id"], e["reason"], e["author"]["login"], e["checked_in_by"]["login"]) for e in left] == [
        (502, "not_included", "carol@example.com", "carol@example.com")]


def test_a_linked_changeset_that_cant_be_read_leaves_the_reviewer_unknown(tmp_path, monkeypatch):
    monkeypatch.setenv(mod.REVIEW_STATES_ENV, "Code Review")
    include(monkeypatch)
    fake = scoped(linking_both(review_fake(extra=False), "bob@example.com"),
                  {501: [change(f"{INCLUDED}/a.cs")], 502: err(403, TF14098.format(502))})
    code, evidence, _, _, _ = run(tmp_path, fake)
    review = work_item(evidence, 101)["code_review"]
    assert code == 0 and review["linked_authors_read"] is False and review["reviewed_by_change_author"] is None
    assert [evidence["summary"][f] for f in REVIEW_FIELDS] == [1, [], 0, 1, [], [101], [], True]
    assert "author" not in evidence["results"]["excluded"][0]


def test_without_code_review_states_left_out_changesets_carry_no_authors(tmp_path, monkeypatch):
    include(monkeypatch)
    fake = scoped(linking_both(review_fake(extra=False), "carol@example.com"),
                  {501: [change(f"{INCLUDED}/a.cs")], 502: [change("$/ProjectA/Docs/b.md")]})
    _, evidence, _, _, _ = run(tmp_path, fake)
    assert [sorted(e) for e in evidence["results"]["excluded"]] == [["id", "kind", "name", "pattern", "reason",
                                                                     "work_items"]]


TASK_RANKS = {"doing": (1, 0), "code review": (1, 1), "peer review": (1, 2), "done": (3, 3)}


def task_review(history, ranks=TASK_RANKS, states=("Code Review", "Peer Review"), types=()):
    dave = mod.person(who("dave@example.com"))
    found = {"type": "Task", "state": "Done", "links": {"changesets": [7]}, "state_history": history}
    mod.code_review(found, {7: {"author": dave, "checked_in_by": dave}}, None, list(states), list(types), ranks=ranks)
    return found["code_review"]


def test_only_a_forward_move_out_of_review_is_a_review():
    dave, erin = mod.person(who("dave@example.com")), mod.person(who("erin@example.com"))
    history = [{"from": "Doing", "to": "Code Review", "at": "1", "by": erin},
               # The author sends it back: no one's review.
               {"from": "Code Review", "to": "Doing", "at": "2", "by": dave},
               {"from": "Doing", "to": "Code Review", "at": "3", "by": dave},
               # A move between two review states isn't a move out of review.
               {"from": "Code Review", "to": "Peer Review", "at": "4", "by": dave},
               {"from": "Peer Review", "to": "Done", "at": "5", "by": erin}]
    review = task_review(history)
    assert [(m["from"], m["forward"], m["by_change_author"]) for m in review["exits"]] == [
        ("Code Review", False, True), ("Peer Review", True, False)]
    assert (review["moved_forward"], review["reviewed_by_change_author"], review["reviewer_unknown"]) == \
        (True, False, False)
    # Any forward move by an author lists the item, whoever else moved it on.
    history[4]["by"] = dave
    assert task_review(history)["reviewed_by_change_author"] is True
    assert task_review(history, types=["Bug"]) is None


@pytest.mark.parametrize("ranks", [{k: v for k, v in TASK_RANKS.items() if k != "done"}, None,
                                   {**TASK_RANKS, "done": (len(mod.CATEGORY_ORDER), 3)}])
def test_a_move_whose_direction_is_unknown_leaves_the_reviewer_unknown(ranks):
    # Done isn't in the type's order (or has no known category), so the move can't be told forward or back.
    erin = mod.person(who("erin@example.com"))
    review = task_review([{"from": "Code Review", "to": "Done", "at": "1", "by": erin}], ranks, ["Code Review"])
    assert review["exits"][0]["forward"] is None
    assert (review["moved_forward"], review["reviewed_by_change_author"], review["reviewer_unknown"]) == \
        (False, None, True)


def test_change_author_is_unknown_only_when_a_login_is_missing():
    dave, erin = mod.person(who("dave@example.com")), mod.person(who("erin@example.com"))
    made = [{"author": dave, "checked_in_by": erin}]
    assert mod.change_author(erin, made) is True and mod.change_author(mod.person(who("x@example.com")), made) is False
    assert mod.change_author({"display_name": "Erin", "login": None}, made) is None
    assert mod.change_author(dave, [{"author": None, "checked_in_by": erin}, {"author": dave, "checked_in_by": None}])
    assert mod.change_author(mod.person(who("x@example.com")), [{"author": None, "checked_in_by": erin}]) is None

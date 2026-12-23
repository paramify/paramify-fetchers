"""azure_service_health_advisories: event projection, open rule, impacted resources, exclusions. Synthetic payloads."""

from __future__ import annotations

import importlib.util
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
AZURE = REPO_ROOT / "fetchers" / "azure"
sys.path.insert(0, str(REPO_ROOT / "fetchers" / "_lib"))
sys.path.insert(0, str(AZURE / "_shared"))

_spec = importlib.util.spec_from_file_location(
    "azure_service_health_advisories_under_test", AZURE / "service_health_advisories" / "fetcher.py")
sh = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sh)
azure_rest = sys.modules["azure_rest"]
azure_common = sys.modules["azure_common"]
ResourceExclusions = sys.modules["resource_exclusions"].ResourceExclusions

NOW = datetime(2026, 11, 1, 12, 0, tzinfo=timezone.utc)
SUB = "/subscriptions/s1"
APP = f"{SUB}/resourceGroups/rg-app/providers/Microsoft.Web/sites/app1"
DB = f"{SUB}/resourceGroups/rg-data/providers/Microsoft.Sql/servers/sql1"


def raw_event(tid="AAAA-111", event_type="HealthAdvisory", status="Active", mitigation="2026-12-01T00:00:00Z",
              updates=(), **props):
    regions = [{"impactedRegion": "East US 2", "status": status, "lastUpdateTime": "2026-10-20T00:00:00Z",
                "updates": list(updates)}]
    base = {
        "eventType": event_type, "eventSource": "ServiceHealth", "status": status, "title": f"Event {tid}",
        "summary": "<p>Plan&nbsp;the <b>migration</b>.</p>", "eventLevel": "Warning", "level": "Warning",
        "priority": 10, "impactStartTime": "2026-10-01T00:00:00Z", "impactMitigationTime": mitigation,
        "lastUpdateTime": "2026-10-20T00:00:00Z", "isEventSensitive": False,
        "impact": [{"impactedService": "App Service", "impactedRegions": regions}],
    }
    return {"id": f"{SUB}/providers/Microsoft.ResourceHealth/events/{tid}", "name": tid, "properties": {**base, **props}}


def update(at, text="<p>Update</p>"):
    return {"updateDateTime": at, "summary": text}


def raw_resource(rid=APP, region="eastus2", rtype="Microsoft.Web/sites", **props):
    return {"properties": {"targetResourceId": rid, "targetResourceType": rtype, "targetRegion": region,
                           "info": [{"key": "detail", "value": "<b>x</b>"}], **props}}


def event(tid="AAAA-111", resources=(APP,), resources_status=sh.READ, details_status=sh.NOT_NEEDED, **kwargs):
    record = sh.event_record(raw_event(tid, **kwargs), NOW)
    listed = [sh.impacted_record(raw_resource(r)) for r in resources]
    return sh.with_reads(record, details_status, resources_status, listed)


# --- projection ---

def test_plain_strips_html_unescapes_and_caps():
    assert sh.plain("<p>Plan&nbsp;the <b>migration</b>.</p>") == "Plan the migration ."
    long = sh.plain("<p>" + "x" * 5000 + "</p>")
    assert long.startswith("x" * sh.MAX_TEXT) and "truncated from 5000" in long
    assert (sh.plain(""), sh.plain(None), sh.plain("<br/>")) == (None, None, None)


def test_query_start_is_month_day_year_without_padding():
    assert sh.query_start(datetime(2026, 8, 3, tzinfo=timezone.utc)) == "8/3/2026"


@pytest.mark.parametrize("event_type, status, mitigation, expected", [
    ("ServiceIssue", "Active", "2026-10-01T00:00:00Z", True),
    ("ServiceIssue", "Resolved", "2026-12-01T00:00:00Z", False),
    ("HealthAdvisory", "Resolved", "2026-12-01T00:00:00Z", True),
    ("HealthAdvisory", "Active", "2026-10-01T00:00:00Z", False),
    ("PlannedMaintenance", "Active", "2026-11-01T13:00:00Z", True),
    ("SecurityAdvisory", "Active", None, True),
    ("SecurityAdvisory", "Resolved", "", False),
    ("RCA", "Resolved", "not a time", False),
])
def test_open_follows_microsofts_active_rule(event_type, status, mitigation, expected):
    assert sh.is_open(event_type, status, mitigation, NOW) is expected


def test_event_projection_reads_the_fields_an_assessor_needs():
    record = sh.event_record(raw_event(
        event_type="HealthAdvisory", eventSubType="Retirement", eventTags=["Action Recommended"],
        recommendedActions={"message": "<p>Migrate</p>", "actions": [{"actionText": "<a>Move to v2</a>"}, {}]},
        updates=[update("2026-10-05T00:00:00Z", "<p>Second</p>"), update("2026-10-02T00:00:00.1234567Z", "First")],
    ), NOW)
    assert {k: record[k] for k in ("tracking_id", "event_type", "event_sub_type", "status", "event_level", "summary",
                                   "published_at", "update_count", "latest_update", "recommended_action_message",
                                   "recommended_actions", "action_recommended", "is_sensitive", "open")} == {
        "tracking_id": "AAAA-111", "event_type": "HealthAdvisory", "event_sub_type": "Retirement",
        "status": "Active", "event_level": "Warning", "summary": "Plan the migration .",
        "published_at": "2026-10-02T00:00:00.1234567Z", "update_count": 2,
        "latest_update": {"at": "2026-10-05T00:00:00Z", "summary": "Second"},
        "recommended_action_message": "Migrate", "recommended_actions": ["Move to v2"], "action_recommended": True,
        "is_sensitive": False, "open": True}
    assert record["impacted_services"] == [{"service": "App Service", "regions": ["East US 2"],
                                            "active_regions": ["East US 2"]}]


def test_an_update_sent_to_several_regions_counts_once():
    raw = raw_event(updates=[update("2026-10-02T00:00:00Z")])
    region = raw["properties"]["impact"][0]["impactedRegions"][0]
    raw["properties"]["impact"][0]["impactedRegions"].append({**region, "impactedRegion": "West US", "status": "Resolved"})
    record = sh.event_record(raw, NOW)
    assert record["update_count"] == 1
    assert record["impacted_services"] == [{"service": "App Service", "regions": ["East US 2", "West US"],
                                            "active_regions": ["East US 2"]}]


def test_no_updates_or_actions_leave_published_and_action_empty():
    record = sh.event_record(raw_event(), NOW)
    assert (record["published_at"], record["latest_update"], record["action_recommended"]) == (None, None, False)
    assert sh.event_record(raw_event(eventTags=["action recommended"]), NOW)["action_recommended"] is True


def test_microsofts_unset_time_reads_as_none():
    record = sh.event_record(raw_event(event_type="ServiceIssue", mitigation="0001-01-01T00:00:00",
                                       impactStartTime="0001-01-01T00:00:00"), NOW)
    assert (record["impact_mitigation_time"], record["impact_start_time"], record["open"]) == (None, None, True)
    assert sh.event_record(raw_event(status="Resolved", mitigation="0001-01-01T00:00:00"), NOW)["open"] is False
    assert sh.stamp("2026-10-01T00:00:00Z") == "2026-10-01T00:00:00Z"


def test_an_update_with_microsofts_unset_time_is_not_published_or_latest():
    record = sh.event_record(raw_event(updates=[update("0001-01-01T00:00:00", "Unset"),
                                                update("2026-10-04T00:00:00Z", "Real")]), NOW)
    assert (record["published_at"], record["latest_update"], record["update_count"]) == (
        "2026-10-04T00:00:00Z", {"at": "2026-10-04T00:00:00Z", "summary": "Real"}, 2)
    assert sh.event_record(raw_event(updates=[update("0001-01-01T00:00:00")]), NOW)["published_at"] is None
    resource = sh.impacted_record(raw_resource(maintenanceStartTime="0001-01-01T00:00:00",
                                               maintenanceEndTime="2026-11-05T02:00:00Z"))
    assert (resource["maintenance_start_time"], resource["maintenance_end_time"]) == (None, "2026-11-05T02:00:00Z")


def test_impacted_resource_projection_derives_name_and_group_from_the_id():
    record = sh.impacted_record(raw_resource())
    assert record == {"resource_id": APP, "resource_type": "microsoft.web/sites", "resource_name": "app1",
                      "resource_group": "rg-app", "region": "eastus2", "status": None,
                      "maintenance_start_time": None, "maintenance_end_time": None, "info": {"detail": "x"}}


@pytest.mark.parametrize("status, expected", [
    (404, sh.NOT_FOUND), (403, sh.NOT_AUTHORIZED), (401, sh.ERROR), (400, sh.ERROR), (500, sh.ERROR),
])
def test_read_status_comes_from_the_http_status(status, expected):
    assert sh.read_status(azure_rest.ArmError(status, "Code", "message")) == expected
    assert sh.read_status(ConnectionError("reset")) == sh.ERROR


def test_a_missing_resource_list_is_none_but_a_refused_one_is_unknown():
    assert event(resources=(), resources_status=sh.NOT_FOUND)["impacted_resources"] == []
    assert event(resources_status=sh.NOT_AUTHORIZED)["impacted_resources"] is None
    assert event(resources_status=sh.ERROR)["impacted_resources"] is None


# --- scope ---

def test_scope_takes_out_matching_resources_and_events_left_with_none():
    events = [event("A", resources=(APP, DB)), event("B", resources=(DB,)), event("C", resources=()),
              event("D", resources_status=sh.NOT_AUTHORIZED)]
    scope = ResourceExclusions(["rg:rg-data", "rg:nothing-here"])
    kept, excluded = sh.apply_scope(scope, events)
    assert [(e["tracking_id"], [r["resource_name"] for r in e["impacted_resources"] or []],
             e["excluded_impacted_resources"]) for e in kept] == [("A", ["app1"], 1), ("C", [], 0), ("D", [], 0)]
    assert [(x["kind"], x["name"], x["pattern"], x["reason"], x["tracking_id"]) for x in excluded] == [
        ("impacted_resource", "sql1", "rg:rg-data", "resource_matched", "A"),
        ("impacted_resource", "sql1", "rg:rg-data", "resource_matched", "B"),
        ("event", "Event B", None, "every_impacted_resource_excluded", "B")]
    assert scope.unmatched() == ["rg:nothing-here"]


def test_a_location_pattern_matches_a_region_written_with_spaces():
    record = sh.with_reads(sh.event_record(raw_event(), NOW), sh.NOT_NEEDED, sh.READ,
                           [sh.impacted_record(raw_resource(region="East US 2"))])
    kept, excluded = sh.apply_scope(ResourceExclusions(["location:eastus2"]), [record])
    assert (kept, [x["kind"] for x in excluded]) == ([], ["impacted_resource", "event"])


# --- summary ---

def test_summary_counts_open_events_by_kind_and_the_resources_they_name():
    events = [
        event("SI", event_type="ServiceIssue", status="Active", resources=(APP,), eventLevel="Error"),
        event("SA", event_type="SecurityAdvisory", resources=(), eventLevel="Critical", isEventSensitive=True,
              details_status=sh.NOT_AUTHORIZED),
        event("HA", eventSubType="Retirement", eventTags=["Action Recommended"], resources=(APP, DB)),
        event("PM", event_type="PlannedMaintenance", mitigation="2026-10-15T00:00:00Z", resources=(DB,)),
        event("RCA", event_type="RCA", status="Resolved", mitigation="2026-10-10T00:00:00Z", resources=()),
    ]
    summary = sh.summarize(events, True, 2, 90)
    assert summary == {
        "lookback_days": 90, "events": 5, "events_from_resource_graph": 0, "events_in_resource_graph_not_found": 0,
        "events_by_type": {"HealthAdvisory": 1, "PlannedMaintenance": 1, "RCA": 1, "SecurityAdvisory": 1,
                           "ServiceIssue": 1},
        "events_by_status": {"Active": 4, "Resolved": 1},
        "events_by_level": {"Critical": 1, "Error": 1, "Warning": 3},
        "retirement_advisories": 1, "billing_events_skipped": 2,
        "open_events": 3, "open_events_by_type": {"HealthAdvisory": 1, "SecurityAdvisory": 1, "ServiceIssue": 1},
        "open_service_issues": 1, "open_security_advisories": 1, "open_health_advisories": 1,
        "open_retirement_advisories": 1, "upcoming_planned_maintenance": 0, "open_events_action_recommended": 1,
        "open_high_severity_advisories": 1,
        "sensitive_events": 1, "sensitive_event_details_read": 0, "sensitive_event_details_not_authorized": 1,
        "events_impacted_resources_unread": 0, "events_impacted_resources_not_authorized": 0,
        "impacted_resources": 2, "impacted_resources_by_type": {"microsoft.web/sites": 2},
        "events_with_impacted_resources": 3, "open_events_with_impacted_resources": 2,
    }


def test_resource_counts_are_unknown_while_any_list_is_unread():
    events = [event("A"), event("B", event_type="SecurityAdvisory", resources_status=sh.NOT_AUTHORIZED)]
    summary = sh.summarize(events, True, 0, 90)
    assert {k: summary[k] for k in sh.RESOURCE_COUNTS} == dict.fromkeys(sh.RESOURCE_COUNTS, None)
    assert (summary["events_impacted_resources_unread"], summary["events_impacted_resources_not_authorized"],
            summary["open_events"]) == (1, 1, 2)


def test_every_count_is_unknown_when_the_event_list_was_not_read():
    summary = sh.summarize([], False, None, 30)
    assert {k: summary[k] for k in sh.EVENT_COUNTS + sh.RESOURCE_COUNTS} == dict.fromkeys(
        sh.EVENT_COUNTS + sh.RESOURCE_COUNTS, None)
    assert summary["lookback_days"] == 30
    quiet = sh.summarize([], True, 0, 90)
    assert (quiet["events"], quiet["open_events"], quiet["impacted_resources"], quiet["events_by_type"]) == (0, 0, 0, {})


# --- collection ---

class _Health:
    """One subscription's Service Health API; `refuse` maps a path suffix to the error it answers."""

    def __init__(self, events, by_id=None, resources=None, details=None, refuse=None, window="5/5/2026"):
        self.events, self.by_id, self.resources = events, by_id or {}, resources or {}
        self.details, self.refuse, self.window = details or {}, refuse or {}, window
        self.calls, self.cred, self.get_params = [], None, {}

    def _answer(self, method, path):
        self.calls.append((method, path.split("/events", 1)[1] or "/"))
        for suffix, error in self.refuse.items():
            if path.endswith(suffix):
                raise error

    def list(self, path, api_version, params=None):
        self._answer("GET", path)
        assert path.endswith("/events") and api_version == sh.API
        assert params == {"queryStartTime": self.window}
        return self.events

    def get(self, path, api_version, params=None):
        self.get_params[path.split("/")[-1]] = params
        self._answer("GET", path)
        assert api_version == sh.API and set(params or {}) == {"queryStartTime"}
        found = self.by_id[path.split("/")[-1]]
        month, day, year = map(int, params["queryStartTime"].split("/"))
        last = azure_rest.parse_time(found["properties"]["lastUpdateTime"])
        if last < datetime(year, month, day, tzinfo=timezone.utc):
            raise azure_rest.ArmError(404, "NotFound", "no event updated since queryStartTime")
        return found

    def post(self, path, api_version):
        self._answer("POST", path)
        return self.details[path.split("/")[-2]]

    def post_list(self, path, api_version):
        self._answer("POST", path)
        return self.resources.get(path.split("/")[-2], [])


def graph_event(tid, last="2026-01-10T08:00:00Z"):
    return {"id": f"{SUB}/providers/Microsoft.ResourceHealth/events/{tid}", "lastUpdateTime": last}


def graph_resource(tid, rid=APP, **kwargs):
    return {"id": f"{SUB}/providers/Microsoft.ResourceHealth/events/{tid}/impactedResources/b64==", **raw_resource(rid, **kwargs)}


@pytest.fixture
def graph(monkeypatch):
    """Resource Graph's Service Health table; set `events` / `impacted` to rows, or to an exception to raise."""
    table = SimpleNamespace(events=[], impacted=[], queries=[])

    def rows(cred, subscription_id, query):
        table.queries.append((subscription_id, query))
        answer = table.events if query == sh.EVENTS_QUERY else table.impacted
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(sh, "graph_rows", rows)
    return table


def collector():
    return azure_common.Collector(sh.logger)


@pytest.mark.parametrize("resource_id, expected", [
    (f"{SUB}/providers/Microsoft.ResourceHealth/events/AB_C-12", "AB_C-12"),
    (f"{SUB}/providers/microsoft.resourcehealth/Events/AB_C-12/impactedResources/x", "AB_C-12"),
    ("/no/events/here", "here"),
    ("", ""),
    (None, ""),
])
def test_tracking_id_comes_from_the_event_segment(resource_id, expected):
    assert sh.tracking_id_of(resource_id) == expected


def test_collect_joins_the_window_resource_graph_and_each_events_own_reads(graph):
    graph.events = [graph_event("HA-1"), graph_event("OLD-1"), graph_event("OLD-BILL")]
    graph.impacted = [graph_resource("ha-1"), graph_resource("OLD-1", DB, rtype="Microsoft.Sql/servers")]
    sensitive = raw_event("SA-1", event_type="SecurityAdvisory", isEventSensitive=True, summary=None)
    details = raw_event("SA-1", event_type="SecurityAdvisory", isEventSensitive=True, summary="<p>Rotate keys</p>",
                        updates=[update("2026-10-03T00:00:00Z", "Patched")])
    old = raw_event("OLD-1", lastUpdateTime="2026-01-01T00:00:00Z")
    client = _Health(
        [raw_event("HA-1"), sensitive, raw_event("BILL-1", event_type="Billing")],
        by_id={"OLD-1": {k: v for k, v in old.items() if k != "name"},
               "OLD-BILL": raw_event("OLD-BILL", event_type="Billing")},
        resources={"SA-1": [raw_resource(DB, rtype="Microsoft.Sql/servers")]},
        details={"SA-1": {"properties": details["properties"]}},
    )
    c = collector()
    events, read, billing, graph_read, not_found = sh.collect(client, "s1", NOW, 180, c)
    assert (read, billing, graph_read, not_found, c.ok) == (True, 2, True, 0, True)
    assert client.get_params == {"OLD-1": {"queryStartTime": "12/11/2025"},
                                 "OLD-BILL": {"queryStartTime": "12/11/2025"}}
    assert sorted(client.calls) == sorted([
        ("GET", "/"), ("GET", "/OLD-1"), ("GET", "/OLD-BILL"), ("POST", "/SA-1/fetchEventDetails"),
        ("POST", "/SA-1/listSecurityAdvisoryImpactedResources")])
    assert {q for _, q in graph.queries} == {sh.EVENTS_QUERY, sh.IMPACTED_QUERY}
    by_id = {e["tracking_id"]: e for e in events}
    assert {t: (e["listed_by"], [r["resource_name"] for r in e["impacted_resources"]]) for t, e in by_id.items()} == {
        "HA-1": ("event_list", ["app1"]), "SA-1": ("event_list", ["sql1"]), "OLD-1": ("resource_graph", ["sql1"])}
    assert (by_id["SA-1"]["summary"], by_id["SA-1"]["published_at"], by_id["SA-1"]["details_status"]) == (
        "Rotate keys", "2026-10-03T00:00:00Z", sh.READ)
    assert sh.summarize(events, read, billing, 180, graph_read)["events_from_resource_graph"] == 1


def test_refused_advisory_details_and_resources_are_unknown_not_a_failure(graph):
    client = _Health(
        [raw_event("HA-1"), raw_event("SA-1", event_type="SecurityAdvisory", isEventSensitive=True)],
        refuse={"/fetchEventDetails": azure_rest.ArmError(403, "AuthorizationFailed", "no"),
                "/listSecurityAdvisoryImpactedResources": azure_rest.ArmError(403, "AuthorizationFailed", "no")},
    )
    c = collector()
    events, read, *_ = sh.collect(client, "s1", NOW, 180, c)
    sa = next(e for e in events if e["tracking_id"] == "SA-1")
    assert (c.ok, sa["details_status"], sa["impacted_resources_status"], sa["impacted_resources"]) == (
        True, sh.NOT_AUTHORIZED, sh.NOT_AUTHORIZED, None)
    assert sh.summarize(events, read, 0, 180)["impacted_resources"] is None


def test_a_refused_token_on_an_optional_read_fails_the_run(graph):
    client = _Health([raw_event("SA-1", event_type="SecurityAdvisory", isEventSensitive=True)],
                     refuse={"/fetchEventDetails": azure_rest.ArmError(401, "InvalidAuthenticationToken", "no")})
    c = collector()
    [ev], *_ = sh.collect(client, "s1", NOW, 180, c)
    assert (c.ok, ev["details_status"]) == (False, sh.ERROR)


@pytest.mark.parametrize("status, outcome, ok", [(404, sh.NOT_FOUND, True), (500, sh.ERROR, False)])
def test_an_advisory_resource_list_that_is_missing_reads_none_and_one_that_fails_is_recorded(graph, status, outcome, ok):
    client = _Health([raw_event("SA-1", event_type="SecurityAdvisory")],
                     refuse={"/listSecurityAdvisoryImpactedResources": azure_rest.ArmError(status, "Code", "x")})
    c = collector()
    [ev], *_ = sh.collect(client, "s1", NOW, 180, c)
    assert (c.ok, ev["impacted_resources_status"], ev["impacted_resources"]) == (
        ok, outcome, [] if outcome == sh.NOT_FOUND else None)


def test_a_failed_resource_graph_read_leaves_impacted_resources_unknown(graph):
    graph.impacted = azure_rest.ArmError(500, "Internal", "x")
    client = _Health([raw_event("HA-1"), raw_event("SI-1", event_type="ServiceIssue")])
    c = collector()
    events, read, billing, graph_read, _ = sh.collect(client, "s1", NOW, 180, c)
    assert [f["operation"] for f in c.failures] == ["resourcegraph.resources (Service Health impacted resources)"]
    assert {e["impacted_resources_status"] for e in events} == {sh.ERROR}
    summary = sh.summarize(events, read, billing, 180, graph_read)
    assert {k: summary[k] for k in sh.RESOURCE_COUNTS} == dict.fromkeys(sh.RESOURCE_COUNTS, None)
    assert (summary["events_impacted_resources_unread"], summary["events"]) == (2, 2)


EVERY_COUNT = sh.EVENT_COUNTS + sh.RESOURCE_COUNTS


def test_a_failed_resource_graph_event_read_leaves_older_events_unknown(graph):
    graph.events = azure_rest.ArmError(403, "AuthorizationFailed", "no")
    c = collector()
    events, read, billing, older_read, not_found = sh.collect(_Health([raw_event("HA-1")]), "s1", NOW, 180, c)
    assert (len(events), older_read, not_found, c.ok) == (1, False, None, False)
    summary = sh.summarize(events, read, billing, 180, older_read, not_found)
    # An older retirement Resource Graph holds could be open, so no event count is known.
    assert {k: summary[k] for k in EVERY_COUNT} == dict.fromkeys(EVERY_COUNT, None)
    assert summary["lookback_days"] == 180


@pytest.mark.parametrize("status, not_found, ok", [(404, 1, True), (403, None, False), (500, None, False)])
def test_an_older_event_the_api_cannot_find_is_counted_and_one_that_fails_is_recorded(graph, status, not_found, ok):
    graph.events = [graph_event("HA-1"), graph_event("OLD-1")]
    c = collector()
    client = _Health([raw_event("HA-1")], refuse={"/OLD-1": azure_rest.ArmError(status, "Code", "x")})
    events, read, billing, older_read, missed = sh.collect(client, "s1", NOW, 180, c)
    assert ([e["tracking_id"] for e in events], missed, older_read, c.ok) == (["HA-1"], not_found, ok, ok)
    summary = sh.summarize(events, read, billing, 180, older_read, missed)
    assert (summary["events_in_resource_graph_not_found"], summary["events"], summary["open_events"],
            summary["open_retirement_advisories"]) == ((1, 1, 1, 0) if ok else (None, None, None, None))


def test_older_events_are_read_by_id_in_parallel(graph):
    graph.events = [graph_event("OLD-1"), graph_event("OLD-2")]
    client = _Health([], by_id={"OLD-1": raw_event("OLD-1"), "OLD-2": raw_event("OLD-2")})
    # Each GET waits for the other, so serial reads break the barrier and fail the run.
    barrier, get = threading.Barrier(2, timeout=2), client.get
    client.get = lambda *args: (barrier.wait(), get(*args))[1]
    c = collector()
    events, *_ = sh.collect(client, "s1", NOW, 180, c)
    assert (c.ok, sorted(e["tracking_id"] for e in events)) == (True, ["OLD-1", "OLD-2"])


@pytest.mark.parametrize("last, start", [(None, "4/5/2026"), ("0001-01-01T00:00:00", "4/5/2026"),
                                         ("2025-12-31T23:00:00Z", "12/1/2025")])
def test_an_older_event_is_read_from_30_days_before_its_last_update_or_the_window(graph, last, start):
    graph.events = [graph_event("OLD-1", last)]
    client = _Health([], by_id={"OLD-1": raw_event("OLD-1")})
    events, *_ = sh.collect(client, "s1", NOW, 180, collector())
    assert ([e["listed_by"] for e in events], client.get_params) == (["resource_graph"], {"OLD-1": {"queryStartTime": start}})


def test_a_failed_event_list_is_recorded_and_leaves_every_count_unknown(graph):
    client = _Health([], refuse={"/events": azure_rest.ArmError(403, "AuthorizationFailed", "no")})
    c = collector()
    assert sh.collect(client, "s1", NOW, 180, c) == ([], False, None, False, None)
    assert not c.ok and graph.queries == []


@pytest.fixture
def fixed_now(monkeypatch):
    monkeypatch.setattr(sh, "datetime", SimpleNamespace(now=lambda tz=None: NOW))


def test_collect_subscription_writes_scope_fields_and_registration(monkeypatch, fixed_now, graph):
    monkeypatch.setenv("AZURE_RESOURCE_EXCLUSIONS", "rg:rg-data")
    monkeypatch.setattr(sh, "provider_registration_status", lambda *a: azure_common.REGISTERED)
    graph.impacted = [graph_resource("HA-1"), graph_resource("HA-2", DB)]
    results, summary = sh.collect_subscription(_Health([raw_event("HA-1"), raw_event("HA-2")]), "s1", collector())
    assert [e["tracking_id"] for e in results["events"]] == ["HA-1"]
    assert (results["query_start"], results["provider_registration_status"], len(results["limitations"])) == (
        "5/5/2026", azure_common.REGISTERED, 5)
    assert {k: summary[k] for k in ("events", "events_from_resource_graph", "impacted_resources", "excluded_events",
                                    "excluded_impacted_resources", "resource_exclusion_patterns",
                                    "resource_exclusion_patterns_unmatched")} == {
        "events": 1, "events_from_resource_graph": 0, "impacted_resources": 1, "excluded_events": 1,
        "excluded_impacted_resources": 1, "resource_exclusion_patterns": ["rg:rg-data"],
        "resource_exclusion_patterns_unmatched": []}


def test_an_excluded_resource_named_by_two_events_counts_once(monkeypatch, fixed_now, graph):
    monkeypatch.setenv("AZURE_RESOURCE_EXCLUSIONS", "rg:rg-data")
    monkeypatch.setattr(sh, "provider_registration_status", lambda *a: azure_common.REGISTERED)
    graph.impacted = [graph_resource("HA-1", DB), graph_resource("HA-1"), graph_resource("HA-2", DB.upper())]
    results, summary = sh.collect_subscription(_Health([raw_event("HA-1"), raw_event("HA-2")]), "s1", collector())
    assert len([x for x in results["excluded"] if x["kind"] == sh.RESOURCE_KIND]) == 2
    assert (summary["excluded_impacted_resources"], summary["excluded_events"]) == (1, 1)


@pytest.mark.parametrize("exclusions, reason, counts", [
    ("", "every_impacted_resource_not_included", (0, 1, 0, 1)),
    ("rg:rg-data", "every_impacted_resource_excluded", (1, 0, 1, 0)),
])
def test_an_event_left_by_inclusions_alone_is_not_included(monkeypatch, fixed_now, graph, exclusions, reason, counts):
    monkeypatch.setenv("AZURE_RESOURCE_EXCLUSIONS", exclusions)
    monkeypatch.setenv("AZURE_RESOURCE_INCLUSIONS", "rg:rg-app")
    monkeypatch.setattr(sh, "provider_registration_status", lambda *a: azure_common.REGISTERED)
    graph.impacted = [graph_resource("HA-1"), graph_resource("HA-1", DB), graph_resource("HA-2", DB.upper())]
    results, summary = sh.collect_subscription(_Health([raw_event("HA-1"), raw_event("HA-2")]), "s1", collector())
    assert [e["tracking_id"] for e in results["events"]] == ["HA-1"]
    assert [x["reason"] for x in results["excluded"] if x["kind"] == sh.EVENT_KIND] == [reason]
    assert (summary["excluded_events"], summary["not_included_events"], summary["excluded_impacted_resources"],
            summary["not_included_impacted_resources"]) == counts


def test_events_left_by_inclusions_alone_are_capped(monkeypatch, fixed_now, graph):
    monkeypatch.setattr(sys.modules["resource_exclusions"], "NOT_INCLUDED_LIST_CAP", 1)
    monkeypatch.setenv("AZURE_RESOURCE_INCLUSIONS", "rg:rg-app")
    monkeypatch.setattr(sh, "provider_registration_status", lambda *a: azure_common.REGISTERED)
    graph.impacted = [graph_resource("HA-1", DB), graph_resource("HA-2", DB.upper())]
    results, summary = sh.collect_subscription(_Health([raw_event("HA-1"), raw_event("HA-2")]), "s1", collector())
    events = [x for x in results["excluded"] if x["kind"] == sh.EVENT_KIND]
    assert [x["reason"] for x in events] == ["every_impacted_resource_not_included"]
    assert (summary["not_included_events"], summary["not_included_events_not_listed"]) == (2, 1)
    assert (summary["not_included_impacted_resources_not_listed"],
            len([x for x in results["excluded"] if x["kind"] == sh.RESOURCE_KIND])) == (1, 1)


def test_collect_subscription_leaves_exclusion_counts_unknown_when_nothing_was_read(monkeypatch, fixed_now, graph):
    monkeypatch.setenv("AZURE_RESOURCE_EXCLUSIONS", "bad-pattern")
    monkeypatch.setattr(sh, "provider_registration_status", lambda *a: azure_common.REGISTRATION_UNKNOWN)
    c = collector()
    _, summary = sh.collect_subscription(
        _Health([], refuse={"/events": azure_rest.ArmError(500, "Internal", "x")}), "s1", c)
    assert (summary["excluded_events"], summary["excluded_impacted_resources"], summary["events"],
            summary["events_from_resource_graph"], summary["resource_exclusion_patterns_unmatched"]) == (
        None, None, None, None, None)
    assert {f["operation"] for f in c.failures} == {"config AZURE_RESOURCE_EXCLUSIONS", "resourceHealth.events.list"}


def test_unread_resource_lists_leave_the_unmatched_patterns_unknown(monkeypatch, fixed_now, graph, caplog):
    monkeypatch.setenv("AZURE_RESOURCE_EXCLUSIONS", "rg:rg-data")
    monkeypatch.setattr(sh, "provider_registration_status", lambda *a: azure_common.REGISTERED)
    graph.impacted = azure_rest.ArmError(500, "Internal", "x")
    _, summary = sh.collect_subscription(_Health([raw_event("HA-1")]), "s1", collector())
    assert (summary["resource_exclusion_patterns"], summary["resource_exclusion_patterns_unmatched"],
            summary["excluded_impacted_resources"], summary["excluded_events"]) == (["rg:rg-data"], None, None, 0)
    assert "matched nothing" not in caplog.text


def test_an_unread_older_event_leaves_the_event_and_exclusion_counts_unknown(monkeypatch, fixed_now, graph):
    monkeypatch.setenv("AZURE_RESOURCE_EXCLUSIONS", "rg:rg-data")
    monkeypatch.setattr(sh, "provider_registration_status", lambda *a: azure_common.REGISTERED)
    graph.events = [graph_event("HA-1"), graph_event("OLD-1")]
    graph.impacted = [graph_resource("HA-1", DB), graph_resource("HA-1")]
    client = _Health([raw_event("HA-1")], refuse={"/OLD-1": azure_rest.ArmError(500, "Internal", "x")})
    results, summary = sh.collect_subscription(client, "s1", collector())
    assert [e["tracking_id"] for e in results["events"]] == ["HA-1"]
    assert (summary["events"], summary["open_health_advisories"], summary["excluded_events"],
            summary["excluded_impacted_resources"]) == (None, None, None, None)


@pytest.mark.parametrize("requested, used, start", [(30, 30, "10/2/2026"), (365, 180, "5/5/2026")])
def test_lookback_days_comes_from_the_environment_and_stops_at_what_the_list_serves(
        monkeypatch, fixed_now, graph, requested, used, start):
    monkeypatch.setenv(sh.LOOKBACK_ENV, str(requested))
    monkeypatch.setattr(sh, "provider_registration_status", lambda *a: azure_common.REGISTERED)
    results, summary = sh.collect_subscription(_Health([], window=start), "s1", collector())
    assert (results["lookback_days"], results["lookback_days_requested"], summary["lookback_days"]) == (
        used, requested, used)


@pytest.mark.parametrize("raw, requested", [("18O", None), ("0", 0), ("-2", -2), ("1.5", None)])
def test_an_invalid_lookback_fails_the_run_as_bad_config(monkeypatch, fixed_now, graph, raw, requested):
    monkeypatch.setenv(sh.LOOKBACK_ENV, raw)
    monkeypatch.setattr(sh, "provider_registration_status", lambda *a: azure_common.REGISTERED)
    c = collector()
    results, _ = sh.collect_subscription(_Health([]), "s1", c)
    assert (results["lookback_days"], results["lookback_days_requested"]) == (180, requested)
    assert azure_common.classify_failure_code(c.failures) == "bad_config"


def test_lookback_defaults_to_the_longest_window_the_list_serves(monkeypatch, fixed_now, graph):
    monkeypatch.delenv(sh.LOOKBACK_ENV, raising=False)
    monkeypatch.setattr(sh, "provider_registration_status", lambda *a: azure_common.REGISTERED)
    results, _ = sh.collect_subscription(_Health([]), "s1", collector())
    assert (results["lookback_days"], results["lookback_days_requested"]) == (180, 180)


# --- shared client: POST list actions ---

class _Response:
    def __init__(self, status, body):
        self.status_code, self._body, self.reason, self.text, self.headers = status, body, "", "", {}

    def json(self):
        return self._body


class _Session:
    def __init__(self):
        self.sent = []

    def post(self, url, headers=None, **kwargs):
        self.sent.append(("post", url, kwargs.get("params")))
        if url.endswith("/denied"):
            return _Response(403, {"error": {"code": "AuthorizationFailed", "message": "no"}})
        return _Response(200, {"value": [1], "nextLink": "https://management.azure.com/next?page=2"})

    def get(self, url, headers=None, **kwargs):
        self.sent.append(("get", url, kwargs.get("params")))
        return _Response(200, {"value": [2]})


def test_post_list_posts_once_then_follows_next_link_by_get(monkeypatch):
    monkeypatch.delenv("AZURE_AUTHORITY_HOST", raising=False)
    cred = SimpleNamespace(get_token=lambda scope: SimpleNamespace(token="t", expires_on=10 ** 12))
    session = _Session()
    client = azure_rest.AzureRestClient(cred, session)
    assert client.post_list("/subscriptions/s1/x/list", "2025-05-01") == [1, 2]
    assert session.sent == [("post", "https://management.azure.com/subscriptions/s1/x/list", {"api-version": "2025-05-01"}),
                            ("get", "https://management.azure.com/next?page=2", None)]
    with pytest.raises(azure_rest.ArmError) as err:
        client.post("/subscriptions/s1/denied", "2025-05-01")
    assert err.value.status == 403


@pytest.mark.parametrize("graph_last, found", [
    ("2025-12-20T00:00:00Z", True),   # Resource Graph behind the event: the start is well before its update
    ("2026-01-20T00:00:00Z", True),   # Resource Graph 18 days ahead: still inside the 30-day margin
    ("2026-02-20T00:00:00Z", False),  # more than 30 days ahead: not found, and counted
])
def test_the_by_id_start_tolerates_resource_graph_and_the_event_disagreeing(graph, graph_last, found):
    graph.events = [graph_event("OLD-1", graph_last)]
    client = _Health([], by_id={"OLD-1": raw_event("OLD-1", lastUpdateTime="2026-01-02T00:00:00Z")})
    c = collector()
    events, _, _, _, not_found = sh.collect(client, "s1", NOW, 180, c)
    assert ([e["tracking_id"] for e in events], not_found, c.ok) == (["OLD-1"] if found else [], 0 if found else 1, True)


@pytest.mark.parametrize("authority, expected", [
    ("https://login.microsoftonline.us/", "2025-04-01"),
    ("https://login.microsoftonline.com/", "2025-05-01"),
    ("https://login.chinacloudapi.cn/", "2025-05-01"),
])
def test_cloud_api_version_applies_to_all_service_health_reads(monkeypatch, graph, authority, expected):
    from unittest.mock import Mock

    monkeypatch.setenv("AZURE_AUTHORITY_HOST", authority)
    client = Mock()
    client.list.return_value = []
    client.post.return_value = {}
    client.post_list.return_value = []
    client.get.return_value = {}
    base = "/subscriptions/synthetic/providers/Microsoft.ResourceHealth/events"
    c = collector()
    sh.collect(client, "synthetic", NOW, 180, c)
    client.list.assert_called_once_with(base, expected, {"queryStartTime": "5/5/2026"})
    sensitive = event("SYNTHETIC", event_type="SecurityAdvisory", isEventSensitive=True)
    sh.read_details(client, base, sensitive, {}, c)
    client.post.assert_called_once_with(base + "/SYNTHETIC/fetchEventDetails", expected)
    sh.read_impacted(client, base, sensitive, {}, c)
    client.post_list.assert_called_once_with(base + "/SYNTHETIC/listSecurityAdvisoryImpactedResources", expected)
    sh.read_by_id(client, base, "SYNTHETIC", NOW, c)
    assert client.get.call_args.args == (base + "/SYNTHETIC", expected, {"queryStartTime": "10/2/2026"})
    assert c.ok

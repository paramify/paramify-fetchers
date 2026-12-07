"""azure_security_spend against a fake Resource Graph and Cost Management: no credentials, no network."""

from __future__ import annotations

import importlib.util
import json
import sys
from collections import namedtuple
from datetime import date, datetime, timezone
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER = REPO_ROOT / "fetchers" / "azure" / "security_spend" / "fetcher.py"

spec = importlib.util.spec_from_file_location("azure_security_spend_under_test", FETCHER)
spend = importlib.util.module_from_spec(spec)
spec.loader.exec_module(spend)
azure_rest = sys.modules["azure_rest"]
resource_graph = importlib.import_module("resource_graph")  # on sys.path once the fetcher is loaded
tag_index = sys.modules["tag_index"]

SUB = "00000000-0000-0000-0000-0000000000aa"
ARM = "https://management.azure.com"
QUERY_URL = f"{ARM}/subscriptions/{SUB}/providers/Microsoft.CostManagement/query"
RG = f"/subscriptions/{SUB}/resourcegroups/rg-sec"
VAULT = f"{RG}/providers/microsoft.keyvault/vaults/kv-sec"
FIREWALL = f"{RG}/providers/microsoft.network/azurefirewalls/fw-sec"
NSG = f"{RG}/providers/microsoft.network/networksecuritygroups/nsg-sec"
APP = f"/subscriptions/{SUB}/resourcegroups/rg-app/providers/microsoft.web/sites/app"
GONE = f"{RG}/providers/microsoft.compute/disks/old-disk"
TODAY = datetime.now(timezone.utc).date()


def month(back: int) -> str:
    index = TODAY.year * 12 + TODAY.month - 1 - back
    return f"{index // 12:04d}-{index % 12 + 1:02d}"


def billing(back: int) -> str:
    return f"{month(back)}-01T00:00:00"


class Resp:
    def __init__(self, status, body, headers=None):
        self.status_code, self._body = status, body
        self.reason = "OK" if status < 400 else "Error"
        self.text = json.dumps(body)
        self.headers = headers or {}

    def json(self):
        return self._body


def page(rows, next_link=None, date_col="BillingMonth"):
    columns = [{"name": "Cost", "type": "Number"}, {"name": date_col, "type": "Datetime"},
               {"name": "ResourceId", "type": "String"}, {"name": "Currency", "type": "String"}]
    return {"id": "q", "properties": {"nextLink": next_link, "columns": columns, "rows": rows}}


def denied(status, code):
    return Resp(status, {"error": {"code": code, "message": "The client does not have authorization to perform action."}})


class FakeCost:
    """Cost Management query POSTs, answered in turn."""

    def __init__(self, answers):
        self.answers = list(answers)
        self.calls = []

    def post(self, url, json=None, headers=None, timeout=None, params=None, allow_redirects=True):
        self.calls.append({"url": url, "params": params, "body": json, "auth": (headers or {}).get("Authorization")})
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer if isinstance(answer, Resp) else Resp(200, answer)


class FakeGraph:
    """Resource Graph, paged two rows at a time through skip tokens."""

    def __init__(self, rows):
        self.rows = rows
        self.requests = []

    def resources(self, request):
        self.requests.append(request)
        start = int(request.options.skip_token or 0)
        end = start + 2
        return SimpleNamespace(data=self.rows[start:end], skip_token=str(end) if end < len(self.rows) else None,
                               total_records=len(self.rows), result_truncated="false")


def graph_row(rid, tags=None):
    return {"id": rid, "tags": tags, "location": "eastus"}


def subscription_rows(**extra):
    rows = [graph_row(f"/subscriptions/{SUB}"), graph_row(RG, {"Purpose": "Security"}), graph_row(f"/subscriptions/{SUB}/resourcegroups/rg-app"),
            graph_row(VAULT, {"purpose": "security"}), graph_row(FIREWALL, {"Purpose": "SECURITY", "env": "prod"}),
            graph_row(NSG, {"Purpose": "Security"}), graph_row(APP, {"Purpose": "app"})]
    return rows + list(extra.get("more", []))


class FakeCred:
    def get_token(self, scope):
        return namedtuple("T", "token expires_on")("tok", 9_999_999_999)


@pytest.fixture
def env(monkeypatch, tmp_path):
    monkeypatch.setattr(azure_rest, "pinned_credential", lambda sub: FakeCred())
    # query_all builds its request from the SDK's models; stub them so this runs without the azure extra, as CI's test job does.
    models = ModuleType("azure.mgmt.resourcegraph.models")
    models.QueryRequest = lambda **kw: SimpleNamespace(**kw)
    models.QueryRequestOptions = lambda **kw: SimpleNamespace(**kw)
    monkeypatch.setitem(sys.modules, "azure.mgmt.resourcegraph.models", models)
    monkeypatch.setattr(azure_rest, "REPO_ROOT", tmp_path / "repo")
    sleeps: list = []
    monkeypatch.setattr(azure_rest.time, "sleep", sleeps.append)
    monkeypatch.setenv("AZURE_SUBSCRIPTION_ID", SUB)
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    monkeypatch.setenv(spend.TAG_ENV, "Purpose=Security")
    for name in ("AZURE_AUTHORITY_HOST", "AZURE_TARGET_SUBSCRIPTION_ONLY", spend.MONTHS_ENV):
        monkeypatch.delenv(name, raising=False)

    def wire(cost_answers, rows=None):
        graph = FakeGraph(subscription_rows() if rows is None else rows)
        cost = FakeCost(cost_answers)
        monkeypatch.setattr(resource_graph, "resource_graph_client", lambda cred: graph)
        monkeypatch.setattr("requests.Session", lambda: cost)
        return SimpleNamespace(graph=graph, cost=cost, sleeps=sleeps)

    return wire


def run(tmp_path):
    code = spend.main()
    files = list(tmp_path.glob(f"azure_security_spend_{SUB}.json"))
    assert len(files) == 1
    status = tmp_path / "status.json"
    return code, json.loads(files[0].read_text()), json.loads(status.read_text()) if status.exists() else None


FULL_COST = [
    page([[10.004, billing(2), VAULT.upper(), "USD"], [5.0, billing(0), VAULT, "USD"],
          [120.5, billing(1), FIREWALL, "USD"]],
         next_link=f"{QUERY_URL}?api-version=2025-03-01&$skiptoken=p2"),
    page([[7.25, billing(0), GONE, "USD"], [1.112, billing(1), "", "USD"]]),
]


def test_tagged_resources_with_cost_over_two_pages(env, tmp_path, assert_summary_documented):
    fake = env(FULL_COST)
    code, evidence, status = run(tmp_path)
    assert code == 0 and status is None
    summary, results = evidence["summary"], evidence["results"]
    assert summary == {
        "security_tag": "Purpose=Security",
        "resource_read": "read",
        "cost_query": "read",
        "lookback_months": 3,
        "window_start": f"{month(2)}-01",
        "window_end": TODAY.isoformat(),
        "tagged_resources": 3,
        "tagged_containers": 1,
        "tagged_resources_with_cost": 2,
        "tagged_resources_without_cost": 1,
        "tagged_resources_with_cost_percentage": 66,
        "cost_resources_not_tagged_now": 1,
        "tagged_cost_total": 143.87,
        "cost_currency": "USD",
        "monthly_cost": [{"month": month(2), "cost": 10.0}, {"month": month(1), "cost": 121.61},
                         {"month": month(0), "cost": 12.25}],
    }
    assert_summary_documented("azure/security_spend", summary)
    by_id = {r["id"]: r for r in results["tagged_resources"]}
    assert by_id[VAULT] == {"id": VAULT, "name": "kv-sec", "type": "microsoft.keyvault/vaults", "resource_group": "rg-sec",
                            "cost_by_month": {month(2): 10.0, month(0): 5.0}, "has_cost": True}
    assert by_id[NSG]["has_cost"] is False and by_id[NSG]["cost_by_month"] == {}
    assert APP not in by_id
    assert results["tagged_containers"] == [RG]
    assert results["cost_resources_not_tagged_now"] == [{"resource_id": GONE, "cost": 7.25}]
    assert results["cost_without_resource_id"] == 1.11
    assert results["cost_query_pages"] == 2

    # Resource Graph: the tag index's query, scoped to the subscription, read to the last page.
    assert len(fake.graph.requests) == 4
    assert fake.graph.requests[0].subscriptions == [SUB] and fake.graph.requests[0].query == tag_index.QUERY

    first, second = fake.cost.calls
    assert first["url"] == QUERY_URL and first["params"] == {"api-version": spend.COST_API}
    assert second["url"] == FULL_COST[0]["properties"]["nextLink"] and second["params"] is None
    assert first["body"] == second["body"] and first["auth"] == "Bearer tok"
    body = first["body"]
    assert body["type"] == "ActualCost" and body["timeframe"] == "Custom"
    assert body["timePeriod"] == {"from": f"{month(2)}-01T00:00:00Z", "to": f"{TODAY.isoformat()}T23:59:59Z"}
    assert body["dataset"]["granularity"] == "Monthly"
    assert body["dataset"]["grouping"] == [{"type": "Dimension", "name": "ResourceId"}]
    # The configured value and every casing found on the tagged resources and groups, since Cost Management filters exactly.
    assert body["dataset"]["filter"] == {"tags": {"name": "Purpose", "operator": "In",
                                                   "values": ["SECURITY", "Security", "security"]}}


def test_tagged_resources_with_no_cost_rows(env, tmp_path):
    env([page([])])
    code, evidence, _ = run(tmp_path)
    summary = evidence["summary"]
    assert code == 0
    assert summary["tagged_resources"] == 3
    assert summary["tagged_resources_with_cost"] == 0 and summary["tagged_resources_without_cost"] == 3
    assert summary["tagged_resources_with_cost_percentage"] == 0
    assert summary["tagged_cost_total"] == 0 and summary["cost_currency"] is None
    assert [m["cost"] for m in summary["monthly_cost"]] == [0, 0, 0]
    assert all(r["has_cost"] is False for r in evidence["results"]["tagged_resources"])


def test_no_tagged_resources_is_a_read_zero(env, tmp_path):
    rows = [graph_row(f"/subscriptions/{SUB}"), graph_row(APP, {"Purpose": "app"})]
    env([page([])], rows=rows)
    code, evidence, _ = run(tmp_path)
    summary = evidence["summary"]
    assert code == 0
    assert summary["resource_read"] == "read" and summary["cost_query"] == "read"
    assert summary["tagged_resources"] == 0 and summary["tagged_containers"] == 0
    assert summary["tagged_resources_with_cost"] == 0 and summary["tagged_resources_with_cost_percentage"] is None
    assert evidence["results"]["tagged_resources"] == []


def test_an_unreadable_subscription_is_not_a_zero(env, tmp_path):
    env([page([[3.0, billing(0), VAULT, "USD"]])], rows=[graph_row(APP)])
    code, evidence, status = run(tmp_path)
    summary = evidence["summary"]
    assert code == 1
    assert summary["resource_read"] == "not_read" and summary["tagged_resources"] is None
    assert summary["tagged_resources_with_cost"] is None and summary["tagged_resources_with_cost_percentage"] is None
    assert summary["cost_resources_not_tagged_now"] is None
    assert evidence["results"]["tagged_resources"] is None and evidence["results"]["cost_resources_not_tagged_now"] is None
    # The cost is still read and reported on its own.
    assert summary["cost_query"] == "read" and summary["tagged_cost_total"] == 3.0
    assert evidence["metadata"]["api_failures"][0]["operation"] == spend.RESOURCE_READ_OPERATION
    assert "couldn't be read" in status["error"]


@pytest.mark.parametrize("answer", [denied(403, "AuthorizationFailed"), denied(401, "RBACAccessDenied")])
def test_a_refused_cost_query_is_not_authorized(env, tmp_path, answer):
    env([answer])
    code, evidence, status = run(tmp_path)
    summary = evidence["summary"]
    assert code == 1 and status["code"] == "not_authorized"
    assert summary["cost_query"] == "not_authorized"
    for field in ("tagged_resources_with_cost", "tagged_resources_without_cost", "tagged_resources_with_cost_percentage",
                  "cost_resources_not_tagged_now", "tagged_cost_total", "cost_currency", "monthly_cost"):
        assert summary[field] is None, field
    assert summary["tagged_resources"] == 3
    assert all(r["has_cost"] is None and r["cost_by_month"] is None for r in evidence["results"]["tagged_resources"])


def test_another_401_is_not_read(env, tmp_path):
    env([Resp(401, {"error": {"code": "InvalidAuthenticationToken", "message": "The access token is invalid."}})])
    code, evidence, _ = run(tmp_path)
    assert code == 1 and evidence["summary"]["cost_query"] == "not_read"


@pytest.mark.parametrize("bad_page", [
    {"properties": {"rows": []}},
    {"error": "nope"},
    page([[1.0, "not a date", VAULT, "USD"]]),
    {"properties": {"nextLink": None, "rows": [[1.0, VAULT]], "columns": [{"name": "Cost"}, {"name": "ResourceId"}]}},
])
def test_a_malformed_page_is_not_read(env, tmp_path, bad_page):
    env([bad_page])
    code, evidence, _ = run(tmp_path)
    assert code == 1 and evidence["summary"]["cost_query"] == "not_read"
    assert evidence["summary"]["tagged_cost_total"] is None


def test_paging_that_repeats_a_link_fails(env, tmp_path):
    link = f"{QUERY_URL}?api-version=2025-03-01&$skiptoken=same"
    env([page([], next_link=link), page([], next_link=link)])
    code, evidence, status = run(tmp_path)
    assert code == 1 and evidence["summary"]["cost_query"] == "not_read"
    assert "did not terminate" in status["error"]


def test_a_next_link_off_arm_gets_no_token(env, tmp_path):
    fake = env([page([], next_link="https://evil.example/subscriptions/x/query?$skiptoken=1")])
    code, evidence, _ = run(tmp_path)
    assert code == 1 and evidence["summary"]["cost_query"] == "not_read"
    assert len(fake.cost.calls) == 1


def test_throttling_waits_for_the_cost_management_hint(env, tmp_path):
    hint = {"x-ms-ratelimit-microsoft.costmanagement-qpu-retry-after": "7"}
    fake = env([Resp(429, {"error": {"code": "429", "message": "Too many requests"}}, hint), page([])])
    code, evidence, _ = run(tmp_path)
    assert code == 0 and evidence["summary"]["cost_query"] == "read"
    assert fake.sleeps == [7.0]


@pytest.mark.parametrize("setting", [None, "", "   "])
def test_tag_unset_reads_nothing_and_fails_as_bad_config(env, tmp_path, monkeypatch, setting):
    fake = env([])
    if setting is None:
        monkeypatch.delenv(spend.TAG_ENV)
    else:
        monkeypatch.setenv(spend.TAG_ENV, setting)
    code, evidence, status = run(tmp_path)
    summary = evidence["summary"]
    assert code == 1 and status["code"] == "bad_config" and spend.TAG_ENV in status["error"]
    assert summary["security_tag"] is None
    assert summary["resource_read"] == "not_configured" and summary["cost_query"] == "not_configured"
    figures = {k: v for k, v in summary.items() if k not in ("resource_read", "cost_query", "lookback_months",
                                                             "window_start", "window_end")}
    assert set(figures.values()) == {None}
    assert fake.cost.calls == [] and fake.graph.requests == []


@pytest.mark.parametrize("setting", ["Purpose", "Purpose=", "Purpose=Sec*", "=Security", '"Purpose=Security'])
def test_a_malformed_tag_fails_as_bad_config(env, tmp_path, monkeypatch, setting):
    fake = env([])
    monkeypatch.setenv(spend.TAG_ENV, setting)
    code, evidence, status = run(tmp_path)
    assert code == 1 and status["code"] == "bad_config"
    assert evidence["summary"]["cost_query"] == "not_configured" and evidence["summary"]["security_tag"] is None
    assert fake.cost.calls == []


def test_a_quoted_tag_with_spaces(env, tmp_path, monkeypatch):
    rows = [graph_row(f"/subscriptions/{SUB}"), graph_row(VAULT, {"Cost Center": "Security Ops"})]
    fake = env([page([])], rows=rows)
    monkeypatch.setenv(spend.TAG_ENV, '"Cost Center"="Security Ops"')
    code, evidence, _ = run(tmp_path)
    assert code == 0 and evidence["summary"]["tagged_resources"] == 1
    assert evidence["summary"]["security_tag"] == "Cost Center=Security Ops"
    assert fake.cost.calls[0]["body"]["dataset"]["filter"]["tags"] == {
        "name": "Cost Center", "operator": "In", "values": ["Security Ops"]}


def test_more_than_one_currency_leaves_the_totals_null(env, tmp_path):
    env([page([[1.0, billing(0), VAULT, "USD"], [2.0, billing(0), FIREWALL, "EUR"]])])
    code, evidence, _ = run(tmp_path)
    summary = evidence["summary"]
    assert code == 0
    assert summary["tagged_cost_total"] is None and summary["cost_currency"] is None
    assert [m["cost"] for m in summary["monthly_cost"]] == [None, None, None]
    assert summary["tagged_resources_with_cost"] == 2


@pytest.mark.parametrize("setting,months,code", [("1", 1, 0), ("12", 12, 0), ("40", 12, 0), ("0", 3, 1), ("x", 3, 1)])
def test_lookback_months_setting(env, tmp_path, monkeypatch, setting, months, code):
    fake = env([page([])])
    monkeypatch.setenv(spend.MONTHS_ENV, setting)
    got, evidence, _ = run(tmp_path)
    assert got == code and evidence["summary"]["lookback_months"] == months
    assert len(evidence["summary"]["monthly_cost"]) == months
    assert fake.cost.calls[0]["body"]["timePeriod"]["from"] == f"{month(months - 1)}-01T00:00:00Z"


def test_the_window_crosses_a_year():
    assert spend.month_start(date(2026, 2, 10), 2) == date(2025, 12, 1)
    assert spend.month_start(date(2026, 1, 31), 12) == date(2025, 1, 1)


def test_a_month_before_the_window_is_listed_so_the_months_add_up(env, tmp_path):
    # Anniversary billing: a billing period that starts before the window comes back under its own month.
    env([page([[40.0, billing(3), VAULT, "USD"], [10.0, billing(1), VAULT, "USD"]])])
    code, evidence, _ = run(tmp_path)
    summary = evidence["summary"]
    assert code == 0 and summary["tagged_cost_total"] == 50.0
    assert [m["month"] for m in summary["monthly_cost"]] == [month(3), month(2), month(1), month(0)]
    assert sum(m["cost"] for m in summary["monthly_cost"]) == pytest.approx(summary["tagged_cost_total"])
    assert summary["monthly_cost"][0] == {"month": month(3), "cost": 40.0}


@pytest.mark.parametrize("value,expected", [
    ("2026-11-01T00:00:00", "2026-11"), ("2026-11-01T00:00:00Z", "2026-11"), (20261105, "2026-11"), ("20261105", "2026-11"),
])
def test_month_column_forms(value, expected):
    assert spend.month_of(value) == expected


def test_daily_style_usage_date_column_is_read(env, tmp_path):
    day = int(f"{month(0).replace('-', '')}05")
    env([page([[4.0, day, VAULT, "USD"]], date_col="UsageDate")])
    code, evidence, _ = run(tmp_path)
    assert code == 0 and evidence["summary"]["monthly_cost"][-1] == {"month": month(0), "cost": 4.0}

"""The summary's availability and rate-limit alert fields agree with the validators and change none of their verdicts."""

from __future__ import annotations

import importlib.util
import json
import random
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from framework.config_loader import _parse_fetcher
from framework.contract import InvocationResult
from framework.envelope import wrap_outputs
from framework.validator_eval import node_available
from framework.validators import discover_validators

REPO_ROOT = Path(__file__).resolve().parent.parent
AZURE = REPO_ROOT / "fetchers" / "azure"
sys.path.insert(0, str(AZURE / "_shared"))

from resource_exclusions import ENV  # noqa: E402

spec = importlib.util.spec_from_file_location("azure_alert_rules_watched", AZURE / "alert_rules" / "fetcher.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
routing = sys.modules["alert_routing"]

needs_node = pytest.mark.skipif(not node_available(), reason="the validators' regexes need node")
SET = "EVD-AZURE-ALERT-RULES"
VALIDATORS = {k: v for k, v in discover_validators(REPO_ROOT).items() if SET in v.evidence_sets}
AVAILABILITY_ROUTED = "azure_availability_alert_routed"
RATE_LIMIT_ROUTED = "azure_rate_limit_alert_routed"
NONE_UNROUTED = "azure_availability_rate_limit_alerts_none_unrouted"
FETCHER = _parse_fetcher(yaml.safe_load((AZURE / "alert_rules/fetcher.yaml").read_text()), AZURE / "alert_rules")

RG = "/subscriptions/s1/resourceGroups/rg1"
SCOPE = f"{RG}/providers/x/y/z"
GOOD, OFF, FAR = (f"{RG}/providers/microsoft.insights/actionGroups/{n}" for n in ("good", "off", "far"))
METRIC, LOG, SMART = (path for _, _, path, _ in m.SOURCES)
EMAIL = [{"name": "ops", "emailAddress": "ops@example.com", "status": "Enabled"}]
GROUPS = [{"id": GOOD, "name": "good", "properties": {"enabled": True, "emailReceivers": EMAIL}},
          {"id": OFF, "name": "off", "properties": {"enabled": False, "emailReceivers": EMAIL}}]
NEW_FIELDS = set(m.summarize_watched_alerts([], {"alert_rules": True}))

# Text that would match a validator if the evidence held it unescaped.
NAMES = ["plain", "Availability alert", 'the "availability" of 429', '"enabled": false, "evaluation_frequency": null',
         '"suppressed": true', '"routes_to_enabled_receiver": false', '"action_group_ids"', '"metricName": "Availability"',
         f'"kind": "{m.WEBTEST_KIND}"', "back\\slash", "caf\u00e9"]
METRICS = ["Availability", "VipAvailability", "availabilityResults/availabilityPercentage", "AVAILABILITY", "HealthCheckStatus",
           "OriginHealthPercentage", "UnhealthyHostCount", "unHealthyHostCount", "WebApplicationFirewallRequestCount",
           "AzwafCustomRule", "ThrottledRequests", "UserErrorThrottle", "RateLimit", "Rate Limit", "\rateLimit",
           'a "Availability"', 'Availability "a"', "CpuPercentage", "Http429", None]
QUERIES = ["availabilityResults | count", "AvailabilityResults", 'where x == "a"\n| union availabilityResults', "availability",
           "AGWFirewallLogs", "AzureDiagnostics | where Category == \"ApplicationGatewayFirewallLog\"", "rate-limit", "\rate limit",
           "\throttle", "throttled", "status == 429", "status == 4290", "\ua429", "\u0429", "where code in (\"429\")", "rate  limit",
           "FrontDoorWebApplicationFirewallLog", "Heartbeat | summarize count()", "\\", None]
PROCESSING = [("RemoveAllActionGroups", {}), ("RemoveAllActionGroups", {"conditions": [{"field": "Severity"}]}),
              ("RemoveAllActionGroups", {"enabled": False}), ("RemoveAllActionGroups", {"scopes": [f"{SCOPE}/child"]}),
              ("AddActionGroups", {}), ("AddActionGroups", {"conditions": [{"field": "Severity"}]})]


def alert(path, name="a", condition=(), enabled=True, groups=(GOOD,), scope=SCOPE, rg=RG, kind=None):
    """One raw rule as ARM returns it; condition holds metric names or queries."""
    raw = {"id": f"{rg}/providers/{path}/{name}", "name": name}
    props = {"severity": 2, "description": name}
    if path == METRIC:
        criteria = {"odata.type": kind or "Microsoft.Azure.Monitor.SingleResourceMultipleMetricCriteria"}
        if kind != m.WEBTEST_KIND:  # as in Azure; with metric conditions too, a disabled one matches NONE_UNROUTED twice
            criteria["allOf"] = [{"name": name, "metricName": c, "threshold": 1} for c in condition]
        props |= {"enabled": enabled, "scopes": [scope], "criteria": criteria, "evaluationFrequency": "PT5M",
                  "actions": [{"actionGroupId": g} for g in groups]}
    elif path == LOG:
        raw["kind"] = kind or "LogAlert"
        props |= {"enabled": enabled, "scopes": [scope], "criteria": {"allOf": [{"query": c} for c in condition]},
                  "actions": {"actionGroups": list(groups)}}
    else:
        props |= {"state": "Enabled" if enabled else "Disabled", "scope": [scope], "detector": {"id": kind or "Failures"},
                  "actionGroups": {"groupIds": list(groups)}}
    return path, {**raw, "properties": props}


def processing_rule(action="RemoveAllActionGroups", name="p", **props):
    added = {"actionGroupIds": [GOOD]} if action == "AddActionGroups" else {}
    return {"id": f"{RG}/providers/Microsoft.AlertsManagement/actionRules/{name}", "name": name,
            "properties": {"enabled": True, "scopes": [SCOPE], "actions": [{"actionType": action, **added}], **props}}


def random_run(rng):
    rules = []
    for i in range(rng.randint(0, 7)):
        path = rng.choice([METRIC, METRIC, METRIC, LOG, LOG, SMART])
        kind = {METRIC: m.WEBTEST_KIND, LOG: "LogToMetric", SMART: "Other"}[path] if rng.random() < 0.25 else None
        rules.append(alert(
            path, f"{rng.choice(NAMES)} {i}", rng.choices(METRICS if path == METRIC else QUERIES, k=rng.randint(0, 3)),
            enabled=rng.random() < 0.7, groups=rng.choice([[GOOD], [GOOD], [GOOD, OFF], [OFF], [FAR], [FAR, OFF], []]),
            scope=rng.choice([SCOPE, f"{RG}/providers/x/y/other"]), kind=kind))
    processing = [processing_rule(action, f"p{i}", **props)
                  for i, (action, props) in enumerate(rng.sample(PROCESSING, rng.choice([0, 0, 1, 1, 2])))]
    return rules, processing


def collect(monkeypatch, out, rules, processing=(), refuse=(), patterns=None):
    """Run the fetcher on made-up answers and return the finished evidence file: what the runner wrote around its payload."""
    def answer(name, value):
        if name in refuse:
            raise PermissionError("(AuthorizationFailed) 403")
        return value

    def fetch(rest, gid):
        raise type("NotFound", (Exception,), {"status_code": 404})()

    monkeypatch.setattr(m, "load_dotenv", lambda: None)
    monkeypatch.setattr(m, "resolve_subscription", lambda c: {"subscription_id": "s1", "subscription_source": "env"})
    monkeypatch.setattr(m, "credential", lambda: object())
    monkeypatch.setattr(m, "provider_registration_status", lambda *a: "registered")
    monkeypatch.setattr(m, "arm_rest_client", lambda cred: object())
    monkeypatch.setattr(m, "list_all", lambda rest, path, api, **_: answer(
        path.rsplit("/", 1)[1], {"items": [r for p, r in rules if path.endswith(p)], "pages": 1}))
    monkeypatch.setattr(m, "collect_action_groups", lambda rest, sub: answer(
        "actionGroups", {"groups": [routing.action_group_record(g) for g in GROUPS]}))
    monkeypatch.setattr(m, "collect_processing_rules", lambda rest, sub, now: answer(
        "actionRules", {"rules": [routing.processing_rule_record(p, now) for p in processing]}))
    monkeypatch.setattr(routing, "fetch_action_group", fetch)
    monkeypatch.setenv("EVIDENCE_DIR", str(out))
    monkeypatch.delenv("FETCHER_STATUS_FILE", raising=False)
    monkeypatch.delenv(ENV, raising=False)
    if patterns:
        monkeypatch.setenv(ENV, patterns)
    code = m.main()
    name = "azure_alert_rules_s1.json"
    wrap_outputs(InvocationResult(FETCHER.name, FETCHER.version, {}, "t", "t", 0.1, code, "", "", [name]), FETCHER, "run", out)
    return (out / name).read_text()


def summary_of(text):
    return json.loads(text)["payload"]["summary"]


def matches(texts):
    """Per text and validator: how often its regex matches, and the first match's groups. One node process for all."""
    script = """
      const {regexes, texts} = JSON.parse(require("fs").readFileSync(0, "utf8"));
      const read = (r, t) => { const all = [...t.matchAll(new RegExp(r, "gs"))]; return [all.length, all[0]?.slice(1) ?? []]; };
      console.log(JSON.stringify(texts.map(t => Object.fromEntries(Object.entries(regexes).map(([k, r]) => [k, read(r, t)])))));
    """
    regexes = {k: v.regex for k, v in VALIDATORS.items()}
    done = subprocess.run(["node", "-e", script], input=json.dumps({"regexes": regexes, "texts": texts}),
                          capture_output=True, text=True, timeout=120, check=True)
    return json.loads(done.stdout)


@pytest.fixture(scope="module")
def generated(tmp_path_factory):
    rng = random.Random(1)
    with pytest.MonkeyPatch.context() as mp:
        return [collect(mp, tmp_path_factory.mktemp("run"), *random_run(rng)) for _ in range(400)]


def test_definitions_are_the_validators_own():
    for watched, key in ((m.AVAILABILITY, AVAILABILITY_ROUTED), (m.RATE_LIMIT, RATE_LIMIT_ROUTED)):
        for field, pattern in m.WATCHED_CONDITIONS[watched].items():
            for regex in (VALIDATORS[key].regex, VALIDATORS[NONE_UNROUTED].regex):
                assert rf'"{field}":\s*{pattern}' in regex


@needs_node
def test_counts_are_the_validators_match_counts(generated):
    seen = set()
    for text, found in zip(generated, matches(generated), strict=True):
        s = summary_of(text)
        assert s["availability_rate_limit_alerts_not_working"] == found[NONE_UNROUTED][0], text
        assert s["availability_alerts_working"] == found[AVAILABILITY_ROUTED][0], text
        assert s["rate_limit_alerts_working"] == found[RATE_LIMIT_ROUTED][0], text
        listed = s["availability_rate_limit_alerts_not_working_list"]
        assert len(listed) == s["availability_rate_limit_alerts_not_working"]
        seen |= {reason for a in listed for reason in a["reasons"]} | {tuple(a["watches"]) for a in listed}
        seen |= {k for k in ("availability_alerts_working", "rate_limit_alerts_working") if s[k]}
    assert seen == {
        "disabled", "not routed to an enabled receiver", "routing not known", "suppressed", "suppression not known",
        (m.AVAILABILITY,), (m.RATE_LIMIT,), (m.AVAILABILITY, m.RATE_LIMIT), "availability_alerts_working", "rate_limit_alerts_working"}


@needs_node
def test_new_fields_change_no_validator_of_the_set(generated):
    fullest = max((summary_of(t) for t in generated), key=lambda s: s["availability_rate_limit_alerts_not_working"])
    evidence = [json.loads(t) for t in generated]
    evidence.append({"metadata": {"exit_code": 0}, "payload": json.loads((AZURE / "alert_rules/sample.json").read_text())["payload"]})
    for name in (f"set_{SET}", *(k for k in VALIDATORS if k != "azure_collection_succeeded")):
        path = REPO_ROOT / "validators/_cases" / f"{name}.yaml"
        evidence += [json.loads(c["artifact"]) for c in yaml.safe_load(path.read_text())["cases"]]
    before, after = [], []
    for doc in evidence:
        payload = doc["payload"]
        old = {k: v for k, v in payload.get("summary", {}).items() if k not in NEW_FIELDS}
        new = {**{k: fullest[k] for k in NEW_FIELDS}, **payload.get("summary", {})}
        before.append(json.dumps({**doc, "payload": {**payload, "summary": old}}, indent=2))
        after.append(json.dumps({**doc, "payload": {**payload, "summary": dict(sorted(new.items()))}}, indent=2))
    assert before != after and matches(before) == matches(after)


@pytest.mark.parametrize("kwargs, processing, reasons", [
    ({"enabled": False}, [], ["disabled"]),
    ({"groups": [OFF]}, [], ["not routed to an enabled receiver"]),
    ({"groups": [FAR]}, [], ["routing not known"]),
    ({}, [processing_rule()], ["suppressed"]),
    ({}, [processing_rule(conditions=[{"field": "Severity"}])], ["suppression not known"]),
    ({"enabled": False, "groups": []}, [processing_rule()], ["disabled", "not routed to an enabled receiver", "suppressed"]),
])
def test_each_alert_is_named_with_every_reason(monkeypatch, tmp_path, kwargs, processing, reasons):
    rules = [alert(METRIC, "bad", ["Availability"], **kwargs),
             alert(METRIC, "good", ["Availability"], scope=f"{RG}/providers/x/y/other"), alert(METRIC, "cpu", ["Cpu"], enabled=False)]
    s = summary_of(collect(monkeypatch, tmp_path, rules, processing))
    assert {k: s[k] for k in NEW_FIELDS} == {
        "availability_alerts": 2, "availability_alerts_working": 1, "rate_limit_alerts": 0, "rate_limit_alerts_working": 0,
        "availability_rate_limit_alerts_not_working": 1, "availability_rate_limit_alerts_not_working_list": [
            {"id": rules[0][1]["id"], "name": "bad", "watches": ["availability"], "reasons": reasons}]}


@pytest.mark.parametrize("refused", ["metricAlerts", "scheduledQueryRules", "actionGroups", "actionRules"])
def test_an_unread_list_gives_null(monkeypatch, tmp_path, refused):
    text = collect(monkeypatch, tmp_path, [alert(METRIC, condition=["Availability"]), alert(LOG, condition=["429"])], refuse=[refused])
    s = summary_of(text)
    assert json.loads(text)["metadata"]["exit_code"] == 1
    totals = {"availability_alerts", "rate_limit_alerts"}
    assert {s[k] for k in totals} == ({1} if refused.startswith("action") else {None})
    assert {k: s[k] for k in NEW_FIELDS - totals} == dict.fromkeys(NEW_FIELDS - totals)


def test_no_alerts_reads_as_zero_and_an_empty_list(monkeypatch, tmp_path):
    s = summary_of(collect(monkeypatch, tmp_path, []))
    listed = "availability_rate_limit_alerts_not_working_list"
    assert {k: s[k] for k in NEW_FIELDS} == {**dict.fromkeys(NEW_FIELDS, 0), listed: []}


def test_excluded_rules_stay_out(monkeypatch, tmp_path):
    rules = [alert(METRIC, "in", ["Availability"], enabled=False),
             alert(METRIC, "out", ["Availability"], enabled=False, rg="/subscriptions/s1/resourceGroups/rg-out")]
    s = summary_of(collect(monkeypatch, tmp_path, rules, patterns="rg:rg-out"))
    assert s["availability_alerts"] == 1 and s["excluded_alert_rules"] == 1
    assert [a["name"] for a in s["availability_rate_limit_alerts_not_working_list"]] == ["in"]

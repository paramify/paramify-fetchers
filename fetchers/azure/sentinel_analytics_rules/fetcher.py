#!/usr/bin/env python3
"""Microsoft Sentinel analytics (detection) rules per workspace: enabled state, queries, the tables each reads, and whether those tables get data."""

import hashlib
import logging
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from azure_rest import (  # noqa: E402
    LAW_API,
    SI_API,
    SI_PREVIEW_API,
    int_config,
    iso_duration_days,
    parse_time,
    run_workspaces,
)
from sentinel_ingestion import (  # noqa: E402
    ALERT_PRODUCTS_QUERY,
    ALERTS_TABLE,
    DEFAULT_WINDOW_DAYS,
    DEFENDER_XDR_CARRIES,
    INGESTION_QUERY,
    NON_SOURCE_TABLES,
    WINDOW_ENV,
)

NAME = "azure_sentinel_analytics_rules"
# Detection queries routinely hold text a web firewall refuses (/etc/passwd, <script, ; rm -rf), which would cost
# the whole evidence file, so the full text is opt-in; the hash and length identify each query without it.
QUERY_TEXT_ENV = "SENTINEL_RULE_QUERY_TEXT"
# Alert connections the tenant confirms, for ones the data connectors API doesn't list (a tenant-based connector).
CONFIRMED_ENV = "SENTINEL_CONFIRMED_ALERT_CONNECTIONS"
FUSION_TEMPLATE = "f71aba3d-28fb-450b-b192-4e76a83015c8"
INCIDENT_CREATION = "MicrosoftSecurityIncidentCreation"
# Kinds with no query of their own: their template's connectors are optional signals, not tables the rule needs.
NO_QUERY_KINDS = frozenset({"Fusion", "MLBehaviorAnalytics", "ThreatIntelligence"})
# Each product an incident-creation rule can filter on, and the kind of the connection that sends its alerts.
ALERT_PRODUCT_KINDS = {
    "azure active directory identity protection": "AzureActiveDirectory",
    "azure advanced threat protection": "AzureAdvancedThreatProtection",
    "azure security center": "AzureSecurityCenter",
    "azure security center for iot": "IOT",
    "microsoft cloud app security": "MicrosoftCloudAppSecurity",
    "microsoft defender advanced threat protection": "MicrosoftDefenderAdvancedThreatProtection",
    "office 365 advanced threat protection": "OfficeATP",
}
# Defender XDR's connection (only the preview listing returns it) carries the alerts of the kinds in DEFENDER_XDR_CARRIES.
DEFENDER_XDR = "MicrosoftThreatProtection"

# Verbatim strings (@"…") escape only a doubled quote, so a trailing backslash still closes them.
_KQL_TOKEN = re.compile(
    r"//[^\n]*|```.*?```|@\"[^\"\n]*(?:\"\"[^\"\n]*)*\"|@'[^'\n]*(?:''[^'\n]*)*'|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|[A-Za-z_]\w*|\S",
    re.S,
)
_CUSTOM_TABLE = re.compile(r"\w+_CL$")
_IDENTIFIER = re.compile(r"[A-Za-z_]\w*$")
_SOURCE_AFTER = {None, "|", ";", ")", ",", "}", "on"}
_SOURCE_BEFORE = {None, ";", "{", "union", "join", "lookup"}
_TABULAR_CALLS = {"materialize", "toscalar", "union", "join", "lookup", "in"}
_OPERATOR_PARAMS = {"kind", "isfuzzy", "withsource"}
_LITERALS = {"true", "false", "null"}

logger = logging.getLogger(NAME)


def project_rule(rule: Dict[str, Any]) -> Dict[str, Any]:
    props = rule.get("properties") or {}
    incident = props.get("incidentConfiguration") or {}
    query = props.get("query")
    return {
        "id": rule.get("id"),
        "name": rule.get("name"),
        "display_name": props.get("displayName"),
        "kind": rule.get("kind"),
        "enabled": props.get("enabled"),
        "severity": props.get("severity"),
        "tactics": props.get("tactics") or [],
        "techniques": props.get("techniques") or [],
        "alert_rule_template_name": props.get("alertRuleTemplateName"),
        "template_version": props.get("templateVersion"),
        "last_modified_utc": props.get("lastModifiedUtc"),
        "query_frequency": props.get("queryFrequency"),
        "query_period": props.get("queryPeriod"),
        "trigger_operator": props.get("triggerOperator"),
        "trigger_threshold": props.get("triggerThreshold"),
        "creates_incidents": incident.get("createIncident"),
        "product_filter": props.get("productFilter"),
        "query": query,
        # Identify the query without its text, which can hold strings a WAF refuses (paths, script tags, shell).
        "query_sha256": hashlib.sha256(query.encode("utf-8")).hexdigest() if isinstance(query, str) else None,
        "query_length": len(query) if isinstance(query, str) else None,
        "suppression_enabled": props.get("suppressionEnabled"),
        "suppression_duration": props.get("suppressionDuration"),
    }


def merge_rules(stable: List[Dict[str, Any]], preview: List[Dict[str, Any]] | None) -> List[Dict[str, Any]]:
    """Union by rule id, preferring the stable shape; `seen_in` says which listing returned each."""
    merged: Dict[str, Dict[str, Any]] = {}
    for rule in stable:
        merged[(rule.get("id") or rule.get("name") or "").lower()] = {**project_rule(rule), "seen_in": ["stable"]}
    for rule in preview or []:
        key = (rule.get("id") or rule.get("name") or "").lower()
        if key in merged:
            merged[key]["seen_in"].append("preview")
        else:
            merged[key] = {**project_rule(rule), "seen_in": ["preview"]}
    return sorted(merged.values(), key=lambda r: ((r["kind"] or ""), (r["display_name"] or ""), (r["name"] or "")))


def _is_source(toks: List[str], i: int) -> bool:
    """Whether toks[i] stands where a tabular source goes rather than a column (`Operation` is both)."""
    at = lambda j: toks[j] if 0 <= j < len(toks) else None  # noqa: E731
    if at(i + 1) not in _SOURCE_AFTER:
        return False
    prev = at(i - 1)
    if prev in _SOURCE_BEFORE or (prev == "=" and at(i - 3) == "let") or (at(i - 2) == "=" and at(i - 3) in _OPERATOR_PARAMS):
        return True
    if prev == "(":
        before = at(i - 2)
        return before is None or not re.match(r"\w", before) or before in _TABULAR_CALLS or (at(i - 3) == "=" and at(i - 4) in _OPERATOR_PARAMS)
    if prev == ",":
        j = i - 1
        while j >= 0 and toks[j] not in {"|", ";", "(", ")", "union"}:
            j -= 1
        return at(j) == "union" or (at(j) == "(" and at(j - 1) == "in")
    return False


def _unlisted_table(toks: List[str], i: int, skip: Set[str]) -> bool:
    """A name the workspace doesn't list, standing where only a table can: a table it never provisioned. `in (…)`
    lists tables only after find or search, and `= (…)` holds one only in a let."""
    tok = toks[i]
    if not _IDENTIFIER.match(tok) or tok.startswith("_") or tok.lower() in _LITERALS or tok in skip:
        return False
    if (i > 0 and toks[i - 1] == ".") or not _is_source(toks, i):
        return False
    at = lambda j: toks[j] if 0 <= j < len(toks) else None  # noqa: E731
    opener = i - 1
    if at(opener) == ",":
        while opener >= 0 and toks[opener] not in {"|", ";", "(", ")", "union"}:
            opener -= 1
    if at(opener) != "(":
        return True
    before = at(opener - 1)
    if before == "in":
        j = opener - 2
        while j >= 0 and toks[j] not in {"|", ";"}:
            if toks[j] in {"find", "search"}:
                return True
            j -= 1
        return False
    if before == "=":
        return at(opener - 3) == "let"
    return before is None or bool(re.match(r"\w", before))


def _call_name(toks: List[str], i: int) -> Optional[str]:
    """The name called with toks[i] among its arguments, if any."""
    depth = 0
    for j in range(i - 1, -1, -1):
        if toks[j] == ")":
            depth += 1
        elif toks[j] == "(":
            if depth == 0:
                return toks[j - 1] if j > 0 else None
            depth -= 1
    return None


def _tokens(query: Optional[str]) -> Tuple[List[str], Set[int]]:
    """KQL tokens without comments, and the positions of bracket-quoted names (['T']) read as bare names."""
    raw = [t for t in _KQL_TOKEN.findall(query or "") if not t.startswith("//")]
    toks: List[str] = []
    quoted: Set[int] = set()
    i = 0
    while i < len(raw):
        name = raw[i + 1].strip("\"'") if raw[i] == "[" and i + 2 < len(raw) and raw[i + 2] == "]" else ""
        if raw[i + 1:i + 2] and raw[i + 1][0] in "\"'" and _IDENTIFIER.match(name):
            quoted.add(len(toks))
            toks.append(name)
            i += 3
            continue
        toks.append(raw[i])
        i += 1
    return toks, quoted


def _binding_positions(toks: List[str]) -> Set[int]:
    """Where the query names a column or result rather than reading one: mv-expand and mv-apply targets,
    `as` names and the withsource= column."""
    at: Set[int] = set()
    for k, tok in enumerate(toks):
        if (tok in {"expand", "apply"} and toks[k - 2:k] == ["mv", "-"]) or (tok == "as" and k > 0 and toks[k - 1] == "|"):
            j = k + 1
            while j < len(toks) and toks[j] not in {"|", ";", "on"}:
                at.add(j)
                j += 1
        if tok == "withsource" and toks[k + 1:k + 2] == ["="] and k + 2 < len(toks):
            at.add(k + 2)
    return at


def query_tables(
    query: Optional[str], tables: Set[str], columns: Set[str], workspace_functions: Optional[Set[str]] = None
) -> List[str]:
    """Local workspace tables a KQL query names, in code or as a string passed to table() or a function it defines.

    Given the workspace's functions, a name it doesn't list counts too where only a table can stand."""
    toks, quoted = _tokens(query)
    functions = {toks[k + 1] for k in range(len(toks) - 3) if toks[k] == "let" and toks[k + 2] == "=" and toks[k + 3] == "("}
    binding = _binding_positions(toks)
    # Names the query assigns, declares or binds (`extend X =`, `let X =`, `datatable(X:string)`, `mv-expand X`) count
    # only where a table can stand; so does a bracket-quoted name, which can be an index.
    ambiguous = columns | {toks[k] for k in range(len(toks) - 1) if toks[k + 1] in {"=", ":"}} | {toks[k] for k in binding}
    unlisted = workspace_functions is not None
    skip = ambiguous | functions | (workspace_functions or set())
    found = set()
    for i, tok in enumerate(toks):
        if i in binding:
            continue
        listed = tok in tables or _CUSTOM_TABLE.match(tok)
        if i in quoted:
            if (listed or (unlisted and tok not in skip)) and _is_source(toks, i):
                found.add(tok)
        elif tok[0] in "\"'@`":
            literal = tok.lstrip("@").strip("\"'`")
            argument = i > 0 and toks[i - 1] in {"(", ","} and i + 1 < len(toks) and toks[i + 1] in {")", ","}
            call = _call_name(toks, i) if argument else None
            if call in functions | {"table"} and (literal in tables or _CUSTOM_TABLE.match(literal)):
                found.add(literal)
            elif call == "table" and unlisted and _IDENTIFIER.match(literal):
                found.add(literal)
        elif listed and (i == 0 or toks[i - 1] != "."):
            if tok not in ambiguous or _is_source(toks, i):
                found.add(tok)
        elif unlisted and _unlisted_table(toks, i, skip):
            found.add(tok)
    return sorted(found)


def template_tables(template: Optional[Dict[str, Any]], workspace_functions: Optional[Set[str]] = None) -> List[str]:
    """The template's requiredDataConnectors dataTypes, `SecurityAlert (ASC)` read as SecurityAlert. They name
    tables, so one the workspace doesn't list is a table it never provisioned; `_`-prefixed parsers aren't tables."""
    connectors = ((template or {}).get("properties") or {}).get("requiredDataConnectors") or []
    names = {dt.split(" (")[0].strip() for c in connectors for dt in c.get("dataTypes") or [] if isinstance(dt, str)}
    return sorted(
        n for n in names if _IDENTIFIER.match(n) and not n.startswith("_") and n not in (workspace_functions or set())
    )


def rule_tables(
    rule: Dict[str, Any], tables: Set[str], columns: Set[str], templates: Dict[str, Dict[str, Any]],
    workspace_functions: Optional[Set[str]] = None,
) -> Tuple[Optional[List[str]], Optional[str]]:
    """(tables read, where that came from): the query, else the template, else unknown."""
    if rule.get("kind") == INCIDENT_CREATION:
        return [ALERTS_TABLE], "alert_product"
    found = query_tables(rule.get("query"), tables, columns, workspace_functions)
    if found:
        return found, "query"
    if rule.get("kind") in NO_QUERY_KINDS:
        return None, None
    found = template_tables(templates.get(rule.get("alert_rule_template_name") or ""), workspace_functions)
    if found:
        return found, "template"
    return None, None


def tables_without_data(
    rule: Dict[str, Any], ingested: Optional[Dict[str, Any]], products: Optional[Dict[str, Any]]
) -> Optional[List[str]]:
    """Tables read that got nothing in the window; an incident-creation rule needs its product's alerts, a template rule any one source."""
    read = rule.get("tables_read")
    if read is None or ingested is None:
        return None
    if rule.get("kind") == INCIDENT_CREATION:
        if products is None:
            return None
        return [] if (rule.get("product_filter") or "").lower() in products else [ALERTS_TABLE]
    if rule.get("tables_from") == "template":
        return read if not any(t in ingested for t in read) else []
    return [t for t in read if t not in ingested]


def sends_alerts(connection: Dict[str, Any]) -> bool:
    alerts = ((connection.get("properties") or {}).get("dataTypes") or {}).get("alerts") or {}
    return (alerts.get("state") or "").lower() == "enabled"


def alert_connections(product: Optional[str], connections: List[Dict[str, Any]]) -> List[str]:
    """Kinds of the connections with alerts enabled that send a product's alerts: its own, or Defender XDR's."""
    kind = ALERT_PRODUCT_KINDS.get((product or "").lower())
    feeds = {kind, DEFENDER_XDR} if kind in DEFENDER_XDR_CARRIES else {kind}
    return sorted({c["kind"] for c in connections if kind and c.get("kind") in feeds and sends_alerts(c)})


def confirmed_connections(collector=None) -> Set[str]:
    """Connection kinds named in CONFIRMED_ENV. A kind that sends no product's alerts is recorded on `collector`, when
    given, which fails the run as bad_config; the whole setting is ignored, so nothing reads as confirmed on a typo."""
    raw = [k.strip() for k in (os.environ.get(CONFIRMED_ENV) or "").split(",") if k.strip()]
    known = {k.lower(): k for k in ALERT_PRODUCT_KINDS.values()}
    unknown = [k for k in raw if k.lower() not in known]
    if unknown:
        if collector is not None:
            collector.record(f"config {CONFIRMED_ENV}", ValueError(
                f"invalid setting {CONFIRMED_ENV}: {', '.join(repr(k) for k in unknown)} not a kind of connection that "
                f"sends an incident-creation product's alerts; expected any of {', '.join(sorted(known.values()))}; none used"))
        return set()
    return {known[k.lower()] for k in raw}


def quiet_rules(
    client, path: str, ws: Dict[str, Any], rules: List[Dict[str, Any]], collector, notes: List[str],
    confirmed: Optional[Set[str]] = None,
) -> Optional[List[Dict[str, Any]]]:
    """Enabled incident-creation rules whose product sent no alert while a connection sending its alerts has them
    enabled, or the tenant confirms the connection: no alert is normal for these. None when a rule isn't quiet by the
    connections read or confirmed and a listing failed."""
    missing = [
        r for r in rules
        if r.get("enabled") is True and r.get("kind") == INCIDENT_CREATION and r.get("tables_without_data")
    ]
    if not missing:
        return []
    stable = collector.guard(
        f"securityinsights.dataConnectors.list({ws['name']})", lambda: client.list(f"{path}/dataConnectors", SI_API)
    )
    preview = None
    try:
        preview = client.list(f"{path}/dataConnectors", SI_PREVIEW_API)
    except Exception as exc:  # noqa: BLE001 — only the preview lists Defender XDR, so a rule it may feed stays unknown
        notes.append(
            f"data connector listing at {SI_PREVIEW_API} failed, so an incident-creation rule Defender XDR may feed "
            f"reads as unknown rather than quiet: {exc}"
        )
    quiet = []
    # Kinds the API lists in any alert state: there the API answers, so the setting never overrides a Disabled one.
    listed = {c.get("kind") for c in (stable or []) + (preview or [])}
    for r in missing:
        through = alert_connections(r.get("product_filter"), (stable or []) + (preview or []))
        if through:
            own = ALERT_PRODUCT_KINDS[(r.get("product_filter") or "").lower()] in through
            quiet.append({
                "name": r["name"], "display_name": r["display_name"], "product_filter": r.get("product_filter"),
                "alerts_enabled_on": through,
                "reason": "its product sent no alert in the window, and "
                + ("its own connection" if own else "Defender XDR, which carries that product's alerts,")
                + " has alerts enabled",
            })
        elif (kind := ALERT_PRODUCT_KINDS.get((r.get("product_filter") or "").lower())) in (confirmed or ()) \
                and kind not in listed:
            quiet.append({
                "name": r["name"], "display_name": r["display_name"], "product_filter": r.get("product_filter"),
                "alerts_enabled_on": [kind], "confirmed_by_configuration": True,
                "reason": f"its product sent no alert in the window, and the {kind} connection is confirmed by the "
                "confirmed_alert_connections setting, not read from the API",
            })
        elif stable is None or preview is None:
            return None
    return quiet


def include_query_text() -> bool:
    return os.environ.get(QUERY_TEXT_ENV, "").strip().lower() in {"1", "true", "yes", "on"}


def is_fusion(rule: Dict[str, Any]) -> bool:
    return rule.get("kind") == "Fusion" or rule.get("alert_rule_template_name") == FUSION_TEMPLATE


# --- automation reach ---

# Rule kinds that always raise incidents, whatever incidentConfiguration says. ML behavior analytics and threat
# intelligence rules have no incident setting: Microsoft Learn says these built-in rules "generate high fidelity alerts
# and incidents", and the threat intelligence matching rule's alerts are grouped into incidents.
INCIDENT_KINDS = frozenset({"Fusion", INCIDENT_CREATION, "MLBehaviorAnalytics", "ThreatIntelligence"})
# Alert-triggered automation runs only for alerts from these kinds (Microsoft Learn: "Alert-triggered automation is
# available only for alerts created by Scheduled, NRT, and Microsoft security analytics rules").
ALERT_TRIGGER_KINDS = frozenset({"Scheduled", "NRT", INCIDENT_CREATION})
RULE_ID_PROPERTIES = frozenset({"incidentrelatedanalyticruleids", "alertanalyticruleids"})
IN_OPERATORS = frozenset({"equals", "contains"})
NOT_IN_OPERATORS = frozenset({"notequals", "notcontains"})


def _rule_key(value: Any) -> str:
    """An analytics rule reference as automation conditions hold it: its full ARM id (subscription, workspace and name),
    case-folded, so a rule with the same name in another workspace or subscription doesn't match."""
    return str(value or "").strip().rstrip("/").lower()


def rule_membership(values: List[str], rule: Dict[str, Any]) -> Optional[bool]:
    """Whether a rule-id condition's values name this rule: True on its full id, None when only a bare name or a rule
    with no id could match (the workspace and subscription can't be confirmed), else False."""
    rule_id, name = _rule_key(rule.get("id")), str(rule.get("name") or "").lower()
    uncertain = False
    for v in values:
        if "/" in v:
            if rule_id and v == rule_id:
                return True
            if not rule_id and v.rsplit("/", 1)[-1] == name:
                uncertain = True
        elif v == name:
            uncertain = True
    return None if uncertain else False


def _action_label(action: Dict[str, Any]) -> str:
    """An automation action's type, and for ModifyProperties what it sets: status and classification by value, other
    properties by name only. Owners, labels and task text are never copied."""
    kind = action.get("actionType") or "unknown"
    if kind != "ModifyProperties":
        return kind
    config = action.get("actionConfiguration") or {}
    parts = [f"{k}={config[k]}" for k in ("status", "classification", "severity") if config.get(k)]
    parts += [k for k in ("owner", "labels", "classificationReason", "classificationComment") if config.get(k)]
    return f"ModifyProperties({', '.join(parts)})" if parts else kind


def closes_only(actions: List[Dict[str, Any]]) -> bool:
    """True when every action only closes the incident (ModifyProperties setting status Closed), as an auto-close rule
    that silences a noisy detection does, or when there is no action at all: nothing responds to the match."""
    return all(a.get("actionType") == "ModifyProperties"
               and str((a.get("actionConfiguration") or {}).get("status") or "").lower() == "closed" for a in actions)


def automation_rule_record(raw: Dict[str, Any], now: datetime) -> Dict[str, Any]:
    """An automation rule as the reach check needs it: active, what triggers it, and its conditions with values."""
    props = raw.get("properties") or {}
    logic = props.get("triggeringLogic") or {}
    expiry = parse_time(logic.get("expirationTimeUtc"))
    conditions = []
    for c in logic.get("conditions") or []:
        cp = c.get("conditionProperties") or {}
        conditions.append({"type": c.get("conditionType"), "property": cp.get("propertyName"),
                           "operator": cp.get("operator"), "values": [_rule_key(v) for v in cp.get("propertyValues") or []]})
    return {
        "name": raw.get("name"),
        "display_name": props.get("displayName"),
        "active": logic.get("isEnabled") is True and not (expiry is not None and expiry <= now),
        "triggers_on": logic.get("triggersOn"),
        "triggers_when": logic.get("triggersWhen"),
        "conditions": conditions,
        "actions": [_action_label(a) for a in sorted(props.get("actions") or [], key=lambda a: a.get("order") or 0)],
        "closes_only": closes_only(props.get("actions") or []),
    }


def applies_to(automation: Dict[str, Any], rule: Dict[str, Any]) -> Optional[bool]:
    """Whether an automation rule runs when this analytics rule matches: True, False, or None when that depends on the
    alert's own data (a condition on severity, title, entities and so on), which no configuration read can settle."""
    if not automation["active"] or (automation["triggers_when"] or "").lower() != "created":
        return False
    if automation.get("closes_only"):
        return False  # it only closes the incident: nothing responds to the match
    on = (automation["triggers_on"] or "").lower()
    if on == "incidents":
        creates = True if rule.get("kind") in INCIDENT_KINDS else rule.get("creates_incidents")
        if creates is False:
            return False
        maybe = creates is None
    elif on == "alerts":
        if rule.get("kind") not in ALERT_TRIGGER_KINDS:
            return False
        maybe = False
    else:
        return False
    for c in automation["conditions"]:
        prop, op = (c["property"] or "").lower(), (c["operator"] or "").lower()
        if (c["type"] or "").lower() == "property" and prop in RULE_ID_PROPERTIES and op in IN_OPERATORS | NOT_IN_OPERATORS:
            named = rule_membership(c["values"], rule)
            if named is None:
                maybe = True
            elif named != (op in IN_OPERATORS):
                return False
        else:
            maybe = True
    return None if maybe else True


def automation_reach(rule: Dict[str, Any], automations: List[Dict[str, Any]]) -> Dict[str, Any]:
    verdicts = [(a, applies_to(a, rule)) for a in automations]
    label = lambda a: a["display_name"] or a["name"] or ""  # noqa: E731
    sure = sorted(label(a) for a, v in verdicts if v is True)
    maybe = sorted(label(a) for a, v in verdicts if v is None)
    return {"reaches_automation": True if sure else None if maybe else False,
            "automation_rules": sure, "automation_rules_possibly": maybe,
            # What each matched automation rule does, so a reader sees a playbook apart from a task or a property change.
            # A flat list of "<automation rule>: <action>" strings, not an object: validators' lookaheads scan a rule
            # record without crossing a brace, and two automation rules with the same name stay apart.
            # Sorted by automation rule, each rule's actions in the order they run.
            "automation_rule_actions": [f"{label(a)}: {act}" for a, v in sorted(verdicts, key=lambda av: label(av[0]))
                                        if v is not False for act in a["actions"]]}


def reach_summary(rules: List[Dict[str, Any]], automations_read: bool) -> Dict[str, Any]:
    enabled = [r for r in rules if r.get("enabled") is True]
    if not automations_read:
        return {"rules_reaching_automation": None, "rules_possibly_reaching_automation": None,
                "rules_not_reaching_automation": None}
    return {
        "rules_reaching_automation": sum(1 for r in enabled if r["reaches_automation"] is True),
        "rules_possibly_reaching_automation": sum(1 for r in enabled if r["reaches_automation"] is None),
        "rules_not_reaching_automation": sum(1 for r in enabled if r["reaches_automation"] is False),
    }


def rule_summary(rules: List[Dict[str, Any]]) -> Dict[str, Any]:
    enabled = [r for r in rules if r.get("enabled") is True]
    by_kind: Dict[str, int] = {}
    for r in enabled:
        by_kind[r.get("kind") or "unknown"] = by_kind.get(r.get("kind") or "unknown", 0) + 1
    fusion = [r for r in rules if is_fusion(r)]
    return {
        "rules_total": len(rules),
        "enabled_rules": len(enabled),
        "disabled_rules": len(rules) - len(enabled),
        "enabled_by_kind": dict(sorted(by_kind.items())),
        "fusion_present": bool(fusion),
        "fusion_enabled": any(r.get("enabled") is True for r in fusion) if fusion else None,
        "rules_only_in_preview": sum(1 for r in rules if r.get("seen_in") == ["preview"]),
        "enabled_rules_suppressed": sum(1 for r in enabled if r.get("suppression_enabled") is True),
    }


def coverage(
    rules: List[Dict[str, Any]], ingested: Optional[Dict[str, Any]], alert_products_read: bool = True
) -> Dict[str, Any]:
    """Which ingesting tables enabled rules read, which they don't, and which enabled rules read tables with no data."""
    enabled = [r for r in rules if r.get("enabled") is True]
    # An enabled incident-creation rule's data is its product's alerts, unknown when they couldn't be read.
    missing_known = ingested is not None and (
        alert_products_read or not any(r.get("kind") == INCIDENT_CREATION for r in enabled)
    )
    readers: Dict[str, int] = {}
    # A template's data types are the sources a rule may read, not ones its query is known to read.
    by_template: Dict[str, int] = {}
    for r in enabled:
        for t in r.get("tables_read") or []:
            readers[t] = readers.get(t, 0) + 1
            if r.get("tables_from") == "template":
                by_template[t] = by_template.get(t, 0) + 1
    sources = [t for t in ingested or {} if t not in NON_SOURCE_TABLES | {ALERTS_TABLE}]
    return {
        "enabled_rules_tables_unknown": sum(1 for r in enabled if r.get("tables_read") is None),
        "tables_read_by_enabled_rules": [
            {"table": t, "enabled_rules": n, "enabled_rules_by_template": by_template.get(t, 0),
             "last_ingested": ingested.get(t) if ingested is not None else None}
            for t, n in sorted(readers.items(), key=lambda kv: kv[0].lower())
        ],
        "ingesting_tables_not_read": (
            sorted((t for t in sources if t not in readers), key=str.lower) if ingested is not None else None
        ),
        "ingesting_tables_read_only_by_templates": (
            sorted((t for t in sources if t in readers and readers[t] == by_template.get(t, 0)), key=str.lower)
            if ingested is not None else None
        ),
        "enabled_rules_missing_data": (
            [
                {"name": r["name"], "display_name": r["display_name"], "tables_without_data": r["tables_without_data"]}
                for r in enabled if r.get("tables_without_data")
            ]
            if missing_known else None
        ),
    }


def table_vocabulary(listed: List[Dict[str, Any]]) -> Tuple[Set[str], Set[str]]:
    """Table names, and the names that are also some table's column."""
    names: Set[str] = {t["name"] for t in listed if t.get("name")}
    columns: Set[str] = set()
    for t in listed:
        schema = (t.get("properties") or {}).get("schema") or {}
        columns.update(c["name"] for c in (schema.get("standardColumns") or []) + (schema.get("columns") or []) if c.get("name"))
    return names, names & columns


def preview_templates(
    client, path: str, rules: List[Dict[str, Any]], templates: List[Dict[str, Any]], notes: List[str]
) -> List[Dict[str, Any]]:
    """Templates the stable listing lacks (NRT), read one by one at the preview api-version for the rules using them."""
    listed = {t.get("name") for t in templates}
    wanted = sorted({r["alert_rule_template_name"] for r in rules if r.get("alert_rule_template_name")} - listed)
    found: List[Dict[str, Any]] = []
    for name in wanted:
        try:
            found.append(client.get(f"{path}/alertRuleTemplates/{name}", SI_PREVIEW_API))
        except Exception as exc:  # noqa: BLE001 — a template only adds data types to fall back on
            if getattr(exc, "status", None) != 404:  # a deleted template has nothing to read
                notes.append(f"template {name} at {SI_PREVIEW_API} failed, so rules using it have no template to fall back on: {exc}")
    return found


def collect(client, ws: Dict[str, Any], collector) -> Dict[str, Any]:
    days = int_config(WINDOW_ENV, DEFAULT_WINDOW_DAYS)
    path = f"{ws['id']}/providers/Microsoft.SecurityInsights"
    stable = collector.guard(f"securityinsights.alertRules.list({ws['name']})", lambda: client.list(f"{path}/alertRules", SI_API))
    notes: List[str] = []
    preview = None
    try:
        preview = client.list(f"{path}/alertRules", SI_PREVIEW_API)
    except Exception as exc:  # noqa: BLE001 — the stable list is the evidence; preview only adds kinds it omits
        notes.append(f"preview listing at {SI_PREVIEW_API} failed, so NRT and other preview-only kinds may be missing: {exc}")
    templates = collector.guard(
        f"securityinsights.alertRuleTemplates.list({ws['name']})", lambda: client.list(f"{path}/alertRuleTemplates", SI_API)
    )
    listed_tables = collector.guard(
        f"operationalinsights.tables.list({ws['name']})", lambda: client.list(f"{ws['id']}/tables", LAW_API)
    )
    workspace_functions = None
    try:
        saved = client.list(f"{ws['id']}/savedSearches", LAW_API)
        workspace_functions = {a for a in ((s.get("properties") or {}).get("functionAlias") for s in saved) if a}
    except Exception as exc:  # noqa: BLE001 — without them an unlisted name might be a function, so it stays unknown
        notes.append(
            "saved search listing failed, so a name the workspace doesn't list reads as unknown rather than as a "
            f"table that gets no data: {exc}"
        )
    rows = None
    if ws.get("customer_id"):
        rows = collector.guard(
            f"loganalytics.query(table ingestion, {ws['name']})",
            lambda: client.query(ws["customer_id"], INGESTION_QUERY.format(days=days), iso_duration_days(days)),
        )
    else:
        collector.record(f"workspace customerId ({ws['name']})", LookupError("workspace has no customerId to query"))
    ingested = {r["ParamifySourceTable"]: r.get("LastIngested") for r in rows if r.get("ParamifySourceTable")} if rows is not None else None

    rules = merge_rules(stable, preview) if stable is not None else None
    automations = None
    try:
        now = datetime.now(timezone.utc)
        automations = [automation_rule_record(a, now) for a in client.list(f"{path}/automationRules", SI_API)]
    except Exception as exc:  # noqa: BLE001 — the rules are still evidence; without automation rules reach is unknown
        notes.append(f"automation rule listing failed, so whether each rule reaches automation is unknown: {exc}")
    for r in rules or []:
        r.update(automation_reach(r, automations) if automations is not None
                 else {"reaches_automation": None, "automation_rules": None, "automation_rules_possibly": None,
                       "automation_rule_actions": None})
    products: Optional[Dict[str, Any]] = {}
    if rules is not None and templates is not None:
        templates = templates + preview_templates(client, path, rules, templates, notes)
    if rules is not None:
        names, columns = table_vocabulary(listed_tables) if listed_tables is not None else (None, set())
        by_template = {t.get("name"): t for t in templates or []}
        for r in rules:
            r["tables_read"], r["tables_from"] = (
                rule_tables(r, names, columns, by_template, workspace_functions) if names is not None else (None, None)
            )
        if ingested and ALERTS_TABLE in ingested and any(r["kind"] == INCIDENT_CREATION for r in rules):
            alert_rows = collector.guard(
                f"loganalytics.query(SecurityAlert products, {ws['name']})",
                lambda: client.query(ws["customer_id"], ALERT_PRODUCTS_QUERY.format(days=days), iso_duration_days(days)),
            )
            products = {(p.get("ProductName") or "").lower(): p.get("LastIngested") for p in alert_rows} if alert_rows is not None else None
        for r in rules:
            r["tables_without_data"] = tables_without_data(r, ingested, products)
    covered = coverage(rules, ingested, products is not None) if rules is not None and listed_tables is not None else {}
    quiet = None
    confirmed = confirmed_connections()
    if covered.get("enabled_rules_missing_data") is not None:
        quiet = quiet_rules(client, path, ws, rules, collector, notes, confirmed)

    with_text = include_query_text()
    for r in rules or []:
        if not with_text:
            r.pop("query", None)
    used = {r.get("alert_rule_template_name") for r in rules or [] if r.get("alert_rule_template_name")}
    template_names = {t.get("name") for t in templates or []}
    return {
        "api_versions": {"stable": SI_API, "preview": SI_PREVIEW_API},
        "ingestion_window_days": days,
        "query_text_included": with_text,
        **({"confirmed_alert_connections": sorted(confirmed)} if confirmed else {}),
        "rules": rules,
        # The preview listing adds NRT and other preview-only kinds; without it some rules may be hidden.
        "preview_rules_read": preview is not None,
        **(rule_summary(rules) if rules is not None else {}),
        **(reach_summary(rules, automations is not None) if rules is not None else {}),
        "automation_rules_read": len(automations) if automations is not None else None,
        **covered,
        **({"enabled_rules_quiet": quiet} if rules is not None and listed_tables is not None else {}),
        **({"enabled_rules_confirmed_quiet": (
            None if quiet is None else sum(1 for q in quiet if q.get("confirmed_by_configuration"))
        )} if confirmed and rules is not None and listed_tables is not None else {}),
        "workspace_tables_listed": len(listed_tables) if listed_tables is not None else None,
        "templates_available": len(template_names) if templates is not None else None,
        "templates_in_use": len(used & template_names) if templates is not None else None,
        "notes": notes,
    }


def _total(workspaces: List[Dict[str, Any]], field: str) -> Optional[int]:
    """Sum over the workspaces that have the field; None when none does, so a failed query never reads as zero."""
    values = [w[field] for w in workspaces if w.get(field) is not None]
    return sum(len(v) if isinstance(v, list) else v for v in values) if values else None


def _paired_total(workspaces: List[Dict[str, Any]], field: str, pair: str) -> Optional[int]:
    """Count over the workspaces where `pair` is known; None if any of them lacks `field`, so the two compare."""
    known = [w for w in workspaces if w.get(pair) is not None]
    if not known or any(w.get(field) is None for w in known):
        return None
    return sum(len(w[field]) for w in known)


def summarize(workspaces: List[Dict[str, Any]]) -> Dict[str, Any]:
    collected = [w for w in workspaces if w.get("rules") is not None]
    enabled = [w.get("enabled_rules") or 0 for w in collected]
    confirmed = [w for w in collected if "enabled_rules_confirmed_quiet" in w]
    measured = [w for w in confirmed if w.get("enabled_rules_missing_data") is not None]  # as enabled_rules_quiet counts
    by_confirmation = (
        {"enabled_rules_confirmed_quiet": None
         if not measured or any(w["enabled_rules_confirmed_quiet"] is None for w in measured)
         else sum(w["enabled_rules_confirmed_quiet"] for w in measured)}
        if confirmed else {}
    )
    return {
        "enabled_rules_total": sum(enabled),
        "min_enabled_rules": min(enabled) if enabled else None,
        "workspaces_with_no_enabled_rules": sum(1 for e in enabled if e == 0),
        "workspaces_with_fusion_enabled": sum(1 for w in collected if w.get("fusion_enabled") is True),
        "enabled_rules_missing_data": _total(collected, "enabled_rules_missing_data"),
        "enabled_rules_quiet": _paired_total(collected, "enabled_rules_quiet", "enabled_rules_missing_data"),
        **by_confirmation,
        "ingesting_tables_not_read": _total(collected, "ingesting_tables_not_read"),
        "ingesting_tables_read_only_by_templates": _total(collected, "ingesting_tables_read_only_by_templates"),
        "enabled_rules_tables_unknown": _total(collected, "enabled_rules_tables_unknown"),
        **reach_totals(workspaces),
    }


def reach_totals(workspaces: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Totals over every workspace; unknown (null) when any workspace's analytics or automation rules couldn't be read.
    The verdict is also unknown, not true, when a failed preview listing could have hidden rules."""
    fields = ("rules_reaching_automation", "rules_possibly_reaching_automation",
              "rules_not_reaching_automation")
    known = bool(workspaces) and all(w.get(fields[0]) is not None for w in workspaces)
    totals = {f: sum(w[f] for w in workspaces) if known else None for f in fields}
    sure, maybe, never = (totals[f] for f in fields)
    enabled = None if not known else sure + maybe + never
    hidden = any(w.get("preview_rules_read") is False for w in workspaces)
    return {
        **totals,
        "all_enabled_rules_reach_automation": (
            None if not known or not enabled else False if never else None if maybe or hidden else True),
    }


def main() -> int:
    return run_workspaces(fetcher=NAME, logger=logger, collect=collect, summarize=summarize,
                          resource_exclusions=True, validate=confirmed_connections)


if __name__ == "__main__":
    sys.exit(main())

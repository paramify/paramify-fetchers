#!/usr/bin/env python3
"""Kibana detection rules and other alerting rules: which are enabled, whether they run, and who they notify."""

import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_shared"))
from elastic_client import count, names, pattern_list, run  # noqa: E402

NAME = "elastic_detection_rules"
CONFIG = {"expected_spaces": ("ELASTIC_KIBANA_SPACES", None, pattern_list)}
PER_PAGE = 100
DETECTION_FIND = "/api/detection_engine/rules/_find"
ALERTING_FIND = "/api/alerting/rules/_find"
REQUIRED_AREAS = {"siem", "stackAlerts"}
SEVERITIES = ("low", "medium", "high", "critical")
RESULTS = {"ok": "succeeded", "active": "succeeded", "succeeded": "succeeded", "warning": "warning", "error": "failed",
           "failed": "failed"}
NO_CONNECTORS = ("the credential has no read privilege for Actions and Connectors; it is optional, because Kibana also "
                 "lets its holder run a connector")
RECORD_ONLY = {".index", ".server-log"}  # connectors that write a record and reach nobody


def read_all(client, path):
    """Every page of a rule list. Kibana's total must match the number of different rules read."""
    rules, page, total = {}, 1, None
    while total is None or (page - 1) * PER_PAGE < total:
        body = client.get(path, page=page, per_page=PER_PAGE, sort_field="name", sort_order="asc")
        if body is None:
            return None
        total = body["total"]
        rules.update((r["id"], r) for r in body["data"])
        page += 1
    if len(rules) != total:
        client.fail(f"GET {path}", "IncompleteCollection", f"read {len(rules)} rules of {total}", "partial_failure")
        return None
    return rules


def readable_areas(client, prefix):
    """The rule areas the credential reads. Kibana leaves out rules of any other area without an error."""
    path = f"{prefix}/api/alerting/rule_types"
    types = client.get(path)
    if types is None:
        return None
    areas = {area for t in types for area, right in (t.get("authorized_consumers") or {}).items() if right.get("read")}
    missing = sorted(REQUIRED_AREAS - areas)
    if missing:
        client.fail(f"GET {path}", "MissingPrivilege",
                    f"the credential cannot read rules of: {', '.join(missing)}; Kibana hides them", "not_authorized")
        return None
    return areas


def last_result(rule):
    if not rule.get("last_run") and (rule.get("execution_status") or {}).get("status") in (None, "pending", "unknown"):
        return "not_run"
    outcome = (rule.get("last_run") or {}).get("outcome") or rule["execution_status"]["status"]
    return RESULTS.get(outcome, "unknown")


def rule_row(space, rule, detection, connectors):
    status = rule.get("execution_status") or {}
    actions = [{
        "connector_id": a.get("id"),
        "connector_type": a.get("connector_type_id"),
        "connector_exists": None if connectors is None else a.get("id") in connectors,
    } for a in (rule.get("actions") or []) + (rule.get("system_actions") or [])]
    result = last_result(rule)
    row = {
        "name": rule["name"],
        "space": space,
        "label": f"{space}: {rule['name']}",
        "kind": "detection" if detection else "other",
        "type": rule.get("rule_type_id"),
        "area": rule.get("consumer"),
        "enabled": rule["enabled"],
        "interval": (rule.get("schedule") or {}).get("interval"),
        "last_run_result": result,
        "last_run_at": None if result == "not_run" else status.get("last_execution_date"),
        "last_run_reason": (status.get("error") or status.get("warning") or {}).get("reason"),
        "muted": bool(rule.get("mute_all")),
        "snoozed_until": rule.get("is_snoozed_until"),
        "actions": actions,
        "action_reaches_outside": any(a["connector_type"] not in RECORD_ONLY for a in actions),
    }
    if detection:
        row.update({
            "severity": detection.get("severity"),
            "risk_score": detection.get("risk_score"),
            "prebuilt": detection.get("immutable"),
            "index_patterns": detection.get("index"),
            "tactics": sorted({t["tactic"]["name"] for t in detection.get("threat") or [] if t.get("tactic")}),
            "exception_lists": len(detection.get("exceptions_list") or []),
        })
    return row


def read_space(client, space):
    """(rule rows, connector rows, areas) of one space; a part that could not be read is None."""
    prefix = "" if space == "default" else f"/s/{space}"
    areas = readable_areas(client, prefix)
    detections = read_all(client, prefix + DETECTION_FIND)
    rules = read_all(client, prefix + ALERTING_FIND)
    found = client.get_optional(f"{prefix}/api/actions/connectors", f"connectors of space {space}", NO_CONNECTORS)
    connectors = None if found is None else {c["id"]: c for c in found}

    rows = None
    if None not in (areas, detections, rules):
        security = {i for i, r in rules.items()
                    if r["rule_type_id"].startswith("siem.") and r["rule_type_id"] != "siem.notifications"}
        if security == set(detections):
            rows = [rule_row(space, r, detections.get(i), connectors) for i, r in rules.items()]
        else:
            client.fail(f"compare the rule lists of space {space}", "IncompleteCollection",
                        f"the detection engine lists {len(detections)} rules and alerting lists {len(security)}",
                        "partial_failure")
    connector_rows = None if connectors is None else [{
        "name": c.get("name"),
        "space": space,
        "label": f"{space}: {c.get('name')}",
        "type": c.get("connector_type_id"),
        "missing_secrets": c.get("is_missing_secrets"),
        "rules_using_it": c.get("referenced_by_count"),
    } for c in connectors.values()]
    return rows, connector_rows, areas


def summarize(spaces, expected, rules, connectors, areas):
    def pick(kind=None):
        return None if rules is None else [r for r in rules if r["enabled"] and kind in (None, r["kind"])]

    detections, enabled = pick("detection"), pick()
    severities = None if rules is None else Counter(r["severity"] for r in detections)
    return {
        "spaces_read": spaces,
        "expected_spaces_read": None if spaces is None or not expected else set(expected) <= set(spaces),
        "rule_areas_read": None if areas is None else sorted(areas),
        "detection_rules_total": count(rules, lambda r: r["kind"] == "detection"),
        "detection_rules_enabled": count(detections),
        "detection_rules_enabled_by_severity": None if rules is None else {s: severities[s] for s in SEVERITIES},
        "detection_rules_enabled_prebuilt": count(detections, lambda r: r["prebuilt"]),
        "tactics_covered": None if rules is None else sorted({t for r in detections for t in r["tactics"]}),
        "other_rules_total": count(rules, lambda r: r["kind"] == "other"),
        "other_rules_enabled": count(pick("other")),
        "enabled_rules_last_run_succeeded": count(enabled, lambda r: r["last_run_result"] == "succeeded"),
        "enabled_rules_last_run_warning": names(enabled, lambda r: r["last_run_result"] == "warning", "label"),
        "enabled_rules_last_run_failed": names(enabled, lambda r: r["last_run_result"] in ("failed", "unknown"), "label"),
        "enabled_rules_not_run": names(enabled, lambda r: r["last_run_result"] == "not_run", "label"),
        "enabled_rules_oldest_last_run_at": min((r["last_run_at"] for r in enabled or [] if r["last_run_at"]), default=None),
        "enabled_rules_with_action": count(enabled, lambda r: r["actions"]),
        "enabled_rules_with_action_outside": count(enabled, lambda r: r["action_reaches_outside"]),
        "enabled_rules_muted": names(enabled, lambda r: r["muted"] or r["snoozed_until"], "label"),
        "enabled_rules_with_deleted_connector": None if connectors is None else names(
            enabled, lambda r: any(a["connector_exists"] is False for a in r["actions"]), "label"),
        "connectors_total": count(connectors),
        "connectors_missing_secrets": names(connectors, lambda c: c["missing_secrets"], "label"),
    }


def collect(client, config):
    listed = client.get("/api/spaces/space")
    spaces = None if listed is None else sorted(s["id"] for s in listed)
    hidden = sorted(set(config["expected_spaces"] or []) - set(spaces or [])) if spaces is not None else []
    if hidden:
        client.fail("GET /api/spaces/space", "MissingSpace",
                    f"expected spaces that do not exist or that the credential cannot open: {', '.join(hidden)}",
                    "not_authorized")
    parts = None if spaces is None or hidden else [read_space(client, s) for s in spaces]

    def merged(part):
        found = [p[part] for p in parts or []]
        return None if not found or None in found else [row for rows in found for row in rows]

    rules, connectors, areas = merged(0), merged(1), merged(2)
    return {"summary": summarize(spaces, config["expected_spaces"], rules, connectors, None if areas is None else set(areas)),
            "rules": rules, "connectors": connectors}


if __name__ == "__main__":
    sys.exit(run(NAME, collect, CONFIG, kibana=True))

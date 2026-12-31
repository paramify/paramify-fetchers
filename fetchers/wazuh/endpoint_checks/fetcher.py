#!/usr/bin/env python3
"""File integrity monitoring and configuration assessment on each active Wazuh agent: on or off, last scan, and results."""

import logging
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from fetcher_run import run_fetcher  # noqa: E402
from wazuh_client import (  # noqa: E402
    GONE,
    WazuhClient,
    collect_with,
    connect,
    count,
    evidence,
    hours_since,
    int_setting,
    list_agents,
)

logger = logging.getLogger("wazuh_endpoint_checks")

AGE_ENV, SCORE_ENV = "WAZUH_MAX_SCAN_AGE_HOURS", "WAZUH_MIN_SCA_SCORE"
NOT_ACTIVE = frozenset({1740})  # the agent stopped between the list and this read
ON = {"yes": True, "no": False}
WHY_4 = ". Wazuh 5 removed these results from the server API and keeps them only in the indexer"
LIMITS = ("Only active agents are read, because Wazuh asks the agent itself for its running settings. File changes are not listed: "
          "a scan date shows that monitoring runs, not that somebody reviews the changes. The settings of agentless monitoring and "
          "of the Wazuh server itself are not read.")


def read_fim(client: WazuhClient, agent: Dict[str, Any], max_age: Optional[int]) -> Any:
    name, aid = agent["name"], agent["id"]
    operation = f"read the file integrity settings of {name}"
    data = client.get(operation, f"/agents/{aid}/config/syscheck/syscheck", gone=NOT_ACTIVE)
    if data is None or data == GONE:
        return data
    settings = data.get("syscheck") or {}
    disabled, folders = ON.get(settings.get("disabled")), settings.get("directories", [])
    if disabled is None or not isinstance(folders, list):
        return client.fail(operation, "ValueError", "the answer does not say if monitoring is on", "partial_failure")
    scan = client.get_one(f"read the last file integrity scan of {name}", f"/syscheck/{aid}/last_scan")
    if scan is None:
        return None
    age = hours_since(scan.get("end") or scan.get("start"))  # there is no end while a scan runs
    options = [set(f.get("opts") or []) for f in folders]
    return {
        "enabled": not disabled, "scan_every_seconds": settings.get("frequency"),
        "paths": [f.get("dir") for f in folders],
        "paths_without_sha256": sum("check_sha256sum" not in o for o in options),
        "paths_watched_in_real_time": sum(bool(o & {"realtime", "check_whodata"}) for o in options),
        "last_scan_started": scan.get("start"), "last_scan_ended": scan.get("end"),
        "last_scan_too_old": age > max_age if max_age and age is not None else None,
    }


def read_sca(client: WazuhClient, agent: Dict[str, Any], max_age: Optional[int], min_score: Optional[int]) -> Any:
    name, aid = agent["name"], agent["id"]
    operation = f"read the configuration assessment settings of {name}"
    data = client.get(operation, f"/agents/{aid}/config/wmodules/wmodules", gone=NOT_ACTIVE)
    if data is None or data == GONE:
        return data
    modules = data.get("wmodules")
    settings = next((m["sca"] for m in modules if "sca" in m), {"enabled": "no"}) if isinstance(modules, list) and modules else {}
    enabled = ON.get(settings.get("enabled"))
    if enabled is None:
        return client.fail(operation, "ValueError", "the answer does not say if the assessment is on", "partial_failure")
    listed = client.get_all(f"list the configuration assessment results of {name}", f"/sca/{aid}", ("policy_id",))
    if listed is None:
        return None
    results = []
    for r in listed:
        if any(not isinstance(r.get(k), int) for k in ("score", "pass", "fail", "invalid")):
            return client.fail(f"list the configuration assessment results of {name}", "ValueError", "a result has no score or "
                               "number of checks", "partial_failure")
        age = hours_since(r.get("end_scan"))
        judged = r["pass"] + r["fail"] > 0  # with no check that applied, Wazuh gives the score 0
        results.append({
            "policy_id": r["policy_id"], "policy": r.get("name"), "score": r["score"] if judged else None, "passed": r["pass"],
            "failed": r["fail"], "not_applicable": r["invalid"], "last_scan_ended": r.get("end_scan"),
            "last_scan_too_old": age > max_age if max_age and age is not None else None,
            "below_min_score": r["score"] < min_score if min_score and judged else None,
        })
    # Wazuh keeps the last results after somebody switches the assessment off.
    return {"enabled": enabled, "scan_every_seconds": settings.get("interval"), "results": results}


def read_agent(client: WazuhClient, agent: Dict[str, Any], max_age: Optional[int], min_score: Optional[int]) -> Dict[str, Any]:
    status, fim, sca = agent["status"], None, None
    if status == "active":
        fim = read_fim(client, agent, max_age)
        sca = GONE if fim == GONE else read_sca(client, agent, max_age, min_score)
        if sca == GONE:
            status, fim, sca = "stopped during the run", None, None
    return {"id": agent["id"], "name": agent["name"], "status": status, "file_integrity": fim, "configuration_assessment": sca}


def summarize(agents: Optional[List[Dict[str, Any]]], max_age: Optional[int], min_score: Optional[int]) -> Dict[str, Any]:
    active = None if agents is None else [a for a in agents if a["status"] == "active"]

    def of(part: str, test: Callable[[Dict[str, Any]], Any]) -> Optional[int]:
        return count(active, lambda a: None if a[part] is None else test(a[part]))

    fim, sca = "file_integrity", "configuration_assessment"
    known = active is not None and all(a[sca] is not None for a in active)
    results = [r for a in active if a[sca]["enabled"] for r in a[sca]["results"]] if known else None
    scores = [r["score"] for r in results or [] if r["score"] is not None]
    return {
        "agents_active": count(active, lambda a: True),
        "agents_not_active": count(agents, lambda a: a["status"] != "active"),
        "file_integrity_on": of(fim, lambda f: f["enabled"]),
        "file_integrity_off": of(fim, lambda f: not f["enabled"]),
        "file_integrity_on_without_paths": of(fim, lambda f: f["enabled"] and not f["paths"]),
        "file_integrity_on_without_sha256": of(fim, lambda f: f["enabled"] and f["paths_without_sha256"] > 0),
        "file_integrity_on_never_scanned": of(fim, lambda f: f["enabled"] and f["last_scan_started"] is None),
        "configuration_assessment_on": of(sca, lambda s: s["enabled"]),
        "configuration_assessment_off": of(sca, lambda s: not s["enabled"]),
        "configuration_assessment_on_without_results": of(sca, lambda s: s["enabled"] and not s["results"]),
        "assessment_results": count(results, lambda r: True),
        "checks_passed": None if results is None else sum(r["passed"] for r in results),
        "checks_failed": None if results is None else sum(r["failed"] for r in results),
        "checks_not_applicable": None if results is None else sum(r["not_applicable"] for r in results),
        "lowest_score": min(scores, default=None),
        "min_score": min_score,
        "results_below_min_score": count(results, lambda r: bool(r["below_min_score"])) if min_score else None,
        "max_scan_age_hours": max_age,
        "file_integrity_scans_too_old": of(fim, lambda f: f["enabled"] and bool(f["last_scan_too_old"])) if max_age else None,
        "assessment_results_too_old": count(results, lambda r: bool(r["last_scan_too_old"])) if max_age else None,
    }


def read() -> Dict[str, Any]:
    max_age, min_score = int_setting(AGE_ENV), int_setting(SCORE_ENV, 100)
    client = connect(why=WHY_4)
    listed = list_agents(client)
    # Without these two rights each read is refused, so say it once and not for each agent.
    rights = [client.sees_every(right, "agent:id") for right in ("syscheck:read", "sca:read")]
    agents = None if listed is None or not all(rights) else client.each(
        "agents", listed, lambda a: read_agent(client, a, max_age, min_score))
    return evidence(client, summarize(agents, max_age, min_score), {"agents": agents}, LIMITS)


def collect() -> Dict[str, Any]:
    return collect_with(read, summarize(None, None, None))


if __name__ == "__main__":
    sys.exit(run_fetcher("wazuh_endpoint_checks.json", collect, logger))

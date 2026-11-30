#!/usr/bin/env python3
"""Defender for Office 365 attack simulation training: simulations run, users reached, and training assigned and completed."""

import logging
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from azure_common import Collector, sorted_counts  # noqa: E402
from azure_rest import (  # noqa: E402
    ArmError,
    AzureRestClient,
    bounded_int_config,
    parse_time,
    run_tenant,
)

NAME = "azure_attack_simulation_training"
LOOKBACK_ENV = "ATTACK_SIMULATION_LOOKBACK_DAYS"
DEFAULT_LOOKBACK_DAYS = 92
MAX_LOOKBACK_DAYS = 366
USER_LIST_LIMIT = 1000

SIMULATIONS = "/security/attackSimulation/simulations"
SIMULATION_COVERAGE = "/reports/security/getAttackSimulationSimulationUserCoverage"
TRAINING_COVERAGE = "/reports/security/getAttackSimulationTrainingUserCoverage"
REPEAT_OFFENDERS = "/reports/security/getAttackSimulationRepeatOffenders"

READ, NOT_LICENSED, NOT_AUTHORIZED, NOT_READ = "read", "not_licensed", "not_authorized", "not_read"
# A draft or scheduled simulation has sent nothing, so it has no users to read.
UNSENT = frozenset({"draft", "scheduled"})
COMPLETED = "succeeded"
# Microsoft documents no list of event names; its example delivery event is SuccessfullyDeliveredEmail.
DELIVERED_PREFIX = "successfullydelivered"

logger = logging.getLogger(NAME)


def licence_refused(exc: BaseException) -> bool:
    """Graph refusing a tenant without Defender for Office 365 Plan 2; Microsoft documents no code, so told by its text."""
    return isinstance(exc, ArmError) and exc.status in (400, 403) and "licen" in str(exc).lower()


def read(client: AzureRestClient, collector: Collector, operation: str, path: str,
         first: bool = False) -> Tuple[str, Optional[List[Dict[str, Any]]]]:
    """Every page and how the read went; items None unless all were read. Only the first read may find no licence."""
    items: List[Dict[str, Any]] = []
    pages = 0
    try:
        for page in client.graph_pages(path):
            pages += 1
            items.extend(page)
    except Exception as exc:  # noqa: BLE001 — boundary: a licence refusal is a state, anything else a failure
        if first and pages == 0 and licence_refused(exc):
            logger.warning("%s: attack simulation training is not licensed in this tenant: %s", operation, exc)
            return NOT_LICENSED, None
        collector.record(operation, exc)
        denied = pages == 0 and getattr(exc, "status", None) in (401, 403)
        return (NOT_AUTHORIZED if denied else NOT_READ), None
    return READ, items


def user_of(row: Dict[str, Any]) -> Dict[str, Any]:
    user = row.get("attackSimulationUser") or {}
    return {"user_id": user.get("userId"), "display_name": user.get("displayName"), "email": user.get("email")}


def by_user(users: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(users, key=lambda u: ((u["email"] or "").lower(), u["user_id"] or ""))[:USER_LIST_LIMIT]


def percentage(part: Optional[int], whole: Optional[int]) -> Optional[int]:
    return part * 100 // whole if part is not None and whole else None


def project_simulation(sim: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": sim.get("id"),
        "display_name": sim.get("displayName"),
        "status": sim.get("status"),
        "attack_type": sim.get("attackType"),
        "attack_technique": sim.get("attackTechnique"),
        "payload_delivery_platform": sim.get("payloadDeliveryPlatform"),
        "is_automated": sim.get("isAutomated"),
        "launch_date_time": sim.get("launchDateTime"),
        "completion_date_time": sim.get("completionDateTime"),
        "duration_in_days": sim.get("durationInDays"),
    }


def in_lookback(sim: Dict[str, Any], start: datetime) -> bool:
    if sim["status"] in UNSENT:
        return False
    times = [parse_time(sim["launch_date_time"]), parse_time(sim["completion_date_time"])]
    return sim["status"] == "running" or any(t is not None and t >= start for t in times)


USER_COUNTS = ("users_targeted", "users_delivered", "users_compromised", "users_reported",
               "users_assigned_training", "users_completed_training")


def simulation_users(users: List[Dict[str, Any]]) -> Dict[str, Any]:
    """One simulation's users, counted: who it reached, who fell for it, who reported it, and their training."""
    events: Counter = Counter()
    delivered = reached = compromised = reported = assigned = completed = 0
    for user in users:
        names = {e.get("eventName") for e in user.get("simulationEvents") or [] if e.get("eventName")}
        events.update(names)
        got = any(n.lower().startswith(DELIVERED_PREFIX) for n in names)
        delivered += got
        compromised += bool(user.get("isCompromised"))
        reported += bool(user.get("reportedPhishDateTime"))
        reached += got or bool(user.get("isCompromised")) or bool(user.get("reportedPhishDateTime"))
        owed = user.get("assignedTrainingsCount") or 0
        assigned += owed > 0
        completed += owed > 0 and (user.get("completedTrainingsCount") or 0) >= owed
    return {
        "users_targeted": len(users),
        # No delivery event for anyone (a Teams or SMS payload, say) leaves reach unknown, not 0.
        "users_delivered": reached if delivered or not users else None,
        "users_compromised": compromised,
        "users_reported": reported,
        "users_assigned_training": assigned,
        "users_completed_training": completed,
        "users_by_event": sorted_counts(events),
    }


def simulations_summary(sims: Optional[List[Dict[str, Any]]], start: datetime, now: datetime) -> Dict[str, Any]:
    if sims is None:
        return dict.fromkeys(("simulations_total", "simulations_in_lookback", "simulations_completed_in_lookback",
                              "simulations_running", "last_simulation_completed",
                              "days_since_last_simulation_completed"))
    done = [(t, s) for s in sims if s["status"] == COMPLETED and (t := parse_time(s["completion_date_time"]))]
    last = max(done, key=lambda d: d[0], default=None)
    return {
        "simulations_total": len(sims),
        "simulations_in_lookback": sum(1 for s in sims if s["in_lookback"]),
        "simulations_completed_in_lookback": sum(1 for t, _ in done if t >= start),
        "simulations_running": sum(1 for s in sims if s["status"] == "running"),
        "last_simulation_completed": last[1]["completion_date_time"] if last else None,
        "days_since_last_simulation_completed": (now - last[0]).days if last else None,
    }


def reach_summary(sims: Optional[List[Dict[str, Any]]]) -> Dict[str, Any]:
    lookback = [s for s in sims or [] if s["in_lookback"]]
    if sims is None or any(s["users_read"] != READ for s in lookback):
        totals: Dict[str, Optional[int]] = dict.fromkeys(USER_COUNTS)
    else:
        totals = {k: None if any(s[k] is None for s in lookback) else sum(s[k] for s in lookback) for k in USER_COUNTS}
    return {
        "simulation_users_targeted": totals["users_targeted"],
        "simulation_users_delivered": totals["users_delivered"],
        "simulation_delivered_percentage": percentage(totals["users_delivered"], totals["users_targeted"]),
        "simulation_users_compromised": totals["users_compromised"],
        "simulation_users_reported": totals["users_reported"],
        "simulation_users_assigned_training": totals["users_assigned_training"],
        "simulation_users_completed_training": totals["users_completed_training"],
        "simulation_training_completion_percentage": percentage(
            totals["users_completed_training"], totals["users_assigned_training"]),
    }


def coverage(rows: Optional[List[Dict[str, Any]]], start: datetime) -> Tuple[Optional[List[Dict[str, Any]]], Dict[str, Any]]:
    if rows is None:
        return None, dict.fromkeys(("users_in_coverage_report", "users_simulated_in_lookback",
                                    "users_simulated_percentage", "users_not_simulated_in_lookback",
                                    "users_never_simulated"))
    missed = []
    for row in rows:
        latest = parse_time(row.get("latestSimulationDateTime"))
        if latest is None or latest < start:
            missed.append({**user_of(row), "simulation_count": row.get("simulationCount"),
                           "latest_simulation_date_time": row.get("latestSimulationDateTime")})
    simulated = len(rows) - len(missed)
    return by_user(missed), {
        "users_in_coverage_report": len(rows),
        "users_simulated_in_lookback": simulated,
        "users_simulated_percentage": percentage(simulated, len(rows)),
        "users_not_simulated_in_lookback": len(missed),
        "users_never_simulated": sum(1 for row in rows if not row.get("simulationCount")),
    }


def training(rows: Optional[List[Dict[str, Any]]]) -> Tuple[Optional[List[Dict[str, Any]]], Dict[str, Any]]:
    if rows is None:
        return None, dict.fromkeys(("trainings_assigned", "trainings_completed", "trainings_in_progress",
                                    "trainings_not_started", "trainings_overdue", "training_completion_percentage",
                                    "users_with_training", "users_with_overdue_training"))
    statuses: Counter = Counter()
    overdue = []
    for row in rows:
        trainings = row.get("userTrainings") or []
        statuses.update(t.get("trainingStatus") for t in trainings)
        late = sorted(t.get("displayName") or "" for t in trainings if t.get("trainingStatus") == "overdue")
        if late:
            overdue.append({**user_of(row), "overdue_trainings": late})
    total = sum(statuses.values())
    return by_user(overdue), {
        "trainings_assigned": total,
        "trainings_completed": statuses["completed"],
        "trainings_in_progress": statuses["inProgress"],
        "trainings_not_started": statuses["assigned"],
        "trainings_overdue": statuses["overdue"],
        "training_completion_percentage": percentage(statuses["completed"], total),
        "users_with_training": sum(1 for row in rows if row.get("userTrainings")),
        "users_with_overdue_training": len(overdue),
    }


def offenders(rows: Optional[List[Dict[str, Any]]]) -> Tuple[Optional[List[Dict[str, Any]]], Dict[str, Any]]:
    if rows is None:
        return None, {"repeat_offenders": None}
    listed = [{**user_of(row), "repeat_offence_count": row.get("repeatOffenceCount")} for row in rows]
    return by_user(listed), {"repeat_offenders": len(listed)}


def collect(client: AzureRestClient, collector: Collector, now: Optional[datetime] = None) -> tuple:
    now = now or datetime.now(timezone.utc)
    days, _ = bounded_int_config(collector, LOOKBACK_ENV, DEFAULT_LOOKBACK_DAYS, MAX_LOOKBACK_DAYS)
    start = now - timedelta(days=days)

    status, raw = read(client, collector, "graph.security.attackSimulation.simulations.list", SIMULATIONS, first=True)
    if status == NOT_LICENSED:
        # The reports would refuse an unlicensed tenant the same way.
        statuses = dict.fromkeys(("simulation_coverage_report", "training_coverage_report", "repeat_offenders_report"),
                                 NOT_LICENSED)
        rows: Dict[str, Optional[List[Dict[str, Any]]]] = {k: None for k in statuses}
    else:
        statuses, rows = {}, {}
        for key, operation, path in (
            ("simulation_coverage_report", "graph.reports.security.getAttackSimulationSimulationUserCoverage", SIMULATION_COVERAGE),
            ("training_coverage_report", "graph.reports.security.getAttackSimulationTrainingUserCoverage", TRAINING_COVERAGE),
            ("repeat_offenders_report", "graph.reports.security.getAttackSimulationRepeatOffenders", REPEAT_OFFENDERS),
        ):
            statuses[key], rows[key] = read(client, collector, operation, path)

    sims = None
    if raw is not None:
        sims = sorted((project_simulation(s) for s in raw), key=lambda s: s["launch_date_time"] or "", reverse=True)
        empty = dict.fromkeys((*USER_COUNTS, "users_by_event"))
        for sim in sims:
            sim.update(in_lookback=in_lookback(sim, start), users_read=None, **empty)
            if sim["in_lookback"]:
                sim["users_read"], users = read(
                    client, collector, f"graph.security.attackSimulation.simulations({sim['id']}).report.simulationUsers",
                    f"{SIMULATIONS}/{sim['id']}/report/simulationUsers")
                if users is not None:
                    sim.update(simulation_users(users))

    not_simulated, coverage_summary = coverage(rows["simulation_coverage_report"], start)
    overdue, training_summary = training(rows["training_coverage_report"])
    repeat, repeat_summary = offenders(rows["repeat_offenders_report"])
    summary = {
        "simulation_list": status,
        **statuses,
        "lookback_days": days,
        "window_start": start.strftime("%Y-%m-%dT%H:%M:%SZ"),
        **simulations_summary(sims, start, now),
        **reach_summary(sims),
        **coverage_summary,
        **training_summary,
        **repeat_summary,
    }
    results = {
        "simulations": sims,
        "users_not_simulated_in_lookback": not_simulated,
        "users_with_overdue_training": overdue,
        "repeat_offenders": repeat,
    }
    logger.info("Read %s simulation(s); simulation list %s", len(sims) if sims is not None else "no", status)
    return results, summary


def main() -> int:
    return run_tenant(fetcher=NAME, logger=logger, collect=collect)


if __name__ == "__main__":
    sys.exit(main())

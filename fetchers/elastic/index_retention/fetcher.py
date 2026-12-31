#!/usr/bin/env python3
"""When Elasticsearch deletes each data stream and index, and whether snapshots of them succeed."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "_shared"))
from elastic_client import count, days, iso, names, positive_int, run  # noqa: E402

NAME = "elastic_index_retention"
CONFIG = {"required_days": ("ELASTIC_REQUIRED_RETENTION_DAYS", None, positive_int)}

SKIP = "index.lifecycle.skip"
ILM, DSL, NONE = "ilm", "data_stream_lifecycle", "none"
MANAGED_BY = {"Index Lifecycle Management": ILM, "Data stream lifecycle": DSL, "Unmanaged": NONE}


def policy_rule(name, policies):
    """When an ILM policy deletes an index. A delete phase without the delete action removes nothing."""
    if policies is None or name not in policies:
        return {"deletion": "unknown", "delete_after_days": None, "age_counted_from": None}
    phases = policies[name]["policy"].get("phases") or {}
    delete = phases.get("delete") or {}
    if "delete" not in (delete.get("actions") or {}):
        return {"deletion": "never", "delete_after_days": None, "age_counted_from": None}
    kept = days(delete.get("min_age", "0ms"))
    rolls_over = any("rollover" in (p.get("actions") or {}) for p in phases.values())
    return {"deletion": "unknown" if kept is None else "scheduled", "delete_after_days": kept,
            "age_counted_from": "rollover" if rolls_over else "index creation"}


def stream_rule(lifecycle):
    """When a data stream lifecycle deletes. effective_retention includes the cluster's default and maximum."""
    text = (lifecycle or {}).get("effective_retention") or (lifecycle or {}).get("data_retention")
    kept = days(text)
    return {"deletion": "never" if not text else "unknown" if kept is None else "scheduled", "delete_after_days": kept,
            "age_counted_from": None if kept is None else "rollover"}


def rule(managed_by, policy, lifecycle, policies):
    if managed_by == ILM:
        return policy_rule(policy, policies)
    if managed_by == DSL:
        return stream_rule(lifecycle)
    return {"deletion": "never" if managed_by == NONE else "unknown", "delete_after_days": None,
            "age_counted_from": None}


def against(required, rules, skipped):
    """How the shortest deletion compares with the required days. None while no number is required."""
    if required is None:
        return None
    if any(r["deletion"] == "unknown" for r in rules):
        return "unknown"
    ages = [r["delete_after_days"] for r in rules if r["deletion"] == "scheduled"]
    if ages and min(ages) < required:
        return "shorter"
    if any(r["age_counted_from"] == "index creation" for r in rules):
        return "counted_from_creation"  # an event written late in the life of the index is deleted soon after
    return "ilm_skipped" if skipped else "meets" if ages else "never_deleted"


def ilm_error(index, explained):
    entry = (explained or {}).get(index) or {}
    # Elasticsearch retries a failed step, and between attempts the step no longer reads ERROR.
    if entry.get("step") != "ERROR" and not entry.get("failed_step_retry_count"):
        return None
    info = entry.get("step_info") or entry.get("previous_step_info") or {}
    return {"index": index, "policy": entry.get("policy"), "failed_step": entry.get("failed_step") or entry.get("step"),
            "reason": info.get("reason")}


def failure_store(stream):
    """The failure store in the form of a data stream. Elasticsearch puts the events that it could not index there."""
    store = stream.get("failure_store") or {}
    indices = store.get("indices") or []
    return {"name": f"{stream['name']}::failures", "type": "failure_store", "hidden": stream.get("hidden"),
            "indices": indices, "lifecycle": store.get("lifecycle"),
            "next_generation_managed_by": indices[-1].get("managed_by") if indices else None}


def stream_row(stream, explained, policies, skipping, required):
    def managed(source, index=None):
        fallback = None if explained is None else ILM if (explained.get(index) or {}).get("managed") else NONE
        return MANAGED_BY.get(source.get("managed_by") or source.get("next_generation_managed_by"), fallback)

    lifecycle = stream.get("lifecycle")
    indices = stream["indices"]
    backing = [(managed(i, i["index_name"]), i.get("ilm_policy")) for i in indices]
    skipped = [i["index_name"] for i, (by, _) in zip(indices, backing) if by == ILM and i["index_name"] in skipping]
    backing = [(NONE, policy) if i["index_name"] in skipped else (by, policy) for i, (by, policy) in zip(indices, backing)]
    current = backing[-1]
    coming = (managed(stream, indices[-1]["index_name"]), stream.get("ilm_policy"))  # the template, for the next index only
    unmanaged = [i["index_name"] for i, (by, _) in zip(indices, backing) if by == NONE]
    # If nothing manages the newest index, no rule creates a next one, so the template counts for nothing.
    rules = [rule(by, policy, lifecycle, policies) for by, policy in {*backing, *([] if current[0] == NONE else [coming])}]
    ages = [r["delete_after_days"] for r in rules if r["delete_after_days"] is not None]
    errors = None if explained is None else [e for i in stream["indices"] if (e := ilm_error(i["index_name"], explained))]
    now = rule(*current, lifecycle, policies)
    if skipped and now["deletion"] == "scheduled":
        now["deletion"] = "partly_skipped"
    if any(r["deletion"] == "unknown" for r in rules):
        now["deletion"] = "unknown"
    return {
        "name": stream["name"],
        "type": stream.get("type", "data_stream"),
        "hidden": bool(stream.get("hidden")),
        "managed_by": current[0],
        "ilm_policy": current[1] if current[0] == ILM or skipped else None,
        "ilm_skipped_indices": skipped,
        "unmanaged_indices": unmanaged,
        "next_index_managed_by": coming[0],
        **now,
        "backing_indices": len(backing),
        "backing_indices_with_other_rule": sum(b != current for b in backing),
        "shortest_delete_after_days": min(ages, default=None),
        "ilm_errors": errors,
        "required_days_result": against(required, rules, skipped),
    }


def index_row(name, state, explained, policies, skipping, required):
    entry = explained[name]
    skipped = [name] if entry.get("managed") and name in skipping else []
    by = ILM if entry.get("managed") and not skipped else NONE
    kept = rule(by, entry.get("policy"), None, policies)
    error = ilm_error(name, explained)
    return {
        "name": name,
        "type": "index",
        "hidden": name.startswith("."),
        "state": state,
        "managed_by": by,
        "ilm_policy": entry.get("policy"),
        "ilm_skipped_indices": skipped,
        "unmanaged_indices": [name] if by == NONE else [],
        **kept,
        "shortest_delete_after_days": kept["delete_after_days"],
        "ilm_errors": [error] if error else [],
        "required_days_result": against(required, [kept], skipped),
    }


def skipped_by_ilm(settings):
    """The indices with index.lifecycle.skip on. Lifecycle management leaves them alone, whatever their policy says."""
    return {n for n, s in settings.items() if str((s.get("settings") or {}).get(SKIP)).lower() == "true"}


def failure_type(details):
    """The error type only: the full text can hold a repository location."""
    try:
        return json.loads(details or "{}").get("type")
    except (ValueError, AttributeError):
        return None


def snapshot_row(name, entry):
    policy, stats = entry["policy"], entry.get("stats") or {}
    success, failure = (entry.get("last_success") or {}).get("time"), (entry.get("last_failure") or {}).get("time")
    retention = policy.get("retention") or {}
    return {
        "name": name,
        "repository": policy.get("repository"),
        "schedule": policy.get("schedule"),
        "indices": (policy.get("config") or {}).get("indices") or ["*"],
        "expire_after_days": days(retention.get("expire_after")),
        "min_count": retention.get("min_count"),
        "max_count": retention.get("max_count"),
        "last_success_at": iso(success),
        "last_failure_at": iso(failure),
        "last_failure_type": failure_type((entry.get("last_failure") or {}).get("details")),
        "last_result": "never_run" if not (success or failure) else "failed" if (failure or 0) > (success or 0) else "succeeded",
        "snapshots_taken": stats.get("snapshots_taken"),
        "snapshots_failed": stats.get("snapshots_failed"),
    }


def summarize(rows, snapshots, ilm_mode, slm_mode, required):
    shown = None if rows is None else [r for r in rows if not r["hidden"]]
    judged = shown if required is not None else None
    ages = [r["shortest_delete_after_days"] for r in shown or [] if r["shortest_delete_after_days"] is not None]
    return {
        "data_streams_total": count(shown, lambda r: r["type"] == "data_stream"),
        "failure_stores_total": count(shown, lambda r: r["type"] == "failure_store"),
        "standalone_indices_total": count(shown, lambda r: r["type"] == "index"),
        "hidden_total": count(rows, lambda r: r["hidden"]),
        "managed_by_ilm": count(shown, lambda r: r["managed_by"] == ILM),
        "managed_by_data_stream_lifecycle": count(shown, lambda r: r["managed_by"] == DSL),
        "with_unmanaged_indices": names(shown, lambda r: r["unmanaged_indices"] or r.get("next_index_managed_by") == NONE),
        "ilm_skipped": names(shown, lambda r: r["ilm_skipped_indices"]),
        "never_deleted": names(shown, lambda r: r["deletion"] == "never"),
        "deletion_unknown": names(shown, lambda r: r["deletion"] == "unknown"),
        "shortest_delete_after_days": min(ages, default=None),
        "kept_required_days": count(judged, lambda r: r["required_days_result"] == "meets"),
        "deleted_before_required_days": names(judged, lambda r: r["required_days_result"] == "shorter"),
        "required_days_counted_from_creation": names(judged, lambda r: r["required_days_result"] == "counted_from_creation"),
        "ilm_operation_mode": ilm_mode,
        "with_ilm_errors": names(shown, lambda r: r["ilm_errors"]),
        "slm_operation_mode": slm_mode,
        "snapshot_policies_total": count(snapshots),
        "snapshot_policies_last_run_succeeded": count(snapshots, lambda s: s["last_result"] == "succeeded"),
        "snapshot_policies_last_run_failed": names(snapshots, lambda s: s["last_result"] == "failed"),
        "snapshot_policies_never_run": names(snapshots, lambda s: s["last_result"] == "never_run"),
        "latest_snapshot_success_at": max((s["last_success_at"] for s in snapshots or [] if s["last_success_at"]), default=None),
    }


def collect(client, config):
    required = config["required_days"]
    cluster = explained = policies = settings = slm = None
    ilm_mode = slm_mode = None
    if client.serverless:
        reason = "Elastic Cloud Serverless has no such API"
        for item in ("index lifecycle management", "snapshot lifecycle management", "indices outside data streams"):
            client.unavailable(item, reason)
        policies = explained = settings = {}
    else:
        cluster = client.cluster_names()
        explained = (client.get("/*/_ilm/explain", expand_wildcards="all") or {}).get("indices")
        settings = client.get(f"/*/_settings/{SKIP}", expand_wildcards="all", flat_settings="true")
        policies = client.get("/_ilm/policy")
        ilm_mode = (client.get("/_ilm/status") or {}).get("operation_mode")
        slm = client.get("/_slm/policy")
        slm_mode = (client.get("/_slm/status") or {}).get("operation_mode")
    streams = (client.get("/_data_stream/*", expand_wildcards="all") or {}).get("data_streams")

    rows = None
    if None not in (streams, explained, policies, settings):
        in_streams = {i["index_name"] for s in streams
                      for i in s["indices"] + ((s.get("failure_store") or {}).get("indices") or [])}
        complete = client.serverless
        if cluster:
            complete = all([client.check_complete("data streams", [s["name"] for s in streams], cluster[1]),
                            client.check_complete("indices", in_streams | set(explained), cluster[0])])
        if complete:
            states = cluster[0] if cluster else {}
            skipping = skipped_by_ilm(settings)
            stores = [f for f in map(failure_store, streams) if f["indices"]]
            rows = [stream_row(s, explained, policies, skipping, required) for s in streams + stores]
            rows += [index_row(n, (states.get(n) or {}).get("state"), explained, policies, skipping, required)
                     for n in explained if n not in in_streams]
            rows.sort(key=lambda r: r["name"])
    snapshots = None if slm is None else [snapshot_row(n, e) for n, e in sorted(slm.items())]
    return {"summary": summarize(rows, snapshots, ilm_mode, slm_mode, required),
            "log_stores": rows, "snapshot_policies": snapshots}


if __name__ == "__main__":
    sys.exit(run(NAME, collect, CONFIG))

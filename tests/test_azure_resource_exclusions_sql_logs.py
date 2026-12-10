"""resource_exclusions in the SQL Managed Instance and logging fetchers: excluded resources leave every count and stay
listed under excluded, and an in-scope resource's verdict doesn't change because something it points at is excluded."""

from __future__ import annotations

import importlib.util
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace as ns

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
AZURE = REPO_ROOT / "fetchers" / "azure"
sys.path.insert(0, str(REPO_ROOT / "fetchers" / "_lib"))
sys.path.insert(0, str(AZURE / "_shared"))

from resource_exclusions import ENV  # noqa: E402


def _load(name):
    spec = importlib.util.spec_from_file_location(f"azure_{name}_exclusions_sql_logs_under_test",
                                                  AZURE / name / "fetcher.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


configuration = _load("sql_managed_instance_configuration")
backups = _load("sql_managed_instance_backups")
encryption = _load("sql_managed_instance_encryption")
law = _load("log_analytics_workspaces")
rds = _load("resource_diagnostic_settings")

SUB = "/subscriptions/s1"
IN_RG = f"{SUB}/resourceGroups/rg-in"
OUT_RG = f"{SUB}/resourceGroups/rg-out"
PATTERNS = "rg:rg-out, location:regionsouth, rg:typo"
DENIED = Exception("(AuthorizationFailed) The client does not have authorization")
EXCLUSION_KEYS = ("resource_exclusion_patterns", "resource_exclusion_patterns_unmatched")


def _common(monkeypatch, tmp_path, module, patterns):
    monkeypatch.setattr(module, "load_dotenv", lambda *a, **k: None)
    monkeypatch.setattr(module, "resolve_subscription", lambda c: {"subscription_id": "s1", "subscription_source": "env"})
    monkeypatch.setattr(module, "credential", lambda: object())
    monkeypatch.setattr(module, "provider_registration_status", lambda *a: "registered")
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    if patterns is None:
        monkeypatch.delenv(ENV, raising=False)
    else:
        monkeypatch.setenv(ENV, patterns)


def _without_exclusion_fields(summary: dict, kinds: tuple, plurals: tuple) -> dict:
    added = {*EXCLUSION_KEYS, *(f"excluded_{k}s" for k in kinds), *(f"in_scope_{p}" for p in plurals)}
    assert added <= set(summary)
    return {k: v for k, v in summary.items() if k not in added}


def _excluded(results: dict) -> list:
    return sorted((e["kind"], e["name"], e["pattern"]) for e in results["excluded"])


# --- SQL Managed Instance ---

MI_IN = f"{IN_RG}/providers/Microsoft.Sql/managedInstances/mi-in"
MI_SOUTH = f"{IN_RG}/providers/Microsoft.Sql/managedInstances/mi-south"
MI_OUT = f"{OUT_RG}/providers/Microsoft.Sql/managedInstances/mi-out"
LOCATIONS = {MI_IN: "regioneast", MI_OUT: "regionwest", MI_SOUTH: "regionsouth"}
WORKSPACE_OUT = f"{OUT_RG}/providers/Microsoft.OperationalInsights/workspaces/law-out"
# Each instance gets its own network resources and maintenance configuration, named so a read shows whose it is.
MAINTENANCE = {rid: f"{SUB}/providers/Microsoft.Maintenance/publicMaintenanceConfigurations/SQL_{loc}_MI_1"
               for rid, loc in LOCATIONS.items()}


def _network_id(rid, kind):
    return f"{rid.split('/providers/')[0]}/providers/Microsoft.Network/{kind}/{rid.rsplit('/', 1)[1]}"


def _key(rid):
    return rid.split("/")[4], rid.rsplit("/", 1)[1]


def _call(table, op=None, reads=None, deny=()):
    def fn(*args, **kwargs):
        key = args or tuple(kwargs.values())
        if reads is not None:
            reads.append((op, key))
        value = DENIED if key[1] in deny else table[key]
        if isinstance(value, Exception):
            raise value
        return value

    return fn


def _failover_view(rg, location, role, name, primary, partner):
    return ns(id=f"{SUB}/resourceGroups/{rg}/providers/Microsoft.Sql/locations/{location}/instanceFailoverGroups/{name}",
              name=name, replication_role=role, replication_state="CATCH_UP", secondary_type="Geo",
              read_write_endpoint=ns(failover_policy="Manual", failover_with_data_loss_grace_period_minutes=60),
              managed_instance_pairs=[ns(primary_managed_instance_id=primary, partner_managed_instance_id=partner)],
              partner_regions=[])


FAILOVER = {
    ("rg-in", "regioneast"): [_failover_view("rg-in", "regioneast", "Primary", "fog-a", MI_IN, MI_OUT)],
    ("rg-out", "regionwest"): [_failover_view("rg-out", "regionwest", "Secondary", "fog-a", MI_IN, MI_OUT),
                               _failover_view("rg-out", "regionwest", "Primary", "fog-b", MI_OUT, MI_SOUTH)],
    ("rg-in", "regionsouth"): [_failover_view("rg-in", "regionsouth", "Secondary", "fog-b", MI_OUT, MI_SOUTH)],
}


def _sql_client(failover=None, reads=None, deny=()):
    """Per-instance calls append (operation, args) to reads and raise DENIED for an instance named in deny."""
    keys = [_key(rid) for rid in LOCATIONS]

    def per_instance(op, table):
        return _call(table, op, reads, deny)

    return ns(
        managed_instances=ns(list=lambda: [
            ns(id=rid, name=_key(rid)[1], location=loc, state="Ready", current_backup_storage_redundancy="Geo",
               public_data_endpoint_enabled=rid != MI_IN, minimal_tls_version="1.2",
               subnet_id=f"{_network_id(rid, 'virtualNetworks')}/subnets/mi",
               maintenance_configuration_id=MAINTENANCE[rid])
            for rid, loc in LOCATIONS.items()]),
        managed_databases=ns(list_by_instance=per_instance("databases", {
            _key(rid): [ns(id=f"{rid}/databases/app", name="app", status="Online")] for rid in LOCATIONS})),
        managed_backup_short_term_retention_policies=ns(get=per_instance(
            "short_term_retention", {(*k, "app", "default"): ns(retention_days=7 if k[1] == "mi-in" else 3)
                                     for k in keys})),
        managed_instance_long_term_retention_policies=ns(get=per_instance(
            "long_term_retention", {(*k, "app", "default"): ns(weekly_retention="P4W") for k in keys})),
        instance_failover_groups=ns(list_by_location=_call(failover or FAILOVER, "failover_groups", reads)),
        managed_instance_encryption_protectors=ns(get=per_instance("protector", {
            (*k, "current"): ns(server_key_type="ServiceManaged" if k[1] == "mi-in" else "AzureKeyVault")
            for k in keys})),
        managed_database_transparent_data_encryption=ns(get=per_instance("tde", {
            (*k, "app", "current"): ns(state="Enabled" if k[1] == "mi-in" else "Disabled") for k in keys})),
        managed_instance_administrators=ns(list_by_instance=per_instance("administrators", {
            k: [ns(administrator_type="ActiveDirectory", login="dba")] for k in keys})),
        managed_instance_azure_ad_only_authentications=ns(list_by_instance=per_instance("entra_only", {
            k: [ns(azure_ad_only_authentication=True)] for k in keys})),
        managed_database_sensitivity_labels=ns(list_current_by_database=per_instance("sensitivity_labels", {
            (*k, "app"): [ns(label_name="Confidential", information_type="Financial")] for k in keys})),
    )


def _network_client(reads, deny):
    subnets, groups, tables = {}, {}, {}
    for rid in LOCATIONS:
        rg, name = _key(rid)
        nsg, table = _network_id(rid, "networkSecurityGroups"), _network_id(rid, "routeTables")
        subnets[(rg, name, "mi")] = ns(id=f"{_network_id(rid, 'virtualNetworks')}/subnets/mi", name="mi",
                                       address_prefix="10.0.0.0/27", network_security_group=ns(id=nsg),
                                       route_table=ns(id=table))
        groups[(rg, name)] = ns(id=nsg, name=name, security_rules=[], default_security_rules=[])
        tables[(rg, name)] = ns(id=table, name=name, routes=[])
    return ns(subnets=ns(get=_call(subnets, "subnets", reads, deny)),
              network_security_groups=ns(get=_call(groups, "network_security_groups", reads, deny)),
              route_tables=ns(get=_call(tables, "route_tables", reads, deny)))


def _maintenance_get_json(reads, deny):
    owners = {cid: _key(rid)[1] for rid, cid in MAINTENANCE.items()}

    def get_json(rest, url):
        path = url.split("?")[0]
        reads.append(("maintenance", ("", owners[path])))
        if owners[path] in deny:
            raise DENIED
        return {"id": path, "name": path.rsplit("/", 1)[1], "properties": {"maintenanceWindow": {"duration": "08:00"}}}

    return get_json


NOW = datetime(2026, 10, 1, tzinfo=timezone.utc)


def _event(resource_id, operation, status, minute, correlation, caller=None):
    return ns(operation_name=ns(value=operation), status=ns(value=status), caller=caller,
              claims={"idtyp": "user"} if caller else {}, resource_id=resource_id, correlation_id=correlation,
              event_data_id=f"{correlation}-{status}", event_timestamp=NOW - timedelta(days=5) + timedelta(minutes=minute))


def _group_id(rg, location, name):
    return f"{SUB}/resourceGroups/{rg}/providers/Microsoft.Sql/locations/{location}/instanceFailoverGroups/{name}"


GROUP_FAILOVER = "Microsoft.Sql/locations/instanceFailoverGroups/failover/action"
FORCED_FAILOVER = "Microsoft.Sql/locations/instanceFailoverGroups/forceFailoverAllowDataLoss/action"
# fog-a fails over to regionwest; fog-b is forced to regionsouth; mi-in's own failover fails.
ACTIVITY = [
    _event(_group_id("rg-out", "regionwest", "fog-a"), GROUP_FAILOVER, "Started", 0, "c1", "ops@example.com"),
    _event(_group_id("rg-out", "regionwest", "fog-a"), GROUP_FAILOVER, "Succeeded", 12, "c1"),
    _event(_group_id("rg-in", "regionsouth", "fog-b"), FORCED_FAILOVER, "Started", 30, "c2", "ops@example.com"),
    _event(_group_id("rg-in", "regionsouth", "fog-b"), FORCED_FAILOVER, "Succeeded", 33, "c2"),
    _event(MI_IN, "Microsoft.Sql/managedInstances/failover/action", "Started", 60, "c3", "ops@example.com"),
    _event(MI_IN, "Microsoft.Sql/managedInstances/failover/action", "Failed", 61, "c3"),
    _event(MI_IN, "Microsoft.Sql/managedInstances/write", "Succeeded", 90, "c4", "ops@example.com"),
]


def run_sql_reads(monkeypatch, tmp_path, module, patterns, failover=None, deny=(), activity=None):
    _common(monkeypatch, tmp_path, module, patterns)
    reads: list = []
    monkeypatch.setattr(module, "sql_client", lambda *a: _sql_client(failover, reads, deny))
    if module is backups:
        def activity_logs(filter):
            if isinstance(activity, Exception):
                raise activity
            return iter(ACTIVITY if activity is None else activity)

        monkeypatch.setattr(module, "monitor_client", lambda *a: ns(activity_logs=ns(list=activity_logs)))
        monkeypatch.setattr(module, "utc_now", lambda: NOW)
    if module is configuration:
        audit = ns(id="ds", name="ds", workspace_id=WORKSPACE_OUT,
                   logs=[ns(category="SQLSecurityAuditEvents", enabled=True)])

        def diagnostic_settings(resource_uri):
            name = resource_uri.rsplit("/", 1)[1]
            reads.append(("diagnostic_settings", ("", name)))
            if name in deny:
                raise DENIED
            return [audit]

        monkeypatch.setattr(module, "monitor_client", lambda *a: ns(diagnostic_settings=ns(list=diagnostic_settings)))
        monkeypatch.setattr(module, "network_client", lambda *a: _network_client(reads, deny))
        monkeypatch.setattr(module, "arm_rest_client", lambda *a: object())
        monkeypatch.setattr(module, "get_json", _maintenance_get_json(reads, deny))
    code = module.main()
    name = module.logger.name
    return code, json.loads((tmp_path / f"{name}_s1.json").read_text()), reads


def run_sql(monkeypatch, tmp_path, module, patterns, failover=None, activity=None):
    code, evidence, _ = run_sql_reads(monkeypatch, tmp_path, module, patterns, failover, activity=activity)
    return code, evidence


def _instances_read(reads) -> set:
    return {key[1] for op, key in reads if op != "failover_groups"}


def test_sql_configuration_and_encryption_without_patterns_add_only_empty_exclusion_fields(monkeypatch, tmp_path):
    for module in (configuration, encryption):
        code, evidence = run_sql(monkeypatch, tmp_path, module, None)
        summary, results = evidence["summary"], evidence["results"]
        assert code == 0 and results["excluded"] == []
        assert summary["resource_exclusion_patterns"] == summary["resource_exclusion_patterns_unmatched"] == []
        assert summary["total_managed_instances"] == summary["in_scope_managed_instances"] == 3
        assert summary["excluded_managed_instances"] == 0
        assert _without_exclusion_fields(summary, ("managed_instance",), ("managed_instances",)) == {
            **module.summarize(results["managed_instances"]), "provider_registration_status": "registered"}


def test_sql_configuration_excludes_by_group_and_region_and_keeps_an_excluded_audit_destination(
        monkeypatch, tmp_path):
    code, evidence = run_sql(monkeypatch, tmp_path, configuration, PATTERNS)
    summary, results = evidence["summary"], evidence["results"]
    assert code == 0
    [instance] = results["managed_instances"]
    assert instance["name"] == "mi-in" and instance["audit_log_destinations"] == [WORKSPACE_OUT]
    assert _excluded(results) == [("managed_instance", "mi-out", "rg:rg-out"),
                                  ("managed_instance", "mi-south", "location:regionsouth")]
    assert {e["id"] for e in results["excluded"]} == {MI_OUT, MI_SOUTH}
    assert (summary["total_managed_instances"], summary["in_scope_managed_instances"],
            summary["excluded_managed_instances"]) == (1, 1, 2)
    assert (summary["instances_public_data_endpoint_enabled"], summary["instances_audit_logs_exported"]) == (0, 1)
    assert instance["subnet_network_security_group"]["name"] == "mi-in"
    assert instance["maintenance_window"]["name"] == "SQL_regioneast_MI_1"
    assert (summary["instances_subnet_network_security_group"], summary["instances_subnet_route_table"],
            summary["instances_custom_maintenance_window"]) == (1, 1, 1)
    assert (summary["total_user_databases"], summary["user_databases_with_sensitivity_labels"],
            summary["sensitivity_labeled_columns"]) == (1, 1, 1)
    assert summary["resource_exclusion_patterns_unmatched"] == ["rg:typo"]


def test_sql_encryption_counts_only_in_scope_instances_and_their_databases(monkeypatch, tmp_path):
    code, evidence = run_sql(monkeypatch, tmp_path, encryption, PATTERNS)
    summary, results = evidence["summary"], evidence["results"]
    assert code == 0
    assert [i["name"] for i in results["managed_instances"]] == ["mi-in"]
    assert _excluded(results) == [("managed_instance", "mi-out", "rg:rg-out"),
                                  ("managed_instance", "mi-south", "location:regionsouth")]
    assert (summary["instances_customer_managed_key"], summary["total_user_databases"],
            summary["tde_enabled_user_databases"], summary["tde_disabled_user_databases"]) == (0, 1, 1, 0)
    assert (summary["in_scope_managed_instances"], summary["excluded_managed_instances"]) == (1, 2)
    assert summary["resource_exclusion_patterns_unmatched"] == ["rg:typo"]


def test_sql_encryption_summary_matches_the_instructions(monkeypatch, tmp_path, assert_summary_documented):
    _, evidence = run_sql(monkeypatch, tmp_path, encryption, PATTERNS)
    assert_summary_documented("azure/sql_managed_instance_encryption", evidence["summary"])


def test_sql_backups_summary_matches_the_instructions(monkeypatch, tmp_path, assert_summary_documented):
    _, evidence = run_sql(monkeypatch, tmp_path, backups, PATTERNS)
    assert_summary_documented("azure/sql_managed_instance_backups", evidence["summary"])


def test_sql_backups_without_patterns_add_only_empty_exclusion_fields(monkeypatch, tmp_path):
    code, evidence = run_sql(monkeypatch, tmp_path, backups, None)
    summary, results = evidence["summary"], evidence["results"]
    assert code == 0 and results["excluded"] == []
    assert summary["resource_exclusion_patterns"] == summary["resource_exclusion_patterns_unmatched"] == []
    assert summary["in_scope_managed_instances"] == summary["total_managed_instances"] == 3
    assert summary["in_scope_instance_failover_groups"] == summary["total_instance_failover_groups"] == 2
    assert summary["excluded_managed_instances"] == summary["excluded_instance_failover_groups"] == 0
    assert summary["excluded_failovers"] == 0 and summary["in_scope_failovers"] == summary["total_failovers"] == 3
    kinds = ("managed_instance", "instance_failover_group", "failover")
    plurals = ("managed_instances", "instance_failover_groups", "failovers")
    assert _without_exclusion_fields(summary, kinds, plurals) == {
        **backups.summarize(results["managed_instances"], results["instance_failover_groups"], True),
        **backups.summarize_failovers(results["failovers"], results["failover_history_window"], NOW),
        "provider_registration_status": "registered"}


def test_sql_backups_failovers_follow_the_group_or_instance_they_moved(monkeypatch, tmp_path):
    code, evidence = run_sql(monkeypatch, tmp_path, backups, None)
    failovers, summary = evidence["results"]["failovers"], evidence["summary"]
    assert code == 0
    assert [(f["kind"], f["failover_group"] or f["managed_instance"], f["status"], f["allows_data_loss"],
             f["new_primary_location"], f["duration_minutes"], f["target_found"]) for f in failovers] == [
        ("managed_instance", "mi-in", "Failed", None, None, 1.0, True),
        ("failover_group", "fog-b", "Succeeded", True, "regionsouth", 3.0, True),
        ("failover_group", "fog-a", "Succeeded", False, "regionwest", 12.0, True),
    ]
    assert failovers[2]["caller"] == "ops@example.com" and failovers[2]["failover_policy"] == "Manual"
    assert {g["name"]: (g["failovers_in_window"], g["latest_succeeded_failover_time"])
            for g in evidence["results"]["instance_failover_groups"]} == {
        "fog-a": (1, "2026-09-26T00:12:00Z"), "fog-b": (1, "2026-09-26T00:33:00Z")}
    assert (summary["failover_group_failovers"], summary["forced_failovers_allowing_data_loss"],
            summary["managed_instance_failovers"], summary["succeeded_failovers"], summary["failed_failovers"],
            summary["failover_groups_with_succeeded_failover"], summary["longest_succeeded_failover_minutes"],
            summary["days_since_latest_succeeded_failover"]) == (2, 1, 1, 2, 1, 2, 12.0, 5.0)

    # fog-b leaves with its instances, so its forced failover does too; fog-a keeps mi-in in scope.
    code, evidence = run_sql(monkeypatch, tmp_path, backups, PATTERNS)
    results, summary = evidence["results"], evidence["summary"]
    assert code == 0
    assert [(f["kind"], f["failover_group"] or f["managed_instance"]) for f in results["failovers"]] == [
        ("managed_instance", "mi-in"), ("failover_group", "fog-a")]
    [entry] = [e for e in results["excluded"] if e["kind"] == "failover"]
    assert (entry["name"], entry["pattern"], entry["reason"], entry["correlation_id"]) == (
        "fog-b", "location:regionsouth", "failover_group_excluded", "c2")
    assert (summary["total_failovers"], summary["excluded_failovers"], summary["in_scope_failovers"],
            summary["forced_failovers_allowing_data_loss"]) == (2, 1, 2, 0)


def test_sql_backups_failover_on_an_unlisted_group_leaves_only_by_pattern(monkeypatch, tmp_path):
    gone = [_event(_group_id("rg-out", "regionwest", "fog-gone"), GROUP_FAILOVER, "Succeeded", 0, "c9", "a@b.c")]
    code, evidence = run_sql(monkeypatch, tmp_path, backups, None, activity=gone)
    [failover] = evidence["results"]["failovers"]
    assert code == 0 and (failover["target_found"], failover["failover_policy"]) == (False, None)
    code, evidence = run_sql(monkeypatch, tmp_path, backups, "rg:rg-out", activity=gone)
    assert evidence["results"]["failovers"] == []
    assert [(e["kind"], e["name"], e["reason"]) for e in evidence["results"]["excluded"] if e["kind"] == "failover"] == [
        ("failover", "fog-gone", "resource_matched")]


@pytest.mark.parametrize("raw, days, requested, code", [
    (None, 90, 90, 0), ("30", 30, 30, 0), ("365", 90, 365, 0), ("9O", 90, None, 1), ("0", 90, 0, 1),
])
def test_sql_backups_record_a_bad_failover_window_as_bad_config_and_keep_the_value_asked_for(
        monkeypatch, tmp_path, raw, days, requested, code):
    if raw is None:
        monkeypatch.delenv(backups.FAILOVER_DAYS_ENV, raising=False)
    else:
        monkeypatch.setenv(backups.FAILOVER_DAYS_ENV, raw)
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    returned, evidence = run_sql(monkeypatch, tmp_path, backups, None)
    window = evidence["results"]["failover_history_window"]
    assert (returned, window["days"], window["days_requested"], evidence["summary"]["failover_history_days"]) == (
        code, days, requested, days)
    assert window["complete"] is True
    if code:
        status = json.loads((tmp_path / "status.json").read_text())
        assert status["code"] == "bad_config" and backups.FAILOVER_DAYS_ENV in status["error"]


def test_sql_backups_unread_activity_log_leaves_failover_counts_null(monkeypatch, tmp_path):
    code, evidence = run_sql(monkeypatch, tmp_path, backups, None, activity=DENIED)
    summary, results = evidence["summary"], evidence["results"]
    assert code == 1
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["monitor.activity_logs.list"]
    assert results["failovers"] is None and results["failover_history_window"]["cut_reason"] == "read_failed"
    assert summary["failover_history_read"] is False and summary["failover_history_days"] == 90
    assert all(summary[k] is None for k in (
        "total_failovers", "succeeded_failovers", "failed_failovers", "failover_group_failovers",
        "latest_succeeded_failover_time", "longest_succeeded_failover_minutes", "in_scope_failovers",
        "excluded_failovers"))
    assert {g["failovers_in_window"] for g in results["instance_failover_groups"]} == {None}
    # The rest of the evidence is unchanged by the failed read.
    assert summary["total_instance_failover_groups"] == 2 and summary["total_managed_instances"] == 3


def test_sql_backups_keep_a_failover_group_with_an_in_scope_instance_and_drop_one_with_none(monkeypatch, tmp_path):
    code, evidence = run_sql(monkeypatch, tmp_path, backups, PATTERNS)
    summary, results = evidence["summary"], evidence["results"]
    assert code == 0
    [instance] = results["managed_instances"]
    assert (instance["name"], instance["failover_groups"], instance["in_failover_group"]) == ("mi-in", ["fog-a"], True)
    assert [g["name"] for g in results["instance_failover_groups"]] == ["fog-a"]
    assert _excluded(results) == [("failover", "fog-b", "location:regionsouth"),
                                  ("instance_failover_group", "fog-b", "location:regionsouth"),
                                  ("managed_instance", "mi-out", "rg:rg-out"),
                                  ("managed_instance", "mi-south", "location:regionsouth")]
    [group] = [e for e in results["excluded"] if e["kind"] == "instance_failover_group"]
    assert (group["matched_id"], group["reason"]) == (MI_SOUTH, "managed_instance_matched")
    assert (summary["total_managed_instances"], summary["excluded_managed_instances"]) == (1, 2)
    assert (summary["total_instance_failover_groups"], summary["in_scope_instance_failover_groups"],
            summary["excluded_instance_failover_groups"]) == (1, 1, 1)
    assert (summary["total_user_databases"], summary["databases_retention_below_7_days"],
            summary["instances_in_failover_group"]) == (1, 0, 1)
    assert summary["resource_exclusion_patterns_unmatched"] == ["rg:typo"]


def test_sql_backups_failover_verdict_still_uses_an_excluded_partners_region(monkeypatch, tmp_path):
    failover = {**FAILOVER, ("rg-in", "regioneast"): DENIED}
    code, evidence = run_sql(monkeypatch, tmp_path, backups, "rg:rg-out", failover)
    assert code == 1
    [instance] = [i for i in evidence["results"]["managed_instances"] if i["name"] == "mi-in"]
    assert (instance["in_failover_group"], instance["failover_groups"]) == (True, ["fog-a"])
    assert [g["name"] for g in evidence["results"]["instance_failover_groups"]] == ["fog-a", "fog-b"]


def test_sql_backups_failed_failover_list_where_every_instance_is_excluded_only_warns(monkeypatch, tmp_path, caplog):
    failover = {**FAILOVER, ("rg-out", "regionwest"): DENIED}
    code, evidence = run_sql(monkeypatch, tmp_path, backups, None, failover)
    assert code == 1 and evidence["summary"]["total_instance_failover_groups"] is None
    code, evidence = run_sql(monkeypatch, tmp_path, backups, "rg:rg-out", failover)
    summary, results = evidence["summary"], evidence["results"]
    assert code == 0 and evidence["metadata"]["api_failures"] == []
    assert (summary["total_instance_failover_groups"], summary["failover_groups_manual_policy"]) == (2, 2)
    assert {i["name"]: i["in_failover_group"] for i in results["managed_instances"]} == {"mi-in": True, "mi-south": True}
    assert "every instance there is excluded" in caplog.text


def test_sql_backups_failed_failover_list_at_an_in_scope_instance_still_fails(monkeypatch, tmp_path):
    failover = {**FAILOVER, ("rg-in", "regionsouth"): DENIED}
    code, evidence = run_sql(monkeypatch, tmp_path, backups, "rg:rg-out", failover)
    summary = evidence["summary"]
    assert code == 1
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == [
        "sql.instance_failover_groups.list_by_location (rg-in, regionsouth)"]
    assert (summary["total_instance_failover_groups"], summary["failover_groups_manual_policy"]) == (None, None)


def test_sql_excluded_instances_get_no_per_instance_reads(monkeypatch, tmp_path):
    for module in (configuration, encryption, backups):
        _, _, reads = run_sql_reads(monkeypatch, tmp_path, module, None)
        assert _instances_read(reads) == {"mi-in", "mi-out", "mi-south"}
        _, _, reads = run_sql_reads(monkeypatch, tmp_path, module, PATTERNS)
        assert _instances_read(reads) == {"mi-in"}, module.logger.name
    listed = sorted(key for op, key in reads if op == "failover_groups")
    assert listed == [("rg-in", "regioneast"), ("rg-in", "regionsouth"), ("rg-out", "regionwest")]


def test_sql_failed_reads_on_excluded_instances_leave_the_run_ok(monkeypatch, tmp_path):
    for module in (configuration, encryption, backups):
        code, _, _ = run_sql_reads(monkeypatch, tmp_path, module, None, deny=("mi-out", "mi-south"))
        assert code == 1
        _, clean, _ = run_sql_reads(monkeypatch, tmp_path, module, PATTERNS)
        code, evidence, _ = run_sql_reads(monkeypatch, tmp_path, module, PATTERNS, deny=("mi-out", "mi-south"))
        assert code == 0, module.logger.name
        assert evidence["summary"] == clean["summary"] and evidence["results"] == clean["results"]


def test_sql_unread_instance_list_leaves_unmatched_patterns_null(monkeypatch, tmp_path, caplog):
    def refused():
        raise DENIED

    for module in (configuration, backups, encryption):
        _common(monkeypatch, tmp_path, module, PATTERNS)
        monkeypatch.setattr(module, "sql_client", lambda *a: ns(managed_instances=ns(list=refused)))
        monkeypatch.setattr(module, "monitor_client", lambda *a: ns(activity_logs=ns(list=lambda filter: iter([]))), raising=False)
        monkeypatch.setattr(module, "utc_now", lambda: NOW, raising=False)
        assert module.main() == 1
        summary = json.loads((tmp_path / f"{module.logger.name}_s1.json").read_text())["summary"]
        assert summary["resource_exclusion_patterns_unmatched"] is None
    assert "matched nothing" not in caplog.text


def test_sql_bare_pattern_fails_the_run(monkeypatch, tmp_path):
    for module in (configuration, backups, encryption):
        code, evidence = run_sql(monkeypatch, tmp_path, module, "rg-out")
        assert code == 1
        assert evidence["summary"]["total_managed_instances"] == 3 and evidence["results"]["excluded"] == []


# --- Log Analytics workspaces ---

WORKSPACES = (("rg-in", "law-in", "regioneast", 90, True), ("rg-in", "law-south", "regionsouth", 7, False),
              ("rg-out", "law-out", "regionwest", 30, True))


def run_law_reads(monkeypatch, tmp_path, patterns, deny=(), list_error=None):
    """Per-workspace reads append (operation, workspace) to reads and raise DENIED for a workspace named in deny."""
    _common(monkeypatch, tmp_path, law, patterns)
    reads: list = []
    sentinel = {name: on for _, name, _, _, on in WORKSPACES}

    def per_workspace(op, rows):
        def fn(rg, name):
            reads.append((op, name))
            if name in deny:
                raise DENIED
            return rows(name)

        return fn

    def workspace_list():
        if list_error:
            raise list_error
        return [ns(id=f"{SUB}/resourceGroups/{rg}/providers/Microsoft.OperationalInsights/workspaces/{name}", name=name,
                   location=location, retention_in_days=retention) for rg, name, location, retention, _ in WORKSPACES]

    client = ns(
        workspaces=ns(list=workspace_list),
        tables=ns(list_by_workspace=per_workspace("tables", lambda name: [])),
        data_exports=ns(list_by_workspace=per_workspace("data_exports", lambda name: [])),
        intelligence_packs=ns(list=per_workspace(
            "intelligence_packs", lambda name: [ns(name="SecurityInsights", enabled=sentinel[name])])),
    )
    monkeypatch.setitem(sys.modules, "azure.mgmt.loganalytics", ns(LogAnalyticsManagementClient=lambda **k: client))
    code = law.main()
    return code, json.loads((tmp_path / "azure_log_analytics_workspaces_s1.json").read_text()), reads


def run_law(monkeypatch, tmp_path, patterns, list_error=None):
    code, evidence, _ = run_law_reads(monkeypatch, tmp_path, patterns, list_error=list_error)
    return code, evidence


def test_log_analytics_without_patterns_adds_only_empty_exclusion_fields(monkeypatch, tmp_path):
    code, evidence = run_law(monkeypatch, tmp_path, None)
    summary, results = evidence["summary"], evidence["results"]
    assert code == 0 and results["excluded"] == []
    assert summary["resource_exclusion_patterns"] == summary["resource_exclusion_patterns_unmatched"] == []
    assert (summary["total_workspaces"], summary["in_scope_workspaces"], summary["excluded_workspaces"]) == (3, 3, 0)
    assert _without_exclusion_fields(summary, ("workspace",), ("workspaces",)) == {
        **law.summarize(results["workspaces"]), "provider_registration_status": "registered"}


def test_log_analytics_unread_workspace_list_leaves_unmatched_patterns_null(monkeypatch, tmp_path, caplog):
    code, evidence = run_law(monkeypatch, tmp_path, PATTERNS, list_error=DENIED)
    assert code == 1 and evidence["summary"]["resource_exclusion_patterns_unmatched"] is None
    assert "matched nothing" not in caplog.text


def test_log_analytics_excludes_by_group_and_region(monkeypatch, tmp_path, assert_summary_documented):
    code, evidence = run_law(monkeypatch, tmp_path, PATTERNS)
    summary, results = evidence["summary"], evidence["results"]
    assert code == 0
    assert_summary_documented("azure/log_analytics_workspaces", summary)
    assert [w["name"] for w in results["workspaces"]] == ["law-in"]
    assert _excluded(results) == [("workspace", "law-out", "rg:rg-out"),
                                  ("workspace", "law-south", "location:regionsouth")]
    assert (summary["total_workspaces"], summary["in_scope_workspaces"], summary["excluded_workspaces"]) == (1, 1, 2)
    assert (summary["min_workspace_retention_in_days"], summary["sentinel_onboarded_workspaces"]) == (90, 1)
    assert summary["resource_exclusion_patterns_unmatched"] == ["rg:typo"]


def test_log_analytics_excluded_workspaces_get_no_per_workspace_reads(monkeypatch, tmp_path):
    _, _, reads = run_law_reads(monkeypatch, tmp_path, None)
    assert {name for _, name in reads} == {"law-in", "law-south", "law-out"}
    _, _, reads = run_law_reads(monkeypatch, tmp_path, PATTERNS)
    assert sorted(reads) == [("data_exports", "law-in"), ("intelligence_packs", "law-in"), ("tables", "law-in")]


def test_log_analytics_failed_reads_on_excluded_workspaces_leave_the_run_ok(monkeypatch, tmp_path):
    code, _, _ = run_law_reads(monkeypatch, tmp_path, None, deny=("law-south", "law-out"))
    assert code == 1
    _, clean, _ = run_law_reads(monkeypatch, tmp_path, PATTERNS)
    code, evidence, _ = run_law_reads(monkeypatch, tmp_path, PATTERNS, deny=("law-south", "law-out"))
    assert code == 0
    assert evidence["summary"] == clean["summary"] and evidence["results"] == clean["results"]


def test_log_analytics_excluding_the_sentinel_workspace_reads_sentinel_not_onboarded(monkeypatch, tmp_path):
    _, evidence, _ = run_law_reads(monkeypatch, tmp_path, "id:*/workspaces/law-in, rg:rg-out")
    assert [w["name"] for w in evidence["results"]["workspaces"]] == ["law-south"]
    assert (evidence["summary"]["sentinel_onboarded"], evidence["summary"]["sentinel_onboarded_workspaces"]) == (False, 0)


def test_log_analytics_bare_pattern_fails_the_run(monkeypatch, tmp_path):
    code, evidence = run_law(monkeypatch, tmp_path, "law-out")
    assert code == 1
    assert evidence["summary"]["total_workspaces"] == 3


# --- resource diagnostic settings ---

VAULT_IN = f"{IN_RG}/providers/Microsoft.KeyVault/vaults/kv-in"
VAULT_SOUTH = f"{IN_RG}/providers/Microsoft.KeyVault/vaults/kv-south"
STORAGE_OUT = f"{OUT_RG}/providers/Microsoft.Storage/storageAccounts/saout"
SUB_LEVEL = f"{SUB}/providers/Microsoft.Example/things/thing-south"
INVENTORY = [
    {"id": VAULT_IN, "name": "kv-in", "type": "Microsoft.KeyVault/vaults", "location": "regioneast",
     "resourceGroup": "rg-in"},
    {"id": VAULT_SOUTH, "name": "kv-south", "type": "Microsoft.KeyVault/vaults", "location": "regionsouth",
     "resourceGroup": "rg-in"},
    {"id": WORKSPACE_OUT, "name": "law-out", "type": "Microsoft.OperationalInsights/workspaces",
     "location": "regionwest", "resourceGroup": "rg-out"},
    {"id": STORAGE_OUT, "name": "saout", "type": "Microsoft.Storage/storageAccounts", "kind": "BlobStorage",
     "location": "regionwest", "resourceGroup": "rg-out"},
    {"id": SUB_LEVEL, "name": "thing-south", "type": "Microsoft.Example/things", "location": "regionsouth",
     "resourceGroup": ""},
]


class _Rest:
    def get(self, path, api_version):
        return {"properties": {"customerId": "cust-1"}}

    def list(self, path, api_version):
        return []

    def query(self, customer_id, kql, timespan):
        return [{"ResourceId": VAULT_IN.lower(), "Table": "AzureDiagnostics", "Records": 3,
                 "LastIngested": "2026-10-12T00:00:00Z"}]


def run_rds(monkeypatch, tmp_path, patterns, inventory=None):
    _common(monkeypatch, tmp_path, rds, patterns)
    category = ns(name="AuditEvent", category_type="Logs", category_groups=["audit", "allLogs"])
    setting = ns(id="ds", name="ds", storage_account_id=None, workspace_id=WORKSPACE_OUT, event_hub_name=None,
                 event_hub_authorization_rule_id=None, marketplace_partner_id=None,
                 log_analytics_destination_type=None, logs=[ns(category=None, category_group="allLogs", enabled=True)])
    read: list = []
    monitor = ns(diagnostic_settings_category=ns(list=lambda resource_uri: read.append(resource_uri) or [category]),
                 diagnostic_settings=ns(list=lambda resource_uri: [setting]))
    monkeypatch.setattr(rds, "enumerate_resources", lambda *a: inventory or {"rows": INVENTORY, "total_records": 5, "pages": 1, "read": True})
    monkeypatch.setattr(rds, "monitor_client", lambda *a: monitor)
    monkeypatch.setattr(rds, "AzureRestClient", lambda cred: _Rest())
    for env in (rds.BASIC_LOOKBACK_ENV, rds.APPROVED_WORKSPACES_ENV, rds.INGESTION_LOOKBACK_ENV):
        monkeypatch.delenv(env, raising=False)
    code = rds.main()
    return code, json.loads((tmp_path / "azure_resource_diagnostic_settings_s1.json").read_text()), read


def test_diagnostic_settings_without_patterns_add_only_empty_exclusion_fields(monkeypatch, tmp_path):
    code, evidence, read = run_rds(monkeypatch, tmp_path, None)
    summary, results = evidence["summary"], evidence["results"]
    assert code == 0 and results["excluded"] == [] and len(read) == 6
    assert summary["resource_exclusion_patterns"] == summary["resource_exclusion_patterns_unmatched"] == []
    assert (summary["resources_evaluated"], summary["in_scope_resources"], summary["excluded_resources"]) == (6, 6, 0)
    records, destinations = results["resources"], results["log_analytics_destinations"]
    assert _without_exclusion_fields(summary, ("resource",), ("resources",)) == {
        **rds.summarize(records, 5, 5, 1), "provider_registration_status": "registered",
        **rds.summarize_ingestion(records, destinations, 7, 0, [])}


def test_diagnostic_settings_unread_inventory_leaves_unmatched_patterns_null(monkeypatch, tmp_path, caplog):
    code, evidence, _ = run_rds(monkeypatch, tmp_path, PATTERNS, inventory={"rows": [], "total_records": None, "pages": 0, "read": False})
    assert evidence["summary"]["resource_exclusion_patterns_unmatched"] is None
    assert "matched nothing" not in caplog.text
    assert (evidence["summary"]["in_scope_resources"], evidence["summary"]["excluded_resources"]) == (None, None)


def test_diagnostic_settings_empty_inventory_reads_zero_in_scope(monkeypatch, tmp_path):
    _, evidence, _ = run_rds(monkeypatch, tmp_path, PATTERNS, inventory={"rows": [], "total_records": 0, "pages": 1, "read": True})
    assert (evidence["summary"]["in_scope_resources"], evidence["summary"]["excluded_resources"]) == (0, 0)


def test_diagnostic_settings_exclude_and_skip_resources_but_still_read_an_excluded_destination(
        monkeypatch, tmp_path):
    code, evidence, read = run_rds(monkeypatch, tmp_path, PATTERNS)
    summary, results = evidence["summary"], evidence["results"]
    assert code == 0
    assert [r["name"] for r in results["resources"]] == ["thing-south", "kv-in"]
    assert sorted(read) == sorted(rds.resource_uri(i) for i in (VAULT_IN, SUB_LEVEL))
    assert _excluded(results) == [("resource", "kv-south", "location:regionsouth"),
                                  ("resource", "law-out", "rg:rg-out"),
                                  ("resource", "saout", "rg:rg-out"),
                                  ("resource", "saout/blobServices/default", "rg:rg-out")]
    [vault] = [r for r in results["resources"] if r["id"] == VAULT_IN]
    assert (vault["has_enabled_log_setting"], vault["ingested_in_window"]) == (True, True)
    assert [d["workspace_id"] for d in results["log_analytics_destinations"]] == [WORKSPACE_OUT]
    assert (summary["resources_enumerated"], summary["resource_graph_total_records"]) == (5, 5)
    assert (summary["resources_evaluated"], summary["in_scope_resources"], summary["excluded_resources"]) == (2, 2, 4)
    assert (summary["child_services_synthesized"], summary["resources_emitting_logs"],
            summary["resources_with_recent_ingestion"], summary["log_analytics_destinations_queried"]) == (0, 2, 1, 1)
    assert summary["resource_exclusion_patterns_unmatched"] == ["rg:typo"]


def test_diagnostic_settings_subscription_level_resource_leaves_only_by_id(monkeypatch, tmp_path):
    _, evidence, _ = run_rds(monkeypatch, tmp_path, f"id:{SUB_LEVEL.upper()}")
    assert _excluded(evidence["results"]) == [("resource", "thing-south", f"id:{SUB_LEVEL.upper()}")]


def test_diagnostic_settings_bare_pattern_fails_the_run(monkeypatch, tmp_path):
    code, evidence, read = run_rds(monkeypatch, tmp_path, "rg-out")
    assert code == 1
    assert evidence["results"]["excluded"] == [] and evidence["summary"]["in_scope_resources"] == 6 == len(read)


def test_sql_backups_unread_failover_history_leaves_unmatched_patterns_null(monkeypatch, tmp_path, caplog):
    code, evidence = run_sql(monkeypatch, tmp_path, backups, PATTERNS, activity=DENIED)
    assert evidence["summary"]["resource_exclusion_patterns_unmatched"] is None
    assert "matched nothing" not in caplog.text


# Harnesses for the resource_inclusions checks, one per fetcher.

def run_sql_configuration(monkeypatch, tmp_path, patterns):
    return run_sql(monkeypatch, tmp_path, configuration, patterns)


def run_sql_backups(monkeypatch, tmp_path, patterns):
    return run_sql(monkeypatch, tmp_path, backups, patterns)


def run_sql_encryption(monkeypatch, tmp_path, patterns):
    return run_sql(monkeypatch, tmp_path, encryption, patterns)

#!/usr/bin/env python3
"""Cloud Functions (1st and 2nd gen) in one project: runtime and patching policy, last update, ingress, egress, identity and who can invoke each."""

import logging
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
from gcp_common import (  # noqa: E402
    CLOUD_PLATFORM_SCOPE,
    Collector,
    basename,
    build_payload,
    credentials,
    execute,
    first,
    list_all,
    resolve_project,
    rest_service,
    sanitize_for_filename,
    service_disabled,
    write_evidence,
    report_failure,
)

logger = logging.getLogger("gcp_cloud_functions_configuration")

# The Cloud Functions API accepts no read-only scope: every method lists cloud-platform alone.
SCOPES = [CLOUD_PLATFORM_SCOPE]

PUBLIC_MEMBERS = ("allUsers", "allAuthenticatedUsers")
# A 1st gen function checks the caller on the function; a 2nd gen function on the Cloud Run service it runs on.
FUNCTION_INVOKER_ROLES = ("roles/cloudfunctions.invoker",)
CLOUD_RUN_INVOKER_ROLES = ("roles/run.invoker", "roles/run.servicesInvoker")
ENVIRONMENTS = ("ENVIRONMENT_UNSPECIFIED", "GEN_1", "GEN_2")
INGRESS_VALUES = ("ALLOW_ALL", "ALLOW_INTERNAL_AND_GCLB", "ALLOW_INTERNAL_ONLY", "INGRESS_SETTINGS_UNSPECIFIED")
UPDATE_POLICIES = ("automatic", "not_reported", "on_deploy")
_DEFAULT_ACCOUNT = re.compile(r"^(\d+-compute@developer|[^@]+@appspot)\.gserviceaccount\.com$")


# --- pure transforms ---

def parse_timestamp(value) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def age_days(timestamp, now: datetime) -> int | None:
    parsed = parse_timestamp(timestamp)
    return (now - parsed).days if parsed else None


def location_of(resource_name) -> str | None:
    parts = str(resource_name or "").split("/")
    return parts[3] if len(parts) > 3 and parts[2] == "locations" else None


def binding_records(policy: dict | None) -> list[dict]:
    """The bindings of an IAM policy, sorted, each with its condition expression when it has one."""
    records = [
        {
            "role": first(b, "role"),
            "members": sorted(first(b, "members") or []),
            "condition": first(first(b, "condition"), "expression"),
        }
        for b in (first(policy, "bindings") or [])
    ]
    return sorted(records, key=lambda b: (b["role"] or "", b["condition"] or ""))


def public_grants(bindings: list[dict]) -> list[dict]:
    """Each grant to allUsers or allAuthenticatedUsers, whatever the role."""
    return [
        {"member": member, "role": b["role"], "conditional": b["condition"] is not None}
        for b in bindings
        for member in b["members"]
        if member in PUBLIC_MEMBERS
    ]


def update_policy(build_config: dict) -> str:
    """How the runtime's base image gets security patches. Each policy is an object that is present when it applies."""
    if first(build_config, "automaticUpdatePolicy") is not None:
        return "automatic"
    if first(build_config, "onDeployUpdatePolicy") is not None:
        return "on_deploy"
    return "not_reported"


def egress_fields(service_config: dict) -> dict:
    """Where a function sends outbound traffic: through a Serverless VPC Access connector, a direct VPC network, or neither."""
    connector = first(service_config, "vpcConnector") or None
    interfaces = first(service_config, "directVpcNetworkInterface") or []
    connector_egress = first(service_config, "vpcConnectorEgressSettings")
    direct_egress = first(service_config, "directVpcEgress")
    if connector:
        all_traffic = connector_egress == "ALL_TRAFFIC"
    else:
        all_traffic = bool(interfaces) and direct_egress == "VPC_EGRESS_ALL_TRAFFIC"
    configured = bool(connector or interfaces)
    return {
        "vpc_access_configured": configured,
        "vpc_connector": connector,
        "vpc_connector_egress_settings": connector_egress,
        "direct_vpc_networks": sorted({first(i, "network") for i in interfaces if first(i, "network")}),
        "direct_vpc_subnetworks": sorted({first(i, "subnetwork") for i in interfaces if first(i, "subnetwork")}),
        "direct_vpc_egress": direct_egress,
        # The documented default of both settings is private ranges only.
        "vpc_egress": ("ALL_TRAFFIC" if all_traffic else "PRIVATE_RANGES_ONLY") if configured else None,
        "routes_all_egress_through_vpc": configured and all_traffic,
    }


def function_record(
    function: dict,
    policy: dict | None,
    run_service: dict | None,
    run_policy: dict | None,
    now: datetime,
) -> dict:
    """Normalize one Function. `policy` is the function's own IAM policy; `run_service` and `run_policy` are the
    Cloud Run service a 2nd gen function runs on and that service's IAM policy. Each is None when it was not read.
    Environment variable values are never copied."""
    resource_name = first(function, "name")
    environment = first(function, "environment") or "ENVIRONMENT_UNSPECIFIED"
    build = first(function, "buildConfig") or {}
    config = first(function, "serviceConfig") or {}
    trigger = first(function, "eventTrigger") or {}
    account = first(config, "serviceAccountEmail") or None
    kms = first(function, "kmsKeyName") or None
    ingress = first(config, "ingressSettings") or "INGRESS_SETTINGS_UNSPECIFIED"
    policy_kind = update_policy(build)
    update_time = first(function, "updateTime")
    run_service_name = first(config, "service") or None

    bindings = binding_records(policy)
    run_bindings = binding_records(run_policy)
    if environment == "GEN_1":
        invoker_source, invoker_bindings, invoker_readable = "function", bindings, policy is not None
        invoker_roles, invoker_check_disabled = FUNCTION_INVOKER_ROLES, None
    else:
        invoker_source = "cloud_run_service" if run_service_name else None
        invoker_bindings, invoker_readable = run_bindings, run_policy is not None
        invoker_roles = CLOUD_RUN_INVOKER_ROLES
        invoker_check_disabled = bool(first(run_service, "invokerIamDisabled")) if run_service is not None else None
    public = public_grants(invoker_bindings)
    if environment not in ("GEN_1", "GEN_2"):
        # The generation was not reported, so the function's own policy may be the one that decides.
        public += public_grants(bindings)
    run_ingress = first(run_service, "ingress")
    invokers = sorted({m for b in invoker_bindings if b["role"] in invoker_roles for m in b["members"]})
    if invoker_check_disabled or public:
        allows_unauthenticated = True
    elif invoker_readable and (environment == "GEN_1" or run_service is not None):
        allows_unauthenticated = False
    else:
        allows_unauthenticated = None  # unknown: the policy or the Cloud Run service that decides was not read

    return {
        "name": basename(resource_name),
        "resource_name": resource_name,
        "region": location_of(resource_name),
        "environment": environment,
        "state": first(function, "state"),
        "url": first(function, "url") or first(config, "uri"),
        "trigger": "event" if trigger else "http",
        "event_type": first(trigger, "eventType"),
        "runtime": first(build, "runtime"),
        "update_policy": policy_kind,
        "automatic_base_image_updates": {"automatic": True, "on_deploy": False}.get(policy_kind),
        "runtime_version": first(first(build, "onDeployUpdatePolicy"), "runtimeVersion"),
        "build": first(build, "build"),
        "docker_repository": first(build, "dockerRepository"),
        "build_service_account": first(build, "serviceAccount"),
        "create_time": first(function, "createTime"),
        "update_time": update_time,
        "days_since_update": age_days(update_time, now),
        "ingress_settings": ingress,
        # What the Cloud Run service of a 2nd gen function reports; it takes the traffic and can be changed directly.
        "cloud_run_ingress": run_ingress,
        "ingress_open_to_all": ingress in ("ALLOW_ALL", "INGRESS_SETTINGS_UNSPECIFIED")
        or run_ingress == "INGRESS_TRAFFIC_ALL",
        **egress_fields(config),
        "service_account": account,
        "uses_default_service_account": account is None or bool(_DEFAULT_ACCOUNT.match(account)),
        "security_level": first(config, "securityLevel"),
        "cloud_run_service": run_service_name,
        "cloud_run_revision": first(config, "revision"),
        "all_traffic_on_latest_revision": first(config, "allTrafficOnLatestRevision"),
        "binary_authorization_policy": first(config, "binaryAuthorizationPolicy") or None,
        "cmek": kms is not None,
        "kms_key_name": kms,
        "env_var_names": sorted(first(config, "environmentVariables") or {}),
        "build_env_var_names": sorted(first(build, "environmentVariables") or {}),
        "secret_env_vars": sorted(
            (
                {"name": first(s, "key"), "secret": first(s, "secret"), "project": first(s, "projectId"),
                 "version": first(s, "version")}
                for s in (first(config, "secretEnvironmentVariables") or [])
            ),
            key=lambda s: s["name"] or "",
        ),
        "iam_policy_readable": policy is not None,
        "iam_bindings": bindings,
        "cloud_run_iam_policy_readable": run_policy is not None if run_service_name else None,
        "cloud_run_iam_bindings": run_bindings,
        "invoker_policy_source": invoker_source,
        "invoker_members": invokers,
        "non_service_account_invokers": [m for m in invokers if not m.startswith("serviceAccount:")],
        "public_grants": public,
        "invoker_iam_check_disabled": invoker_check_disabled,
        "allows_unauthenticated": allows_unauthenticated,
        "labels": first(function, "labels") or {},
    }


def _label(function: dict) -> str:
    return f"{function['region']}/{function['name']}"


def _count_by(functions: list[dict], field: str, values: tuple) -> dict:
    counts = {value: 0 for value in values}
    for f in functions:
        counts[f[field]] = counts.get(f[field], 0) + 1
    return counts


def summarize(functions: list[dict], *, api_readable: bool = True) -> dict:
    unauthenticated = [f for f in functions if f["allows_unauthenticated"]]
    ingress_all = [f for f in functions if f["ingress_open_to_all"]]
    not_all_egress = [f for f in functions if not f["routes_all_egress_through_vpc"]]
    undated = [f for f in functions if f["days_since_update"] is None]
    # A function with no readable update time may be the one updated longest ago, so then the oldest is unknown.
    dated = [] if undated else sorted(
        ((f["update_time"], f["days_since_update"]) for f in functions), key=lambda pair: parse_timestamp(pair[0])
    )
    unpatched_ages = [f["days_since_update"] for f in functions if f["update_policy"] != "automatic"]
    if None in unpatched_ages:
        unpatched_ages = []
    return {
        "cloud_functions_api_readable": api_readable,
        "total_functions": len(functions),
        "functions_by_environment": _count_by(functions, "environment", ENVIRONMENTS),
        "regions_in_use": sorted({f["region"] for f in functions if f["region"]}),
        "cloud_run_services_of_functions": sorted({f["cloud_run_service"] for f in functions if f["cloud_run_service"]}),
        "functions_not_active": sum(1 for f in functions if f["state"] != "ACTIVE"),
        "runtimes_in_use": sorted({f["runtime"] for f in functions if f["runtime"]}),
        "functions_by_update_policy": _count_by(functions, "update_policy", UPDATE_POLICIES),
        "functions_without_automatic_updates": sum(1 for f in functions if f["update_policy"] != "automatic"),
        "least_recent_update_time": dated[0][0] if dated else None,
        "days_since_least_recent_update": dated[0][1] if dated else None,
        "max_days_since_update_without_automatic_updates": max(unpatched_ages) if unpatched_ages else None,
        "functions_without_update_time": len(undated),
        "functions_allowing_unauthenticated": len(unauthenticated),
        "unauthenticated_functions": sorted(_label(f) for f in unauthenticated),
        "functions_with_unknown_invoker_access": sum(1 for f in functions if f["allows_unauthenticated"] is None),
        "functions_with_non_service_account_invokers": sum(1 for f in functions if f["non_service_account_invokers"]),
        "functions_by_ingress": _count_by(functions, "ingress_settings", INGRESS_VALUES),
        "functions_with_ingress_all": len(ingress_all),
        "ingress_all_functions": sorted(_label(f) for f in ingress_all),
        "functions_routing_all_egress_through_vpc": len(functions) - len(not_all_egress),
        "functions_not_routing_all_egress_through_vpc": len(not_all_egress),
        "egress_not_through_vpc_functions": sorted(_label(f) for f in not_all_egress),
        "functions_without_vpc_access": sum(1 for f in functions if not f["vpc_access_configured"]),
        "functions_using_default_service_account": sum(1 for f in functions if f["uses_default_service_account"]),
        "service_accounts_in_use": sorted({f["service_account"] for f in functions if f["service_account"]}),
        "cmek_functions": sum(1 for f in functions if f["cmek"]),
    }


# --- collection ---

def collect_functions(project, creds, collector: Collector, now: datetime) -> list[dict] | None:
    """Every function in every location, or None when Cloud Functions could not be listed."""

    def _list():
        api = rest_service("cloudfunctions", "v2", creds).projects().locations().functions()
        run_api = rest_service("run", "v2", creds).projects().locations().services()
        # "-" is the documented all-locations wildcard for this method; it lists 1st and 2nd gen functions.
        parent = f"projects/{project}/locations/-"
        # list_all fails on a page that names locations it could not reach.
        return api, run_api, list_all(lambda token: api.list(parent=parent, pageToken=token), "functions")

    listed = collector.guard("cloudfunctions.projects.locations.functions.list", _list, tolerate=service_disabled)
    if listed is None:
        return None
    functions_api, run_services, raw = listed

    records = []
    for function in {f["name"]: f for f in raw if f.get("name")}.values():
        name = function["name"]
        policy = collector.guard(
            f"cloudfunctions.projects.locations.functions.getIamPolicy ({name})",
            lambda name=name: execute(functions_api.getIamPolicy(resource=name, options_requestedPolicyVersion=3)),
        )
        run_service = run_policy = None
        service_name = first(first(function, "serviceConfig"), "service")
        if service_name and first(function, "environment") != "GEN_1":
            run_service = collector.guard(
                f"run.projects.locations.services.get ({service_name})",
                lambda service_name=service_name: execute(run_services.get(name=service_name)),
            )
            run_policy = collector.guard(
                f"run.projects.locations.services.getIamPolicy ({service_name})",
                lambda service_name=service_name: execute(
                    run_services.getIamPolicy(resource=service_name, options_requestedPolicyVersion=3)
                ),
            )
        # A function this code cannot normalize is a failure, never a crash or a shorter list.
        record = collector.guard(
            f"normalize function ({name})",
            lambda function=function, policy=policy, run_service=run_service, run_policy=run_policy: function_record(
                function, policy, run_service, run_policy, now
            ),
        )
        if record is None:
            return None
        records.append(record)
    return sorted(records, key=lambda r: r.get("resource_name") or "")


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    collector = Collector(logger)
    now = datetime.now(timezone.utc)

    proj = resolve_project(collector)
    project = proj["project"]
    creds = collector.guard("google.auth.default (credentials)", lambda: credentials(SCOPES))

    functions: list[dict] | None = None
    if project and creds is not None:
        functions = collect_functions(project, creds, collector, now)
    elif not project:
        collector.record(
            "resolve_project",
            RuntimeError("no project id (set GOOGLE_CLOUD_PROJECT or configure ADC)"),
        )

    evidence = build_payload(
        project=project,
        project_source=proj["project_source"],
        collector=collector,
        results={"functions": functions or []},
        summary=summarize(functions or [], api_readable=functions is not None),
    )

    filename = f"gcp_cloud_functions_configuration_{sanitize_for_filename(project or 'unknown')}.json"
    path = write_evidence(output_dir, filename, evidence)

    if not collector.ok:
        reason, code = collector.failure_report()
        report_failure(reason, code)
        return 1
    logger.info("Evidence saved to %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())

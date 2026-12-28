#!/usr/bin/env python3
"""Cloud Run services in one project: who can call each, its ingress and egress, identity, images and the revisions that serve traffic."""

import logging
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
import gcp_common  # noqa: E402
from gcp_common import (  # noqa: E402
    Collector,
    basename,
    build_payload,
    coverage_percentage,
    credentials,
    first,
    list_all,
    location_ids,
    resolve_project,
    rest_service,
    sanitize_for_filename,
    service_disabled,
    write_evidence,
    report_failure,
)

logger = logging.getLogger("gcp_cloud_run_services")

# Every Cloud Run method called here accepts this scope, so the token cannot change anything.
SCOPES = ["https://www.googleapis.com/auth/run.readonly"]

PUBLIC_MEMBERS = ("allUsers", "allAuthenticatedUsers")
# The predefined roles whose purpose is to call a service. Other roles (run.admin, run.developer) also hold
# run.routes.invoke, so iam_bindings keeps every role.
INVOKER_ROLES = ("roles/run.invoker", "roles/run.servicesInvoker")
INGRESS_VALUES = (
    "INGRESS_TRAFFIC_ALL",
    "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER",
    "INGRESS_TRAFFIC_INTERNAL_ONLY",
    "INGRESS_TRAFFIC_NONE",
    "INGRESS_TRAFFIC_UNSPECIFIED",
)
_DIGEST = re.compile(r"(?:^|@)(sha256:[0-9a-f]{64})$")
_DEFAULT_COMPUTE_ACCOUNT = re.compile(r"^\d+-compute@developer\.gserviceaccount\.com$")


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


def image_digest(reference) -> str | None:
    """The sha256 digest a reference ends with (image@sha256:… or a bare sha256:…), or None for a tag or nothing."""
    match = _DIGEST.search(str(reference or ""))
    return match.group(1) if match else None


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


def container_record(container: dict) -> dict:
    """One container of a revision template or revision. Environment variable values are never copied."""
    image = first(container, "image")
    env = first(container, "env") or []
    secret_env = []
    for var in env:
        ref = first(first(var, "valueSource"), "secretKeyRef")
        if ref:
            secret_env.append({"name": first(var, "name"), "secret": first(ref, "secret"), "version": first(ref, "version")})
    return {
        "name": first(container, "name"),
        "image": image,
        "image_pinned_by_digest": image_digest(image) is not None,
        "ports": [
            {"container_port": first(p, "containerPort"), "name": first(p, "name")}
            for p in (first(container, "ports") or [])
        ],
        "env_var_names": sorted(first(v, "name") or "" for v in env),
        "secret_env_vars": sorted(secret_env, key=lambda s: s["name"] or ""),
        "base_image_uri": first(container, "baseImageUri"),
        "automatic_base_image_updates": first(container, "baseImageUri") is not None,
    }


def vpc_fields(vpc_access: dict | None) -> dict:
    """Where a revision sends outbound traffic. With no connector and no network, nothing goes through a VPC."""
    vpc = vpc_access or {}
    interfaces = first(vpc, "networkInterfaces") or []
    connector = first(vpc, "connector")
    configured = bool(connector or interfaces)
    egress = first(vpc, "egress")
    if configured and egress in (None, "VPC_EGRESS_UNSPECIFIED"):
        egress = "PRIVATE_RANGES_ONLY"  # the documented default when the field is not set
    return {
        "vpc_access_configured": configured,
        "vpc_connector": connector,
        "vpc_networks": sorted({first(i, "network") for i in interfaces if first(i, "network")}),
        "vpc_subnetworks": sorted({first(i, "subnetwork") for i in interfaces if first(i, "subnetwork")}),
        "vpc_network_tags": sorted({t for i in interfaces for t in (first(i, "tags") or [])}),
        "vpc_egress": egress if configured else None,
        "routes_all_egress_through_vpc": configured and egress == "ALL_TRAFFIC",
    }


def revision_record(name: str, revision: dict | None, traffic_percent: int, is_latest_ready: bool, now: datetime) -> dict:
    """One revision that receives traffic or is the latest ready one. `revision` is None when it could not be read."""
    revision = revision or {}
    statuses = first(revision, "containerStatuses") or []
    raw_containers = first(revision, "containers") or []
    containers = []
    for raw in raw_containers:
        record = container_record(raw)
        # Statuses pair with containers by name; a single status belongs to the single container.
        status = next((s for s in statuses if first(s, "name") and first(s, "name") == record["name"]), None)
        if status is None and len(raw_containers) == 1 and len(statuses) == 1:
            status = statuses[0]
        resolved = first(status, "imageDigest")
        containers.append({
            "name": record["name"],
            "image": record["image"],
            "image_pinned_by_digest": record["image_pinned_by_digest"],
            "resolved_image_digest": resolved,
            "image_sha256": image_digest(resolved) or image_digest(record["image"]),
            "base_image_uri": record["base_image_uri"],
        })
    create_time = first(revision, "createTime")
    return {
        "name": name,
        "readable": bool(revision),
        "create_time": create_time,
        "age_days": age_days(create_time, now),
        "creator": first(revision, "creator"),
        "traffic_percent": traffic_percent,
        "serves_traffic": traffic_percent > 0,
        "is_latest_ready": is_latest_ready,
        "service_account": first(revision, "serviceAccount"),
        "vpc_egress": vpc_fields(first(revision, "vpcAccess"))["vpc_egress"],
        "containers": containers,
    }


def traffic_records(service: dict) -> list[dict]:
    """The observed traffic split. A target of the latest type that names no revision goes to the latest ready one."""
    latest_ready = basename(first(service, "latestReadyRevision"))
    targets = []
    for status in first(service, "trafficStatuses") or []:
        kind = first(status, "type") or "TRAFFIC_TARGET_ALLOCATION_TYPE_UNSPECIFIED"
        revision = basename(first(status, "revision"))
        if not revision and kind == "TRAFFIC_TARGET_ALLOCATION_TYPE_LATEST":
            revision = latest_ready
        targets.append({
            "type": kind,
            "revision": revision or None,
            "percent": first(status, "percent") or 0,
            "tag": first(status, "tag") or None,
        })
    return sorted(targets, key=lambda t: (t["revision"] or "", t["tag"] or "", t["type"]))


def revisions_to_read(service: dict) -> list[str]:
    """Short names of the revisions that receive traffic, plus the latest ready one."""
    names = {t["revision"] for t in traffic_records(service) if t["revision"] and t["percent"] > 0}
    latest_ready = basename(first(service, "latestReadyRevision"))
    if latest_ready:
        names.add(latest_ready)
    return sorted(names)


def service_record(service: dict, policy: dict | None, revisions: dict, now: datetime) -> dict:
    """Normalize one Service. `policy` is None when its IAM policy could not be read; `revisions` maps a short
    revision name to its Revision, or to None when that read failed."""
    resource_name = first(service, "name")
    template = first(service, "template") or {}
    containers = [container_record(c) for c in (first(template, "containers") or [])]
    bindings = binding_records(policy)
    public = public_grants(bindings)
    invokers = sorted({m for b in bindings if b["role"] in INVOKER_ROLES for m in b["members"]})
    invoker_check_disabled = bool(first(service, "invokerIamDisabled"))
    ingress = first(service, "ingress") or "INGRESS_TRAFFIC_UNSPECIFIED"
    binauthz = first(service, "binaryAuthorization") or {}
    binauthz_policy = first(binauthz, "policy") or None
    binauthz_mode = "named_policy" if binauthz_policy else "project_policy" if first(binauthz, "useDefault") else "disabled"
    breakglass = first(binauthz, "breakglassJustification") or None
    account = first(template, "serviceAccount") or None
    kms = first(template, "encryptionKey") or None
    build = first(service, "buildConfig") or {}

    traffic = traffic_records(service)
    percent_by_revision: dict = {}
    for target in traffic:
        if target["revision"]:
            percent_by_revision[target["revision"]] = percent_by_revision.get(target["revision"], 0) + target["percent"]
    latest_ready = basename(first(service, "latestReadyRevision")) or None
    latest_created = basename(first(service, "latestCreatedRevision")) or None
    revision_records = [
        revision_record(name, revisions.get(name), percent_by_revision.get(name, 0), name == latest_ready, now)
        for name in sorted(revisions)
    ]
    serving = [r for r in revision_records if r["serves_traffic"]]
    serving_ages = [r["age_days"] for r in serving if r["age_days"] is not None]
    serving_names = sorted(name for name, percent in percent_by_revision.items() if percent > 0)

    return {
        "name": basename(resource_name),
        "resource_name": resource_name,
        "region": location_of(resource_name),
        "multi_region_regions": sorted(first(first(service, "multiRegionSettings"), "regions") or []),
        "uri": first(service, "uri"),
        "urls": sorted(first(service, "urls") or []),
        "default_url_disabled": bool(first(service, "defaultUriDisabled")),
        "ingress": ingress,
        "ingress_open_to_all": None if ingress == "INGRESS_TRAFFIC_UNSPECIFIED" else ingress == "INGRESS_TRAFFIC_ALL",
        "iap_enabled": bool(first(service, "iapEnabled")),
        "ssh_enabled": bool(first(service, "sshEnabled")),
        "invoker_iam_check_disabled": invoker_check_disabled,
        "iam_policy_readable": policy is not None,
        "iam_bindings": bindings,
        "invoker_members": invokers,
        "non_service_account_invokers": [m for m in invokers if not m.startswith("serviceAccount:")],
        "public_grants": public,
        # Unknown, not false, when the policy could not be read and the check is on.
        "allows_unauthenticated": True if invoker_check_disabled or public else (False if policy is not None else None),
        "service_account": account,
        "uses_default_compute_service_account": account is None or bool(_DEFAULT_COMPUTE_ACCOUNT.match(account)),
        **vpc_fields(first(template, "vpcAccess")),
        "containers": containers,
        "images": sorted({c["image"] for c in containers if c["image"]}),
        "all_images_pinned_by_digest": bool(containers) and all(c["image_pinned_by_digest"] for c in containers),
        "container_ports": sorted({p["container_port"] for c in containers for p in c["ports"] if p["container_port"]}),
        "automatic_base_image_updates": any(c["automatic_base_image_updates"] for c in containers)
        or bool(first(build, "enableAutomaticUpdates")),
        "build_base_image": first(build, "baseImage"),
        "function_target": first(build, "functionTarget"),
        "binary_authorization_mode": binauthz_mode,
        "binary_authorization_enabled": binauthz_mode != "disabled",
        "binary_authorization_policy": binauthz_policy,
        "binary_authorization_breakglass": breakglass is not None,
        "binary_authorization_breakglass_justification": breakglass,
        "cmek": kms is not None,
        "kms_key_name": kms,
        "latest_ready_revision": latest_ready,
        "latest_created_revision": latest_created,
        "traffic": traffic,
        "serving_revision_names": serving_names,
        "serves_only_latest_created_revision": bool(serving_names) and serving_names == [latest_created],
        "revisions": revision_records,
        "oldest_serving_revision_age_days": max(serving_ages) if serving_ages else None,
        "create_time": first(service, "createTime"),
        "update_time": first(service, "updateTime"),
        "creator": first(service, "creator"),
        "last_modifier": first(service, "lastModifier"),
        "labels": first(service, "labels") or {},
    }


def _label(service: dict) -> str:
    return f"{service['region']}/{service['name']}"


def summarize(services: list[dict], *, api_readable: bool = True, locations_checked: int = 0) -> dict:
    unauthenticated = [s for s in services if s["allows_unauthenticated"]]
    ingress_all = [s for s in services if s["ingress_open_to_all"]]
    not_all_egress = [s for s in services if not s["routes_all_egress_through_vpc"]]
    pinned = [s for s in services if s["all_images_pinned_by_digest"]]
    unpinned = [s for s in services if not s["all_images_pinned_by_digest"]]
    serving = [r for s in services for r in s["revisions"] if r["serves_traffic"]]
    dated = sorted(
        ((r["create_time"], r["age_days"]) for r in serving if r["age_days"] is not None),
        key=lambda pair: parse_timestamp(pair[0]),
    )
    by_ingress = {value: 0 for value in INGRESS_VALUES}
    for s in services:
        by_ingress[s["ingress"]] = by_ingress.get(s["ingress"], 0) + 1
    return {
        "cloud_run_api_readable": api_readable,
        "locations_checked": locations_checked,
        "total_services": len(services),
        "regions_in_use": sorted({s["region"] for s in services if s["region"]}),
        "services_allowing_unauthenticated": len(unauthenticated),
        "unauthenticated_services": sorted(_label(s) for s in unauthenticated),
        "services_with_invoker_iam_check_disabled": sum(1 for s in services if s["invoker_iam_check_disabled"]),
        "services_with_public_iam_grant": sum(1 for s in services if s["public_grants"]),
        "services_with_unreadable_iam_policy": sum(1 for s in services if not s["iam_policy_readable"]),
        "services_with_non_service_account_invokers": sum(1 for s in services if s["non_service_account_invokers"]),
        "services_by_ingress": by_ingress,
        "services_with_ingress_all": len(ingress_all),
        "ingress_all_services": sorted(_label(s) for s in ingress_all),
        "services_with_default_url_enabled": sum(1 for s in services if not s["default_url_disabled"]),
        "services_routing_all_egress_through_vpc": len(services) - len(not_all_egress),
        "services_not_routing_all_egress_through_vpc": len(not_all_egress),
        "egress_not_through_vpc_services": sorted(_label(s) for s in not_all_egress),
        "services_without_vpc_access": sum(1 for s in services if not s["vpc_access_configured"]),
        "services_using_default_compute_service_account": sum(1 for s in services if s["uses_default_compute_service_account"]),
        "service_accounts_in_use": sorted({s["service_account"] for s in services if s["service_account"]}),
        "services_with_all_images_pinned_by_digest": len(pinned),
        "services_with_image_not_pinned_by_digest": len(unpinned),
        "unpinned_image_services": sorted(_label(s) for s in unpinned),
        "digest_pinned_percentage": coverage_percentage(len(pinned), len(services)),
        "services_with_binary_authorization": sum(1 for s in services if s["binary_authorization_enabled"]),
        "services_with_binary_authorization_breakglass": sum(1 for s in services if s["binary_authorization_breakglass"]),
        "cmek_services": sum(1 for s in services if s["cmek"]),
        "services_with_automatic_base_image_updates": sum(1 for s in services if s["automatic_base_image_updates"]),
        "serving_revisions": len(serving),
        "unreadable_revisions": sum(1 for s in services for r in s["revisions"] if not r["readable"]),
        "serving_revisions_without_image_digest": sum(
            1 for r in serving if not r["containers"] or any(c["image_sha256"] is None for c in r["containers"])
        ),
        "services_serving_older_revisions": sum(
            1 for s in services if s["serving_revision_names"] and not s["serves_only_latest_created_revision"]
        ),
        "oldest_serving_revision_create_time": dated[0][0] if dated else None,
        "oldest_serving_revision_age_days": dated[0][1] if dated else None,
    }


# --- collection ---

def list_complete(request_for_page, items_key: str) -> list[dict]:
    """list_all, but a response that names locations it could not reach is an error, not a shorter list."""
    unreached: list[str] = []

    class _Tapped:
        def __init__(self, request):
            self._request = request

        def execute(self, **kwargs):
            response = self._request.execute(**kwargs) or {}
            unreached.extend(response.get("unreachable") or [])
            return response

    items = list_all(lambda token: _Tapped(request_for_page(token)), items_key)
    if unreached:
        raise RuntimeError(f"the list is incomplete, the API timed out reaching: {', '.join(sorted(set(unreached)))}")
    return items


def collect_services(project, creds, collector: Collector, now: datetime) -> tuple[list[dict] | None, int]:
    """Every service in every Cloud Run location, or None when the services could not all be listed."""

    def _open():
        # The v2 API has no method that lists locations, and its services.list takes one region at a time.
        locations = location_ids(rest_service("run", "v1", creds).projects().locations(), project)
        return locations, rest_service("run", "v2", creds).projects().locations().services()

    opened = collector.guard("run.projects.locations.list", _open, tolerate=service_disabled)
    if opened is None:
        return None, 0
    locations, services = opened

    raw: list[dict] = []
    for location in locations:
        parent = f"projects/{project}/locations/{location}"
        found = collector.guard(
            f"run.projects.locations.services.list ({location})",
            lambda parent=parent: list_complete(lambda token: services.list(parent=parent, pageToken=token), "services"),
            tolerate=service_disabled,
        )
        if found is None:
            return None, 0  # one unread region would make the whole list look shorter than it is
        raw.extend(found)

    records = []
    for service in {s["name"]: s for s in raw if s.get("name")}.values():
        name = service["name"]
        policy = collector.guard(
            f"run.projects.locations.services.getIamPolicy ({name})",
            lambda name=name: services.getIamPolicy(resource=name, options_requestedPolicyVersion=3).execute(
                num_retries=gcp_common.API_RETRIES
            ),
        )
        revisions = {
            short: collector.guard(
                f"run.projects.locations.services.revisions.get ({name}/revisions/{short})",
                lambda short=short, name=name: services.revisions().get(name=f"{name}/revisions/{short}").execute(
                    num_retries=gcp_common.API_RETRIES
                ),
            )
            for short in revisions_to_read(service)
        }
        records.append(service_record(service, policy, revisions, now))
    return sorted(records, key=lambda r: r.get("resource_name") or ""), len(locations)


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

    services: list[dict] | None = None
    locations_checked = 0
    if project and creds is not None:
        services, locations_checked = collect_services(project, creds, collector, now)
    elif not project:
        collector.record(
            "resolve_project",
            RuntimeError("no project id (set GOOGLE_CLOUD_PROJECT or configure ADC)"),
        )

    evidence = build_payload(
        project=project,
        project_source=proj["project_source"],
        collector=collector,
        results={"services": services or []},
        summary=summarize(services or [], api_readable=services is not None, locations_checked=locations_checked),
    )

    filename = f"gcp_cloud_run_services_{sanitize_for_filename(project or 'unknown')}.json"
    path = write_evidence(output_dir, filename, evidence)

    if not collector.ok:
        reason, code = collector.failure_report()
        report_failure(reason, code)
        return 1
    logger.info("Evidence saved to %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Access Context Manager for the project's organization: access levels with their device rules, and where they are required."""

import logging
import os
import re
import sys
from pathlib import Path

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
import gcp_common  # noqa: E402
from gcp_common import (  # noqa: E402
    CLOUD_PLATFORM_SCOPE,
    Collector,
    access_denied,
    basename,
    build_payload,
    credentials,
    dig,
    first,
    list_all,
    resolve_project,
    rest_service,
    sanitize_for_filename,
    service_disabled,
    write_evidence,
    report_failure,
)

logger = logging.getLogger("gcp_access_context_manager_levels")

# Access Context Manager accepts no scope but cloud-platform, and projects.getAncestry accepts it too.
SCOPES = [CLOUD_PLATFORM_SCOPE]

# What a device policy can ask of a device, plus one for a custom level whose expression reads device attributes.
DEVICE_REQUIREMENTS = (
    "screen_lock", "encrypted_storage", "os_type", "minimum_os_version", "verified_chrome_os",
    "corp_owned", "admin_approval", "managed_device", "custom_expression",
)
_UNMANAGED_LEVELS = ("NONE", "MANAGEMENT_UNSPECIFIED")
_DEVICE_ATTRIBUTE = re.compile(r"\bdevice\.")
_URL = re.compile(r"https?://\S+")
# A 403 that is not an IAM denial on the organization: the token's scope, the calling project, billing, a quota or a
# service perimeter refused the call. Those are the operator's to fix, so they fail the run.
_NOT_AN_IAM_DENIAL = (
    "access_token_scope_insufficient", "insufficient authentication scopes", "user_project_denied",
    "billing_disabled", "billing to be enabled", "security_policy_violated", "vpcservicecontrols",
    "prohibited by organization's policy", "rate_limit_exceeded", "ratelimitexceeded", "quota",
)


# --- pure transforms ---

def organization_of(ancestry: dict) -> str | None:
    """`organizations/<id>` from a projects.getAncestry response, or None for a project under no organization."""
    for ancestor in first(ancestry, "ancestor") or []:
        if dig(ancestor, "resourceId", "type") == "organization" and dig(ancestor, "resourceId", "id"):
            return f"organizations/{dig(ancestor, 'resourceId', 'id')}"
    return None


def policy_record(policy: dict, *, access_levels_read: bool = True, service_perimeters_read: bool = True) -> dict:
    """Normalize one AccessPolicy. A policy with no scopes covers the whole organization."""
    scopes = sorted(first(policy, "scopes") or [])
    return {
        "name": first(policy, "name"),
        "title": first(policy, "title"),
        "parent": first(policy, "parent"),
        "scopes": scopes,
        "organization_wide": not scopes,
        "access_levels_read": access_levels_read,
        "service_perimeters_read": service_perimeters_read,
    }


def device_policy_record(policy: dict) -> dict:
    return {
        "require_screen_lock": bool(first(policy, "requireScreenlock")),
        "allowed_encryption_statuses": sorted(first(policy, "allowedEncryptionStatuses") or []),
        "os_constraints": sorted(
            (
                {
                    "os_type": first(c, "osType"),
                    "minimum_version": first(c, "minimumVersion"),
                    "require_verified_chrome_os": bool(first(c, "requireVerifiedChromeOs")),
                }
                for c in first(policy, "osConstraints") or []
            ),
            key=lambda c: (c["os_type"] or "", c["minimum_version"] or ""),
        ),
        "require_corp_owned": bool(first(policy, "requireCorpOwned")),
        "require_admin_approval": bool(first(policy, "requireAdminApproval")),
        "allowed_device_management_levels": sorted(first(policy, "allowedDeviceManagementLevels") or []),
    }


def device_requirements_of(device_policy: dict | None) -> list[str]:
    """What a normalized device policy asks of a device. An empty list in the policy allows everything, so asks nothing."""
    if not device_policy:
        return []
    statuses = device_policy["allowed_encryption_statuses"]
    management = device_policy["allowed_device_management_levels"]
    constraints = device_policy["os_constraints"]
    asked = {
        "screen_lock": device_policy["require_screen_lock"],
        # ENCRYPTION_UNSUPPORTED and ENCRYPTION_UNSPECIFIED admit a device whose storage is not encrypted.
        "encrypted_storage": bool(statuses) and set(statuses) <= {"ENCRYPTED"},
        "os_type": bool(constraints),
        "minimum_os_version": any(c["minimum_version"] for c in constraints),
        "verified_chrome_os": any(c["require_verified_chrome_os"] for c in constraints),
        "corp_owned": device_policy["require_corp_owned"],
        "admin_approval": device_policy["require_admin_approval"],
        "managed_device": bool(management) and not any(level in management for level in _UNMANAGED_LEVELS),
    }
    return [name for name in DEVICE_REQUIREMENTS if asked.get(name)]


def condition_record(condition: dict) -> dict:
    """Normalize one Condition of a basic level. Absent lists mean no restriction of that kind."""
    device = first(condition, "devicePolicy")
    device_policy = device_policy_record(device) if device is not None else None
    return {
        "negate": bool(first(condition, "negate")),
        "ip_subnetworks": sorted(first(condition, "ipSubnetworks") or []),
        "vpc_networks": sorted(
            dig(source, "vpcSubnetwork", "network") or "" for source in first(condition, "vpcNetworkSources") or []
        ),
        "regions": sorted(first(condition, "regions") or []),
        "members": sorted(first(condition, "members") or []),
        "required_access_levels": sorted(first(condition, "requiredAccessLevels") or []),
        "device_policy": device_policy,
        "device_requirements": device_requirements_of(device_policy),
    }


def access_level_record(level: dict, organization_wide_policy: bool | None = None) -> dict:
    """Normalize one AccessLevel. The device verdict is filled in by `resolve_device_requirements`."""
    resource_name = first(level, "name") or ""
    basic = first(level, "basic")
    custom = first(level, "custom")
    expression = dig(custom, "expr", "expression") if custom is not None else None
    return {
        "name": basename(resource_name) or None,
        "resource_name": resource_name or None,
        "policy": resource_name.split("/accessLevels/")[0] if "/accessLevels/" in resource_name else None,
        "organization_wide_policy": organization_wide_policy,
        "title": first(level, "title"),
        "description": first(level, "description") or None,
        "level_type": "basic" if basic is not None else "custom" if custom is not None else "unknown",
        "combining_function": (first(basic, "combiningFunction") or "AND") if basic is not None else None,
        "conditions": [condition_record(c) for c in first(basic, "conditions") or []],
        "custom_expression": expression,
        "custom_expression_reads_device": bool(_DEVICE_ATTRIBUTE.search(expression or "")),
        "device_requirements": [],
        "constrains_device_posture": False,
    }


def resolve_device_requirements(levels: list[dict]) -> list[dict]:
    """Each level with the device requirements a request must meet to be granted it.

    AND joins the conditions, so any one condition's requirement holds; OR lets one condition grant the level, so
    only a requirement every condition asks holds. A negated condition asks nothing, and a condition that requires
    another level inherits that level's requirements.
    """
    by_name = {level["resource_name"]: level for level in levels}

    def required(name: str, seen: frozenset) -> set:
        level = by_name.get(name)
        if level is None or name in seen:
            return set()
        if level["level_type"] == "custom":
            return {"custom_expression"} if level["custom_expression_reads_device"] else set()
        per_condition = []
        for condition in level["conditions"]:
            asked: set = set()
            if not condition["negate"]:
                asked = set(condition["device_requirements"])
                for other in condition["required_access_levels"]:
                    asked |= required(other, seen | {name})
            per_condition.append(asked)
        if not per_condition:
            return set()
        return set.intersection(*per_condition) if level["combining_function"] == "OR" else set.union(*per_condition)

    resolved = []
    for level in levels:
        asked = required(level["resource_name"], frozenset())
        resolved.append({
            **level,
            "device_requirements": [name for name in DEVICE_REQUIREMENTS if name in asked],
            "constrains_device_posture": bool(asked),
        })
    return resolved


def _seconds(duration) -> float:
    try:
        return float(str(duration or "0").rstrip("s"))
    except ValueError:
        return 0.0


def session_record(settings: dict | None) -> dict:
    """Normalize SessionSettings. A session length applies only when it is enabled and is not zero."""
    length = first(settings, "sessionLength")
    enabled = bool(first(settings, "sessionLengthEnabled"))
    return {
        "session_length": length,
        "session_length_enabled": enabled,
        "session_length_enforced": enabled and _seconds(length) > 0,
        "session_reauth_method": first(settings, "sessionReauthMethod"),
        "max_inactivity": first(settings, "maxInactivity"),
        "use_oidc_max_age": bool(first(settings, "useOidcMaxAge")),
    }


def _principal(binding: dict) -> tuple[str | None, str | None]:
    if first(binding, "groupKey"):
        return "group", first(binding, "groupKey")
    principal = first(binding, "principal") or {}
    for key, kind in (("serviceAccount", "service_account"), ("serviceAccountProjectNumber", "service_account_project"),
                      ("federatedPrincipal", "federated_principal")):
        if first(principal, key):
            return kind, first(principal, key)
    return None, None


def user_access_binding_record(binding: dict) -> dict:
    """Normalize one GcpUserAccessBinding: the access levels and session settings it puts on a group's users."""
    kind, principal = _principal(binding)
    scoped = []
    for setting in first(binding, "scopedAccessSettings") or []:
        active = first(setting, "activeSettings") or {}
        scoped.append({
            "application_client_id": dig(setting, "scope", "clientScope", "restrictedClientApplication", "clientId"),
            "application_name": dig(setting, "scope", "clientScope", "restrictedClientApplication", "name"),
            "project": dig(setting, "scope", "clientScope", "restrictedProject", "name"),
            "access_levels": sorted(first(active, "accessLevels") or []),
            "dry_run_access_levels": sorted(dig(setting, "dryRunSettings", "accessLevels") or []),
            **session_record(first(active, "sessionSettings")),
        })
    scoped.sort(key=lambda s: (s["application_client_id"] or "", s["application_name"] or "", s["project"] or ""))
    levels = sorted(first(binding, "accessLevels") or [])
    dry_run = sorted(first(binding, "dryRunAccessLevels") or [])
    enforced = sorted(set(levels) | {level for s in scoped for level in s["access_levels"]})
    session = session_record(first(binding, "sessionSettings"))
    return {
        "name": basename(first(binding, "name")),
        "resource_name": first(binding, "name"),
        "principal_type": kind,
        "principal": principal,
        "access_levels": levels,
        "dry_run_access_levels": dry_run,
        **session,
        "scoped_access_settings": scoped,
        "enforced_access_levels": enforced,
        "requires_access_level": bool(enforced),
        "dry_run_only": not enforced and bool(dry_run or any(s["dry_run_access_levels"] for s in scoped)),
        "enforces_session_length": session["session_length_enforced"] or any(s["session_length_enforced"] for s in scoped),
        "device_posture_access_levels": [],
        "access_levels_not_read": [],
        "requires_device_posture_level": False,
    }


def _perimeter_levels(config: dict | None) -> list[str]:
    levels = set(first(config, "accessLevels") or [])
    for policy in first(config, "ingressPolicies") or []:
        levels |= {first(s, "accessLevel") for s in dig(policy, "ingressFrom", "sources") or [] if first(s, "accessLevel")}
    # "*" in an ingress rule means any source, not an access level.
    return sorted(levels - {"*"})


def perimeter_record(perimeter: dict) -> dict:
    """One ServicePerimeter, kept to its name and the access levels its enforced and dry-run configurations use."""
    resource_name = first(perimeter, "name") or ""
    return {
        "name": basename(resource_name) or None,
        "resource_name": resource_name or None,
        "policy": resource_name.split("/servicePerimeters/")[0] if "/servicePerimeters/" in resource_name else None,
        "title": first(perimeter, "title"),
        "perimeter_type": first(perimeter, "perimeterType") or "PERIMETER_TYPE_REGULAR",
        "access_levels": _perimeter_levels(first(perimeter, "status")),
        "dry_run_access_levels": _perimeter_levels(first(perimeter, "spec")),
    }


def link(levels: list[dict], bindings: list[dict], perimeters: list[dict]) -> tuple[list[dict], list[dict]]:
    """Levels with where this API shows them required, and bindings with the device posture levels they enforce.

    A binding that enforces a level which is not among `levels` (its policy could not be read) has no verdict:
    None, not False, unless another level it enforces is known to constrain device posture.
    """
    known = {level["resource_name"] for level in levels}
    device = {level["resource_name"] for level in levels if level["constrains_device_posture"]}
    linked_bindings = []
    for binding in bindings:
        enforced = set(binding["enforced_access_levels"])
        not_read = sorted(enforced - known)
        linked_bindings.append({
            **binding,
            "device_posture_access_levels": sorted(enforced & device),
            "access_levels_not_read": not_read,
            "requires_device_posture_level": True if enforced & device else None if not_read else False,
        })
    linked_levels = [
        {
            **level,
            "required_by_user_access_bindings": sorted(
                b["name"] or "" for b in bindings if level["resource_name"] in b["enforced_access_levels"]),
            "used_by_service_perimeters": sorted(
                p["resource_name"] or "" for p in perimeters if level["resource_name"] in p["access_levels"]),
        }
        for level in levels
    ]
    return linked_levels, linked_bindings


def summarize(
    *,
    policies: list[dict],
    levels: list[dict],
    bindings: list[dict],
    perimeters: list[dict],
    organization_resolved: bool = True,
    access_policies_readable: bool = True,
    user_access_bindings_readable: bool = True,
) -> dict:
    device = [level for level in levels if level["constrains_device_posture"]]
    return {
        "organization_resolved": organization_resolved,
        "access_policies_readable": access_policies_readable,
        "access_levels_readable": access_policies_readable and all(p["access_levels_read"] for p in policies),
        "service_perimeters_readable": access_policies_readable and all(p["service_perimeters_read"] for p in policies),
        "user_access_bindings_readable": user_access_bindings_readable,
        "total_access_policies": len(policies),
        "organization_wide_access_policies": sum(1 for p in policies if p["organization_wide"]),
        "scoped_access_policies": sum(1 for p in policies if not p["organization_wide"]),
        "total_access_levels": len(levels),
        "basic_access_levels": sum(1 for level in levels if level["level_type"] == "basic"),
        "custom_access_levels": sum(1 for level in levels if level["level_type"] == "custom"),
        "access_levels_constraining_device_posture": len(device),
        "organization_wide_access_levels_constraining_device_posture": sum(
            1 for level in device if level["organization_wide_policy"]),
        "device_posture_access_levels": sorted(level["resource_name"] or "" for level in device),
        "access_levels_by_device_requirement": {
            name: sum(1 for level in levels if name in level["device_requirements"]) for name in DEVICE_REQUIREMENTS
        },
        "total_user_access_bindings": len(bindings),
        "user_access_bindings_requiring_access_level": sum(1 for b in bindings if b["requires_access_level"]),
        "user_access_bindings_requiring_device_posture_level": sum(
            1 for b in bindings if b["requires_device_posture_level"]),
        "user_access_bindings_with_access_level_not_read": sum(1 for b in bindings if b["access_levels_not_read"]),
        "user_access_bindings_dry_run_only": sum(1 for b in bindings if b["dry_run_only"]),
        "user_access_bindings_enforcing_session_length": sum(1 for b in bindings if b["enforces_session_length"]),
        "access_levels_required_by_user_access_bindings": sorted(
            {level for b in bindings for level in b["enforced_access_levels"]}),
        "total_service_perimeters": len(perimeters),
        "access_levels_used_by_service_perimeters": sorted({level for p in perimeters for level in p["access_levels"]}),
    }


# --- collection ---

def above_project(exc: BaseException) -> bool:
    """`guard(tolerate=...)` for the organization's reads: a project-scoped role is not granted them, and the API may be off.

    Only an IAM denial counts. A 403 for the token's scope, the calling project, billing, quota or a perimeter is not
    the organization declining to be read, and stays a failure.
    """
    if service_disabled(exc):
        return True
    text = _URL.sub(" ", str(exc)).lower()
    if any(marker in text for marker in _NOT_AN_IAM_DENIAL):
        return False
    status = getattr(exc, "status_code", None) or getattr(getattr(exc, "resp", None), "status", None)
    return int(status) == 403 if status else access_denied(exc)


def execute(request) -> dict:
    return gcp_common.execute(request) or {}


def collect_organization(project, creds, collector: Collector) -> str | None:
    """The organization above the project. getAncestry needs only resourcemanager.projects.get, on the project."""

    def _get():
        crm = rest_service("cloudresourcemanager", "v1", creds)
        return execute(crm.projects().getAncestry(projectId=project, body={}))

    # Not tolerated when the API is off: every project has an ancestry, so that answer is a setup error, not "no organization".
    ancestry = collector.guard("cloudresourcemanager.projects.getAncestry", _get)
    return organization_of(ancestry) if ancestry is not None else None


def collect_access_context(organization, creds, collector: Collector) -> dict:
    """Policies, access levels, service perimeters and user access bindings of one organization."""
    built: dict = {}

    def acm():
        if "client" not in built:
            built["client"] = rest_service("accesscontextmanager", "v1", creds)
        return built["client"]

    def listed(operation, request_for_page, key):
        return collector.guard(operation, lambda: list_all(request_for_page, key), tolerate=above_project)

    raw_policies = listed(
        "accesscontextmanager.accessPolicies.list",
        lambda token: acm().accessPolicies().list(parent=organization, pageToken=token), "accessPolicies")
    policies, levels, perimeters = [], [], []
    for policy in sorted(raw_policies or [], key=lambda p: first(p, "name") or ""):
        name = first(policy, "name")
        raw_levels = listed(
            f"accesscontextmanager.accessPolicies.accessLevels.list ({name})",
            lambda token, name=name: acm().accessPolicies().accessLevels().list(parent=name, pageToken=token),
            "accessLevels")
        raw_perimeters = listed(
            f"accesscontextmanager.accessPolicies.servicePerimeters.list ({name})",
            lambda token, name=name: acm().accessPolicies().servicePerimeters().list(parent=name, pageToken=token),
            "servicePerimeters")
        record = policy_record(
            policy, access_levels_read=raw_levels is not None, service_perimeters_read=raw_perimeters is not None)
        policies.append(record)
        levels += [access_level_record(level, record["organization_wide"]) for level in raw_levels or []]
        perimeters += [perimeter_record(p) for p in raw_perimeters or []]

    # With no filter the list holds the bindings on groups, which is where users are put under an access level.
    raw_bindings = listed(
        "accesscontextmanager.organizations.gcpUserAccessBindings.list",
        lambda token: acm().organizations().gcpUserAccessBindings().list(parent=organization, pageToken=token),
        "gcpUserAccessBindings")
    bindings = [user_access_binding_record(b) for b in raw_bindings or []]
    levels, bindings = link(resolve_device_requirements(levels), bindings, perimeters)
    return {
        "policies_readable": raw_policies is not None,
        "bindings_readable": raw_bindings is not None,
        "access_policies": policies,
        "access_levels": sorted(levels, key=lambda r: r["resource_name"] or ""),
        "service_perimeters": sorted(perimeters, key=lambda r: r["resource_name"] or ""),
        "user_access_bindings": sorted(bindings, key=lambda r: r["resource_name"] or ""),
    }


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()

    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    collector = Collector(logger)

    proj = resolve_project(collector)
    project = proj["project"]
    creds = collector.guard("google.auth.default (credentials)", lambda: credentials(SCOPES))

    organization = None
    found = {"policies_readable": False, "bindings_readable": False, "access_policies": [], "access_levels": [],
             "service_perimeters": [], "user_access_bindings": []}
    if project and creds is not None:
        organization = collect_organization(project, creds, collector)
        if organization:
            found = collect_access_context(organization, creds, collector)
    elif not project:
        collector.record(
            "resolve_project",
            RuntimeError("no project id (set GOOGLE_CLOUD_PROJECT or configure ADC)"),
        )

    evidence = build_payload(
        project=project,
        project_source=proj["project_source"],
        collector=collector,
        results={
            "organization": organization,
            "access_policies": found["access_policies"],
            "access_levels": found["access_levels"],
            "service_perimeters": found["service_perimeters"],
            "user_access_bindings": found["user_access_bindings"],
        },
        summary=summarize(
            policies=found["access_policies"],
            levels=found["access_levels"],
            bindings=found["user_access_bindings"],
            perimeters=found["service_perimeters"],
            organization_resolved=organization is not None,
            access_policies_readable=found["policies_readable"],
            user_access_bindings_readable=found["bindings_readable"],
        ),
    )

    filename = f"gcp_access_context_manager_levels_{sanitize_for_filename(project or 'unknown')}.json"
    path = write_evidence(output_dir, filename, evidence)

    if not collector.ok:
        reason, code = collector.failure_report()
        report_failure(reason, code)
        return 1
    logger.info("Evidence saved to %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())

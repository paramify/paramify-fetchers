#!/usr/bin/env python3
"""Organization policy in force on one project: the effective policy for a watch list of constraints, and each policy set on the project."""

import logging
import os
import sys
from pathlib import Path

from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parent / "_shared"))
import gcp_common  # noqa: E402
from gcp_common import (  # noqa: E402
    Collector,
    basename,
    build_payload,
    credentials,
    first,
    list_all,
    resolve_project,
    rest_service,
    sanitize_for_filename,
    service_disabled,
    write_evidence,
    report_failure,
)

logger = logging.getLogger("gcp_org_policy_constraints")

# The API description also lists organizationpolicy.readonly, but Google's OAuth scope list for this API holds
# only cloud-platform, so a token may not be had for the narrower one. The IAM role limits it to reads.
SCOPES = ["https://www.googleapis.com/auth/cloud-platform"]

# Always read. Each id is in Google's list of organization policy constraints; one a project no longer offers is
# reported as not available, never asked for.
WATCHED_CONSTRAINTS = (
    "gcp.resourceLocations",
    "gcp.restrictNonCmekServices",
    "gcp.restrictCmekCryptoKeyProjects",
    "gcp.restrictTLSVersion",
    "storage.publicAccessPrevention",
    "storage.uniformBucketLevelAccess",
    "storage.secureHttpTransport",
    "compute.vmExternalIpAccess",
    "compute.requireOsLogin",
    "compute.disableSerialPortAccess",
    "compute.requireShieldedVm",
    "compute.skipDefaultNetworkCreation",
    "iam.disableServiceAccountKeyCreation",
    "iam.disableServiceAccountKeyUpload",
    "iam.allowedPolicyMemberDomains",
    "iam.automaticIamGrantsForDefaultServiceAccounts",
    "sql.restrictPublicIp",
    "sql.restrictAuthorizedNetworks",
    "run.allowedIngress",
    "cloudfunctions.allowedIngressSettings",
)
# List constraints Google defines as deny lists: an allow list is refused, and denied values are the restriction.
DENY_LIST_CONSTRAINTS = frozenset({"constraints/gcp.restrictNonCmekServices", "constraints/gcp.restrictTLSVersion"})
RESOURCE_LOCATIONS = "constraints/gcp.resourceLocations"
PUBLIC_ACCESS_PREVENTION = "constraints/storage.publicAccessPrevention"

CONSTRAINTS_LIST = "orgpolicy.projects.constraints.list"
POLICIES_LIST = "orgpolicy.projects.policies.list"
EFFECTIVE_GET = "orgpolicy.projects.policies.getEffectivePolicy"


# --- pure transforms ---

def constraint_id(name) -> str | None:
    """constraints/<id> from a constraint id or from a constraint or policy resource name."""
    short = basename(str(name).strip()) if name else None
    return f"constraints/{short}" if short else None


def extra_constraints(raw) -> list[str]:
    """The ids in a comma or space separated list, each as constraints/<id>, in the order given and once each."""
    ids = (constraint_id(part) for part in str(raw or "").replace(",", " ").split())
    return list(dict.fromkeys(i for i in ids if i))


def constraint_record(constraint: dict) -> dict:
    """What the project offers for one constraint: its type, its default and the constraint Google pairs it with."""
    boolean = first(constraint, "booleanConstraint")
    if first(constraint, "listConstraint") is not None:
        kind = "list"
    elif boolean is not None:
        kind = "boolean"
    else:
        kind = None
    return {
        "constraint": constraint_id(first(constraint, "name")),
        "display_name": first(constraint, "displayName"),
        "constraint_type": kind,
        # The API marks a managed constraint by a custom constraint definition inside booleanConstraint.
        "managed": first(boolean, "customConstraintDefinition") is not None,
        "constraint_default": first(constraint, "constraintDefault"),
        "equivalent_constraint": constraint_id(first(constraint, "equivalentConstraint")),
    }


def rule_record(rule: dict) -> dict:
    values = first(rule, "values") or {}
    condition = first(rule, "condition") or {}
    return {
        "enforce": first(rule, "enforce"),
        "allow_all": first(rule, "allowAll"),
        "deny_all": first(rule, "denyAll"),
        "allowed_values": sorted(first(values, "allowedValues") or []),
        "denied_values": sorted(first(values, "deniedValues") or []),
        "condition": first(condition, "expression"),
        "condition_title": first(condition, "title"),
        "parameters": first(rule, "parameters"),
    }


def _rules(spec) -> list[dict]:
    rules = [rule_record(r) for r in (first(spec, "rules") or [])]
    return sorted(rules, key=lambda r: (str(r["condition"]), str(r["enforce"]), r["allowed_values"], r["denied_values"]))


def verdict(rules: list[dict], constraint_type, *, deny_list: bool = False) -> dict:
    """What an effective policy's rules add up to. Conditions are already evaluated in an effective policy.

    `deny_list`: the constraint is one of DENY_LIST_CONSTRAINTS, so denied values restrict it.
    """
    allow_all = any(r["allow_all"] for r in rules)
    deny_all = any(r["deny_all"] for r in rules)
    allowed = sorted({v for r in rules for v in r["allowed_values"]})
    denied = sorted({v for r in rules for v in r["denied_values"]})
    enforce = [r["enforce"] for r in rules if r["enforce"] is not None]
    list_shaped = allow_all or deny_all or bool(allowed or denied)
    is_list = constraint_type == "list" or (constraint_type is None and list_shaped)
    is_boolean = constraint_type == "boolean" or (constraint_type is None and bool(enforce) and not list_shaped)

    enforced = restricted = None
    if is_boolean:
        if True in enforce and False in enforce:
            enforced = None  # rules that disagree: not a verdict this code should make
        else:
            enforced = True in enforce
    if is_list:
        limits = deny_all or bool(allowed) or (deny_list and bool(denied))
        if allow_all and limits:
            restricted = None
        elif limits:
            restricted = True
        elif allow_all or denied:
            restricted = False
    return {
        "enforced": enforced,
        "restricted": restricted,
        "allow_all": allow_all if is_list else None,
        "deny_all": deny_all if is_list else None,
        "allowed_values": allowed if is_list else [],
        "denied_values": denied if is_list else [],
    }


def effective_record(constraint: str, watch_reason: str, offered: dict | None, policy: dict | None,
                     *, status: str, in_constraint_list: bool | None, set_on_project: bool | None,
                     conditional_rules_on_project: int | None = None) -> dict:
    """One watched constraint: what the project offers for it and the policy in force after inheritance.

    `status` is read, not_offered (the project has no such constraint), not_found (offered, but the read answered
    404), failed, or not_read (nothing could be asked). `policy` is None unless it is read; every verdict is then None.
    `conditional_rules_on_project` counts the rules under a tag condition in the policy set on the project for this
    constraint (None when those policies were not listed): the effective policy is worked out for the project
    itself, so a tagged resource inside it can be under one of those rules instead.
    """
    offered = offered or {}
    kind = offered.get("constraint_type")
    rules = _rules(first(policy, "spec")) if policy is not None else []
    blank = {"enforced": None, "restricted": None, "allow_all": None, "deny_all": None,
             "allowed_values": [], "denied_values": []}
    return {
        "constraint": constraint,
        "watch_reason": watch_reason,
        "in_constraint_list": in_constraint_list,
        "display_name": offered.get("display_name"),
        "constraint_type": kind,
        "managed": offered.get("managed"),
        "constraint_default": offered.get("constraint_default"),
        "equivalent_constraint": offered.get("equivalent_constraint"),
        "effective_status": status,
        "effective_readable": policy is not None,
        "set_on_project": set_on_project,
        "conditional_rules_on_project": conditional_rules_on_project,
        **(verdict(rules, kind, deny_list=constraint in DENY_LIST_CONSTRAINTS) if policy is not None else blank),
        "rules": rules,
    }


def project_policy_record(policy: dict) -> dict:
    """One policy set on the project itself. `spec` is the policy in force; `dryRunSpec` only audits."""
    spec = first(policy, "spec")
    dry_run = first(policy, "dryRunSpec")
    rules = _rules(spec)
    constraint = constraint_id(first(policy, "name"))
    return {
        "constraint": constraint,
        "name": first(policy, "name"),
        "custom_constraint": basename(constraint or "").startswith("custom."),
        "has_spec": spec is not None,
        "has_dry_run_spec": dry_run is not None,
        "inherit_from_parent": bool(first(spec, "inheritFromParent")),
        "reset": bool(first(spec, "reset")),
        "update_time": first(spec, "updateTime"),
        "rule_count": len(rules),
        "conditional_rule_count": sum(1 for r in rules if r["condition"]),
        "rules": rules,
        "dry_run_rules": _rules(dry_run),
    }


def watch_list(offered: dict[str, dict], extra: list[str]) -> list[tuple[str, str]]:
    """(constraint, reason) for each constraint to read: the built-in list, the configured extras, then every
    constraint that the project's own constraint list pairs with one of those."""
    watched = {f"constraints/{name}": "default" for name in WATCHED_CONSTRAINTS}
    for constraint in extra:
        watched.setdefault(constraint, "extra")
    for constraint in list(watched):
        equivalent = (offered.get(constraint) or {}).get("equivalent_constraint")
        if equivalent:
            watched.setdefault(equivalent, "equivalent")
    return sorted(watched.items())


def _in_force(record: dict):
    """A watched constraint's own verdict: `restricted` for a list constraint, `enforced` for a boolean one."""
    return record["restricted"] if record["restricted"] is not None else record["enforced"]


def _with_equivalent(by_id: dict[str, dict], constraint: str):
    """The verdict across a constraint and the constraint Google pairs it with: True if either is, None if unknown.

    A True is held back to None when the project's own policy for either has a rule under a tag condition: the
    effective policy read is the project's, and a tagged resource inside it can be under the other rule.
    """
    record = by_id.get(constraint)
    if record is None:
        return None
    involved = [record]
    paired = by_id.get(record["equivalent_constraint"] or "")
    if paired is not None:
        involved.append(paired)
    states = [_in_force(r) for r in involved]
    if True in states:
        return None if any(r["conditional_rules_on_project"] for r in involved) else True
    return None if None in states else False


def summarize(effective: list[dict], project_policies: list[dict], *, api_readable: bool = True,
              project_policies_readable: bool = True) -> dict:
    by_id = {r["constraint"]: r for r in effective}
    locations = by_id.get(RESOURCE_LOCATIONS) or {}
    locations_read = bool(locations.get("effective_readable"))
    listed = project_policies_readable

    def ids(test) -> list[str]:
        return sorted(r["constraint"] for r in effective if test(r))

    return {
        "org_policy_api_readable": api_readable,
        "watched_constraints": len(effective),
        "watched_constraints_read": sum(1 for r in effective if r["effective_readable"]),
        "watched_constraints_not_available": ids(lambda r: r["effective_status"] == "not_offered"),
        "watched_constraints_unreadable": ids(lambda r: r["effective_status"] in ("not_found", "failed")),
        "resource_locations_restricted": _with_equivalent(by_id, RESOURCE_LOCATIONS),
        "resource_locations_allowed_values": locations["allowed_values"] if locations_read else None,
        "resource_locations_denied_values": locations["denied_values"] if locations_read else None,
        "storage_public_access_prevention_enforced": _with_equivalent(by_id, PUBLIC_ACCESS_PREVENTION),
        "enforced_constraints": ids(lambda r: r["enforced"] is True),
        "unenforced_constraints": ids(lambda r: r["enforced"] is False),
        "restricted_list_constraints": ids(lambda r: r["restricted"] is True),
        "unrestricted_list_constraints": ids(lambda r: r["restricted"] is False),
        "watched_constraints_with_conditional_rules":
            ids(lambda r: bool(r["conditional_rules_on_project"])) if listed else None,
        "project_policies_readable": project_policies_readable,
        "total_project_policies": len(project_policies) if listed else None,
        "project_policy_constraints": sorted(p["constraint"] or "" for p in project_policies) if listed else None,
        "project_policies_dry_run_only": sum(1 for p in project_policies if not p["has_spec"]) if listed else None,
        "project_policies_with_conditions":
            sum(1 for p in project_policies if p["conditional_rule_count"]) if listed else None,
        "project_policies_on_custom_constraints":
            sum(1 for p in project_policies if p["custom_constraint"]) if listed else None,
    }


# --- collection ---

def _no_such_policy(exc: BaseException) -> bool:
    """A 404, by HTTP status only: an error that is not an HTTP answer is never taken for a missing policy."""
    return getattr(exc, "status_code", None) == 404


def _no_such_constraint(exc: BaseException) -> bool:
    """A 404 or a 400: what an extra constraint the project does not have is expected to answer."""
    return getattr(exc, "status_code", None) in (400, 404)


def unread(extra: list[str]) -> dict:
    """What a run that read nothing reports: every watched constraint, each with no verdict."""
    records = [effective_record(constraint, reason, None, None, status="not_read", in_constraint_list=None,
                                set_on_project=None)
               for constraint, reason in watch_list({}, extra)]
    return {"api_readable": False, "effective": records, "project_policies": [], "project_policies_readable": False}


def read_effective(api, parent: str, constraint: str, listed: bool, collector: Collector) -> tuple[dict | None, str]:
    """(the effective policy or None, its status) for one constraint."""
    operation = f"{EFFECTIVE_GET} ({basename(constraint)})"
    name = f"{parent}/policies/{basename(constraint)}"

    def _read():
        policy = gcp_common.execute(api.policies().getEffectivePolicy(name=name)) or {}
        _rules(first(policy, "spec"))  # rules in a shape this code cannot read fail here, as a recorded failure
        return policy

    policy = collector.guard(operation, _read, tolerate=_no_such_policy if listed else _no_such_constraint)
    if policy is not None:
        return policy, "read"
    if any(skip["operation"] == operation for skip in collector.skipped):
        return None, "not_found" if listed else "not_offered"
    return None, "failed"


def collect(project, creds, collector: Collector, extra: list[str]) -> dict:
    """The constraints the project offers, the policies set on it, and the effective policy of each watched constraint."""
    parent = f"projects/{project}"
    api = collector.guard("orgpolicy (client)", lambda: rest_service("orgpolicy", "v2", creds).projects())
    if api is None:
        return unread(extra)

    constraints = collector.guard(
        CONSTRAINTS_LIST,
        lambda: [constraint_record(c) for c in list_all(
            lambda token: api.constraints().list(parent=parent, pageToken=token), "constraints")],
        tolerate=service_disabled,
    )
    if constraints is None and any(skip["operation"] == CONSTRAINTS_LIST for skip in collector.skipped):
        return unread(extra)  # the API is off, so no other call can answer

    policies = collector.guard(
        POLICIES_LIST,
        lambda: sorted((project_policy_record(p) for p in list_all(
            lambda token: api.policies().list(parent=parent, pageToken=token), "policies")),
            key=lambda p: p["constraint"] or ""),
    )
    project_policies = policies or []
    # Only a spec is in force; a dry-run spec audits, so its rules and conditions change nothing.
    in_force = {p["constraint"]: p["conditional_rule_count"] for p in project_policies if p["has_spec"]}
    offered = None
    if constraints is not None:
        offered = {c["constraint"]: c for c in constraints if c["constraint"]}

    effective = []
    for constraint, reason in watch_list(offered or {}, extra):
        listed = None if offered is None else constraint in offered
        policy, status = None, "not_read"
        if listed is False and reason != "extra":
            status = "not_offered"  # withdrawn by Google or not applicable here: nothing is asked for
        elif listed is not None:
            # An extra constraint is asked for even when the list lacks it: the list may not hold custom constraints.
            policy, status = read_effective(api, parent, constraint, listed, collector)
        effective.append(effective_record(
            constraint, reason, (offered or {}).get(constraint), policy, status=status, in_constraint_list=listed,
            set_on_project=(constraint in in_force) if policies is not None else None,
            conditional_rules_on_project=in_force.get(constraint, 0) if policies is not None else None,
        ))
    return {"api_readable": constraints is not None, "effective": effective, "project_policies": project_policies,
            "project_policies_readable": policies is not None}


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
    extra = extra_constraints(os.environ.get("GCP_ORG_POLICY_EXTRA_CONSTRAINTS"))

    collected = unread(extra)
    if project and creds is not None:
        collected = collect(project, creds, collector, extra)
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
            "effective_policies": collected["effective"],
            "project_policies": collected["project_policies"],
            "extra_constraints": extra,
        },
        summary=summarize(
            collected["effective"], collected["project_policies"], api_readable=collected["api_readable"],
            project_policies_readable=collected["project_policies_readable"],
        ),
    )

    filename = f"gcp_org_policy_constraints_{sanitize_for_filename(project or 'unknown')}.json"
    path = write_evidence(output_dir, filename, evidence)

    if not collector.ok:
        reason, code = collector.failure_report()
        report_failure(reason, code)
        return 1
    logger.info("Evidence saved to %s", path)
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""AWS Organizations service control policies (SCPs).

The SCPs with their JSON content and the OUs and accounts they attach to, plus the
organization and its roots. Optionally, for each account named in
SCP_EFFECTIVE_ACCOUNTS, the SCPs that apply to it: the ones attached to the
account, to each OU above it and to the root.

A read that failed is never shown as "no SCPs": `PolicyRead.Status` says whether
the SCP data was read, and a list that could not be read is null, not []. Only the
management account or a delegated administrator can list SCPs; see
fetchers/aws/README.md. The statuses:

  ok          -- read in full;
  not_enabled -- there is nothing to read (no organization);
  denied      -- the credentials may not read it;
  error       -- anything else (expired credentials, throttling, bad input).

Output: $EVIDENCE_DIR/aws_organizations_scp_<target>.json
Optional env: SCP_EFFECTIVE_ACCOUNTS, comma-separated account IDs, or `all`.
Optional env (else the ambient identity; the region defaults to us-east-1): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

Row = Dict[str, Any]
SCP = "SERVICE_CONTROL_POLICY"
NOT_IN_USE = "account not a member of an AWS Organization"
# OUs nest at most five deep under the root, so ten levels is a guard against a
# malformed answer, not a limit anyone will reach.
MAX_LEVELS = 10


class ReadStatus:
    """The outcome of a set of reads. The first failure names it: that is usually the
    cause, and every later call fails the same way."""

    def __init__(self) -> None:
        self.status, self.reason = "ok", ""

    def failed(self, status: str, reason: str) -> None:
        if self.status == "ok":
            self.status, self.reason = status, reason

    def record(self) -> Row:
        return {"Status": self.status, "Reason": self.reason or None}


def failure(operation: str, error: str) -> Tuple[str, str]:
    """The status and the reason of one failed read."""
    status = "denied" if aws.classify([error]) == "not_authorized" else "error"
    return status, f"{operation}: {error[:300] or 'failed with no error output'}"


def first(*values: Any) -> Any:
    return next((value for value in values if value is not None), None)


def policy_content(policy: Row) -> Any:
    """The SCP's document, or None when it was not read or does not parse: one such SCP
    must not cost the others."""
    try:
        return json.loads(policy["Content"])
    except (KeyError, ValueError):
        return None


def read_policies(run: aws.Run, read: ReadStatus) -> Optional[List[Row]]:
    def call(name: str, operation: str, **params: Any) -> Optional[Row]:
        answer = run.call("organizations", operation, label=f"aws organizations {name} failed", **params)
        if answer is None:
            read.failed(*failure(name, run.error))
        return answer

    listed = call(f"list-policies ({SCP})", "list_policies", Filter=SCP)
    if listed is None:
        return None
    policies = []
    for row in listed.get("Policies") or []:
        ident = row["Id"]
        # An SCP whose describe-policy failed keeps what list-policies returned.
        policy = (call(f"describe-policy ({ident})", "describe_policy", PolicyId=ident) or {}).get("Policy") or {}
        targets = call(f"list-targets-for-policy ({ident})", "list_targets_for_policy", PolicyId=ident)
        summary = policy.get("PolicySummary") or {}
        policies.append({
            "Id": first(summary.get("Id"), ident),
            "Arn": first(summary.get("Arn"), row.get("Arn")),
            "Name": first(summary.get("Name"), row.get("Name")),
            "Type": first(summary.get("Type"), SCP),
            "AwsManaged": first(summary.get("AwsManaged"), row.get("AwsManaged")),
            "Content": policy_content(policy),
            "Targets": None if targets is None else targets.get("Targets"),
        })
    return policies


class EffectiveScps:
    """The SCPs that apply to an account. DescribeEffectivePolicy does not support SCPs,
    so they are collected level by level, from the account up to the root. Parents and
    per-level answers are kept by id: an OU shared by 500 accounts is looked up once."""

    def __init__(self, run: aws.Run, organization: Optional[Row], roots: Optional[List[Row]],
                 policies: Optional[List[Row]]) -> None:
        self.run = run
        self.management = (organization or {}).get("MasterAccountId") or None
        self.root_ids = [root["Id"] for root in roots or []]
        self.parents: Dict[str, Tuple[str, str]] = {}
        self.attached: Dict[str, List[Row]] = {}
        # When every SCP's targets were read, they say which SCPs are attached at a
        # level, so a full read costs only the parent lookups. Otherwise each level is
        # asked directly.
        self.targets_known = policies is not None and all(policy["Targets"] is not None for policy in policies)
        if self.targets_known:
            for policy in policies or []:
                for target in policy["Targets"]:
                    self.attached.setdefault(target["TargetId"], []).append({"Id": policy["Id"], "Name": policy["Name"]})

    def read_tree(self) -> None:
        """Fill in the parents from each root down: two calls per root or OU, however many
        accounts it holds, instead of one list-parents call per account. The accounts
        under a parent whose call failed are left out, so list-parents is asked for them."""
        queue = list(self.root_ids)
        while queue:
            ident = queue.pop(0)
            parent = (ident, "ROOT" if ident in self.root_ids else "ORGANIZATIONAL_UNIT")
            answer = self.run.call("organizations", "list_accounts_for_parent", ParentId=ident,
                                   label=f"aws organizations list-accounts-for-parent ({ident}) failed") or {}
            for account in answer.get("Accounts") or []:
                self.parents[account["Id"]] = parent
            answer = self.run.call("organizations", "list_organizational_units_for_parent", ParentId=ident,
                                   label=f"aws organizations list-organizational-units-for-parent ({ident}) failed") or {}
            for unit in answer.get("OrganizationalUnits") or []:
                # A tree has no cycles; this guard keeps a bad answer from looping.
                if unit["Id"] not in self.parents:
                    self.parents[unit["Id"]] = parent
                    queue.append(unit["Id"])

    def path(self, account: str, read: ReadStatus) -> List[Row]:
        """The account, each OU above it, the root."""
        levels = [{"Type": "ACCOUNT", "Id": account}]
        for _ in range(MAX_LEVELS):
            child = levels[-1]["Id"]
            if child not in self.parents:
                answer = self.run.call("organizations", "list_parents", ChildId=child, label=False) or {}
                parents = answer.get("Parents")
                if not parents:
                    self.run.fail(f"aws organizations list-parents ({child}) failed")
                    read.failed(*failure(f"list-parents ({child})", self.run.error))
                    return levels
                self.parents[child] = parents[0]["Id"], parents[0]["Type"]
            ident, kind = self.parents[child]
            levels.append({"Type": kind, "Id": ident})
            if kind == "ROOT":
                return levels
        self.run.fail(f"aws organizations list-parents ({account}) never reached the root")
        read.failed("error", f"list-parents: no root within {MAX_LEVELS} levels above {account}")
        return levels

    def policies_at(self, ident: str, read: ReadStatus) -> List[Row]:
        if ident not in self.attached and not self.targets_known:
            answer = self.run.call("organizations", "list_policies_for_target", TargetId=ident, Filter=SCP,
                                   label=f"aws organizations list-policies-for-target ({ident}) failed")
            if answer is None:
                read.failed(*failure(f"list-policies-for-target ({ident})", self.run.error))
                return []
            self.attached[ident] = [{"Id": p.get("Id"), "Name": p.get("Name")} for p in answer.get("Policies") or []]
        return self.attached.get(ident, [])

    def account(self, account: str) -> Tuple[Row, ReadStatus]:
        """One account that cannot be read does not cost the others: it gets its own
        status and reason, and null Path and Policies."""
        read = ReadStatus()
        levels: List[Row] = []
        policies: List[Row] = []
        if re.fullmatch(r"[0-9]{12}", account):
            levels = self.path(account, read)
            for level in levels:
                if read.status != "ok":
                    break
                policies += [{**policy, "AttachedToType": level["Type"], "AttachedToId": level["Id"]}
                             for policy in self.policies_at(level["Id"], read)]
        else:
            problem = f"SCP_EFFECTIVE_ACCOUNTS entry '{account}' is not a 12-digit AWS account ID"
            self.run.fail(problem)
            # So the run is classified as bad_config, not as a generic partial failure.
            self.run.errors.append(f"InvalidInput: {problem}")
            read.failed("error", "not a 12-digit AWS account ID")
        known = read.status == "ok"
        return {
            "AccountId": account,
            "IsManagementAccount": None if self.management is None else account == self.management,
            **read.record(),
            "Path": levels if known else None,
            "Policies": policies if known else None,
        }, read


def effective_scps(run: aws.Run, wanted: str, scps: EffectiveScps) -> Row:
    read = ReadStatus()
    records: Optional[List[Row]] = []
    if wanted.lower() == "all":
        listed = run.call("organizations", "list_accounts")
        accounts = [account["Id"] for account in (listed or {}).get("Accounts") or []]
        if listed is None:
            read.failed(*failure("list-accounts", run.error))
            records = None
        else:
            scps.read_tree()
    else:
        accounts = [account for account in wanted.split(",") if account]
    for account in dict.fromkeys(accounts):
        record, account_read = scps.account(account)
        if records is not None:
            records.append(record)
        if account_read.status != "ok":
            read.failed(account_read.status, f"{account}: {account_read.reason}")
    return {"EffectiveScpsRead": read.record(), "EffectiveScps": records}


def not_in_use(wanted: str) -> Row:
    status = {"Status": "not_enabled", "Reason": NOT_IN_USE}
    return {
        "Organization": {},
        "Roots": [],
        "ServiceControlPolicies": [],
        "OrganizationsInUse": False,
        "Note": f"{NOT_IN_USE} (no SCPs apply)",
        "ScpsEnabled": False,
        "PolicyRead": status,
        **({"EffectiveScpsRead": status, "EffectiveScps": []} if wanted else {}),
    }


def collect(run: aws.Run) -> None:
    # Whitespace is ignored so "111122223333, 444455556666" works as typed.
    wanted = re.sub(r"\s", "", os.environ.get("SCP_EFFECTIVE_ACCOUNTS", ""))

    # describe-organization succeeds from any member account, so an answer here says
    # nothing about whether the SCP reads below will be allowed.
    answer = run.call("organizations", "describe_organization", label=False)
    if answer is None:
        if run.service_unavailable:
            # Valid evidence, not a failure: a standalone account has no SCPs. This
            # answer ends the run well, whatever failed before it.
            run.results.append(not_in_use(wanted))
            run.failures.clear()
            return
        run.fail(f"aws organizations describe-organization failed: {run.error}")
    organization = (answer or {}).get("Organization")

    read = ReadStatus()
    answer = run.call("organizations", "list_roots")
    if answer is None:
        read.failed(*failure("list-roots", run.error))
    roots = (answer or {}).get("Roots")
    policies = read_policies(run, read)
    record = {
        "Organization": organization,
        "Roots": roots,
        "ServiceControlPolicies": policies,
        "OrganizationsInUse": None if organization is None else True,
        # Each root's PolicyTypes says whether the SCP policy type is enabled there.
        "ScpsEnabled": None if roots is None else any(
            kind.get("Type") == SCP and kind.get("Status") == "ENABLED"
            for root in roots for kind in root.get("PolicyTypes") or []),
        "PolicyRead": read.record(),
    }
    if wanted:
        record.update(effective_scps(run, wanted, EffectiveScps(run, organization, roots, policies)))
    run.results.append(record)


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_organizations_scp", collect, results=[], regional=False, default_region="us-east-1"))

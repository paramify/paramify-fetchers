#!/usr/bin/env python3
"""SentinelOne protection and agent upgrade policies, and the agents they apply to."""

import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests
from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))

from fetcher_status import report_failure  # noqa: E402

logger = logging.getLogger("sentinelone_policies")

API = "/web/api/v2.1"
PAGE_SIZE = 100
CODES = {401: "auth_failed", 403: "not_authorized", 429: "rate_limited"}
UPGRADE_OS_TYPES = ("linux", "macos", "windows")

# Allowlists: sites and groups carry a registrationToken, and a policy carries support contacts.
POLICY_FIELDS = (
    "inheritedFrom", "mitigationMode", "mitigationModeSuspicious", "autoMitigationAction", "engines",
    "antiTamperingOn", "allowUnprotectByApprovedProcess", "monitorOnWrite", "monitorOnExecute", "scanNewAgents",
    "cloudValidationOn", "driverBlocking", "unsignedDriverBlockingOn", "signedDriverBlockingOn", "snapshotsOn",
    "networkQuarantineOn", "allowRemoteShell", "agentLoggingOn", "ioc", "dvAttributesPerEventType",
    "autoDecommissionOn", "autoDecommissionDays", "createdAt", "updatedAt",
)
UPGRADE_FIELDS = (
    "id", "name", "osType", "isActive", "activatedAt", "priority", "package", "allEndpoints", "tags",
    "isScheduled", "maxRetries", "createdAt", "updatedAt",
)

QUARANTINE_ACTIONS = {"mitigation.quarantineThreat", "mitigation.remediateThreat", "mitigation.rollbackThreat"}
STATIC_AI = ("preExecution", "preExecutionSuspicious")
BEHAVIORAL_AI = ("executables", "dataFiles", "exploits", "lateralMovement")
FILE_EVENTS = ("dvEventTypeFileCreation", "dvEventTypeFileModification", "dvEventTypeFileDeletion", "dvEventTypeFileRename")


class CollectionError(Exception):
    def __init__(self, operation: str, kind: str, message: str, code: str):
        super().__init__(message)
        self.code = code
        self.entry = {"operation": operation, "type": kind, "message": message}


def incomplete(operation: str, message: str) -> CollectionError:
    return CollectionError(operation, "IncompleteResponse", message, "internal_error")


class Client:
    def __init__(self, api_url: str, token: str):
        self.api_url = api_url
        self.headers = {"Accept": "application/json", "Authorization": f"ApiToken {token}"}

    def get(self, path: str, **params: Any) -> Dict[str, Any]:
        operation = f"GET {API}/{path}"
        try:
            response = requests.get(f"{self.api_url}{API}/{path}", headers=self.headers, params=params, timeout=30)
        except requests.exceptions.RequestException as e:
            # requests quotes a malformed header in its message, so str(e) could hold the token.
            raise CollectionError(operation, type(e).__name__, "the request did not complete", "target_unreachable") from None
        if response.status_code != 200:
            status = response.status_code
            raise CollectionError(operation, "HTTPError", f"HTTP {status}", CODES.get(status, "target_unreachable"))
        try:
            body = response.json()
        except ValueError:
            body = None
        if not isinstance(body, dict) or body.get("errors"):
            raise CollectionError(operation, "UnexpectedResponse", "the response is not a SentinelOne result", "internal_error")
        return body

    def list(self, resource: str) -> List[Dict[str, Any]]:
        """Every record of `resource`, or CollectionError if the list is not complete."""
        operation = f"GET {API}/{resource}"
        records: Dict[str, Dict[str, Any]] = {}
        cursors = set()
        params: Dict[str, Any] = {"limit": PAGE_SIZE}
        while True:
            body = self.get(resource, **params)
            data = body.get("data")
            # /sites nests its list beside the license totals; the others return the list itself.
            page = data.get("sites") if resource == "sites" and isinstance(data, dict) else data
            pagination = body.get("pagination")
            if not isinstance(page, list) or not isinstance(pagination, dict):
                raise incomplete(operation, "the response has no record list or no pagination")
            for record in page:
                if not isinstance(record, dict) or not record.get("id"):
                    raise incomplete(operation, "a record has no id")
                records[str(record["id"])] = record

            cursor = pagination.get("nextCursor")
            if not cursor:
                total = pagination.get("totalItems")
                # An agent can leave while the pages are read, so only a shortfall is a failure.
                if not isinstance(total, int) or len(records) < total:
                    raise incomplete(operation, f"SentinelOne reports {total} records but returned {len(records)}")
                return list(records.values())
            if cursor in cursors:
                raise incomplete(operation, "the page cursor repeated")
            cursors.add(cursor)
            params = {"limit": PAGE_SIZE, "cursor": cursor}

    def protection_policy(self, level: str, scope_id: str) -> Dict[str, Any]:
        path = f"{level}s/{scope_id}/policy"
        policy = self.get(path).get("data")
        if not isinstance(policy, dict) or "mitigationMode" not in policy:
            raise incomplete(f"GET {API}/{path}", "the response has no policy")
        return {k: policy.get(k) for k in POLICY_FIELDS}

    def upgrade_policies(self, level: str, scope_id: str, os_type: str) -> Dict[str, Any]:
        path = "upgrade-policy/policies"
        body = self.get(path, scopeLevel=level, scopeId=scope_id, osType=os_type, sortBy="priority", sortOrder="asc",
                        limit=PAGE_SIZE)
        data, total = body.get("data"), (body.get("pagination") or {}).get("totalItems")
        policies = data.get("policies") if isinstance(data, dict) else None
        if not isinstance(policies, list) or not isinstance(total, int) or len(policies) < total:
            raise incomplete(f"GET {API}/{path}", f"the {os_type} upgrade policies of {level} {scope_id} are not complete")
        return {"isInherited": data.get("isInherited"), "policies": [{k: p.get(k) for k in UPGRADE_FIELDS} for p in policies]}


def group_checks(policy: Dict[str, Any]) -> Dict[str, bool]:
    engines = policy["engines"] or {}
    file_events = (policy["dvAttributesPerEventType"] or {}).get("file") or {}
    return {
        "blocking_malicious": policy["mitigationMode"] == "protect",
        "blocking_suspicious": policy["mitigationModeSuspicious"] == "protect",
        "quarantining": policy["autoMitigationAction"] in QUARANTINE_ACTIONS,
        "static_ai_on": all(engines.get(e) == "on" for e in STATIC_AI),
        "behavioral_ai_on": all(engines.get(e) == "on" for e in BEHAVIORAL_AI),
        "tamper_protection_on": policy["antiTamperingOn"] is True,
        "recording_file_changes": policy["ioc"] is True and all(file_events.get(e) is True for e in FILE_EVENTS),
    }


def upgrades_automatically(os_type: Optional[str], scopes: List[Dict[str, Any]]) -> bool:
    """`scopes` runs from the group up to the account; a scope that doesn't inherit ends the search."""
    for scope in scopes:
        upgrade = scope["upgrade_policies"].get(os_type)
        if not upgrade:
            return False
        if any(p["isActive"] is True and p["allEndpoints"] is True for p in upgrade["policies"]):
            return True
        if upgrade["isInherited"] is not True:
            return False
    return False


def read_scopes(client: Client) -> Dict[str, Any]:
    sites, groups, agents = client.list("sites"), client.list("groups"), client.list("agents")
    if not sites:
        # Every account has a default site, so none means the token can't see them.
        raise CollectionError(f"GET {API}/sites", "NoSites", "the token can see no sites", "not_authorized")
    os_types = [o for o in UPGRADE_OS_TYPES if any(a.get("osType") == o for a in agents)]

    def scope(level: str, record: Dict[str, Any], **extra: Any) -> Dict[str, Any]:
        scope_id = str(record["id"])
        return {
            "id": scope_id, "name": record.get("name"), **extra,
            "policy": client.protection_policy(level, scope_id),
            "upgrade_policies": {o: client.upgrade_policies(level, scope_id, o) for o in os_types},
        }

    account_names = {str(s["accountId"]): s.get("accountName") for s in sites if s.get("accountId")}
    accounts = {i: scope("account", {"id": i, "name": name}) for i, name in account_names.items()}
    site_scopes = {str(s["id"]): scope("site", s, accountId=s.get("accountId")) for s in sites}
    group_scopes = {str(g["id"]): scope("group", g, siteId=g.get("siteId"), inherits=g.get("inherits")) for g in groups}
    for group in group_scopes.values():
        if group["siteId"] not in site_scopes:
            raise incomplete(f"GET {API}/groups", f"the site of group {group['id']} is not in the site list")
    for agent in agents:
        if agent.get("groupId") not in group_scopes:
            raise incomplete(f"GET {API}/agents", f"the group of agent {agent['id']} is not in the group list")
    return {"accounts": accounts, "sites": site_scopes, "groups": group_scopes, "agents": agents}


SUMMARY_FIELDS = (
    "total_groups", "total_agents", "groups_blocking_malicious", "groups_blocking_suspicious", "groups_quarantining",
    "agents_detect_only", "groups_static_ai_on", "groups_behavioral_ai_on", "groups_tamper_protection_on",
    "groups_recording_file_changes", "groups_missing_a_protection", "agents_missing_a_protection",
    "agents_with_automatic_upgrade", "agents_without_automatic_upgrade",
)


def assess(scopes: Dict[str, Any]) -> Dict[str, int]:
    """Add each group's agents and missing protections to it, and return the summary."""
    accounts, sites, groups, agents = (scopes[k] for k in ("accounts", "sites", "groups", "agents"))
    checks = {i: group_checks(g["policy"]) for i, g in groups.items()}
    upgraded = 0
    for group_id, group in groups.items():
        site = sites[group["siteId"]]
        chain = [group, site] + [accounts[a] for a in [site["accountId"]] if a in accounts]
        members = [a for a in agents if a["groupId"] == group_id]
        group["missing_protections"] = [name for name, passed in checks[group_id].items() if not passed]
        group["agents"] = [
            {
                "name": a.get("computerName"), "osType": a.get("osType"), "agentVersion": a.get("agentVersion"),
                "mitigationMode": a.get("mitigationMode"), "mitigationModeSuspicious": a.get("mitigationModeSuspicious"),
                "automatic_upgrade": upgrades_automatically(a.get("osType"), chain),
            }
            for a in members
        ]
        upgraded += sum(a["automatic_upgrade"] for a in group["agents"])

    short = [g for g in groups.values() if g["missing_protections"]]
    modes = [(a.get("mitigationMode"), a.get("mitigationModeSuspicious")) for a in agents]
    return {
        "total_groups": len(groups),
        "total_agents": len(agents),
        **{f"groups_{name}": sum(c[name] for c in checks.values()) for name in group_checks(dict.fromkeys(POLICY_FIELDS))},
        "agents_detect_only": sum(m != ("protect", "protect") for m in modes),
        "groups_missing_a_protection": len(short),
        "agents_missing_a_protection": sum(len(g["agents"]) for g in short),
        "agents_with_automatic_upgrade": upgraded,
        "agents_without_automatic_upgrade": len(agents) - upgraded,
    }


def collect(api_url: str, token: str) -> Tuple[Dict[str, Any], Optional[CollectionError]]:
    failure = None
    scopes: Dict[str, Any] = {"accounts": {}, "sites": {}, "groups": {}}
    summary: Dict[str, Optional[int]] = dict.fromkeys(SUMMARY_FIELDS)
    try:
        scopes = read_scopes(Client(api_url, token))
        counts = assess(scopes)
        summary = {k: counts[k] for k in SUMMARY_FIELDS}
    except CollectionError as e:
        failure = e
    evidence = {
        "collected_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "api_url": api_url,
        "metadata": {"partial_failure": failure is not None, "api_failures": [failure.entry] if failure else []},
        "summary": summary,
        **{level: list(scopes[level].values()) for level in ("accounts", "sites", "groups")},
    }
    return evidence, failure


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()
    output_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    output_dir.mkdir(parents=True, exist_ok=True)

    api_url = os.environ.get("SENTINELONE_API_URL", "").strip().rstrip("/")
    token = os.environ.get("SENTINELONE_API_TOKEN", "").strip()
    missing = [n for n, v in (("SENTINELONE_API_URL", api_url), ("SENTINELONE_API_TOKEN", token)) if not v]
    if missing:
        report_failure(f"Missing required env var: {', '.join(missing)}", "bad_config")
        return 1

    evidence, failure = collect(api_url, token)
    output_path = output_dir / "sentinelone_policies.json"
    output_path.write_text(json.dumps(evidence, indent=2))
    logger.info("Evidence saved to %s", output_path)

    if failure:
        report_failure(f"SentinelOne {failure.entry['operation']} failed: {failure.entry['message']}", failure.code)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

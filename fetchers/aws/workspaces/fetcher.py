#!/usr/bin/env python3
"""Amazon WorkSpaces.

The WorkSpaces directories in the region (network placement, device access,
creation defaults, self-service, SAML and certificate authentication, client and
streaming settings), the IP access control groups and their rules, and every
WorkSpace with its volume encryption and running mode. What could not be read is
null, not empty.

Output: $EVIDENCE_DIR/aws_workspaces_<target>.json
Optional env (else the ambient identity and region): AWS_PROFILE, AWS_DEFAULT_REGION
"""

from __future__ import annotations

import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "_shared"))
import aws_common as aws  # noqa: E402

Record = Dict[str, Any]
# describe-client-properties takes at most 25 resource IDs in one call.
BATCH = 25
NO_ENDPOINT = "Could not connect to the endpoint URL"
WORKSPACE_FIELDS = ("WorkspaceId", "DirectoryId", "UserName", "WorkspaceName", "ComputerName", "State", "BundleId", "SubnetId",
                    "RootVolumeEncryptionEnabled", "UserVolumeEncryptionEnabled", "VolumeEncryptionKey")
WORKSPACE_PROPERTIES = ("RunningMode", "RunningModeAutoStopTimeoutInMinutes", "Protocols", "ComputeTypeName",
                        "OperatingSystemName")


# --- records ------------------------------------------------------------------

def data_transfer_settings(directory: Record) -> Record:
    """WorkSpaces Personal sets clipboard, file transfer and printer redirection in
    Group Policy (Windows) or in the agent configuration of the WorkSpace (Linux), and
    the API does not return them. Only a directory with StreamingProperties.UserSettings
    (WorkSpaces Pools) has them in the API."""
    settings = (directory.get("StreamingProperties") or {}).get("UserSettings") or []

    def permission(action: str) -> Optional[str]:
        return next((setting.get("Permission") for setting in settings if setting.get("Action") == action), None)

    return {
        "Source": "streaming-properties" if settings else "not-available-through-api",
        "ClipboardCopyFromLocalDevice": permission("CLIPBOARD_COPY_FROM_LOCAL_DEVICE"),
        "ClipboardCopyToLocalDevice": permission("CLIPBOARD_COPY_TO_LOCAL_DEVICE"),
        "PrintingToLocalDevice": permission("PRINTING_TO_LOCAL_DEVICE"),
        "FileTransfer": None,
    }


def directory_record(directory: Record, vpc_by_subnet: Optional[Dict[str, str]],
                     client_by_id: Optional[Dict[str, Record]]) -> Record:
    """The registration code is left out on purpose."""
    def fields(*names: str) -> Record:
        return {name: directory.get(name) for name in names}

    subnets = directory.get("SubnetIds") or []
    client = (client_by_id or {}).get(directory["DirectoryId"])
    if directory.get("State") != "REGISTERED":
        client_status = "not-registered"
    elif client_by_id is None:
        client_status = "not-read"
    else:
        client_status = "not-returned" if client is None else "read"
    return {
        **fields("DirectoryId", "Alias", "DirectoryName", "DirectoryType", "WorkspaceType", "State",
                 "ErrorMessage", "UserIdentityType", "Tenancy"),
        "SubnetIds": subnets,
        "VpcIds": None if vpc_by_subnet is None else sorted({vpc_by_subnet[s] for s in subnets if s in vpc_by_subnet}),
        **fields("WorkspaceSecurityGroupId"),
        "DnsIpAddresses": directory.get("DnsIpAddresses") or [],
        "DnsIpv6Addresses": directory.get("DnsIpv6Addresses") or [],
        **fields("CustomerUserName", "IamRoleId"),
        "IpGroupIds": directory.get("ipGroupIds") or [],
        **fields("WorkspaceAccessProperties", "WorkspaceCreationProperties", "SelfservicePermissions",
                 "SamlProperties", "CertificateBasedAuthProperties", "EndpointEncryptionMode",
                 "MicrosoftEntraConfig", "IDCConfig", "ActiveDirectoryConfig", "StreamingProperties"),
        "ClientPropertiesStatus": client_status,
        "ClientProperties": client,
        "DataTransferSettings": data_transfer_settings(directory),
    }


def ip_group_record(group: Record, directories: Optional[List[Record]]) -> Record:
    return {
        "groupId": group.get("groupId"),
        "groupName": group.get("groupName"),
        "groupDesc": group.get("groupDesc"),
        "userRules": group.get("userRules") or [],
        # null when the directories are unknown, which is not "used by none".
        "DirectoryIds": None if directories is None else [
            d["DirectoryId"] for d in directories if group["groupId"] in (d.get("ipGroupIds") or [])],
    }


def workspace_record(workspace: Record) -> Record:
    properties = workspace.get("WorkspaceProperties") or {}
    return {**{name: workspace.get(name) for name in WORKSPACE_FIELDS},
            **{name: properties.get(name) for name in WORKSPACE_PROPERTIES}}


def summarize(directories: Optional[List[Record]], ip_groups: Optional[List[Record]],
              workspaces: Optional[List[Record]]) -> Record:
    def count(rows: Optional[List[Record]], field: str = "", value: Any = None) -> Optional[int]:
        return None if rows is None else sum(not field or row[field] == value for row in rows)

    not_in_api = None if directories is None else sum(
        d["DataTransferSettings"]["Source"] == "not-available-through-api" for d in directories)
    return {
        "directories": count(directories),
        "directories_registered": count(directories, "State", "REGISTERED"),
        "directories_data_transfer_not_in_api": not_in_api,
        "ip_groups": count(ip_groups),
        "workspaces": count(workspaces),
        "workspaces_by_state": None if workspaces is None else dict(Counter(w["State"] or "UNKNOWN" for w in workspaces)),
        "workspaces_root_volume_encrypted": count(workspaces, "RootVolumeEncryptionEnabled", True),
        "workspaces_user_volume_encrypted": count(workspaces, "UserVolumeEncryptionEnabled", True),
    }


# --- collection ---------------------------------------------------------------

def read_list(run: aws.Run, operation: str, key: str) -> Optional[List[Record]]:
    """Every item, or None when they could not be read. An answer without the list is not an empty list."""
    label = f"aws workspaces {operation.replace('_', '-')} failed"
    # Named here because without a region there is no client to take the name from.
    answer = run.call("workspaces", operation, label=label, named=f"workspaces:{operation.title().replace('_', '')}")
    if answer is not None and key not in answer:
        run.fail(label, message="the answer was not a JSON object ")
        return None
    return None if answer is None else answer[key]


def region_not_offered(run: aws.Run, region: str) -> bool:
    """True when AWS's published service list says WorkSpaces is not in `region`. An
    endpoint that cannot be reached is either a network failure or a region without the
    service, with the same error text, so only a confirmed "not offered" counts."""
    if not region:
        return False
    answer = run.call("ssm", "get_parameters_by_path", label=False,
                      Path="/aws/service/global-infrastructure/services/workspaces/regions") or {}
    offered = [parameter.get("Value") for parameter in answer.get("Parameters") or []]
    return bool(offered) and region not in offered


def read_client_properties(run: aws.Run, directories: List[Record]) -> Optional[Dict[str, Record]]:
    """Directory ID -> client properties, or None when any call failed. A directory
    that is not registered has none to read."""
    ids = [d["DirectoryId"] for d in directories if d.get("State") == "REGISTERED"]
    found: Dict[str, Record] = {}
    complete = True
    for start in range(0, len(ids), BATCH):
        batch = ids[start:start + BATCH]
        label = f"aws workspaces describe-client-properties ({' '.join(batch)}) failed"
        answer = run.call("workspaces", "describe_client_properties", ResourceIds=batch, label=label)
        if answer == {}:
            run.fail(label)
        if not answer:
            complete = False
            continue
        found.update((row["ResourceId"], row["ClientProperties"]) for row in answer.get("ClientPropertiesList") or []
                     if row.get("ClientProperties") is not None)
    return found if complete else None


def read_vpcs(run: aws.Run, directories: List[Record]) -> Optional[Dict[str, str]]:
    """Subnet ID -> VPC ID for every directory's subnets, or None when they could not be read."""
    subnets = sorted({subnet for d in directories for subnet in d.get("SubnetIds") or []})
    if not subnets:
        return {}
    # A filter, not SubnetIds, so a subnet that no longer exists is left out rather
    # than failing the call.
    answer = run.call("ec2", "describe_subnets", Filters=[{"Name": "subnet-id", "Values": subnets}],
                      label="aws ec2 describe-subnets (directory subnets) failed")
    return None if answer is None else {s["SubnetId"]: s["VpcId"] for s in answer.get("Subnets") or []}


def collect(run: aws.Run) -> None:
    failures, errors = len(run.failures), list(run.errors)
    directories = read_list(run, "describe_workspace_directories", "Directories")
    ip_groups: Optional[List[Record]] = []
    workspaces: Optional[List[Record]] = []
    client_by_id: Optional[Dict[str, Record]] = {}
    vpc_by_subnet: Optional[Dict[str, str]] = {}

    region_status = "available"
    if NO_ENDPOINT in run.error:
        # The endpoint URL names the region that was used, also for an ambient region.
        endpoint = re.search(r"https://workspaces(?:-fips)?\.([a-z0-9-]+)\.amazonaws", run.error)
        region = endpoint[1] if endpoint else run.region
        if region_not_offered(run, region):
            run.logger.info("Amazon WorkSpaces is not offered in %s; recording the region as unsupported", region)
            region_status, directories = "unsupported", []
            # Not a failure, so it does not take part in the reason or code of another one.
            del run.failures[failures:], run.api_failures[failures:]
            run.errors[:] = errors

    if region_status == "available":
        ip_groups = read_list(run, "describe_ip_groups", "Result")
        workspaces = read_list(run, "describe_workspaces", "Workspaces")
        if directories is not None:
            client_by_id = read_client_properties(run, directories)
            vpc_by_subnet = read_vpcs(run, directories)

    directory_rows = None if directories is None else [
        directory_record(d, vpc_by_subnet, client_by_id) for d in directories]
    group_rows = None if ip_groups is None else [ip_group_record(g, directories) for g in ip_groups]
    workspace_rows = None if workspaces is None else [workspace_record(w) for w in workspaces]
    run.evidence = {
        "metadata": {**run.metadata, **run.failed_calls()},
        "region_status": region_status,
        "summary": summarize(directory_rows, group_rows, workspace_rows),
        "directories": directory_rows,
        "ip_groups": group_rows,
        "workspaces": workspace_rows,
    }


if __name__ == "__main__":
    sys.exit(aws.run_fetcher("aws_workspaces", collect, results=None))

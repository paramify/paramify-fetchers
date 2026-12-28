"""aws_workspaces records the WorkSpaces access path: directories, IP groups and WorkSpaces.

Validators join this evidence with aws_security_groups (the rules of each
directory's security group) and aws_route53_resolver_dns_security (DNS Firewall
on each directory's VPC), so the tests hold the fetcher to keeping the security
group, subnet and VPC IDs as AWS gives them. They also hold it to the failure
rules: a denied call is null and fails the run, a region that does not offer
WorkSpaces is "unsupported" and does not, and the clipboard and printing
settings that the API cannot read are recorded as such rather than invented.
The tests run the real fetcher against a fake `aws` on PATH.
"""
from __future__ import annotations

import shutil

import pytest

from tests.aws_cli_fake import IDENTITY_RULE, run_fetcher

pytestmark = pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq"
)

FETCHER = "workspaces"
DENIED = ("An error occurred (AccessDeniedException) when calling the DescribeWorkspaceDirectories operation: "
          "User is not authorized to perform: workspaces:DescribeWorkspaceDirectories")
NO_ENDPOINT = 'Could not connect to the endpoint URL: "https://workspaces.us-west-1.amazonaws.com/"'
OFFERED = "us-east-1\tus-west-2\tus-gov-west-1"


def _directory(directory_id: str, **extra) -> dict:
    return {
        "DirectoryId": directory_id,
        "Alias": f"example-{directory_id}",
        "DirectoryName": "corp.example.com",
        "RegistrationCode": "SLiad+EXAMPLE",
        "SubnetIds": ["subnet-0a1", "subnet-0b2"],
        "DnsIpAddresses": ["10.0.1.10", "10.0.2.10"],
        "CustomerUserName": "Administrator",
        "IamRoleId": "arn:aws-us-gov:iam::111111111111:role/workspaces_DefaultRole",
        "DirectoryType": "AD_CONNECTOR",
        "WorkspaceSecurityGroupId": "sg-0ws",
        "State": "REGISTERED",
        "WorkspaceCreationProperties": {
            "EnableInternetAccess": False, "DefaultOu": "OU=WorkSpaces,DC=corp,DC=example,DC=com",
            "CustomSecurityGroupId": "sg-0custom", "UserEnabledAsLocalAdministrator": False,
            "EnableMaintenanceMode": True,
        },
        "ipGroupIds": ["wsipg-admins"],
        "WorkspaceAccessProperties": {"DeviceTypeWindows": "ALLOW", "DeviceTypeWeb": "DENY",
                                      "DeviceTypeIos": "DENY", "DeviceTypeOsx": "ALLOW"},
        "Tenancy": "SHARED",
        "SelfservicePermissions": {"RestartWorkspace": "ENABLED", "IncreaseVolumeSize": "DISABLED",
                                   "ChangeComputeType": "DISABLED", "SwitchRunningMode": "DISABLED",
                                   "RebuildWorkspace": "DISABLED"},
        "SamlProperties": {"Status": "ENABLED", "UserAccessUrl": "https://idp.example.com/sso",
                           "RelayStateParameterName": "RelayState"},
        "CertificateBasedAuthProperties": {"Status": "DISABLED"},
        "EndpointEncryptionMode": "FIPS_VALIDATED",
        "WorkspaceType": "PERSONAL",
        **extra,
    }


def _workspace(workspace_id: str, state: str = "AVAILABLE", encrypted: bool = True) -> dict:
    return {
        "WorkspaceId": workspace_id, "DirectoryId": "d-1111111111", "UserName": "example-admin",
        "IpAddress": "10.0.1.50", "State": state, "BundleId": "wsb-example", "SubnetId": "subnet-0a1",
        "ComputerName": "EXAMPLE-WS", "RootVolumeEncryptionEnabled": encrypted,
        "UserVolumeEncryptionEnabled": encrypted,
        "VolumeEncryptionKey": "arn:aws-us-gov:kms:us-gov-west-1:111111111111:key/example",
        "WorkspaceProperties": {"RunningMode": "AUTO_STOP", "RunningModeAutoStopTimeoutInMinutes": 60,
                                "RootVolumeSizeGib": 80, "UserVolumeSizeGib": 50,
                                "ComputeTypeName": "STANDARD", "Protocols": ["WSP"],
                                "OperatingSystemName": "WINDOWS_SERVER_2022"},
    }


IP_GROUP = {"groupId": "wsipg-admins", "groupName": "admins", "groupDesc": "Admin office",
            "userRules": [{"ipRule": "203.0.113.0/24", "ruleDesc": "office"}]}
SUBNETS = [{"SubnetId": "subnet-0a1", "VpcId": "vpc-0ws"}, {"SubnetId": "subnet-0b2", "VpcId": "vpc-0ws"}]
CLIENT = {"ClientPropertiesList": [{"ResourceId": "d-1111111111", "ClientProperties": {
    "ReconnectEnabled": "DISABLED", "LogUploadEnabled": "ENABLED"}}]}


def _rules(directories=None, ip_groups=None, workspaces=None, *, client=CLIENT, subnets=SUBNETS) -> list[dict]:
    return [
        IDENTITY_RULE,
        {"match": ["describe-workspace-directories"],
         "body": {"Directories": [_directory("d-1111111111")] if directories is None else directories}},
        {"match": ["describe-ip-groups"], "body": {"Result": [IP_GROUP] if ip_groups is None else ip_groups}},
        {"match": ["describe-workspaces"],
         "body": {"Workspaces": [_workspace("ws-1")] if workspaces is None else workspaces}},
        {"match": ["describe-client-properties"], "body": client},
        {"match": ["ec2 describe-subnets"], "body": subnets},
    ]


def test_directories_ip_groups_and_workspaces_are_recorded(tmp_path, assert_summary_documented):
    run = run_fetcher(FETCHER, tmp_path, _rules(
        directories=[_directory("d-1111111111"), _directory("d-2222222222", State="DEREGISTERED")],
        workspaces=[_workspace("ws-1"), _workspace("ws-2", "STOPPED", encrypted=False)]))
    assert run.proc.returncode == 0, run.proc.stderr
    ev = run.evidence
    assert ev["region_status"] == "available"
    assert ev["metadata"]["partial_failure"] is False and ev["metadata"]["api_failures"] == []
    assert run.path.name == "aws_workspaces_ambient_us-gov-west-1.json"

    registered, deregistered = ev["directories"]
    # The join keys stay exactly as AWS gives them.
    assert registered["SubnetIds"] == ["subnet-0a1", "subnet-0b2"]
    assert registered["VpcIds"] == ["vpc-0ws"]
    assert registered["WorkspaceSecurityGroupId"] == "sg-0ws"
    assert registered["WorkspaceCreationProperties"]["CustomSecurityGroupId"] == "sg-0custom"
    assert registered["WorkspaceCreationProperties"]["EnableInternetAccess"] is False
    assert registered["DnsIpAddresses"] == ["10.0.1.10", "10.0.2.10"]
    assert registered["IpGroupIds"] == ["wsipg-admins"]
    assert registered["WorkspaceAccessProperties"]["DeviceTypeWeb"] == "DENY"
    assert registered["SelfservicePermissions"]["RebuildWorkspace"] == "DISABLED"
    assert registered["SamlProperties"]["Status"] == "ENABLED"
    assert registered["CertificateBasedAuthProperties"] == {"Status": "DISABLED"}
    assert registered["EndpointEncryptionMode"] == "FIPS_VALIDATED"
    assert "RegistrationCode" not in registered and "SLiad" not in run.path.read_text()
    assert registered["ClientPropertiesStatus"] == "read"
    assert registered["ClientProperties"] == {"ReconnectEnabled": "DISABLED", "LogUploadEnabled": "ENABLED"}
    # Personal: clipboard and printing are in Group Policy, which the API cannot read.
    assert registered["DataTransferSettings"] == {
        "Source": "not-available-through-api", "ClipboardCopyFromLocalDevice": None,
        "ClipboardCopyToLocalDevice": None, "PrintingToLocalDevice": None, "FileTransfer": None}
    assert deregistered["ClientPropertiesStatus"] == "not-registered"
    assert deregistered["ClientProperties"] is None
    # Only the registered directory is asked for its client properties.
    (client_call,) = [c for c in run.calls if "describe-client-properties" in c]
    assert "d-1111111111" in client_call and "d-2222222222" not in client_call

    (group,) = ev["ip_groups"]
    assert group["userRules"] == IP_GROUP["userRules"]
    assert group["DirectoryIds"] == ["d-1111111111", "d-2222222222"]

    ws1, ws2 = ev["workspaces"]
    assert ws1 == {
        "WorkspaceId": "ws-1", "DirectoryId": "d-1111111111", "UserName": "example-admin",
        "WorkspaceName": None, "ComputerName": "EXAMPLE-WS", "State": "AVAILABLE",
        "BundleId": "wsb-example", "SubnetId": "subnet-0a1", "RootVolumeEncryptionEnabled": True,
        "UserVolumeEncryptionEnabled": True,
        "VolumeEncryptionKey": "arn:aws-us-gov:kms:us-gov-west-1:111111111111:key/example",
        "RunningMode": "AUTO_STOP", "RunningModeAutoStopTimeoutInMinutes": 60, "Protocols": ["WSP"],
        "ComputeTypeName": "STANDARD", "OperatingSystemName": "WINDOWS_SERVER_2022"}
    assert ws2["RootVolumeEncryptionEnabled"] is False

    assert ev["summary"] == {
        "directories": 2, "directories_registered": 1, "directories_data_transfer_not_in_api": 2,
        "ip_groups": 1, "workspaces": 2, "workspaces_by_state": {"AVAILABLE": 1, "STOPPED": 1},
        "workspaces_root_volume_encrypted": 1, "workspaces_user_volume_encrypted": 1}
    assert_summary_documented("aws/workspaces", ev["summary"])


def test_pools_directory_reports_its_streaming_user_settings(tmp_path):
    pools = _directory("d-3333333333", WorkspaceType="POOLS", StreamingProperties={
        "StreamingExperiencePreferredProtocol": "TCP",
        "UserSettings": [{"Action": "CLIPBOARD_COPY_FROM_LOCAL_DEVICE", "Permission": "DISABLED"},
                         {"Action": "CLIPBOARD_COPY_TO_LOCAL_DEVICE", "Permission": "DISABLED"},
                         {"Action": "PRINTING_TO_LOCAL_DEVICE", "Permission": "ENABLED"}]})
    run = run_fetcher(FETCHER, tmp_path, _rules(directories=[pools], client={"ClientPropertiesList": []}))
    assert run.proc.returncode == 0, run.proc.stderr
    (d,) = run.evidence["directories"]
    assert d["DataTransferSettings"] == {
        "Source": "streaming-properties", "ClipboardCopyFromLocalDevice": "DISABLED",
        "ClipboardCopyToLocalDevice": "DISABLED", "PrintingToLocalDevice": "ENABLED", "FileTransfer": None}
    assert d["StreamingProperties"]["UserSettings"][2]["Permission"] == "ENABLED"
    assert d["ClientPropertiesStatus"] == "not-returned"
    assert run.summary["directories_data_transfer_not_in_api"] == 0


def test_no_workspaces_is_an_empty_result_not_a_failure(tmp_path):
    run = run_fetcher(FETCHER, tmp_path, _rules(directories=[], ip_groups=[], workspaces=[]))
    assert run.proc.returncode == 0, run.proc.stderr
    ev = run.evidence
    assert (ev["directories"], ev["ip_groups"], ev["workspaces"]) == ([], [], [])
    assert ev["summary"]["directories"] == 0 and ev["summary"]["workspaces"] == 0
    assert ev["summary"]["workspaces_by_state"] == {}
    assert not run.called("describe-client-properties") and not run.called("describe-subnets")
    assert run.status is None


def test_denied_directories_are_null_and_fail_the_run(tmp_path):
    rules = _rules()
    rules.insert(1, {"match": ["describe-workspace-directories"], "error": DENIED})
    run = run_fetcher(FETCHER, tmp_path, rules)
    assert run.proc.returncode == 1
    ev = run.evidence
    assert ev["directories"] is None
    assert ev["summary"]["directories"] is None and ev["summary"]["directories_registered"] is None
    (group,) = ev["ip_groups"]
    assert group["DirectoryIds"] is None  # unknown, not "used by none"
    # The rest is still collected.
    assert [w["WorkspaceId"] for w in ev["workspaces"]] == ["ws-1"]
    assert ev["metadata"]["partial_failure"] is True
    (failure,) = ev["metadata"]["api_failures"]
    assert failure["operation"] == "workspaces:DescribeWorkspaceDirectories"
    assert failure["type"] == "not_authorized" and "AccessDeniedException" in failure["message"]
    assert run.status["code"] == "not_authorized"
    assert "describe-workspace-directories" in run.status["error"]
    assert not run.called("describe-client-properties")


def test_denied_subnets_leave_vpc_ids_null(tmp_path):
    rules = _rules()
    rules.insert(1, {"match": ["ec2 describe-subnets"],
                     "error": "An error occurred (UnauthorizedOperation) when calling the DescribeSubnets operation"})
    run = run_fetcher(FETCHER, tmp_path, rules)
    assert run.proc.returncode == 1
    (d,) = run.evidence["directories"]
    assert d["VpcIds"] is None and d["SubnetIds"] == ["subnet-0a1", "subnet-0b2"]
    assert run.status["code"] == "not_authorized"


def test_every_page_is_read(tmp_path):
    rules = [
        IDENTITY_RULE,
        {"match": ["describe-workspace-directories", "--starting-token dir-2"],
         "body": {"Directories": [_directory("d-2222222222")]}},
        {"match": ["describe-workspace-directories"],
         "body": {"Directories": [_directory("d-1111111111")], "NextToken": "dir-2"}},
        {"match": ["describe-ip-groups", "--starting-token ipg-2"],
         "body": {"Result": [{**IP_GROUP, "groupId": "wsipg-two"}]}},
        {"match": ["describe-ip-groups"], "body": {"Result": [IP_GROUP], "NextToken": "ipg-2"}},
        {"match": ["describe-workspaces", "--starting-token ws-3"], "body": {"Workspaces": [_workspace("ws-3")]}},
        {"match": ["describe-workspaces", "--starting-token ws-2"],
         "body": {"Workspaces": [_workspace("ws-2")], "NextToken": "ws-3"}},
        {"match": ["describe-workspaces"], "body": {"Workspaces": [_workspace("ws-1")], "NextToken": "ws-2"}},
        {"match": ["describe-client-properties"], "body": CLIENT},
        {"match": ["ec2 describe-subnets"], "body": SUBNETS},
    ]
    run = run_fetcher(FETCHER, tmp_path, rules)
    assert run.proc.returncode == 0, run.proc.stderr
    ev = run.evidence
    assert [d["DirectoryId"] for d in ev["directories"]] == ["d-1111111111", "d-2222222222"]
    assert [g["groupId"] for g in ev["ip_groups"]] == ["wsipg-admins", "wsipg-two"]
    assert [w["WorkspaceId"] for w in ev["workspaces"]] == ["ws-1", "ws-2", "ws-3"]
    assert ev["summary"]["workspaces"] == 3


def test_a_failed_page_fails_the_whole_list(tmp_path):
    rules = _rules()
    rules[3:3] = [
        {"match": ["describe-workspaces", "--starting-token ws-2"],
         "error": "An error occurred (ThrottlingException) when calling the DescribeWorkspaces operation: Rate exceeded"},
        {"match": ["describe-workspaces"], "body": {"Workspaces": [_workspace("ws-1")], "NextToken": "ws-2"}},
    ]
    run = run_fetcher(FETCHER, tmp_path, rules)
    assert run.proc.returncode == 1
    assert run.evidence["workspaces"] is None and run.evidence["summary"]["workspaces"] is None
    assert run.status["code"] == "rate_limited"


def test_client_properties_are_read_25_directories_at_a_time(tmp_path):
    directories = [_directory(f"d-{n:010d}") for n in range(26)]
    run = run_fetcher(FETCHER, tmp_path, _rules(directories=directories, client={"ClientPropertiesList": [
        {"ResourceId": d["DirectoryId"], "ClientProperties": {"ReconnectEnabled": "DISABLED"}}
        for d in directories]}))
    assert run.proc.returncode == 0, run.proc.stderr
    calls = [c for c in run.calls if "describe-client-properties" in c]
    assert [c.count(" d-") for c in calls] == [25, 1]
    assert {d["ClientPropertiesStatus"] for d in run.evidence["directories"]} == {"read"}


def test_region_without_workspaces_is_unsupported_not_failed(tmp_path):
    rules = [
        IDENTITY_RULE,
        {"match": ["describe-workspace-directories"], "error": NO_ENDPOINT},
        {"match": ["ssm get-parameters-by-path", "/services/workspaces/regions"], "body": OFFERED},
    ]
    run = run_fetcher(FETCHER, tmp_path, rules, region="us-west-1")
    assert run.proc.returncode == 0, run.proc.stderr
    ev = run.evidence
    assert ev["region_status"] == "unsupported"
    assert (ev["directories"], ev["ip_groups"], ev["workspaces"]) == ([], [], [])
    assert ev["metadata"]["api_failures"] == []
    assert not run.called("describe-workspaces ") and not run.called("describe-ip-groups")
    assert run.status is None


def test_unreachable_endpoint_in_an_offered_region_is_a_failure(tmp_path):
    rules = _rules()
    rules[1:1] = [
        {"match": ["describe-workspace-directories"], "error": NO_ENDPOINT.replace("us-west-1", "us-west-2")},
        {"match": ["ssm get-parameters-by-path"], "body": OFFERED},
    ]
    run = run_fetcher(FETCHER, tmp_path, rules, region="us-west-2")
    assert run.proc.returncode == 1
    assert run.evidence["region_status"] == "available"
    assert run.evidence["directories"] is None
    assert run.status["code"] == "target_unreachable"


def test_unreachable_endpoint_without_the_region_list_is_a_failure(tmp_path):
    rules = [
        IDENTITY_RULE,
        {"match": ["describe-workspace-directories"], "error": NO_ENDPOINT},
        {"match": ["ssm get-parameters-by-path"],
         "error": "An error occurred (AccessDeniedException) when calling the GetParametersByPath operation"},
    ]
    run = run_fetcher(FETCHER, tmp_path, rules, region="us-west-1")
    assert run.proc.returncode == 1
    assert run.evidence["region_status"] == "available" and run.evidence["directories"] is None

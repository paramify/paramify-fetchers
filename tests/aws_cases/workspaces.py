from tests.aws_parity import case, on

DIRECTORIES, GROUPS = ("workspaces", "describe_workspace_directories"), ("workspaces", "describe_ip_groups")
WORKSPACES, CLIENT = ("workspaces", "describe_workspaces"), ("workspaces", "describe_client_properties")
SUBNETS = ("ec2", "describe_subnets")


def directory(ident: str, state: str = "REGISTERED", **extra) -> dict:
    return {"DirectoryId": ident, "State": state, **extra}


def properties(*idents: str) -> dict:
    return {"ClientPropertiesList": [{"ResourceId": i, "ClientProperties": {"ReconnectEnabled": "DISABLED"}} for i in idents]}


FULL = directory(
    "d-full", Alias="corp", DirectoryName="corp.example.com", RegistrationCode="SLiad+EXAMPLE", DirectoryType="AD_CONNECTOR",
    WorkspaceType="PERSONAL", UserIdentityType="CUSTOMER_MANAGED", Tenancy="SHARED", ErrorMessage="", SubnetIds=["subnet-b", "subnet-a", "subnet-gone"],
    WorkspaceSecurityGroupId="sg-1", DnsIpAddresses=["10.0.1.10"], DnsIpv6Addresses=["2001:db8::1"], CustomerUserName="Administrator",
    IamRoleId="arn:aws-us-gov:iam::111122223333:role/workspaces", ipGroupIds=["wsipg-2", "wsipg-1"],
    WorkspaceAccessProperties={"DeviceTypeWindows": "ALLOW", "DeviceTypeWeb": "DENY"},
    WorkspaceCreationProperties={"EnableInternetAccess": False, "CustomSecurityGroupId": "sg-2"},
    SelfservicePermissions={"RestartWorkspace": "ENABLED"}, SamlProperties={"Status": "ENABLED"},
    CertificateBasedAuthProperties={"Status": "DISABLED"}, EndpointEncryptionMode="FIPS_VALIDATED",
    MicrosoftEntraConfig={"TenantId": "t"}, IDCConfig={"InstanceArn": "i"}, ActiveDirectoryConfig={"DomainName": "corp", "ServiceAccountSecretArn": "s"})
POOLS = directory("d-pools", WorkspaceType="POOLS", SubnetIds=["subnet-c", "subnet-a"], ipGroupIds=["wsipg-1"], StreamingProperties={
    "StreamingExperiencePreferredProtocol": "TCP", "UserSettings": [
        {"Action": "CLIPBOARD_COPY_TO_LOCAL_DEVICE", "Permission": "DISABLED"},
        {"Action": "CLIPBOARD_COPY_TO_LOCAL_DEVICE", "Permission": "ENABLED"},
        {"Action": "PRINTING_TO_LOCAL_DEVICE", "Permission": "ENABLED"}]})
NO_SETTINGS = directory("d-empty-settings", StreamingProperties={"UserSettings": []}, SubnetIds=[])
LEFT = directory("d-left", "DEREGISTERED", SubnetIds=["subnet-gone"])
ALL_DIRECTORIES = on(*DIRECTORIES, {"Directories": [FULL, LEFT]}, {"Directories": [POOLS, NO_SETTINGS]})
ALL_GROUPS = on(*GROUPS, {"Result": [{"groupId": "wsipg-1", "groupName": "admins", "groupDesc": "Office",
                                      "userRules": [{"ipRule": "203.0.113.0/24", "ruleDesc": "office"}]}]},
                {"Result": [{"groupId": "wsipg-2"}, {"groupId": "wsipg-unused", "userRules": []}]})
ALL_WORKSPACES = on(
    *WORKSPACES, {"Workspaces": [
        {"WorkspaceId": "ws-1", "DirectoryId": "d-full", "UserName": "admin", "WorkspaceName": "one", "ComputerName": "PC", "State": "STOPPED",
         "BundleId": "wsb-1", "SubnetId": "subnet-a", "IpAddress": "10.0.1.50", "RootVolumeEncryptionEnabled": True,
         "UserVolumeEncryptionEnabled": True, "VolumeEncryptionKey": "alias/ws", "WorkspaceProperties": {
             "RunningMode": "AUTO_STOP", "RunningModeAutoStopTimeoutInMinutes": 60, "Protocols": ["WSP"], "ComputeTypeName": "STANDARD",
             "OperatingSystemName": "WINDOWS_SERVER_2022", "RootVolumeSizeGib": 80}},
        {"WorkspaceId": "ws-2", "State": "AVAILABLE", "RootVolumeEncryptionEnabled": True, "UserVolumeEncryptionEnabled": False,
         "WorkspaceProperties": {"RunningModeAutoStopTimeoutInMinutes": 0, "Protocols": []}}]},
    {"Workspaces": [{"WorkspaceId": "ws-3"}, {"WorkspaceId": "ws-4", "State": "STOPPED", "RootVolumeEncryptionEnabled": False}]})
ALL_CLIENTS = on(*CLIENT, {"ClientPropertiesList": [
    {"ResourceId": "d-empty-settings"}, {"ResourceId": "d-full", "ClientProperties": {"ReconnectEnabled": "DISABLED", "LogUploadEnabled": "ENABLED"}}]},
    when={"ResourceIds": ["d-full", "d-pools", "d-empty-settings"]})
ALL_SUBNETS = on(*SUBNETS, {"Subnets": [{"SubnetId": "subnet-a", "VpcId": "vpc-2"}, {"SubnetId": "subnet-b", "VpcId": "vpc-1"}]},
                 {"Subnets": [{"SubnetId": "subnet-c", "VpcId": "vpc-2"}]},
                 when={"Filters": [{"Name": "subnet-id", "Values": ["subnet-a", "subnet-b", "subnet-c", "subnet-gone"]}]})
NONE = [on(*GROUPS, {"Result": []}), on(*WORKSPACES, {"Workspaces": []})]
UNREACHABLE = on(*DIRECTORIES, error="EndpointConnectionError")
MANY = [f"d-{n:02d}" for n in range(51)]


def offered(*pages: list, **extra) -> dict:
    path = "/aws/service/global-infrastructure/services/workspaces/regions"
    return on("ssm", "get_parameters_by_path", *({"Parameters": [{"Name": f"{path}/{r}", "Value": r} for r in page]} for page in pages),
              when={"Path": path}, **extra)


CASES = {
    "empty": case(on(*DIRECTORIES, {"Directories": []}), *NONE),
    # An answer without its list is not an empty list.
    "no_list_keys": case(on(*DIRECTORIES, {}), on(*GROUPS, {}), on(*WORKSPACES, {})),
    "no_client_or_subnet_keys": case(ALL_DIRECTORIES, *NONE, on(*CLIENT, {}), on(*SUBNETS, {})),
    "populated": case(ALL_DIRECTORIES, ALL_GROUPS, ALL_WORKSPACES, ALL_CLIENTS, ALL_SUBNETS),
    "directories_denied": case(on(*DIRECTORIES, error="AccessDeniedException"), ALL_GROUPS, ALL_WORKSPACES),
    "groups_denied": case(ALL_DIRECTORIES, on(*GROUPS, error="AccessDeniedException"), ALL_WORKSPACES, ALL_CLIENTS, ALL_SUBNETS),
    "workspaces_second_page_fails": case(ALL_DIRECTORIES, ALL_GROUPS, on(*WORKSPACES, {"Workspaces": [{"WorkspaceId": "ws-1"}]},
                                         error="ThrottlingException", on_page=1), ALL_CLIENTS, ALL_SUBNETS),
    "clients_and_subnets_denied": case(ALL_DIRECTORIES, ALL_GROUPS, ALL_WORKSPACES, on(*CLIENT, error="AccessDeniedException"),
                                       on(*SUBNETS, error="UnauthorizedOperation")),
    "everything_denied": case(on("sts", "get_caller_identity", error="AccessDenied"), on(*DIRECTORIES, error="AccessDeniedException"),
                              on(*GROUPS, error="AccessDeniedException"), on(*WORKSPACES, error="AccessDeniedException")),
    # 25 directories to a call; one failed call leaves every directory's properties unread.
    "three_client_batches": case(on(*DIRECTORIES, {"Directories": [directory(i) for i in MANY]}), *NONE,
                                 *(on(*CLIENT, properties(*MANY[n:n + 25]), when={"ResourceIds": MANY[n:n + 25]}) for n in (0, 25, 50))),
    "one_client_batch_fails": case(on(*DIRECTORIES, {"Directories": [directory(i) for i in MANY]}), *NONE,
                                   on(*CLIENT, when={"ResourceIds": MANY[25:50]}, error="ThrottlingException"),
                                   *(on(*CLIENT, properties(*MANY[n:n + 25]), when={"ResourceIds": MANY[n:n + 25]}) for n in (0, 50))),
    # AWS does not offer WorkSpaces in the region: evidence, not a failure.
    "unsupported": case(UNREACHABLE, offered(["us-east-1", "us-gov-west"], ["us-gov-west-11"])),
    "unsupported_and_no_identity": case(on("sts", "get_caller_identity", error="InvalidInput"), UNREACHABLE, offered(["us-east-1"])),
    "unreachable_but_offered": case(UNREACHABLE, offered(["us-east-1"], ["us-gov-west-1"]), ALL_GROUPS, ALL_WORKSPACES),
    "unreachable_and_no_list": case(UNREACHABLE, offered([]), *NONE),
    # The refused lookup is part of the failure code, as it always was.
    "unreachable_and_list_denied": case(UNREACHABLE, offered([], error="AccessDeniedException"), *NONE),
    "no_region": case(region=""),
}

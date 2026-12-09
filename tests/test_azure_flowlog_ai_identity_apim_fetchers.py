"""Decision logic of the flow log, AI services, managed identity and API Management fetchers.

No Azure SDK, credentials or network: the pure functions that decide what the evidence
claims, each case one whose verdict would be false evidence if it regressed — an unread
region reported as unlogged, Microsoft's default content filter reported as non-blocking,
an unset protocol switch read the wrong way, an unreadable role list reported as "no roles".

Run: ``pytest tests/test_azure_flowlog_ai_identity_apim_fetchers.py``
"""

from __future__ import annotations

import importlib.util
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
AZURE = REPO_ROOT / "fetchers" / "azure"
sys.path.insert(0, str(AZURE / "_shared"))


def _load(short_name: str):
    spec = importlib.util.spec_from_file_location(
        f"azure_{short_name}_under_test", AZURE / short_name / "fetcher.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


flow = _load("network_flow_logs")
ai = _load("ai_services_configuration")
mi = _load("managed_identity_configuration")
apim = _load("api_management_configuration")

SUB = "/subscriptions/11111111-1111-1111-1111-111111111111"
VNET = f"{SUB}/resourceGroups/net/providers/Microsoft.Network/virtualNetworks/hub"
NSG = f"{SUB}/resourceGroups/net/providers/Microsoft.Network/networkSecurityGroups/web"


# --------------------------------------------------------------------------- #
# Flow logs
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "target,expected",
    [
        (NSG, "network_security_group"),
        (VNET, "virtual_network"),
        (f"{VNET}/subnets/app", "subnet"),
        (f"{SUB}/resourceGroups/net/providers/Microsoft.Network/networkInterfaces/nic1", "network_interface"),
        (None, "unknown"),
    ],
)
def test_flow_log_target_type(target, expected):
    assert flow.target_type(target) == expected


def _vnet(location="eastus", *subnets):
    return {"id": VNET, "name": "hub", "location": location, "subnets": list(subnets)}


def _subnet(name, nsg=None, in_use=True):
    return {
        "id": f"{VNET}/subnets/{name}",
        "name": name,
        "network_security_group_id": nsg,
        "nsg_supported": name.lower() not in flow.NO_NSG_SUBNETS,
        "in_use": in_use,
    }


def _log(filters=None):
    return {"enabled_filtering_criteria": filters}


def test_subnet_covered_by_vnet_subnet_or_nsg_flow_log():
    vnet = _vnet("eastus", _subnet("a"), _subnet("b", NSG), _subnet("c"))
    record = flow.vnet_record(vnet, {VNET.lower(): _log()}, set(), {"eastus"})
    assert [s["coverage"] for s in record["subnets"]] == ["vnet", "vnet", "vnet"]
    assert record["coverage"] == "full"

    by_nsg = flow.vnet_record(vnet, {NSG.lower(): _log()}, set(), {"eastus"})
    assert [s["coverage"] for s in by_nsg["subnets"]] == ["none", "nsg", "none"]
    assert by_nsg["coverage"] == "partial"


def test_filtered_vnet_flow_log_is_not_full_coverage():
    vnet = _vnet("eastus", _subnet("a"))
    record = flow.vnet_record(vnet, {VNET.lower(): _log("dstport=443")}, set(), {"eastus"})
    assert record["subnets"][0]["coverage"] == "vnet_filtered"
    assert record["coverage"] == "partial"
    # An unfiltered NSG flow log on the same subnet still counts as full.
    vnet = _vnet("eastus", _subnet("a", NSG))
    both = flow.vnet_record(vnet, {VNET.lower(): _log("x"), NSG.lower(): _log()}, set(), {"eastus"})
    assert both["subnets"][0]["coverage"] == "nsg"
    assert both["subnets"][0]["flow_log_sources"] == ["vnet_filtered", "nsg"]


def test_unread_region_is_unknown_not_unlogged():
    record = flow.vnet_record(_vnet("westus", _subnet("a")), {}, {"westus"}, {"westus"})
    assert record["subnets"][0]["coverage"] == "unknown"
    assert record["coverage"] == "unknown"


def test_missing_network_watcher_only_when_the_list_was_read():
    assert flow.vnet_record(_vnet("westus"), {}, set(), {"eastus"})["network_watcher_in_region"] is False
    assert flow.vnet_record(_vnet("westus"), {}, set(), None)["network_watcher_in_region"] is None


def _flow_log(enabled, days):
    return NS(
        id="fl",
        name="fl",
        location="eastus",
        enabled=True,
        provisioning_state="Succeeded",
        target_resource_id=NSG,
        enabled_filtering_criteria=None,
        storage_id=f"{SUB}/resourceGroups/logs/providers/Microsoft.Storage/storageAccounts/st1",
        retention_policy=NS(enabled=enabled, days=days),
        format=None,
        flow_analytics_configuration=None,
    )


@pytest.mark.parametrize(
    "enabled,days,indefinite,retention_days",
    [
        (True, 7, False, 7),
        (True, 0, True, None),  # a 0-day policy deletes nothing
        (False, 90, True, None),  # no policy: storage keeps records until something deletes them
    ],
)
def test_retention_without_a_policy_is_indefinite(enabled, days, indefinite, retention_days):
    record = flow.project_flow_log(_flow_log(enabled, days))
    assert record["retained_indefinitely"] is indefinite
    assert record["retention_days"] == retention_days
    assert record["storage_account_name"] == "st1" and record["storage_account_resource_group"] == "logs"


def test_retention_thresholds_ignore_indefinite_logs():
    logs = [
        {"enabled": True, "retention_days": 30, "retained_indefinitely": False},
        {"enabled": True, "retention_days": 200, "retained_indefinitely": False},
        {"enabled": True, "retention_days": None, "retained_indefinitely": True},
    ]
    for log in logs:
        log.update(target_type="network_security_group", legacy_nsg_flow_log=True, enabled_filtering_criteria=None,
                   target_attached=True, traffic_analytics_enabled=False, traffic_analytics_interval_minutes=None)
    summary = flow.summarize([], logs, [])
    assert summary["enabled_flow_logs_retained_under_90_days"] == 1
    assert summary["enabled_flow_logs_retained_under_365_days"] == 2
    assert summary["enabled_flow_logs_retained_indefinitely"] == 1
    assert summary["minimum_retention_days"] == 30


def test_in_use_subnet_counts_exclude_empty_and_no_nsg_subnets():
    vnet = _vnet(
        "eastus",
        _subnet("app", NSG),
        _subnet("db"),  # in use, no NSG: only a VNet flow log can reach it
        _subnet("spare", in_use=False),
        _subnet("GatewaySubnet"),  # Azure allows no NSG here
    )
    summary = flow.summarize([], [], [flow.vnet_record(vnet, {NSG.lower(): _log()}, set(), {"eastus"})])
    assert summary["subnets_in_use"] == 3
    assert summary["subnets_in_use_covered"] == 1
    assert summary["subnets_in_use_without_nsg"] == 1
    assert summary["subnets_in_use_nsg_not_supported"] == 1
    assert summary["total_subnets"] == 4


@pytest.mark.parametrize(
    "target,nsgs,expected",
    [
        (NSG, {NSG.lower(): True}, True),
        (NSG, {NSG.lower(): False}, False),  # NSG on nothing: the flow log has no traffic to log
        (NSG, {}, False),  # NSG deleted
        (NSG, None, None),  # NSG list unread
        (VNET, None, True),
        (f"{SUB}/resourceGroups/net/providers/Microsoft.Network/networkInterfaces/n1", {}, None),
    ],
)
def test_target_attached(target, nsgs, expected):
    flow_log = {"target_resource_id": target, "target_type": flow.target_type(target)}
    assert flow.target_attached(flow_log, nsgs, [_vnet("eastus")]) is expected


# --------------------------------------------------------------------------- #
# AI services
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "pna,default_action,expected",
    [
        ("Disabled", "Allow", "private"),
        ("Enabled", "Deny", "restricted"),
        ("Enabled", "Allow", "open"),
        (None, None, "open"),  # Azure's defaults are Enabled / Allow
    ],
)
def test_network_exposure(pna, default_action, expected):
    assert ai.network_exposure(pna, default_action) == expected


def _account(**props):
    return NS(
        id=f"{SUB}/resourceGroups/ai/providers/Microsoft.CognitiveServices/accounts/a1",
        name="a1",
        kind="AIServices",
        sku=NS(name="S0"),
        location="eastus",
        tags=None,
        identity=None,
        properties=NS(**props),
    )


@pytest.mark.parametrize(
    "disable_local_auth,keys_enabled", [(True, False), (False, True), (None, True)]
)
def test_api_keys_enabled_by_default(disable_local_auth, keys_enabled):
    assert ai.project_account(_account(disable_local_auth=disable_local_auth))["api_keys_enabled"] is keys_enabled


@pytest.mark.parametrize(
    "key_source,cmk",
    [(None, False), ("Microsoft.CognitiveServices", False), ("Microsoft.KeyVault", True)],
)
def test_customer_managed_key(key_source, cmk):
    account = _account(encryption=NS(key_source=key_source, key_vault_properties=None))
    assert ai.project_account(account)["customer_managed_key"] is cmk


def test_private_endpoint_with_public_access_is_flagged():
    pe = [NS(id="pe1", properties=NS(private_link_service_connection_state=NS(status="Approved")))]
    account = ai.project_account(_account(public_network_access="Enabled", private_endpoint_connections=pe))
    assert account["private_endpoint_but_public_access"] is True
    closed = ai.project_account(_account(public_network_access="Disabled", private_endpoint_connections=pe))
    assert closed["private_endpoint_but_public_access"] is False


def _policy(*filters, policy_type="SystemManaged", mode="Blocking", threshold="Medium"):
    return NS(
        name="p",
        properties=NS(
            type=policy_type,
            mode=mode,
            base_policy_name=None,
            custom_blocklists=None,
            content_filters=[
                NS(name=n, source=src, enabled=en, blocking=bl, severity_threshold=threshold)
                for n, src, en, bl in filters
            ],
        ),
    )


HARM = [(n, src, True, True) for n in ("Hate", "Sexual", "Violence", "Selfharm") for src in ("Prompt", "Completion")]
JAILBREAK = ("Jailbreak", "Prompt", True, True)


def test_microsofts_default_policy_is_blocking_despite_annotate_only_filters():
    """DefaultV2 annotates Protected Material Code instead of blocking it."""
    policy = ai.project_rai_policy(_policy(*HARM, JAILBREAK, ("Protected Material Code", "Completion", True, False)))
    assert policy["harm_filters_enabled_and_blocking"] is True
    assert policy["jailbreak_blocking"] is True
    assert policy["weaker_than_default"] is False
    assert policy["non_blocking_filters"] == ["Protected Material Code (Completion)"]


def test_harm_filter_off_or_missing_is_non_blocking():
    off = [*HARM[:-1], ("Selfharm", "Completion", True, False)]
    assert ai.project_rai_policy(_policy(*off))["harm_filters_enabled_and_blocking"] is False
    missing = [f for f in HARM if f[0] != "Violence"]
    assert ai.project_rai_policy(_policy(*missing))["harm_filters_enabled_and_blocking"] is False


def test_custom_policy_without_jailbreak_protection_is_weaker_than_default():
    bypass = ai.project_rai_policy(_policy(*HARM, ("Jailbreak", "Prompt", False, False), policy_type="UserManaged"))
    assert bypass["custom"] is True and bypass["weaker_than_default"] is True
    # A system-managed policy is Microsoft's, never "weaker than default".
    system = ai.project_rai_policy(_policy(*HARM, ("Jailbreak", "Prompt", False, False)))
    assert system["weaker_than_default"] is False


@pytest.mark.parametrize(
    "threshold,thresholds_ok,weaker",
    [
        ("Low", True, False),  # blocks more than the default
        ("Medium", True, False),  # the default
        ("High", False, True),  # blocks only the most severe content: looser than the default
        (None, None, None),  # unknown threshold is never read as "at least default"
    ],
)
def test_custom_policy_severity_threshold_against_default(threshold, thresholds_ok, weaker):
    policy = ai.project_rai_policy(_policy(*HARM, JAILBREAK, policy_type="UserManaged", threshold=threshold))
    assert policy["harm_filters_enabled_and_blocking"] is True
    assert policy["harm_thresholds_at_least_default"] is thresholds_ok
    assert policy["weaker_than_default"] is weaker
    if threshold == "High":
        assert len(policy["harm_filters_looser_than_default"]) == len(HARM)


def test_one_high_threshold_is_enough_to_be_weaker():
    filters = [*HARM]
    policy = _policy(*filters, JAILBREAK, policy_type="UserManaged")
    policy.properties.content_filters[0].severity_threshold = "High"
    record = ai.project_rai_policy(policy)
    assert record["weaker_than_default"] is True
    assert record["harm_filters_looser_than_default"] == ["Hate (Prompt): High"]


def test_asynchronous_mode_is_flagged():
    assert ai.project_rai_policy(_policy(*HARM, JAILBREAK, mode="Asynchronous_filter"))["asynchronous_filtering"] is True
    assert ai.project_rai_policy(_policy(*HARM, JAILBREAK))["asynchronous_filtering"] is False


@pytest.mark.parametrize(
    "policy_name,policies,expected",
    [
        (None, {}, "none"),
        ("p", None, "unknown"),
        ("p", {}, "missing"),
        ("p", {"p": {"harm_filters_enabled_and_blocking": True, "jailbreak_blocking": False,
                     "indirect_attack_blocking": False, "asynchronous_filtering": False}}, "blocking"),
        ("p", {"p": {"harm_filters_enabled_and_blocking": False, "jailbreak_blocking": True,
                     "indirect_attack_blocking": False, "asynchronous_filtering": False}}, "non_blocking"),
    ],
)
def test_deployment_content_filter_status(policy_name, policies, expected):
    assert ai.deployment_record({"rai_policy_name": policy_name}, policies)["content_filter"] == expected


def test_deployment_jailbreak_status_is_independent_of_harm_filters():
    policies = {"p": {"harm_filters_enabled_and_blocking": True, "jailbreak_blocking": False,
                      "indirect_attack_blocking": True, "asynchronous_filtering": False}}
    record = ai.deployment_record({"rai_policy_name": "p"}, policies)
    assert record["jailbreak_protection"] == "non_blocking"
    assert record["indirect_attack_protection"] == "blocking"


@pytest.mark.parametrize(
    "sku,scope",
    [
        ("GlobalStandard", "global"),
        ("GlobalProvisionedManaged", "global"),
        ("DataZoneStandard", "data_zone"),
        ("Standard", "regional"),
        ("ProvisionedManaged", "regional"),
        ("SomethingNew", "unknown"),
        (None, "unknown"),
    ],
)
def test_processing_scope(sku, scope):
    assert ai.processing_scope(sku) == scope


def _setting(*logs, workspace="ws"):
    return {
        "workspace_id": workspace,
        "storage_account_id": None,
        "event_hub_authorization_rule_id": None,
        "logs": [{"category": c, "category_group": g, "enabled": e} for c, g, e in logs],
    }


@pytest.mark.parametrize(
    "diagnostics,expected",
    [
        (None, None),  # settings unread
        ([], False),
        ([_setting((None, "allLogs", True))], True),
        ([_setting(("Audit", None, True))], True),
        ([_setting(("RequestResponse", None, True))], False),  # logs, but not audit
        ([_setting(("Audit", None, False))], False),
        ([_setting(("Audit", None, True), workspace=None)], False),  # no destination
    ],
)
def test_audit_logs_exported(diagnostics, expected):
    assert ai.audit_logs_exported(diagnostics) is expected


@pytest.mark.parametrize(
    "auth,secret",
    [
        ("ApiKey", True),
        ("CustomKeys", True),
        ("SAS", True),
        ("AAD", False),
        ("ProjectManagedIdentity", False),  # the SDK has no model for this type; wire JSON keeps it
        ("None", False),
        ("SomethingNew", None),
    ],
)
def test_connection_stored_secret(auth, secret):
    connection = ai.project_connection({"name": "c", "properties": {"authType": auth}}, "account", None)
    assert connection["uses_stored_secret"] is secret
    assert connection["unauthenticated"] is (auth == "None")


def test_connection_target_drops_query_string():
    raw = {"name": "c", "properties": {"authType": "SAS", "target": "https://st.blob.core.windows.net/c?sv=1&sig=SECRET"}}
    assert ai.project_connection(raw, "account", None)["target"] == "https://st.blob.core.windows.net/c"


@pytest.mark.parametrize(
    "props,exposure,auth_mode",
    [
        ({"publicNetworkAccess": "Disabled"}, "private", "entra_or_api_key"),
        ({"publicNetworkAccess": "Enabled", "networkRuleSet": {"ipRules": [{"value": "1.2.3.4"}]}}, "restricted", "entra_or_api_key"),
        ({"publicNetworkAccess": "Enabled", "disableLocalAuth": True}, "open", "entra_only"),
        ({"authOptions": {"apiKeyOnly": {}}}, "open", "api_key_only"),
    ],
)
def test_search_service_exposure_and_auth(props, exposure, auth_mode):
    service = ai.project_search_service({"id": f"{SUB}/resourceGroups/ai/providers/Microsoft.Search/searchServices/s", "properties": props})
    assert service["network_exposure"] == exposure and service["auth_mode"] == auth_mode


# --------------------------------------------------------------------------- #
# Managed identities
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "scope,expected",
    [
        (SUB, "subscription"),
        (f"{SUB}/resourceGroups/net", "resource_group"),
        (VNET, "resource"),
        ("/providers/Microsoft.Management/managementGroups/root", "management_group"),
        ("/", "root"),
    ],
)
def test_scope_level(scope, expected):
    assert mi.scope_level(scope) == expected


@pytest.mark.parametrize(
    "issuer,expected",
    [
        ("https://token.actions.githubusercontent.com", "github_actions"),
        ("https://vstoken.dev.azure.com/abc", "azure_devops"),
        ("https://eastus.oic.prod-aks.azure.com/tenant/guid/", "aks_workload_identity"),
        ("https://oidc.prod-aks.azure.com/guid/", "aks_workload_identity"),
        ("https://app.vstoken.visualstudio.com/abc", "azure_devops"),
        ("https://accounts.google.com", "google"),
        ("https://cognito-identity.amazonaws.com", "aws"),
        ("HTTPS://Token.Actions.GitHubUserContent.com", "github_actions"),
        ("token.actions.githubusercontent.com", "github_actions"),
        ("https://example.com", "other"),
        (None, "other"),
        ("", "other"),
        ("https://[bad", "other"),
        # A known host name in the path, query or a longer host name is not that issuer.
        ("https://evil.example/token.actions.githubusercontent.com", "other"),
        ("https://evil.example/?next=accounts.google.com", "other"),
        ("https://accounts.google.com.evil.example", "other"),
        ("https://notamazonaws.com", "other"),
        ("https://evil.example/oic.prod-aks.azure.com", "other"),
    ],
)
def test_issuer_kind(issuer, expected):
    assert mi.issuer_kind(issuer) == expected


def _role(actions=(), not_actions=(), data_actions=()):
    return NS(permissions=[NS(actions=list(actions), not_actions=list(not_actions),
                              data_actions=list(data_actions), not_data_actions=[])])


@pytest.mark.parametrize(
    "role,expected",
    [
        # Owner: everything, including granting access.
        (_role(["*"]), {"full_control": True, "can_grant_access": True, "can_read_keys": True, "full_data_access": False}),
        # Contributor: everything except Microsoft.Authorization writes.
        (_role(["*"], ["Microsoft.Authorization/*/Write", "Microsoft.Authorization/*/Delete"]),
         {"full_control": True, "can_grant_access": False, "can_read_keys": True, "full_data_access": False}),
        # Storage Account Contributor: no data actions, but listKeys hands back full data access.
        (_role(["Microsoft.Storage/storageAccounts/*"]),
         {"full_control": False, "can_grant_access": False, "can_read_keys": True, "full_data_access": False}),
        # Storage Blob Data Owner: wildcard data actions.
        (_role([], [], ["Microsoft.Storage/storageAccounts/blobServices/containers/blobs/*"]),
         {"full_control": False, "can_grant_access": False, "can_read_keys": False, "full_data_access": True}),
        # Reader: nothing of the above.
        (_role(["*/read"]), {"full_control": False, "can_grant_access": False, "can_read_keys": False, "full_data_access": False}),
        # A custom role that can assign roles, judged the same as a built-in.
        (_role(["Microsoft.Authorization/roleAssignments/write"]),
         {"full_control": False, "can_grant_access": True, "can_read_keys": False, "full_data_access": False}),
    ],
    ids=["owner", "contributor", "storage-account-contributor", "blob-data-owner", "reader", "custom-grant"],
)
def test_role_capabilities_come_from_permissions(role, expected):
    assert mi.project_role_definition(role)["capabilities"] == expected


def test_role_assignment_preserves_exact_permissions_and_assignment_id():
    definition_id = f"{SUB}/providers/Microsoft.Authorization/roleDefinitions/role"
    assignment_id = f"{SUB}/providers/Microsoft.Authorization/roleAssignments/assignment"
    permission = NS(
        actions=["Microsoft.Insights/eventtypes/values/read"],
        not_actions=["Microsoft.Example/excluded/read"],
        data_actions=["Microsoft.Example/items/read"],
        not_data_actions=["Microsoft.Example/privateItems/read"],
    )
    definition = NS(id=definition_id, role_name="Activity read", permissions=[permission])
    assignment = NS(id=assignment_id, role_definition_id=definition_id, scope=SUB,
                    principal_id="p1", condition=None)
    roles = {"role": mi.project_role_definition(definition)}

    record = mi.project_role_assignment(assignment, roles)
    assert record["assignment_id"] == assignment_id
    assert record["resolved_role_definition_id"] == definition_id
    assert record["role_definition_permissions"] == [{
        "actions": ["Microsoft.Insights/eventtypes/values/read"],
        "not_actions": ["Microsoft.Example/excluded/read"],
        "data_actions": ["Microsoft.Example/items/read"],
        "not_data_actions": ["Microsoft.Example/privateItems/read"],
    }]


def test_role_assignment_keeps_missing_role_permissions_unknown():
    definition = NS(id=SUB + "/role", role_name="Role without permissions")
    assignment = NS(role_definition_id=definition.id, scope=SUB, principal_id="p1")
    record = mi.project_role_assignment(assignment, {"role": mi.project_role_definition(definition)})
    assert record["role_resolved"] is True
    assert record["role_definition_permissions"] is None


def test_unresolved_role_has_unknown_capabilities():
    record = mi.project_role_assignment(
        NS(role_definition_id=f"{SUB}/providers/Microsoft.Authorization/roleDefinitions/zzz", scope=SUB,
           principal_id="p1", condition=None),
        {},
    )
    assert record["role_resolved"] is False and record["can_grant_access"] is None
    assert record["resolved_role_definition_id"] is None
    assert record["role_definition_permissions"] is None


def test_unread_roles_and_graph_are_unknown_not_none():
    record = mi.identity_record({"principal_id": "p1"}, None, None)
    assert record["role_assignments"] is None and record["has_broad_role"] is None
    assert record["role_full_data_access"] is None and record["graph_app_roles"] is None
    empty = mi.identity_record({"principal_id": "p1"}, {}, {})
    assert empty["role_assignments"] == [] and empty["role_can_grant_access"] is False


def _fic(subject=None, audiences=("api://AzureADTokenExchange",), expression=None):
    props = {"issuer": "https://token.actions.githubusercontent.com", "subject": subject, "audiences": list(audiences)}
    if expression:
        props["claimsMatchingExpression"] = {"value": expression, "languageVersion": 1}
    return mi.project_federated_credential({"name": "f", "properties": props})


@pytest.mark.parametrize(
    "subject,kind,broad",
    [
        ("repo:org/app:ref:refs/heads/main", "branch", False),
        ("repo:org/app:environment:prod", "environment", False),
        ("repo:org/app:pull_request", "pull_request", True),  # any PR's workflow can sign in
        ("repo:org/*:ref:refs/heads/main", "branch", True),
    ],
)
def test_github_subject_breadth(subject, kind, broad):
    fic = _fic(subject)
    assert fic["github_subject_kind"] == kind and fic["broad_subject"] is broad


def test_claims_matching_expression_is_broad():
    assert _fic(None, expression="claims['sub'] matches 'repo:org/*'")["broad_subject"] is True


@pytest.mark.parametrize(
    "audiences,nonstandard",
    [(["api://AzureADTokenExchange"], False), (["api://AzureADTokenExchangeUSGov"], False), (["https://other"], True), ([], True)],
)
def test_nonstandard_audience(audiences, nonstandard):
    assert _fic("repo:org/app:ref:refs/heads/main", audiences=audiences)["nonstandard_audience"] is nonstandard


@pytest.mark.parametrize(
    "permission,privileged",
    [("Directory.ReadWrite.All", True), ("Sites.FullControl.All", True), ("Mail.Send", True), ("User.Read.All", False)],
)
def test_privileged_graph_permission(permission, privileged):
    assert mi.privileged_graph_permission(permission) is privileged


@pytest.mark.parametrize(
    "identity_type,system,users",
    [
        ("SystemAssigned", True, 0),
        ("SystemAssigned, UserAssigned", True, 1),
        ("UserAssigned", False, 1),
        ("None", False, 0),
    ],
)
def test_resource_identities(identity_type, system, users):
    uai = {f"{SUB}/resourceGroups/id/providers/Microsoft.ManagedIdentity/userAssignedIdentities/u1": {}} if users else {}
    row = {"id": "r1", "name": "r1", "type": "t", "identity": {"type": identity_type, "principalId": "p", "userAssignedIdentities": uai}}
    holder = mi.resource_identities(row)
    assert holder["system_assigned"] is system and len(holder["user_assigned_ids"]) == users


# --------------------------------------------------------------------------- #
# API Management
# --------------------------------------------------------------------------- #

OLD = datetime(2017, 6, 1, tzinfo=timezone.utc)
NEW = datetime(2025, 6, 1, tzinfo=timezone.utc)
TLS10 = "Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Protocols.Tls10"
CIPHER = "Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Ciphers."


@pytest.mark.parametrize(
    "props,created,enabled,source",
    [
        ({TLS10: "False"}, OLD, False, "explicit"),
        ({TLS10: "True"}, NEW, True, "explicit"),
        ({}, OLD, True, "default"),  # unset on a pre-April-2018 service: Azure leaves it on
        ({}, NEW, False, "default"),
    ],
)
def test_legacy_protocol_defaults_follow_creation_date(props, created, enabled, source):
    setting = apim.protocol_settings(props, created)["client_tls_1_0"]
    assert setting == {"enabled": enabled, "source": source}


def test_unset_ciphers_are_on_by_default():
    """Azure leaves the CBC / RSA-key-exchange suites on until each is set to False."""
    ciphers = apim.cipher_settings({CIPHER + "TripleDes168": "False"}, NEW)
    assert ciphers["TLS_RSA_WITH_AES_128_CBC_SHA"] == {
        "enabled": True, "source": "default", "weaknesses": ["cbc", "no_forward_secrecy"]
    }
    assert ciphers["TripleDes168"]["enabled"] is False
    assert len([c for c in ciphers.values() if c["enabled"]]) == 9


def test_switched_off_ciphers_are_off():
    props = {CIPHER + name: "False" for name in apim.DEFAULT_ON_CIPHERS}
    assert not any(c["enabled"] for c in apim.cipher_settings(props, NEW).values())


@pytest.mark.parametrize("version,enforced", [(None, False), ("2019-12-01", True), ("2021-08-01", True), ("2018-01-01", False)])
def test_minimum_api_version_enforced(version, enforced):
    assert apim.api_version_enforced(version) is enforced


@pytest.mark.parametrize(
    "scope,kind",
    [
        (f"{SUB}/resourceGroups/a/providers/Microsoft.ApiManagement/service/s/", "all_apis"),
        (f"{SUB}/resourceGroups/a/providers/Microsoft.ApiManagement/service/s/apis", "all_apis"),
        (f"{SUB}/resourceGroups/a/providers/Microsoft.ApiManagement/service/s/products/starter", "product"),
        (f"{SUB}/resourceGroups/a/providers/Microsoft.ApiManagement/service/s/apis/echo", "api"),
    ],
)
def test_subscription_scope_kind(scope, kind):
    assert apim.subscription_scope_kind(scope) == kind


def _api(subscription_required=False, oauth=False, policy=("base",), operations=()):
    # policy defaults to Azure's default (<base /> only), which is what an API with no policy of its own runs.
    return {
        "subscription_required": subscription_required,
        "oauth2_or_openid_configured": oauth,
        "policy_elements": list(policy) if policy is not None else None,
        "operations": [{"policy_elements": o} for o in operations] if operations is not None else None,
    }


def _product(subscription_required, policy):
    return {"subscription_required": subscription_required, "policy_elements": policy}


@pytest.mark.parametrize(
    "api,global_elements,products,expected",
    [
        (_api(subscription_required=True), [], [], True),
        (_api(policy=["validate-jwt"]), [], [], True),
        (_api(), ["validate-azure-ad-token"], [], True),  # global policy protects it
        (_api(), [], [_product(False, ["validate-jwt"])], True),  # an open product validates the token
        (_api(), [], [_product(True, ["validate-jwt"])], False),  # keyed product: never runs for a keyless call
        (_api(), [], [_product(True, None)], False),  # an unread keyed product cannot matter
        (_api(operations=[["validate-jwt"], ["validate-jwt"]]), [], [], True),
        (_api(operations=[["validate-jwt"], []]), [], [], False),  # one open operation
        (_api(), [], [], False),
        (_api(policy=None), [], [], None),  # API policy unread
        (_api(), [], [_product(False, None)], None),  # open product's policy unread
        (_api(), [], [None], None),  # products unread
    ],
)
def test_api_access_control(api, global_elements, products, expected):
    assert apim.api_access_control(api, global_elements, products) is expected


def test_commented_out_policy_elements_do_not_count():
    xml = "<policies><inbound><!-- <validate-jwt header-name='Authorization' /> --><cors/></inbound></policies>"
    assert apim.policy_elements(xml) == ["cors"]
    multiline = "<policies><inbound><!--\n  <ip-filter action='allow'>\n  </ip-filter>\n--></inbound></policies>"
    assert apim.policy_elements(multiline) == []


def test_policy_elements_match_whole_element_names():
    xml = "<policies><inbound><rate-limit-by-key calls='5' /><ip-filter action='allow'/></inbound></policies>"
    assert apim.policy_elements(xml) == ["ip-filter", "rate-limit-by-key"]


def test_days_until_expiry():
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert apim.days_until(datetime(2026, 1, 21, tzinfo=timezone.utc), now) == 20
    assert apim.days_until(datetime(2025, 12, 1, tzinfo=timezone.utc), now) < 0
    assert apim.days_until(None, now) is None


def test_backend_auth_configured_without_values():
    with_header = NS(name="b", protocol="http", url="https://x", tls=None, resource_id=None,
                     credentials=NS(header={"x-key": ["{{secret}}"]}, query=None, authorization=None,
                                    certificate=None, certificate_ids=None))
    record = apim.project_backend(with_header)
    assert record["auth_configured"] is True and "credentials" not in record


def test_gateway_logs_count_as_audit_logs():
    setting = {"workspace_id": "ws", "storage_account_id": None, "event_hub_authorization_rule_id": None,
               "logs": [{"category": "GatewayLogs", "category_group": None, "enabled": True}]}
    assert apim.audit_logging_summary([setting], ("GatewayLogs",))["audit_logging_enabled"] is True
    group = {**setting, "logs": [{"category": None, "category_group": "allLogs", "enabled": True}]}
    assert apim.audit_logging_summary([group], ("GatewayLogs",))["audit_logging_enabled"] is True
    no_sink = {**setting, "workspace_id": None}
    assert apim.audit_logging_summary([no_sink], ("GatewayLogs",))["audit_logging_enabled"] is False
    assert apim.audit_logging_summary(None, ("GatewayLogs",))["audit_logging_enabled"] is None


def test_sign_up_unavailable_in_v2_tier_is_not_a_failure():
    class Fails:
        class sign_up_settings:  # noqa: N801 — mirrors the SDK operation group
            @staticmethod
            def get(rg, name):
                raise RuntimeError("(MethodNotAllowedInPricingTier) Method not allowed in StandardV2 pricing tier")

    collector = apim.Collector(apim.logger)
    assert apim.sign_up_status(Fails, "rg", "svc", collector) == "not_available_in_tier"
    assert collector.ok


# --------------------------------------------------------------------------- #
# collect()-level: the real collection paths over fake clients (no Azure SDK, no network)
# --------------------------------------------------------------------------- #

import asyncio  # noqa: E402
import logging  # noqa: E402
import types  # noqa: E402

from azure_common import Collector  # noqa: E402


class _Group:
    """An SDK operation group: named methods answer from `methods`, anything else returns []."""

    def __init__(self, **methods):
        self._methods = methods

    def __getattr__(self, name):
        return self._methods.get(name, lambda *a, **k: [])


class _Client:
    def __init__(self, **groups):
        self._groups = groups

    def __getattr__(self, name):
        return self._groups.get(name, _Group())


def _raise(exc):
    def fail(*a, **k):
        raise exc

    return fail


def _collector():
    return Collector(logging.getLogger("test"))


def _fake_module(monkeypatch, dotted: str, **attrs):
    module = types.ModuleType(dotted)
    for key, value in attrs.items():
        setattr(module, key, value)
    monkeypatch.setitem(sys.modules, dotted, module)


# --- network_flow_logs ------------------------------------------------------- #

def test_collect_vnet_read_failure_leaves_targets_and_coverage_unknown(monkeypatch):
    watcher = {"id": f"{SUB}/resourceGroups/nw/providers/Microsoft.Network/networkWatchers/w1", "name": "w1", "location": "eastus"}
    vnet_id = f"{SUB}/resourceGroups/net/providers/Microsoft.Network/virtualNetworks/v1"
    flow_log = {"id": "fl1", "target_resource_id": vnet_id, "target_type": "virtual_network", "enabled": True,
                "retention_days": 30, "retained_indefinitely": False}
    client = _Client(
        network_watchers=_Group(list_all=lambda: [watcher]),
        flow_logs=_Group(list=lambda rg, name: [flow_log]),
        virtual_networks=_Group(list_all=_raise(RuntimeError("(403) AuthorizationFailed"))),
    )
    _fake_module(monkeypatch, "azure.mgmt.network", NetworkManagementClient=lambda **k: client)
    monkeypatch.setattr(flow, "project_watcher", lambda w: dict(w))
    monkeypatch.setattr(flow, "project_flow_log", lambda f: dict(f))
    collector = _collector()
    watchers, flow_logs, vnets, _ = flow.collect(SUB.split("/")[-1], object(), collector)
    assert vnets is None
    assert flow_logs[0]["target_attached"] is None  # never "unattached" because the VNet list failed
    assert not collector.ok


def test_summary_with_unread_vnets_is_unknown_not_zero():
    flow_log = {"enabled": True, "retention_days": 30, "retained_indefinitely": False, "legacy_nsg_flow_log": False,
                "target_type": "virtual_network", "target_attached": None, "target_resource_id": "v1",
                "enabled_filtering_criteria": None, "traffic_analytics_enabled": False,
                "traffic_analytics_interval_minutes": None}
    summary = flow.summarize([], [flow_log], None)
    assert summary["virtual_networks_read"] is False
    assert summary["total_virtual_networks"] is None and summary["virtual_networks_not_covered"] is None
    assert summary["enabled_flow_logs_target_unknown"] == 1


def _read_summary(monkeypatch, watchers, list_logs):
    client = _Client(
        network_watchers=_Group(list_all=watchers),
        flow_logs=_Group(list=list_logs),
    )
    _fake_module(monkeypatch, "azure.mgmt.network", NetworkManagementClient=lambda **k: client)
    monkeypatch.setattr(flow, "project_watcher", lambda w: dict(w))
    monkeypatch.setattr(flow, "project_flow_log", lambda f: dict(f))
    collector = _collector()
    watchers, flow_logs, vnets, logs_read = flow.collect(SUB.split("/")[-1], object(), collector)
    return flow.summarize(watchers, flow_logs or [], vnets, logs_read), collector


def test_unread_watcher_list_gives_null_flow_log_counts(monkeypatch):
    summary, collector = _read_summary(monkeypatch, _raise(RuntimeError("(403) AuthorizationFailed")), lambda rg, n: [])
    assert not collector.ok
    for key in flow.FLOW_LOG_KEYS + ("enabled_flow_logs_retained_under_90_days", "total_network_watchers",
                                     "regions_with_virtual_networks_without_network_watcher",
                                     "regions_without_network_watcher_count"):
        assert summary[key] is None, key


def test_one_failed_watcher_flow_log_list_gives_null_flow_log_counts(monkeypatch):
    w = lambda n, loc: {"id": f"{SUB}/resourceGroups/nw/providers/Microsoft.Network/networkWatchers/{n}", "name": n, "location": loc}  # noqa: E731
    log = {"id": "fl1", "name": "fl1", "target_resource_id": "x", "target_type": "virtual_network", "enabled": True,
           "retention_days": 30, "retained_indefinitely": False, "legacy_nsg_flow_log": False,
           "enabled_filtering_criteria": None, "traffic_analytics_enabled": False,
           "traffic_analytics_interval_minutes": None}

    def list_logs(rg, name):
        if name == "w2":
            raise RuntimeError("(403) AuthorizationFailed")
        return [log]

    summary, collector = _read_summary(monkeypatch, lambda: [w("w1", "eastus"), w("w2", "westus")], list_logs)
    assert not collector.ok
    assert summary["total_network_watchers"] == 2
    for key in flow.FLOW_LOG_KEYS:
        assert summary[key] is None, key


# --- ai_services_configuration ----------------------------------------------- #

def _connection(name, cid):
    return {"id": cid, "name": name, "properties": {"authType": "AAD", "category": "AzureBlob"}}


def test_collect_keeps_same_named_connections_in_different_projects(monkeypatch):
    acct = ai.project_account(_account())
    proj = lambda n: NS(name=n, id=f"{acct['id']}/projects/{n}", identity=None, properties=NS(is_default=False, provisioning_state="Succeeded"))  # noqa: E731
    client = _Client(projects=_Group(list=lambda rg, name: [proj("p1"), proj("p2")]))
    lists = {
        # The account list repeats project connections under an account-scoped id (measured), plus its own.
        f"{acct['id']}/connections": [_connection("storage", f"{acct['id']}/connections/storage"),
                                      _connection("acct-only", f"{acct['id']}/connections/acct-only")],
        f"{acct['id']}/projects/p1/connections": [_connection("storage", f"{acct['id']}/projects/p1/connections/storage")],
        f"{acct['id']}/projects/p2/connections": [_connection("storage", f"{acct['id']}/projects/p2/connections/storage")],
    }
    monkeypatch.setattr(ai, "list_all", lambda rest, path, version: {"items": lists[path], "pages": 1})
    record = ai.collect_account(client, object(), None, acct, _collector())
    repeats = [c for c in record["connections"] if c["repeats_project_connection"]]
    assert [(c["level"], c["name"]) for c in repeats] == [("account", "storage")]
    summary = ai.summarize([record], [])
    assert summary["total_connections"] == 3  # p1/storage, p2/storage, acct-only — not merged by name


# --- managed_identity_configuration ------------------------------------------ #

def test_collect_reads_identity_holders_from_resource_graph(monkeypatch):
    uai_id = f"{SUB}/resourceGroups/id/providers/Microsoft.ManagedIdentity/userAssignedIdentities/u1"
    uai = NS(id=uai_id, name="u1", location="eastus", tags=None, principal_id="pu", client_id="c", tenant_id="t", isolation_scope=None)
    msi = _Client(user_assigned_identities=_Group(list_by_subscription=lambda: [uai]))
    authorization = _Client(role_definitions=_Group(list=lambda scope: []), role_assignments=_Group(list_for_subscription=lambda: []))
    _fake_module(monkeypatch, "azure.mgmt.msi", ManagedServiceIdentityClient=lambda **k: msi)
    _fake_module(monkeypatch, "azure.mgmt.authorization", AuthorizationManagementClient=lambda **k: authorization)
    monkeypatch.setattr(mi, "arm_rest_client", lambda cred: "rest")
    monkeypatch.setattr(mi, "resource_graph_client", lambda cred: "graph")
    rows = [{"id": "vm1", "name": "vm1", "type": "microsoft.compute/virtualmachines",
             "identity": {"type": "SystemAssigned, UserAssigned", "principalId": "ps", "userAssignedIdentities": {uai_id: {}}}}]
    seen = {}

    def query_all(client, sub, query):
        seen["query"] = query
        return {"rows": rows, "total_records": 1, "pages": 1}

    monkeypatch.setattr(mi, "query_all", query_all)
    monkeypatch.setattr(mi, "list_all", lambda rest, path, version: {"items": [], "pages": 1})

    async def no_graph(collector, cred, principal_ids):
        return {}, "read"

    monkeypatch.setattr(mi, "read_graph_roles", no_graph)
    user_assigned, system_assigned, _ = mi.collect(SUB.split("/")[-1], object(), _collector())
    assert "isnotnull(identity)" in seen["query"]
    assert [r["resource_id"] for r in user_assigned[0]["attached_resources"]] == ["vm1"]
    assert system_assigned[0]["principal_id"] == "ps"


def test_summary_fields_are_documented(assert_summary_documented):
    kinds = ["github_actions", "azure_devops", "aks_workload_identity", "google", "aws", "other"]
    fics = [{"issuer_kind": k, "broad_subject": False, "nonstandard_audience": False} for k in kinds]
    user = {**mi.identity_record({"kind": "user_assigned", "principal_id": "pu"}, {}, {"pu": []}),
            "attached_resources": [], "federated_credentials": fics}
    system = mi.identity_record({"kind": "system_assigned", "principal_id": "ps", "resource_type": "microsoft.web/sites"},
                                {}, {"ps": []})
    summary = {**mi.summarize([user], [system], "read"), "provider_registration_status": "registered",
               **mi.ResourceExclusions().summary([], ("user_assigned_identity", "system_assigned_identity"),
                                                 {"user_assigned_identities": 1, "system_assigned_identities": 1})}
    assert_summary_documented("azure/managed_identity_configuration", summary)


def _uai(attached, fics, roles):
    base = {"kind": "user_assigned", "principal_id": "pu"}
    record = mi.identity_record(base, None if roles is None else {"pu": roles}, {"pu": []})
    return {**record, "attached_resources": attached, "federated_credentials": fics}


def test_unread_federated_credentials_leave_unattached_with_roles_unknown():
    role = [{"broad_role": False, "scope_level": "resource_group", "role_resolved": True, **dict.fromkeys(mi.CAPABILITIES, False)}]
    known = mi.summarize([_uai([], [], role)], [], "read")
    assert known["unattached_identities_with_roles"] == 1
    unread = mi.summarize([_uai([], None, role)], [], "read")
    assert unread["unattached_identities_with_roles"] is None
    assert unread["federated_only_identities_with_roles"] is None
    assert unread["total_federated_credentials"] is None
    assert unread["total_user_assigned_identities"] == 1  # the identity list itself was read
    attached = mi.summarize([_uai([{"resource_id": "r"}], None, role)], [], "read")
    assert attached["unattached_identities_with_roles"] == 0  # attached settles it


def test_unread_role_or_graph_assignments_give_null_role_and_graph_counts():
    role = [{"broad_role": True, "scope_level": "subscription", "role_resolved": True,
             **dict.fromkeys(mi.CAPABILITIES, True)}]
    base = {"kind": "system_assigned", "principal_id": "ps", "resource_type": "t"}
    system = mi.identity_record(base, {"ps": role}, {"ps": [{"privileged": True}]})
    known = mi.summarize([_uai([], [], role)], [system], "read")
    assert known["identities_with_broad_role"] == 2
    assert known["identities_with_privileged_graph_roles"] == 1
    # The role assignment list was not read: every identity's roles are unknown, so no role count stands.
    roles_unread = mi.summarize([_uai([], [], None)], [mi.identity_record(base, None, {"ps": []})], "read")
    assert all(roles_unread[k] is None for k in mi.ROLE_COUNTS)
    assert roles_unread["identities_role_assignments_unknown"] == 2
    assert roles_unread["identities_with_graph_roles"] == 0  # Graph was read
    # Graph was not read (not_authorized or failed): every identity's Graph roles are unknown.
    graph_unread = mi.summarize([{**_uai([], [], role), "graph_app_roles": None, "has_privileged_graph_role": None}],
                                [], "not_authorized")
    assert all(graph_unread[k] is None for k in mi.GRAPH_COUNTS)
    assert graph_unread["identities_graph_roles_unknown"] == 1
    assert graph_unread["identities_with_broad_role"] == 1  # roles were read


@pytest.mark.parametrize("unread", ["user", "system", "both"])
def test_unread_identity_lists_give_null_counts_and_graph_access(unread):
    user = None if unread in ("user", "both") else []
    system = None if unread in ("system", "both") else []
    summary = mi.summarize(user, system, None)
    expected_null = {
        "user": mi.USER_ASSIGNED_ONLY + ("total_identities", "identities_with_broad_role", "identities_without_role_assignments"),
        "system": mi.SYSTEM_ASSIGNED_ONLY + ("total_identities", "identities_with_broad_role", "identities_without_role_assignments"),
    }
    expected_null["both"] = expected_null["user"] + expected_null["system"]
    assert all(summary[k] is None for k in expected_null[unread])
    assert summary["graph_access"] is None
    assert {k for k, v in summary.items() if v is None} >= set(expected_null[unread])
    if unread == "user":
        assert summary["total_system_assigned_identities"] == 0


def test_graph_access_is_null_when_an_identity_list_was_not_read_and_collect_reads_nothing(monkeypatch):
    msi = _Client(user_assigned_identities=_Group(list_by_subscription=lambda: []))
    authorization = _Client(role_definitions=_Group(list=lambda scope: []), role_assignments=_Group(list_for_subscription=lambda: []))
    _fake_module(monkeypatch, "azure.mgmt.msi", ManagedServiceIdentityClient=lambda **k: msi)
    _fake_module(monkeypatch, "azure.mgmt.authorization", AuthorizationManagementClient=lambda **k: authorization)
    monkeypatch.setattr(mi, "arm_rest_client", lambda cred: "rest")
    monkeypatch.setattr(mi, "resource_graph_client", lambda cred: "graph")

    def refused(client, sub, query):
        raise RuntimeError("403")

    monkeypatch.setattr(mi, "query_all", refused)
    _, system_assigned, graph_access = mi.collect(SUB.split("/")[-1], object(), _collector())
    assert system_assigned is None and graph_access is None
    monkeypatch.setattr(mi, "query_all", lambda client, sub, query: {"rows": [], "total_records": 0, "pages": 1})
    _, system_assigned, graph_access = mi.collect(SUB.split("/")[-1], object(), _collector())
    assert system_assigned == [] and graph_access == "not_read"  # read, and nothing to look up


def test_graph_role_reads_follow_next_link():
    import entra_graph

    class Page:
        def __init__(self, value, next_link=None):
            self.value, self.odata_next_link = value, next_link

    class Builder:
        async def get(self, request_configuration=None):
            return Page([1, 2], "https://graph.microsoft.com/next")

        def with_url(self, url):
            builder = Builder()
            builder.get = lambda request_configuration=None: _done(Page([3]))
            return builder

    async def _done(page):
        return page

    items = asyncio.run(entra_graph.paginate(_collector(), "op", Builder(), raise_on_error=True))
    assert items == [1, 2, 3]


def test_paginate_raise_on_error_lets_the_caller_classify_a_403():
    import entra_graph

    class Denied(Exception):
        response_status_code = 403

    class Builder:
        async def get(self, request_configuration=None):
            raise Denied("Authorization_RequestDenied")

    collector = _collector()
    with pytest.raises(Denied):
        asyncio.run(entra_graph.paginate(collector, "op", Builder(), raise_on_error=True))
    assert collector.ok  # not recorded by paginate: the caller decides what a 403 means
    assert asyncio.run(entra_graph.paginate(collector, "op", Builder())) == []  # default unchanged
    assert not collector.ok


# --- api_management_configuration -------------------------------------------- #

def _apim_client(product_required, product_policy, api_policy=""):
    product = NS(name="prod", display_name="Prod", state="published", subscription_required=product_required,
                 approval_required=False, subscriptions_limit=None)
    api = NS(name="orders", display_name="Orders", path="orders", api_type="http", is_current=True,
             protocols=["https"], service_url="https://backend", subscription_required=False, authentication_settings=None)
    return _Client(
        policy=_Group(get=lambda *a, **k: NS(value="")),
        product=_Group(list_by_service=lambda rg, name: [product]),
        product_policy=_Group(get=lambda *a, **k: NS(value=product_policy)),
        product_api=_Group(list_by_product=lambda rg, name, pid: [NS(name="orders")]),
        api=_Group(list_by_service=lambda rg, name: [api]),
        api_policy=_Group(get=lambda *a, **k: NS(value=api_policy)),
        sign_up_settings=_Group(get=lambda rg, name: NS(enabled=False)),
    )


JWT = "<policies><inbound><validate-jwt header-name='Authorization'/></inbound></policies>"
BASE_ONLY = "<policies><inbound><base /></inbound></policies>"


@pytest.mark.parametrize(
    "product_required,product_policy,api_policy,expected",
    [
        (True, JWT, "", False),  # keyed product: its policy never runs for a keyless call
        (False, JWT, BASE_ONLY, True),  # open product: the keyless call runs through it
        (False, JWT, "<policies><inbound><cors/></inbound></policies>", False),  # API policy drops <base />
        (False, "", "<policies><inbound><!-- <validate-jwt/> --></inbound></policies>", False),  # commented out
    ],
)
def test_collect_service_access_control(product_required, product_policy, api_policy, expected):
    service = {"id": "svc", "resource_group": "rg", "name": "svc"}
    record = apim.collect_service(
        _apim_client(product_required, product_policy, api_policy), None, service, _collector(),
        datetime(2026, 10, 13, tzinfo=timezone.utc),
    )
    assert record["apis"][0]["access_control"] is expected


# --------------------------------------------------------------------------- #
# PR #148 review fixes
# --------------------------------------------------------------------------- #

import foundry_connections  # noqa: E402  (on sys.path once a fetcher is loaded)


@pytest.mark.parametrize(
    "api,global_elements,products,expected",
    [
        # An OAuth/OpenID server only configures the portal test console; it is not access control.
        (_api(oauth=True, policy=["base"]), [], [], False),
        (_api(oauth=True, policy=["validate-jwt", "base"]), [], [], True),
        # A global validate-jwt protects only when the API policy keeps <base />.
        (_api(policy=["base"]), ["validate-jwt"], [], True),
        (_api(policy=["cors"]), ["validate-jwt"], [], False),
        # An operation policy without <base /> drops the API's validate-jwt.
        (_api(policy=["validate-jwt", "base"], operations=[["base"], ["cors"]]), [], [], False),
        (_api(policy=["validate-jwt", "base"], operations=[["base"], ["base"]]), [], [], True),
        # An open product without <base /> drops the global policy.
        (_api(policy=["base"]), ["validate-jwt"], [_product(False, ["cors"])], False),
        (_api(policy=["base"]), ["validate-jwt"], [_product(False, ["base"])], True),
        # Every open product must protect the call.
        (_api(policy=["base"]), [], [_product(False, ["validate-jwt"]), _product(False, ["base"])], False),
        (_api(policy=["base"]), None, [], None),  # global policy unread and it decides
    ],
)
def test_api_access_control_scope_chain(api, global_elements, products, expected):
    assert apim.api_access_control(api, global_elements, products) is expected


def test_policy_elements_expand_fragments_and_mark_base():
    xml = "<policies><inbound><base /><include-fragment fragment-id='JwtCheck' /></inbound></policies>"
    assert apim.policy_elements(xml, {"jwtcheck": ["validate-jwt"]}) == ["validate-jwt", "base"]
    assert apim.policy_elements(xml, {}) is None  # included fragment unknown
    assert apim.policy_elements(xml, None) is None  # fragments could not be listed
    commented = "<policies><inbound><!-- <include-fragment fragment-id='x'/> --></inbound></policies>"
    assert apim.policy_elements(commented, None) == []


def test_missing_policy_runs_azure_default_and_inherits():
    class NotFound(Exception):
        status_code = 404
    def missing():
        raise NotFound("ResourceNotFound")
    import types
    original = apim.is_not_found
    apim.is_not_found = lambda exc: isinstance(exc, NotFound)
    try:
        assert apim.optional_policy(missing) == ["base"]
    finally:
        apim.is_not_found = original
    assert types  # keep import used


@pytest.mark.parametrize(
    "error,retried",
    [("(InvalidApiVersion) The api-version is invalid", True),
     ("(NoRegisteredProviderFound) No registered resource provider found for API version", True),
     ("(NoSuchApi) unknown", True),
     ("(AuthorizationFailed) The client does not have authorization", False)],
)
def test_federated_credential_api_version_fallback(error, retried):
    assert mi.api_version_rejected(Exception(error)) is retried


@pytest.mark.parametrize(
    "permission,app_id,privileged",
    [
        ("Mail.Read", mi.MICROSOFT_GRAPH_APP_ID, True),  # tenant-wide read of every mailbox
        ("Files.Read.All", mi.MICROSOFT_GRAPH_APP_ID, True),
        ("Sites.Read.All", mi.MICROSOFT_GRAPH_APP_ID, True),
        ("User.Read.All", mi.MICROSOFT_GRAPH_APP_ID, False),
        ("Directory.ReadWrite.All", mi.MICROSOFT_GRAPH_APP_ID, True),
        # The judgment shared with azure_entra_service_principals: privileged without "ReadWrite" in the name.
        ("User.ManageIdentities.All", mi.MICROSOFT_GRAPH_APP_ID, True),
        ("calendars.readwrite", mi.MICROSOFT_GRAPH_APP_ID, True),
        ("Orders.ReadWrite", "11111111-2222-3333-4444-555555555555", False),  # a custom API, not Graph
        ("Directory.ReadWrite.All", None, None),  # resource could not be read
        (None, mi.MICROSOFT_GRAPH_APP_ID, None),  # role id not resolved
    ],
)
def test_privileged_graph_permission_only_judges_graph(permission, app_id, privileged):
    assert mi.privileged_graph_permission(permission, app_id) is privileged


def test_unknown_graph_privilege_counts_as_unknown():
    assert mi.any_true([False, None]) is None and mi.any_true([None, True]) is True and mi.any_true([False]) is False


def test_search_audit_logs_use_operation_logs():
    setting = [{"workspace_id": "ws", "logs": [{"category": "OperationLogs", "enabled": True}]}]
    assert ai.audit_logs_exported(setting, ai.SEARCH_AUDIT_CATEGORIES) is True
    assert ai.audit_logs_exported(setting) is False  # an AI services account needs Audit


def test_marketplace_partner_destination_is_carried():
    import azure_common
    setting = NS(id="s", name="s", storage_account_id=None, workspace_id=None, event_hub_authorization_rule_id=None,
                 event_hub_name=None, marketplace_partner_id="/partner/datadog",
                 logs=[NS(category="Audit", category_group=None, enabled=True)])
    record = azure_common.diagnostic_setting_record(setting)
    assert record["marketplace_partner_id"] == "/partner/datadog"
    assert ai.audit_logs_exported([record]) is True  # a partner destination is a destination


def test_connection_target_never_keeps_credentials():
    assert foundry_connections.strip_query("mongodb://admin:pass@h:27017/db?x=1") == "mongodb://h:27017/db"
    assert "hunter2" not in foundry_connections.strip_query("Server=h;Password=hunter2;")


def test_most_specific_vnet_flow_log_wins():
    # A filtered subnet log replaces the unfiltered VNet log for that subnet, so it is not fully covered.
    vnet = _vnet("eastus", _subnet("a"), _subnet("b"))
    logs = {VNET.lower(): _log(), f"{VNET}/subnets/a".lower(): _log("dstport=443")}
    record = flow.vnet_record(vnet, logs, set(), {"eastus"})
    assert [s["coverage"] for s in record["subnets"]] == ["subnet_filtered", "vnet"]
    assert record["subnets"][0]["flow_log_sources"] == ["vnet", "subnet_filtered"]
    assert record["coverage"] == "partial"
    # An unfiltered subnet log under a filtered VNet log is full for that subnet.
    logs = {VNET.lower(): _log("x"), f"{VNET}/subnets/a".lower(): _log()}
    assert flow.vnet_record(_vnet("eastus", _subnet("a")), logs, set(), {"eastus"})["coverage"] == "full"


@pytest.mark.parametrize(
    "logs,uncertain,coverage",
    [({VNET.lower(): {"enabled_filtering_criteria": None}}, set(), "full"),
     ({VNET.lower(): {"enabled_filtering_criteria": "dstport=443"}}, set(), "partial"),  # only a filtered log
     ({}, {"eastus"}, "unknown"),  # its region's flow logs could not be listed
     ({}, set(), "none")],
)
def test_vnet_without_subnets(logs, uncertain, coverage):
    assert flow.vnet_record(_vnet("eastus"), logs, uncertain, {"eastus"})["coverage"] == coverage


def test_nic_flow_logs_count_as_vnet_flow_logs():
    nic = {"enabled": True, "target_type": "network_interface", "legacy_nsg_flow_log": False,
           "enabled_filtering_criteria": None, "target_attached": None, "traffic_analytics_enabled": False,
           "traffic_analytics_interval_minutes": None, "retained_indefinitely": False, "retention_days": 30}
    assert flow.summarize([], [nic], [])["vnet_flow_logs"] == 1


def _user_identity(name, attached, roles, fics):
    return mi.identity_record(
        {"principal_id": name, "name": name, "kind": "user_assigned", "resource_type": None,
         "attached_resources": attached, "federated_credentials": fics},
        {name: roles}, {name: []},
    )


def test_federated_only_identity_is_not_unattached():
    role = {"broad_role": False, "scope_level": "resource_group", "role_resolved": True,
            **{cap: False for cap in mi.CAPABILITIES}}
    fic = {"issuer_kind": "github_actions", "broad_subject": False, "nonstandard_audience": False}
    identities = [
        _user_identity("orphan", [], [role], []),
        _user_identity("gha", [], [role], [fic]),  # used only through GitHub Actions federation
        _user_identity("vm", [{"resource_id": "vm1"}], [role], []),
    ]
    summary = mi.summarize(identities, [], "read")
    assert summary["unattached_identities_with_roles"] == 1
    assert summary["federated_only_identities_with_roles"] == 1

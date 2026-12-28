"""gcp_access_context_manager_levels: device posture verdicts of access levels, and main() against a fake API."""

from __future__ import annotations

import json

from tests.gcp_fake import (
    ApiError,
    gcp_fake_fixture,  # noqa: F401
    load_fetcher,
    permission_denied,
    service_disabled,
    unknown_fields,
)

fetcher = load_fetcher("access_context_manager_levels")

ORG = "organizations/777"
POLICY = "accessPolicies/987"
SCOPED = "accessPolicies/555"


def level_name(short: str, policy: str = POLICY) -> str:
    return f"{policy}/accessLevels/{short}"


ANCESTRY = {"ancestor": [
    {"resourceId": {"type": "project", "id": "proj-a"}},
    {"resourceId": {"type": "folder", "id": "55"}},
    {"resourceId": {"type": "organization", "id": "777"}},
]}
ORG_POLICY = {"name": POLICY, "parent": ORG, "title": "Default policy", "etag": "abc"}
SCOPED_POLICY = {"name": SCOPED, "parent": ORG, "title": "Sandbox folder", "scopes": ["folders/55"]}

DEVICE_POLICY = {
    "requireScreenlock": True,
    "allowedEncryptionStatuses": ["ENCRYPTED"],
    "osConstraints": [
        {"osType": "DESKTOP_MAC", "minimumVersion": "14.0.0"},
        {"osType": "DESKTOP_CHROME_OS", "requireVerifiedChromeOs": True},
    ],
    "requireCorpOwned": True,
    "requireAdminApproval": True,
    "allowedDeviceManagementLevels": ["COMPLETE"],
}
CORP_DEVICE = {
    "name": level_name("corp_device"),
    "title": "Corporate device",
    "description": "Managed, encrypted laptop",
    "basic": {"conditions": [{"devicePolicy": DEVICE_POLICY}, {"regions": ["US", "CA"]}]},
}
OFFICE_IP = {
    "name": level_name("office_ip"),
    "title": "Office network",
    "basic": {"combiningFunction": "AND", "conditions": [{
        "ipSubnetworks": ["203.0.113.0/24"],
        "vpcNetworkSources": [{"vpcSubnetwork": {
            "network": "//compute.googleapis.com/projects/proj-a/global/networks/corp", "vpcIpSubnetworks": ["10.0.0.0/8"]}}],
    }]},
}
DEVICE_OR_IP = {
    "name": level_name("device_or_ip"),
    "title": "Device or office",
    "basic": {"combiningFunction": "OR", "conditions": [
        {"devicePolicy": {"requireScreenlock": True}}, {"ipSubnetworks": ["203.0.113.0/24"]}]},
}
EITHER_DEVICE = {
    "name": level_name("either_device"),
    "title": "Either device rule",
    "basic": {"combiningFunction": "OR", "conditions": [
        {"devicePolicy": {"requireScreenlock": True, "requireCorpOwned": True}},
        {"devicePolicy": {"requireScreenlock": True}}]},
}
NESTED = {
    "name": level_name("admins_on_corp_device"),
    "title": "Admins on a corporate device",
    "basic": {"conditions": [{"requiredAccessLevels": [level_name("corp_device")], "members": ["user:admin@example.com"]}]},
}
NEGATED = {
    "name": level_name("not_locked"),
    "title": "Negated",
    "basic": {"conditions": [{"devicePolicy": {"requireScreenlock": True}, "negate": True}]},
}
CUSTOM_DEVICE = {
    "name": level_name("custom_device"),
    "title": "Custom device check",
    "custom": {"expr": {
        "title": "encrypted and approved",
        "expression": "device.encryption_status == DeviceEncryptionStatus.ENCRYPTED && device.is_admin_approved_device"}},
}
CUSTOM_IP = {
    "name": level_name("custom_ip"),
    "title": "Custom network check",
    "custom": {"expr": {"expression": 'inIpRange(origin.ip, ["203.0.113.0/24"])'}},
}
SCOPED_LEVEL = {"name": level_name("sandbox", SCOPED), "title": "Sandbox", "basic": {"conditions": [{"regions": ["US"]}]}}
LEVELS = [CORP_DEVICE, OFFICE_IP, DEVICE_OR_IP, EITHER_DEVICE, NESTED, NEGATED, CUSTOM_DEVICE, CUSTOM_IP]

SESSION = {"sessionLength": "28800s", "sessionLengthEnabled": True, "sessionReauthMethod": "LOGIN", "maxInactivity": "900s"}
BINDING_ENFORCED = {
    "name": f"{ORG}/gcpUserAccessBindings/aaa",
    "groupKey": "01abcde",
    "accessLevels": [level_name("corp_device")],
    "sessionSettings": SESSION,
}
BINDING_DRY_RUN = {"name": f"{ORG}/gcpUserAccessBindings/bbb", "groupKey": "02fghij", "dryRunAccessLevels": [level_name("office_ip")]}
BINDING_SCOPED = {
    "name": f"{ORG}/gcpUserAccessBindings/ccc",
    "groupKey": "03klmno",
    "scopedAccessSettings": [{
        "scope": {"clientScope": {"restrictedClientApplication": {"clientId": "console-client-id", "name": "Cloud Console"}}},
        "activeSettings": {"accessLevels": [level_name("office_ip")], "sessionSettings": {"sessionLength": "0s", "sessionLengthEnabled": False}},
        "dryRunSettings": {"accessLevels": [level_name("corp_device")]},
    }],
}
PERIMETER = {
    "name": f"{POLICY}/servicePerimeters/prod",
    "title": "Production",
    "status": {
        "resources": ["projects/123456"],
        "restrictedServices": ["storage.googleapis.com"],
        "accessLevels": [level_name("office_ip")],
        "ingressPolicies": [{"ingressFrom": {"sources": [
            {"accessLevel": level_name("corp_device")}, {"accessLevel": "*"}, {"resource": "projects/999"}]}}],
    },
    "spec": {"accessLevels": [level_name("custom_device")]},
    "useExplicitDryRunSpec": True,
}

ROUTES = {
    "ancestry": (r"/v1/projects/proj-a:getAncestry", [ANCESTRY]),
    "policies": (r"/v1/accessPolicies\?", [{"accessPolicies": [SCOPED_POLICY, ORG_POLICY]}]),
    "levels": (rf"/v1/{POLICY}/accessLevels", [
        {"accessLevels": LEVELS[:5], "nextPageToken": "page2"}, {"accessLevels": LEVELS[5:]}]),
    "scoped_levels": (rf"/v1/{SCOPED}/accessLevels", [{"accessLevels": [SCOPED_LEVEL]}]),
    "perimeters": (rf"/v1/{POLICY}/servicePerimeters", [{"servicePerimeters": [PERIMETER]}]),
    "scoped_perimeters": (rf"/v1/{SCOPED}/servicePerimeters", [{}]),
    "bindings": (rf"/v1/{ORG}/gcpUserAccessBindings", [
        {"gcpUserAccessBindings": [BINDING_SCOPED, BINDING_ENFORCED, BINDING_DRY_RUN]}]),
}


def routed(fake, **overrides):
    """Install ROUTES on the fake, with any route replaced by name."""
    for name, (pattern, responses) in ROUTES.items():
        replaced = overrides.pop(name, responses)
        fake.on(pattern, *(replaced if isinstance(replaced, list) else [replaced]))
    assert not overrides, f"unknown routes: {sorted(overrides)}"
    return fake


def resolved(*levels):
    return {r["name"]: r for r in fetcher.resolve_device_requirements([fetcher.access_level_record(lv) for lv in levels])}


# --- pure transforms (no SDK) ---

def test_the_organization_is_read_from_the_ancestry():
    assert fetcher.organization_of(ANCESTRY) == ORG
    assert fetcher.organization_of({"ancestor": [{"resourceId": {"type": "project", "id": "proj-a"}}]}) is None
    assert fetcher.organization_of({}) is None


def test_a_policy_with_no_scopes_covers_the_organization():
    whole = fetcher.policy_record(ORG_POLICY)
    assert (whole["name"], whole["parent"], whole["scopes"], whole["organization_wide"]) == (POLICY, ORG, [], True)
    scoped = fetcher.policy_record(SCOPED_POLICY, access_levels_read=False)
    assert (scoped["scopes"], scoped["organization_wide"], scoped["access_levels_read"]) == (["folders/55"], False, False)


def test_a_device_policy_is_kept_whole_and_its_requirements_named():
    condition = fetcher.condition_record({"devicePolicy": DEVICE_POLICY})
    assert condition["device_policy"] == {
        "require_screen_lock": True,
        "allowed_encryption_statuses": ["ENCRYPTED"],
        "os_constraints": [
            {"os_type": "DESKTOP_CHROME_OS", "minimum_version": None, "require_verified_chrome_os": True},
            {"os_type": "DESKTOP_MAC", "minimum_version": "14.0.0", "require_verified_chrome_os": False},
        ],
        "require_corp_owned": True,
        "require_admin_approval": True,
        "allowed_device_management_levels": ["COMPLETE"],
    }
    assert condition["device_requirements"] == [
        "screen_lock", "encrypted_storage", "os_type", "minimum_os_version", "verified_chrome_os",
        "corp_owned", "admin_approval", "managed_device"]
    assert condition["negate"] is False and condition["ip_subnetworks"] == [] and condition["members"] == []


def test_lists_that_allow_everything_ask_nothing_of_the_device():
    def asked(device_policy):
        return fetcher.condition_record({"devicePolicy": device_policy})["device_requirements"]

    assert asked({}) == [] and fetcher.condition_record({"devicePolicy": {}})["device_policy"] is not None
    assert fetcher.condition_record({"regions": ["US"]})["device_policy"] is None
    assert asked({"allowedEncryptionStatuses": ["ENCRYPTED", "UNENCRYPTED"]}) == []
    assert asked({"allowedEncryptionStatuses": ["ENCRYPTED"]}) == ["encrypted_storage"]
    assert asked({"allowedDeviceManagementLevels": ["NONE", "BASIC", "COMPLETE"]}) == []
    assert asked({"allowedDeviceManagementLevels": ["BASIC", "COMPLETE"]}) == ["managed_device"]
    assert asked({"osConstraints": [{"osType": "IOS"}]}) == ["os_type"]
    assert asked({"requireScreenlock": False, "requireCorpOwned": False}) == []


def test_a_basic_level_keeps_every_condition():
    record = fetcher.access_level_record(OFFICE_IP)
    assert (record["name"], record["resource_name"], record["policy"]) == ("office_ip", level_name("office_ip"), POLICY)
    assert (record["level_type"], record["combining_function"], record["custom_expression"]) == ("basic", "AND", None)
    assert record["conditions"][0]["ip_subnetworks"] == ["203.0.113.0/24"]
    assert record["conditions"][0]["vpc_networks"] == ["//compute.googleapis.com/projects/proj-a/global/networks/corp"]
    corp = fetcher.access_level_record(CORP_DEVICE)
    assert corp["combining_function"] == "AND" and corp["description"] == "Managed, encrypted laptop"
    assert corp["conditions"][1]["regions"] == ["CA", "US"]
    nested = fetcher.access_level_record(NESTED)
    assert nested["conditions"][0]["required_access_levels"] == [level_name("corp_device")]
    assert nested["conditions"][0]["members"] == ["user:admin@example.com"]


def test_a_custom_level_keeps_its_expression_and_is_searched_for_device_attributes():
    device = fetcher.access_level_record(CUSTOM_DEVICE)
    assert (device["level_type"], device["combining_function"], device["conditions"]) == ("custom", None, [])
    assert device["custom_expression"].startswith("device.encryption_status") and device["custom_expression_reads_device"] is True
    network = fetcher.access_level_record(CUSTOM_IP)
    assert network["custom_expression_reads_device"] is False
    assert fetcher.access_level_record({"name": level_name("x"), "custom": {"expr": {"expression": "mydevice.x == 1"}}})["custom_expression_reads_device"] is False
    assert fetcher.access_level_record({"name": level_name("empty")})["level_type"] == "unknown"


def test_and_takes_any_conditions_requirement_and_or_only_what_every_condition_asks():
    levels = resolved(*LEVELS)
    assert levels["corp_device"]["constrains_device_posture"] is True
    assert levels["corp_device"]["device_requirements"] == [
        "screen_lock", "encrypted_storage", "os_type", "minimum_os_version", "verified_chrome_os",
        "corp_owned", "admin_approval", "managed_device"]
    assert (levels["office_ip"]["constrains_device_posture"], levels["office_ip"]["device_requirements"]) == (False, [])
    # The office range grants this level without any device check.
    assert levels["device_or_ip"]["constrains_device_posture"] is False
    assert levels["either_device"]["device_requirements"] == ["screen_lock"]
    assert levels["not_locked"]["constrains_device_posture"] is False


def test_a_required_level_passes_its_requirements_on():
    levels = resolved(*LEVELS)
    assert levels["admins_on_corp_device"]["device_requirements"] == levels["corp_device"]["device_requirements"]
    assert levels["custom_device"]["device_requirements"] == ["custom_expression"]
    assert levels["custom_ip"]["constrains_device_posture"] is False
    via_custom = {"name": level_name("via_custom"), "basic": {"conditions": [{"requiredAccessLevels": [level_name("custom_device")]}]}}
    assert resolved(CUSTOM_DEVICE, via_custom)["via_custom"]["device_requirements"] == ["custom_expression"]
    unknown = {"name": level_name("dangling"), "basic": {"conditions": [{"requiredAccessLevels": [level_name("gone")]}]}}
    assert resolved(unknown)["dangling"]["constrains_device_posture"] is False


def test_levels_that_require_each_other_do_not_loop():
    a = {"name": level_name("a"), "basic": {"conditions": [{"requiredAccessLevels": [level_name("b")]}]}}
    b = {"name": level_name("b"), "basic": {"conditions": [
        {"requiredAccessLevels": [level_name("a")], "devicePolicy": {"requireScreenlock": True}}]}}
    levels = resolved(a, b)
    assert levels["a"]["device_requirements"] == ["screen_lock"] and levels["b"]["device_requirements"] == ["screen_lock"]


def test_a_user_access_binding_names_the_levels_it_enforces_and_its_session():
    enforced = fetcher.user_access_binding_record(BINDING_ENFORCED)
    assert (enforced["name"], enforced["principal_type"], enforced["principal"]) == ("aaa", "group", "01abcde")
    assert enforced["access_levels"] == [level_name("corp_device")] and enforced["requires_access_level"] is True
    assert (enforced["session_length"], enforced["session_length_enabled"], enforced["session_length_enforced"]) == ("28800s", True, True)
    assert (enforced["session_reauth_method"], enforced["max_inactivity"], enforced["enforces_session_length"]) == ("LOGIN", "900s", True)
    dry = fetcher.user_access_binding_record(BINDING_DRY_RUN)
    assert (dry["requires_access_level"], dry["dry_run_only"], dry["enforced_access_levels"]) == (False, True, [])
    assert (dry["session_length"], dry["session_length_enforced"], dry["enforces_session_length"]) == (None, False, False)
    scoped = fetcher.user_access_binding_record(BINDING_SCOPED)
    assert scoped["access_levels"] == [] and scoped["enforced_access_levels"] == [level_name("office_ip")]
    assert (scoped["requires_access_level"], scoped["dry_run_only"], scoped["enforces_session_length"]) == (True, False, False)
    setting = scoped["scoped_access_settings"][0]
    assert (setting["application_client_id"], setting["application_name"], setting["project"]) == ("console-client-id", "Cloud Console", None)
    assert setting["dry_run_access_levels"] == [level_name("corp_device")] and setting["session_length_enforced"] is False


def test_a_binding_on_something_other_than_a_group_says_what_it_is_on():
    account = fetcher.user_access_binding_record({"name": f"{ORG}/gcpUserAccessBindings/s", "principal": {"serviceAccount": "sa@proj-a.iam.gserviceaccount.com"}})
    assert (account["principal_type"], account["principal"]) == ("service_account", "sa@proj-a.iam.gserviceaccount.com")
    federated = fetcher.user_access_binding_record({"principal": {"federatedPrincipal": "principalSet://iam.googleapis.com/x"}})
    assert federated["principal_type"] == "federated_principal"
    assert fetcher.user_access_binding_record({})["principal_type"] is None
    zero = fetcher.session_record({"sessionLength": "0s", "sessionLengthEnabled": True})
    assert zero["session_length_enforced"] is False


def test_a_perimeter_is_kept_to_its_name_and_the_levels_it_uses():
    record = fetcher.perimeter_record(PERIMETER)
    assert record == {
        "name": "prod",
        "resource_name": f"{POLICY}/servicePerimeters/prod",
        "policy": POLICY,
        "title": "Production",
        "perimeter_type": "PERIMETER_TYPE_REGULAR",
        "access_levels": [level_name("corp_device"), level_name("office_ip")],
        "dry_run_access_levels": [level_name("custom_device")],
    }
    assert "projects/123456" not in json.dumps(record)


def build(levels=LEVELS, bindings=(BINDING_ENFORCED, BINDING_DRY_RUN, BINDING_SCOPED), perimeters=(PERIMETER,)):
    perimeter_records = [fetcher.perimeter_record(p) for p in perimeters]
    level_records, binding_records = fetcher.link(
        fetcher.resolve_device_requirements([fetcher.access_level_record(lv) for lv in levels]),
        [fetcher.user_access_binding_record(b) for b in bindings], perimeter_records)
    return level_records, binding_records, perimeter_records


def test_levels_are_linked_to_the_bindings_and_perimeters_that_use_them():
    levels, bindings, _perimeters = build()
    by_level = {lv["name"]: lv for lv in levels}
    assert by_level["corp_device"]["required_by_user_access_bindings"] == ["aaa"]
    assert by_level["corp_device"]["used_by_service_perimeters"] == [f"{POLICY}/servicePerimeters/prod"]
    assert by_level["office_ip"]["required_by_user_access_bindings"] == ["ccc"]
    assert by_level["custom_device"]["required_by_user_access_bindings"] == [] and by_level["custom_device"]["used_by_service_perimeters"] == []
    by_binding = {b["name"]: b for b in bindings}
    assert by_binding["aaa"]["requires_device_posture_level"] is True
    assert by_binding["aaa"]["device_posture_access_levels"] == [level_name("corp_device")]
    assert by_binding["ccc"]["requires_device_posture_level"] is False and by_binding["bbb"]["requires_device_posture_level"] is False


def test_summary_counts_and_is_documented(assert_summary_documented):
    levels, bindings, perimeters = build()
    policies = [fetcher.policy_record(ORG_POLICY), fetcher.policy_record(SCOPED_POLICY)]
    summary = fetcher.summarize(policies=policies, levels=levels, bindings=bindings, perimeters=perimeters)
    assert summary == {
        "organization_resolved": True,
        "access_policies_readable": True,
        "access_levels_readable": True,
        "service_perimeters_readable": True,
        "user_access_bindings_readable": True,
        "total_access_policies": 2,
        "organization_wide_access_policies": 1,
        "scoped_access_policies": 1,
        "total_access_levels": 8,
        "basic_access_levels": 6,
        "custom_access_levels": 2,
        "access_levels_constraining_device_posture": 4,
        "organization_wide_access_levels_constraining_device_posture": 0,
        "device_posture_access_levels": [
            level_name("admins_on_corp_device"), level_name("corp_device"), level_name("custom_device"), level_name("either_device")],
        "access_levels_by_device_requirement": {
            "screen_lock": 3, "encrypted_storage": 2, "os_type": 2, "minimum_os_version": 2, "verified_chrome_os": 2,
            "corp_owned": 2, "admin_approval": 2, "managed_device": 2, "custom_expression": 1},
        "total_user_access_bindings": 3,
        "user_access_bindings_requiring_access_level": 2,
        "user_access_bindings_requiring_device_posture_level": 1,
        "user_access_bindings_with_access_level_not_read": 0,
        "user_access_bindings_dry_run_only": 1,
        "user_access_bindings_enforcing_session_length": 1,
        "access_levels_required_by_user_access_bindings": [level_name("corp_device"), level_name("office_ip")],
        "total_service_perimeters": 1,
        "access_levels_used_by_service_perimeters": [level_name("corp_device"), level_name("office_ip")],
    }
    assert_summary_documented("gcp/access_context_manager_levels", summary)
    unread = fetcher.summarize(
        policies=[fetcher.policy_record(ORG_POLICY, access_levels_read=False)], levels=[], bindings=[], perimeters=[],
        user_access_bindings_readable=False)
    assert (unread["access_policies_readable"], unread["access_levels_readable"], unread["service_perimeters_readable"]) == (True, False, True)
    nothing = fetcher.summarize(policies=[], levels=[], bindings=[], perimeters=[], organization_resolved=False, access_policies_readable=False)
    assert (nothing["access_levels_readable"], nothing["service_perimeters_readable"]) == (False, False)
    assert set(nothing["access_levels_by_device_requirement"].values()) == {0}


# --- main() through the discovery client (needs the gcp extra) ---

def test_fixtures_use_fields_the_apis_define(gcp_fake):
    assert unknown_fields("cloudresourcemanager", "v1", "GetAncestryResponse", ANCESTRY) == []
    for policy in (ORG_POLICY, SCOPED_POLICY):
        assert unknown_fields("accesscontextmanager", "v1", "AccessPolicy", policy) == []
    for level in [*LEVELS, SCOPED_LEVEL]:
        assert unknown_fields("accesscontextmanager", "v1", "AccessLevel", level) == []
    for binding in (BINDING_ENFORCED, BINDING_DRY_RUN, BINDING_SCOPED):
        assert unknown_fields("accesscontextmanager", "v1", "GcpUserAccessBinding", binding) == []
    assert unknown_fields("accesscontextmanager", "v1", "GcpUserAccessBinding", {"principal": {"serviceAccount": "a", "federatedPrincipal": "b", "serviceAccountProjectNumber": "1"}}) == []
    assert unknown_fields("accesscontextmanager", "v1", "ServicePerimeter", PERIMETER) == []
    assert unknown_fields("accesscontextmanager", "v1", "ListAccessPoliciesResponse", ROUTES["policies"][1][0]) == []
    assert unknown_fields("accesscontextmanager", "v1", "ListAccessLevelsResponse", ROUTES["levels"][1][0]) == []
    assert unknown_fields("accesscontextmanager", "v1", "ListServicePerimetersResponse", ROUTES["perimeters"][1][0]) == []
    assert unknown_fields("accesscontextmanager", "v1", "ListGcpUserAccessBindingsResponse", ROUTES["bindings"][1][0]) == []


def test_main_reads_every_policy_level_and_binding(gcp_fake, monkeypatch, tmp_path):
    routed(gcp_fake)
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path, environment="prod")
    assert (code, status) == (0, None)
    results, summary, metadata = evidence["results"], evidence["summary"], evidence["metadata"]
    assert results["organization"] == ORG
    assert [(p["name"], p["organization_wide"], p["access_levels_read"]) for p in results["access_policies"]] == [
        (SCOPED, False, True), (POLICY, True, True)]
    assert [lv["resource_name"] for lv in results["access_levels"]] == sorted(
        [lv["name"] for lv in LEVELS] + [SCOPED_LEVEL["name"]])
    corp = next(lv for lv in results["access_levels"] if lv["name"] == "corp_device")
    assert corp["constrains_device_posture"] is True and corp["required_by_user_access_bindings"] == ["aaa"]
    assert {lv["name"]: lv["organization_wide_policy"] for lv in results["access_levels"]}["sandbox"] is False
    assert corp["organization_wide_policy"] is True
    assert [b["name"] for b in results["user_access_bindings"]] == ["aaa", "bbb", "ccc"]
    assert [p["name"] for p in results["service_perimeters"]] == ["prod"]
    assert (summary["total_access_levels"], summary["access_levels_constraining_device_posture"]) == (9, 4)
    assert summary["organization_wide_access_levels_constraining_device_posture"] == 4
    assert summary["user_access_bindings_requiring_device_posture_level"] == 1
    assert all(summary[k] for k in ("organization_resolved", "access_policies_readable", "access_levels_readable",
                                    "service_perimeters_readable", "user_access_bindings_readable"))
    assert (metadata["project"], metadata["environment"]) == ("proj-a", "prod")
    assert metadata["partial_failure"] is False and metadata["api_failures"] == [] and "skipped_calls" not in metadata
    levels_calls = [c for c in gcp_fake.calls if f"{POLICY}/accessLevels" in c]
    assert len(levels_calls) == 2 and "pageToken=page2" in levels_calls[1]
    assert any("accessPolicies?" in c and "parent=organizations%2F777" in c for c in gcp_fake.calls)
    assert (tmp_path / "evidence" / "gcp_access_context_manager_levels_proj-a.json").exists()
    gcp_fake.assert_clean()


def test_an_api_that_was_never_enabled_is_evidence_not_a_failure(gcp_fake, monkeypatch, tmp_path):
    disabled = service_disabled("accesscontextmanager.googleapis.com")
    routed(gcp_fake, policies=disabled, bindings=disabled)
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    summary = evidence["summary"]
    assert summary["organization_resolved"] is True
    assert [summary[k] for k in ("access_policies_readable", "access_levels_readable", "service_perimeters_readable",
                                 "user_access_bindings_readable")] == [False] * 4
    assert summary["total_access_levels"] == 0 and evidence["metadata"]["partial_failure"] is False
    assert [s["operation"] for s in evidence["metadata"]["skipped_calls"]] == [
        "accesscontextmanager.accessPolicies.list", "accesscontextmanager.organizations.gcpUserAccessBindings.list"]


def test_reads_denied_on_the_organization_are_skipped_and_said_to_be_unread(gcp_fake, monkeypatch, tmp_path):
    routed(gcp_fake, policies=permission_denied("accesscontextmanager.policies.list", ORG))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    summary = evidence["summary"]
    assert (summary["access_policies_readable"], summary["access_levels_readable"]) == (False, False)
    # The bindings need a permission of their own, so they are still read.
    assert (summary["user_access_bindings_readable"], summary["total_user_access_bindings"]) == (True, 3)
    assert summary["user_access_bindings_requiring_device_posture_level"] == 0
    assert [s["operation"] for s in evidence["metadata"]["skipped_calls"]] == ["accesscontextmanager.accessPolicies.list"]
    assert evidence["results"]["access_levels"] == []


def test_a_project_under_no_organization_reads_nothing(gcp_fake, monkeypatch, tmp_path):
    routed(gcp_fake, ancestry={"ancestor": [{"resourceId": {"type": "project", "id": "proj-a"}}]})
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 0
    assert evidence["results"]["organization"] is None and evidence["summary"]["organization_resolved"] is False
    assert evidence["summary"]["access_policies_readable"] is False
    assert len(gcp_fake.calls) == 1


def test_a_denied_ancestry_fails_the_run_and_says_why(gcp_fake, monkeypatch, tmp_path):
    routed(gcp_fake, ancestry=permission_denied("resourcemanager.projects.get"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert status["code"] == "not_authorized" and "cloudresourcemanager.projects.getAncestry" in status["error"]
    assert evidence["metadata"]["partial_failure"] is True
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["cloudresourcemanager.projects.getAncestry"]
    assert evidence["summary"]["organization_resolved"] is False and evidence["summary"]["access_policies_readable"] is False


def test_a_level_page_that_fails_part_way_keeps_no_partial_list(gcp_fake, monkeypatch, tmp_path):
    routed(gcp_fake, levels=[{"accessLevels": LEVELS[:5], "nextPageToken": "page2"}, ApiError(500, "Internal error", grpc_status="INTERNAL")])
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status is not None
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == [
        f"accesscontextmanager.accessPolicies.accessLevels.list ({POLICY})"]
    assert [lv["resource_name"] for lv in evidence["results"]["access_levels"]] == [SCOPED_LEVEL["name"]]
    flags = {p["name"]: p["access_levels_read"] for p in evidence["results"]["access_policies"]}
    assert flags == {POLICY: False, SCOPED: True}
    assert evidence["summary"]["access_levels_readable"] is False and evidence["summary"]["service_perimeters_readable"] is True
    assert evidence["summary"]["user_access_bindings_requiring_device_posture_level"] == 0


def test_levels_denied_on_one_policy_are_flagged_on_that_policy(gcp_fake, monkeypatch, tmp_path):
    routed(gcp_fake, scoped_levels=permission_denied("accesscontextmanager.accessLevels.list", SCOPED))
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 0
    flags = {p["name"]: p["access_levels_read"] for p in evidence["results"]["access_policies"]}
    assert flags == {POLICY: True, SCOPED: False}
    assert evidence["summary"]["access_levels_readable"] is False and evidence["summary"]["total_access_levels"] == 8


def test_only_a_403_or_a_disabled_api_is_tolerated_above_the_project(gcp_fake):
    import httplib2
    from googleapiclient.errors import HttpError

    def error(status, text):
        return HttpError(httplib2.Response({"status": str(status)}), json.dumps({"error": {"message": text}}).encode())

    assert fetcher.above_project(error(403, "The caller does not have permission")) is True
    assert fetcher.above_project(error(500, "backend error for organizations/403403")) is False
    assert fetcher.above_project(error(404, "not found")) is False
    assert fetcher.above_project(RuntimeError("403 Forbidden")) is True


# --- review r5: states that made the evidence read better, or the run look healthier, than it is ---

def scope_refused():
    return ApiError(403, "Request had insufficient authentication scopes.",
                    reason="ACCESS_TOKEN_SCOPE_INSUFFICIENT", grpc_status="PERMISSION_DENIED")


def test_a_token_whose_scope_is_refused_is_a_failure_not_a_denied_organization(gcp_fake, monkeypatch, tmp_path):
    # GCP_AUTH_SCOPES=cloud-platform.read-only gives a token Access Context Manager refuses with a 403. That is the
    # operator's setting to fix, not the organization declining to be read.
    routed(gcp_fake, policies=scope_refused(), bindings=scope_refused())
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized"
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == [
        "accesscontextmanager.accessPolicies.list", "accesscontextmanager.organizations.gcpUserAccessBindings.list"]
    assert "skipped_calls" not in evidence["metadata"]


def test_only_an_iam_denial_is_tolerated_above_the_project(gcp_fake):
    import httplib2
    from googleapiclient.errors import HttpError

    def error(text, reason):
        body = {"error": {"code": 403, "message": text, "status": "PERMISSION_DENIED", "details": [
            {"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": reason, "domain": "googleapis.com"}]}}
        return HttpError(httplib2.Response({"status": "403"}), json.dumps(body).encode())

    assert fetcher.above_project(error("Permission 'accesscontextmanager.policies.list' denied", "IAM_PERMISSION_DENIED")) is True
    assert fetcher.above_project(error("Request had insufficient authentication scopes.", "ACCESS_TOKEN_SCOPE_INSUFFICIENT")) is False
    assert fetcher.above_project(error("Caller does not have required permission to use project tools-1.", "USER_PROJECT_DENIED")) is False
    assert fetcher.above_project(error("This API method requires billing to be enabled.", "BILLING_DISABLED")) is False
    assert fetcher.above_project(error("Request is prohibited by organization's policy.", "SECURITY_POLICY_VIOLATED")) is False
    assert fetcher.above_project(error("Quota exceeded for quota metric 'Read requests'", "RATE_LIMIT_EXCEEDED")) is False


def test_a_resource_manager_api_that_is_off_is_a_failure(gcp_fake, monkeypatch, tmp_path):
    # Every project has an ancestry. An API that is off cannot say "no organization", and nothing else is read.
    routed(gcp_fake, ancestry=service_disabled("cloudresourcemanager.googleapis.com"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status is not None
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["cloudresourcemanager.projects.getAncestry"]
    assert evidence["summary"]["organization_resolved"] is False and "skipped_calls" not in evidence["metadata"]


def test_a_list_that_admits_devices_without_encryption_does_not_require_encrypted_storage():
    def asked(statuses):
        return fetcher.condition_record({"devicePolicy": {"allowedEncryptionStatuses": statuses}})["device_requirements"]

    assert asked(["ENCRYPTED"]) == ["encrypted_storage"]
    # A device that cannot encrypt, or whose state is unknown, is admitted: its storage is not encrypted.
    assert asked(["ENCRYPTED", "ENCRYPTION_UNSUPPORTED"]) == []
    assert asked(["ENCRYPTED", "ENCRYPTION_UNSPECIFIED"]) == []
    assert asked(["ENCRYPTION_UNSUPPORTED"]) == []


def test_a_binding_whose_level_was_not_read_has_no_device_verdict():
    levels, bindings, _perimeters = build(levels=[OFFICE_IP])
    by_binding = {b["name"]: b for b in bindings}
    # aaa enforces corp_device, which is not among the levels read: unknown, not "no device posture".
    assert by_binding["aaa"]["requires_device_posture_level"] is None
    assert by_binding["aaa"]["access_levels_not_read"] == [level_name("corp_device")]
    assert by_binding["ccc"]["requires_device_posture_level"] is False and by_binding["ccc"]["access_levels_not_read"] == []
    assert by_binding["bbb"]["requires_device_posture_level"] is False
    summary = fetcher.summarize(policies=[], levels=levels, bindings=bindings, perimeters=[])
    assert summary["user_access_bindings_requiring_device_posture_level"] == 0
    assert summary["user_access_bindings_with_access_level_not_read"] == 1


def test_unread_levels_leave_the_bindings_verdict_unknown_in_main(gcp_fake, monkeypatch, tmp_path):
    routed(gcp_fake, policies=permission_denied("accesscontextmanager.policies.list", ORG))
    _code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    verdicts = {b["name"]: b["requires_device_posture_level"] for b in evidence["results"]["user_access_bindings"]}
    assert verdicts == {"aaa": None, "bbb": False, "ccc": None}
    assert evidence["summary"]["user_access_bindings_with_access_level_not_read"] == 2


def test_device_levels_of_scoped_policies_are_told_from_the_organization_wide_ones(gcp_fake, monkeypatch, tmp_path):
    scoped_device = {"name": level_name("sandbox_device", SCOPED), "title": "Sandbox device",
                     "basic": {"conditions": [{"devicePolicy": {"requireScreenlock": True}}]}}
    routed(gcp_fake, scoped_levels={"accessLevels": [SCOPED_LEVEL, scoped_device]},
           levels={"accessLevels": [OFFICE_IP]})
    _code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    summary = evidence["summary"]
    # The only device level sits in a policy scoped to folders/55; IAP conditions cannot name it.
    assert summary["access_levels_constraining_device_posture"] == 1
    assert summary["organization_wide_access_levels_constraining_device_posture"] == 0

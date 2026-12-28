"""gcp_org_policy_constraints: effective-policy verdicts, and main() against a fake Organization Policy API."""

from __future__ import annotations

import pytest

from tests.gcp_fake import (
    ApiError,
    gcp_fake_fixture,  # noqa: F401
    load_fetcher,
    not_found,
    permission_denied,
    service_disabled,
    unknown_fields,
)

fetcher = load_fetcher("org_policy_constraints")

NUMBER = "projects/123456789012"
LOCATIONS = "constraints/gcp.resourceLocations"
PAP = "constraints/storage.publicAccessPrevention"
OS_LOGIN = "constraints/compute.requireOsLogin"
MANAGED_OS_LOGIN = "constraints/compute.managed.requireOsLogin"
EXTERNAL_IP = "constraints/compute.vmExternalIpAccess"
KEY_CREATION = "constraints/iam.disableServiceAccountKeyCreation"
CUSTOM = "constraints/custom.requireLabels"


def offered(constraint: str, kind: str = "boolean", **more) -> dict:
    """A Constraint resource as projects.constraints.list returns it."""
    body = {"name": f"{NUMBER}/{constraint}", "displayName": constraint.split(".")[-1], "constraintDefault": "ALLOW"}
    body["listConstraint" if kind == "list" else "booleanConstraint"] = (
        {"supportsIn": True, "supportsUnder": False} if kind == "list" else {})
    return {**body, **more}


def policy(constraint: str, *rules: dict, **spec) -> dict:
    return {"name": f"{NUMBER}/policies/{constraint.split('/', 1)[1]}", "spec": {"rules": list(rules), **spec}}


CONSTRAINTS_PAGE_1 = [
    offered(LOCATIONS, "list"),
    offered(PAP),
    offered(OS_LOGIN, equivalentConstraint=MANAGED_OS_LOGIN),
]
CONSTRAINTS_PAGE_2 = [
    offered(MANAGED_OS_LOGIN, equivalentConstraint=OS_LOGIN, booleanConstraint={"customConstraintDefinition": {
        "actionType": "DENY", "methodTypes": ["CREATE", "UPDATE"], "resourceTypes": ["compute.googleapis.com/Instance"],
        "condition": "resource.metadata.enableOslogin == false"}}),
    offered(EXTERNAL_IP, "list", constraintDefault="ALLOW"),
    offered(KEY_CREATION),
]
EFFECTIVE = {
    LOCATIONS: policy(LOCATIONS, {"values": {"allowedValues": ["in:us-locations", "in:us-east4-locations"]}}),
    PAP: policy(PAP, {"enforce": True}),
    OS_LOGIN: policy(OS_LOGIN, {"enforce": False}),
    MANAGED_OS_LOGIN: policy(MANAGED_OS_LOGIN, {"enforce": True, "parameters": {"mode": "strict"}}),
    EXTERNAL_IP: policy(EXTERNAL_IP, {"allowAll": True}),
    KEY_CREATION: policy(KEY_CREATION, {"enforce": False}),
    CUSTOM: policy(CUSTOM, {"enforce": True}),
}
PROJECT_POLICIES = [
    {"name": f"{NUMBER}/policies/storage.publicAccessPrevention", "etag": "CKq=",
     "spec": {"etag": "CKq=", "updateTime": "2026-11-02T10:00:00.123Z", "rules": [{"enforce": True}]}},
    {"name": f"{NUMBER}/policies/compute.vmExternalIpAccess",
     "spec": {"inheritFromParent": True, "updateTime": "2026-10-01T00:00:00Z", "rules": [
         {"denyAll": True},
         {"allowAll": True, "condition": {"expression": "resource.matchTag('123/env', 'edge')", "title": "edge only"}},
     ]}},
    {"name": f"{NUMBER}/policies/custom.requireLabels", "dryRunSpec": {"rules": [{"enforce": True}]}},
]


def route_api(fake, *, effective=None):
    """Every route a full run needs: two pages of constraints, the project's policies, one effective policy each."""
    fake.on(r"/v2/projects/proj-a/constraints",
            {"constraints": CONSTRAINTS_PAGE_1, "nextPageToken": "page2"}, {"constraints": CONSTRAINTS_PAGE_2})
    fake.on(r"/v2/projects/proj-a/policies\?", {"policies": PROJECT_POLICIES})
    for constraint, body in {**EFFECTIVE, **(effective or {})}.items():
        fake.on(rf"/policies/{constraint.split('/', 1)[1]}:getEffectivePolicy".replace(".", r"\."), body)
    return fake


def effective_by_id(evidence) -> dict:
    return {r["constraint"]: r for r in evidence["results"]["effective_policies"]}


# --- pure transforms (no SDK) ---

def test_a_constraint_id_is_read_from_an_id_or_a_resource_name():
    assert fetcher.constraint_id("gcp.resourceLocations") == LOCATIONS
    assert fetcher.constraint_id(LOCATIONS) == LOCATIONS
    assert fetcher.constraint_id(f"{NUMBER}/policies/gcp.resourceLocations") == LOCATIONS
    assert fetcher.constraint_id(f"{NUMBER}/constraints/gcp.resourceLocations") == LOCATIONS
    assert fetcher.constraint_id(None) is None and fetcher.constraint_id("") is None


def test_extra_constraints_are_split_normalized_and_kept_once():
    assert fetcher.extra_constraints(" gcp.restrictServiceUsage, constraints/custom.requireLabels  gcp.restrictServiceUsage") == [
        "constraints/gcp.restrictServiceUsage", CUSTOM]
    assert fetcher.extra_constraints(None) == [] and fetcher.extra_constraints(" , ") == []


def test_the_built_in_watch_list_holds_the_two_constraints_the_capabilities_need():
    assert "gcp.resourceLocations" in fetcher.WATCHED_CONSTRAINTS
    assert "storage.publicAccessPrevention" in fetcher.WATCHED_CONSTRAINTS
    assert len(set(fetcher.WATCHED_CONSTRAINTS)) == len(fetcher.WATCHED_CONSTRAINTS)


def test_a_constraint_record_tells_list_from_boolean_and_managed_from_legacy():
    assert fetcher.constraint_record(CONSTRAINTS_PAGE_1[0]) == {
        "constraint": LOCATIONS, "display_name": "resourceLocations", "constraint_type": "list", "managed": False,
        "constraint_default": "ALLOW", "equivalent_constraint": None}
    legacy = fetcher.constraint_record(CONSTRAINTS_PAGE_1[2])
    assert (legacy["constraint_type"], legacy["managed"], legacy["equivalent_constraint"]) == (
        "boolean", False, MANAGED_OS_LOGIN)
    managed = fetcher.constraint_record(CONSTRAINTS_PAGE_2[0])
    assert (managed["constraint_type"], managed["managed"], managed["equivalent_constraint"]) == (
        "boolean", True, OS_LOGIN)
    assert fetcher.constraint_record({"name": f"{NUMBER}/constraints/x.y"})["constraint_type"] is None


def rules(*raw):
    return [fetcher.rule_record(r) for r in raw]


def test_a_list_policy_with_allowed_values_is_restricted_to_them():
    found = fetcher.verdict(rules({"values": {"allowedValues": ["in:us-locations"]}},
                                  {"values": {"allowedValues": ["in:eu-locations"], "deniedValues": ["europe-west9"]}}),
                            "list")
    assert found == {"enforced": None, "restricted": True, "allow_all": False, "deny_all": False,
                     "allowed_values": ["in:eu-locations", "in:us-locations"], "denied_values": ["europe-west9"]}


def test_a_list_policy_that_allows_all_or_only_denies_is_not_restricted():
    assert fetcher.verdict(rules({"allowAll": True}), "list")["restricted"] is False
    only_denies = fetcher.verdict(rules({"values": {"deniedValues": ["asia-east1"]}}), "list")
    assert only_denies["restricted"] is False and only_denies["denied_values"] == ["asia-east1"]
    assert fetcher.verdict(rules({"denyAll": True}), "list")["restricted"] is True


def test_a_list_policy_with_no_rule_or_contradicting_rules_has_no_verdict():
    assert fetcher.verdict([], "list")["restricted"] is None
    assert fetcher.verdict(rules({"allowAll": True}, {"values": {"allowedValues": ["us"]}}), "list")["restricted"] is None
    assert fetcher.verdict(rules({"allowAll": True}, {"denyAll": True}), "list")["restricted"] is None


def test_a_boolean_policy_is_enforced_only_when_a_rule_says_so():
    assert fetcher.verdict(rules({"enforce": True}), "boolean")["enforced"] is True
    assert fetcher.verdict(rules({"enforce": False}), "boolean")["enforced"] is False
    # false is a default the API may leave out: no rule that enforces is still "not enforced".
    assert fetcher.verdict(rules({}), "boolean")["enforced"] is False
    assert fetcher.verdict([], "boolean")["enforced"] is False
    assert fetcher.verdict(rules({"enforce": True}, {"enforce": False}), "boolean")["enforced"] is None
    boolean = fetcher.verdict(rules({"enforce": True}), "boolean")
    assert (boolean["restricted"], boolean["allow_all"], boolean["allowed_values"]) == (None, None, [])


def test_an_unknown_constraint_type_is_read_from_the_shape_of_the_rules():
    assert fetcher.verdict(rules({"enforce": True}), None)["enforced"] is True
    assert fetcher.verdict(rules({"values": {"allowedValues": ["a"]}}), None)["restricted"] is True
    assert fetcher.verdict(rules({}), None) == {"enforced": None, "restricted": None, "allow_all": None,
                                               "deny_all": None, "allowed_values": [], "denied_values": []}


def test_an_effective_policy_that_was_not_read_has_no_verdict():
    record = fetcher.effective_record(PAP, "default", fetcher.constraint_record(offered(PAP)), None,
                                      status="failed", in_constraint_list=True, set_on_project=False)
    assert record["effective_readable"] is False and record["enforced"] is None and record["rules"] == []
    assert (record["constraint_type"], record["constraint_default"]) == ("boolean", "ALLOW")
    unknown = fetcher.effective_record(PAP, "default", None, None, status="not_read", in_constraint_list=None,
                                       set_on_project=None)
    assert (unknown["in_constraint_list"], unknown["constraint_type"], unknown["enforced"]) == (None, None, None)
    assert unknown["effective_status"] == "not_read"


def test_every_effective_record_has_the_same_keys():
    read = fetcher.effective_record(PAP, "default", fetcher.constraint_record(offered(PAP)), EFFECTIVE[PAP],
                                    status="read", in_constraint_list=True, set_on_project=True)
    unread = fetcher.effective_record(PAP, "default", None, None, status="not_offered", in_constraint_list=False,
                                      set_on_project=None)
    assert set(read) == set(unread)
    assert read["enforced"] is True and read["rules"][0]["enforce"] is True
    assert (read["effective_status"], read["effective_readable"]) == ("read", True)


def test_a_project_policy_keeps_its_conditions_and_tells_dry_run_from_in_force():
    conditional = fetcher.project_policy_record(PROJECT_POLICIES[1])
    assert conditional["constraint"] == EXTERNAL_IP and conditional["inherit_from_parent"] is True
    assert (conditional["rule_count"], conditional["conditional_rule_count"]) == (2, 1)
    assert [r["condition"] for r in conditional["rules"]] == [None, "resource.matchTag('123/env', 'edge')"]
    assert conditional["has_spec"] is True and conditional["has_dry_run_spec"] is False
    dry_run = fetcher.project_policy_record(PROJECT_POLICIES[2])
    assert (dry_run["has_spec"], dry_run["has_dry_run_spec"], dry_run["custom_constraint"]) == (False, True, True)
    assert dry_run["rules"] == [] and dry_run["dry_run_rules"][0]["enforce"] is True
    reset = fetcher.project_policy_record({"name": f"{NUMBER}/policies/a.b", "spec": {"reset": True}})
    assert reset["reset"] is True and reset["rule_count"] == 0 and reset["update_time"] is None


def test_the_watch_list_adds_extras_and_each_paired_constraint():
    catalog = {c["constraint"]: c for c in map(fetcher.constraint_record, CONSTRAINTS_PAGE_1 + CONSTRAINTS_PAGE_2)}
    watched = dict(fetcher.watch_list(catalog, [CUSTOM, PAP]))
    assert watched[PAP] == "default" and watched[CUSTOM] == "extra" and watched[MANAGED_OS_LOGIN] == "equivalent"
    assert len(watched) == len(fetcher.WATCHED_CONSTRAINTS) + 2
    assert list(watched) == sorted(watched)
    assert MANAGED_OS_LOGIN not in dict(fetcher.watch_list({}, []))


def _records(effective: dict, catalog_source=CONSTRAINTS_PAGE_1 + CONSTRAINTS_PAGE_2):
    """Effective records as a run builds them: a body is a read, None is not offered, an ApiError is a failed read."""
    catalog = {c["constraint"]: c for c in map(fetcher.constraint_record, catalog_source)}
    records = []
    for constraint, body in effective.items():
        status = "read" if isinstance(body, dict) else "not_offered" if body is None else "failed"
        records.append(fetcher.effective_record(
            constraint, "default", catalog.get(constraint), body if isinstance(body, dict) else None, status=status,
            in_constraint_list=constraint in catalog, set_on_project=False))
    return records


def test_summary_answers_the_two_capability_questions_and_is_documented(assert_summary_documented):
    policies = [fetcher.project_policy_record(p) for p in PROJECT_POLICIES]
    summary = fetcher.summarize(_records({**EFFECTIVE, "constraints/sql.restrictPublicIp": None}), policies)
    assert summary == {
        "org_policy_api_readable": True,
        "watched_constraints": 8,
        "watched_constraints_read": 7,
        "watched_constraints_not_available": ["constraints/sql.restrictPublicIp"],
        "watched_constraints_unreadable": [],
        "resource_locations_restricted": True,
        "resource_locations_allowed_values": ["in:us-east4-locations", "in:us-locations"],
        "resource_locations_denied_values": [],
        "storage_public_access_prevention_enforced": True,
        "enforced_constraints": [MANAGED_OS_LOGIN, CUSTOM, PAP],
        "unenforced_constraints": [OS_LOGIN, KEY_CREATION],
        "restricted_list_constraints": [LOCATIONS],
        "unrestricted_list_constraints": [EXTERNAL_IP],
        "watched_constraints_with_conditional_rules": [],
        "project_policies_readable": True,
        "total_project_policies": 3,
        "project_policy_constraints": [EXTERNAL_IP, CUSTOM, PAP],
        "project_policies_dry_run_only": 1,
        "project_policies_with_conditions": 1,
        "project_policies_on_custom_constraints": 1,
    }
    assert_summary_documented("gcp/org_policy_constraints", summary)


def test_summary_says_unknown_not_unrestricted_when_nothing_was_read():
    summary = fetcher.summarize(fetcher.unread([])["effective"], [], api_readable=False, project_policies_readable=False)
    assert summary["org_policy_api_readable"] is False and summary["watched_constraints_read"] == 0
    assert summary["watched_constraints"] == len(fetcher.WATCHED_CONSTRAINTS)
    for field in ("resource_locations_restricted", "resource_locations_allowed_values",
                  "resource_locations_denied_values", "storage_public_access_prevention_enforced",
                  "total_project_policies", "project_policy_constraints", "project_policies_dry_run_only"):
        assert summary[field] is None, field
    assert summary["enforced_constraints"] == summary["unenforced_constraints"] == []


def test_a_constraint_with_no_policy_reads_as_not_restricted_and_not_enforced():
    summary = fetcher.summarize(_records({LOCATIONS: policy(LOCATIONS, {"allowAll": True}),
                                          PAP: policy(PAP, {"enforce": False})}), [])
    assert summary["resource_locations_restricted"] is False
    assert summary["resource_locations_allowed_values"] == []
    assert summary["storage_public_access_prevention_enforced"] is False


def test_an_enforced_paired_constraint_counts_for_the_headline():
    legacy = offered(PAP, equivalentConstraint="constraints/storage.managed.publicAccessPrevention")
    managed = offered("constraints/storage.managed.publicAccessPrevention",
                      booleanConstraint={"customConstraintDefinition": {"actionType": "DENY"}})
    bodies = {PAP: policy(PAP, {"enforce": False}),
              "constraints/storage.managed.publicAccessPrevention": policy(PAP, {"enforce": True})}
    assert fetcher.summarize(_records(bodies, [legacy, managed]), [])["storage_public_access_prevention_enforced"] is True
    bodies["constraints/storage.managed.publicAccessPrevention"] = permission_denied()  # offered, but its read failed
    assert fetcher.summarize(_records(bodies, [legacy, managed]), [])["storage_public_access_prevention_enforced"] is None


# --- main() through the discovery client (needs the gcp extra) ---

def test_fixtures_use_fields_the_api_defines(gcp_fake):
    for constraint in CONSTRAINTS_PAGE_1 + CONSTRAINTS_PAGE_2:
        assert unknown_fields("orgpolicy", "v2", "GoogleCloudOrgpolicyV2Constraint", constraint) == []
    for body in list(EFFECTIVE.values()) + PROJECT_POLICIES:
        assert unknown_fields("orgpolicy", "v2", "GoogleCloudOrgpolicyV2Policy", body) == []
    assert unknown_fields("orgpolicy", "v2", "GoogleCloudOrgpolicyV2ListConstraintsResponse",
                          {"constraints": CONSTRAINTS_PAGE_1, "nextPageToken": "page2"}) == []
    assert unknown_fields("orgpolicy", "v2", "GoogleCloudOrgpolicyV2ListPoliciesResponse",
                          {"policies": PROJECT_POLICIES}) == []


def test_main_reads_the_effective_policy_of_each_offered_constraint(gcp_fake, monkeypatch, tmp_path):
    route_api(gcp_fake)
    monkeypatch.setenv("GCP_ORG_POLICY_EXTRA_CONSTRAINTS", "custom.requireLabels")
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path, environment="prod")
    assert (code, status) == (0, None)

    constraints_calls = [c for c in gcp_fake.calls if "/constraints" in c]
    assert len(constraints_calls) == 2 and "pageToken=page2" in constraints_calls[1]
    asked = sorted(c.split("/policies/")[1].split(":")[0] for c in gcp_fake.calls if ":getEffectivePolicy" in c)
    assert asked == sorted(c.split("/", 1)[1] for c in EFFECTIVE), "a built-in constraint the project lacks is not asked for"
    assert all("/v2/projects/proj-a/" in c for c in gcp_fake.calls)

    records = evidence["results"]["effective_policies"]
    assert [r["constraint"] for r in records] == sorted(r["constraint"] for r in records)
    assert len(records) == len(fetcher.WATCHED_CONSTRAINTS) + 2  # one extra and one paired constraint
    by_id = effective_by_id(evidence)
    locations = by_id[LOCATIONS]
    assert (locations["constraint_type"], locations["restricted"], locations["set_on_project"]) == ("list", True, False)
    assert locations["allowed_values"] == ["in:us-east4-locations", "in:us-locations"]
    assert (by_id[PAP]["enforced"], by_id[PAP]["set_on_project"], by_id[PAP]["watch_reason"]) == (True, True, "default")
    assert (by_id[MANAGED_OS_LOGIN]["watch_reason"], by_id[MANAGED_OS_LOGIN]["managed"]) == ("equivalent", True)
    assert by_id[MANAGED_OS_LOGIN]["rules"][0]["parameters"] == {"mode": "strict"}
    # A dry-run-only policy on the project is not a policy in force there.
    assert (by_id[CUSTOM]["watch_reason"], by_id[CUSTOM]["set_on_project"]) == ("extra", False)
    # The constraint list holds no custom constraint; an extra one is read all the same, its type from its rules.
    assert (by_id[CUSTOM]["in_constraint_list"], by_id[CUSTOM]["effective_status"], by_id[CUSTOM]["enforced"]) == (
        False, "read", True)
    withdrawn = by_id["constraints/sql.restrictPublicIp"]
    assert (withdrawn["in_constraint_list"], withdrawn["effective_status"], withdrawn["enforced"]) == (
        False, "not_offered", None)

    assert [p["constraint"] for p in evidence["results"]["project_policies"]] == [EXTERNAL_IP, CUSTOM, PAP]
    assert evidence["results"]["extra_constraints"] == [CUSTOM]
    summary = evidence["summary"]
    assert summary["org_policy_api_readable"] is True and summary["watched_constraints_read"] == 7
    assert summary["resource_locations_restricted"] is True
    assert summary["storage_public_access_prevention_enforced"] is True
    assert "constraints/sql.restrictPublicIp" in summary["watched_constraints_not_available"]
    assert CUSTOM not in summary["watched_constraints_not_available"] and CUSTOM in summary["enforced_constraints"]
    assert summary["watched_constraints_unreadable"] == []
    metadata = evidence["metadata"]
    assert (metadata["project"], metadata["environment"]) == ("proj-a", "prod")
    assert metadata["partial_failure"] is False and metadata["api_failures"] == []
    assert "skipped_calls" not in metadata
    assert (tmp_path / "evidence" / "gcp_org_policy_constraints_proj-a.json").exists()
    gcp_fake.assert_clean()
    assert gcp_fake.scopes_asked == [["https://www.googleapis.com/auth/organizationpolicy.readonly"]]


def test_an_api_that_was_never_enabled_is_evidence_not_a_failure(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/constraints", service_disabled("orgpolicy.googleapis.com"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    assert len(gcp_fake.calls) == 1, "nothing else is asked of an API that is off"
    summary = evidence["summary"]
    assert summary["org_policy_api_readable"] is False and summary["project_policies_readable"] is False
    assert summary["resource_locations_restricted"] is None
    assert summary["storage_public_access_prevention_enforced"] is None
    assert summary["watched_constraints_read"] == 0 and summary["total_project_policies"] is None
    assert all((r["in_constraint_list"], r["effective_status"]) == (None, "not_read")
               for r in evidence["results"]["effective_policies"])
    assert evidence["metadata"]["partial_failure"] is False
    assert [s["operation"] for s in evidence["metadata"]["skipped_calls"]] == ["orgpolicy.projects.constraints.list"]


def test_a_denied_constraint_list_fails_the_run_and_asks_for_no_policy(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/constraints", permission_denied("orgpolicy.constraints.list"))
    gcp_fake.on(r"/policies\?", {"policies": PROJECT_POLICIES})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert status["code"] == "not_authorized" and "orgpolicy.projects.constraints.list" in status["error"]
    assert evidence["metadata"]["partial_failure"] is True
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["orgpolicy.projects.constraints.list"]
    assert not any(":getEffectivePolicy" in c for c in gcp_fake.calls)
    summary = evidence["summary"]
    assert summary["org_policy_api_readable"] is False and summary["watched_constraints_read"] == 0
    assert summary["resource_locations_restricted"] is None
    assert summary["watched_constraints_not_available"] == [], "unknown is not the same as withdrawn"
    # The project's own policies are a separate read, and it worked.
    assert summary["project_policies_readable"] is True and summary["total_project_policies"] == 3


def test_one_denied_effective_policy_fails_the_run_and_reads_as_unknown(gcp_fake, monkeypatch, tmp_path):
    route_api(gcp_fake, effective={PAP: permission_denied("orgpolicy.policy.get")})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized"
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == [
        "orgpolicy.projects.policies.getEffectivePolicy (storage.publicAccessPrevention)"]
    by_id = effective_by_id(evidence)
    assert (by_id[PAP]["effective_status"], by_id[PAP]["effective_readable"], by_id[PAP]["enforced"]) == (
        "failed", False, None)
    summary = evidence["summary"]
    assert summary["storage_public_access_prevention_enforced"] is None
    assert summary["watched_constraints_unreadable"] == [PAP]
    assert PAP not in summary["enforced_constraints"] + summary["unenforced_constraints"]
    # What was read stays, and is not mistaken for the whole watch list.
    assert summary["resource_locations_restricted"] is True and summary["watched_constraints_read"] == 5


def test_an_effective_policy_that_does_not_exist_is_recorded_as_unreadable(gcp_fake, monkeypatch, tmp_path):
    route_api(gcp_fake, effective={KEY_CREATION: not_found(f"{NUMBER}/policies/iam.disableServiceAccountKeyCreation")})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    assert [s["operation"] for s in evidence["metadata"]["skipped_calls"]] == [
        "orgpolicy.projects.policies.getEffectivePolicy (iam.disableServiceAccountKeyCreation)"]
    assert evidence["summary"]["watched_constraints_unreadable"] == [KEY_CREATION]
    record = effective_by_id(evidence)[KEY_CREATION]
    assert (record["effective_status"], record["enforced"]) == ("not_found", None)


@pytest.mark.parametrize("answer", [
    not_found("projects/123456789012/policies/custom.noSuchConstraint"),
    ApiError(400, "Invalid constraint name: custom.noSuchConstraint", grpc_status="INVALID_ARGUMENT"),
])
def test_a_mistyped_extra_constraint_is_reported_and_does_not_fail_the_run(gcp_fake, monkeypatch, tmp_path, answer):
    route_api(gcp_fake)
    gcp_fake.on(r"/policies/custom\.noSuchConstraint:getEffectivePolicy", answer)
    monkeypatch.setenv("GCP_ORG_POLICY_EXTRA_CONSTRAINTS", "custom.noSuchConstraint")
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    record = effective_by_id(evidence)["constraints/custom.noSuchConstraint"]
    assert (record["watch_reason"], record["effective_status"], record["enforced"]) == ("extra", "not_offered", None)
    assert "constraints/custom.noSuchConstraint" in evidence["summary"]["watched_constraints_not_available"]
    assert [s["operation"] for s in evidence["metadata"]["skipped_calls"]] == [
        "orgpolicy.projects.policies.getEffectivePolicy (custom.noSuchConstraint)"]
    gcp_fake.assert_clean()


def test_a_bad_request_for_a_constraint_the_project_offers_is_a_failure(gcp_fake, monkeypatch, tmp_path):
    route_api(gcp_fake, effective={PAP: ApiError(400, "bad request", grpc_status="INVALID_ARGUMENT")})
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and effective_by_id(evidence)[PAP]["effective_status"] == "failed"


def test_a_denial_is_not_taken_for_a_missing_policy_when_the_project_id_holds_404(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/constraints", {"constraints": [offered(PAP)]})
    gcp_fake.on(r"/policies\?", {})
    gcp_fake.on(r":getEffectivePolicy", permission_denied("orgpolicy.policy.get", "projects/proj-404"))
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path, project="proj-404")
    assert code == 1 and "skipped_calls" not in evidence["metadata"]


def test_a_policy_list_that_fails_part_way_keeps_no_partial_list(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/constraints", {"constraints": CONSTRAINTS_PAGE_1 + CONSTRAINTS_PAGE_2})
    gcp_fake.on(r"/policies\?", {"policies": PROJECT_POLICIES[:1], "nextPageToken": "page2"},
                permission_denied("orgpolicy.policies.list"))
    for constraint, body in EFFECTIVE.items():
        gcp_fake.on(rf"/policies/{constraint.split('/', 1)[1]}:getEffectivePolicy".replace(".", r"\."), body)
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized"
    assert evidence["results"]["project_policies"] == []
    summary = evidence["summary"]
    assert summary["project_policies_readable"] is False and summary["total_project_policies"] is None
    # Whether a policy is set on the project is unknown, not "no".
    assert effective_by_id(evidence)[PAP]["set_on_project"] is None
    assert summary["storage_public_access_prevention_enforced"] is True


# --- review r2: verdicts that misread a deny list, a tag condition or a dry run ---

TLS = "constraints/gcp.restrictTLSVersion"
NON_CMEK = "constraints/gcp.restrictNonCmekServices"


def test_a_deny_list_constraint_with_denied_values_is_restricted_not_unrestricted():
    # Google defines these two as deny lists: an allow list is refused, and denied values are the hardened state.
    bodies = {TLS: policy(TLS, {"values": {"deniedValues": ["TLS_VERSION_1", "TLS_VERSION_1_1"]}}),
              NON_CMEK: policy(NON_CMEK, {"values": {"deniedValues": ["storage.googleapis.com"]}}),
              EXTERNAL_IP: policy(EXTERNAL_IP, {"values": {"deniedValues": ["projects/p/zones/z/instances/i"]}}),
              LOCATIONS: policy(LOCATIONS, {"values": {"deniedValues": ["in:asia-locations"]}})}
    catalog = [offered(TLS, "list"), offered(NON_CMEK, "list"), offered(EXTERNAL_IP, "list"), offered(LOCATIONS, "list")]
    records = {r["constraint"]: r for r in _records(bodies, catalog)}
    assert records[TLS]["restricted"] is True and records[TLS]["denied_values"] == ["TLS_VERSION_1", "TLS_VERSION_1_1"]
    assert records[NON_CMEK]["restricted"] is True
    # For every other list constraint a policy that only denies some values still lets the rest through.
    assert records[EXTERNAL_IP]["restricted"] is False and records[LOCATIONS]["restricted"] is False
    summary = fetcher.summarize(list(records.values()), [])
    assert summary["restricted_list_constraints"] == [NON_CMEK, TLS]
    assert summary["unrestricted_list_constraints"] == [EXTERNAL_IP, LOCATIONS]
    assert summary["resource_locations_restricted"] is False
    # Unset, both deny lists allow everything.
    unset = {r["constraint"]: r for r in _records({TLS: policy(TLS, {"allowAll": True}),
                                                    NON_CMEK: policy(NON_CMEK, {"allowAll": True})}, catalog)}
    assert unset[TLS]["restricted"] is False and unset[NON_CMEK]["restricted"] is False
    assert fetcher.verdict(rules({"denyAll": True}), "list", deny_list=True)["restricted"] is True
    assert fetcher.verdict(rules({"allowAll": True}, {"values": {"deniedValues": ["x"]}}), "list",
                           deny_list=True)["restricted"] is None


def _summary_with_project_policy(effective: dict, *project_policies: dict) -> dict:
    policies = [fetcher.project_policy_record(p) for p in project_policies]
    conditional = {p["constraint"]: p["conditional_rule_count"] for p in policies if p["has_spec"]}
    catalog = {c["constraint"]: c for c in map(fetcher.constraint_record, CONSTRAINTS_PAGE_1 + CONSTRAINTS_PAGE_2)}
    records = [fetcher.effective_record(
        constraint, "default", catalog.get(constraint), body, status="read", in_constraint_list=True,
        set_on_project=constraint in conditional, conditional_rules_on_project=conditional.get(constraint, 0))
        for constraint, body in effective.items()]
    return fetcher.summarize(records, policies)


def test_a_tag_condition_on_the_projects_own_policy_keeps_the_headline_from_reading_true():
    effective = {LOCATIONS: policy(LOCATIONS, {"values": {"allowedValues": ["in:us-locations"]}}),
                 PAP: policy(PAP, {"enforce": True})}
    tagged = {"expression": "resource.matchTag('123/residency', 'eu')"}
    # The effective policy is worked out for the project itself, which has no such tag. A tagged resource inside
    # it gets the other rule: more locations, or no public access prevention.
    locations = {"name": f"{NUMBER}/policies/gcp.resourceLocations", "spec": {"rules": [
        {"values": {"allowedValues": ["in:us-locations"]}},
        {"values": {"allowedValues": ["in:eu-locations"]}, "condition": tagged}]}}
    pap = {"name": f"{NUMBER}/policies/storage.publicAccessPrevention", "spec": {"rules": [
        {"enforce": True}, {"enforce": False, "condition": tagged}]}}
    summary = _summary_with_project_policy(effective, locations, pap)
    assert summary["resource_locations_restricted"] is None
    assert summary["storage_public_access_prevention_enforced"] is None
    assert summary["watched_constraints_with_conditional_rules"] == [LOCATIONS, PAP]
    # What the project itself gets is still reported, beside the warning.
    assert summary["resource_locations_allowed_values"] == ["in:us-locations"]
    assert summary["enforced_constraints"] == [PAP]

    plain = _summary_with_project_policy(effective, PROJECT_POLICIES[0])
    assert plain["resource_locations_restricted"] is True and plain["storage_public_access_prevention_enforced"] is True
    assert plain["watched_constraints_with_conditional_rules"] == []
    # A condition in a dry-run spec denies nothing and exempts nothing.
    dry = {"name": f"{NUMBER}/policies/storage.publicAccessPrevention", "dryRunSpec": {"rules": [
        {"enforce": True}, {"enforce": False, "condition": tagged}]}}
    assert _summary_with_project_policy(effective, dry)["storage_public_access_prevention_enforced"] is True
    # A verdict that is already false stays false: the exception cannot make the project compliant.
    off = _summary_with_project_policy({PAP: policy(PAP, {"enforce": False})}, pap)
    assert off["storage_public_access_prevention_enforced"] is False
    unlisted = fetcher.summarize(_records(effective), [], project_policies_readable=False)
    assert unlisted["watched_constraints_with_conditional_rules"] is None


def test_an_effective_policy_that_holds_only_a_dry_run_spec_is_not_read_as_in_force():
    dry_boolean = {"name": f"{NUMBER}/policies/storage.publicAccessPrevention", "dryRunSpec": {"rules": [{"enforce": True}]}}
    dry_list = {"name": f"{NUMBER}/policies/gcp.resourceLocations",
                "dryRunSpec": {"rules": [{"values": {"allowedValues": ["in:us-locations"]}}]}}
    summary = fetcher.summarize(_records({PAP: dry_boolean, LOCATIONS: dry_list}), [])
    assert summary["storage_public_access_prevention_enforced"] is False
    assert summary["resource_locations_restricted"] is None and summary["resource_locations_allowed_values"] == []
    assert summary["enforced_constraints"] == [] and summary["restricted_list_constraints"] == []


def test_main_flags_a_tag_condition_on_a_headline_constraint(gcp_fake, monkeypatch, tmp_path):
    tagged = {"expression": "resource.matchTag('123/public', 'yes')", "title": "public buckets"}
    fake = gcp_fake
    fake.on(r"/v2/projects/proj-a/constraints", {"constraints": CONSTRAINTS_PAGE_1 + CONSTRAINTS_PAGE_2})
    fake.on(r"/v2/projects/proj-a/policies\?", {"policies": [
        {"name": f"{NUMBER}/policies/storage.publicAccessPrevention",
         "spec": {"rules": [{"enforce": True}, {"enforce": False, "condition": tagged}]}}]})
    for constraint, body in EFFECTIVE.items():
        fake.on(rf"/policies/{constraint.split('/', 1)[1]}:getEffectivePolicy".replace(".", r"\."), body)
    code, evidence, _status = fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 0
    record = effective_by_id(evidence)[PAP]
    assert (record["enforced"], record["set_on_project"], record["conditional_rules_on_project"]) == (True, True, 1)
    assert effective_by_id(evidence)[LOCATIONS]["conditional_rules_on_project"] == 0
    assert evidence["summary"]["storage_public_access_prevention_enforced"] is None
    assert evidence["summary"]["watched_constraints_with_conditional_rules"] == [PAP]
    assert evidence["summary"]["resource_locations_restricted"] is True


def test_a_policy_the_api_sends_in_an_unexpected_shape_fails_the_run_and_still_writes_evidence(
        gcp_fake, monkeypatch, tmp_path):
    route_api(gcp_fake, effective={PAP: {"name": "x", "spec": {"rules": [
        {"values": {"allowedValues": [1, "a"]}}, {"values": {"allowedValues": ["b", 2]}}]}}})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status is not None
    record = effective_by_id(evidence)[PAP]
    assert (record["effective_status"], record["enforced"]) == ("failed", None)
    assert evidence["summary"]["storage_public_access_prevention_enforced"] is None
    # The constraints read before and after it keep their verdicts.
    assert evidence["summary"]["resource_locations_restricted"] is True


def test_a_condition_left_in_an_effective_policy_never_turns_into_a_plain_pass():
    # Google documents that an effective policy carries no condition. If one ever does, the rules are still read
    # together: a boolean pair that disagrees has no verdict, and a list policy reports every value any rule allows.
    tagged = {"expression": "resource.matchTag('123/env', 'edge')"}
    assert fetcher.verdict(rules({"enforce": False}, {"enforce": True, "condition": tagged}), "boolean")["enforced"] is None
    assert fetcher.verdict(rules({"enforce": True}, {"enforce": False, "condition": tagged}), "boolean")["enforced"] is None
    mixed = fetcher.verdict(rules({"values": {"allowedValues": ["in:us-locations"]}},
                                  {"values": {"allowedValues": ["in:eu-locations"]}, "condition": tagged}), "list")
    assert mixed["allowed_values"] == ["in:eu-locations", "in:us-locations"]
    assert fetcher.verdict(rules({"denyAll": True}, {"allowAll": True, "condition": tagged}), "list")["restricted"] is None

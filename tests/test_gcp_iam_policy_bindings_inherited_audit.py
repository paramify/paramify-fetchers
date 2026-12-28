"""gcp_iam_policy_bindings 0.2.0: audit configuration inherited from folders and the organization, and the effective view."""

from __future__ import annotations

import json

import pytest

from tests.gcp_fake import load_fetcher

fetcher = load_fetcher("iam_policy_bindings")

ALL_TYPES = ["ADMIN_READ", "DATA_READ", "DATA_WRITE"]
ADMIN = "user:admin@example.com"
BACKUP = "serviceAccount:backup@proj-a.iam.gserviceaccount.com"


def raw(service, **log_types):
    """An auditConfig as policy_dicts() returns it: raw(service, DATA_READ=[exempted members], ...)."""
    return {"service": service,
            "audit_log_configs": [{"log_type": t, "exempted_members": list(m)} for t, m in log_types.items()]}


def project_configs(*raws):
    return sorted((fetcher.audit_config_record(r) for r in raws), key=lambda c: c["service"] or "")


def ancestor(resource, level, *raws, readable=True):
    return fetcher.ancestor_audit_record(resource, level, list(raws) if readable else None)


FULL = raw("allServices", ADMIN_READ=[], DATA_READ=[], DATA_WRITE=[])


def summarize(configs, ancestors=None, complete=True):
    return fetcher.summarize([], [], configs, None, "unresolved", ancestors, complete)


# --- ancestor records (no SDK) ---

def test_an_unreadable_ancestor_is_not_an_ancestor_with_nothing_set():
    unread = ancestor("organizations/33", 2, readable=False)
    empty = ancestor("organizations/33", 2)
    assert unread == {"resource": "organizations/33", "level": 2, "policy_readable": False, "audit_configs": []}
    assert empty == {"resource": "organizations/33", "level": 2, "policy_readable": True, "audit_configs": []}


def test_an_ancestor_record_holds_audit_configs_in_the_project_shape():
    record = ancestor("folders/11", 1, raw("storage.googleapis.com", DATA_READ=[BACKUP, BACKUP]), FULL)
    assert [c["service"] for c in record["audit_configs"]] == ["allServices", "storage.googleapis.com"]
    assert record["audit_configs"][1] == fetcher.audit_config_record(raw("storage.googleapis.com", DATA_READ=[BACKUP]))
    assert set(record) == {"resource", "level", "policy_readable", "audit_configs"}


# --- the effective view (no SDK) ---

def test_logging_set_only_on_the_organization_is_in_force_on_the_project():
    ancestors = [ancestor("folders/11", 1), ancestor("organizations/33", 2, FULL)]
    effective = fetcher.effective_audit_configs([], ancestors)
    assert effective == [{
        "service": "allServices",
        "log_types": ALL_TYPES,
        "log_configs": [{"log_type": t, "exempted_members": [], "set_on": ["organizations/33"]} for t in ALL_TYPES],
        "exempted_members": [],
        "exempted_member_count": 0,
    }]
    summary = summarize([], ancestors)
    # The project's own policy sets nothing, and the 0.1 fields keep saying so.
    assert summary["audit_logging_configured"] is False
    assert summary["audit_full_log_types_on_all_services"] is False
    assert summary["audit_all_services_log_types"] == []
    assert summary["effective_audit_logging_configured"] is True
    assert summary["effective_audit_full_log_types_on_all_services"] is True
    assert summary["effective_audit_all_services_log_types"] == ALL_TYPES
    assert summary["audit_ancestors_readable"] is True


def test_log_types_are_the_union_over_every_level_and_set_on_names_them_nearest_first():
    configs = project_configs(raw("allServices", DATA_WRITE=[]))
    ancestors = [ancestor("folders/11", 1, raw("allServices", DATA_READ=[], DATA_WRITE=[])),
                 ancestor("organizations/33", 2, raw("allServices", ADMIN_READ=[], DATA_WRITE=[]))]
    (effective,) = fetcher.effective_audit_configs(configs, ancestors)
    assert effective["log_types"] == ALL_TYPES
    assert {c["log_type"]: c["set_on"] for c in effective["log_configs"]} == {
        "ADMIN_READ": ["organizations/33"],
        "DATA_READ": ["folders/11"],
        "DATA_WRITE": ["project", "folders/11", "organizations/33"],
    }
    summary = summarize(configs, ancestors)
    assert summary["audit_all_services_log_types"] == ["DATA_WRITE"]
    assert summary["audit_full_log_types_on_all_services"] is False
    assert summary["effective_audit_full_log_types_on_all_services"] is True


def test_a_named_service_also_gets_what_all_services_sets_at_any_level():
    configs = project_configs(raw("storage.googleapis.com", DATA_READ=[BACKUP]))
    ancestors = [ancestor("organizations/33", 1, raw("allServices", ADMIN_READ=[], DATA_READ=[ADMIN]))]
    effective = {c["service"]: c for c in fetcher.effective_audit_configs(configs, ancestors)}
    assert list(effective) == ["allServices", "storage.googleapis.com"]
    storage = effective["storage.googleapis.com"]
    assert storage["log_types"] == ["ADMIN_READ", "DATA_READ"]
    assert storage["log_configs"] == [
        {"log_type": "ADMIN_READ", "exempted_members": [], "set_on": ["organizations/33"]},
        {"log_type": "DATA_READ", "exempted_members": [BACKUP, ADMIN], "set_on": ["project", "organizations/33"]},
    ]
    assert (storage["exempted_members"], storage["exempted_member_count"]) == ([BACKUP, ADMIN], 2)
    # The service's own exemption does not spread to every other service.
    assert effective["allServices"]["exempted_members"] == [ADMIN]


def test_an_exemption_set_on_a_parent_still_applies_when_the_project_sets_the_log_type_without_it():
    configs = project_configs(FULL)
    ancestors = [ancestor("organizations/33", 1, raw("allServices", DATA_READ=[ADMIN]))]
    summary = summarize(configs, ancestors)
    # A validator reading only the project policy would pass this project.
    assert summary["audit_full_log_types_on_all_services"] is True
    assert summary["audit_exempted_member_count"] == 0
    assert summary["effective_audit_full_log_types_on_all_services"] is True
    assert summary["effective_audit_exempted_member_count"] == 1
    (effective,) = fetcher.effective_audit_configs(configs, ancestors)
    assert effective["log_configs"][1] == {"log_type": "DATA_READ", "exempted_members": [ADMIN],
                                           "set_on": ["project", "organizations/33"]}


def test_an_unread_level_is_left_out_of_the_effective_view():
    ancestors = [ancestor("folders/11", 1, raw("bigquery.googleapis.com", DATA_READ=[])),
                 ancestor("organizations/33", 2, readable=False)]
    effective = fetcher.effective_audit_configs([], ancestors)
    assert [c["service"] for c in effective] == ["bigquery.googleapis.com"]
    assert effective[0]["log_configs"][0]["set_on"] == ["folders/11"]


def test_entries_with_no_service_or_no_log_type_are_ignored():
    configs = project_configs({"service": "", "audit_log_configs": [{"log_type": "DATA_READ", "exempted_members": []}]},
                              {"service": "allServices",
                               "audit_log_configs": [{"log_type": None, "exempted_members": [ADMIN]},
                                                     {"log_type": "DATA_READ", "exempted_members": []}]})
    (effective,) = fetcher.effective_audit_configs(configs, [])
    assert (effective["service"], effective["log_types"], effective["exempted_members"]) == (
        "allServices", ["DATA_READ"], [])


def test_with_no_ancestors_the_effective_view_is_the_project_policy():
    configs = project_configs(FULL, raw("storage.googleapis.com", DATA_READ=[BACKUP]))
    effective = fetcher.effective_audit_configs(configs, [])
    assert [(c["service"], c["log_types"], c["exempted_members"]) for c in effective] == [
        ("allServices", ALL_TYPES, []), ("storage.googleapis.com", ALL_TYPES, [BACKUP])]
    assert {s for c in effective for entry in c["log_configs"] for s in entry["set_on"]} == {"project"}


# --- summary (no SDK) ---

OLD_SUMMARY_KEYS = {
    "total_bindings", "total_roles_granted", "total_principals", "non_primitive_binding_percentage",
    "primitive_role_bindings", "over_broad_role_bindings", "owner_principals", "editor_principals",
    "viewer_principals", "principals_with_over_broad_roles", "publicly_granted", "public_bindings", "public_members",
    "service_account_principals", "service_account_bindings_with_over_broad_roles",
    "cross_project_service_account_principals", "deleted_principals", "organization_domain",
    "organization_domain_source", "external_members_evaluated", "external_principals", "consumer_account_principals",
    "conditional_bindings", "audit_logging_configured", "audit_config_services", "audit_all_services_configured",
    "audit_all_services_log_types", "audit_full_log_types_on_all_services", "audit_exempted_member_count",
}


def test_every_project_level_audit_verdict_has_an_effective_counterpart():
    configs = project_configs(raw("storage.googleapis.com", DATA_READ=[BACKUP]))
    ancestors = [ancestor("folders/11", 1), ancestor("folders/22", 2, raw("allServices", ADMIN_READ=[ADMIN])),
                 ancestor("organizations/33", 3, readable=False)]
    summary = summarize(configs, ancestors)
    assert OLD_SUMMARY_KEYS <= set(summary)
    assert {k: v for k, v in summary.items() if k.startswith("audit_") and k in OLD_SUMMARY_KEYS} == {
        "audit_logging_configured": True,
        "audit_config_services": ["storage.googleapis.com"],
        "audit_all_services_configured": False,
        "audit_all_services_log_types": [],
        "audit_full_log_types_on_all_services": False,
        "audit_exempted_member_count": 1,
    }
    assert {k: v for k, v in summary.items() if k not in OLD_SUMMARY_KEYS} == {
        "audit_ancestor_levels_found": 3,
        "audit_ancestor_levels_read": 2,
        "audit_ancestor_levels_with_configs": 1,
        "audit_ancestors_readable": False,
        "effective_audit_logging_configured": True,
        "effective_audit_config_services": ["allServices", "storage.googleapis.com"],
        "effective_audit_all_services_configured": True,
        "effective_audit_all_services_log_types": ["ADMIN_READ"],
        # The organization was not read: it may turn the other log types on, and may exempt more members.
        "effective_audit_full_log_types_on_all_services": None,
        "effective_audit_exempted_member_count": None,
    }
    for name in OLD_SUMMARY_KEYS:
        if name.startswith("audit_"):
            assert f"effective_{name}" in summary, name


def test_could_not_read_ancestors_is_distinct_from_ancestors_set_nothing():
    nothing_set = summarize([], [ancestor("folders/11", 1), ancestor("organizations/33", 2)])
    unreadable = summarize([], [ancestor("folders/11", 1, readable=False),
                                ancestor("organizations/33", 2, readable=False)])
    assert (nothing_set["audit_ancestors_readable"], nothing_set["audit_ancestor_levels_read"],
            nothing_set["audit_ancestor_levels_with_configs"]) == (True, 2, 0)
    assert (unreadable["audit_ancestors_readable"], unreadable["audit_ancestor_levels_read"],
            unreadable["audit_ancestor_levels_with_configs"]) == (False, 0, 0)
    # And the effective verdict tells them apart on its own: not configured, against not known.
    assert nothing_set["effective_audit_logging_configured"] is False
    assert unreadable["effective_audit_logging_configured"] is None


def test_a_walk_that_stopped_below_the_top_is_not_readable_even_if_every_level_found_was_read():
    summary = summarize([], [ancestor("folders/11", 1, FULL)], complete=False)
    assert (summary["audit_ancestors_readable"], summary["audit_ancestor_levels_found"],
            summary["audit_ancestor_levels_read"]) == (False, 1, 1)
    assert summary["effective_audit_full_log_types_on_all_services"] is True


def test_a_project_with_no_parent_has_nothing_above_it_to_read():
    summary = summarize(project_configs(FULL), [], complete=True)
    assert (summary["audit_ancestors_readable"], summary["audit_ancestor_levels_found"]) == (True, 0)
    assert summary["effective_audit_full_log_types_on_all_services"] is True


def test_summarize_still_takes_the_0_1_arguments_and_gives_the_same_0_1_values():
    configs = project_configs(FULL, raw("storage.googleapis.com", DATA_READ=[BACKUP]))
    bindings = [fetcher.binding_record({"role": "roles/owner", "members": [ADMIN]}, "example.com", "proj-a")]
    principals = fetcher.principal_records(bindings, "example.com", "proj-a")
    old_call = fetcher.summarize(bindings, principals, configs, "example.com", "config")
    new_call = fetcher.summarize(bindings, principals, configs, "example.com", "config",
                                 [ancestor("organizations/33", 1, raw("allServices", DATA_READ=[ADMIN]))], True)
    assert {k: old_call[k] for k in OLD_SUMMARY_KEYS} == {k: new_call[k] for k in OLD_SUMMARY_KEYS}
    assert (old_call["owner_principals"], old_call["audit_exempted_member_count"]) == (1, 1)
    # Called the old way, nothing above the project was looked at.
    assert (old_call["audit_ancestors_readable"], old_call["effective_audit_exempted_member_count"]) == (False, None)
    assert new_call["effective_audit_exempted_member_count"] == 2


# --- main() through the Resource Manager client classes, faked (needs the gcp extra) ---

@pytest.fixture(name="crm")
def crm_fixture():
    pytest.importorskip("google.iam.v1.policy_pb2", reason="needs the gcp extra: pip install -e '.[gcp]'")
    return pytest.importorskip("google.cloud.resourcemanager_v3", reason="needs the gcp extra: pip install -e '.[gcp]'")


def policy(*audit, bindings=()):
    """A google.iam.v1 Policy: policy((service, {log type: [exempted]}), ..., bindings=[(role, [members])])."""
    from google.iam.v1 import policy_pb2

    message = policy_pb2.Policy(version=3)
    for role, members in bindings:
        message.bindings.add(role=role, members=members)
    for service, log_types in audit:
        config = message.audit_configs.add(service=service)
        for log_type, exempted in log_types.items():
            config.audit_log_configs.add(log_type=policy_pb2.AuditLogConfig.LogType.Value(log_type),
                                         exempted_members=exempted)
    return message


def denied(permission, resource):
    from google.api_core.exceptions import PermissionDenied

    return PermissionDenied(f"Permission '{permission}' denied on resource '//cloudresourcemanager.googleapis.com/"
                            f"{resource}' (or it may not exist).")


class FakeResourceManager:
    """Stands in for the three Resource Manager client classes.

    `parents`: {resource: its parent, or an exception}. `policies`: {resource: Policy, or an exception}.
    `domain` is the organization's display name, or an exception.
    """

    def __init__(self, crm, monkeypatch, parents, policies, domain="example.com"):
        self.calls: list[str] = []
        self.policy_versions: list[int] = []
        fake = self

        def answer(value):
            if isinstance(value, Exception):
                raise value
            return value

        def iam_policy(kind, request):
            fake.calls.append(f"{kind}.getIamPolicy {request.resource}")
            fake.policy_versions.append(request.options.requested_policy_version)
            return answer(policies[request.resource])

        class Projects:
            def __init__(self, credentials=None):
                pass

            def get_project(self, name):
                fake.calls.append(f"projects.get {name}")
                return crm.Project(name="projects/123456789012", project_id="proj-a", parent=answer(parents[name]),
                                   state=crm.Project.State.ACTIVE)

            def get_iam_policy(self, request):
                return iam_policy("projects", request)

        class Folders:
            def __init__(self, credentials=None):
                pass

            def get_folder(self, name):
                fake.calls.append(f"folders.get {name}")
                return crm.Folder(name=name, parent=answer(parents[name]))

            def get_iam_policy(self, request):
                return iam_policy("folders", request)

        class Organizations:
            def __init__(self, credentials=None):
                pass

            def get_organization(self, name):
                fake.calls.append(f"organizations.get {name}")
                return crm.Organization(name=name, display_name=answer(domain))

            def get_iam_policy(self, request):
                return iam_policy("organizations", request)

        monkeypatch.setattr(crm, "ProjectsClient", Projects)
        monkeypatch.setattr(crm, "FoldersClient", Folders)
        monkeypatch.setattr(crm, "OrganizationsClient", Organizations)


HIERARCHY = {"projects/proj-a": "folders/11", "folders/11": "folders/22", "folders/22": "organizations/33"}


def standard_policies():
    return {
        "projects/proj-a": policy(("storage.googleapis.com", {"DATA_WRITE": []}),
                                  bindings=[("roles/owner", [ADMIN])]),
        "folders/11": policy(("storage.googleapis.com", {"DATA_READ": [BACKUP]})),
        # A folder that grants roles and sets no audit configuration.
        "folders/22": policy(bindings=[("roles/viewer", ["group:auditors@example.com"])]),
        "organizations/33": policy(("allServices", {"ADMIN_READ": [], "DATA_READ": [ADMIN], "DATA_WRITE": []}),
                                   bindings=[("roles/owner", ["user:org-owner@example.com"])]),
    }


def run_main(monkeypatch, tmp_path, domain=None):
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "proj-a")
    monkeypatch.delenv("GCP_ENVIRONMENT", raising=False)
    monkeypatch.delenv("GCP_ORGANIZATION_DOMAIN", raising=False)
    if domain:
        monkeypatch.setenv("GCP_ORGANIZATION_DOMAIN", domain)
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path / "evidence"))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    monkeypatch.setattr(fetcher, "credentials", lambda scopes=None: object())
    code = fetcher.main()
    files = sorted((tmp_path / "evidence").glob("*.json"))
    assert [f.name for f in files] == ["gcp_iam_policy_bindings_proj-a.json"]
    status_file = tmp_path / "status.json"
    status = json.loads(status_file.read_text()) if status_file.exists() else None
    return code, json.loads(files[0].read_text()), status


def test_policy_dicts_reads_audit_configs_from_the_real_message(crm):
    bindings, audit = fetcher.policy_dicts(standard_policies()["organizations/33"])
    assert audit == [{"service": "allServices", "audit_log_configs": [
        {"log_type": "ADMIN_READ", "exempted_members": []},
        {"log_type": "DATA_READ", "exempted_members": [ADMIN]},
        {"log_type": "DATA_WRITE", "exempted_members": []}]}]
    assert bindings[0]["role"] == "roles/owner"


def test_main_reads_every_ancestor_and_writes_the_effective_view(crm, monkeypatch, tmp_path):
    fake = FakeResourceManager(crm, monkeypatch, HIERARCHY, standard_policies())
    code, evidence, status = run_main(monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    assert fake.calls == [
        "projects.get projects/proj-a", "projects.getIamPolicy projects/proj-a",
        "folders.get folders/11", "folders.get folders/22", "organizations.get organizations/33",
        "folders.getIamPolicy folders/11", "folders.getIamPolicy folders/22",
        "organizations.getIamPolicy organizations/33",
    ]
    assert fake.policy_versions == [3, 3, 3, 3]
    assert evidence["metadata"]["partial_failure"] is False and "skipped_calls" not in evidence["metadata"]

    results = evidence["results"]
    assert set(results) == {"project", "organization", "bindings", "principals", "audit_configs",
                            "ancestor_audit_configs", "effective_audit_configs"}
    # The 0.1 results are the project's own policy, as before.
    assert results["organization"] == {"name": "organizations/33", "domain": "example.com",
                                       "domain_source": "organization"}
    assert [b["role"] for b in results["bindings"]] == ["roles/owner"]
    assert [(c["service"], c["log_types"]) for c in results["audit_configs"]] == [
        ("storage.googleapis.com", ["DATA_WRITE"])]

    assert [(a["resource"], a["level"], a["policy_readable"], [c["service"] for c in a["audit_configs"]])
            for a in results["ancestor_audit_configs"]] == [
        ("folders/11", 1, True, ["storage.googleapis.com"]),
        ("folders/22", 2, True, []),
        ("organizations/33", 3, True, ["allServices"]),
    ]
    # Only the audit configuration of an ancestor's policy is kept: no role, no member of a binding.
    text = json.dumps(results["ancestor_audit_configs"]) + json.dumps(results["effective_audit_configs"])
    assert "org-owner" not in text and "auditors" not in text and "roles/" not in text

    effective = {c["service"]: c for c in results["effective_audit_configs"]}
    assert effective["allServices"]["log_types"] == ALL_TYPES
    assert effective["storage.googleapis.com"]["log_configs"] == [
        {"log_type": "ADMIN_READ", "exempted_members": [], "set_on": ["organizations/33"]},
        {"log_type": "DATA_READ", "exempted_members": [BACKUP, ADMIN], "set_on": ["folders/11", "organizations/33"]},
        {"log_type": "DATA_WRITE", "exempted_members": [], "set_on": ["project", "organizations/33"]},
    ]

    summary = evidence["summary"]
    assert summary["audit_full_log_types_on_all_services"] is False
    assert summary["audit_exempted_member_count"] == 0
    assert summary["effective_audit_full_log_types_on_all_services"] is True
    assert summary["effective_audit_exempted_member_count"] == 2
    assert (summary["audit_ancestors_readable"], summary["audit_ancestor_levels_found"],
            summary["audit_ancestor_levels_read"], summary["audit_ancestor_levels_with_configs"]) == (True, 3, 3, 2)


def test_ancestor_policies_refused_is_skipped_not_failed_and_reads_as_could_not_look(crm, monkeypatch, tmp_path):
    policies = standard_policies()
    policies["folders/22"] = denied("resourcemanager.folders.getIamPolicy", "folders/22")
    policies["organizations/33"] = denied("resourcemanager.organizations.getIamPolicy", "organizations/33")
    FakeResourceManager(crm, monkeypatch, HIERARCHY, policies)
    code, evidence, status = run_main(monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    assert evidence["metadata"]["partial_failure"] is False
    assert [s["operation"] for s in evidence["metadata"]["skipped_calls"]] == [
        "cloudresourcemanager.folders.getIamPolicy (folders/22)",
        "cloudresourcemanager.organizations.getIamPolicy (organizations/33)"]
    assert [(a["resource"], a["policy_readable"]) for a in evidence["results"]["ancestor_audit_configs"]] == [
        ("folders/11", True), ("folders/22", False), ("organizations/33", False)]
    summary = evidence["summary"]
    assert (summary["audit_ancestors_readable"], summary["audit_ancestor_levels_found"],
            summary["audit_ancestor_levels_read"]) == (False, 3, 1)
    # What the organization sets is not in the effective view. In this fixture it sets all three log types on
    # allServices and exempts one more member, so "false" and "1" would both be wrong: the answer is unknown.
    assert summary["effective_audit_full_log_types_on_all_services"] is None
    assert summary["effective_audit_all_services_configured"] is None
    assert summary["effective_audit_logging_configured"] is True
    assert summary["effective_audit_config_services"] == ["storage.googleapis.com"]
    assert summary["effective_audit_exempted_member_count"] is None
    assert evidence["results"]["effective_audit_configs"][0]["exempted_members"] == [BACKUP]


def test_a_walk_refused_at_the_first_folder_stops_there_and_is_incomplete(crm, monkeypatch, tmp_path):
    parents = {**HIERARCHY, "folders/11": denied("resourcemanager.folders.get", "folders/11")}
    policies = standard_policies()
    policies["folders/11"] = denied("resourcemanager.folders.getIamPolicy", "folders/11")
    fake = FakeResourceManager(crm, monkeypatch, parents, policies)
    code, evidence, status = run_main(monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    assert fake.calls == ["projects.get projects/proj-a", "projects.getIamPolicy projects/proj-a",
                          "folders.get folders/11", "folders.getIamPolicy folders/11"]
    assert len(evidence["metadata"]["skipped_calls"]) == 2
    summary = evidence["summary"]
    assert (summary["audit_ancestors_readable"], summary["audit_ancestor_levels_found"],
            summary["audit_ancestor_levels_read"]) == (False, 1, 0)
    # As in 0.1: with the organization out of reach the domain is unresolved.
    assert evidence["results"]["organization"] == {"name": None, "domain": None, "domain_source": "unresolved"}
    assert summary["external_members_evaluated"] is False


def test_a_project_directly_under_the_organization(crm, monkeypatch, tmp_path):
    policies = {"projects/proj-a": policy(), "organizations/33": standard_policies()["organizations/33"]}
    fake = FakeResourceManager(crm, monkeypatch, {"projects/proj-a": "organizations/33"}, policies)
    code, evidence, _status = run_main(monkeypatch, tmp_path)
    assert code == 0
    assert fake.calls == ["projects.get projects/proj-a", "projects.getIamPolicy projects/proj-a",
                          "organizations.get organizations/33", "organizations.getIamPolicy organizations/33"]
    summary = evidence["summary"]
    assert summary["audit_logging_configured"] is False
    assert summary["effective_audit_full_log_types_on_all_services"] is True
    assert (summary["audit_ancestors_readable"], summary["audit_ancestor_levels_found"]) == (True, 1)


def test_a_project_with_no_parent_makes_no_call_above_it(crm, monkeypatch, tmp_path):
    fake = FakeResourceManager(crm, monkeypatch, {"projects/proj-a": ""}, {"projects/proj-a": policy()})
    code, evidence, _status = run_main(monkeypatch, tmp_path)
    assert code == 0
    assert fake.calls == ["projects.get projects/proj-a", "projects.getIamPolicy projects/proj-a"]
    assert evidence["results"]["ancestor_audit_configs"] == []
    assert evidence["results"]["effective_audit_configs"] == []
    assert (evidence["summary"]["audit_ancestors_readable"], evidence["summary"]["audit_ancestor_levels_found"]) == (
        True, 0)


def test_a_configured_domain_keeps_its_0_1_meaning_and_the_ancestors_are_still_read(crm, monkeypatch, tmp_path):
    fake = FakeResourceManager(crm, monkeypatch, HIERARCHY, standard_policies())
    code, evidence, _status = run_main(monkeypatch, tmp_path, domain="Example.com")
    assert code == 0
    # 0.1 reported the project's parent here and never asked the organization for its domain.
    assert evidence["results"]["organization"] == {"name": "folders/11", "domain": "example.com",
                                                   "domain_source": "config"}
    assert "organizations.get organizations/33" not in fake.calls
    assert "organizations.getIamPolicy organizations/33" in fake.calls
    assert evidence["summary"]["effective_audit_full_log_types_on_all_services"] is True


def test_a_server_error_on_an_ancestor_policy_fails_the_run(crm, monkeypatch, tmp_path):
    from google.api_core.exceptions import InternalServerError

    policies = standard_policies()
    policies["organizations/33"] = InternalServerError("backend error")
    FakeResourceManager(crm, monkeypatch, HIERARCHY, policies)
    code, evidence, status = run_main(monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "internal_error"
    assert evidence["metadata"]["partial_failure"] is True
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == [
        "cloudresourcemanager.organizations.getIamPolicy (organizations/33)"]
    assert evidence["summary"]["audit_ancestors_readable"] is False
    assert evidence["results"]["ancestor_audit_configs"][2]["policy_readable"] is False


def test_a_refused_project_policy_still_fails_the_run(crm, monkeypatch, tmp_path):
    policies = standard_policies()
    policies["projects/proj-a"] = denied("resourcemanager.projects.getIamPolicy", "projects/proj-a")
    FakeResourceManager(crm, monkeypatch, HIERARCHY, policies)
    code, evidence, status = run_main(monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized"
    assert evidence["metadata"]["partial_failure"] is True
    # The ancestors were still read, but a failed run's effective view is not a verdict on the project.
    assert evidence["results"]["audit_configs"] == []
    assert evidence["summary"]["audit_ancestor_levels_read"] == 3


def test_an_unreadable_project_does_not_read_as_a_project_with_no_parent(crm, monkeypatch, tmp_path):
    parents = {**HIERARCHY, "projects/proj-a": denied("resourcemanager.projects.get", "projects/proj-a")}
    fake = FakeResourceManager(crm, monkeypatch, parents, standard_policies())
    code, evidence, status = run_main(monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized"
    assert fake.calls == ["projects.get projects/proj-a", "projects.getIamPolicy projects/proj-a"]
    assert (evidence["summary"]["audit_ancestors_readable"], evidence["summary"]["audit_ancestor_levels_found"]) == (
        False, 0)


# --- review r7: an unread level is "unknown", never "not configured" and never "nobody exempt" ---

EFFECTIVE_VERDICTS = ("effective_audit_logging_configured", "effective_audit_all_services_configured",
                      "effective_audit_full_log_types_on_all_services", "effective_audit_exempted_member_count")


def test_an_unread_organization_leaves_the_effective_verdicts_unknown():
    # The truth here may well be "everything is logged, set on the organization". The evidence must not say no.
    summary = summarize([], [ancestor("folders/11", 1), ancestor("organizations/33", 2, readable=False)])
    assert summary["audit_ancestors_readable"] is False
    assert {name: summary[name] for name in EFFECTIVE_VERDICTS} == dict.fromkeys(EFFECTIVE_VERDICTS)
    # The project's own verdicts are known and unchanged.
    assert summary["audit_logging_configured"] is False and summary["audit_exempted_member_count"] == 0


def test_what_a_read_level_turns_on_stays_true_but_nobody_exempt_is_not_known():
    # A parent can add log types and exemptions and remove neither: true stays true, zero exempt does not.
    summary = summarize(project_configs(FULL), [ancestor("organizations/33", 1, readable=False)])
    assert summary["effective_audit_logging_configured"] is True
    assert summary["effective_audit_all_services_configured"] is True
    assert summary["effective_audit_full_log_types_on_all_services"] is True
    assert summary["effective_audit_all_services_log_types"] == ALL_TYPES
    assert summary["effective_audit_exempted_member_count"] is None


def test_a_walk_that_stopped_below_the_top_is_unknown_the_same_way():
    summary = summarize(project_configs(raw("allServices", DATA_READ=[])), [ancestor("folders/11", 1)], complete=False)
    assert summary["effective_audit_logging_configured"] is True
    assert summary["effective_audit_full_log_types_on_all_services"] is None
    assert summary["effective_audit_exempted_member_count"] is None


def test_an_unread_project_policy_leaves_the_effective_verdicts_unknown_too():
    ancestors = [ancestor("organizations/33", 1, FULL)]
    summary = fetcher.summarize([], [], [], None, "unresolved", ancestors, True, policy_readable=False)
    # The organization's setting is in force whatever the project's policy holds.
    assert summary["effective_audit_full_log_types_on_all_services"] is True
    # Who the project exempts is not known.
    assert summary["effective_audit_exempted_member_count"] is None
    assert summary["audit_ancestors_readable"] is True


def test_everything_read_gives_definite_answers():
    nothing = summarize([], [ancestor("folders/11", 1), ancestor("organizations/33", 2)])
    assert {name: nothing[name] for name in EFFECTIVE_VERDICTS} == {
        "effective_audit_logging_configured": False, "effective_audit_all_services_configured": False,
        "effective_audit_full_log_types_on_all_services": False, "effective_audit_exempted_member_count": 0}


def test_main_with_a_refused_project_policy_gives_no_effective_exemption_count(crm, monkeypatch, tmp_path):
    policies = standard_policies()
    policies["projects/proj-a"] = denied("resourcemanager.projects.getIamPolicy", "projects/proj-a")
    FakeResourceManager(crm, monkeypatch, HIERARCHY, policies)
    code, evidence, _status = run_main(monkeypatch, tmp_path)
    assert code == 1
    assert evidence["summary"]["audit_ancestors_readable"] is True
    assert evidence["summary"]["effective_audit_exempted_member_count"] is None
    assert evidence["summary"]["effective_audit_full_log_types_on_all_services"] is True

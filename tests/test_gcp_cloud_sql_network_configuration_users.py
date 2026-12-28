"""gcp_cloud_sql_network_configuration: the database users of each instance, and main() against a fake Cloud SQL Admin API."""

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

fetcher = load_fetcher("cloud_sql_network_configuration")

PG_INSTANCE = {
    "name": "pg-main",
    "region": "us-east4",
    "databaseVersion": "POSTGRES_16",
    "state": "RUNNABLE",
    "instanceType": "CLOUD_SQL_INSTANCE",
    "settings": {
        "activationPolicy": "ALWAYS",
        "databaseFlags": [{"name": "cloudsql.iam_authentication", "value": "on"}],
        "ipConfiguration": {"ipv4Enabled": False, "sslMode": "ENCRYPTED_ONLY"},
    },
}
MYSQL_INSTANCE = {
    "name": "mysql-legacy",
    "region": "us-east4",
    "databaseVersion": "MYSQL_8_0",
    "state": "RUNNABLE",
    "instanceType": "CLOUD_SQL_INSTANCE",
    "settings": {"activationPolicy": "ALWAYS", "ipConfiguration": {"ipv4Enabled": True}},
}
STOPPED_INSTANCE = {
    "name": "pg-stopped",
    "databaseVersion": "POSTGRES_15",
    "state": "RUNNABLE",
    "instanceType": "CLOUD_SQL_INSTANCE",
    "settings": {"activationPolicy": "NEVER"},
}
EXTERNAL_INSTANCE = {"name": "onprem-source", "databaseVersion": "MYSQL_8_0", "instanceType": "ON_PREMISES_INSTANCE"}

# users.list leaves `type` out for a built-in user: BUILT_IN is the enum's zero value.
PG_DEFAULT_ADMIN = {"kind": "sql#user", "name": "postgres", "instance": "pg-main", "project": "proj-a", "host": ""}
PG_PASSWORD_USER = {
    "name": "legacy_app",
    "instance": "pg-main",
    "type": "BUILT_IN",
    "databaseRoles": ["cloudsqlsuperuser"],
    "passwordPolicy": {
        "allowedFailedAttempts": 5,
        "enableFailedAttemptsCheck": True,
        "passwordExpirationDuration": "7776000s",
        "status": {"locked": True, "passwordExpirationTime": "2027-01-15T00:00:00Z"},
    },
}
PG_IAM_USER = {"name": "ana@bitrip.example", "instance": "pg-main", "type": "CLOUD_IAM_USER"}
PG_IAM_SERVICE_ACCOUNT = {
    "name": "api@proj-a.iam",
    "instance": "pg-main",
    "type": "CLOUD_IAM_SERVICE_ACCOUNT",
    "databaseRoles": ["app_rw"],
}
PG_IAM_GROUP = {"name": "dba@bitrip.example", "instance": "pg-main", "type": "CLOUD_IAM_GROUP", "iamStatus": "ACTIVE"}
MYSQL_ROOT = {"name": "root", "host": "%", "instance": "mysql-legacy", "type": "BUILT_IN",
              "dualPasswordType": "NO_DUAL_PASSWORD", "password": "hunter2-not-for-evidence"}
MYSQL_IAM_USER = {"name": "ana", "host": "%", "instance": "mysql-legacy", "type": "CLOUD_IAM_USER",
                  "iamEmail": "ana@bitrip.example"}
SQLSERVER_USER = {"name": "reporting", "type": "BUILT_IN", "serverRoles": ["CustomerDbRootRole"],
                  "sqlserverUserDetails": {"disabled": True, "serverRoles": ["processadmin"]}}
ENTRA_USER = {"name": "ana@bitrip.example", "type": "ENTRAID_USER"}

PG_USERS = [PG_DEFAULT_ADMIN, PG_PASSWORD_USER, PG_IAM_USER, PG_IAM_SERVICE_ACCOUNT, PG_IAM_GROUP]
NOT_RUNNING = ApiError(400, "Invalid request: Invalid request since instance is not running.")


def users_of(instance: dict, *users: dict) -> list[dict]:
    engine = fetcher.engine_family(instance.get("databaseVersion"))
    return [fetcher.user_record(u, instance["name"], engine) for u in users]


def instance_with(instance: dict, users, reason=None) -> dict:
    record = fetcher.instance_record(instance)
    record.update(fetcher.user_facts(users, reason))
    return record


# --- pure transforms (no SDK) ---

def test_a_user_with_no_type_is_built_in_and_the_engines_default_admin_is_marked():
    record = fetcher.user_record(PG_DEFAULT_ADMIN, "pg-main", "POSTGRES")
    assert (record["type"], record["type_reported"]) == ("BUILT_IN", None)
    assert record["built_in"] is True and record["iam"] is False and record["default_admin"] is True
    assert record["host"] is None and record["instance"] == "pg-main"
    assert record["password_policy_reported"] is False and record["password_locked"] is None
    # The same name on another engine is an ordinary built-in user.
    assert fetcher.user_record({"name": "postgres"}, "m", "MYSQL")["default_admin"] is False
    assert fetcher.user_record({"name": "root", "host": "%"}, "m", "MYSQL")["default_admin"] is True
    assert fetcher.user_record({"name": "sqlserver"}, "s", "SQLSERVER")["default_admin"] is True


def test_iam_types_are_not_built_in_and_a_group_is_not_a_login():
    user, account, group = users_of(PG_INSTANCE, PG_IAM_USER, PG_IAM_SERVICE_ACCOUNT, PG_IAM_GROUP)
    assert (user["iam"], user["built_in"], user["iam_group"]) == (True, False, False)
    assert account["type"] == "CLOUD_IAM_SERVICE_ACCOUNT" and account["database_roles"] == ["app_rw"]
    assert (group["iam"], group["iam_group"], group["iam_status"]) == (True, True, "ACTIVE")
    for iam_type in ("CLOUD_IAM_GROUP_USER", "CLOUD_IAM_GROUP_SERVICE_ACCOUNT", "CLOUD_IAM_WORKFORCE_IDENTITY"):
        record = fetcher.user_record({"name": "x", "type": iam_type}, "pg-main", "POSTGRES")
        assert (record["iam"], record["iam_group"], record["built_in"]) == (True, False, False)
    # A user named like the default admin is only the default admin when it is built-in.
    assert fetcher.user_record({"name": "postgres", "type": "CLOUD_IAM_USER"}, "p", "POSTGRES")["default_admin"] is False


def test_a_type_that_is_neither_built_in_nor_iam_is_reported_as_itself():
    record = fetcher.user_record(ENTRA_USER, "mssql", "SQLSERVER")
    assert (record["type"], record["built_in"], record["iam"]) == ("ENTRAID_USER", False, False)


def test_password_policy_status_is_kept_and_sql_server_details_are_merged():
    record = fetcher.user_record(PG_PASSWORD_USER, "pg-main", "POSTGRES")
    assert record["password_policy_reported"] is True and record["password_locked"] is True
    assert record["password_expiration_time"] == "2027-01-15T00:00:00Z"
    assert record["password_expiration_duration"] == "7776000s"
    assert (record["failed_attempts_check_enabled"], record["allowed_failed_attempts"]) == (True, 5)
    assert record["disabled"] is None
    mssql = fetcher.user_record(SQLSERVER_USER, "mssql", "SQLSERVER")
    assert mssql["disabled"] is True and mssql["server_roles"] == ["CustomerDbRootRole", "processadmin"]
    assert fetcher.user_record(MYSQL_IAM_USER, "m", "MYSQL")["iam_email"] == "ana@bitrip.example"


def test_no_password_field_passes_through():
    leaky = {**MYSQL_ROOT, "password": "hunter2-not-for-evidence", "passwordHash": "$2b$12$abcdefgh",
             "passwordPolicy": {"status": {"locked": False}, "password": "nested-secret"}}
    record = fetcher.user_record(leaky, "mysql-legacy", "MYSQL")
    text = json.dumps(record)
    assert "hunter2" not in text and "$2b$" not in text and "nested-secret" not in text
    assert not [key for key in record if "password" in key and key not in {
        "dual_password_type", "password_policy_reported", "password_locked", "password_expiration_time",
        "password_expiration_duration", "password_verification_enabled"}]
    assert record["dual_password_type"] == "NO_DUAL_PASSWORD" and record["password_locked"] is False


def test_the_iam_authentication_flag_is_read_under_either_engines_name():
    assert fetcher.instance_record(PG_INSTANCE)["iam_authentication_enabled"] is True
    assert fetcher.instance_record(PG_INSTANCE)["iam_authentication_flag"] == "on"
    mysql_on = {**MYSQL_INSTANCE, "settings": {"databaseFlags": [{"name": "cloudsql_iam_authentication", "value": "On"}]}}
    assert fetcher.instance_record(mysql_on)["iam_authentication_enabled"] is True
    pg_off = {**PG_INSTANCE, "settings": {"databaseFlags": [{"name": "cloudsql.iam_authentication", "value": "off"}]}}
    assert fetcher.instance_record(pg_off)["iam_authentication_enabled"] is False
    plain = fetcher.instance_record(MYSQL_INSTANCE)
    assert (plain["iam_authentication_flag"], plain["iam_authentication_enabled"]) == (None, False)
    assert plain["activation_policy"] == "ALWAYS"
    # The existing security flag list is unchanged by the new field.
    assert "iam_authentication" not in " ".join(fetcher.instance_record(PG_INSTANCE)["security_flags"])


def test_user_counts_are_none_not_zero_when_the_list_was_not_read():
    unread = fetcher.user_facts(None, "instance_not_running")
    assert unread["users_readable"] is False and unread["users_unread_reason"] == "instance_not_running"
    assert unread["user_count"] is None and unread["built_in_user_count"] is None and unread["users_by_type"] is None
    assert fetcher.instance_record(PG_INSTANCE)["users_readable"] is False
    read = fetcher.user_facts(users_of(PG_INSTANCE, *PG_USERS))
    assert read["users_readable"] is True and read["user_count"] == 5
    assert read["users_by_type"] == {"BUILT_IN": 2, "CLOUD_IAM_GROUP": 1, "CLOUD_IAM_SERVICE_ACCOUNT": 1, "CLOUD_IAM_USER": 1}
    assert (read["built_in_user_count"], read["built_in_user_count_excluding_default_admin"]) == (2, 1)
    assert read["default_admin_user_present"] is True
    assert (read["iam_user_count"], read["iam_group_count"]) == (2, 1)
    empty = fetcher.user_facts([])
    assert empty["users_readable"] is True and empty["user_count"] == 0 and empty["default_admin_user_present"] is False


def test_summary_counts_users_over_the_instances_that_were_read():
    pg_users = users_of(PG_INSTANCE, *PG_USERS)
    mysql_users = users_of(MYSQL_INSTANCE, MYSQL_ROOT, MYSQL_IAM_USER)
    instances = [
        instance_with(PG_INSTANCE, pg_users),
        instance_with(MYSQL_INSTANCE, mysql_users),
        instance_with(STOPPED_INSTANCE, None, "instance_not_running"),
    ]
    summary = fetcher.summarize(instances, users=pg_users + mysql_users)
    assert summary["total_instances"] == 3
    assert (summary["instances_with_users_read"], summary["instances_with_users_unread"]) == (2, 1)
    assert summary["total_database_users"] == 7
    assert summary["database_users_by_type"] == {
        "BUILT_IN": 3, "CLOUD_IAM_GROUP": 1, "CLOUD_IAM_SERVICE_ACCOUNT": 1, "CLOUD_IAM_USER": 2}
    assert (summary["built_in_users"], summary["default_admin_users"]) == (3, 2)
    assert summary["built_in_users_excluding_default_admin"] == 1
    assert (summary["iam_users"], summary["iam_groups"]) == (3, 1)
    assert summary["instances_with_built_in_users_excluding_default_admin"] == 1
    assert summary["iam_authentication_instances"] == 1
    assert summary["iam_authentication_instances_with_built_in_users"] == 1
    assert summary["iam_authentication_instances_with_built_in_users_excluding_default_admin"] == 1


def test_an_iam_only_instance_has_no_finding_and_old_callers_still_get_a_summary():
    iam_only = users_of(PG_INSTANCE, PG_DEFAULT_ADMIN, PG_IAM_USER)
    summary = fetcher.summarize([instance_with(PG_INSTANCE, iam_only)], users=iam_only)
    assert summary["iam_authentication_instances_with_built_in_users"] == 1
    assert summary["iam_authentication_instances_with_built_in_users_excluding_default_admin"] == 0
    assert summary["built_in_users_excluding_default_admin"] == 0
    # summarize() as it was called before users were collected.
    before = fetcher.summarize([fetcher.instance_record(PG_INSTANCE)])
    assert before["total_instances"] == 1 and before["ssl_required_instances"] == 1
    assert (before["total_database_users"], before["instances_with_users_unread"]) == (0, 1)
    assert fetcher.summarize([])["instances_with_users_unread"] == 0


def test_only_the_stopped_instance_answer_is_tolerated():
    assert fetcher.instance_not_running(RuntimeError("Invalid request: Invalid request since instance is not running."))
    assert not fetcher.instance_not_running(RuntimeError("Permission 'cloudsql.users.list' denied"))
    assert not fetcher.instance_not_running(RuntimeError("Invalid request: instance does not exist"))


# --- main() through the discovery client (needs the gcp extra) ---

def route_instances(gcp_fake, *pages):
    return gcp_fake.on(r"/sql/v1beta4/projects/proj-a/instances\?", *pages)


def test_fixtures_use_fields_the_api_defines(gcp_fake):
    for version in ("v1beta4", "v1"):
        for instance in (PG_INSTANCE, MYSQL_INSTANCE, STOPPED_INSTANCE, EXTERNAL_INSTANCE):
            assert unknown_fields("sqladmin", version, "DatabaseInstance", instance) == []
        for user in (*PG_USERS, MYSQL_ROOT, MYSQL_IAM_USER, SQLSERVER_USER, ENTRA_USER):
            assert unknown_fields("sqladmin", version, "User", user) == []
        assert unknown_fields("sqladmin", version, "UsersListResponse", {"kind": "sql#usersList", "items": PG_USERS}) == []


def test_main_lists_the_users_of_every_instance(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/instances/pg-main/users", {"kind": "sql#usersList", "items": PG_USERS})
    gcp_fake.on(r"/instances/mysql-legacy/users", {"items": [MYSQL_ROOT, MYSQL_IAM_USER]})
    route_instances(gcp_fake, {"items": [PG_INSTANCE], "nextPageToken": "page2"}, {"items": [MYSQL_INSTANCE, EXTERNAL_INSTANCE]})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path, environment="prod")
    assert (code, status) == (0, None)
    assert gcp_fake.method_ids == ["sql.instances.list", "sql.instances.list", "sql.users.list", "sql.users.list"]
    assert "pageToken=page2" in gcp_fake.calls[1]
    # No call is made for the external source instance, and none went unanswered.
    assert not [c for c in gcp_fake.calls if "onprem-source" in c] and gcp_fake.unrouted == []

    users = evidence["results"]["database_users"]
    assert [(u["instance"], u["name"]) for u in users] == [
        ("mysql-legacy", "ana"), ("mysql-legacy", "root"),
        ("pg-main", "ana@bitrip.example"), ("pg-main", "api@proj-a.iam"), ("pg-main", "dba@bitrip.example"),
        ("pg-main", "legacy_app"), ("pg-main", "postgres"),
    ]
    assert "hunter2" not in json.dumps(evidence)

    by_name = {i["name"]: i for i in evidence["results"]["instances"]}
    assert list(by_name) == ["mysql-legacy", "onprem-source", "pg-main"]
    assert by_name["pg-main"]["users_readable"] is True and by_name["pg-main"]["user_count"] == 5
    assert by_name["pg-main"]["built_in_user_count_excluding_default_admin"] == 1
    assert by_name["mysql-legacy"]["built_in_user_count_excluding_default_admin"] == 0
    assert by_name["onprem-source"]["users_readable"] is False
    assert by_name["onprem-source"]["users_unread_reason"] == "external_source_instance"
    assert by_name["onprem-source"]["user_count"] is None

    summary = evidence["summary"]
    assert summary["cloud_sql_api_readable"] is True and summary["total_instances"] == 3
    assert (summary["instances_with_users_read"], summary["instances_with_users_unread"]) == (2, 1)
    assert (summary["total_database_users"], summary["built_in_users"], summary["iam_users"]) == (7, 3, 3)
    assert summary["iam_authentication_instances_with_built_in_users_excluding_default_admin"] == 1
    metadata = evidence["metadata"]
    assert (metadata["project"], metadata["environment"]) == ("proj-a", "prod")
    assert metadata["partial_failure"] is False and metadata["api_failures"] == []
    assert "skipped_calls" not in metadata
    assert (tmp_path / "evidence" / "gcp_cloud_sql_network_configuration_proj-a.json").exists()


def test_a_stopped_instance_is_recorded_as_unread_not_as_having_no_users(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/instances/pg-stopped/users", NOT_RUNNING)
    gcp_fake.on(r"/instances/pg-main/users", {"items": PG_USERS})
    route_instances(gcp_fake, {"items": [PG_INSTANCE, STOPPED_INSTANCE]})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None) and gcp_fake.unrouted == []
    stopped = next(i for i in evidence["results"]["instances"] if i["name"] == "pg-stopped")
    assert (stopped["users_readable"], stopped["users_unread_reason"]) == (False, "instance_not_running")
    assert stopped["activation_policy"] == "NEVER" and stopped["built_in_user_count"] is None
    assert [s["operation"] for s in evidence["metadata"]["skipped_calls"]] == ["sqladmin.users.list (pg-stopped)"]
    assert evidence["metadata"]["partial_failure"] is False
    assert evidence["summary"]["instances_with_users_unread"] == 1 and evidence["summary"]["total_database_users"] == 5


def test_an_api_that_was_never_enabled_is_evidence_not_a_failure(gcp_fake, monkeypatch, tmp_path):
    route_instances(gcp_fake, service_disabled("sqladmin.googleapis.com"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    assert gcp_fake.method_ids == ["sql.instances.list"]
    assert evidence["summary"]["cloud_sql_api_readable"] is False
    assert evidence["results"] == {"instances": [], "database_users": []}
    assert evidence["summary"]["total_database_users"] == 0 and evidence["summary"]["instances_with_users_read"] == 0
    assert [s["operation"] for s in evidence["metadata"]["skipped_calls"]] == ["sqladmin.instances.list"]


def test_a_denied_user_list_fails_the_run_and_says_why(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/users", permission_denied("cloudsql.users.list", "projects/proj-a/instances/pg-main"))
    route_instances(gcp_fake, {"items": [PG_INSTANCE]})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert status["code"] == "not_authorized" and "sqladmin.users.list (pg-main)" in status["error"]
    assert evidence["metadata"]["partial_failure"] is True
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["sqladmin.users.list (pg-main)"]
    instance = evidence["results"]["instances"][0]
    assert (instance["users_readable"], instance["users_unread_reason"]) == (False, "api_error")
    # The instance evidence that was read is still written.
    assert instance["ssl_required"] is True and evidence["summary"]["total_instances"] == 1


def test_a_user_list_that_fails_part_way_leaves_no_count_that_reads_as_complete(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(r"/instances/mysql-legacy/users", {"items": [MYSQL_ROOT]})
    gcp_fake.on(r"/instances/pg-main/users", permission_denied("cloudsql.users.list"))
    route_instances(gcp_fake, {"items": [PG_INSTANCE, MYSQL_INSTANCE]})
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    by_name = {i["name"]: i for i in evidence["results"]["instances"]}
    assert by_name["mysql-legacy"]["user_count"] == 1
    assert by_name["pg-main"]["user_count"] is None and by_name["pg-main"]["built_in_user_count"] is None
    assert [u["instance"] for u in evidence["results"]["database_users"]] == ["mysql-legacy"]
    summary = evidence["summary"]
    assert (summary["instances_with_users_read"], summary["instances_with_users_unread"]) == (1, 1)
    # The IAM instance could not be read, so it is not counted as free of built-in users by a 0 on its own record.
    assert summary["iam_authentication_instances"] == 1 and by_name["pg-main"]["users_readable"] is False


def test_a_denied_instance_list_reads_no_users(gcp_fake, monkeypatch, tmp_path):
    route_instances(gcp_fake, {"items": [PG_INSTANCE], "nextPageToken": "page2"},
                    permission_denied("cloudsql.instances.list"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized"
    assert evidence["results"] == {"instances": [], "database_users": []}
    assert evidence["summary"]["cloud_sql_api_readable"] is False
    assert "sql.users.list" not in gcp_fake.method_ids


# --- review r6 ---

def test_a_mysql_root_user_at_another_host_is_not_the_default_admin():
    # Cloud SQL creates root@%. root@10.0.0.5 is an account someone added, with its own password.
    extra_root = {"name": "root", "host": "10.0.0.5", "type": "BUILT_IN"}
    default_root, added_root = users_of(MYSQL_INSTANCE, MYSQL_ROOT, extra_root)
    assert default_root["default_admin"] is True and added_root["default_admin"] is False
    # MySQL reads an empty host as any host, so it is the same account as root@%.
    assert fetcher.user_record({"name": "root", "host": ""}, "m", "MYSQL")["default_admin"] is True
    assert fetcher.user_record({"name": "root"}, "m", "MYSQL")["default_admin"] is True
    facts = fetcher.user_facts([default_root, added_root])
    assert (facts["built_in_user_count"], facts["built_in_user_count_excluding_default_admin"]) == (2, 1)
    summary = fetcher.summarize([instance_with(MYSQL_INSTANCE, [default_root, added_root])], users=[default_root, added_root])
    assert (summary["default_admin_users"], summary["built_in_users_excluding_default_admin"]) == (1, 1)
    assert summary["instances_with_built_in_users_excluding_default_admin"] == 1
    # PostgreSQL and SQL Server users have no host: the name alone decides, as before.
    assert fetcher.user_record({"name": "postgres", "host": ""}, "p", "POSTGRES")["default_admin"] is True


def test_a_malformed_user_fails_the_run_with_evidence_written_instead_of_crashing(gcp_fake, monkeypatch, tmp_path):
    # Names of two types cannot be sorted against each other; this used to raise outside the guard.
    for number, odd in enumerate(({"name": 7}, {"name": ["x"]}, {"name": "a", "host": 5}, {"name": {"x": 1}, "type": 3})):
        fake = type(gcp_fake)()
        fake.on(r"/users", {"items": [odd, *PG_USERS, "not-a-user", None]})
        route_instances(fake, {"items": [PG_INSTANCE]})
        out = tmp_path / str(number)
        out.mkdir()
        code, evidence, _status = fake.run_main(fetcher, monkeypatch, out)
        assert code in (0, 1) and evidence is not None
        instance = evidence["results"]["instances"][0]
        if code == 0:
            # Every item is still counted, and one with no type is counted as a built-in user.
            assert instance["user_count"] == 8 and instance["built_in_user_count"] >= 4
        else:
            assert instance["users_readable"] is False and evidence["metadata"]["partial_failure"] is True


def test_a_user_list_that_names_a_next_page_is_not_taken_for_the_whole_list(gcp_fake, monkeypatch, tmp_path):
    # users.list has no pageToken parameter today and documents nextPageToken as unused. If Google ever pages it,
    # the first page alone must not be counted as every user of the instance.
    gcp_fake.on(r"/instances/pg-main/users", {"items": [PG_IAM_USER], "nextPageToken": "more"})
    route_instances(gcp_fake, {"items": [PG_INSTANCE]})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and "sqladmin.users.list (pg-main)" in status["error"] and "nextPageToken" in status["error"]
    instance = evidence["results"]["instances"][0]
    assert (instance["users_readable"], instance["users_unread_reason"]) == (False, "api_error")
    assert instance["built_in_user_count"] is None and evidence["results"]["database_users"] == []
    assert evidence["summary"]["instances_with_users_unread"] == 1

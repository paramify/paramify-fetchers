"""wazuh_agent_coverage, and the shared client: paging, limited users, partial answers, sign-in, versions and settings."""

import pytest
import requests

from tests.wazuh_fake import (
    RIGHTS,
    FakeWazuh,
    Harness,
    Response,
    error,
    items,
    partial,
    unreachable,
)

MONITOR = {"/manager/configuration/monitor/global": items({"monitord": {"agents_disconnection_time": 900}}),
           "/manager/configuration/monitor/internal": items({"monitord": {"delete_old_agents": 0}})}


def agent(i, name, status="active", version="Wazuh v4.14.12", **more):
    seen = {} if status == "never_connected" else {"version": version, "lastKeepAlive": "2020-01-01T00:00:00+00:00"}
    return {"id": f"{i:03}", "name": name, "status": status, "group_config_status": "synced", **seen, **more}


SERVER = {**agent(0, "server"), "lastKeepAlive": "9999-12-31T23:59:59+00:00"}
AGENTS = [SERVER, agent(1, "good"), agent(2, "old", version="Wazuh v4.9.2", group_config_status="not synced"), agent(3, "stopped", "disconnected"),
          agent(4, "never", "never_connected"), agent(5, "GOOD", "never_connected")]


@pytest.fixture
def harness(monkeypatch, tmp_path):
    return Harness(monkeypatch, tmp_path, "agent_coverage")


def test_counts_and_expected_hosts(harness, monkeypatch, assert_summary_documented):
    monkeypatch.setenv("WAZUH_MAX_SILENT_HOURS", "24")
    monkeypatch.setenv("WAZUH_EXPECTED_HOSTS", "Good, stopped\nmissing")
    code, evidence = harness.run(FakeWazuh({"/agents": AGENTS, **MONITOR}))
    assert code == 0
    assert_summary_documented("wazuh/agent_coverage", evidence["summary"])
    assert evidence["summary"] == {
        "server_version": "4.14.12", "agents_enrolled": 5, "agents_active": 2, "agents_disconnected": 1, "agents_pending": 0,
        "agents_never_connected": 2, "disconnected_after_seconds": 900, "disconnected_agents_deleted_after_minutes": 0,
        "max_silent_hours": 24, "agents_silent_too_long": 3, "agents_version_known": 3, "agents_older_than_server": 1, "agents_version_unknown": 2,
        "active_agents_group_settings_not_synced": 1, "names_used_more_than_once": 1, "expected_hosts": 3,
        "expected_hosts_not_enrolled": 1, "expected_hosts_not_active": 2, "agents_not_expected": 2}
    assert evidence["results"]["expected_hosts_not_enrolled"] == ["missing"]


def test_nothing_is_judged_without_settings(harness):
    code, evidence = harness.run(FakeWazuh({"/agents": AGENTS, **MONITOR}))
    assert code == 0
    for field in ("agents_silent_too_long", "expected_hosts", "expected_hosts_not_enrolled", "expected_hosts_not_active", "agents_not_expected"):
        assert evidence["summary"][field] is None


def test_reads_every_page(harness):
    server = FakeWazuh({"/agents": [agent(i, f"a{i}") for i in range(1, 1202)], **MONITOR})
    code, evidence = harness.run(server)
    assert (code, evidence["summary"]["agents_enrolled"], server.count("/agents")) == (0, 1201, 3)


@pytest.mark.parametrize("rights", [
    {"agent:group:web": "allow"}, {}, {"agent:id:*": "allow", "agent:id:001": "deny"}])
def test_a_user_that_sees_some_agents_fails(harness, rights):
    code, evidence = harness.run(FakeWazuh({"/agents": AGENTS, **MONITOR}, rights={**RIGHTS, "agent:read": rights}))
    assert code == 1 and evidence["summary"]["agents_enrolled"] is None and evidence["results"]["agents"] is None
    assert harness.status()["code"] == "not_authorized"


def test_black_mode_allows_what_nobody_denies(harness):
    code, evidence = harness.run(FakeWazuh({"/agents": AGENTS, **MONITOR}, rights={"rbac_mode": "black"}))
    assert (code, evidence["summary"]["agents_enrolled"]) == (0, 5)


@pytest.mark.parametrize("answer, code", [
    (partial(1701, "Agent does not exist"), "partial_failure"), (partial(4000, "Permission denied"), "not_authorized"),
    (Response(200, {"error": 0, "data": {**items(agent(1, "a")), "total_affected_items": 9}}), "partial_failure"),
    (Response(200, {"error": 0}), "partial_failure"), (Response(200), "partial_failure"), (Response(302), "partial_failure"),
    (Response(429, {"error": 6001, "detail": "Maximum number of requests per minute reached"}), "rate_limited"),
    (error(403, 4000, "Permission denied"), "not_authorized"), (Response(500), "partial_failure"), (unreachable(), "target_unreachable"),
    (items({"id": "001", "name": "no-status"}), "partial_failure"), (items(agent(1, "a", "lost")), "partial_failure")])
def test_an_incomplete_list_fails(harness, answer, code):
    exit_code, evidence = harness.run(FakeWazuh({"/agents": answer, **MONITOR}))
    assert exit_code == 1 and evidence["metadata"]["partial_failure"] is True and harness.status()["code"] == code
    if code != "partial_failure" or "status this fetcher" not in harness.status()["error"]:
        assert evidence["summary"]["agents_enrolled"] is None


def test_waits_for_the_request_limit(harness):
    server = FakeWazuh({"/agents": (Response(429, {"error": 6001}), Response(429, {"error": 6001}), items(agent(1, "a"))), **MONITOR})
    assert harness.run(server)[0] == 0 and server.count("/agents") == 3


def test_signs_in_again_when_the_token_ends(harness):
    server = FakeWazuh({"/agents": (Response(401, {"detail": "Invalid token"}), items(agent(1, "a"))), **MONITOR})
    assert harness.run(server)[0] == 0 and server.count("/security/user/authenticate") == 2


@pytest.mark.parametrize("answer, code", [(Response(401, {"detail": "Invalid credentials"}), "auth_failed"), ({}, "partial_failure"),
                                          (requests.exceptions.SSLError("x"), "target_unreachable")])
def test_no_sign_in(harness, answer, code):
    exit_code, evidence = harness.run(FakeWazuh({"/security/user/authenticate": answer}))
    assert exit_code == 1 and set(evidence["summary"].values()) == {None} and harness.status()["code"] == code


@pytest.mark.parametrize("name, value", [
    ("WAZUH_API_URL", "http://wazuh.example.com:55000"), ("WAZUH_API_URL", "https://user:secret@wazuh.example.com"),
    ("WAZUH_API_URL", "https://user:secret/1@wazuh.example.com"), ("WAZUH_API_URL", "https://user:secret#1@wazuh.example.com"), ("WAZUH_API_PASSWORD", ""),
    ("WAZUH_CA_BUNDLE", "/no/such/file"), ("WAZUH_MAX_SILENT_HOURS", "0"), ("WAZUH_MAX_SILENT_HOURS", "1.5")])
def test_bad_settings(harness, monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    code, evidence = harness.run(FakeWazuh({"/agents": AGENTS, **MONITOR}))
    assert code == 1 and harness.status()["code"] == "bad_config" and set(evidence["summary"].values()) == {None}
    assert "secret" not in harness.text


def test_monitor_settings_missing(harness):
    code, evidence = harness.run(FakeWazuh({"/agents": AGENTS, "/manager/configuration/monitor/global": items({"monitord": {}})}))
    assert code == 1 and evidence["summary"]["disconnected_after_seconds"] is None and evidence["summary"]["agents_enrolled"] == 5


def test_cluster_reads_the_master(harness):
    server = FakeWazuh({
        "/agents": AGENTS, "/cluster/status": {"enabled": "yes", "running": "yes"},
        "/cluster/nodes": [{"name": "w 1", "type": "worker"}, {"name": "m1", "type": "master"}],
        "/cluster/m1/configuration/monitor/global": items({"monitord": {"agents_disconnection_time": 60}}),
        "/cluster/m1/configuration/monitor/internal": items({"monitord": {"delete_old_agents": 5}})})
    code, evidence = harness.run(server)
    assert (code, evidence["summary"]["disconnected_agents_deleted_after_minutes"]) == (0, 5)


def test_wazuh_5(harness):
    row = {"id": "512", "name": "five", "status": "active", "version": "v5.0.0", "lastKeepAlive": "2026-12-31T06:14:23+00:00"}
    server = FakeWazuh({"/agents": [row], "/cluster/nodes": [{"name": "manager", "type": "master"}],
                        "/cluster/manager/configuration/request/global": items({"global": {"agents_disconnection_time": "15m"}})}, version="5.0.0")
    code, evidence = harness.run(server)
    summary = evidence["summary"]
    assert (code, summary["agents_active"], summary["disconnected_after_seconds"]) == (0, 1, 900)
    assert summary["active_agents_group_settings_not_synced"] is None and summary["disconnected_agents_deleted_after_minutes"] is None
    assert set(evidence["metadata"]["unavailable"]) == {"active_agents_group_settings_not_synced", "disconnected_agents_deleted_after_minutes"}


@pytest.mark.parametrize("version", ["3.13.6", "6.0.0", "unknown"])
def test_other_versions_are_refused(harness, version):
    code, evidence = harness.run(FakeWazuh({"/agents": AGENTS, **MONITOR}, version=version))
    assert code == 1 and version in harness.status()["error"] and set(evidence["summary"].values()) == {None}


def test_tls_name(harness, monkeypatch):
    monkeypatch.setenv("WAZUH_TLS_SERVER_NAME", "localhost")
    server = FakeWazuh({"/agents": AGENTS, **MONITOR})
    assert harness.run(server)[0] == 0 and server.mounted
    pool = harness.client.NamedTls("localhost").poolmanager.connection_pool_kw
    assert (pool["assert_hostname"], pool["server_hostname"]) == ("localhost", "localhost")

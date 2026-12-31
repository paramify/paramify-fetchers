"""wazuh_detection_settings: processes, alert files, outputs without their keys, and replaced rules."""

import pytest

from tests.wazuh_fake import RIGHTS, FakeWazuh, Harness, error, items, partial

RUNNING = {p: "running" for p in ("wazuh-analysisd", "wazuh-remoted", "wazuh-db", "wazuh-monitord", "wazuh-modulesd", "wazuh-integratord",
                                  "wazuh-csyslogd")}
NO_SOCKET = partial(1121, "Error connecting with socket")


def rule(i, level, **more):
    return {"id": i, "level": level, "status": "enabled", "filename": "a.xml", "relative_dirname": "ruleset/rules", "details": {}, **more}


CUSTOM = {"filename": "local_rules.xml", "relative_dirname": "etc/rules"}
RULES = [rule(1, 0), rule(2, 9, details={"noalert": "1"}), rule(3, 10), rule(3, 0, details={"overwrite": "yes"}, **CUSTOM),
         rule(4, 7, status="disabled"), rule(5, 5), rule(100001, 5, **CUSTOM)]


def node(path="/manager", processes=None, **changed):
    general = {"jsonout_output": "yes", "alerts_log": "yes", "logall": "no", "logall_json": "no", "email_notification": "no"}
    settings = {
        "analysis/global": {"global": {**general, **changed.get("general", {})}},
        "analysis/alerts": {"alerts": {"log_alert_level": changed.get("level", 3), "email_alert_level": 12}},
        "analysis/active_response": {"active-response": [{"command": "firewall-drop", "rules_id": "5763", "location": "REMOTE_AGENT"}]},
        "monitor/internal": {"monitord": {"sign": changed.get("sign", 1), "keep_log_days": 31}},
        "wmodules/wmodules": {"wmodules": [{}, {"vulnerability-detection": {"enabled": changed.get("scanner", "yes")}}]},
        "integrator/integration": {"integration": [{"name": "slack", "level": 10, "hook_url": "SECRET-HOOK", "api_key": "SECRET-KEY", "options": "SECRET"}]},
        "csyslog/csyslog": {"syslog_output": [{"server": "192.0.2.10", "port": 514, "level": 7}]}}
    return {**{f"{path}/configuration/{k}": items(v) for k, v in settings.items()}, f"{path}/status": items(processes or RUNNING),
            f"{path}/stats/analysisd": items({"events_received": 100.0, "events_dropped": 0.0, "alerts_written": 7.0})}


ROUTES = {**node(), "/rules": RULES}


@pytest.fixture
def harness(monkeypatch, tmp_path):
    return Harness(monkeypatch, tmp_path, "detection_settings")


def test_counts_without_keys(harness, assert_summary_documented):
    code, evidence = harness.run(FakeWazuh(ROUTES))
    assert code == 0
    assert_summary_documented("wazuh/detection_settings", evidence["summary"])
    assert evidence["summary"] == {
        "nodes": 1, "nodes_with_a_needed_process_stopped": 0, "nodes_not_writing_json_alerts": 0, "nodes_keeping_every_event": 0,
        "nodes_not_hashing_daily_files": 0, "nodes_without_vulnerability_detection": 0, "events_received": 100, "events_dropped": 0,
        "alerts_written": 7, "lowest_alert_level": 3, "nodes_sending_alerts_nowhere": 0, "nodes_sending_email": 0, "integrations": 1,
        "integrations_that_only_look_up": [], "integrations_not_known": [],
        "syslog_outputs": 1, "active_responses": 1, "rules_enabled": 5, "rules_disabled": 1, "rules_that_can_alert": 2, "custom_rules": 2,
        "built_in_rules_replaced": 1, "built_in_rules_silenced": 1}
    assert "SECRET" not in harness.text
    assert [r["id"] for r in evidence["results"]["custom_and_disabled_rules"]] == [3, 4, 100001]


def test_bad_settings(harness):
    quiet = {**RUNNING, "wazuh-integratord": "stopped", "wazuh-csyslogd": "stopped", "wazuh-remoted": "failed"}
    bad = node(processes=quiet, general={"jsonout_output": "no", "logall_json": "yes"}, level=12, sign=0, scanner="no")
    closed = {f"/manager/configuration/{p}": NO_SOCKET for p in ("integrator/integration", "csyslog/csyslog")}
    code, evidence = harness.run(FakeWazuh({**bad, **closed, "/rules": RULES}))
    summary = evidence["summary"]
    assert code == 0
    for field in ("nodes_with_a_needed_process_stopped", "nodes_not_writing_json_alerts", "nodes_keeping_every_event", "nodes_not_hashing_daily_files",
                  "nodes_without_vulnerability_detection", "nodes_sending_alerts_nowhere"):
        assert summary[field] == 1, field
    assert (summary["integrations"], summary["rules_that_can_alert"], summary["built_in_rules_silenced"]) == (0, 0, 0)


@pytest.mark.parametrize("level, details, silenced, can_alert", [
    (10, {"noalert": "1"}, 1, 0), (10, {"noalert": "0"}, 0, 1), (10, {"options": "no_log"}, 1, 0), (10, {"options": ["no_full_log", "no_log"]}, 1, 0),
    (1, {"options": "log_alert"}, 0, 1), (0, {"options": "log_alert"}, 1, 0), (2, {}, 1, 0), (3, {}, 0, 1)])
def test_silenced_rule(harness, level, details, silenced, can_alert):
    replacement = rule(3, level, details={"overwrite": "yes", **details}, **CUSTOM)
    summary = harness.run(FakeWazuh({**node(), "/rules": [rule(3, 10), replacement]}))[1]["summary"]
    assert (summary["built_in_rules_replaced"], summary["built_in_rules_silenced"], summary["rules_that_can_alert"]) == (1, silenced, can_alert)


def test_silenced_on_one_node_only(harness):
    server = FakeWazuh({"/cluster/status": {"enabled": "yes"}, "/cluster/nodes": [{"name": "m1", "type": "master"}, {"name": "w1", "type": "worker"}],
                        **node("/cluster/m1"), **node("/cluster/w1", level=10), "/rules": [rule(3, 7), rule(3, 0, details={"overwrite": "yes"}, **CUSTOM)]})
    assert harness.run(server)[1]["summary"]["built_in_rules_silenced"] == 1


@pytest.mark.parametrize("first, last, silenced", [(12, 0, 1), (0, 12, 0)])
def test_the_last_replacement_by_file_name_counts(harness, first, last, silenced):
    def custom(level, name):
        return rule(3, level, details={"overwrite": "yes"}, **{**CUSTOM, "filename": name})
    summary = harness.run(FakeWazuh({**node(), "/rules": [rule(3, 10), custom(last, "z.xml"), custom(first, "a.xml")]}))[1]["summary"]
    assert (summary["built_in_rules_replaced"], summary["built_in_rules_silenced"]) == (1, silenced)


def test_an_id_twice_in_one_file_is_read(harness):
    code, evidence = harness.run(FakeWazuh({**node(), "/rules": [rule(3, 10), rule(100001, 5, **CUSTOM), rule(100001, 5, **CUSTOM)]}))
    assert code == 0 and evidence["summary"]["custom_rules"] == 2


def test_overwrite_no_replaces_nothing(harness):
    summary = harness.run(FakeWazuh({**node(), "/rules": [rule(3, 10), rule(3, 0, details={"overwrite": "no"}, **CUSTOM)]}))[1]["summary"]
    assert (summary["built_in_rules_replaced"], summary["built_in_rules_silenced"]) == (0, 0)


@pytest.mark.parametrize("names, nowhere, lookups, unknown", [
    (["virustotal"], 1, ["virustotal"], []), (["maltiverse", "virustotal"], 1, ["maltiverse", "virustotal"], []),
    (["custom-soc"], None, [], ["custom-soc"]), (["custom-soc", "slack"], 0, [], ["custom-soc"]), (["shuffle"], 0, [], [])])
def test_only_integrations_that_send_count(harness, names, nowhere, lookups, unknown):
    routes = node(processes={**RUNNING, "wazuh-csyslogd": "stopped"})
    routes["/manager/configuration/integrator/integration"] = items({"integration": [{"name": n, "api_key": "SECRET"} for n in names]})
    code, evidence = harness.run(FakeWazuh({**routes, "/rules": RULES}))
    summary = evidence["summary"]
    assert (code, summary["nodes_sending_alerts_nowhere"], summary["integrations_that_only_look_up"], summary["integrations_not_known"]) == (
        0, nowhere, lookups, unknown)
    assert ("nodes_sending_alerts_nowhere" in evidence["metadata"]["unavailable"]) == (nowhere is None)


@pytest.mark.parametrize("modules, off", [
    ([{"vulnerability-detector": {"enabled": "yes"}}], 0), ([{"vulnerability-detector": {"enabled": "no"}}], 1), ([{"sca": {}}], None)])
def test_vulnerability_detection_name(harness, modules, off):
    routes = {**ROUTES, "/manager/configuration/wmodules/wmodules": items({"wmodules": modules})}
    assert harness.run(FakeWazuh(routes))[1]["summary"]["nodes_without_vulnerability_detection"] == off


@pytest.mark.parametrize("notification, process, sends", [("yes", "running", 1), ("yes", "stopped", 0), ("no", "running", 0)])
def test_email_needs_the_setting_and_the_process(harness, notification, process, sends):
    routes = node(processes={**RUNNING, "wazuh-maild": process}, general={"email_notification": notification})
    assert harness.run(FakeWazuh({**routes, "/rules": RULES}))[1]["summary"]["nodes_sending_email"] == sends


@pytest.mark.parametrize("path, answer, lost", [
    ("/manager/status", NO_SOCKET, ("nodes_with_a_needed_process_stopped", "integrations", "nodes_sending_email", "nodes_sending_alerts_nowhere")),
    ("/manager/configuration/analysis/global", NO_SOCKET, ("nodes_not_writing_json_alerts", "nodes_keeping_every_event", "nodes_sending_email")),
    ("/manager/configuration/analysis/alerts", NO_SOCKET, ("lowest_alert_level", "rules_that_can_alert", "built_in_rules_silenced")),
    ("/manager/configuration/monitor/internal", NO_SOCKET, ("nodes_not_hashing_daily_files",)),
    ("/manager/configuration/wmodules/wmodules", NO_SOCKET, ("nodes_without_vulnerability_detection",)),
    ("/manager/configuration/integrator/integration", NO_SOCKET, ("integrations",)),
    ("/manager/configuration/analysis/global", items({"global": {"alerts_log": "yes"}}), ("nodes_not_writing_json_alerts",)),
    ("/manager/configuration/analysis/alerts", items({"alerts": {}}), ("lowest_alert_level", "rules_that_can_alert")),
    ("/manager/stats/analysisd", items({"events_received": 1}), ("events_received", "alerts_written")),
    ("/rules", error(403, 4000, "Permission denied"), ("rules_enabled", "custom_rules")),
    ("/rules", [rule(1, 3, status="other")], ("rules_enabled",)),
    ("/cluster/status", {}, ("nodes", "alerts_written", "rules_that_can_alert"))])
def test_a_failed_read_gives_null(harness, path, answer, lost):
    code, evidence = harness.run(FakeWazuh({**ROUTES, path: answer}))
    assert code == 1 and {evidence["summary"][k] for k in lost} == {None} and evidence["metadata"]["partial_failure"] is True


def test_every_node_of_a_cluster(harness):
    server = FakeWazuh({"/cluster/status": {"enabled": "yes"}, "/cluster/nodes": [{"name": "m1", "type": "master"}, {"name": "w1", "type": "worker"}],
                        **node("/cluster/m1"), **node("/cluster/w1", level=6), "/rules": RULES})
    code, evidence = harness.run(server)
    summary = evidence["summary"]
    assert (code, summary["nodes"], summary["events_received"], summary["lowest_alert_level"], summary["rules_that_can_alert"]) == (0, 2, 200, 6, 0)


def test_a_user_that_sees_some_nodes_or_rules_fails(harness):
    limited = {**RIGHTS, "cluster:read": {"node:id:m1": "allow"}, "rules:read": {"rule:file:a.xml": "allow"}}
    server = FakeWazuh({**ROUTES, "/cluster/status": {"enabled": "yes"}}, rights=limited)
    code, evidence = harness.run(server)
    assert code == 1 and set(evidence["summary"].values()) == {None} and harness.status()["code"] == "not_authorized"


def test_wazuh_5_is_refused(harness):
    code, evidence = harness.run(FakeWazuh(ROUTES, version="5.0.0"))
    assert code == 1 and "5.0.0" in harness.status()["error"] and set(evidence["summary"].values()) == {None}

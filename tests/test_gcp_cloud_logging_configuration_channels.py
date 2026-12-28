"""gcp_cloud_logging_configuration 0.2.0: notification channels, where each alert policy delivers, and change alerts."""

from __future__ import annotations

import json

import pytest

from tests.gcp_fake import load_fetcher

fetcher = load_fetcher("cloud_logging_configuration")

P = "projects/proj-a"
# Label values, or parts of them, that must never be written: tokens, passwords, a mailbox name, a full phone number.
SECRETS = ("s3cr3t-token", "hunter2", "pd-integration-key", "xoxb-slack-token", "basic-user", "path-secret", "jane.doe",
           "(555)", "000-1234")

# GAPIC to_dict() shape: snake_case, and `type_` for the proto field `type`.
EMAIL = {"name": f"{P}/notificationChannels/101", "type_": "email", "display_name": "Incident response",
         "description": "IR on-call list", "labels": {"email_address": "Jane.Doe@Corp.Example.com"}, "enabled": True,
         "verification_status": "VERIFIED", "user_labels": {"team": "ir"}}
SMS = {"name": f"{P}/notificationChannels/102", "type_": "sms", "display_name": "On-call phone",
       "labels": {"number": "+1 (555) 000-1234"}, "enabled": True, "verification_status": "UNVERIFIED"}
WEBHOOK_TOKEN = {"name": f"{P}/notificationChannels/103", "type_": "webhook_tokenauth", "display_name": "Pager hook",
                 "labels": {"url": "https://hooks.example.net/path-secret/alert?auth_token=s3cr3t-token"},
                 "enabled": True, "verification_status": "VERIFICATION_STATUS_UNSPECIFIED"}
WEBHOOK_BASIC = {"name": f"{P}/notificationChannels/104", "type_": "webhook_basicauth", "display_name": "Legacy hook",
                 "labels": {"url": "https://basic-user:hunter2@legacy.example.org:8443/in", "username": "basic-user",
                            "password": "hunter2"},
                 "enabled": False, "verification_status": "VERIFICATION_STATUS_UNSPECIFIED"}
PAGERDUTY = {"name": f"{P}/notificationChannels/105", "type_": "pagerduty", "display_name": "PagerDuty: platform",
             "labels": {"service_key": "pd-integration-key"}, "enabled": True,
             "verification_status": "VERIFICATION_STATUS_UNSPECIFIED"}
SLACK = {"name": f"{P}/notificationChannels/106", "type_": "slack", "display_name": "Slack #sec-alerts",
         "labels": {"auth_token": "xoxb-slack-token", "channel_name": "#sec-alerts"}, "enabled": True,
         "verification_status": "VERIFICATION_STATUS_UNSPECIFIED"}
PUBSUB = {"name": f"{P}/notificationChannels/107", "type_": "pubsub", "display_name": "SIEM topic",
          "labels": {"topic": "projects/proj-a/topics/alerts"}, "enabled": True,
          "verification_status": "VERIFICATION_STATUS_UNSPECIFIED"}
ALL_CHANNELS = (EMAIL, SMS, WEBHOOK_TOKEN, WEBHOOK_BASIC, PAGERDUTY, SLACK, PUBSUB)

AUDIT_FILTER = 'protoPayload.methodName="SetIamPolicy" AND protoPayload.serviceData.policyDelta.auditConfigDeltas:*'
OWNER_FILTER = ('protoPayload.serviceName="cloudresourcemanager.googleapis.com" AND '
                'protoPayload.serviceData.policyDelta.bindingDeltas.action="ADD"')

AUDIT_METRIC = {"name": "audit-config-changes", "filter": AUDIT_FILTER,
                "metric_descriptor": {"type": "logging.googleapis.com/user/audit-config-changes"}}
OWNER_METRIC = {"name": "owner-changes", "filter": OWNER_FILTER, "disabled": True}


def metric_policy(display_name, metric, channels, enabled=True):
    return {"name": f"{P}/alertPolicies/{display_name}", "display_name": display_name, "enabled": enabled,
            "conditions": [{"condition_threshold": {
                "filter": f'metric.type="logging.googleapis.com/user/{metric}" AND resource.type="global"'}}],
            "notification_channels": channels}


AUDIT_POLICY = metric_policy("Audit config changed", "audit-config-changes",
                             [f"{P}/notificationChannels/101", f"{P}/notificationChannels/102"])
# Names its channel by project number, where the channel list spells the project by id.
LOG_MATCH_POLICY = {"name": f"{P}/alertPolicies/2", "display_name": "IAM policy changed", "enabled": True,
                    "conditions": [{"condition_matched_log": {"filter": 'protoPayload.methodName="setiampolicy"'}}],
                    "notification_channels": ["projects/123456789012/notificationChannels/106"]}
UNVERIFIED_ONLY = metric_policy("Owner changed", "owner-changes",
                                [f"{P}/notificationChannels/102", f"{P}/notificationChannels/104"])
NO_CHANNEL = metric_policy("Nobody told", "audit-config-changes", [])
DISABLED = metric_policy("Switched off", "audit-config-changes", [f"{P}/notificationChannels/101"], enabled=False)
GONE = metric_policy("Deleted channel", "something-else", [f"{P}/notificationChannels/999"])
ALL_POLICIES = (AUDIT_POLICY, LOG_MATCH_POLICY, UNVERIFIED_ONLY, NO_CHANNEL, DISABLED, GONE)


def build(channels=ALL_CHANNELS, policies=ALL_POLICIES, metrics=(AUDIT_METRIC, OWNER_METRIC), readable=True):
    """What main() assembles, from to_dict()-shaped resources."""
    policy_records = [fetcher.alert_policy_record(p) for p in policies]
    metric_records = [fetcher.metric_record(m, policy_records) for m in metrics]
    channel_records = [fetcher.channel_record(c) for c in channels] if readable else None
    policy_records = [fetcher.with_delivery(p, channel_records, metric_records) for p in policy_records]
    if channel_records is not None:
        channel_records = [fetcher.with_alert_policies(c, policy_records) for c in channel_records]
    return channel_records, {p["display_name"]: p for p in policy_records}, metric_records


# --- masking (no SDK) ---

def test_an_email_channel_keeps_the_domain_and_never_the_mailbox():
    record = fetcher.channel_record(EMAIL)
    assert record == {
        "name": "101", "resource_name": f"{P}/notificationChannels/101", "type": "email",
        "display_name": "Incident response", "description": "IR on-call list", "enabled": True,
        "verification_status": "VERIFIED", "verified": True, "deliverable": True,
        "target": "*@corp.example.com", "target_kind": "email_domain", "label_keys": ["email_address"],
        "user_labels": {"team": "ir"},
    }
    assert "jane" not in json.dumps(record).lower()


def test_a_phone_number_keeps_its_last_four_digits():
    record = fetcher.channel_record(SMS)
    assert (record["target"], record["target_kind"]) == ("***1234", "phone_last_4")
    assert "555" not in json.dumps(record)
    assert fetcher.masked_phone("12345") == "***" and fetcher.masked_phone("") is None


def test_a_webhook_keeps_its_host_and_no_url_token_or_password():
    token = fetcher.channel_record(WEBHOOK_TOKEN)
    basic = fetcher.channel_record(WEBHOOK_BASIC)
    assert (token["target"], token["target_kind"]) == ("hooks.example.net", "url_host")
    assert basic["target"] == "legacy.example.org"
    assert basic["label_keys"] == ["password", "url", "username"]
    assert fetcher.url_host("not a url") is None and fetcher.url_host("https://[bad") is None


def test_secret_labels_are_named_and_never_copied():
    pagerduty = fetcher.channel_record(PAGERDUTY)
    slack = fetcher.channel_record(SLACK)
    assert (pagerduty["target"], pagerduty["label_keys"]) == (None, ["service_key"])
    assert (slack["target"], slack["target_kind"]) == ("#sec-alerts", "slack_channel")
    assert slack["label_keys"] == ["auth_token", "channel_name"]
    # A label this fetcher has never heard of is dropped, whatever the channel type.
    unknown = fetcher.channel_record({"name": f"{P}/notificationChannels/9", "type_": "new_kind",
                                      "labels": {"api_secret": "s3cr3t-token", "email_address": "no-at-sign"}})
    assert (unknown["target"], unknown["target_kind"]) == (None, None)


def test_no_secret_reaches_the_evidence_through_any_record():
    channels, policies, _metrics = build()
    text = json.dumps({"channels": channels, "policies": policies}).lower()
    for secret in SECRETS:
        assert secret not in text, secret
    assert "auth_token=" not in text and "://" not in text


def test_the_rest_spelling_of_a_channel_reads_the_same():
    rest = {"name": f"{P}/notificationChannels/101", "type": "email", "displayName": "Incident response",
            "labels": {"email_address": "a@b.example"}, "enabled": True, "verificationStatus": "VERIFIED",
            "userLabels": {"team": "ir"}}
    record = fetcher.channel_record(rest)
    assert (record["type"], record["display_name"], record["verified"], record["user_labels"]) == (
        "email", "Incident response", True, {"team": "ir"})


@pytest.mark.parametrize("enabled, status, verified, deliverable", [
    (True, "VERIFIED", True, True),
    # A type that needs no verification works without it.
    (True, "VERIFICATION_STATUS_UNSPECIFIED", False, True),
    (True, None, False, True),
    (True, "UNVERIFIED", False, False),
    (False, "VERIFIED", True, False),
    # An unpopulated enabled flag is not taken as enabled.
    (None, "VERIFIED", True, False),
])
def test_deliverable_is_enabled_and_not_unverified(enabled, status, verified, deliverable):
    channel = {"name": f"{P}/notificationChannels/1", "type_": "email"}
    if enabled is not None:
        channel["enabled"] = enabled
    if status is not None:
        channel["verification_status"] = status
    record = fetcher.channel_record(channel)
    assert (record["verified"], record["deliverable"]) == (verified, deliverable)


# --- alert policies and their channels ---

OLD_POLICY_KEYS = {"name", "display_name", "enabled", "condition_filters", "condition_count",
                   "notification_channel_count", "severity"}
OLD_METRIC_KEYS = {"name", "metric_type", "filter", "bucket_name", "disabled", "alerted", "alerting_policies",
                   "description"}
OLD_SUMMARY_KEYS = {
    "total_sinks", "project_sinks", "ancestor_sinks", "enabled_sinks", "sinks_exporting_all_logs",
    "sinks_filtering_audit_logs", "all_logs_captured_by_a_sink", "total_log_buckets", "locked_log_buckets",
    "cmek_log_buckets", "cmek_log_bucket_percentage", "shortest_retention_days", "longest_retention_days",
    "log_router_cmek_key", "log_router_storage_location", "default_sink_disabled", "total_log_metrics",
    "alerted_log_metrics", "total_alert_policies", "enabled_alert_policies",
}


def test_the_0_1_fields_are_still_there_with_the_same_values():
    _channels, policies, metrics = build()
    audit = policies["Audit config changed"]
    assert OLD_POLICY_KEYS <= set(audit)
    assert (audit["name"], audit["enabled"], audit["condition_count"], audit["notification_channel_count"]) == (
        "Audit config changed", True, 1, 2)
    assert audit["condition_filters"] == [
        'metric.type="logging.googleapis.com/user/audit-config-changes" AND resource.type="global"']
    metric = metrics[0]
    assert OLD_METRIC_KEYS <= set(metric)
    # `alerted` and `alerting_policies` still count the disabled policy, as they did.
    assert metric["alerted"] is True
    assert metric["alerting_policies"] == ["Audit config changed", "Nobody told", "Switched off"]


def test_a_policy_lists_its_channels_resolved_and_sorted():
    _channels, policies, _metrics = build()
    audit = policies["Audit config changed"]
    assert audit["notification_channels"] == [
        {"name": "101", "resolved": True, "type": "email", "display_name": "Incident response", "enabled": True,
         "verification_status": "VERIFIED", "verified": True, "deliverable": True, "target": "*@corp.example.com",
         "target_kind": "email_domain"},
        {"name": "102", "resolved": True, "type": "sms", "display_name": "On-call phone", "enabled": True,
         "verification_status": "UNVERIFIED", "verified": False, "deliverable": False, "target": "***1234",
         "target_kind": "phone_last_4"},
    ]
    assert (audit["deliverable_channel_count"], audit["notification_delivery"]) == (1, "deliverable")


def test_a_channel_named_by_project_number_is_matched_on_its_id():
    _channels, policies, _metrics = build()
    policy = policies["IAM policy changed"]
    assert [(c["name"], c["resolved"], c["type"]) for c in policy["notification_channels"]] == [("106", True, "slack")]
    assert policy["notification_delivery"] == "deliverable"


def test_delivery_states():
    _channels, policies, _metrics = build()
    assert policies["Nobody told"]["notification_delivery"] == "no_channels"
    # One unverified channel and one disabled channel: nothing can deliver.
    assert policies["Owner changed"]["notification_delivery"] == "not_deliverable"
    assert policies["Owner changed"]["deliverable_channel_count"] == 0
    gone = policies["Deleted channel"]
    assert gone["notification_delivery"] == "not_deliverable"
    assert gone["notification_channels"] == [
        {"name": "999", "resolved": False, "type": None, "display_name": None, "enabled": None,
         "verification_status": None, "verified": None, "deliverable": None, "target": None, "target_kind": None}]


def test_an_unreadable_channel_list_is_unknown_and_not_undeliverable():
    channels, policies, _metrics = build(readable=False)
    assert channels is None
    assert policies["Audit config changed"]["notification_delivery"] == "unknown"
    assert policies["Audit config changed"]["notification_channels"] == []
    # The count of names on the policy itself is still known.
    assert policies["Audit config changed"]["notification_channel_count"] == 2
    assert policies["Nobody told"]["notification_delivery"] == "no_channels"


def test_a_channel_lists_the_policies_that_use_it():
    channels, _policies, _metrics = build()
    by_id = {c["name"]: c for c in channels}
    assert by_id["101"]["alert_policies"] == ["Audit config changed", "Switched off"]
    assert by_id["102"]["alert_policy_count"] == 2
    assert (by_id["107"]["alert_policies"], by_id["107"]["alert_policy_count"]) == ([], 0)


# --- alerts on IAM policy and audit configuration changes ---

def test_change_signals_name_terms_in_any_case():
    assert fetcher.change_signals([AUDIT_FILTER]) == ["set_iam_policy", "audit_config_deltas"]
    assert fetcher.change_signals([OWNER_FILTER]) == ["binding_deltas"]
    assert fetcher.change_signals(['protoPayload.methodName="SETIAMPOLICY"']) == ["set_iam_policy"]
    assert fetcher.change_signals(['resource.type="gce_instance"', ""]) == []
    assert fetcher.change_signals([]) == []


def test_a_policy_watches_through_its_log_metric_or_its_own_log_match_filter():
    _channels, policies, _metrics = build()
    audit = policies["Audit config changed"]
    assert audit["log_metrics"] == ["audit-config-changes"]
    assert audit["watched_log_filters"] == [AUDIT_FILTER]
    assert audit["change_signals"] == ["set_iam_policy", "audit_config_deltas"]
    assert (audit["watches_set_iam_policy"], audit["watches_audit_config_deltas"],
            audit["watches_binding_deltas"]) == (True, True, False)

    log_match = policies["IAM policy changed"]
    assert log_match["log_match_filters"] == ['protoPayload.methodName="setiampolicy"']
    assert log_match["log_metrics"] == []
    assert (log_match["watches_set_iam_policy"], log_match["watches_audit_config_deltas"]) == (True, False)


def test_a_disabled_log_metric_watches_nothing():
    _channels, policies, _metrics = build()
    owner = policies["Owner changed"]
    assert owner["log_metrics"] == ["owner-changes"]
    assert owner["watched_log_filters"] == [] and owner["watches_binding_deltas"] is False


def test_a_metric_alerted_only_by_a_disabled_policy_says_so():
    policies = [fetcher.alert_policy_record(DISABLED)]
    metric = fetcher.metric_record(AUDIT_METRIC, policies)
    assert (metric["alerted"], metric["alerted_by_enabled_policy"]) == (True, False)
    assert (metric["alerting_policies"], metric["enabled_alerting_policies"]) == (["Switched off"], [])
    metric = fetcher.metric_record(AUDIT_METRIC, [fetcher.alert_policy_record(AUDIT_POLICY)])
    assert metric["enabled_alerting_policies"] == ["Audit config changed"]


def test_summary_counts_channels_delivery_and_change_alerts():
    channels, policies, metrics = build()
    summary = fetcher.summarize([], [], metrics, list(policies.values()), fetcher.settings_record({}), channels)
    assert OLD_SUMMARY_KEYS <= set(summary)
    assert (summary["total_log_metrics"], summary["alerted_log_metrics"]) == (2, 2)
    assert (summary["total_alert_policies"], summary["enabled_alert_policies"]) == (6, 5)
    assert {k: v for k, v in summary.items() if k not in OLD_SUMMARY_KEYS} == {
        "notification_channels_readable": True,
        "total_notification_channels": 7,
        "enabled_notification_channels": 6,
        "unverified_notification_channels": 1,
        "deliverable_notification_channels": 5,
        "notification_channels_by_type": {"email": 1, "pagerduty": 1, "pubsub": 1, "slack": 1, "sms": 1,
                                          "webhook_basicauth": 1, "webhook_tokenauth": 1},
        "unused_notification_channels": 3,
        "alert_policies_without_channels": 1,
        "enabled_alert_policies_without_channels": 1,
        "enabled_alert_policies_with_only_undeliverable_channels": 2,
        "enabled_alert_policies_with_deliverable_channel": 2,
        "enabled_alert_policies_with_unknown_delivery": 0,
        "alerted_log_metrics_by_enabled_policy": 2,
        # Audit config changed, IAM policy changed, Nobody told (Switched off is disabled).
        "enabled_alert_policies_watching_set_iam_policy": 3,
        "enabled_alert_policies_watching_audit_config_deltas": 2,
        "enabled_alert_policies_watching_binding_deltas": 0,
        "deliverable_alert_policies_watching_set_iam_policy": 2,
        "deliverable_alert_policies_watching_audit_config_deltas": 1,
        "deliverable_alert_policies_watching_binding_deltas": 0,
    }


def test_summary_of_an_unreadable_channel_list_does_not_read_as_no_channels():
    channels, policies, metrics = build(readable=False)
    summary = fetcher.summarize([], [], metrics, list(policies.values()), fetcher.settings_record({}), channels)
    assert summary["notification_channels_readable"] is False
    assert summary["total_notification_channels"] == 0
    assert summary["enabled_alert_policies_with_unknown_delivery"] == 4
    assert summary["enabled_alert_policies_with_only_undeliverable_channels"] == 0
    assert summary["deliverable_alert_policies_watching_audit_config_deltas"] == 0


def test_summarize_still_takes_the_0_1_arguments():
    summary = fetcher.summarize([], [], [], [fetcher.alert_policy_record(AUDIT_POLICY)], fetcher.settings_record({}))
    assert (summary["total_alert_policies"], summary["enabled_alert_policies"]) == (1, 1)
    assert summary["notification_channels_readable"] is False


# --- collection through the monitoring client classes, faked (needs the gcp extra) ---

@pytest.fixture(name="monitoring")
def monitoring_fixture():
    return pytest.importorskip("google.cloud.monitoring_v3", reason="needs the gcp extra: pip install -e '.[gcp]'")


def proto_channel(monitoring, resource: dict):
    return monitoring.NotificationChannel(
        name=resource["name"], type_=resource["type_"], display_name=resource.get("display_name", ""),
        description=resource.get("description", ""), labels=resource.get("labels", {}),
        user_labels=resource.get("user_labels", {}), enabled=resource.get("enabled"),
        verification_status=resource.get("verification_status", "VERIFICATION_STATUS_UNSPECIFIED"))


def proto_policy(monitoring, resource: dict):
    conditions = []
    for condition in resource["conditions"]:
        if "condition_matched_log" in condition:
            conditions.append(monitoring.AlertPolicy.Condition(
                condition_matched_log=monitoring.AlertPolicy.Condition.LogMatch(
                    filter=condition["condition_matched_log"]["filter"])))
        else:
            conditions.append(monitoring.AlertPolicy.Condition(
                condition_threshold=monitoring.AlertPolicy.Condition.MetricThreshold(
                    filter=condition["condition_threshold"]["filter"])))
    return monitoring.AlertPolicy(name=resource["name"], display_name=resource["display_name"],
                                  enabled=resource["enabled"], conditions=conditions,
                                  notification_channels=resource["notification_channels"])


class FakeMonitoring:
    """Stands in for the two monitoring client classes; `channels` may be an exception to raise."""

    def __init__(self, monitoring, monkeypatch, channels, policies=()):
        self.requests: list[tuple[str, str]] = []
        fake = self

        class Channels:
            def __init__(self, credentials=None):
                pass

            def list_notification_channels(self, name):
                fake.requests.append(("notificationChannels.list", name))
                if isinstance(channels, Exception):
                    raise channels
                return iter([proto_channel(monitoring, c) for c in channels])

        class Policies:
            def __init__(self, credentials=None):
                pass

            def list_alert_policies(self, name):
                fake.requests.append(("alertPolicies.list", name))
                return iter([proto_policy(monitoring, p) for p in policies])

        monkeypatch.setattr(monitoring, "NotificationChannelServiceClient", Channels)
        monkeypatch.setattr(monitoring, "AlertPolicyServiceClient", Policies)


def collector():
    import logging

    from gcp_common import Collector

    return Collector(logging.getLogger("test"))


def test_channels_are_read_from_real_messages_and_sorted(monitoring, monkeypatch):
    fake = FakeMonitoring(monitoring, monkeypatch, [SLACK, EMAIL, SMS])
    ledger = collector()
    records = fetcher.collect_notification_channels("proj-a", object(), ledger)
    assert fake.requests == [("notificationChannels.list", "projects/proj-a")]
    assert [(r["type"], r["name"]) for r in records] == [("email", "101"), ("slack", "106"), ("sms", "102")]
    # The proto's own field names: type_, verification_status as an enum name, enabled as a wrapper.
    assert records[0] == fetcher.channel_record(EMAIL)
    assert records[2]["verification_status"] == "UNVERIFIED" and records[2]["deliverable"] is False
    assert ledger.ok and not ledger.skipped


def test_a_channel_with_enabled_unset_comes_back_not_deliverable(monitoring, monkeypatch):
    FakeMonitoring(monitoring, monkeypatch, [{"name": f"{P}/notificationChannels/1", "type_": "email"}])
    (record,) = fetcher.collect_notification_channels("proj-a", object(), collector())
    assert (record["enabled"], record["deliverable"]) == (False, False)
    assert record["verification_status"] == "VERIFICATION_STATUS_UNSPECIFIED"


def test_a_refused_channel_list_is_a_failure_and_returns_none(monitoring, monkeypatch):
    from google.api_core.exceptions import PermissionDenied

    FakeMonitoring(monitoring, monkeypatch, PermissionDenied("Permission monitoring.notificationChannels.list denied"))
    ledger = collector()
    assert fetcher.collect_notification_channels("proj-a", object(), ledger) is None
    assert [f["operation"] for f in ledger.failures] == ["monitoring.notificationChannels.list"]
    assert ledger.failure_report()[1] == "not_authorized"


def run_main(monkeypatch, tmp_path, metrics=(AUDIT_METRIC, OWNER_METRIC)):
    """main() with the logging and ancestry reads stubbed out and the monitoring reads going through the fakes."""
    monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", "proj-a")
    monkeypatch.delenv("GCP_ENVIRONMENT", raising=False)
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path / "evidence"))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    monkeypatch.setattr(fetcher, "credentials", lambda scopes=None: object())
    monkeypatch.setattr(fetcher, "collect_ancestry", lambda project, creds, collector: [])
    monkeypatch.setattr(fetcher, "collect_sinks", lambda project, creds, collector, ancestors: [])
    monkeypatch.setattr(fetcher, "collect_buckets", lambda project, creds, collector: [])
    monkeypatch.setattr(fetcher, "collect_settings", lambda project, creds, collector: fetcher.settings_record({}))
    monkeypatch.setattr(
        fetcher, "collect_metrics",
        lambda project, creds, collector, policies: [fetcher.metric_record(m, policies) for m in metrics])
    code = fetcher.main()
    files = sorted((tmp_path / "evidence").glob("*.json"))
    status_file = tmp_path / "status.json"
    status = json.loads(status_file.read_text()) if status_file.exists() else None
    return code, files, status


def test_main_writes_channels_and_delivery_with_no_secret_in_the_file(monitoring, monkeypatch, tmp_path):
    fake = FakeMonitoring(monitoring, monkeypatch, list(ALL_CHANNELS), list(ALL_POLICIES))
    code, files, status = run_main(monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    assert [f.name for f in files] == ["gcp_cloud_logging_configuration_proj-a.json"]
    text = files[0].read_text()
    for secret in SECRETS:
        assert secret not in text.lower(), secret
    evidence = json.loads(text)
    assert evidence["metadata"]["partial_failure"] is False and "skipped_calls" not in evidence["metadata"]
    assert fake.requests == [("alertPolicies.list", "projects/proj-a"),
                             ("notificationChannels.list", "projects/proj-a")]

    results = evidence["results"]
    assert set(results) == {"ancestry", "sinks", "log_buckets", "log_router_settings", "log_metrics",
                            "alert_policies", "notification_channels"}
    assert [(c["type"], c["name"], c["target"]) for c in results["notification_channels"]] == [
        ("email", "101", "*@corp.example.com"), ("pagerduty", "105", None),
        ("pubsub", "107", "projects/proj-a/topics/alerts"), ("slack", "106", "#sec-alerts"),
        ("sms", "102", "***1234"), ("webhook_basicauth", "104", "legacy.example.org"),
        ("webhook_tokenauth", "103", "hooks.example.net")]
    by_name = {p["display_name"]: p for p in results["alert_policies"]}
    assert by_name["Audit config changed"]["notification_delivery"] == "deliverable"
    assert by_name["Audit config changed"]["watches_audit_config_deltas"] is True
    assert by_name["IAM policy changed"]["notification_channels"][0]["target"] == "#sec-alerts"
    assert by_name["Owner changed"]["notification_delivery"] == "not_deliverable"

    summary = evidence["summary"]
    assert summary["notification_channels_readable"] is True
    assert summary["notification_channels_by_type"]["email"] == 1
    assert summary["deliverable_alert_policies_watching_audit_config_deltas"] == 1
    assert summary["deliverable_alert_policies_watching_set_iam_policy"] == 2
    assert summary["enabled_alert_policies_with_only_undeliverable_channels"] == 2


def test_main_fails_when_the_channel_list_is_refused_and_keeps_the_rest(monitoring, monkeypatch, tmp_path):
    from google.api_core.exceptions import PermissionDenied

    FakeMonitoring(monitoring, monkeypatch,
                   PermissionDenied("Permission monitoring.notificationChannels.list denied on projects/proj-a"),
                   list(ALL_POLICIES))
    code, files, status = run_main(monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized"
    assert "monitoring.notificationChannels.list" in status["error"]
    evidence = json.loads(files[0].read_text())
    assert evidence["metadata"]["partial_failure"] is True
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["monitoring.notificationChannels.list"]
    assert evidence["results"]["notification_channels"] == []
    assert evidence["summary"]["notification_channels_readable"] is False
    assert evidence["summary"]["total_alert_policies"] == 6
    assert {p["notification_delivery"] for p in evidence["results"]["alert_policies"]} == {"unknown", "no_channels"}


def test_main_with_no_channels_and_no_policies_reads_as_none_not_unreadable(monitoring, monkeypatch, tmp_path):
    FakeMonitoring(monitoring, monkeypatch, [], [])
    code, files, _status = run_main(monkeypatch, tmp_path, metrics=())
    summary = json.loads(files[0].read_text())["summary"]
    assert code == 0
    assert (summary["notification_channels_readable"], summary["total_notification_channels"]) == (True, 0)
    assert summary["notification_channels_by_type"] == {}

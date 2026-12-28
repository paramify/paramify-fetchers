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
    # "Switched off" is disabled: it sends nothing, whatever the channel list would have said.
    assert {p["display_name"]: p["notification_delivery"] for p in evidence["results"]["alert_policies"]} == {
        "Audit config changed": "unknown", "IAM policy changed": "unknown", "Owner changed": "unknown",
        "Deleted channel": "unknown", "Nobody told": "no_channels", "Switched off": "policy_disabled"}


def test_main_with_no_channels_and_no_policies_reads_as_none_not_unreadable(monitoring, monkeypatch, tmp_path):
    FakeMonitoring(monitoring, monkeypatch, [], [])
    code, files, _status = run_main(monkeypatch, tmp_path, metrics=())
    summary = json.loads(files[0].read_text())["summary"]
    assert code == 0
    assert (summary["notification_channels_readable"], summary["total_notification_channels"]) == (True, 0)
    assert summary["notification_channels_by_type"] == {}


# --- review r7: false passes and free text ---

def test_a_channel_id_in_another_project_is_not_this_projects_channel():
    # Channel 101 of proj-a is enabled and verified. A policy naming channel 101 of ANOTHER project reaches nobody here.
    other = metric_policy("Other project", "audit-config-changes", ["projects/other-proj/notificationChannels/101"])
    _channels, policies, _metrics = build(policies=(other,))
    policy = policies["Other project"]
    assert policy["notification_channels"][0]["resolved"] is False
    assert (policy["notification_delivery"], policy["deliverable_channel_count"]) == ("not_deliverable", 0)
    # Two different project numbers are two projects as well.
    by_number = dict(EMAIL, name="projects/111111111111/notificationChannels/101")
    other = metric_policy("Other number", "audit-config-changes", ["projects/222222222222/notificationChannels/101"])
    _channels, policies, _metrics = build(channels=(by_number,), policies=(other,))
    assert policies["Other number"]["notification_delivery"] == "not_deliverable"
    # The one case the id alone decides: the same project spelled by id on one side and by number on the other.
    same = metric_policy("Same project", "audit-config-changes", ["projects/123456789012/notificationChannels/101"])
    channels, policies, _metrics = build(policies=(same,))
    assert policies["Same project"]["notification_delivery"] == "deliverable"
    assert {c["name"]: c["alert_policy_count"] for c in channels}["101"] == 1
    summary = fetcher.summarize([], [], [], [policies["Same project"]], fetcher.settings_record({}), channels)
    assert summary["enabled_alert_policies_with_deliverable_channel"] == 1


def test_a_metric_whose_name_is_part_of_another_metrics_name_is_not_what_the_policy_watches():
    # The only alert is on the bucket metric. Nothing alerts on "audit", the metric that counts SetIamPolicy.
    short = {"name": "audit", "filter": 'protoPayload.methodName="SetIamPolicy"'}
    longer = {"name": "audit-bucket-changes", "filter": 'resource.type="gcs_bucket"'}
    policy = metric_policy("Bucket changed", "audit-bucket-changes", [f"{P}/notificationChannels/101"])
    channels, policies, metrics = build(policies=(policy,), metrics=(short, longer))
    watched = policies["Bucket changed"]
    assert watched["log_metrics"] == ["audit-bucket-changes"]
    assert watched["watched_log_filters"] == ['resource.type="gcs_bucket"']
    assert (watched["watches_set_iam_policy"], watched["change_signals"]) == (False, [])
    by_name = {m["name"]: m for m in metrics}
    assert (by_name["audit"]["alerted_by_enabled_policy"], by_name["audit"]["enabled_alerting_policies"]) == (False, [])
    assert by_name["audit-bucket-changes"]["enabled_alerting_policies"] == ["Bucket changed"]
    # The 0.1 fields keep the 0.1 rule (the name appears anywhere in the filter).
    assert (by_name["audit"]["alerted"], by_name["audit"]["alerting_policies"]) == (True, ["Bucket changed"])
    summary = fetcher.summarize([], [], metrics, list(policies.values()), fetcher.settings_record({}), channels)
    assert summary["enabled_alert_policies_watching_set_iam_policy"] == 0
    assert summary["deliverable_alert_policies_watching_set_iam_policy"] == 0
    assert (summary["alerted_log_metrics"], summary["alerted_log_metrics_by_enabled_policy"]) == (2, 1)


@pytest.mark.parametrize("condition_filter, linked", [
    ('metric.type="logging.googleapis.com/user/iam-changes" AND resource.type="global"', True),
    ("fetch global | metric 'logging.googleapis.com/user/iam-changes' | group_by 1m", True),
    ('metric.type = "logging.googleapis.com/user/iam-changes"', True),
    ("logging.googleapis.com/user/iam-changes", True),
    ('metric.type="logging.googleapis.com/user/iam-changes-prod"', False),
    ('metric.type="logging.googleapis.com/user/iam-changes/prod"', False),
    ('metric.type="logging.googleapis.com/user/prod/iam-changes"', False),
    ('metric.type="custom.googleapis.com/iam-changes"', False),
    ("", False),
])
def test_a_policy_is_linked_to_a_log_metric_only_by_its_whole_metric_type(condition_filter, linked):
    assert fetcher.names_log_metric(condition_filter, "iam-changes") is linked
    assert fetcher.names_log_metric(condition_filter, "") is False
    assert fetcher.names_log_metric(condition_filter, None) is False


def test_a_disabled_policy_delivers_nothing_whatever_its_channels():
    _channels, policies, _metrics = build()
    off = policies["Switched off"]
    assert off["enabled"] is False
    # Its channel is enabled and verified, and is still listed; the verdict is about the policy.
    assert off["notification_channels"][0]["deliverable"] is True
    assert off["notification_delivery"] == "policy_disabled"
    # A disabled policy that names no channel is still counted among the policies without channels.
    silent = metric_policy("Off and silent", "audit-config-changes", [], enabled=False)
    _channels, policies, _metrics = build(policies=(silent,))
    assert policies["Off and silent"]["notification_delivery"] == "no_channels"
    summary = fetcher.summarize([], [], [], list(policies.values()), fetcher.settings_record({}), [])
    assert (summary["alert_policies_without_channels"], summary["enabled_alert_policies_without_channels"]) == (1, 0)
    # And when the channel list could not be read, a disabled policy is not "unknown": it sends nothing either way.
    _channels, policies, _metrics = build(readable=False)
    assert policies["Switched off"]["notification_delivery"] == "policy_disabled"


FREE_TEXT_SECRETS = ("jane.doe", "555", "000-1234", "path-secret", "s3cr3t-token", "hunter2", "pd-integration-key",
                     "xoxb-slack-token", "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6", "://")


def test_free_text_a_person_typed_is_masked_like_the_labels():
    channel = fetcher.channel_record({
        "name": f"{P}/notificationChannels/7", "type_": "webhook_basicauth",
        "display_name": "Jane <Jane.Doe@Corp.Example.com> +1 (555) 000-1234",
        "description": ("POST https://basic-user:hunter2@hooks.example.net/path-secret/alert?auth_token=s3cr3t-token "
                        "key pd-integration-key, bot xoxb-slack-token, call 555.000.1234, "
                        "routing a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6. Reviewed 2026-12-01 by the IR lead."),
        "labels": {"url": "https://hooks.example.net/in", "username": "basic-user", "password": "hunter2",
                   "service_key": "pd-integration-key", "auth_token": "xoxb-slack-token"},
        "user_labels": {"pager": "1-555-000-1234", "team": "ir", "note": "pd-integration-key"},
        "enabled": True})
    text = json.dumps(channel).lower()
    for secret in FREE_TEXT_SECRETS:
        assert secret.lower() not in text, secret
    assert channel["display_name"] == "Jane <*@corp.example.com> ***1234"
    assert channel["description"] == ("POST hooks.example.net key [redacted], bot [redacted], call ***1234, "
                                      "routing [redacted]. Reviewed 2026-12-01 by the IR lead.")
    assert channel["user_labels"] == {"note": "[redacted]", "pager": "***1234", "team": "ir"}
    # What a policy shows of its channels is the same masked text.
    policy = fetcher.with_delivery(
        fetcher.alert_policy_record(metric_policy("p", "m", [f"{P}/notificationChannels/7"])), [channel], [])
    assert policy["notification_channels"][0]["display_name"] == "Jane <*@corp.example.com> ***1234"


@pytest.mark.parametrize("text, expected", [
    ("Incident response", "Incident response"),
    ("Slack #sec-alerts", "Slack #sec-alerts"),
    ("PagerDuty: platform (24x7)", "PagerDuty: platform (24x7)"),
    ("Tier 2, room 1204", "Tier 2, room 1204"),
    ("since 2026-12-01", "since 2026-12-01"),
    ("prod-sec-alerts-pagerduty-p1-us-central1", "prod-sec-alerts-pagerduty-p1-us-central1"),
    ("projects/proj-a/topics/alerts", "projects/proj-a/topics/alerts"),
    ("key eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9 end", "key [redacted] end"),
    ("Internationalization1234", "[redacted]"),          # the price of the rule: a 20+ run with a digit goes
    ("oncall@example.com", "*@example.com"),
    ("mailto:a.b+c@x.example.org,d@y.example", "mailto:*@x.example.org,*@y.example"),
    ("+44 20 7946 0958", "***0958"),
    ("call 5550001234 now", "call ***1234 now"),
    ("gs://bucket/path?x=1", "bucket"),
    ("see HTTPS://User:Pw@Host.Example/x", "see host.example"),
    ("", None),
    (None, None),
])
def test_scrubbed_text(text, expected):
    assert fetcher.scrubbed(text, {}) == expected


@pytest.mark.parametrize("value, expected", [
    ("a@b@c.example", "*@c.example"), ("@c.example", "*@c.example"), ("a@", None), ("@", None), (" ", None),
    (12, None), (None, None),
    # Only the host name after the last @ is kept: nothing that trails it.
    ("j@corp.example/path?token=s3cr3t", "*@corp.example"), ('"Jane" <j@Corp.Example>', "*@corp.example"),
    ("j@corp.example, s3cr3t-token", "*@corp.example"), ("j@?token=s3cr3t", None),
])
def test_masked_email_on_odd_input(value, expected):
    assert fetcher.masked_email(value) == expected


@pytest.mark.parametrize("value, expected", [
    ("+1 (555) 000-1234", "***1234"), ("1234567", "***"), ("12345678", "***5678"), ("no digits", None),
    (15550001234, "***1234"), (None, None),
])
def test_masked_phone_on_odd_input(value, expected):
    assert fetcher.masked_phone(value) == expected


@pytest.mark.parametrize("value, expected", [
    ("https://hooks.example.net/T0/B0/secret?token=x#frag", "hooks.example.net"),
    ("https://user:pw@Host.Example:8443/x", "host.example"),
    ("//host.example/x", "host.example"),
    ("hooks.example.net/secret-path", None),           # no scheme: nothing is guessed
    ("https://token-only@/path", None),
    ("https://host.example:notaport/x", "host.example"),
    ("https://[::1]:8080/x", "::1"),
    ("https://[bad", None), ("", None), (None, None), (7, None),
    # A backslash or a space is not a URL delimiter to urlsplit: what follows it must not ride along as "host".
    ("https://host.example\\path-secret/x", "host.example"), ("https://host.example path-secret", "host.example"),
    ("https://host.example%2Fpath-secret", "host.example"),
])
def test_url_host_on_odd_input(value, expected):
    assert fetcher.url_host(value) == expected


def test_no_label_value_of_any_channel_type_reaches_the_record():
    # Every type Google's channel descriptor list names, plus one it does not, each label holding a marker.
    types = {
        "email": ["email_address"], "sms": ["number"], "slack": ["auth_token", "channel_name", "team"],
        "pagerduty": ["service_key"], "webhook_basicauth": ["url", "username", "password"],
        "webhook_tokenauth": ["url"], "pubsub": ["topic"], "google_chat": ["space"],
        "campfire": ["auth_token", "subdomain", "room"], "hipchat": ["auth_token", "room"],
        "mobile": ["device_token"], "some_future_type": ["api_key", "endpoint", "routing_key", "secret"],
    }
    verbatim = {"channel_name", "topic", "space"}
    for kind, keys in types.items():
        labels = {key: f"MARKER-{key}-value" for key in keys}
        record = fetcher.channel_record({"name": f"{P}/notificationChannels/1", "type_": kind, "labels": labels,
                                         "display_name": f"{kind} " + " ".join(labels.values()),
                                         "description": " ".join(labels.values()), "enabled": True})
        text = json.dumps(record)
        for key in keys:
            if key in verbatim:
                continue
            assert f"MARKER-{key}-value" not in text, (kind, key)
        assert record["label_keys"] == sorted(keys)

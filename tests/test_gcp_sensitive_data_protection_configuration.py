"""gcp_sensitive_data_protection_configuration: scan health, coverage and finding counts, that no scanned content or
detection word list reaches the evidence, and main() against a fake DLP API."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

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

fetcher = load_fetcher("sensitive_data_protection_configuration")

EAST = "projects/proj-a/locations/us-east4"
TEMPLATE_NAME = f"{EAST}/inspectTemplates/pii"
ORG_TEMPLATE_NAME = "organizations/123456/locations/global/inspectTemplates/org-pii"
# Detection content and scanned content that must never reach the evidence.
FORBIDDEN = ["PROJECT-BLUEBIRD", "jane.roe@example.com", "ACME-[0-9]{6}", "confidential-codename", "078-05-1120"]

CUSTOM_DICTIONARY = {
    "infoType": {"name": "PROJECT_CODENAME"},
    "likelihood": "LIKELY",
    "dictionary": {"wordList": {"words": ["PROJECT-BLUEBIRD", "confidential-codename"]}},
}
CUSTOM_REGEX = {"infoType": {"name": "ACME_CUSTOMER_ID"}, "regex": {"pattern": "ACME-[0-9]{6}"}}

TRIGGER_GCS = {
    "name": f"{EAST}/jobTriggers/daily-uploads",
    "displayName": "Daily uploads scan",
    "status": "HEALTHY",
    "triggers": [{"schedule": {"recurrencePeriodDuration": "86400s"}}],
    "inspectJob": {
        "storageConfig": {
            "cloudStorageOptions": {"fileSet": {"url": "gs://bitrip-uploads/**"}, "fileTypes": ["TEXT_FILE"]},
            "timespanConfig": {"enableAutoPopulationOfTimespanConfig": True},
        },
        "inspectConfig": {
            "infoTypes": [{"name": "US_SOCIAL_SECURITY_NUMBER"}, {"name": "EMAIL_ADDRESS"}],
            "customInfoTypes": [CUSTOM_DICTIONARY],
            "minLikelihood": "LIKELY",
            "includeQuote": True,
            "ruleSet": [{"infoTypes": [{"name": "EMAIL_ADDRESS"}], "rules": [
                {"exclusionRule": {"dictionary": {"wordList": {"words": ["jane.roe@example.com"]}},
                                   "matchingType": "MATCHING_TYPE_FULL_MATCH"}}]}],
        },
        "inspectTemplateName": TEMPLATE_NAME,
        "actions": [
            {"saveFindings": {"outputConfig": {"table": {"projectId": "proj-a", "datasetId": "dlp", "tableId": "findings"}}}},
            {"publishSummaryToCscc": {}},
        ],
    },
    "createTime": "2026-06-01T00:00:00Z",
    "updateTime": "2026-09-01T00:00:00Z",
    "lastRunTime": "2026-12-27T03:00:00.250Z",
}
TRIGGER_BQ = {
    "name": f"{EAST}/jobTriggers/weekly-orders",
    "status": "PAUSED",
    "triggers": [{"schedule": {"recurrencePeriodDuration": "604800s"}}],
    "inspectJob": {
        "storageConfig": {"bigQueryOptions": {"tableReference": {"projectId": "proj-a", "datasetId": "sales", "tableId": "orders"}}},
        "inspectTemplateName": ORG_TEMPLATE_NAME,
    },
    "lastRunTime": "2026-11-01T03:00:00Z",
    "errors": [
        {"details": {"code": 7, "message": "Permission denied\n on table proj-a.sales.orders"},
         "timestamps": ["2026-11-08T03:00:00Z", "2026-11-15T03:00:00Z"]},
        {"details": {"code": 7, "message": "Permission denied on table proj-a.sales.orders"},
         "timestamps": ["2026-11-22T03:00:00Z"], "extraInfo": "ERROR_INFO_UNSPECIFIED"},
    ],
}
TRIGGER_HYBRID = {
    "name": "projects/proj-a/jobTriggers/hybrid-intake",
    "status": "HEALTHY",
    "triggers": [{"manual": {}}],
    "inspectJob": {"storageConfig": {"hybridOptions": {"description": "partner feed"}}},
}
TRIGGER_CANCELLED = {
    "name": f"{EAST}/jobTriggers/retired",
    "status": "CANCELLED",
    "triggers": [{"schedule": {"recurrencePeriodDuration": "86400s"}}],
    "inspectJob": {"storageConfig": {"datastoreOptions": {
        "partitionId": {"projectId": "proj-a", "namespaceId": "app"}, "kind": {"name": "Customer"}}}},
}

DISCOVERY = {
    "name": f"{EAST}/discoveryConfigs/7788",
    "displayName": "Project discovery",
    "status": "RUNNING",
    "inspectTemplates": [TEMPLATE_NAME],
    "targets": [
        {"cloudSqlTarget": {
            "filter": {"others": {}},
            "conditions": {"databaseEngines": ["POSTGRES"]},
            "generationCadence": {"refreshFrequency": "UPDATE_FREQUENCY_MONTHLY",
                                  "schemaModifiedCadence": {"frequency": "UPDATE_FREQUENCY_DAILY", "types": ["NEW_COLUMNS"]}},
        }},
        {"cloudStorageTarget": {
            "filter": {"collection": {"includeRegexes": {"patterns": [
                {"cloudStorageRegex": {"projectIdRegex": "^proj-a$", "bucketNameRegex": "^bitrip-"}}]}}},
            "generationCadence": {"refreshFrequency": "UPDATE_FREQUENCY_DAILY"},
        }},
        {"bigQueryTarget": {"filter": {"otherTables": {}}, "disabled": {}}},
    ],
    "actions": [{"publishToScc": {}}, {"exportData": {"profileTable": {"projectId": "proj-a", "datasetId": "dlp", "tableId": "profiles"}}}],
    "createTime": "2026-05-01T00:00:00Z",
    "lastRunTime": "2026-12-27T09:30:00Z",
}
PAUSED_DISCOVERY = {"name": "projects/proj-a/locations/global/discoveryConfigs/1", "status": "PAUSED",
                    "targets": [{"secretsTarget": {}}]}

TEMPLATE = {
    "name": TEMPLATE_NAME,
    "displayName": "PII",
    "inspectConfig": {"infoTypes": [{"name": "PERSON_NAME"}, {"name": "EMAIL_ADDRESS"}], "customInfoTypes": [CUSTOM_REGEX]},
    "updateTime": "2026-08-01T00:00:00Z",
}


def job(name: str, state: str, created: str, **fields) -> dict:
    return {"name": f"{EAST}/dlpJobs/{name}", "type": "INSPECT_JOB", "state": state, "createTime": created, **fields}


JOB_DONE = job(
    "i-100", "DONE", "2026-12-27T03:00:00Z",
    startTime="2026-12-27T03:00:05Z", endTime="2026-12-27T03:04:00Z", jobTriggerName=TRIGGER_GCS["name"],
    inspectDetails={
        "requestedOptions": {
            "jobConfig": TRIGGER_GCS["inspectJob"],
            "snapshotInspectTemplate": {"name": TEMPLATE_NAME, "inspectConfig": {"customInfoTypes": [CUSTOM_REGEX]}},
        },
        "result": {
            "processedBytes": "1048576", "totalEstimatedBytes": "1048576",
            "infoTypeStats": [{"infoType": {"name": "EMAIL_ADDRESS"}, "count": "12"},
                              {"infoType": {"name": "US_SOCIAL_SECURITY_NUMBER"}, "count": "3"}],
        },
    },
)
JOB_DONE_EARLIER = job(
    "i-090", "DONE", "2026-12-26T03:00:00Z", endTime="2026-12-26T03:04:00.5Z", jobTriggerName=TRIGGER_GCS["name"],
    inspectDetails={"result": {"infoTypeStats": [{"infoType": {"name": "EMAIL_ADDRESS"}, "count": "5"}], "numRowsProcessed": "40"}},
)
JOB_FAILED = job("i-080", "FAILED", "2026-12-25T03:00:00Z", endTime="2026-12-25T03:00:09Z",
                 errors=[{"details": {"code": 5, "message": "Bucket not found"}, "timestamps": ["2026-12-25T03:00:09Z"]}])
JOB_RUNNING = job("i-110", "RUNNING", "2026-12-28T03:00:00Z")

TABLE_PROFILE = {
    "name": f"{EAST}/tableDataProfiles/t-1",
    "dataSourceType": {"dataSource": "google/sql/table"},
    "fullResource": "//cloudsql.googleapis.com/projects/proj-a/instances/app-db/databases/app/tables/customers",
    "datasetProjectId": "proj-a", "datasetId": "app", "tableId": "customers", "datasetLocation": "us-east4",
    "predictedInfoTypes": [{"infoType": {"name": "EMAIL_ADDRESS"}}],
    "otherInfoTypes": [{"infoType": {"name": "PERSON_NAME"}, "estimatedPrevalence": 40}],
    "sensitivityScore": {"score": "SENSITIVITY_HIGH"}, "dataRiskLevel": {"score": "RISK_MODERATE"},
    "resourceVisibility": "RESOURCE_VISIBILITY_RESTRICTED", "state": "DONE",
    "profileLastGenerated": "2026-12-20T00:00:00Z",
    "profileStatus": {"status": {}, "timestamp": "2026-12-20T00:00:00Z"},
    "configSnapshot": {"discoveryConfig": {"name": DISCOVERY["name"]},
                       "inspectConfig": {"customInfoTypes": [CUSTOM_DICTIONARY]}},
    "sampleFindingsTable": {"projectId": "proj-a", "datasetId": "dlp", "tableId": "samples"},
}
BUCKET_PROFILE = {
    "name": f"{EAST}/fileStoreDataProfiles/f-1",
    "dataSourceType": {"dataSource": "google/gcs/bucket"},
    "fileStorePath": "gs://bitrip-uploads", "projectId": "proj-a", "fileStoreLocation": "us-east4",
    "fileStoreInfoTypeSummaries": [{"infoType": {"name": "US_SOCIAL_SECURITY_NUMBER"}}, {"infoType": {"name": "EMAIL_ADDRESS"}}],
    "sensitivityScore": {"score": "SENSITIVITY_MODERATE"}, "dataRiskLevel": {"score": "RISK_LOW"},
    "state": "DONE", "profileLastGenerated": "2026-12-21T00:00:00.100Z",
    "profileStatus": {"status": {"code": 7, "message": "Permission denied reading objects"}},
}

CONNECTION = {
    "name": f"{EAST}/connections/app-db",
    "state": "AVAILABLE",
    "cloudSql": {"connectionName": "proj-a:us-east4:app-db", "databaseEngine": "DATABASE_ENGINE_POSTGRES", "maxConnections": 2,
                 "usernamePassword": {"username": "dlp_reader_login",
                                      "passwordSecretVersionName": "projects/proj-a/secrets/dlp-db/versions/3"}},
}
BROKEN_CONNECTION = {
    "name": f"{EAST}/connections/old-db", "state": "ERROR",
    "cloudSql": {"connectionName": "proj-a:us-east4:old-db", "databaseEngine": "DATABASE_ENGINE_MYSQL", "cloudSqlIam": {}},
    "errors": [{"details": {"code": 7, "message": "IAM login refused"}, "timestamps": ["2026-12-01T00:00:00Z"]}],
}

WINDOW_START = datetime(2026, 10, 1, tzinfo=timezone.utc)


def full_summary() -> dict:
    triggers = [fetcher.job_trigger_record(t) for t in (TRIGGER_GCS, TRIGGER_BQ, TRIGGER_HYBRID, TRIGGER_CANCELLED)]
    configs = [fetcher.discovery_config_record(c) for c in (DISCOVERY, PAUSED_DISCOVERY)]
    jobs = [fetcher.dlp_job_record(j) for j in (JOB_DONE, JOB_DONE_EARLIER, JOB_FAILED, JOB_RUNNING)]
    profiles = [fetcher.data_profile_record(TABLE_PROFILE, "table"), fetcher.data_profile_record(BUCKET_PROFILE, "file_store")]
    templates = [fetcher.inspect_template_record(TEMPLATE_NAME, TEMPLATE), fetcher.inspect_template_record(ORG_TEMPLATE_NAME, None)]
    connections = [fetcher.connection_record(c) for c in (CONNECTION, BROKEN_CONNECTION)]
    return fetcher.summarize(triggers, configs, jobs, profiles, templates, connections, locations_read=2,
                             job_lookback_days=90)


# --- pure transforms (no SDK) ---

def test_timestamps_compare_by_time_not_by_spelling():
    assert fetcher.latest(["2026-12-27T03:00:00Z", "2026-12-27T03:00:00.5Z"]) == "2026-12-27T03:00:00.5Z"
    assert fetcher.latest(["2026-12-27T03:00:00.123456789Z", "2026-12-27T03:00:00.2Z"]) == "2026-12-27T03:00:00.2Z"
    assert fetcher.latest(["2026-12-27T05:00:00+02:00", "2026-12-27T03:30:00Z"]) == "2026-12-27T03:30:00Z"
    assert fetcher.latest([None, "not a time"]) is None and fetcher.latest([]) is None
    assert fetcher.parse_time("2026-12-27T03:00:00.250Z") == datetime(2026, 12, 27, 3, 0, 0, 250000, tzinfo=timezone.utc)


def test_a_scheduled_trigger_names_its_target_schedule_and_info_types():
    record = fetcher.job_trigger_record(TRIGGER_GCS)
    assert (record["name"], record["location"], record["status"]) == ("daily-uploads", "us-east4", "HEALTHY")
    assert record["scheduled"] is True and record["manual"] is False
    assert (record["recurrence_period"], record["recurrence_seconds"]) == ("86400s", 86400)
    assert (record["storage_type"], record["storage_target"]) == ("cloud_storage", "gs://bitrip-uploads/**")
    assert record["scans_only_new_content"] is True
    assert record["info_types"] == ["EMAIL_ADDRESS", "US_SOCIAL_SECURITY_NUMBER"]
    assert record["custom_info_types"] == ["PROJECT_CODENAME"] and record["min_likelihood"] == "LIKELY"
    assert record["inspect_template_name"] == TEMPLATE_NAME
    assert record["actions"] == ["publishSummaryToCscc", "saveFindings"]
    assert record["findings_output"] == "bigquery:proj-a.dlp.findings"
    assert record["last_run_time"] == "2026-12-27T03:00:00.250Z"
    assert (record["error_count"], record["latest_error_time"], record["errors"]) == (0, None, [])


def test_a_trigger_with_errors_keeps_their_count_latest_time_and_message():
    record = fetcher.job_trigger_record(TRIGGER_BQ)
    assert (record["storage_type"], record["storage_target"]) == ("bigquery", "proj-a.sales.orders")
    assert record["info_types"] == [] and record["inspect_template_name"] == ORG_TEMPLATE_NAME
    assert (record["error_count"], record["latest_error_time"]) == (2, "2026-11-22T03:00:00Z")
    assert record["errors"][0] == {"code": 7, "message": "Permission denied on table proj-a.sales.orders", "extra_info": None}
    many = fetcher.job_trigger_record({**TRIGGER_BQ, "errors": TRIGGER_BQ["errors"] * 30})
    assert many["error_count"] == 60 and len(many["errors"]) == fetcher.MAX_ERRORS_PER_RECORD


def test_a_manual_trigger_and_a_name_without_a_location():
    record = fetcher.job_trigger_record(TRIGGER_HYBRID)
    assert record["location"] == "global" and record["scheduled"] is False and record["manual"] is True
    assert (record["storage_type"], record["storage_target"], record["recurrence_period"]) == ("hybrid", None, None)
    datastore = fetcher.job_trigger_record(TRIGGER_CANCELLED)
    assert (datastore["storage_type"], datastore["storage_target"]) == ("datastore", "proj-a/app/Customer")
    bare = fetcher.job_trigger_record({"name": f"{EAST}/jobTriggers/x"})
    assert bare["storage_type"] is None and bare["scheduled"] is False and bare["actions"] == []


def test_a_bucket_named_by_regex_file_set_is_still_the_target():
    storage = {"cloudStorageOptions": {"fileSet": {"regexFileSet": {"bucketName": "logs", "includeRegex": ["2026/.*"]}}}}
    assert fetcher.storage_fields(storage)["storage_target"] == "gs://logs"


def test_a_discovery_config_lists_each_target_and_skips_disabled_ones():
    record = fetcher.discovery_config_record(DISCOVERY)
    assert (record["name"], record["location"], record["status"]) == ("7788", "us-east4", "RUNNING")
    assert record["inspect_templates"] == [TEMPLATE_NAME]
    assert record["data_store_types"] == ["cloud_sql", "cloud_storage"]          # BigQuery is disabled
    assert record["actions"] == ["exportData", "publishToScc"]
    sql, storage, bigquery = record["targets"]
    assert (sql["data_store_type"], sql["scope"], sql["disabled"]) == ("cloud_sql", "all_other", False)
    assert sql["refresh_frequency"] == "UPDATE_FREQUENCY_MONTHLY" and sql["schema_change_frequency"] == "UPDATE_FREQUENCY_DAILY"
    assert (storage["data_store_type"], storage["scope"]) == ("cloud_storage", "collection")
    assert storage["filter_terms"] == [
        "collection.includeRegexes.patterns[0].cloudStorageRegex.bucketNameRegex=^bitrip-",
        "collection.includeRegexes.patterns[0].cloudStorageRegex.projectIdRegex=^proj-a$",
    ]
    assert (bigquery["data_store_type"], bigquery["scope"], bigquery["disabled"]) == ("bigquery", "all_other", True)
    assert bigquery["refresh_frequency"] is None
    secrets = fetcher.discovery_config_record(PAUSED_DISCOVERY)["targets"][0]
    assert (secrets["data_store_type"], secrets["scope"], secrets["filter_terms"]) == ("secrets", None, [])
    assert fetcher.discovery_target_record({"newKindOfTarget": {}})["data_store_type"] == "unknown"
    single = fetcher.discovery_target_record({"cloudStorageTarget": {"filter": {
        "cloudStorageResourceReference": {"bucketName": "one", "projectId": "proj-a"}}}})
    assert single["scope"] == "single_resource"


def test_a_job_keeps_counts_by_info_type_name_and_its_target():
    record = fetcher.dlp_job_record(JOB_DONE)
    assert (record["name"], record["location"], record["state"]) == ("i-100", "us-east4", "DONE")
    assert record["job_trigger_name"] == TRIGGER_GCS["name"]
    assert (record["storage_type"], record["storage_target"]) == ("cloud_storage", "gs://bitrip-uploads/**")
    assert record["findings_by_info_type"] == {"EMAIL_ADDRESS": 12, "US_SOCIAL_SECURITY_NUMBER": 3}
    assert record["total_findings"] == 15 and record["processed_bytes"] == 1048576 and record["rows_processed"] is None
    assert record["end_time"] == "2026-12-27T03:04:00Z"
    empty = fetcher.dlp_job_record(JOB_RUNNING)
    assert empty["findings_by_info_type"] == {} and empty["total_findings"] == 0 and empty["end_time"] is None
    assert empty["storage_type"] is None and empty["processed_bytes"] is None


def test_profiles_say_which_info_types_sit_in_which_data_store():
    table = fetcher.data_profile_record(TABLE_PROFILE, "table")
    assert (table["kind"], table["data_source_type"], table["location"]) == ("table", "google/sql/table", "us-east4")
    assert table["resource"] == TABLE_PROFILE["fullResource"] and table["data_location"] == "us-east4"
    assert table["info_types"] == ["EMAIL_ADDRESS", "PERSON_NAME"]
    assert (table["sensitivity"], table["data_risk"]) == ("SENSITIVITY_HIGH", "RISK_MODERATE")
    assert (table["status_code"], table["status_message"]) == (0, None)
    assert table["discovery_config_name"] == DISCOVERY["name"]
    bucket = fetcher.data_profile_record(BUCKET_PROFILE, "file_store")
    assert (bucket["resource"], bucket["resource_project"]) == ("gs://bitrip-uploads", "proj-a")
    assert bucket["info_types"] == ["EMAIL_ADDRESS", "US_SOCIAL_SECURITY_NUMBER"]
    assert (bucket["status_code"], bucket["status_message"]) == (7, "Permission denied reading objects")
    no_resource = fetcher.data_profile_record({"name": f"{EAST}/tableDataProfiles/x", "datasetProjectId": "p",
                                               "datasetId": "d", "tableId": "t"}, "table")
    assert no_resource["resource"] == "p.d.t" and no_resource["info_types"] == []


def test_a_connection_keeps_the_secret_reference_and_drops_the_username():
    record = fetcher.connection_record(CONNECTION)
    assert (record["name"], record["location"], record["state"]) == ("app-db", "us-east4", "AVAILABLE")
    assert record["cloud_sql_instance"] == "proj-a:us-east4:app-db" and record["authentication"] == "username_password"
    assert record["password_secret_version"] == "projects/proj-a/secrets/dlp-db/versions/3"
    assert "dlp_reader_login" not in json.dumps(record)
    broken = fetcher.connection_record(BROKEN_CONNECTION)
    assert (broken["authentication"], broken["password_secret_version"], broken["error_count"]) == ("iam", None, 1)


def test_a_template_gives_names_only_and_an_unread_one_says_so():
    record = fetcher.inspect_template_record(TEMPLATE_NAME, TEMPLATE)
    assert record["readable"] is True and record["info_types"] == ["EMAIL_ADDRESS", "PERSON_NAME"]
    assert record["custom_info_types"] == ["ACME_CUSTOMER_ID"]
    unread = fetcher.inspect_template_record(ORG_TEMPLATE_NAME, None)
    assert unread == {"resource_name": ORG_TEMPLATE_NAME, "readable": False, "display_name": None, "info_types": [],
                      "custom_info_types": [], "min_likelihood": None, "update_time": None}


def test_no_record_carries_detection_content_or_scanned_content():
    records = [
        fetcher.job_trigger_record(TRIGGER_GCS), fetcher.dlp_job_record(JOB_DONE),
        fetcher.data_profile_record(TABLE_PROFILE, "table"), fetcher.inspect_template_record(TEMPLATE_NAME, TEMPLATE),
        fetcher.discovery_config_record(DISCOVERY),
    ]
    written = json.dumps(records)
    for secret in FORBIDDEN:
        assert secret not in written
    assert "PROJECT_CODENAME" in written and "ACME_CUSTOMER_ID" in written        # the names are kept


def test_template_names_come_from_triggers_and_discovery_configs():
    triggers = [fetcher.job_trigger_record(t) for t in (TRIGGER_GCS, TRIGGER_BQ, TRIGGER_HYBRID)]
    configs = [fetcher.discovery_config_record(DISCOVERY)]
    assert fetcher.template_names(triggers, configs) == sorted([TEMPLATE_NAME, ORG_TEMPLATE_NAME])


def test_jobs_older_than_the_window_are_left_out():
    old = fetcher.dlp_job_record(job("i-001", "DONE", "2026-09-30T23:59:59Z"))
    edge = fetcher.dlp_job_record(job("i-002", "DONE", "2026-10-01T00:00:00Z"))
    undated = fetcher.dlp_job_record({"name": f"{EAST}/dlpJobs/i-003", "state": "PENDING"})
    assert [j["name"] for j in fetcher.jobs_in_window([old, edge, undated], WINDOW_START)] == ["i-002", "i-003"]


def test_locations_and_lookback_come_from_configuration_or_fall_back():
    assert fetcher.configured_locations(None) == list(fetcher.DLP_LOCATIONS)
    assert fetcher.configured_locations("  ") == list(fetcher.DLP_LOCATIONS)
    assert fetcher.configured_locations("us-east4, global us-east4") == ["us-east4", "global"]
    assert len(set(fetcher.DLP_LOCATIONS)) == len(fetcher.DLP_LOCATIONS) and "global" in fetcher.DLP_LOCATIONS
    assert fetcher.lookback_days("30") == 30
    assert [fetcher.lookback_days(v) for v in (None, "", "abc", "0", "-5")] == [fetcher.DEFAULT_JOB_LOOKBACK_DAYS] * 5


def test_summary_counts_and_is_documented(assert_summary_documented):
    summary = full_summary()
    assert summary == {
        "dlp_api_readable": True,
        "locations_read": 2,
        "locations_not_available": [],
        "total_job_triggers": 4,
        "scheduled_job_triggers": 3,
        "total_discovery_configs": 2,
        "scheduled_scans": 5,
        "healthy_scheduled_scans": 2,           # the daily trigger and the running discovery configuration
        "paused_scheduled_scans": 2,
        "cancelled_scheduled_scans": 1,
        "scheduled_scans_with_errors": 1,
        "scheduled_scans_latest_job_failed": 0,
        "scheduled_scans_never_run": 2,
        "most_recent_scan_run_time": "2026-12-27T09:30:00Z",
        "data_store_types_covered": ["cloud_sql", "cloud_storage"],
        "info_types_scanned": ["ACME_CUSTOMER_ID", "EMAIL_ADDRESS", "PERSON_NAME", "PROJECT_CODENAME",
                               "US_SOCIAL_SECURITY_NUMBER"],
        "cloud_sql_connections": 2,
        "available_cloud_sql_connections": 1,
        "inspect_templates_read": 1,
        "inspect_templates_not_readable": 1,
        "job_lookback_days": 90,
        "jobs_read": 4,
        "job_cap_reached": False,
        "jobs_done": 2,
        "jobs_failed": 1,
        "jobs_canceled": 0,
        "jobs_in_progress": 1,
        "most_recent_job_end_time": "2026-12-27T03:04:00Z",
        "total_findings": 20,
        "findings_by_info_type": {"EMAIL_ADDRESS": 17, "US_SOCIAL_SECURITY_NUMBER": 3},
        "findings_by_storage_target": {"gs://bitrip-uploads/**": 15, "unknown": 5},
        "data_profiles_read": 2,
        "profile_cap_reached": False,
        "data_profiles_with_errors": 1,
        "high_sensitivity_data_profiles": 1,
        "most_recent_profile_time": "2026-12-21T00:00:00.100Z",
        "data_profiles_by_info_type": {"EMAIL_ADDRESS": 2, "PERSON_NAME": 1, "US_SOCIAL_SECURITY_NUMBER": 1},
        "data_profiles_by_data_location": {"us-east4": 2},
        "info_types_by_data_location": {"us-east4": ["EMAIL_ADDRESS", "PERSON_NAME", "US_SOCIAL_SECURITY_NUMBER"]},
    }
    assert_summary_documented("gcp/sensitive_data_protection_configuration", summary)


def test_an_active_scan_with_an_error_is_not_healthy_and_an_empty_project_reads_as_zero():
    erroring = fetcher.job_trigger_record({**TRIGGER_GCS, "errors": TRIGGER_BQ["errors"]})
    summary = fetcher.summarize([erroring], [], [], [], [], [])
    assert (summary["scheduled_scans"], summary["healthy_scheduled_scans"], summary["scheduled_scans_with_errors"]) == (1, 0, 1)
    empty = fetcher.summarize([], [], [], [], [], [])
    assert empty["scheduled_scans"] == 0 and empty["most_recent_scan_run_time"] is None
    assert empty["data_store_types_covered"] == [] and empty["findings_by_info_type"] == {}
    assert empty["most_recent_job_end_time"] is None and empty["most_recent_profile_time"] is None


def test_a_scan_that_never_ran_is_not_healthy():
    never_ran = {k: v for k, v in TRIGGER_GCS.items() if k != "lastRunTime"}
    trigger = fetcher.job_trigger_record(never_ran)
    config = fetcher.discovery_config_record({k: v for k, v in DISCOVERY.items() if k != "lastRunTime"})
    summary = fetcher.summarize([trigger], [config], [], [], [], [])
    assert (summary["scheduled_scans"], summary["scheduled_scans_never_run"], summary["healthy_scheduled_scans"]) == (2, 2, 0)
    ran = fetcher.summarize([fetcher.job_trigger_record(TRIGGER_GCS)], [fetcher.discovery_config_record(DISCOVERY)], [], [], [], [])
    assert ran["healthy_scheduled_scans"] == 2


def test_a_trigger_whose_latest_job_failed_is_not_healthy():
    # The trigger itself is HEALTHY with no error: it started the job. The job is what failed.
    failed = job("i-120", "FAILED", "2026-12-28T03:00:00Z", jobTriggerName=TRIGGER_GCS["name"],
                 errors=[{"details": {"code": 7, "message": "Permission denied on bucket"}}])
    jobs = [fetcher.dlp_job_record(j) for j in (JOB_DONE, JOB_DONE_EARLIER, failed, JOB_RUNNING)]
    trigger = fetcher.job_trigger_record(TRIGGER_GCS)
    status = fetcher.trigger_job_fields(trigger, jobs)
    assert status == {"jobs_read": 3, "latest_job_state": "FAILED", "latest_job_create_time": "2026-12-28T03:00:00Z"}
    summary = fetcher.summarize([{**trigger, **status}], [], jobs, [], [], [])
    assert (summary["healthy_scheduled_scans"], summary["scheduled_scans_latest_job_failed"]) == (0, 1)
    # Once a later job is done the trigger is healthy again; a job with no trigger name belongs to no trigger.
    recovered = jobs + [fetcher.dlp_job_record(job("i-130", "DONE", "2026-12-28T09:00:00.5Z", jobTriggerName=TRIGGER_GCS["name"]))]
    status = fetcher.trigger_job_fields(trigger, recovered)
    assert (status["jobs_read"], status["latest_job_state"]) == (4, "DONE")
    assert fetcher.summarize([{**trigger, **status}], [], recovered, [], [], [])["healthy_scheduled_scans"] == 1
    # The job names its trigger by project number where the trigger list spells the project id.
    numbered = fetcher.dlp_job_record(job("i-140", "FAILED", "2026-12-29T00:00:00Z",
                                          jobTriggerName="projects/123456789012/locations/us-east4/jobTriggers/daily-uploads"))
    assert fetcher.trigger_job_fields(trigger, [numbered])["latest_job_state"] == "FAILED"
    # A trigger of the same id in another location is another trigger.
    elsewhere = fetcher.job_trigger_record({**TRIGGER_GCS, "name": "projects/proj-a/locations/us/jobTriggers/daily-uploads"})
    assert fetcher.trigger_job_fields(elsewhere, jobs) == {"jobs_read": 0, "latest_job_state": None, "latest_job_create_time": None}


def test_a_location_the_api_does_not_serve_is_told_from_other_errors():
    class _Error(Exception):
        def __init__(self, status, reason):
            super().__init__(f"<HttpError {status} when requesting https://dlp.googleapis.com/v2/projects/p/locations/x/jobTriggers>")
            self.status_code, self.reason = status, reason

    assert fetcher.location_rejected(_Error(400, "Invalid location 'me-central2'.")) is True
    assert fetcher.location_rejected(_Error(404, "Region me-central2 is not supported.")) is True
    # The request URL always holds the word locations, so it is the message that has to name the location.
    assert fetcher.location_rejected(_Error(400, "Request contains an invalid argument.")) is False
    assert fetcher.location_rejected(_Error(403, "Permission denied on location us.")) is False
    assert fetcher.location_rejected(_Error(500, "location backend error")) is False
    assert fetcher.location_rejected(RuntimeError("location")) is False


def test_the_summary_says_which_info_types_were_seen_in_which_data_location():
    # The capability reports a type found outside the locations recorded for it, so the summary keeps type by location.
    abroad = {**BUCKET_PROFILE, "name": f"{EAST}/fileStoreDataProfiles/f-2", "fileStorePath": "gs://bitrip-eu",
              "fileStoreLocation": "europe-west1", "fileStoreInfoTypeSummaries": [{"infoType": {"name": "US_SOCIAL_SECURITY_NUMBER"}}]}
    nowhere = {**TABLE_PROFILE, "name": f"{EAST}/tableDataProfiles/t-2", "datasetLocation": None}
    clean = {**BUCKET_PROFILE, "name": f"{EAST}/fileStoreDataProfiles/f-3", "fileStoreLocation": "us-west1", "fileStoreInfoTypeSummaries": []}
    profiles = [fetcher.data_profile_record(TABLE_PROFILE, "table"), fetcher.data_profile_record(BUCKET_PROFILE, "file_store"),
                fetcher.data_profile_record(abroad, "file_store"), fetcher.data_profile_record(nowhere, "table"),
                fetcher.data_profile_record(clean, "file_store")]
    summary = fetcher.summarize([], [], [], profiles, [], [])
    assert summary["info_types_by_data_location"] == {
        "europe-west1": ["US_SOCIAL_SECURITY_NUMBER"],
        "unknown": ["EMAIL_ADDRESS", "PERSON_NAME"],
        "us-east4": ["EMAIL_ADDRESS", "PERSON_NAME", "US_SOCIAL_SECURITY_NUMBER"],
        "us-west1": [],
    }
    assert summary["data_profiles_by_data_location"] == {"europe-west1": 1, "unknown": 1, "us-east4": 2, "us-west1": 1}


class _Request:
    def __init__(self, response):
        self.response = response

    def execute(self, **_kwargs):
        return self.response


def _pages(pages: list[dict], asked: list):
    def request_for_page(token):
        asked.append(token)
        return _Request(pages[len(asked) - 1])
    return request_for_page


def test_newest_first_reading_stops_at_the_cap_and_says_so():
    pages = [{"jobs": [{"n": i} for i in range(3)], "nextPageToken": "p2"},
             {"jobs": [{"n": i} for i in range(3, 6)], "nextPageToken": "p3"},
             {"jobs": [{"n": 6}]}]
    asked: list = []
    items, capped = fetcher.list_newest(_pages(pages, asked), "jobs", cap=6)
    assert (len(items), capped, asked) == (6, True, [None, "p2"])
    asked = []
    items, capped = fetcher.list_newest(_pages(pages, asked), "jobs", cap=50)
    assert (len(items), capped, asked) == (7, False, [None, "p2", "p3"])
    # A last page that happens to end on the cap is the whole list, not a cut one.
    asked = []
    items, capped = fetcher.list_newest(_pages(pages, asked), "jobs", cap=7)
    assert (len(items), capped) == (7, False)


def test_newest_first_reading_stops_once_a_page_ends_past_the_window():
    pages = [{"jobs": [{"n": 9}, {"n": 8}], "nextPageToken": "p2"},
             {"jobs": [{"n": 7}, {"n": 2}], "nextPageToken": "p3"},
             {"jobs": [{"n": 1}]}]
    asked: list = []
    items, capped = fetcher.list_newest(_pages(pages, asked), "jobs", cap=3, past_window=lambda job: job["n"] < 5)
    assert ([i["n"] for i in items], capped, asked) == ([9, 8, 7, 2], False, [None, "p2"])


def test_a_list_that_does_not_come_newest_first_fails_instead_of_stopping_on_old_jobs():
    def created(item):
        return fetcher.parse_time(item.get("createTime"))

    def old(item):
        return created(item) < WINDOW_START

    # Oldest first: the first page ends on a job from before the window, which would end the reading right there.
    ascending = [{"jobs": [{"createTime": "2025-01-01T00:00:00Z"}, {"createTime": "2025-06-01T00:00:00Z"}], "nextPageToken": "p2"},
                 {"jobs": [{"createTime": "2026-12-27T00:00:00Z"}]}]
    with pytest.raises(fetcher.UnexpectedOrder):
        fetcher.list_newest(_pages(ascending, []), "jobs", cap=50, past_window=old, order_time=created)
    # Newest first inside each page, but the second page is newer than the first.
    across = [{"jobs": [{"createTime": "2026-11-02T00:00:00Z"}, {"createTime": "2026-11-01T00:00:00Z"}], "nextPageToken": "p2"},
              {"jobs": [{"createTime": "2026-12-27T00:00:00Z"}]}]
    with pytest.raises(fetcher.UnexpectedOrder):
        fetcher.list_newest(_pages(across, []), "jobs", cap=50, past_window=old, order_time=created)
    # Newest first, equal times, a missing time and times that differ only inside one second are all in order.
    descending = [{"jobs": [{"createTime": "2026-12-27T00:00:00.100Z"}, {"createTime": "2026-12-27T00:00:00.900Z"}, {},
                            {"createTime": "2026-12-26T00:00:00Z"}], "nextPageToken": "p2"},
                  {"jobs": [{"createTime": "2026-12-26T00:00:00Z"}, {"createTime": "2025-01-01T00:00:00Z"}], "nextPageToken": "p3"},
                  {"jobs": [{"createTime": "2024-01-01T00:00:00Z"}]}]
    asked: list = []
    items, capped = fetcher.list_newest(_pages(descending, asked), "jobs", cap=50, past_window=old, order_time=created)
    assert (len(items), capped, asked) == (6, False, [None, "p2"])
    # A list that fits one page was read whole, so its order decides nothing.
    whole = [{"jobs": [{"createTime": "2025-01-01T00:00:00Z"}, {"createTime": "2026-12-27T00:00:00Z"}]}]
    assert len(fetcher.list_newest(_pages(whole, []), "jobs", cap=50, past_window=old, order_time=created)[0]) == 2


# --- main() through the discovery client (needs the gcp extra) ---

DLP = r"dlp\.googleapis\.com/v2/projects/proj-a/locations"


def _stamp(days_ago: float) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def route_everything(gcp_fake, monkeypatch, *, triggers=None, jobs=None):
    monkeypatch.setenv("GCP_DLP_LOCATIONS", "us-east4,global")
    recent = [{**JOB_RUNNING, "createTime": _stamp(0.1)}, {**JOB_DONE, "createTime": _stamp(1), "endTime": _stamp(0.9)}]
    older = [{**JOB_FAILED, "createTime": _stamp(40), "endTime": _stamp(40)},
             {**JOB_DONE_EARLIER, "createTime": _stamp(400), "endTime": _stamp(400)}]
    gcp_fake.on(DLP + r"/us-east4/jobTriggers",
                *(triggers or ({"jobTriggers": [TRIGGER_GCS, TRIGGER_CANCELLED], "nextPageToken": "page2"},
                               {"jobTriggers": [TRIGGER_BQ]})))
    gcp_fake.on(DLP + r"/global/jobTriggers", {"jobTriggers": [TRIGGER_HYBRID]})
    gcp_fake.on(DLP + r"/us-east4/discoveryConfigs", {"discoveryConfigs": [DISCOVERY]})
    gcp_fake.on(DLP + r"/global/discoveryConfigs", {"discoveryConfigs": [PAUSED_DISCOVERY]})
    gcp_fake.on(DLP + r"/us-east4/connections", {"connections": [BROKEN_CONNECTION, CONNECTION]})
    gcp_fake.on(DLP + r"/global/connections", {})
    gcp_fake.on(DLP + r"/us-east4/dlpJobs",
                *(jobs or ({"jobs": recent, "nextPageToken": "page2"}, {"jobs": older, "nextPageToken": "page3"})))
    gcp_fake.on(DLP + r"/global/dlpJobs", {})
    gcp_fake.on(DLP + r"/us-east4/tableDataProfiles", {"tableDataProfiles": [TABLE_PROFILE]})
    gcp_fake.on(DLP + r"/us-east4/fileStoreDataProfiles", {"fileStoreDataProfiles": [BUCKET_PROFILE]})
    gcp_fake.on(DLP + r"/global/(table|fileStore)DataProfiles", {})
    gcp_fake.on(DLP + r"/us-east4/inspectTemplates/pii", TEMPLATE)
    gcp_fake.on(r"/v2/organizations/123456/locations/global/inspectTemplates/org-pii",
                permission_denied("dlp.inspectTemplates.get", "organizations/123456"))


def test_fixtures_use_fields_the_api_defines(gcp_fake):
    prefix = "GooglePrivacyDlpV2"
    for trigger in (TRIGGER_GCS, TRIGGER_BQ, TRIGGER_HYBRID, TRIGGER_CANCELLED):
        assert unknown_fields("dlp", "v2", f"{prefix}JobTrigger", trigger) == []
    for config in (DISCOVERY, PAUSED_DISCOVERY):
        assert unknown_fields("dlp", "v2", f"{prefix}DiscoveryConfig", config) == []
    for one in (JOB_DONE, JOB_DONE_EARLIER, JOB_FAILED, JOB_RUNNING):
        assert unknown_fields("dlp", "v2", f"{prefix}DlpJob", one) == []
    assert unknown_fields("dlp", "v2", f"{prefix}TableDataProfile", TABLE_PROFILE) == []
    assert unknown_fields("dlp", "v2", f"{prefix}FileStoreDataProfile", BUCKET_PROFILE) == []
    assert unknown_fields("dlp", "v2", f"{prefix}InspectTemplate", TEMPLATE) == []
    for connection in (CONNECTION, BROKEN_CONNECTION):
        assert unknown_fields("dlp", "v2", f"{prefix}Connection", connection) == []
    # unknown_fields does catch a field the API does not define.
    assert unknown_fields("dlp", "v2", f"{prefix}JobTrigger", {"lastRun": "x"}) == [f"{prefix}JobTrigger.lastRun"]


def test_main_reads_every_location_and_page_and_writes_sorted_evidence(gcp_fake, monkeypatch, tmp_path):
    route_everything(gcp_fake, monkeypatch)
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path, environment="prod")
    assert (code, status) == (0, None)
    results, summary, metadata = evidence["results"], evidence["summary"], evidence["metadata"]

    assert results["locations"] == ["us-east4", "global"]
    assert [t["name"] for t in results["job_triggers"]] == ["hybrid-intake", "daily-uploads", "retired", "weekly-orders"]
    assert any("us-east4/jobTriggers" in c and "pageToken=page2" in c for c in gcp_fake.calls)
    assert [c["name"] for c in results["discovery_configs"]] == ["1", "7788"]
    # Newest first, and the page that ends past the look-back window is the last one asked for.
    job_calls = [c for c in gcp_fake.calls if "us-east4/dlpJobs" in c]
    assert len(job_calls) == 2 and all("orderBy=create_time+desc" in c and "type=INSPECT_JOB" in c for c in job_calls)
    assert [j["name"] for j in results["jobs"]] == ["i-080", "i-100", "i-110"]       # the 400-day-old job is left out
    assert [c["name"] for c in results["cloud_sql_connections"]] == ["app-db", "old-db"]
    assert [p["name"] for p in results["data_profiles"]] == ["f-1", "t-1"]
    assert [(t["resource_name"], t["readable"]) for t in results["inspect_templates"]] == [
        (ORG_TEMPLATE_NAME, False), (TEMPLATE_NAME, True)]

    assert summary["dlp_api_readable"] is True and summary["locations_read"] == 2
    assert (summary["scheduled_scans"], summary["healthy_scheduled_scans"], summary["paused_scheduled_scans"]) == (5, 2, 2)
    assert summary["data_store_types_covered"] == ["cloud_sql", "cloud_storage"]
    assert (summary["jobs_read"], summary["jobs_done"], summary["jobs_failed"], summary["jobs_in_progress"]) == (3, 1, 1, 1)
    assert summary["job_cap_reached"] is False and summary["job_lookback_days"] == 90
    assert summary["findings_by_info_type"] == {"EMAIL_ADDRESS": 12, "US_SOCIAL_SECURITY_NUMBER": 3}
    assert summary["data_profiles_read"] == 2 and summary["inspect_templates_not_readable"] == 1

    assert (metadata["project"], metadata["environment"]) == ("proj-a", "prod")
    assert metadata["partial_failure"] is False and metadata["api_failures"] == []
    # A template kept on the organization, which a project role cannot read, is skipped and said to be unread.
    assert [s["operation"] for s in metadata["skipped_calls"]] == [
        f"dlp.organizations.locations.inspectTemplates.get ({ORG_TEMPLATE_NAME})"]
    assert (tmp_path / "evidence" / "gcp_sensitive_data_protection_configuration_proj-a.json").exists()
    written = (tmp_path / "evidence" / "gcp_sensitive_data_protection_configuration_proj-a.json").read_text()
    for secret in FORBIDDEN + ["dlp_reader_login"]:
        assert secret not in written
    gcp_fake.assert_clean(capped=("us-east4/dlpJobs",))  # the look-back stops this list early


def test_every_documented_location_is_read_when_none_is_configured(gcp_fake, monkeypatch, tmp_path):
    monkeypatch.delenv("GCP_DLP_LOCATIONS", raising=False)
    gcp_fake.on(DLP + r"/[a-z0-9-]+/(jobTriggers|discoveryConfigs|connections|dlpJobs|tableDataProfiles|fileStoreDataProfiles)\?", {})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    assert evidence["results"]["locations"] == list(fetcher.DLP_LOCATIONS)
    assert evidence["summary"]["locations_read"] == len(fetcher.DLP_LOCATIONS)
    assert evidence["summary"]["scheduled_scans"] == 0 and evidence["summary"]["dlp_api_readable"] is True
    assert len(gcp_fake.calls) == 6 * len(fetcher.DLP_LOCATIONS)
    for location in fetcher.DLP_LOCATIONS:
        assert any(f"/locations/{location}/jobTriggers?" in c for c in gcp_fake.calls)
    gcp_fake.assert_clean()


def test_an_api_that_was_never_enabled_is_evidence_not_a_failure(gcp_fake, monkeypatch, tmp_path):
    monkeypatch.setenv("GCP_DLP_LOCATIONS", "us-east4,global")
    gcp_fake.on(DLP, service_disabled("dlp.googleapis.com"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    assert evidence["summary"]["dlp_api_readable"] is False and evidence["summary"]["scheduled_scans"] == 0
    assert evidence["summary"]["locations_read"] == 0 and evidence["results"]["locations"] == []
    assert evidence["metadata"]["partial_failure"] is False
    assert [s["operation"] for s in evidence["metadata"]["skipped_calls"]] == ["dlp.projects.locations.jobTriggers.list"]
    assert len(gcp_fake.calls) == 1


def test_a_denied_list_fails_the_run_and_says_why(gcp_fake, monkeypatch, tmp_path):
    monkeypatch.setenv("GCP_DLP_LOCATIONS", "us-east4,global")
    gcp_fake.on(DLP, permission_denied("dlp.jobTriggers.list"))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert status["code"] == "not_authorized" and "dlp.projects.locations.jobTriggers.list" in status["error"]
    assert evidence["metadata"]["partial_failure"] is True
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]][0] == "dlp.projects.locations.jobTriggers.list"
    assert evidence["summary"]["dlp_api_readable"] is False


def test_a_trigger_page_that_fails_part_way_keeps_no_partial_list(gcp_fake, monkeypatch, tmp_path):
    route_everything(gcp_fake, monkeypatch, triggers=(
        {"jobTriggers": [TRIGGER_GCS], "nextPageToken": "page2"}, permission_denied("dlp.jobTriggers.list")))
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1
    assert evidence["results"]["job_triggers"] == [] and evidence["summary"]["dlp_api_readable"] is False
    assert evidence["summary"]["scheduled_scans"] == 0


def test_a_later_list_that_fails_leaves_nothing_that_reads_as_a_complete_picture(gcp_fake, monkeypatch, tmp_path):
    route_everything(gcp_fake, monkeypatch, jobs=(permission_denied("dlp.jobs.list"),))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized"
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["dlp.projects.locations.dlpJobs.list"]
    results = evidence["results"]
    assert results["job_triggers"] == [] and results["discovery_configs"] == [] and results["jobs"] == []
    assert results["data_profiles"] == [] and results["locations"] == [] and results["cloud_sql_connections"] == []
    assert evidence["summary"]["dlp_api_readable"] is False and evidence["summary"]["healthy_scheduled_scans"] == 0


def test_more_jobs_than_the_cap_is_said_not_hidden(gcp_fake, monkeypatch, tmp_path):
    monkeypatch.setattr(fetcher, "MAX_JOBS_PER_LOCATION", 2)
    page = {"jobs": [{**JOB_DONE, "name": f"{EAST}/dlpJobs/i-20{i}", "createTime": _stamp(1)} for i in range(2)],
            "nextPageToken": "more"}
    route_everything(gcp_fake, monkeypatch, jobs=(page,))
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 0
    assert evidence["summary"]["job_cap_reached"] is True and evidence["summary"]["jobs_read"] == 2
    assert len([c for c in gcp_fake.calls if "us-east4/dlpJobs" in c]) == 1


def test_a_deleted_template_is_recorded_and_a_denied_one_in_the_project_fails(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(DLP + r"/us-east4/inspectTemplates/pii", not_found(TEMPLATE_NAME))
    route_everything(gcp_fake, monkeypatch)
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 0
    assert [t["readable"] for t in evidence["results"]["inspect_templates"]] == [False, False]
    assert evidence["summary"]["inspect_templates_not_readable"] == 2
    assert len(evidence["metadata"]["skipped_calls"]) == 2


def test_a_template_in_the_project_that_is_denied_is_a_failure(gcp_fake, monkeypatch, tmp_path):
    gcp_fake.on(DLP + r"/us-east4/inspectTemplates/pii", permission_denied("dlp.inspectTemplates.get"))
    route_everything(gcp_fake, monkeypatch)
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized"
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == [
        f"dlp.projects.locations.inspectTemplates.get ({TEMPLATE_NAME})"]


def test_jobs_served_oldest_first_fail_the_run(gcp_fake, monkeypatch, tmp_path):
    page = {"jobs": [{**JOB_DONE_EARLIER, "createTime": _stamp(400)}, {**JOB_FAILED, "createTime": _stamp(200)}],
            "nextPageToken": "page2"}
    route_everything(gcp_fake, monkeypatch, jobs=(page, {"jobs": [{**JOB_FAILED, "name": f"{EAST}/dlpJobs/i-new", "createTime": _stamp(1)}]}))
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and "newest first" in status["error"]
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["dlp.projects.locations.dlpJobs.list"]
    assert evidence["results"]["jobs"] == [] and evidence["summary"]["dlp_api_readable"] is False


def test_main_ties_each_trigger_to_its_jobs(gcp_fake, monkeypatch, tmp_path):
    failed = {**JOB_FAILED, "name": f"{EAST}/dlpJobs/i-999", "createTime": _stamp(0.05), "jobTriggerName": TRIGGER_GCS["name"]}
    done = {**JOB_DONE, "createTime": _stamp(1), "endTime": _stamp(0.9)}
    route_everything(gcp_fake, monkeypatch, jobs=({"jobs": [failed, done]},))
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 0
    daily = next(t for t in evidence["results"]["job_triggers"] if t["name"] == "daily-uploads")
    assert (daily["jobs_read"], daily["latest_job_state"]) == (2, "FAILED")
    summary = evidence["summary"]
    # Of the five scheduled scans only the discovery configuration is left healthy.
    assert (summary["healthy_scheduled_scans"], summary["scheduled_scans_latest_job_failed"]) == (1, 1)


REJECTED = ApiError(400, "Invalid location 'me-central2' for this project.", grpc_status="INVALID_ARGUMENT")


def test_a_built_in_location_the_api_rejects_is_skipped_and_named(gcp_fake, monkeypatch, tmp_path):
    monkeypatch.delenv("GCP_DLP_LOCATIONS", raising=False)
    gcp_fake.on(DLP + r"/me-central2/jobTriggers\?", REJECTED)
    gcp_fake.on(DLP + r"/us-east4/jobTriggers\?", {"jobTriggers": [TRIGGER_GCS]})
    gcp_fake.on(DLP + r"/[a-z0-9-]+/(jobTriggers|discoveryConfigs|connections|dlpJobs|tableDataProfiles|fileStoreDataProfiles)\?", {})
    gcp_fake.on(DLP + r"/us-east4/inspectTemplates/pii", TEMPLATE)
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert (code, status) == (0, None)
    read = [location for location in fetcher.DLP_LOCATIONS if location != "me-central2"]
    assert evidence["results"]["locations"] == read and evidence["results"]["locations_not_available"] == ["me-central2"]
    summary = evidence["summary"]
    assert (summary["dlp_api_readable"], summary["locations_read"]) == (True, len(read))
    assert summary["locations_not_available"] == ["me-central2"] and summary["scheduled_scans"] == 1
    assert [s["operation"] for s in evidence["metadata"]["skipped_calls"]] == ["dlp.projects.locations.jobTriggers.list (me-central2)"]
    # The rejected location is asked once, and the other five lists leave it alone.
    assert len([c for c in gcp_fake.calls if "/locations/me-central2/" in c]) == 1
    assert len(gcp_fake.calls) == 6 * len(read) + 1 + 1
    gcp_fake.assert_clean()


def test_a_location_the_operator_chose_or_the_global_location_must_answer(gcp_fake, monkeypatch, tmp_path):
    # Chosen by the operator: a rejected location is a wrong setting, and the run says so.
    monkeypatch.setenv("GCP_DLP_LOCATIONS", "us-east4,me-central2")
    gcp_fake.on(DLP + r"/me-central2/jobTriggers\?", REJECTED)
    gcp_fake.on(DLP + r"/us-east4/", {})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "bad_config"
    assert evidence["summary"]["dlp_api_readable"] is False and evidence["summary"]["locations_not_available"] == []


def test_a_rejected_global_location_or_a_denial_in_any_location_fails_the_run(gcp_fake, monkeypatch, tmp_path):
    monkeypatch.delenv("GCP_DLP_LOCATIONS", raising=False)
    gcp_fake.on(DLP + r"/global/jobTriggers\?", ApiError(400, "Invalid location 'global'.", grpc_status="INVALID_ARGUMENT"))
    code, evidence, _status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and evidence["summary"]["dlp_api_readable"] is False and len(gcp_fake.calls) == 1


def test_a_denial_in_one_built_in_location_is_not_read_as_a_rejected_location(gcp_fake, monkeypatch, tmp_path):
    monkeypatch.delenv("GCP_DLP_LOCATIONS", raising=False)
    gcp_fake.on(DLP + r"/us/jobTriggers\?", permission_denied("dlp.jobTriggers.list", "projects/proj-a/locations/us"))
    gcp_fake.on(DLP + r"/[a-z0-9-]+/jobTriggers\?", {})
    code, evidence, status = gcp_fake.run_main(fetcher, monkeypatch, tmp_path)
    assert code == 1 and status["code"] == "not_authorized"
    assert evidence["results"]["locations"] == [] and evidence["summary"]["dlp_api_readable"] is False

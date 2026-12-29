"""Unit tests for fetchers/gitlab/terraform_drift/fetcher.py."""

import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

import pytest

FETCHER_PATH = Path(__file__).resolve().parents[1] / "fetchers" / "gitlab" / "terraform_drift" / "fetcher.py"
spec = importlib.util.spec_from_file_location("gitlab_terraform_drift_fetcher", FETCHER_PATH)
mod = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(mod)

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)


def _response(payload, status=200, next_page=""):
    response = MagicMock()
    response.status_code = status
    response.headers = {"x-next-page": next_page}
    response.json.return_value = payload
    response.text = json.dumps(payload)
    return response


def _summary(**overrides):
    doc = {
        "schema_version": "1",
        "project": "group/project",
        "commit_sha": "abc123",
        "ref": "main",
        "pipeline_id": "9",
        "job_id": "8",
        "run_at": "2026-12-18T06:00:00Z",
        "workspaces": [
            {
                "name": "prod",
                "exit_code": 0,
                "drift_detected": False,
                "add": 0,
                "change": 0,
                "destroy": 0,
                "error": None,
                "changes": [],
            },
            {
                "name": "network",
                "exit_code": 2,
                "drift_detected": True,
                "add": 1,
                "change": 0,
                "destroy": 0,
                "error": None,
                "changes": [{"address": "aws_vpc.main", "action": "create"}],
            },
        ],
    }
    doc.update(overrides)
    return doc


def _session(summary):
    session = MagicMock()

    def get(url, headers=None, timeout=None):
        if url.endswith("/pipelines?ref=main&source=schedule&order_by=updated_at&sort=desc&per_page=100&page=1"):
            return _response([
                {"id": 3, "status": "running", "source": "schedule", "ref": "main"},
                {
                    "id": 9,
                    "status": "failed",
                    "source": "schedule",
                    "ref": "main",
                    "sha": "abc123",
                    "web_url": "https://gitlab.example/p/-/pipelines/9",
                    "updated_at": "2026-12-18T06:05:00Z",
                },
            ])
        if "/pipelines/9/jobs" in url:
            return _response([
                {"id": 8, "name": "terraform_drift", "status": "failed", "web_url": "https://gitlab.example/jobs/8", "finished_at": "2026-12-18T06:05:00Z"},
            ])
        if url.endswith("/jobs/8/artifacts/drift-summary.json"):
            return _response(summary)
        raise AssertionError(url)

    session.get.side_effect = get
    return session


def test_collect_records_drift_and_documents_summary(assert_summary_documented):
    payload = mod.collect(
        gitlab_url="https://gitlab.example",
        api_token="token",
        project_id="group/project",
        branch="main",
        job_name="terraform_drift",
        artifact_path="drift-summary.json",
        pipeline_source="schedule",
        expected_workspaces=["prod", "network"],
        freshness_window_days=2,
        now=NOW,
        session=_session(_summary()),
    )
    assert_summary_documented("gitlab/terraform_drift", payload["summary"])
    summary = payload["summary"]
    assert summary["pipeline_found"] is True
    assert summary["artifact_found"] is True
    assert summary["workspaces_checked"] == 2
    assert summary["workspaces_with_drift"] == 1
    assert summary["workspaces_errored"] == 0
    assert summary["resources_to_add"] == 1
    assert summary["days_since_run"] == 0
    assert payload["pipeline"]["id"] == 9
    assert payload["metadata"] == {"partial_failure": False, "api_failures": []}


def test_missing_expected_workspace_counts_as_error():
    payload = mod.collect(
        gitlab_url="https://gitlab.example",
        api_token="token",
        project_id="group/project",
        branch="main",
        job_name="terraform_drift",
        artifact_path="drift-summary.json",
        pipeline_source="schedule",
        expected_workspaces=["prod", "network", "storage"],
        freshness_window_days=2,
        now=NOW,
        session=_session(_summary()),
    )
    assert payload["summary"]["workspaces_checked"] == 3
    assert payload["summary"]["workspaces_errored"] == 1


def test_plan_values_are_rejected():
    dirty = _summary()
    dirty["workspaces"][0]["changes"] = [{"address": "aws_db_instance.db", "action": "update", "before": {"password": "x"}}]
    with pytest.raises(mod.CollectionError) as exc:
        mod.collect(
            gitlab_url="https://gitlab.example",
            api_token="token",
            project_id="group/project",
            branch="main",
            job_name="terraform_drift",
            artifact_path="drift-summary.json",
            pipeline_source="schedule",
            expected_workspaces=[],
            freshness_window_days=2,
            now=NOW,
            session=_session(dirty),
        )
    assert "forbidden field before" in str(exc.value)


def test_no_completed_schedule_fails():
    session = MagicMock()
    session.get.return_value = _response([{"id": 1, "status": "running", "source": "schedule", "ref": "main"}])
    with pytest.raises(mod.CollectionError) as exc:
        mod.collect(
            gitlab_url="https://gitlab.example",
            api_token="token",
            project_id="group/project",
            branch="main",
            job_name="terraform_drift",
            artifact_path="drift-summary.json",
            pipeline_source="schedule",
            expected_workspaces=[],
            freshness_window_days=2,
            now=NOW,
            session=session,
        )
    assert exc.value.code == "bad_config"

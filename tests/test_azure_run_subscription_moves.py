"""The rules the SQL and disk encryption fetchers inherit from azure_rest.run_subscription, on ARM-shaped responses.

Each test runs a fetcher's main() in this process against tools/evidence_diff_azure.py's fake ARM (installed with
monkeypatch), through the real azure-mgmt SDK and the real runner.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

# The fetchers and the fake's credentials need the azure extra; CI runs this file in the sdk job.
pytest.importorskip("azure.identity")
pytest.importorskip("azure.mgmt.sql")
pytest.importorskip("azure.mgmt.compute")

REPO_ROOT = Path(__file__).resolve().parent.parent
AZURE = REPO_ROOT / "fetchers" / "azure"
sys.path.insert(0, str(AZURE / "_shared"))


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fake = _load(REPO_ROOT / "tools" / "evidence_diff_azure.py", "evidence_diff_azure_under_test")
FETCHERS = {name: _load(AZURE / name / "fetcher.py", f"azure_{name}_runner_under_test")
            for name in ("sql_server_configuration", "sql_encryption_status", "disk_encryption_status")}
LISTS = {"sql_server_configuration": "sql.servers.list", "sql_encryption_status": "sql.servers.list",
         "disk_encryption_status": "compute.disks.list"}


def _run(name, scenario, monkeypatch, tmp_path, env=()):
    calls = {"n": 0, "unmodeled": 0}
    fake.install(scenario, calls, patch=monkeypatch.setattr)
    for var in ("AZURE_TARGET_SUBSCRIPTION_ONLY", "AZURE_RESOURCE_EXCLUSIONS", "AZURE_RESOURCE_INCLUSIONS"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("AZURE_SUBSCRIPTION_ID", fake.SUB)
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    monkeypatch.setenv("PYTHON_DOTENV_DISABLED", "1")
    for var, value in dict(env).items():
        monkeypatch.setenv(var, value) if value is not None else monkeypatch.delenv(var, raising=False)
    code = FETCHERS[name].main()
    found = list(tmp_path.glob(f"azure_{name}_*.json"))
    status = tmp_path / "status.json"
    return (code, json.loads(found[0].read_text()) if found else None,
            json.loads(status.read_text()) if status.exists() else None, calls)


@pytest.mark.parametrize("name", FETCHERS)
def test_happy_path_writes_evidence_and_exits_0(name, monkeypatch, tmp_path):
    code, evidence, status, calls = _run(name, "happy", monkeypatch, tmp_path)
    assert (code, status, calls["unmodeled"]) == (0, None, 0)
    assert evidence["metadata"]["api_failures"] == [] and evidence["metadata"]["partial_failure"] is False
    assert evidence["results"]["provider_registration_status"] == "registered"
    assert "read_scope" not in evidence["results"]


@pytest.mark.parametrize("name", FETCHERS)
def test_a_403_on_the_list_is_recorded_and_fails_the_run(name, monkeypatch, tmp_path):
    code, evidence, status, _ = _run(name, "list_403", monkeypatch, tmp_path)
    failures = evidence["metadata"]["api_failures"]
    assert code == 1 and evidence["metadata"]["partial_failure"] is True
    assert [f["operation"] for f in failures] == [LISTS[name]] and "AuthorizationFailed" in failures[0]["message"]
    assert status["code"] == "not_authorized" and LISTS[name] in status["error"]


@pytest.mark.parametrize("name", FETCHERS)
def test_no_subscription_reads_nothing_more_and_fails(name, monkeypatch, tmp_path):
    code, evidence, status, calls = _run(name, "no_subscription", monkeypatch, tmp_path, {"AZURE_SUBSCRIPTION_ID": None})
    assert code == 1 and calls["n"] == 1  # the subscriptions list, then nothing
    assert (evidence["results"], evidence["summary"]) == ({}, {})
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["resolve_subscription"]
    assert evidence["metadata"]["subscription_source"] == "unresolved" and status is not None


@pytest.mark.parametrize("name", FETCHERS)
def test_a_credential_that_cannot_be_built_reads_nothing_and_fails(name, monkeypatch, tmp_path):
    def no_identity(_sub):
        raise ImportError("No module named 'azure.identity'")

    monkeypatch.setattr(sys.modules["azure_rest"], "pinned_credential", no_identity)
    code, evidence, status, calls = _run(name, "happy", monkeypatch, tmp_path)
    assert code == 1 and calls["n"] == 0
    assert (evidence["results"], evidence["summary"]) == ({}, {})
    assert evidence["metadata"]["api_failures"][0]["operation"] == "azure.identity.DefaultAzureCredential"
    assert status["code"] == "internal_error"


@pytest.mark.parametrize("name", FETCHERS)
def test_a_token_failure_is_recorded_on_the_first_read(name, monkeypatch, tmp_path):
    code, evidence, status, calls = _run(name, "token_fails", monkeypatch, tmp_path)
    assert code == 1 and calls["n"] == 0
    failures = evidence["metadata"]["api_failures"]
    assert failures[0]["type"] == "ClientAuthenticationError" and status["code"] == "auth_failed"
    assert evidence["results"]["provider_registration_status"] == "unknown"


@pytest.mark.parametrize("name", FETCHERS)
def test_strict_read_scope_marks_the_evidence(name, monkeypatch, tmp_path):
    code, evidence, _, _ = _run(name, "happy", monkeypatch, tmp_path, {"AZURE_TARGET_SUBSCRIPTION_ONLY": "true"})
    assert code == 0 and evidence["results"]["read_scope"] == "target_subscription"


@pytest.mark.parametrize("name", FETCHERS)
def test_a_bad_read_scope_setting_reads_nothing_and_fails_as_bad_config(name, monkeypatch, tmp_path):
    code, evidence, status, calls = _run(name, "happy", monkeypatch, tmp_path, {"AZURE_TARGET_SUBSCRIPTION_ONLY": "maybe"})
    assert code == 1 and calls["n"] == 0
    assert (evidence["results"], evidence["summary"]) == ({}, {})
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["config AZURE_TARGET_SUBSCRIPTION_ONLY"]
    assert status["code"] == "bad_config"

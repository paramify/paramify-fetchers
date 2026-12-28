"""A bad AZURE_TARGET_SUBSCRIPTION_ONLY off the shared runners: azure_common's check, its backstops, and every fetcher.

The fetcher sweep runs each Azure fetcher that reads the setting in this process against tools/evidence_diff_azure.py's
fake, under tests/conftest.py's no_network. It needs the azure extra, so CI runs this file in the sdk job.
"""

from __future__ import annotations

import importlib.util
import json
import logging
import re
import runpy
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
AZURE = REPO_ROOT / "fetchers" / "azure"
sys.path.insert(0, str(AZURE / "_shared"))
import arm_rest  # noqa: E402
import azure_common  # noqa: E402
import azure_rest  # noqa: E402

SUB = "00000000-0000-4000-8000-000000000001"
OPERATION = "config AZURE_TARGET_SUBSCRIPTION_ONLY"
BAD = "invalid setting AZURE_TARGET_SUBSCRIPTION_ONLY='maybe': AZURE_TARGET_SUBSCRIPTION_ONLY must be true or false"


@pytest.fixture
def env(monkeypatch, tmp_path):
    for name in ("AZURE_TARGET_SUBSCRIPTION_ONLY", "AZURE_SUBSCRIPTION_ID", "AZURE_RESOURCE_EXCLUSIONS",
                 "AZURE_RESOURCE_INCLUSIONS", "AZURE_AUTHORITY_HOST", "AZURE_CLIENT_ID"):
        monkeypatch.delenv(name, raising=False)
    for name, value in {"PYTHON_DOTENV_DISABLED": "1", "LOG_LEVEL": "CRITICAL", "EVIDENCE_DIR": str(tmp_path),
                        "FETCHER_STATUS_FILE": str(tmp_path / "status.json")}.items():
        monkeypatch.setenv(name, value)
    monkeypatch.chdir(tmp_path)

    def setenv(**values):
        for name, value in values.items():
            monkeypatch.setenv(name, value)

    return setenv


@pytest.mark.parametrize("value, subscription, scope", [(None, SUB, None), ("false", SUB, None), ("true", SUB, SUB)])
def test_read_scope_returns_the_scope_for_a_good_value(env, value, subscription, scope):
    env(AZURE_SUBSCRIPTION_ID=subscription, **({"AZURE_TARGET_SUBSCRIPTION_ONLY": value} if value else {}))
    assert azure_common.read_scope() == scope
    collector = azure_common.Collector(logging.getLogger("t"))
    assert azure_common.read_scope_ok(collector) and collector.failures == []


@pytest.mark.parametrize("value, subscription, message", [
    ("maybe", SUB, BAD),
    ("true", None, "invalid setting AZURE_TARGET_SUBSCRIPTION_ONLY='true': AZURE_SUBSCRIPTION_ID is required with "
                   "AZURE_TARGET_SUBSCRIPTION_ONLY"),
])
def test_a_bad_setting_is_recorded_once_in_the_runners_words(env, value, subscription, message):
    env(AZURE_TARGET_SUBSCRIPTION_ONLY=value, **({"AZURE_SUBSCRIPTION_ID": subscription} if subscription else {}))
    with pytest.raises(ValueError, match=re.escape(message)):
        azure_common.read_scope()
    collector = azure_common.Collector(logging.getLogger("t"))
    assert not azure_common.read_scope_ok(collector)
    assert collector.failures == [{"operation": OPERATION, "type": "ValueError", "message": message}]
    assert azure_common.classify_failure_code(collector.failures) == "bad_config"


def test_the_backstops_raise_in_the_same_words(env):
    env(AZURE_TARGET_SUBSCRIPTION_ONLY="maybe", AZURE_SUBSCRIPTION_ID=SUB)
    with pytest.raises(ValueError, match=re.escape(BAD)):
        azure_common.arm_client_kwargs()
    with pytest.raises(ValueError, match=re.escape(BAD)):
        arm_rest.get_json(SimpleNamespace(), "/subscriptions/x")


def _evidence(tmp_path, stem):
    [path] = tmp_path.glob(f"{stem}_*.json")
    status = json.loads((tmp_path / "status.json").read_text())
    evidence = json.loads(path.read_text())
    evidence["metadata"] = {k: v for k, v in evidence["metadata"].items() if not k.endswith(("_at", "datetime"))}
    path.unlink()
    (tmp_path / "status.json").unlink()
    return path.name.replace(stem, "<stem>"), evidence, status


@pytest.mark.parametrize("subscription", [SUB, None])
def test_the_exit_writes_what_run_subscription_writes(env, monkeypatch, tmp_path, subscription):
    env(AZURE_TARGET_SUBSCRIPTION_ONLY="maybe", **({"AZURE_SUBSCRIPTION_ID": subscription} if subscription else {}))
    monkeypatch.setattr(azure_rest, "pinned_credential", lambda sub: pytest.fail("a credential was built"))
    runner = azure_rest.run_subscription(fetcher="azure_probe", logger=logging.getLogger("t"),
                                         collect=lambda *a: pytest.fail("the runner read"))
    from_runner = _evidence(tmp_path, "azure_probe")
    collector = azure_common.Collector(logging.getLogger("t"))
    assert not azure_common.read_scope_ok(collector)
    shared = azure_common.bad_read_scope_exit(collector, tmp_path, "azure_other")
    assert runner == shared == 1 and _evidence(tmp_path, "azure_other") == from_runner


# The fetchers that don't read the setting: Azure DevOps, and the Entra fetchers on the Graph SDK alone.
def _reads_the_setting(path: Path) -> bool:
    source = path.read_text()
    if path.parent.name.startswith("devops_"):
        return False
    return not ("msgraph" in source and not re.search(r"resolve_subscription|target_subscription_scope|run_tenant",
                                                       source))


FETCHERS = sorted(p.parent.name for p in AZURE.glob("*/fetcher.py") if _reads_the_setting(p))


def test_the_sweep_covers_the_fetchers_off_the_runners():
    assert {"key_vault_configuration", "app_gateway_waf", "entra_sign_ins", "defender_sql_vulnerability_report",
            "residual_resources", "backup_vault_protection"} <= set(FETCHERS)
    assert "entra_groups" not in FETCHERS and "devops_pipelines" not in FETCHERS and len(FETCHERS) >= 98


@pytest.mark.parametrize("name", FETCHERS)
def test_a_bad_value_reads_nothing_and_fails_as_bad_config(name, env, no_network, monkeypatch, tmp_path):
    pytest.importorskip("azure.mgmt.resource")
    pytest.importorskip("msgraph")
    spec = importlib.util.spec_from_file_location("evidence_diff_azure_scope", REPO_ROOT / "tools" / "evidence_diff_azure.py")
    fake = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fake)
    calls = {"n": 0, "unmodeled": 0}
    fake.install("read_scope_bad_value", calls, patch=monkeypatch.setattr)
    env(AZURE_TARGET_SUBSCRIPTION_ONLY="maybe", AZURE_SUBSCRIPTION_ID=fake.SUB, AZURE_TENANT_ID=fake.TENANT)
    with pytest.raises(SystemExit) as exit_:
        runpy.run_path(str(AZURE / name / "fetcher.py"), run_name="__main__")
    code = exit_.value.code
    status = json.loads((tmp_path / "status.json").read_text())
    assert (code, status["code"], calls) == (1, "bad_config", {"n": 0, "unmodeled": 0})
    assert f"{OPERATION}: ValueError: {BAD}" in status["error"]
    for path in tmp_path.glob("azure_*.json"):  # issue-report fetchers write no file
        assert json.loads(path.read_text())["metadata"]["api_failures"] == [
            {"operation": OPERATION, "type": "ValueError", "message": BAD}]

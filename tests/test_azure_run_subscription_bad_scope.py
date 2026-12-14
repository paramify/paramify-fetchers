"""azure_rest.run_subscription with a bad AZURE_TARGET_SUBSCRIPTION_ONLY: evidence with code bad_config, nothing read."""

import json
import logging
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "fetchers/azure/_shared"))
import azure_rest  # noqa: E402

SUB = "00000000-0000-4000-8000-000000000001"
NAME = "azure_scope_probe"
ENV = ("AZURE_TARGET_SUBSCRIPTION_ONLY", "AZURE_SUBSCRIPTION_ID", "AZURE_TENANT_ID", "AZURE_AUTHORITY_HOST",
       "AZURE_ENVIRONMENT", "AZURE_CLIENT_ID")


class Session:
    def __init__(self):
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append(url)
        return SimpleNamespace(status_code=200, json=lambda: {"value": []})


@pytest.fixture
def run(monkeypatch, tmp_path):
    for name in ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("PYTHON_DOTENV_DISABLED", "1")
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    monkeypatch.chdir(tmp_path)
    built, collected = [], []

    def credential(subscription_id):
        built.append(subscription_id)
        return SimpleNamespace(get_token=lambda scope: SimpleNamespace(token="synthetic-only", expires_on=9999999999))

    def no_listing(*_args):
        raise AssertionError("the ambient subscription list was read")

    def collect(client, subscription_id, collector):
        collected.append((subscription_id, client.arm_subscription_scope))
        client.get(f"/subscriptions/{subscription_id}/resourceGroups", "2021-04-01")
        return {}, {"probe": 1}

    monkeypatch.setattr(azure_rest, "pinned_credential", credential)
    monkeypatch.setattr(sys.modules["azure_common"], "enabled_subscription_ids", no_listing)

    def go(**env):
        for name, value in env.items():
            monkeypatch.setenv(name, value)
        session = Session()
        code = azure_rest.run_subscription(fetcher=NAME, logger=logging.getLogger("scope-probe"),
                                           collect=collect, session=session)
        files = sorted(tmp_path.glob(f"{NAME}_*.json"))
        status = tmp_path / "status.json"
        return SimpleNamespace(
            code=code, files=[f.name for f in files], evidence=json.loads(files[0].read_text()) if files else None,
            status=json.loads(status.read_text()) if status.exists() else None,
            built=built, collected=collected, requests=session.calls)

    return go


def assert_bad_config(out, filename, subscription_id, source):
    assert out.code == 1 and out.files == [filename]
    assert (out.built, out.collected, out.requests) == ([], [], [])
    meta = out.evidence["metadata"]
    assert (out.evidence["results"], out.evidence["summary"]) == ({}, {})
    assert (meta["subscription_id"], meta["subscription_source"], meta["partial_failure"]) == (subscription_id, source, True)
    [failure] = meta["api_failures"]
    assert (failure["operation"], failure["type"]) == ("config AZURE_TARGET_SUBSCRIPTION_ONLY", "ValueError")
    assert failure["message"].startswith("invalid setting AZURE_TARGET_SUBSCRIPTION_ONLY=")
    assert out.status["code"] == "bad_config" and "config AZURE_TARGET_SUBSCRIPTION_ONLY" in out.status["error"]
    return failure["message"]


@pytest.mark.parametrize("value", ["maybe", "yes", "1", "on", "TRUEE", "", "   "])
def test_a_value_other_than_true_or_false_writes_bad_config_evidence(run, value):
    out = run(AZURE_TARGET_SUBSCRIPTION_ONLY=value, AZURE_SUBSCRIPTION_ID=SUB)
    message = assert_bad_config(out, f"{NAME}_{SUB}.json", SUB, "target")
    assert message == f"invalid setting AZURE_TARGET_SUBSCRIPTION_ONLY={value!r}: AZURE_TARGET_SUBSCRIPTION_ONLY must be true or false"


@pytest.mark.parametrize("subscription", [None, "", "  "])
def test_true_without_a_subscription_writes_bad_config_evidence_and_lists_nothing(run, subscription):
    env = {"AZURE_TARGET_SUBSCRIPTION_ONLY": "true"}
    if subscription is not None:
        env["AZURE_SUBSCRIPTION_ID"] = subscription
    message = assert_bad_config(run(**env), f"{NAME}_unknown.json", None, "unresolved")
    assert "AZURE_SUBSCRIPTION_ID is required" in message


def test_a_bad_value_without_a_subscription_does_not_read_the_ambient_list(run):
    assert_bad_config(run(AZURE_TARGET_SUBSCRIPTION_ONLY="maybe"), f"{NAME}_unknown.json", None, "unresolved")


@pytest.mark.parametrize("value, scoped", [(None, False), ("false", False), ("FALSE", False),
                                           ("true", True), (" True ", True)])
def test_good_values_collect_as_before(run, value, scoped):
    env = {"AZURE_SUBSCRIPTION_ID": SUB}
    if value is not None:
        env["AZURE_TARGET_SUBSCRIPTION_ONLY"] = value
    out = run(**env)
    assert out.code == 0 and out.status is None and out.files == [f"{NAME}_{SUB}.json"]
    assert out.collected == [(SUB, SUB if scoped else None)] and len(out.requests) == 1
    assert out.evidence["summary"] == {"probe": 1} and out.evidence["metadata"]["api_failures"] == []
    assert out.evidence["results"] == ({"read_scope": "target_subscription"} if scoped else {})


@pytest.mark.parametrize("value, bad", [("maybe", True), ("true", False)])
def test_the_setting_is_read_after_the_dotenv_files(run, monkeypatch, tmp_path, value, bad):
    # A value only in .env used to be missed by the run's own check and read by the client (or crash it).
    monkeypatch.setenv("AZURE_TARGET_SUBSCRIPTION_ONLY", "placeholder")
    monkeypatch.delenv("AZURE_TARGET_SUBSCRIPTION_ONLY")  # restored to unset after the test, as load_dotenv sets it
    monkeypatch.delenv("PYTHON_DOTENV_DISABLED")
    monkeypatch.setattr(azure_rest, "REPO_ROOT", tmp_path / "no-repo")
    (tmp_path / ".env").write_text(f"AZURE_TARGET_SUBSCRIPTION_ONLY={value}\n")
    out = run(AZURE_SUBSCRIPTION_ID=SUB)
    if bad:
        assert_bad_config(out, f"{NAME}_{SUB}.json", SUB, "target")
    else:
        assert out.code == 0 and out.evidence["results"] == {"read_scope": "target_subscription"}


def test_true_with_the_subscription_only_in_dotenv_collects_scoped(run, monkeypatch, tmp_path):
    # The check used to run before .env loaded, so this crashed with "AZURE_SUBSCRIPTION_ID is required".
    monkeypatch.setenv("AZURE_SUBSCRIPTION_ID", "placeholder")
    monkeypatch.delenv("AZURE_SUBSCRIPTION_ID")  # restored to unset after the test, as load_dotenv sets it
    monkeypatch.delenv("PYTHON_DOTENV_DISABLED")
    monkeypatch.setattr(azure_rest, "REPO_ROOT", tmp_path / "no-repo")
    (tmp_path / ".env").write_text(f"AZURE_SUBSCRIPTION_ID={SUB}\n")
    out = run(AZURE_TARGET_SUBSCRIPTION_ONLY="true")
    assert out.code == 0 and out.status is None and out.files == [f"{NAME}_{SUB}.json"]
    assert out.collected == [(SUB, SUB)] and out.evidence["results"] == {"read_scope": "target_subscription"}

"""azure_rest.run_tenant with a bad AZURE_TARGET_SUBSCRIPTION_ONLY: evidence with code bad_config, nothing read."""

import base64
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
TENANT = "00000000-0000-4000-8000-0000000000aa"
NAME = "azure_tenant_probe"
ENV = ("AZURE_TARGET_SUBSCRIPTION_ONLY", "AZURE_SUBSCRIPTION_ID", "AZURE_TENANT_ID", "AZURE_AUTHORITY_HOST",
       "AZURE_ENVIRONMENT", "AZURE_CLIENT_ID")
CLAIMS = base64.urlsafe_b64encode(json.dumps({"tid": TENANT}).encode()).decode().rstrip("=")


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
    built, tokens, collected = [], [], []

    def get_token(scope):
        tokens.append(scope)
        return SimpleNamespace(token=f"e30.{CLAIMS}.sig", expires_on=9999999999)

    def credential(subscription_id):
        built.append(subscription_id)
        return SimpleNamespace(get_token=get_token)

    def collect(client, collector):
        collected.append(client.arm_subscription_scope)
        client.session.get("https://graph.microsoft.com/v1.0/organization")
        return {}, {"probe": 1}

    monkeypatch.setattr(azure_rest, "pinned_credential", credential)

    def go(**env):
        for name, value in env.items():
            monkeypatch.setenv(name, value)
        session = Session()
        code = azure_rest.run_tenant(fetcher=NAME, logger=logging.getLogger("tenant-probe"),
                                     collect=collect, session=session)
        files = sorted(tmp_path.glob(f"{NAME}_*.json"))
        status = tmp_path / "status.json"
        return SimpleNamespace(
            code=code, files=[f.name for f in files], evidence=json.loads(files[0].read_text()) if files else None,
            status=json.loads(status.read_text()) if status.exists() else None,
            built=built, tokens=tokens, collected=collected, requests=session.calls)

    return go


def assert_bad_config(out, tenant, subscription_id):
    assert out.code == 1 and out.files == [f"{NAME}_{tenant or 'unknown'}.json"]
    assert (out.built, out.tokens, out.collected, out.requests) == ([], [], [], [])
    meta = out.evidence["metadata"]
    assert (out.evidence["results"], out.evidence["summary"]) == ({}, {})
    assert (meta["tenant_id"], meta["tenant_source"]) == (tenant, "target" if tenant else "unresolved")
    assert (meta["subscription_id"], meta["subscription_source"], meta["partial_failure"]) == (
        subscription_id, "target_correlation_only" if subscription_id else "not_applicable", True)
    [failure] = meta["api_failures"]
    assert (failure["operation"], failure["type"]) == ("config AZURE_TARGET_SUBSCRIPTION_ONLY", "ValueError")
    assert failure["message"].startswith("invalid setting AZURE_TARGET_SUBSCRIPTION_ONLY=")
    assert out.status["code"] == "bad_config" and "config AZURE_TARGET_SUBSCRIPTION_ONLY" in out.status["error"]
    return failure["message"]


@pytest.mark.parametrize("value", ["maybe", "yes", "1", "on", "TRUEE", "", "   "])
def test_a_value_other_than_true_or_false_writes_bad_config_evidence(run, value):
    out = run(AZURE_TARGET_SUBSCRIPTION_ONLY=value, AZURE_SUBSCRIPTION_ID=SUB, AZURE_TENANT_ID=TENANT)
    message = assert_bad_config(out, TENANT, SUB)
    assert message == f"invalid setting AZURE_TARGET_SUBSCRIPTION_ONLY={value!r}: AZURE_TARGET_SUBSCRIPTION_ONLY must be true or false"


@pytest.mark.parametrize("subscription", [None, "", "  "])
def test_true_without_a_subscription_writes_bad_config_evidence(run, subscription):
    env = {"AZURE_TARGET_SUBSCRIPTION_ONLY": "true", "AZURE_TENANT_ID": TENANT}
    if subscription is not None:
        env["AZURE_SUBSCRIPTION_ID"] = subscription
    message = assert_bad_config(run(**env), TENANT, None)
    assert "AZURE_SUBSCRIPTION_ID is required" in message


def test_a_bad_value_without_a_tenant_requests_no_token(run):
    # The token's tenant would otherwise name the file; with nothing read it is unknown.
    assert_bad_config(run(AZURE_TARGET_SUBSCRIPTION_ONLY="maybe", AZURE_SUBSCRIPTION_ID=SUB), None, SUB)


def test_a_bad_value_in_dotenv_writes_bad_config_evidence(run, monkeypatch, tmp_path):
    monkeypatch.setenv("AZURE_TARGET_SUBSCRIPTION_ONLY", "placeholder")
    monkeypatch.delenv("AZURE_TARGET_SUBSCRIPTION_ONLY")  # restored to unset after the test, as load_dotenv sets it
    monkeypatch.delenv("PYTHON_DOTENV_DISABLED")
    monkeypatch.setattr(azure_rest, "REPO_ROOT", tmp_path / "no-repo")
    (tmp_path / ".env").write_text("AZURE_TARGET_SUBSCRIPTION_ONLY=maybe\n")
    assert_bad_config(run(AZURE_SUBSCRIPTION_ID=SUB, AZURE_TENANT_ID=TENANT), TENANT, SUB)


@pytest.mark.parametrize("value, scoped", [(None, False), ("false", False), ("FALSE", False),
                                           ("true", True), (" True ", True)])
def test_good_values_collect_as_before(run, value, scoped):
    env = {"AZURE_SUBSCRIPTION_ID": SUB, "AZURE_TENANT_ID": TENANT}
    if value is not None:
        env["AZURE_TARGET_SUBSCRIPTION_ONLY"] = value
    out = run(**env)
    assert out.code == 0 and out.status is None and out.files == [f"{NAME}_{TENANT}.json"]
    assert out.built == [SUB] and out.collected == [SUB if scoped else None] and len(out.requests) == 1
    meta = out.evidence["metadata"]
    assert out.evidence["summary"] == {"probe": 1} and meta["api_failures"] == []
    assert (meta["tenant_id"], meta["tenant_source"]) == (TENANT, "target")

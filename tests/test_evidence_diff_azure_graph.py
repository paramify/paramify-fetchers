"""tools/evidence_diff_azure.py keeps the Microsoft Graph SDK offline: msgraph sends through httpx, not requests.

Every test runs under tests/conftest.py's no_network, so a request that gets past the fake fails the test. The
Graph tests turn the fake's own socket backstop off, so only its httpx transport stands between msgraph and
the network.
"""

from __future__ import annotations

import asyncio
import importlib.util
import socket
import sys
from pathlib import Path

import pytest

# msgraph and the fake's credentials need the azure extra; CI runs this file in the sdk job.
pytest.importorskip("azure.identity")
pytest.importorskip("msgraph")

REPO_ROOT = Path(__file__).resolve().parent.parent
AZURE = REPO_ROOT / "fetchers" / "azure"
sys.path.insert(0, str(AZURE / "_shared"))


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fake = _load(REPO_ROOT / "tools" / "evidence_diff_azure.py", "evidence_diff_azure_graph_under_test")
entra_graph = _load(AZURE / "_shared" / "entra_graph.py", "entra_graph_under_test")
GRAPH_FETCHERS = sorted(p.parent.name for p in AZURE.glob("*/fetcher.py") if "msgraph" in p.read_text())


def _install(scenario, monkeypatch, backstop=False):
    if not backstop:
        monkeypatch.setattr(fake, "refuse_network", lambda calls, patch=setattr: None)
    calls = {"n": 0, "unmodeled": 0}
    fake.install(scenario, calls, patch=monkeypatch.setattr)
    return calls


def _organization():
    from azure.identity import DefaultAzureCredential  # the fake's, once installed

    async def go():
        async with entra_graph.graph_service_client(DefaultAzureCredential()) as client:
            return await client.organization.get()

    return asyncio.run(go())


def test_a_graph_sdk_request_is_answered_by_the_fake_as_unmodeled(no_network, monkeypatch):
    from msgraph.generated.models.o_data_errors.o_data_error import ODataError

    calls = _install("happy", monkeypatch)
    with pytest.raises(ODataError) as err:
        _organization()
    assert err.value.response_status_code == 404 and err.value.error.code == "UnmodeledByFake"
    assert calls == {"n": 1, "unmodeled": 1}


def test_connection_refused_refuses_a_graph_sdk_request_too(no_network, monkeypatch):
    import httpx

    calls = _install("connection_refused", monkeypatch)
    with pytest.raises(httpx.ConnectError, match="Connection refused"):
        _organization()
    assert calls == {"n": 1, "unmodeled": 0}


def test_the_graph_sdk_list_covers_every_msgraph_user():
    assert {"entra_groups", "managed_identity_configuration", "residual_resources"} <= set(GRAPH_FETCHERS)
    assert len(GRAPH_FETCHERS) >= 11


@pytest.mark.parametrize("name", GRAPH_FETCHERS)
def test_every_graph_sdk_fetcher_runs_offline_against_the_fake(name, no_network, monkeypatch, tmp_path):
    calls = _install("happy", monkeypatch)
    for var, value in {"AZURE_SUBSCRIPTION_ID": fake.SUB, "AZURE_TENANT_ID": fake.TENANT, "LOG_LEVEL": "CRITICAL",
                       "EVIDENCE_DIR": str(tmp_path), "FETCHER_STATUS_FILE": str(tmp_path / "status.json"),
                       "PYTHON_DOTENV_DISABLED": "1"}.items():
        monkeypatch.setenv(var, value)
    for var in ("AZURE_TARGET_SUBSCRIPTION_ONLY", "AZURE_RESOURCE_EXCLUSIONS", "AZURE_RESOURCE_INCLUSIONS",
                "AZURE_AUTHORITY_HOST"):
        monkeypatch.delenv(var, raising=False)
    module = _load(AZURE / name / "fetcher.py", f"azure_{name}_graph_offline_under_test")
    try:
        module.main()
    except SystemExit:
        pass
    written = "".join(p.read_text() for p in tmp_path.glob("*.json"))
    assert calls["n"] >= 1 and calls["unmodeled"] >= 1
    assert written and "NoAppIdInToken" not in written


def test_the_backstop_refuses_any_lookup_or_connect(no_network, monkeypatch):
    calls = _install("happy", monkeypatch, backstop=True)
    with pytest.raises(OSError, match="the fake refuses network access"):
        socket.getaddrinfo("graph.microsoft.com", 443)
    with socket.socket() as sock, pytest.raises(OSError, match="the fake refuses network access"):
        sock.connect(("192.0.2.1", 443))
    assert calls == {"n": 2, "unmodeled": 2}

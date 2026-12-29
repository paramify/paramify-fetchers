"""Unit tests for fetchers/rippling/current_employees (Platform + Supergroups API)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from unittest.mock import MagicMock

import requests

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER_PATH = REPO_ROOT / "fetchers" / "rippling" / "current_employees" / "fetcher.py"


def _load_fetcher():
    spec = importlib.util.spec_from_file_location("rippling_current_employees_fetcher", FETCHER_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _resp(status_code: int, payload, headers: dict | None = None) -> MagicMock:
    r = MagicMock(spec=requests.Response)
    r.status_code = status_code
    r.headers = headers or {}
    r.json.return_value = payload
    if status_code >= 400:
        r.raise_for_status.side_effect = requests.HTTPError(f"HTTP {status_code}", response=r)
    else:
        r.raise_for_status.return_value = None
    return r


def test_supergroups_mode_on_rest_ripplingapis(monkeypatch, tmp_path):
    mod = _load_fetcher()
    responses = [
        _resp(200, {"results": [{"id": "sg-1", "display_name": "Engineering"}, {"id": "sg-all", "display_name": "Everyone"}], "next_link": None}),
        _resp(200, {"results": [{"id": "u1", "work_email": "alice@example.com"}], "next_link": "https://rest.ripplingapis.com/supergroups/sg-all/members/?cursor=2"}),
        _resp(200, {"results": [{"id": "u2", "work_email": "bob@example.com"}], "next_link": None}),
    ]
    fake_session = MagicMock()
    fake_session.get.side_effect = lambda *a, **kw: responses.pop(0)
    monkeypatch.setattr(mod, "_build_session", lambda: fake_session)
    monkeypatch.setenv("RIPPLING_API_TOKEN", "tok")
    monkeypatch.setenv("RIPPLING_BASE_URL", "https://rest.ripplingapis.com")
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))

    assert mod.main() == 0
    out = json.loads((tmp_path / "rippling_current_employees.json").read_text())
    assert out["mode"] == "current_active_via_everyone_group"
    assert out["endpoint"] == "/supergroups/sg-all/members/"
    assert out["count"] == 2
    assert out["metadata"]["partial_failure"] is False


def test_platform_mode_on_api_rippling(monkeypatch, tmp_path):
    mod = _load_fetcher()
    fake_session = MagicMock()
    fake_session.get.return_value = _resp(200, [{"id": "e1", "workEmail": "alice@example.com"}])
    monkeypatch.setattr(mod, "_build_session", lambda: fake_session)
    monkeypatch.setenv("RIPPLING_API_TOKEN", "tok")
    monkeypatch.setenv("RIPPLING_BASE_URL", "https://api.rippling.com")
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))

    assert mod.main() == 0
    out = json.loads((tmp_path / "rippling_current_employees.json").read_text())
    assert out["mode"] == "current_active"
    assert out["endpoint"] == "/platform/api/employees"
    assert out["count"] == 1


def test_refuses_disallowed_host_and_reports_failure(monkeypatch, tmp_path):
    mod = _load_fetcher()
    status_file = tmp_path / "status.json"
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(status_file))
    monkeypatch.setenv("RIPPLING_API_TOKEN", "tok")
    monkeypatch.setenv("RIPPLING_BASE_URL", "https://evil.example.com")
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))

    assert mod.main() == 1
    out = json.loads((tmp_path / "rippling_current_employees.json").read_text())
    assert out["metadata"]["partial_failure"] is True
    status = json.loads(status_file.read_text())
    assert status["code"] == "partial_failure"
    assert "disallowed host" in status["error"]


def test_host_check_covers_rippling_domains_but_not_lookalikes(monkeypatch, tmp_path):
    for host, expected in (
        ("api.rippling.com", 0),
        ("eu.rippling.com", 0),
        ("evilrippling.com", 1),
        ("rippling.com.example.com", 1),
    ):
        mod = _load_fetcher()
        fake_session = MagicMock()
        fake_session.get.return_value = _resp(200, [{"id": "e1"}])
        monkeypatch.setattr(mod, "_build_session", lambda s=fake_session: s)
        monkeypatch.setenv("RIPPLING_API_TOKEN", "tok")
        monkeypatch.setenv("RIPPLING_BASE_URL", f"https://{host}")
        monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
        assert mod.main() == expected, host
        assert fake_session.get.called is (expected == 0), host


def test_supergroup_that_includes_terminated_members_fails(monkeypatch, tmp_path):
    mod = _load_fetcher()
    status_file = tmp_path / "status.json"
    responses = [
        _resp(200, {"results": [{"id": "sg-all", "display_name": "Everyone", "include_terminated": True}], "next_link": None}),
    ]
    fake_session = MagicMock()
    fake_session.get.side_effect = lambda *a, **kw: responses.pop(0)
    monkeypatch.setattr(mod, "_build_session", lambda: fake_session)
    monkeypatch.setenv("RIPPLING_API_TOKEN", "tok")
    monkeypatch.setenv("RIPPLING_BASE_URL", "https://rest.ripplingapis.com")
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(status_file))
    assert mod.main() == 1
    out = json.loads((tmp_path / "rippling_current_employees.json").read_text())
    assert out["count"] == 0
    assert "terminated" in json.loads(status_file.read_text())["error"]


def test_empty_supergroup_fails(monkeypatch, tmp_path):
    mod = _load_fetcher()
    status_file = tmp_path / "status.json"
    responses = [
        _resp(200, {"results": [{"id": "sg-all", "display_name": "Everyone"}], "next_link": None}),
        _resp(200, {"results": [], "next_link": None}),
    ]
    fake_session = MagicMock()
    fake_session.get.side_effect = lambda *a, **kw: responses.pop(0)
    monkeypatch.setattr(mod, "_build_session", lambda: fake_session)
    monkeypatch.setenv("RIPPLING_API_TOKEN", "tok")
    monkeypatch.setenv("RIPPLING_BASE_URL", "https://rest.ripplingapis.com")
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(status_file))
    assert mod.main() == 1
    out = json.loads((tmp_path / "rippling_current_employees.json").read_text())
    assert out["count"] == 0
    assert "no members" in json.loads(status_file.read_text())["error"]

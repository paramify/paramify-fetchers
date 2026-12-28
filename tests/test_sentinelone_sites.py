"""sentinelone_sites against a faked API. Every value here is synthetic."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest
import requests

FETCHER = Path(__file__).resolve().parent.parent / "fetchers" / "sentinelone" / "sites" / "fetcher.py"
_spec = importlib.util.spec_from_file_location("sentinelone_sites_under_test", FETCHER)
s1 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(s1)

URL = "https://console.example.invalid"
TOKEN = "fake-api-token"
SECRET = "fake-registration-token"


def site(id_, **over):
    return {
        "id": id_, "name": f"Site {id_}", "state": "active", "expiration": "2030-01-01T00:00:00Z",
        "unlimitedExpiration": False, "activeLicenses": 1, "registrationToken": SECRET,
        "licenses": {
            "bundles": [{"name": "complete", "displayName": "Endpoint Security - Complete"}],
            "modules": [],
            "settings": [{"groupName": "dv_retention", "setting": "365 Days"}],
        },
        **over,
    }


def group(id_, site_id, **over):
    return {"id": id_, "name": f"Group {id_}", "siteId": site_id, "inherits": True, "totalAgents": 2,
            "registrationToken": SECRET, **over}


def page(resource, records, total=None, cursor=None):
    data = {"sites": records, "allSites": {}} if resource == "sites" else records
    return 200, {"data": data, "pagination": {"totalItems": len(records) if total is None else total, "nextCursor": cursor}}


class Response:
    def __init__(self, status, body):
        self.status_code, self._body = status, body

    def json(self):
        if self._body is None:
            raise ValueError("not JSON")
        return self._body


@pytest.fixture
def run(monkeypatch, tmp_path):
    """run(sites=[...], groups=[...]) serves those pages in order and returns (exit code, evidence, status)."""
    def _run(sites, groups):
        queues = {"sites": list(sites), "groups": list(groups)}
        _run.calls = []

        def get(url, headers, params, timeout):
            assert headers["Authorization"] == f"ApiToken {TOKEN}"
            _run.calls.append((url, params))
            reply = queues[url.rsplit("/", 1)[1]].pop(0)
            if isinstance(reply, Exception):
                raise reply
            return Response(*reply)

        monkeypatch.setattr(s1, "load_dotenv", lambda: None)
        monkeypatch.setattr(s1.requests, "get", get)
        monkeypatch.setenv("SENTINELONE_API_URL", URL + "/")
        monkeypatch.setenv("SENTINELONE_API_TOKEN", TOKEN)
        monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
        status = tmp_path / "status.json"
        monkeypatch.setenv("FETCHER_STATUS_FILE", str(status))
        code = s1.main()
        evidence = json.loads((tmp_path / "sentinelone_sites.json").read_text())
        return code, evidence, json.loads(status.read_text()) if status.exists() else None
    return _run


def test_sites_hold_their_groups_and_the_summary_is_documented(run, assert_summary_documented):
    code, evidence, status = run(
        sites=[page("sites", [
            site("1"),
            site("2", expiration="2029-06-01T00:00:00Z"),
            site("3", expiration="2027-01-01T00:00:00Z", unlimitedExpiration=True),
            site("4", expiration="2026-01-01T00:00:00Z", state="expired"),
        ])],
        groups=[page("groups", [
            group("a", "1"), group("b", "1", inherits=False), group("c", "2", inherits=None), group("d", "9"),
        ])],
    )
    assert (code, status) == (0, None)
    assert evidence["metadata"] == {"partial_failure": False, "api_failures": []}
    assert evidence["summary"] == {
        "total_sites": 4, "active_sites": 3, "next_license_expiration": "2029-06-01T00:00:00Z",
        "total_groups": 4, "groups_inheriting_policy": 2, "groups_overriding_policy": 1,
        "groups_policy_unknown": 1, "groups_without_listed_site": 1, "total_agents": 8,
    }
    assert [[g["id"] for g in s["groups"]] for s in evidence["sites"]] == [["a", "b"], ["c"], [], []]
    assert [g["id"] for g in evidence["groups_without_listed_site"]] == ["d"]
    assert evidence["sites"][0]["licenses"]["settings"] == {"dv_retention": "365 Days"}
    assert_summary_documented("sentinelone/sites", evidence["summary"])


def test_registration_tokens_never_reach_the_evidence(run):
    _, evidence, _ = run([page("sites", [site("1")])], [page("groups", [group("a", "1"), group("b", "9")])])
    text = json.dumps(evidence)
    assert SECRET not in text and "registrationToken" not in text and TOKEN not in text


def test_every_page_is_read(run):
    code, evidence, _ = run(
        [page("sites", [site("1")], total=2, cursor="next"), page("sites", [site("2")], total=2)],
        [page("groups", [group("a", "1")])],
    )
    assert code == 0 and evidence["summary"]["total_sites"] == 2
    assert [params.get("cursor") for _, params in run.calls] == [None, "next", None]


@pytest.mark.parametrize("reply, expected", [
    ((401, {}), "auth_failed"),
    ((403, {}), "not_authorized"),
    ((429, {}), "rate_limited"),
    ((500, {}), "target_unreachable"),
    (requests.exceptions.InvalidHeader(f"bad header: ApiToken {TOKEN}"), "target_unreachable"),
    ((200, None), "internal_error"),
    ((200, {"errors": [{"title": "nope"}]}), "internal_error"),
    ((200, {"data": {}, "pagination": {}}), "internal_error"),
    (page("groups", [group("a", "1")], total=5), "internal_error"),
    (page("groups", [{"name": "no id"}]), "internal_error"),
])
def test_a_failed_groups_read_fails_the_run_and_nulls_the_summary(run, reply, expected):
    code, evidence, status = run([page("sites", [site("1")])], [reply])
    assert code == 1 and status["code"] == expected
    assert evidence["metadata"]["partial_failure"] is True
    assert [f["operation"] for f in evidence["metadata"]["api_failures"]] == ["GET /web/api/v2.1/groups"]
    assert set(evidence["summary"].values()) == {None}
    assert [s["id"] for s in evidence["sites"]] == ["1"]
    assert TOKEN not in json.dumps([evidence, status])


def test_a_repeated_cursor_stops(run):
    same = page("sites", [site("1")], total=3, cursor="same")
    code, _, status = run([same, same], [page("groups", [])])
    assert code == 1 and "cursor repeated" in status["error"]


def test_no_visible_sites_is_a_failure(run):
    code, _, status = run([page("sites", [])], [page("groups", [])])
    assert (code, status["code"]) == (1, "not_authorized")


def test_missing_credentials(monkeypatch, tmp_path):
    monkeypatch.setattr(s1, "load_dotenv", lambda: None)
    monkeypatch.delenv("SENTINELONE_API_URL", raising=False)
    monkeypatch.delenv("SENTINELONE_API_TOKEN", raising=False)
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    assert s1.main() == 1
    assert json.loads((tmp_path / "status.json").read_text())["code"] == "bad_config"

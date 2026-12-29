"""paramify_authentication_activity and paramify_trust_center_deliverables against a fake API shaped on the 0.21.0 spec."""

import hashlib
import importlib.util
import io
import json
import sys
from pathlib import Path

import pytest
import requests

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "fetchers" / "_lib"))
sys.path.insert(0, str(REPO_ROOT / "fetchers" / "paramify" / "_shared"))
import paramify_read  # noqa: E402

BASE = "https://paramify.example.test/api/v0"
PROJECT = "123e4567-e89b-12d3-a456-426614174000"
USER = {"kind": "USER", "userId": "u-1", "name": "Jane Doe", "email": "jane.doe@example.com",
        "workspaceUserType": "ADMIN"}


def load(name):
    spec = importlib.util.spec_from_file_location(f"paramify_{name}_under_test",
                                                  REPO_ROOT / "fetchers" / "paramify" / name / "fetcher.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


auth = load("authentication_activity")
trust = load("trust_center_deliverables")


def entry(eid, resource="WORKSPACE", actor=USER, kind="HISTORY", when="2026-12-20T12:00:00.000Z", changes=()):
    action = {"verb": "LOGIN"} if kind == "AUTHENTICATION" else {"verb": "UPDATE", "changes": list(changes)}
    return {"id": eid, "timestamp": when, "type": kind, "actor": actor, "resource": {"type": resource, "id": None},
            "action": action}


class FakeParamify:
    def __init__(self):
        self.log = []
        self.files = {}
        self.errors = {}
        self.calls = []
        self.page_size = 500
        self.ignore_filters = False
        self.stuck_cursor = False

    def get(self, url, headers=None, params=None, timeout=None, stream=False):
        assert headers["Authorization"] == "Bearer fake-token"
        path, params = url.split("/api/v0", 1)[1], dict(params or {})
        self.calls.append((path, params))
        error = self.errors.get(params.get("resourceType") or params.get("activityTypes") or path)
        if isinstance(error, list):
            error = error.pop(0) if error else None
        if isinstance(error, Exception):
            raise error
        if error:
            return self.respond(error, {"requestId": "r-1", "error": {"message": "denied", "path": path}})
        if path == "/audit-logs":
            rows = self.log if self.ignore_filters else [
                r for r in self.log if r["type"] == params["activityTypes"]
                and params.get("resourceType") in (None, r["resource"]["type"])]
            start = int(params.get("cursor", 0))
            more = self.stuck_cursor or start + self.page_size < len(rows)
            cursor = "0" if self.stuck_cursor else str(start + self.page_size)
            return self.respond(200, {"data": rows[start:start + self.page_size],
                                      "pagination": {"hasMore": more, "nextCursor": cursor if more else None}})
        if path == f"/projects/{PROJECT}":
            return self.respond(200, {"id": PROJECT, "name": "Example Program"})
        kind = path.rsplit("/", 1)[1]
        if path.startswith(f"/trust-center/deliverables/{PROJECT}/") and kind in self.files:
            return self.respond(200, self.files[kind], {"Content-Type": "application/json",
                                                        "Content-Disposition": f'attachment; filename="{kind}.json"'})
        return self.respond(404, {"error": {"message": "Not Found"}})

    @staticmethod
    def respond(status, body, headers=None):
        response = requests.Response()
        response.status_code = status
        response.raw = io.BytesIO(body if isinstance(body, bytes) else json.dumps(body).encode())
        response.headers.update(headers or {})
        return response


@pytest.fixture
def api(monkeypatch, tmp_path):
    fake = FakeParamify()
    monkeypatch.setenv("PYTHON_DOTENV_DISABLED", "1")
    monkeypatch.setattr(paramify_read.requests, "get", fake.get)
    for module in (auth, trust):
        monkeypatch.setitem(module.Client.get.__globals__, "sleep", lambda _: None)
    for var in ("PARAMIFY_UPLOAD_API_TOKEN", "PARAMIFY_AUTH_LOOKBACK_DAYS", "PARAMIFY_PROGRAM_NAME"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("PARAMIFY_API_TOKEN", "fake-token")
    monkeypatch.setenv("PARAMIFY_API_BASE_URL", BASE)
    monkeypatch.setenv("PARAMIFY_PROJECT_ID", PROJECT)
    monkeypatch.setenv("PARAMIFY_EXPECTED_DELIVERABLES", "ocr, CPO")
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    return fake


def run(module, tmp_path):
    name = module.OUTPUT_NAME if module is auth else module.output_name()
    code = module.run_fetcher(name, module.collect, module.logger)
    status_file = tmp_path / "status.json"
    status = json.loads(status_file.read_text()) if status_file.exists() else None
    return code, json.loads((tmp_path / name).read_text()), status


def test_sign_ins_and_changes(api, tmp_path, assert_summary_documented):
    editor = {**USER, "userId": "u-2", "name": "Sam Roe", "workspaceUserType": None}
    api.page_size = 2
    api.log = [entry(f"s{i}", "USER", kind="AUTHENTICATION", when=f"2026-12-2{i}T08:00:00.000Z") for i in range(3)]
    api.log += [entry("s9", "USER", editor, "AUTHENTICATION"),
                entry("c1", "AUTHENTICATION_SETTINGS", changes=[{"old": "On", "new": "Off"}]),
                entry("c2", "OKTA_SETTINGS", changes=[{"old": "s3cret-old", "new": "s3cret-new"}]),
                entry("c3", "SCIM_SETTINGS", {"kind": "SCIM", "name": "Okta"}),
                entry("c4", "WORKSPACE", changes=[{"new": "s3cret-new"}]),
                entry("other", "ISSUE")]
    code, evidence, status = run(auth, tmp_path)
    s = evidence["summary"]
    assert (code, status) == (0, None)
    assert (s["sign_ins"], s["users_signed_in"], s["sign_ins_by_role"]) == (4, 2, {"ADMIN": 3, "UNKNOWN": 1})
    assert s["newest_sign_in"] == "2026-12-22T08:00:00.000Z"
    assert s["authentication_setting_changes"] == 3
    assert s["changes_by_setting_area"] == {"AUTHENTICATION_SETTINGS": 1, "OKTA_SETTINGS": 1, "SAML_SETTINGS": 0,
                                            "SCIM_SETTINGS": 1}
    assert (s["workspace_setting_changes"], s["unattributed_entries"]) == (1, 0)
    assert evidence["users"][0]["sign_ins"] == 3
    # Each person's name and email appear once, in users; the sign-ins point to them by id.
    assert evidence["users"][0]["actor"]["email"] == USER["email"]
    assert all(set(r["actor"]) == {"kind", "id", "role"} for r in evidence["sign_ins"])
    assert {r["actor"]["id"] for r in evidence["sign_ins"]} == {u["actor"]["id"] for u in evidence["users"]}
    changes = {c["id"]: c for c in evidence["authentication_setting_changes"] + evidence["workspace_setting_changes"]}
    assert set(changes) == {"c1", "c2", "c3", "c4"}
    assert changes["c1"]["changes"] == [{"old": "On", "new": "Off"}]
    assert (changes["c2"]["changes"], changes["c2"]["values_recorded"]) == (None, 1)
    assert "s3cret" not in json.dumps(evidence)
    assert_summary_documented("paramify/authentication_activity", s)


@pytest.mark.parametrize("actor", [{**USER, "userId": None}, {"kind": "API_KEY", "name": "CI"},
                                   {"kind": "AUTOMATED", "name": ""}, {"kind": "NEW_KIND", "name": "x"}, None])
def test_an_entry_that_names_nobody_is_counted(api, tmp_path, actor):
    api.log = [entry("s1", "USER", kind="AUTHENTICATION"), entry("c1", "SAML_SETTINGS", actor)]
    code, evidence, _ = run(auth, tmp_path)
    assert code == 0
    assert evidence["summary"]["unattributed_entries"] == 1


def test_a_sign_in_with_no_id_keeps_its_name(api, tmp_path):
    api.log = [entry("s1", "USER", {"kind": "DELETED_USER", "name": "Former User"}, "AUTHENTICATION")]
    _, evidence, _ = run(auth, tmp_path)
    assert evidence["sign_ins"][0]["actor"]["name"] == "Former User"
    assert evidence["summary"]["unattributed_entries"] == 0


def test_no_sign_in_is_null_never_a_pass(api, tmp_path):
    api.log = [entry("c1")]
    code, evidence, _ = run(auth, tmp_path)
    assert code == 0
    assert evidence["summary"]["sign_ins"] == 0
    assert evidence["summary"]["unattributed_entries"] is None


def test_a_refused_area_nulls_what_depends_on_it(api, tmp_path):
    api.log = [entry("s1", "USER", kind="AUTHENTICATION")]
    api.errors["OKTA_SETTINGS"] = 403
    code, evidence, status = run(auth, tmp_path)
    s = evidence["summary"]
    assert (code, status["code"]) == (1, "not_authorized")
    assert (s["sign_ins"], s["authentication_setting_changes"], s["unattributed_entries"]) == (1, None, None)
    assert s["changes_by_setting_area"]["OKTA_SETTINGS"] is None
    assert evidence["metadata"]["partial_failure"] is True
    assert evidence["metadata"]["api_failures"][0]["type"] == "HTTP 403"


def test_an_ignored_filter_or_stuck_cursor_fails(api, tmp_path):
    api.log = [entry("s1", "USER", kind="AUTHENTICATION"), entry("i", "ISSUE")]
    api.ignore_filters = True
    assert run(auth, tmp_path)[0] == 1
    api.ignore_filters, api.stuck_cursor = False, True
    code, evidence, _ = run(auth, tmp_path)
    assert code == 1
    assert evidence["summary"]["unattributed_entries"] is None


def test_a_busy_api_is_retried(api, tmp_path):
    api.log = [entry("s1", "USER", kind="AUTHENTICATION")]
    api.errors["AUTHENTICATION"] = [429, 503]
    assert run(auth, tmp_path)[0] == 0


@pytest.mark.parametrize("days", ["0", "-1", "soon"])
def test_bad_lookback(api, tmp_path, monkeypatch, days):
    monkeypatch.setenv("PARAMIFY_AUTH_LOOKBACK_DAYS", days)
    code, _, status = run(auth, tmp_path)
    assert (code, status["code"], api.calls) == (1, "bad_config", [])


def test_published_deliverables(api, tmp_path, monkeypatch, assert_summary_documented):
    monkeypatch.setenv("PARAMIFY_PROGRAM_NAME", "Example Program")
    api.files = {"cpo": b'{"a": 1}', "ocr": b"{}", "oscal": b"<xml/>"}
    code, evidence, status = run(trust, tmp_path)
    s = evidence["summary"]
    assert (code, status) == (0, None)
    assert (tmp_path / "paramify_trust_center_deliverables_Example_Program_123e4567.json").exists()
    assert s["expected_deliverables"] == ["cpo", "ocr"]
    assert (s["deliverables_checked"], s["published"], s["published_types"]) == (9, 3, ["oscal", "cpo", "ocr"])
    assert (s["expected_published"], s["expected_not_published"], s["expected_not_published_types"]) == (2, 0, [])
    cpo = next(r for r in evidence["deliverables"] if r["deliverable_type"] == "cpo")
    assert cpo == {"deliverable_type": "cpo", "expected": True, "state": "published", "file_name": "cpo.json",
                   "content_type": "application/json", "size_bytes": 8,
                   "sha256": hashlib.sha256(b'{"a": 1}').hexdigest()}
    assert_summary_documented("paramify/trust_center_deliverables", s)


def test_missing_and_empty_expected_deliverables_count(api, tmp_path):
    api.files = {"cpo": b"", "oscal": b"<xml/>"}
    code, evidence, _ = run(trust, tmp_path)
    s = evidence["summary"]
    assert code == 0
    assert (s["published"], s["expected_not_published"]) == (1, 2)
    assert s["expected_not_published_types"] == ["cpo", "ocr"]


def test_an_unknown_program_is_not_nothing_published(api, tmp_path):
    api.errors[f"/projects/{PROJECT}"] = 404
    code, evidence, status = run(trust, tmp_path)
    assert (code, status["code"]) == (1, "bad_config")
    assert evidence["summary"]["expected_not_published"] is None
    assert [p for p, _ in api.calls] == [f"/projects/{PROJECT}"]


@pytest.mark.parametrize("error, code", [(403, "not_authorized"), (501, "partial_failure"),
                                         (requests.ConnectionError("no route"), "target_unreachable")])
def test_a_failed_deliverable_read_is_unread(api, tmp_path, error, code):
    api.files = {"cpo": b"{}", "ocr": b"{}"}
    api.errors[f"/trust-center/deliverables/{PROJECT}/ocr"] = error
    exit_code, evidence, status = run(trust, tmp_path)
    assert (exit_code, status["code"]) == (1, code)
    states = {r["deliverable_type"]: r["state"] for r in evidence["deliverables"]}
    assert (states["cpo"], states["ocr"], states["sdr"]) == ("published", "unread", "unread")
    assert evidence["summary"]["expected_not_published"] is None


@pytest.mark.parametrize("var, value", [("PARAMIFY_EXPECTED_DELIVERABLES", ""), ("PARAMIFY_EXPECTED_DELIVERABLES", "ssp"),
                                        ("PARAMIFY_PROJECT_ID", ""), ("PARAMIFY_API_TOKEN", "")])
def test_bad_config_asks_nothing(api, tmp_path, monkeypatch, var, value):
    monkeypatch.setenv(var, value)
    code, _, status = run(trust, tmp_path)
    assert (code, status["code"], api.calls) == (1, "bad_config", [])

"""Okta-shaped 403, 429, 401, 404 and page-cap answers, run through a wrapper's main()."""

from __future__ import annotations

import importlib.util
import json
import sys
import threading
import time
from datetime import datetime, timezone
from http import HTTPStatus
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

import dotenv
import pytest
import requests

REPO_ROOT = Path(__file__).resolve().parent.parent
OKTA = REPO_ROOT / "fetchers" / "okta"
ORG = "https://example.okta.com"


class Stub:
    """A requests.Response stand-in."""

    def __init__(self, status: int = 200, body: Any = None, headers: dict | None = None):
        self.status_code = status
        self._body = [] if body is None else body
        self.headers = headers or {}
        self.content = json.dumps(self._body).encode()
        self.reason = HTTPStatus(status).phrase

    def json(self) -> Any:
        return self._body

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise requests.HTTPError(f"{self.status_code} {self.reason}")


def okta_error(status: int, code: str, summary: str, headers: dict | None = None) -> Stub:
    body = {"errorCode": code, "errorSummary": summary, "errorLink": code, "errorId": "oaeStub0001", "errorCauses": []}
    return Stub(status, body, headers)


ACCESS_DENIED = lambda: okta_error(403, "E0000006", "You do not have permission to perform the requested action")  # noqa: E731
FEATURE_NOT_ENABLED = lambda status=401: okta_error(  # noqa: E731
    status, "E0000015", "You do not have permission to access the feature you are requesting")
NOT_FOUND = lambda: okta_error(404, "E0000007", "Not found: Resource not found: authenticators (Authenticator)")  # noqa: E731
INVALID_TOKEN = lambda: okta_error(401, "E0000011", "Invalid token provided")  # noqa: E731


def rate_limited(reset_in: float = 3, retry_after: str | None = None) -> Stub:
    headers = {"X-Rate-Limit-Limit": "600", "X-Rate-Limit-Remaining": "0",
               "X-Rate-Limit-Reset": str(int(time.time() + reset_in))}
    if retry_after is not None:
        headers["Retry-After"] = retry_after
    return okta_error(429, "E0000047", "API call exceeded rate limit due to too many requests.", headers)


def pages(make: Callable[[int], dict], total: int, per_page: int, path: str, always_next: bool = False):
    """A Link-paged list of `total` records, the way Okta pages /users and /logs."""

    def handler(query: dict) -> Stub:
        start = int(query.get("after", ["0"])[0])
        end = min(start + per_page, total)
        headers = {}
        if end < total or always_next:
            headers["Link"] = f'<{ORG}/api/v1{path}?limit={per_page}&after={end}>; rel="next"'
        return Stub(200, [make(i) for i in range(start, end)], headers)

    return handler


class FakeOkta:
    """Serves each path from a handler or a queue of stubs; anything unrouted is an empty list."""

    def __init__(self) -> None:
        self.routes: dict[str, Any] = {}
        self.calls: list[tuple[str, dict]] = []

    def route(self, path: str, answer: Any, when: Callable[[dict], bool] | None = None) -> None:
        queue = list(answer) if isinstance(answer, list) else None
        self.routes.setdefault(path, []).append((when, queue, answer))

    def __call__(self, method: str, url: str, params: dict | None = None, **_: Any) -> Stub:
        parsed = urlparse(url)
        query = parse_qs(parsed.query)
        for key, value in (params or {}).items():
            query[key] = [str(value)]
        path = parsed.path.removeprefix("/api/v1")
        self.calls.append((path, query))
        for when, queue, answer in self.routes.get(path, []):
            if when is not None and not when(query):
                continue
            if queue is not None:
                return queue.pop(0) if len(queue) > 1 else queue[0]
            return answer(query)
        return Stub(200, [])

    def count(self, path: str) -> int:
        return sum(1 for called, _ in self.calls if called == path)


@pytest.fixture
def okta(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """Run one Okta wrapper's main() against a FakeOkta. Returns (fake, run, sleeps)."""
    monkeypatch.setenv("OKTA_ORG_URL", ORG)
    monkeypatch.setenv("OKTA_API_TOKEN", "test-token")
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    # The core and the wrappers read .env files; keep the test off the working tree.
    monkeypatch.setattr(dotenv, "load_dotenv", lambda *a, **k: False)
    monkeypatch.setattr(sys, "path", list(sys.path))
    monkeypatch.delitem(sys.modules, "okta_iam_core", raising=False)

    fake = FakeOkta()
    monkeypatch.setattr(requests, "get", lambda url, **kw: fake("GET", url, **kw))
    monkeypatch.setattr(requests, "request", lambda method, url, **kw: fake(method, url, **kw))
    sleeps: list[float] = []
    monkeypatch.setattr(time, "sleep", sleeps.append)

    def run(name: str, check: bool = False):
        entry = OKTA / name / "fetcher.py"
        monkeypatch.setattr(sys, "argv", [str(entry)] if check else [str(entry), "--skip-check"])
        spec = importlib.util.spec_from_file_location(f"okta_{name}_under_test", entry)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        fetchers = []

        class Keep(module.OktaIAMEvidenceFetcher):
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                super().__init__(*args, **kwargs)
                fetchers.append(self)

        monkeypatch.setattr(module, "OktaIAMEvidenceFetcher", Keep)
        code = module.main()
        evidence_file = tmp_path / f"okta_{name}.json"
        evidence = json.loads(evidence_file.read_text()) if evidence_file.exists() else None
        status_file = tmp_path / "status.json"
        status = json.loads(status_file.read_text()) if status_file.exists() else None
        return code, evidence, status, fetchers[0].client if fetchers else None

    return fake, run, sleeps


OKTA_IAM_FETCHERS = ["passwordless_authentication", "phishing_resistant_mfa", "non_user_accounts_authentication",
                     "just_in_time_authorization", "least_privilege", "suspicious_activity_management",
                     "automated_account_management"]


def webauthn(_: int = 0) -> dict:
    return {"id": "aut1", "key": "webauthn", "type": "security_key", "name": "Security Key or Biometric", "status": "ACTIVE"}


def user(i: int) -> dict:
    return {"id": f"00u{i:05d}", "status": "ACTIVE", "profile": {"login": f"user{i}@example.com"}}


# --- 403 ---------------------------------------------------------------------------


def test_403_records_a_failure_and_exits_1(okta):
    fake, run, _ = okta
    fake.route("/users", [ACCESS_DENIED()])

    code, evidence, status, client = run("phishing_resistant_mfa")

    assert code == 1
    assert client.api_failures == [{
        "endpoint": "/users", "type": "HTTP 403", "status_code": 403,
        "message": "E0000006 You do not have permission to perform the requested action",
    }]
    assert status["code"] == "partial_failure"
    assert "/users: HTTP 403 E0000006" in status["error"]
    assert evidence["metadata"] == {"partial_failure": True, "api_failures": [{
        "operation": "/users", "type": "HTTP 403", "status_code": 403,
        "message": "E0000006 You do not have permission to perform the requested action",
    }]}
    # Counts from the failed read are unknown, not zero; a count from a read that worked stays a number.
    assert evidence["summary"]["total_users"] is None
    assert evidence["summary"]["users_read"] is None
    assert evidence["summary"]["users_with_phishing_resistant_mfa"] is None
    assert evidence["summary"]["phishing_resistant_mfa_percentage"] is None
    assert evidence["summary"]["phishing_resistant_authenticator_types_count"] == 0


def dig(evidence: dict, path: str) -> Any:
    value: Any = evidence
    for key in path.split("."):
        value = value[key]
    return value


@pytest.mark.parametrize("name, path, unknown, still_known", [
    ("phishing_resistant_mfa", "/logs", ["summary.mfa_events_last_7_days"], ["summary.total_users"]),
    ("passwordless_authentication", "/policies",
     ["summary.password_policies_count", "summary.mfa_enrollment_policies_count"],
     ["summary.passwordless_authenticators_count", "summary.total_active_users_checked"]),
    ("non_user_accounts_authentication", "/api-tokens",
     ["summary.api_tokens_count", "summary.api_token_owners_count", "summary.service_accounts_count"],
     ["summary.oauth_apps_count", "summary.authorization_servers_count"]),
    ("just_in_time_authorization", "/groups/rules",
     ["data.group_rules_analysis.total_rules", "data.group_rules_analysis.active_rules",
      "summary.dynamic_group_membership.active_dynamic_rules"],
     ["data.access_policies_analysis.total_policies", "data.authorization_servers_analysis.total_servers"]),
    ("least_privilege", "/api-tokens",
     ["summary.admin_users_count", "summary.regular_users_count", "summary.admin_percentage",
      "summary.super_admin_count", "summary.other_admin_count"],
     ["summary.total_active_users", "summary.groups_analyzed"]),
    ("suspicious_activity_management", "/logs",
     ["summary.security_event_monitoring.security_events_last_30_days",
      "summary.security_event_monitoring.failed_auth_attempts", "summary.security_event_monitoring.account_lockouts"],
     ["summary.security_event_monitoring.suspended_users"]),
    ("automated_account_management", "/apps",
     ["data.integration_inventory.hr_integration_count", "data.integration_inventory.other_automation_count"],
     ["summary.account_management_overview.total_users", "data.workflow_automation.event_hooks_count"]),
])
def test_a_count_from_a_failed_read_is_null(okta, name, path, unknown, still_known):
    fake, run, _ = okta
    fake.route(path, [ACCESS_DENIED()])

    code, evidence, status, _ = run(name)

    assert code == 1 and status["code"] == "partial_failure"
    assert evidence["metadata"]["partial_failure"] is True
    assert {(path, "HTTP 403")} <= {(f["operation"], f["type"]) for f in evidence["metadata"]["api_failures"]}
    assert {key: dig(evidence, key) for key in unknown} == dict.fromkeys(unknown)
    assert all(dig(evidence, key) == 0 for key in still_known), {key: dig(evidence, key) for key in still_known}


def test_403_on_a_single_get_records_a_failure(okta):
    fake, run, _ = okta
    fake.route("/eventHooks", [ACCESS_DENIED()])

    code, evidence, status, client = run("automated_account_management")

    assert code == 1
    assert [f["endpoint"] for f in client.api_failures] == ["/eventHooks", "/eventHooks"]  # hooks, then FLOW hooks
    assert "/eventHooks: HTTP 403 E0000006" in status["error"]
    assert evidence["data"]["workflow_automation"]["event_hooks_count"] is None
    assert evidence["data"]["workflow_automation"]["workflows_count"] is None
    assert evidence["data"]["workflow_automation"]["inline_hooks_count"] == 0


def test_feature_not_enabled_on_a_single_get_is_absent(okta):
    fake, run, _ = okta
    fake.route("/eventHooks", [FEATURE_NOT_ENABLED()])

    code, evidence, status, client = run("automated_account_management")

    assert code == 0
    assert status is None
    assert client.api_failures == []
    assert [f["endpoint"] for f in evidence["features_absent"]] == ["/eventHooks", "/eventHooks"]
    assert evidence["data"]["workflow_automation"]["event_hooks_count"] == 0


def test_invalid_token_on_a_single_get_records_a_failure(okta):
    fake, run, _ = okta
    fake.route("/eventHooks", [INVALID_TOKEN()])

    code, _, status, client = run("automated_account_management")

    assert code == 1
    assert [f["type"] for f in client.api_failures] == ["HTTP 401", "HTTP 401"]
    assert "/eventHooks: HTTP 401 E0000011 Invalid token provided" in status["error"]


# --- an error that isn't a failed request ---------------------------------------------


def not_a_request_error(_: dict) -> Stub:
    raise RuntimeError("not a request error")


def event_logs(query: dict) -> bool:
    """The ThreatInsight and behavior-based System Log reads."""
    return any(word in query.get("filter", [""])[0] for word in ("security.threat", "risk"))


THREAT_INSIGHT_UNKNOWN = ["summary.threat_insight.configured", "summary.threat_insight.action",
                          "summary.threat_insight.exempt_zones_count", "data.threat_insight_settings",
                          "summary.suspicious_activity_detection.mechanisms_configured",
                          "summary.suspicious_activity_detection.mechanisms"]
BEHAVIORS_UNKNOWN = ["summary.behavior_detection.total_rules", "summary.behavior_detection.active_rules",
                     "summary.behavior_detection.behavior_types_configured", "data.behavior_detection_rules",
                     "summary.suspicious_activity_detection.mechanisms_configured",
                     "summary.suspicious_activity_detection.mechanisms"]


@pytest.mark.parametrize("path, answer, when, failed, unknown", [
    ("/threats/configuration", not_a_request_error, None, [("/threats/configuration", "RuntimeError")],
     THREAT_INSIGHT_UNKNOWN),
    ("/threats/configuration", [Stub(200, [{"action": "block"}])], None, [("/threats/configuration", "TypeError")],
     THREAT_INSIGHT_UNKNOWN),
    ("/threats/configuration", [ACCESS_DENIED()], None, [("/threats/configuration", "HTTP 403")],
     THREAT_INSIGHT_UNKNOWN),
    ("/behaviors", not_a_request_error, None, [("/behaviors", "RuntimeError")], BEHAVIORS_UNKNOWN),
    ("/behaviors", [Stub(200, [{"type": "VELOCITY", "status": "ACTIVE"}, "not an object"])], None,
     [("/behaviors", "TypeError")], BEHAVIORS_UNKNOWN),
    ("/logs", not_a_request_error, event_logs, [("/logs", "RuntimeError")] * 2,
     ["summary.threat_insight.threat_events_detected", "summary.behavior_detection.behavior_based_events",
      "data.threat_insight_events", "data.behavior_based_security_events"]),
], ids=["threat insight error", "threat insight not an object", "threat insight 403", "behaviors error",
        "behaviors not objects", "event logs error"])
def test_an_unexpected_error_fails_the_run_and_reads_unknown_not_off(okta, path, answer, when, failed, unknown):
    fake, run, _ = okta
    fake.route(path, answer, when=when)
    fake.route("/threats/configuration", [Stub(200, {"action": "block", "excludeZones": []})])
    fake.route("/behaviors", [Stub(200, [{"type": "VELOCITY", "status": "ACTIVE"}])])

    code, evidence, status, _ = run("suspicious_activity_management")

    assert code == 1 and status["code"] == "partial_failure"
    assert [(f["operation"], f["type"]) for f in evidence["metadata"]["api_failures"]] == failed
    assert {key: dig(evidence, key) for key in unknown} == dict.fromkeys(unknown)


@pytest.mark.parametrize("denied, says", [
    (["/threats/configuration"], "security event monitoring, Behavior Detection. ThreatInsight couldn't be read, so "
                                 "whether it is configured is unknown."),
    (["/behaviors"], "security event monitoring, ThreatInsight. Behavior Detection couldn't be read, so whether it is "
                     "configured is unknown."),
    (["/threats/configuration", "/behaviors"], "security event monitoring. ThreatInsight and Behavior Detection "
                                               "couldn't be read, so whether they are configured is unknown."),
], ids=["threat insight", "behaviors", "both"])
def test_an_unread_mechanism_is_unknown_in_the_detection_summary(okta, denied, says):
    fake, run, _ = okta
    fake.route("/threats/configuration", [Stub(200, {"action": "block", "excludeZones": []})])
    fake.route("/behaviors", [Stub(200, [{"type": "VELOCITY", "status": "ACTIVE"}])])
    for path in denied:
        fake.routes[path].insert(0, (None, [ACCESS_DENIED()], None))

    _, evidence, _, _ = run("suspicious_activity_management")

    detection = evidence["summary"]["suspicious_activity_detection"]
    assert (detection["mechanisms_configured"], detection["mechanisms"]) == (None, None)
    assert detection["description"] == f"Suspicious activity detection is implemented through {says}"


def test_an_unread_security_log_makes_the_mechanisms_unknown(okta):
    fake, run, _ = okta
    fake.route("/logs", [ACCESS_DENIED()], when=lambda q: q.get("filter") == ['eventType sw "security."'])
    fake.route("/threats/configuration", [Stub(200, {"action": "none"})])

    _, evidence, _, _ = run("suspicious_activity_management")

    detection = evidence["summary"]["suspicious_activity_detection"]
    assert (detection["mechanisms_configured"], detection["mechanisms"]) == (None, None)
    assert detection["description"] == ("No suspicious activity detection mechanism could be confirmed. Security event "
                                        "monitoring couldn't be read, so whether it is configured is unknown.")


def test_an_empty_read_writes_an_empty_value_not_a_missing_key(okta):
    fake, run, _ = okta
    fake.route("/threats/configuration", [NOT_FOUND()])  # read, and absent

    _, evidence, _, _ = run("suspicious_activity_management")

    data = evidence["data"]
    assert (data["threat_insight_settings"], data["behavior_detection_rules"]) == ({}, [])
    assert data["threat_insight_events"] == [] and data["suspended_users"] == []


def test_every_mechanism_read_lists_them_all(okta):
    fake, run, _ = okta
    fake.route("/threats/configuration", [Stub(200, {"action": "block", "excludeZones": []})])
    fake.route("/behaviors", [Stub(200, [{"type": "VELOCITY", "status": "ACTIVE"}])])

    _, evidence, _, _ = run("suspicious_activity_management")

    detection = evidence["summary"]["suspicious_activity_detection"]
    assert detection["mechanisms"] == ["security event monitoring", "ThreatInsight", "Behavior Detection"]
    assert detection["mechanisms_configured"] == 3
    assert detection["description"].endswith("response to suspicious authentication patterns and behaviors.")


def test_a_failed_list_read_writes_null_in_data_not_an_empty_list(okta):
    fake, run, _ = okta
    fake.route("/logs", [ACCESS_DENIED()])
    fake.route("/users", [ACCESS_DENIED()])

    code, evidence, _, _ = run("suspicious_activity_management")

    keys = ["security_events", "failed_authentications", "account_lockouts", "suspended_users",
            "threat_insight_events", "behavior_based_security_events"]
    assert code == 1
    assert {key: evidence["data"][key] for key in keys} == dict.fromkeys(keys)


def test_a_behavior_rule_that_is_not_an_object_is_named_as_such(okta):
    fake, run, _ = okta
    fake.route("/behaviors", [Stub(200, [{"type": "VELOCITY", "status": "ACTIVE"}, "not an object"])])

    _, evidence, _, _ = run("suspicious_activity_management")

    assert [(f["operation"], f["type"], f["message"]) for f in evidence["metadata"]["api_failures"]] == [
        ("/behaviors", "TypeError", "expected JSON objects, got str")]


PASSWORD_AUTHENTICATOR = {"id": "autPassword", "type": "password", "key": "okta_password", "status": "ACTIVE"}


@pytest.mark.parametrize("name, setup, path, answer, failed, unknown", [
    ("passwordless_authentication", {"/authenticators": [Stub(200, [PASSWORD_AUTHENTICATOR])]},
     "/authenticators/autPassword/methods", not_a_request_error, ("/authenticators/autPassword/methods", "RuntimeError"),
     []),
    ("non_user_accounts_authentication", {"/apps": [Stub(200, [{"id": "0oaPortal", "signOnMode": "OPENID_CONNECT"}])]},
     "/apps/0oaPortal/users", not_a_request_error, ("/apps/0oaPortal/users", "RuntimeError"),
     ["summary.service_accounts_count"]),
    ("just_in_time_authorization", {"/users": [Stub(200, [user(0)])]}, "/users/00u00000/appLinks",
     not_a_request_error, ("/users/00u00000/appLinks", "RuntimeError"),
     ["data.user_app_assignments_analysis.users_with_app_assignments",
      "data.user_app_assignments_analysis.average_apps_per_user"]),
    ("least_privilege", {}, "/api-tokens", not_a_request_error, ("/api-tokens", "RuntimeError"),
     ["summary.admin_users_count", "summary.regular_users_count", "summary.super_admin_count"]),
    ("automated_account_management", {}, "/api-tokens", not_a_request_error, ("/api-tokens", "RuntimeError"),
     ["data.account_health_metrics.service_accounts_count", "data.account_health_metrics.total_active_user_accounts"]),
    ("automated_account_management", {}, "/eventHooks", [Stub(200, {"hooks": []})], ("/eventHooks", "TypeError"),
     ["data.workflow_automation.event_hooks_count", "data.workflow_automation.workflows_count"]),
], ids=["passwordless", "non-user accounts", "just-in-time", "least privilege", "automated: api tokens",
        "automated: hooks not a list"])
def test_an_unexpected_error_in_a_read_fails_the_run_and_reads_unknown(okta, name, setup, path, answer, failed, unknown):
    fake, run, _ = okta
    for route, routed in setup.items():
        fake.route(route, routed)
    fake.route(path, answer)

    code, evidence, status, _ = run(name)

    assert code == 1 and status["code"] == "partial_failure"
    assert failed in [(f["operation"], f["type"]) for f in evidence["metadata"]["api_failures"]]
    assert {key: dig(evidence, key) for key in unknown} == dict.fromkeys(unknown)


class RaisesOnce:
    """A non-request error on the first read, then an empty list for the later, unguarded reads of the same path."""

    def __init__(self) -> None:
        self.raised = False

    def __call__(self, _: dict) -> Stub:
        if self.raised:
            return Stub(200, [])
        self.raised = True
        raise RuntimeError("not a request error")


def log_read(event: str, days: int | None = None) -> Callable[[dict], bool]:
    """The System Log read for one event type; with `days`, only the one reaching that far back."""

    def when(query: dict) -> bool:
        if query.get("filter") != [f'eventType eq "{event}"']:
            return False
        since = datetime.strptime(query["since"][0], "%Y-%m-%dT%H:%M:%S.000Z")
        return days is None or abs((datetime.now(timezone.utc).replace(tzinfo=None) - since).days - days) <= 1

    return when


PASSWORD_POLICY = ("/policies", [Stub(200, [{"id": "polPASSWORD", "name": "Default", "status": "ACTIVE"}])],
                   lambda q: q.get("type") == ["PASSWORD"])
SERVICE_USER = {"id": "00uSvc", "status": "ACTIVE",
                "profile": {"login": "svc@example.com", "email": "svc@example.com", "userType": "Service"}}
SUPER_ADMIN = {"id": "00uAdmin", "status": "ACTIVE",
               "profile": {"login": "admin@example.com", "email": "admin@example.com", "firstName": "Ada"}}
TOKEN_OWNER = ("/api-tokens", [Stub(200, [{"id": "00Tone", "name": "automation", "userId": "00uOwner"}])], None)
ADMINS_UNKNOWN = ["summary.admin_users_count", "summary.regular_users_count", "summary.super_admin_count"]
FLOW = lambda q: q.get("category") == ["FLOW"]  # noqa: E731
NO_PROFILE = ("/users/00uX", [Stub(200, {"id": "00uX", "status": "ACTIVE", "profile": None})], None)


def logged_by_00ux(event: str, days: int | None = None) -> tuple:
    """One System Log event of this type, performed by user 00uX."""
    return "/logs", [Stub(200, [{"eventType": event, "actor": {"type": "User", "id": "00uX"}}])], log_read(event, days)


@pytest.mark.parametrize("name, env, setup, inject, failed, unknown", [
    ("passwordless_authentication", {}, [("/authenticators", [Stub(200, [PASSWORD_AUTHENTICATOR])], None)],
     ("/authenticators/autPassword", not_a_request_error, None), ("/authenticators/autPassword", "RuntimeError"), []),
    ("passwordless_authentication", {}, [PASSWORD_POLICY], ("/policies/polPASSWORD", not_a_request_error, None),
     ("/policies/polPASSWORD", "RuntimeError"), []),
    ("passwordless_authentication", {},
     [PASSWORD_POLICY, ("/policies/polPASSWORD/rules", [Stub(200, [{"id": "rulPASSWORD"}])], None)],
     ("/policies/polPASSWORD/rules/rulPASSWORD", not_a_request_error, None),
     ("/policies/polPASSWORD/rules/rulPASSWORD", "RuntimeError"), []),
    ("non_user_accounts_authentication", {},
     [("/groups", [Stub(200, [{"id": "00gService", "type": "OKTA_GROUP", "profile": {"name": "Service Accounts"}}])],
       None)],
     ("/groups/00gService/users", not_a_request_error, None), ("/groups/00gService/users", "RuntimeError"),
     ["summary.service_accounts_count"]),
    ("non_user_accounts_authentication", {}, [("/users", [Stub(200, [SERVICE_USER])], None)],
     ("/users/00uSvc/factors", not_a_request_error, None), ("/users/00uSvc", "RuntimeError"),
     ["summary.service_accounts_count"]),
    ("non_user_accounts_authentication", {}, [("/users", [Stub(200, [SERVICE_USER])], None)],
     ("/users/00uSvc", not_a_request_error, None), ("/users/00uSvc", "RuntimeError"), []),
    ("least_privilege", {"OKTA_KNOWN_SUPER_ADMINS": "admin@example.com"}, [("/users", [Stub(200, [SUPER_ADMIN])], None)],
     ("/users/00uAdmin", not_a_request_error, None), ("/users/00uAdmin", "RuntimeError"), ADMINS_UNKNOWN),
    ("least_privilege", {},
     [("/groups", [Stub(200, [{"id": "00gAdmins", "type": "OKTA_GROUP", "profile": {"name": "Okta Administrators"}}])],
       None)],
     ("/groups/00gAdmins/users", RaisesOnce(), None), ("/groups/00gAdmins/users", "RuntimeError"), ADMINS_UNKNOWN),
    ("least_privilege", {},
     [("/groups", [Stub(200, [{"id": "00gEveryone", "type": "BUILT_IN", "profile": {"name": "Everyone"}}])], None)],
     ("/groups/00gEveryone/users", RaisesOnce(), None), ("/groups/00gEveryone/users", "RuntimeError"), ADMINS_UNKNOWN),
    ("least_privilege", {}, [TOKEN_OWNER], ("/users/00uOwner", not_a_request_error, None),
     ("/users/00uOwner", "RuntimeError"), ADMINS_UNKNOWN),
    ("least_privilege", {}, [TOKEN_OWNER], ("/users/00uOwner", [Stub(200, ["not a user"])], None),
     ("/users/00uOwner", "TypeError"), ADMINS_UNKNOWN),
    ("least_privilege", {}, [], ("/logs", not_a_request_error, log_read("user.admin.privilege.grant", days=30)),
     ("/logs", "RuntimeError"), ADMINS_UNKNOWN),
    ("least_privilege", {}, [], ("/logs", not_a_request_error, log_read("user.admin.role.unassign")),
     ("/logs", "RuntimeError"), ADMINS_UNKNOWN),
    ("least_privilege", {}, [], ("/logs", not_a_request_error, log_read("group.lifecycle.create")),
     ("/logs", "RuntimeError"), ADMINS_UNKNOWN),
    ("least_privilege", {}, [logged_by_00ux("user.admin.privilege.grant", days=30)], NO_PROFILE,
     ("/logs", "AttributeError"), ADMINS_UNKNOWN),
    ("least_privilege", {}, [logged_by_00ux("user.admin.role.unassign")], NO_PROFILE, ("/logs", "AttributeError"),
     ADMINS_UNKNOWN),
    ("least_privilege", {}, [logged_by_00ux("group.lifecycle.create")], NO_PROFILE, ("/logs", "AttributeError"),
     ADMINS_UNKNOWN),
    ("least_privilege", {},
     [("/apps", [Stub(200, [{"id": "0oaAdmin", "name": "saasure", "label": "Okta Admin Console"}])], None)],
     ("/apps/0oaAdmin/users", not_a_request_error, None), ("/apps", "RuntimeError"), ADMINS_UNKNOWN),
    ("automated_account_management", {}, [], ("/eventHooks", not_a_request_error, lambda q: "category" not in q),
     ("/eventHooks", "RuntimeError"), ["data.workflow_automation.event_hooks_count"]),
    ("automated_account_management", {}, [], ("/inlineHooks", not_a_request_error, None), ("/inlineHooks", "RuntimeError"),
     ["data.workflow_automation.inline_hooks_count"]),
    ("automated_account_management", {}, [], ("/eventHooks", [Stub(200, {"hooks": []})], FLOW),
     ("/eventHooks", "TypeError"), ["data.workflow_automation.workflows_count"]),
], ids=["passwordless: authenticator details", "passwordless: policy details", "passwordless: rule details",
        "non-user: service account group", "non-user: service account reads", "non-user: service account details",
        "least privilege: configured super admin", "least privilege: admin group", "least privilege: built-in group",
        "least privilege: token owner", "least privilege: token owner not an object", "least privilege: admin actions",
        "least privilege: strict admin actions", "least privilege: resource creators",
        "least privilege: admin actor with no profile", "least privilege: strict admin actor with no profile",
        "least privilege: resource creator with no profile", "least privilege: admin console",
        "automated: event hooks", "automated: inline hooks", "automated: flow hooks not a list"])
def test_each_changed_handler_records_an_unexpected_error_and_fails_the_run(okta, monkeypatch, name, env, setup, inject,
                                                                            failed, unknown):
    fake, run, _ = okta
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    path, answer, when = inject
    fake.route(path, answer, when=when)
    for route, routed, routed_when in setup:
        fake.route(route, routed, when=routed_when)

    code, evidence, status, _ = run(name)

    assert code == 1 and status["code"] == "partial_failure"
    assert failed in [(f["operation"], f["type"]) for f in evidence["metadata"]["api_failures"]]
    assert {key: dig(evidence, key) for key in unknown} == dict.fromkeys(unknown)


def test_a_configured_super_admin_whose_details_fail_is_still_listed(okta, monkeypatch):
    fake, run, _ = okta
    monkeypatch.setenv("OKTA_KNOWN_SUPER_ADMINS", "admin@example.com")
    fake.route("/users", [Stub(200, [SUPER_ADMIN])])
    fake.route("/users/00uAdmin", not_a_request_error)

    code, evidence, status, _ = run("least_privilege")

    assert code == 1 and status["code"] == "partial_failure"
    assert [(f["operation"], f["type"]) for f in evidence["metadata"]["api_failures"]] == [("/users/00uAdmin", "RuntimeError")]
    admin = evidence["data"]["admin_users"][0]
    assert (admin["login"], admin["name"], admin["is_super_admin"]) == ("admin@example.com", "Ada", True)


def test_a_service_account_okta_no_longer_has_keeps_its_listed_details(okta):
    fake, run, _ = okta
    fake.route("/users", [Stub(200, [SERVICE_USER])])
    fake.route("/users/00uSvc", [NOT_FOUND()])

    code, evidence, status, _ = run("non_user_accounts_authentication")

    assert (code, status) == (0, None)
    assert evidence["summary"]["service_accounts_count"] == 1
    assert evidence["data"]["service_accounts"][0]["login"] == "svc@example.com"


def test_hooks_answered_as_data_are_counted(okta):
    fake, run, _ = okta
    fake.route("/eventHooks", [Stub(200, {"data": [{"id": "who1", "name": "provisioning", "status": "ACTIVE"}]})])

    code, evidence, _, _ = run("automated_account_management")

    assert code == 0
    assert evidence["data"]["workflow_automation"]["event_hooks_count"] == 1


def test_a_user_okta_no_longer_has_is_left_out_not_failed(okta):
    fake, run, _ = okta
    fake.route("/api-tokens", [Stub(200, [{"id": "00Tgone", "name": "old token", "userId": "00ugone"}])])
    fake.route("/users/00ugone", [NOT_FOUND()])

    code, evidence, status, _ = run("least_privilege")

    assert (code, status) == (0, None)
    assert evidence["summary"]["admin_users_count"] == 0


def test_threat_insight_not_enabled_is_absent_not_unknown(okta):
    fake, run, _ = okta
    fake.route("/threats/configuration", [FEATURE_NOT_ENABLED()])

    code, evidence, status, client = run("suspicious_activity_management")

    assert code == 0 and status is None and client.api_failures == []
    assert [f["endpoint"] for f in evidence["features_absent"]] == ["/threats/configuration"]
    assert "threat_insight" not in evidence["summary"]


# --- 429 ---------------------------------------------------------------------------


def test_429_then_success_retries_once_and_exits_0(okta):
    fake, run, sleeps = okta
    fake.route("/authenticators", [rate_limited(reset_in=3), Stub(200, [webauthn()])])

    code, evidence, status, client = run("phishing_resistant_mfa")

    assert code == 0
    assert status is None
    assert client.api_failures == []
    assert evidence["metadata"] == {"partial_failure": False, "api_failures": []}
    assert fake.count("/authenticators") == 2
    assert len(sleeps) == 1 and 2 <= sleeps[0] <= 4  # until X-Rate-Limit-Reset, plus a second
    assert [a["id"] for a in evidence["data"]["authenticators"]] == ["aut1"]
    assert evidence["summary"]["phishing_resistant_authenticator_types_count"] == 1


def test_429_twice_records_a_failure(okta):
    fake, run, sleeps = okta
    fake.route("/authenticators", [rate_limited(), rate_limited()])

    code, evidence, status, client = run("phishing_resistant_mfa")

    assert code == 1
    assert fake.count("/authenticators") == 2
    assert len(sleeps) == 1
    assert client.api_failures == [{
        "endpoint": "/authenticators", "type": "HTTP 429", "status_code": 429,
        "message": "E0000047 API call exceeded rate limit due to too many requests.",
    }]
    assert status["code"] == "partial_failure"
    assert "/authenticators: HTTP 429 E0000047" in status["error"]
    assert evidence["summary"]["phishing_resistant_authenticator_types_count"] is None


def test_retry_after_wins_over_the_reset_header(okta):
    fake, run, sleeps = okta
    fake.route("/authenticators", [rate_limited(reset_in=30, retry_after="7"), Stub(200, [])])

    code, _, _, _ = run("phishing_resistant_mfa")

    assert code == 0
    assert sleeps == [7.0]


def test_a_nan_rate_limit_header_falls_back_to_the_default_wait(okta):
    fake, run, sleeps = okta
    nan = okta_error(429, "E0000047", "API call exceeded rate limit due to too many requests.",
                     {"Retry-After": "nan", "X-Rate-Limit-Reset": "nan"})
    fake.route("/authenticators", [nan, Stub(200, [])])

    code, _, _, _ = run("phishing_resistant_mfa")

    assert code == 0
    assert sleeps == [5.0]


# --- feature not enabled -------------------------------------------------------------


@pytest.mark.parametrize("status_code", [401, 403])
def test_feature_not_enabled_is_recorded_as_absent_not_failed(okta, status_code):
    fake, run, _ = okta
    # An org without API Access Management.
    fake.route("/authorizationServers", [FEATURE_NOT_ENABLED(status_code)])

    code, evidence, status, client = run("just_in_time_authorization")

    assert code == 0
    assert status is None
    assert client.api_failures == []
    assert evidence["features_absent"] == [
        {"endpoint": "/authorizationServers", "status_code": status_code, "error_code": "E0000015"},
    ]
    assert evidence["data"]["authorization_servers_analysis"]["total_servers"] == 0


# --- 401 other than "feature not enabled" -------------------------------------------


def test_invalid_token_records_a_failure(okta):
    fake, run, _ = okta
    fake.route("/authenticators", [INVALID_TOKEN()])

    code, _, status, client = run("phishing_resistant_mfa")

    assert code == 1
    assert client.api_failures[0]["type"] == "HTTP 401"
    assert "/authenticators: HTTP 401 E0000011 Invalid token provided" in status["error"]


# --- 404 stays as it was -------------------------------------------------------------


def test_404_is_still_an_empty_list(okta):
    fake, run, _ = okta
    fake.route("/authenticators", [NOT_FOUND()])

    code, evidence, status, client = run("phishing_resistant_mfa")

    assert code == 0
    assert status is None
    assert client.api_failures == []
    assert "features_absent" not in evidence
    assert evidence["data"]["authenticators"] == []


# --- the page cap --------------------------------------------------------------------


def all_users(query: dict) -> bool:
    return "filter" not in query and "search" not in query


# Two users a page keeps 100 pages cheap; the cap counts pages, not records.


def test_more_pages_than_the_default_cap_records_the_truncation(okta):
    fake, run, _ = okta
    fake.route("/users", pages(user, total=250, per_page=2, path="/users"), when=all_users)

    code, evidence, status, client = run("automated_account_management")

    assert code == 1
    assert client.api_failures == [{
        "endpoint": "/users", "type": "PaginationLimitExceeded",
        "message": ("stopped after 100 pages with 200 records; Okta has more. Raise max_pages under "
                    "platforms.okta.config (OKTA_MAX_PAGES when run directly; now 100)"),
    }]
    assert status["code"] == "partial_failure"
    assert "/users: PaginationLimitExceeded stopped after 100 pages" in status["error"]
    assert evidence["metadata"]["partial_failure"] is True
    assert evidence["metadata"]["api_failures"] == [{
        "operation": "/users", "type": "PaginationLimitExceeded", "message": client.api_failures[0]["message"],
    }]
    # 200 of more than 200 users: the count is unknown, not 200.
    assert evidence["summary"]["account_management_overview"]["total_users"] is None
    assert len(evidence["summary"]["account_management_overview"]["total_users_details"]) == 200


def test_a_list_ending_exactly_at_the_default_cap_is_complete(okta):
    fake, run, _ = okta
    # Okta can send a next link after a full last page; the page after it is empty.
    fake.route("/users", pages(user, total=200, per_page=2, path="/users", always_next=True), when=all_users)

    code, evidence, status, client = run("automated_account_management")

    assert code == 0
    assert status is None
    assert client.api_failures == []
    assert sum(1 for path, query in fake.calls if path == "/users" and all_users(query)) == 101  # 100 pages + probe
    assert evidence["summary"]["account_management_overview"]["total_users"] == 200


def test_a_429_on_the_probe_after_the_cap_is_retried(okta, monkeypatch):
    fake, run, sleeps = okta
    monkeypatch.setenv("OKTA_MAX_PAGES", "3")
    listed = pages(user, total=6, per_page=2, path="/users", always_next=True)
    probes: list[Stub] = [rate_limited(retry_after="2")]

    def answer(query: dict) -> Stub:
        if query.get("after") == ["6"] and probes:
            return probes.pop(0)
        return listed(query)

    fake.route("/users", answer, when=all_users)

    code, evidence, status, client = run("automated_account_management")

    assert code == 0
    assert status is None
    assert client.api_failures == []
    assert sleeps == [2.0]
    assert evidence["summary"]["account_management_overview"]["total_users"] == 6


@pytest.mark.parametrize("total, failed", [(7, True), (6, False)])
def test_okta_max_pages_overrides_the_cap(okta, monkeypatch, total, failed):
    fake, run, _ = okta
    monkeypatch.setenv("OKTA_MAX_PAGES", "3")
    fake.route("/users", pages(user, total=total, per_page=2, path="/users", always_next=True), when=all_users)

    code, evidence, status, client = run("automated_account_management")

    assert code == (1 if failed else 0)
    if failed:
        assert client.api_failures[0]["message"].startswith("stopped after 3 pages with 6 records")
        assert "Raise max_pages under platforms.okta.config (OKTA_MAX_PAGES when run directly; now 3)" in status["error"]
    else:
        assert status is None
    assert evidence["summary"]["account_management_overview"]["total_users"] == (None if failed else 6)


@pytest.mark.parametrize("value", ["0", "lots"])
@pytest.mark.parametrize("name", OKTA_IAM_FETCHERS)
def test_a_bad_okta_max_pages_is_bad_config_before_any_call(okta, monkeypatch, value, name):
    fake, run, _ = okta
    monkeypatch.setenv("OKTA_MAX_PAGES", value)

    code, evidence, status, _ = run(name, check=True)

    assert (code, evidence, status["code"]) == (1, None, "bad_config")
    assert status["error"].startswith("max_pages (OKTA_MAX_PAGES) must be")
    assert fake.calls == []


def test_passwordless_reads_active_users_200_a_page(okta):
    fake, run, _ = okta

    run("passwordless_authentication")

    limits = [query["limit"] for path, query in fake.calls
              if path == "/users" and query.get("filter") == ['status eq "ACTIVE"']]
    assert limits == [["200"]]


def factor_clock(monkeypatch: pytest.MonkeyPatch, fake: FakeOkta, seconds_per_read: float) -> None:
    """A clock that moves only when a user's factors are read."""
    now = [0.0]
    monkeypatch.setattr(time, "monotonic", lambda: now[0])

    def factors(_: dict) -> Stub:
        now[0] += seconds_per_read
        return Stub(200, [{"factorType": "webauthn", "provider": "FIDO", "status": "ACTIVE"}])

    for i in range(5):
        fake.route(f"/users/{user(i)['id']}/factors", factors)


def test_passwordless_stops_reading_factors_when_the_budget_runs_out(okta, monkeypatch):
    fake, run, _ = okta
    monkeypatch.setenv("OKTA_FACTOR_READ_BUDGET_SECONDS", "2")
    monkeypatch.setenv("OKTA_FACTOR_READ_WORKERS", "1")  # one at a time, so the clock says exactly when it stops
    fake.route("/users", [Stub(200, [user(i) for i in range(5)])], when=lambda q: q.get("filter") == ['status eq "ACTIVE"'])
    factor_clock(monkeypatch, fake, seconds_per_read=1)

    code, evidence, status, client = run("passwordless_authentication")

    assert code == 1 and status["code"] == "partial_failure"
    assert [f["type"] for f in client.api_failures] == ["TimeBudgetExceeded"]
    assert evidence["metadata"]["api_failures"] == [{
        "operation": "/users/{id}/factors", "type": "TimeBudgetExceeded", "users_read": 2, "users_total": 5,
        "message": ("read factors for 2 of 5 active users before the 2 s budget ran out. Raise "
                    "factor_read_budget_seconds under the fetcher's config (OKTA_FACTOR_READ_BUDGET_SECONDS when "
                    "run directly), keeping it below runtime.timeout"),
    }]
    # The users read so far are in the evidence; the counts that needed every user are unknown.
    assert [u["user_id"] for u in evidence["data"]["user_authentication_enrollments"]] == ["00u00000", "00u00001"]
    summary = evidence["summary"]
    assert summary["users_with_security_key_enrolled"] is None
    assert summary["total_active_users_checked"] is None
    assert summary["security_key_enrollment_percentage"] is None
    assert summary["password_policies_count"] == 0


def test_passwordless_within_the_budget_reads_every_user(okta, monkeypatch):
    fake, run, _ = okta
    fake.route("/users", [Stub(200, [user(i) for i in range(5)])], when=lambda q: q.get("filter") == ['status eq "ACTIVE"'])
    factor_clock(monkeypatch, fake, seconds_per_read=599)  # 2,995 s in all, under the default 3,000 s

    code, evidence, status, client = run("passwordless_authentication")

    assert code == 0 and status is None and client.api_failures == []
    assert [u["user_id"] for u in evidence["data"]["user_authentication_enrollments"]] == [user(i)["id"] for i in range(5)]
    assert evidence["summary"]["total_active_users_checked"] == 5
    assert evidence["summary"]["users_with_security_key_enrolled"] == 5
    assert evidence["summary"]["security_key_enrollment_percentage"] == 100.0


@pytest.mark.parametrize("value", ["0", "an hour"])
def test_a_bad_factor_read_budget_is_bad_config_before_any_call(okta, monkeypatch, value):
    fake, run, _ = okta
    monkeypatch.setenv("OKTA_FACTOR_READ_BUDGET_SECONDS", value)

    code, evidence, status, _ = run("passwordless_authentication", check=True)

    assert (code, evidence, status["code"]) == (1, None, "bad_config")
    assert status["error"].startswith("factor_read_budget_seconds (OKTA_FACTOR_READ_BUDGET_SECONDS) must be")
    assert fake.calls == []


# --- the factor-read pool --------------------------------------------------------------


ACTIVE = lambda q: q.get("filter") == ['status eq "ACTIVE"']  # noqa: E731
SECURITY_KEY = {"factorType": "webauthn", "provider": "FIDO", "status": "ACTIVE",
                "profile": {"authenticatorName": "Security Key"}}


def factors_path(i: int) -> str:
    return f"/users/{user(i)['id']}/factors"


def active_users(fake: FakeOkta, total: int) -> None:
    fake.route("/users", [Stub(200, [user(i) for i in range(total)])], when=ACTIVE)


def at_once(barrier: threading.Barrier, answers: list, advance: Callable[[], None] = lambda: None):
    """A factors handler whose first answer waits until `barrier.parties` reads are in flight together."""
    first = [True]

    def handler(_: dict) -> Stub:
        if first[0]:
            first[0] = False
            barrier.wait(timeout=10)
            advance()
        return answers.pop(0) if len(answers) > 1 else answers[0]

    return handler


def test_parallel_factor_reads_run_together_and_stop_at_the_budget(okta, monkeypatch):
    fake, run, _ = okta
    monkeypatch.setenv("OKTA_FACTOR_READ_WORKERS", "3")
    monkeypatch.setenv("OKTA_FACTOR_READ_BUDGET_SECONDS", "1")
    now, lock = [0.0], threading.Lock()
    monkeypatch.setattr(time, "monotonic", lambda: now[0])

    def tick() -> None:
        threading.Event().wait(0.05)  # time for an unbounded pool to start a fourth read before the clock moves
        with lock:
            now[0] += 1

    active_users(fake, 7)
    barrier = threading.Barrier(3)  # passes only when three reads are in flight at once
    for i in range(7):
        fake.route(factors_path(i), at_once(barrier, [Stub(200, [SECURITY_KEY])], advance=tick))

    code, evidence, status, client = run("passwordless_authentication")

    # Three reads dispatched inside the budget; they finish, and no fourth is dispatched.
    assert code == 1 and status["code"] == "partial_failure"
    assert sum(fake.count(factors_path(i)) for i in range(7)) == 3
    assert [f["type"] for f in client.api_failures] == ["TimeBudgetExceeded"]
    failure = evidence["metadata"]["api_failures"][0]
    assert (failure["users_read"], failure["users_total"]) == (3, 7)
    assert failure["message"].startswith("read factors for 3 of 7 active users before the 1 s budget ran out")
    assert [u["user_id"] for u in evidence["data"]["user_authentication_enrollments"]] == [user(i)["id"] for i in range(3)]
    summary = evidence["summary"]
    assert (summary["users_with_security_key_enrolled"], summary["total_active_users_checked"],
            summary["security_key_enrollment_percentage"]) == (None, None, None)


def test_a_429_under_parallel_reads_holds_the_whole_pool(okta, monkeypatch):
    fake, run, sleeps = okta
    monkeypatch.setenv("OKTA_FACTOR_READ_WORKERS", "4")
    monkeypatch.setattr(time, "monotonic", lambda: 0.0)  # a still clock: each wait is measured from the same instant
    active_users(fake, 4)
    barrier = threading.Barrier(4)
    for i in range(4):
        fake.route(factors_path(i), at_once(barrier, [rate_limited(retry_after="3"), Stub(200, [SECURITY_KEY])]))

    code, evidence, status, client = run("passwordless_authentication")

    assert code == 0 and status is None and client.api_failures == []
    assert [fake.count(factors_path(i)) for i in range(4)] == [2, 2, 2, 2]  # one retry each
    # One 3 s pause for the pool, then the four retries go out 60 s / 600 calls = 0.1 s apart, not together.
    assert sorted(sleeps) == pytest.approx([3.0, 3.1, 3.2, 3.3])
    assert evidence["summary"]["users_with_security_key_enrolled"] == 4
    assert [u["user_id"] for u in evidence["data"]["user_authentication_enrollments"]] == [user(i)["id"] for i in range(4)]


def test_429s_under_parallel_reads_retry_once_and_a_second_429_fails_the_run(okta, monkeypatch):
    fake, run, _ = okta
    monkeypatch.setenv("OKTA_FACTOR_READ_WORKERS", "4")
    active_users(fake, 12)
    for i in range(12):
        answers = {5: [rate_limited(retry_after="2"), Stub(200, [SECURITY_KEY])],
                   9: [rate_limited(retry_after="2"), rate_limited(retry_after="2")]}.get(i, [Stub(200, [SECURITY_KEY])])
        fake.route(factors_path(i), answers)

    code, evidence, status, client = run("passwordless_authentication")

    assert code == 1 and status["code"] == "partial_failure"
    assert fake.count(factors_path(5)) == fake.count(factors_path(9)) == 2
    assert [(f["endpoint"], f["type"]) for f in client.api_failures] == [(factors_path(9), "HTTP 429")]
    assert [u["user_id"] for u in evidence["data"]["user_authentication_enrollments"]] == [user(i)["id"] for i in range(12)]
    assert evidence["summary"]["users_with_security_key_enrolled"] is None
    assert evidence["summary"]["total_active_users_checked"] is None


def test_a_403_under_parallel_reads_fails_the_run_with_failures_in_user_order(okta, monkeypatch):
    fake, run, _ = okta
    monkeypatch.setenv("OKTA_FACTOR_READ_WORKERS", "2")
    active_users(fake, 4)
    third_started = threading.Event()

    def denied_late(_: dict) -> Stub:
        third_started.wait(timeout=10)  # user 1's 403 is recorded first
        return ACCESS_DENIED()

    def third(_: dict) -> Stub:
        third_started.set()
        return Stub(200, [SECURITY_KEY])

    fake.route(factors_path(0), denied_late)
    fake.route(factors_path(1), [ACCESS_DENIED()])
    fake.route(factors_path(2), third)
    fake.route(factors_path(3), [Stub(200, [SECURITY_KEY])])

    code, evidence, status, client = run("passwordless_authentication")

    assert code == 1 and status["code"] == "partial_failure"
    assert [(f["operation"], f["type"]) for f in evidence["metadata"]["api_failures"]] == [
        (factors_path(0), "HTTP 403"), (factors_path(1), "HTTP 403")]
    assert f"{factors_path(0)}: HTTP 403 E0000006" in status["error"]
    assert [u["user_id"] for u in evidence["data"]["user_authentication_enrollments"]] == [user(i)["id"] for i in range(4)]
    assert evidence["summary"]["users_with_security_key_enrolled"] is None
    assert evidence["summary"]["security_key_enrollment_percentage"] is None


def test_a_user_whose_factor_read_failed_is_unknown_not_without_a_key(okta, monkeypatch):
    fake, run, _ = okta
    monkeypatch.setenv("OKTA_FACTOR_READ_WORKERS", "1")
    active_users(fake, 3)
    fake.route(factors_path(0), [Stub(200, [SECURITY_KEY])])
    fake.route(factors_path(1), [ACCESS_DENIED()])
    fake.route(factors_path(2), [Stub(200, [{"factorType": "sms", "provider": "OKTA"}])])

    code, evidence, status, _ = run("passwordless_authentication")

    assert code == 1 and status["code"] == "partial_failure"
    assert evidence["data"]["user_authentication_enrollments"] == [
        {"user_id": user(0)["id"], "login": "user0@example.com", "has_security_key": True,
         "enrolled_factors": [{"type": "security_key", "factorType": "webauthn", "provider": "FIDO",
                               "status": "ACTIVE", "authenticatorName": "Security Key"}]},
        {"user_id": user(1)["id"], "login": "user1@example.com", "has_security_key": None,
         "enrolled_factors": None, "factors_read": False},
        {"user_id": user(2)["id"], "login": "user2@example.com", "has_security_key": False,
         "enrolled_factors": [{"type": "phone", "factorType": "sms"}]},
    ]
    assert evidence["summary"]["users_with_security_key_enrolled"] is None


KEY_REQUIRED = {"id": "rulKey", "actions": {"signon": {"requireFactor": True, "primaryFactor": "FIDO_WEBAUTHN"}}}
SMS = {"factorType": "sms", "provider": "OKTA"}


def enforcement(evidence: dict) -> tuple:
    summary = evidence["summary"]
    return (summary["security_key_enforced_for_application_sign_on"],
            summary["enforced_authentication_method_for_sign_on"], summary["note"].split(":")[0].split(".")[0])


@pytest.mark.parametrize("answers, key_policy, expected", [
    ([[SECURITY_KEY]] * 3, False, (True, ["security_key"], "Every active user has an active security key "
                                                            "enrolled")),
    ([[SECURITY_KEY], ACCESS_DENIED(), [SECURITY_KEY]], False,
     (None, None, "Security key enforcement couldn't be determined")),
    ([[SECURITY_KEY], ACCESS_DENIED(), [SMS]], False, (False, [], "Multiple authentication methods available")),
    ([[SECURITY_KEY], ACCESS_DENIED(), [SMS]], True, (True, ["security_key"], "At least one sign-on policy rule "
                                                                              "requires a security key")),
], ids=["every user read and has a key", "a read failed, every user read has a key", "a user read has no key",
        "a policy requires a key"])
def test_security_key_enforcement_is_unknown_not_off_when_a_factor_read_failed(okta, monkeypatch, answers, key_policy,
                                                                               expected):
    fake, run, _ = okta
    monkeypatch.setenv("OKTA_FACTOR_READ_WORKERS", "1")
    active_users(fake, len(answers))
    for i, answer in enumerate(answers):
        fake.route(factors_path(i), [answer if isinstance(answer, Stub) else Stub(200, answer)])
    if key_policy:
        fake.route("/policies", [Stub(200, [{"id": "polSignOn", "type": "OKTA_SIGN_ON"}])],
                   when=lambda q: q.get("type") == ["OKTA_SIGN_ON"])
        fake.route("/policies/polSignOn/rules", [Stub(200, [KEY_REQUIRED])])

    _, evidence, _, _ = run("passwordless_authentication")

    assert enforcement(evidence) == expected


@pytest.mark.parametrize("answers, key_policy, says, not_said", [
    ([[SECURITY_KEY], [SMS], [SMS], [SMS]], True, "1 of 4 active users have an active security key enrolled",
     "Every active user"),
    ([[SECURITY_KEY]] * 2, True, "2 of 2 active users have an active security key enrolled", "No sign-on policy rule"),
    ([[SECURITY_KEY], ACCESS_DENIED()], True, "could not be counted", "active users have"),
    ([], True, "0 of 0 active users have an active security key enrolled", "Every active user"),
    ([[SECURITY_KEY]] * 2, False, "No sign-on policy rule that requires one was found", "At least one"),
], ids=["a rule, and most users have no key", "a rule, and every user has a key", "a rule, and a factor read failed",
        "a rule, and no active user", "no rule, and every user has a key"])
def test_the_security_key_note_says_only_what_was_read(okta, monkeypatch, answers, key_policy, says, not_said):
    fake, run, _ = okta
    monkeypatch.setenv("OKTA_FACTOR_READ_WORKERS", "1")
    active_users(fake, len(answers))
    for i, answer in enumerate(answers):
        fake.route(factors_path(i), [answer if isinstance(answer, Stub) else Stub(200, answer)])
    if key_policy:
        fake.route("/policies", [Stub(200, [{"id": "polSignOn", "type": "OKTA_SIGN_ON"}])],
                   when=lambda q: q.get("type") == ["OKTA_SIGN_ON"])
        fake.route("/policies/polSignOn/rules", [Stub(200, [KEY_REQUIRED])])

    _, evidence, _, _ = run("passwordless_authentication")

    note = evidence["summary"]["note"]
    assert evidence["summary"]["security_key_enforced_for_application_sign_on"] is True
    assert says in note and not_said not in note
    assert "100%" not in note and "YubiKey" not in note and "FIPS" not in note  # the fetcher checks no key's model


def test_the_security_key_note_says_when_a_policy_could_not_be_read(okta, monkeypatch):
    fake, run, _ = okta
    monkeypatch.setenv("OKTA_FACTOR_READ_WORKERS", "1")
    active_users(fake, 1)
    fake.route(factors_path(0), [Stub(200, [SECURITY_KEY])])
    fake.route("/policies", [ACCESS_DENIED()], when=lambda q: q.get("type") == ["OKTA_SIGN_ON"])

    _, evidence, _, _ = run("passwordless_authentication")

    note = evidence["summary"]["note"]
    assert "a policy could not be read" in note and "No sign-on policy rule" not in note


def test_a_user_with_two_security_keys_counts_once(okta, monkeypatch):
    fake, run, _ = okta
    monkeypatch.setenv("OKTA_FACTOR_READ_WORKERS", "1")
    active_users(fake, 2)
    backup_key = {"factorType": "u2f", "provider": "FIDO", "status": "ACTIVE"}
    fake.route(factors_path(0), [Stub(200, [SECURITY_KEY, backup_key])])
    fake.route(factors_path(1), [Stub(200, [SMS])])

    code, evidence, _, _ = run("passwordless_authentication")

    summary = evidence["summary"]
    assert code == 0
    assert (summary["users_with_security_key_enrolled"], summary["total_active_users_checked"],
            summary["security_key_enrollment_percentage"]) == (1, 2, 50.0)
    assert len(evidence["data"]["user_authentication_enrollments"][0]["enrolled_factors"]) == 2


def test_security_key_enforcement_is_unknown_not_off_when_a_policy_read_failed(okta, monkeypatch):
    fake, run, _ = okta
    monkeypatch.setenv("OKTA_FACTOR_READ_WORKERS", "1")
    active_users(fake, 2)
    fake.route(factors_path(0), [Stub(200, [SECURITY_KEY])])
    fake.route(factors_path(1), [Stub(200, [SMS])])  # without a key, but a policy that can't be read might require one
    fake.route("/policies", [ACCESS_DENIED()], when=lambda q: q.get("type") == ["OKTA_SIGN_ON"])

    code, evidence, _, _ = run("passwordless_authentication")

    assert code == 1
    assert enforcement(evidence) == (None, None, "Security key enforcement couldn't be determined")


def test_a_security_key_that_is_not_active_does_not_count(okta, monkeypatch):
    fake, run, _ = okta
    monkeypatch.setenv("OKTA_FACTOR_READ_WORKERS", "1")
    active_users(fake, 2)
    pending = {**SECURITY_KEY, "status": "PENDING_ACTIVATION"}
    fake.route(factors_path(0), [Stub(200, [SECURITY_KEY])])
    fake.route(factors_path(1), [Stub(200, [pending])])

    code, evidence, _, _ = run("passwordless_authentication")

    enrollments = evidence["data"]["user_authentication_enrollments"]
    assert code == 0
    assert [u["has_security_key"] for u in enrollments] == [True, False]
    assert enrollments[1]["enrolled_factors"][0]["status"] == "PENDING_ACTIVATION"  # still listed
    assert evidence["summary"]["users_with_security_key_enrolled"] == 1
    assert enforcement(evidence)[0] is False


def test_a_skipped_read_ends_the_users_read_even_when_a_later_read_was_answered_first(okta, monkeypatch):
    fake, run, _ = okta
    monkeypatch.setenv("OKTA_FACTOR_READ_WORKERS", "3")
    active_users(fake, 4)
    later_answered = threading.Event()

    def skipped(_: dict) -> Stub:
        later_answered.wait(timeout=10)  # user 2's read gets its turn and its answer first
        raise sys.modules["okta_iam_core"].PastBudget("its turn comes after the budget")

    def later(_: dict) -> Stub:
        later_answered.set()
        return Stub(200, [SECURITY_KEY])

    fake.route(factors_path(0), [Stub(200, [SECURITY_KEY])])
    fake.route(factors_path(1), skipped)
    fake.route(factors_path(2), later)
    fake.route(factors_path(3), [Stub(200, [SMS])])

    code, evidence, status, _ = run("passwordless_authentication")

    assert code == 1 and status["code"] == "partial_failure"
    assert fake.count(factors_path(2)) == 1  # read, and left out with everyone after the skipped user
    assert [u["user_id"] for u in evidence["data"]["user_authentication_enrollments"]] == [user(0)["id"]]
    failure = evidence["metadata"]["api_failures"][-1]
    assert (failure["type"], failure["users_read"], failure["users_total"]) == ("TimeBudgetExceeded", 1, 4)


def test_security_key_enforcement_is_unknown_when_the_budget_runs_out(okta, monkeypatch):
    fake, run, _ = okta
    monkeypatch.setenv("OKTA_FACTOR_READ_BUDGET_SECONDS", "2")
    monkeypatch.setenv("OKTA_FACTOR_READ_WORKERS", "1")
    fake.route("/users", [Stub(200, [user(i) for i in range(5)])], when=ACTIVE)
    factor_clock(monkeypatch, fake, seconds_per_read=1)  # every user has a key; two are read

    _, evidence, _, _ = run("passwordless_authentication")

    assert len(evidence["data"]["user_authentication_enrollments"]) == 2
    assert enforcement(evidence) == (None, None, "Security key enforcement couldn't be determined")


def test_security_key_enforcement_is_unknown_when_the_user_list_failed(okta):
    fake, run, _ = okta
    fake.route("/users", [ACCESS_DENIED()], when=ACTIVE)

    _, evidence, _, _ = run("passwordless_authentication")

    assert enforcement(evidence) == (None, None, "Security key enforcement couldn't be determined")


def test_a_phishing_sample_user_whose_factor_read_failed_is_unknown_and_types_are_sorted(okta):
    fake, run, _ = okta
    many = [{"factorType": t, "provider": "OKTA"} for t in ("sms", "push", "email", "call", "token:software:totp")]
    fake.route("/users", [Stub(200, [user(i) for i in range(3)])], when=ACTIVE)
    fake.route(factors_path(0), [Stub(200, [SECURITY_KEY])])
    fake.route(factors_path(1), [ACCESS_DENIED()])
    fake.route(factors_path(2), [Stub(200, many)])

    code, evidence, status, _ = run("phishing_resistant_mfa")

    assert code == 1 and status["code"] == "partial_failure"
    assert evidence["data"]["users_mfa_status"] == [
        {"id": user(0)["id"], "login": "user0@example.com", "status": "ACTIVE", "factors": [SECURITY_KEY],
         "has_phishing_resistant": True, "factor_types": ["webauthn"]},
        {"id": user(1)["id"], "login": "user1@example.com", "status": "ACTIVE", "factors": None,
         "has_phishing_resistant": None, "factor_types": None, "factors_read": False},
        {"id": user(2)["id"], "login": "user2@example.com", "status": "ACTIVE", "factors": many,
         "has_phishing_resistant": False, "factor_types": ["call", "email", "push", "sms", "token:software:totp"]},
    ]
    assert evidence["summary"]["users_with_phishing_resistant_mfa"] is None
    assert (evidence["summary"]["total_users"], evidence["summary"]["users_read"]) == (3, 2)


@pytest.mark.parametrize("factor, resistant", [
    (SECURITY_KEY, True),
    ({"factorType": "u2f", "provider": "FIDO", "status": "ACTIVE"}, True),
    ({**SECURITY_KEY, "status": "PENDING_ACTIVATION"}, False),
    ({"factorType": "token:hotp", "provider": "CUSTOM", "status": "ACTIVE"}, False),
    ({"factorType": "token:software:totp", "provider": "GOOGLE", "status": "ACTIVE"}, False),
], ids=["webauthn", "u2f", "key pending activation", "hotp", "totp"])
def test_only_an_active_webauthn_or_u2f_factor_is_phishing_resistant(okta, factor, resistant):
    fake, run, _ = okta
    fake.route("/users", [Stub(200, [user(0)])], when=ACTIVE)
    fake.route(factors_path(0), [Stub(200, [factor])])

    code, evidence, _, _ = run("phishing_resistant_mfa")

    assert code == 0
    assert evidence["data"]["users_mfa_status"][0]["has_phishing_resistant"] is resistant
    summary = evidence["summary"]
    assert (summary["users_read"], summary["users_with_phishing_resistant_mfa"]) == (1, int(resistant))


def test_features_absent_from_factor_reads_is_in_user_order(okta, monkeypatch, tmp_path):
    fake, run, _ = okta
    runs = []
    for workers in ("1", "2"):
        monkeypatch.setenv("OKTA_FACTOR_READ_WORKERS", workers)
        fake.routes.clear()
        active_users(fake, 3)
        second_answered = threading.Event()

        def first(_: dict) -> Stub:
            if workers == "2":
                second_answered.wait(timeout=10)  # in the pool, user 0's answer comes after user 1's
            return FEATURE_NOT_ENABLED()

        def second(_: dict) -> Stub:
            second_answered.set()
            return FEATURE_NOT_ENABLED()

        fake.route(factors_path(0), first)
        fake.route(factors_path(1), second)
        fake.route(factors_path(2), [Stub(200, [SECURITY_KEY])])
        (tmp_path / "status.json").unlink(missing_ok=True)
        runs.append(run("passwordless_authentication")[1]["features_absent"])

    assert runs[1] == runs[0] == [{"endpoint": factors_path(i), "status_code": 401, "error_code": "E0000015"}
                                  for i in (0, 1)]


@pytest.mark.parametrize("workers", ["4", "16"])
def test_a_read_whose_turn_comes_after_the_budget_is_skipped_unsent(okta, monkeypatch, workers):
    fake, run, _ = okta
    monkeypatch.setenv("OKTA_FACTOR_READ_WORKERS", workers)
    monkeypatch.setenv("OKTA_FACTOR_READ_BUDGET_SECONDS", "100")
    now, seen, lock, sent = [0.0], threading.local(), threading.Lock(), []

    def monotonic() -> float:
        with lock:
            seen.at = now[0]
            return now[0]

    def sleep(seconds: float) -> None:  # waits in parallel overlap: the clock moves to the latest wake-up, not the sum
        with lock:
            now[0] = max(now[0], getattr(seen, "at", 0.0) + seconds)

    def storm(_: dict) -> Stub:  # a read takes a second, and from 90 s on every read is told to wait a minute
        with lock:
            sent.append(now[0])
            if now[0] < 90:
                now[0] += 1
                return Stub(200, [SECURITY_KEY])
        return rate_limited(retry_after="60")

    monkeypatch.setattr(time, "monotonic", monotonic)
    monkeypatch.setattr(time, "time", lambda: 1_800_000_000 + now[0])
    monkeypatch.setattr(time, "sleep", sleep)
    active_users(fake, 200)
    for i in range(200):
        fake.route(factors_path(i), storm)

    code, evidence, status, _ = run("passwordless_authentication")

    assert code == 1 and status["code"] == "partial_failure"
    assert sent and max(sent) <= 100  # nothing goes out after the budget
    assert now[0] <= 100 + 60  # so the run ends within one hold of the budget
    read = [u["user_id"] for u in evidence["data"]["user_authentication_enrollments"]]
    assert 0 < len(read) < 200 and read == [user(i)["id"] for i in range(len(read))]
    failure = evidence["metadata"]["api_failures"][-1]
    assert (failure["type"], failure["users_read"], failure["users_total"]) == ("TimeBudgetExceeded", len(read), 200)
    assert failure["message"].startswith(f"read factors for {len(read)} of 200 active users before the 100 s budget")


FACTOR_MIX = [
    [SECURITY_KEY],
    [{"factorType": "u2f", "provider": "FIDO", "status": "ACTIVE", "profile": {}}],
    [{"factorType": "sms", "provider": "OKTA"}, {"factorType": "email", "provider": "OKTA"}],
    [{"factorType": "token:software:totp", "provider": "GOOGLE"}],
    [],
    [SECURITY_KEY, {"factorType": "sms", "provider": "OKTA"}],
]


def fake_tenant(fake: FakeOkta, total: int) -> None:
    """A tenant with mixed factors, a 429 that clears on retry, and a 403."""
    fake.routes.clear()
    fake.calls.clear()
    fake.route("/authenticators", [Stub(200, [webauthn()])])
    fake.route("/users", pages(user, total=total, per_page=200, path="/users"))  # later pages follow the Link
    for i in range(total):
        answer = [Stub(200, FACTOR_MIX[i % len(FACTOR_MIX)])]
        if i == 17:
            answer = [rate_limited(retry_after="1"), answer[0]]
        if i == 31:
            answer = [ACCESS_DENIED()]
        fake.route(factors_path(i), answer)


def test_serial_and_parallel_runs_write_the_same_evidence(okta, monkeypatch, tmp_path):
    fake, run, _ = okta
    runs = {}
    for workers in ("1", "4", "16"):
        monkeypatch.setenv("OKTA_FACTOR_READ_WORKERS", workers)
        fake_tenant(fake, total=450)  # three pages of users
        (tmp_path / "status.json").unlink(missing_ok=True)
        code, evidence, status, _ = run("passwordless_authentication")
        runs[workers] = (code, evidence, status)

    assert runs["1"][0] == 1 and runs["1"][2]["code"] == "partial_failure"  # the 403
    assert len(runs["1"][1]["data"]["user_authentication_enrollments"]) == 450
    assert runs["4"] == runs["1"]
    assert runs["16"] == runs["1"]


@pytest.mark.parametrize("value", ["0", "four", "17"])
def test_a_bad_factor_read_workers_value_is_bad_config_before_any_call(okta, monkeypatch, value):
    fake, run, _ = okta
    monkeypatch.setenv("OKTA_FACTOR_READ_WORKERS", value)

    code, evidence, status, _ = run("passwordless_authentication", check=True)

    assert (code, evidence, status["code"]) == (1, None, "bad_config")
    assert status["error"].startswith("factor_read_workers (OKTA_FACTOR_READ_WORKERS) must be")
    assert fake.calls == []


@pytest.fixture
def clocked_core(monkeypatch):
    """okta_iam_core on a clock that moves only when it sleeps. Returns (core, sleeps)."""
    monkeypatch.setattr(dotenv, "load_dotenv", lambda *a, **k: False)
    spec = importlib.util.spec_from_file_location("okta_iam_core_gate", OKTA / "_shared" / "okta_iam_core.py")
    core = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(core)
    now, sleeps = [0.0], []

    def sleep(seconds: float) -> None:
        sleeps.append(round(seconds, 6))
        now[0] += seconds

    monkeypatch.setattr(time, "monotonic", lambda: now[0])
    monkeypatch.setattr(time, "time", lambda: 1_800_000_000 + now[0])
    monkeypatch.setattr(time, "sleep", sleep)
    return core, sleeps


@pytest.fixture
def gate(clocked_core):
    """A RateGate on a clock that moves only when it sleeps. Returns (gate, sleeps)."""
    core, sleeps = clocked_core
    return core.RateGate(workers=2), sleeps


def limited(limit: str = "600") -> Stub:
    return okta_error(429, "E0000047", "API call exceeded rate limit due to too many requests.",
                      {"X-Rate-Limit-Limit": limit, "X-Rate-Limit-Remaining": "0", "Retry-After": "3"})


def window(limit: int, remaining: int, reset_in: float) -> Stub:
    return Stub(200, [], {"X-Rate-Limit-Limit": str(limit), "X-Rate-Limit-Remaining": str(remaining),
                          "X-Rate-Limit-Reset": str(int(time.time() + reset_in))})


def test_the_gate_spreads_the_last_calls_of_a_window_until_it_resets(gate):
    rate_gate, sleeps = gate
    rate_gate.send(lambda: window(limit=600, remaining=5, reset_in=10))
    for _ in range(8):
        rate_gate.send(lambda: Stub(200, []))
    # Five calls left and ten seconds to go: one every 2 s until the reset, then no waits.
    assert sleeps == [2.0, 2.0, 2.0, 2.0, 2.0]


def test_the_gate_does_not_wait_while_the_window_has_room(gate):
    rate_gate, sleeps = gate
    for _ in range(5):
        rate_gate.send(lambda: window(limit=600, remaining=400, reset_in=30))
    assert sleeps == []


@pytest.mark.parametrize("limit, spacing", [("600", 0.1), ("0", 1.0)])  # "0": a concurrency 429
def test_after_a_429_the_gate_holds_then_resumes_one_call_at_a_time(gate, limit, spacing):
    rate_gate, sleeps = gate
    rate_gate.send(lambda: limited(limit))
    rate_gate.back_off(3)  # as _send does after the 429
    rate_gate.back_off(1)  # a shorter hold doesn't cut the longer one short
    for _ in range(3):
        rate_gate.send(lambda: Stub(200, []))
    rate_gate.send(lambda: window(limit=600, remaining=500, reset_in=60))  # the window has room again
    rate_gate.send(lambda: Stub(200, []))
    assert sleeps == pytest.approx([3.0, spacing, spacing, spacing])


@pytest.mark.parametrize("remaining", [1, 500], ids=["little left", "room"])
def test_an_answer_from_the_run_out_window_does_not_end_the_spacing_after_a_429(gate, remaining):
    rate_gate, sleeps = gate

    def in_flight() -> Stub:
        rate_gate.send(lambda: limited())  # while this read is out, another gets a 429 and holds the pool
        rate_gate.back_off(3)
        return window(limit=600, remaining=remaining, reset_in=2)  # then this read's answer, from that window

    rate_gate.send(in_flight)
    for _ in range(4):
        rate_gate.send(lambda: Stub(200, []))
    assert sleeps == pytest.approx([3.0, 0.1, 0.1, 0.1])


def test_a_429_holds_the_pool_as_soon_as_it_is_seen(gate):
    rate_gate, sleeps = gate

    def in_flight() -> Stub:
        rate_gate.send(lambda: limited())  # another read's 429, before its _send calls back_off
        return window(limit=600, remaining=500, reset_in=2)  # then this read's answer, from the window that ran out

    rate_gate.send(in_flight)
    for _ in range(4):
        rate_gate.send(lambda: Stub(200, []))
    assert sleeps == pytest.approx([3.0, 0.1, 0.1, 0.1])


def test_a_hold_set_while_a_read_waits_for_its_slot_holds_that_read(gate, monkeypatch):
    rate_gate, sleeps = gate
    rate_gate.send(lambda: window(limit=600, remaining=5, reset_in=10))  # little left: one call every 2 s
    rate_gate.send(lambda: Stub(200, []))
    fake_sleep, sent = time.sleep, []

    def sleep(seconds: float) -> None:
        if not sleeps:
            rate_gate.back_off(30)  # another read gets a 429 while this one waits for its slot
        fake_sleep(seconds)

    monkeypatch.setattr(time, "sleep", sleep)
    rate_gate.send(lambda: sent.append(time.monotonic()) or Stub(200, []))
    assert sent == [30.0]
    assert sleeps == [2.0, 28.0]


@pytest.mark.parametrize("pooled, logged", [(True, "at least 30s"), (False, "3s")], ids=["in the pool", "outside it"])
def test_the_retry_log_gives_the_time_until_the_retry_can_go_out(clocked_core, monkeypatch, capsys, pooled, logged):
    core, sleeps = clocked_core
    monkeypatch.setenv("OKTA_ORG_URL", ORG)
    monkeypatch.setenv("OKTA_API_TOKEN", "test-token")
    client = core.OktaAPIClient()
    client.rate_gate = core.RateGate(workers=2) if pooled else None

    def first() -> Stub:
        if pooled:
            client.rate_gate.back_off(30)  # another read's 429 holds the pool while this one is out
        return limited()  # this read's own 429 asks for 3 s

    answers = iter([first, lambda: Stub(200, [])])
    assert client._send("/users/00u00001/factors", lambda: next(answers)()).status_code == 200
    assert f"retrying in {logged}" in capsys.readouterr().out
    assert sleeps == [float(logged.split()[-1][:-1])]


def test_the_retry_log_counts_the_reads_queued_behind_the_hold(clocked_core, monkeypatch, capsys):
    core, _ = clocked_core
    monkeypatch.setenv("OKTA_ORG_URL", ORG)
    monkeypatch.setenv("OKTA_API_TOKEN", "test-token")
    monkeypatch.setattr(time, "sleep", lambda _: None)  # the clock stands still, so the slots stay reserved
    client = core.OktaAPIClient()
    client.rate_gate = gate = core.RateGate(workers=4)
    gate.send(lambda: limited("0"))  # a concurrency 429: hold 3 s, then one request a second
    gate.back_off(3)
    for _ in range(3):
        gate.send(lambda: Stub(200, []))  # three reads take the slots at 3, 4 and 5 s

    answers = iter([limited("0"), Stub(200, [])])
    client._send("/users/00u00001/factors", lambda: next(answers))

    assert "retrying in at least 7s" in capsys.readouterr().out  # its own 3 s, but the next free slot is at 7 s


def test_the_retry_log_says_a_retry_past_the_budget_is_skipped(clocked_core, monkeypatch, capsys):
    core, _ = clocked_core
    monkeypatch.setenv("OKTA_ORG_URL", ORG)
    monkeypatch.setenv("OKTA_API_TOKEN", "test-token")
    client = core.OktaAPIClient()
    client.rate_gate = core.RateGate(workers=2, deadline=2.0)

    with pytest.raises(core.PastBudget):
        client._send("/users/00u00001/factors", limited)  # its 3 s wait ends after the 2 s budget

    out = capsys.readouterr().out
    assert "its retry would come after the factor read budget, so it's skipped" in out and "retrying in" not in out


def test_the_system_log_reads_past_the_old_5_page_cap(okta):
    fake, run, _ = okta
    event = lambda i: {"uuid": f"evt{i}", "eventType": "user.authentication.auth_via_mfa"}  # noqa: E731
    fake.route("/logs", pages(event, total=14, per_page=2, path="/logs", always_next=True))

    code, evidence, _, client = run("phishing_resistant_mfa")

    assert code == 0
    assert client.api_failures == []
    assert evidence["summary"]["mfa_events_last_7_days"] == 14


@pytest.mark.parametrize("name, sampled", [
    ("phishing_resistant_mfa", lambda e: e["summary"]["total_users"]),
    ("just_in_time_authorization", lambda e: e["data"]["user_app_assignments_analysis"]["users_sampled"]),
])
def test_a_50_user_sample_is_not_a_truncation(okta, name, sampled):
    fake, run, _ = okta
    active = lambda q: q.get("filter") == ['status eq "ACTIVE"']  # noqa: E731
    fake.route("/users", pages(user, total=1200, per_page=50, path="/users"), when=active)

    code, evidence, status, client = run(name)

    assert code == 0
    assert status is None
    assert client.api_failures == []
    active_calls = [query for path, query in fake.calls if path == "/users" and active(query)]
    assert [call["limit"] for call in active_calls] == [["50"]]
    assert sampled(evidence) == 50


@pytest.mark.parametrize("name, event_type, limit, kept", [
    ("just_in_time_authorization", "user.session", "100", lambda e: e["data"]["recent_jit_access_events"]),
    ("automated_account_management", "user.lifecycle", "50", lambda e: e["data"]["lifecycle_events"]),
])
def test_a_system_log_sample_is_not_a_truncation(okta, name, event_type, limit, kept):
    fake, run, _ = okta
    sampled = lambda q: f'eventType sw "{event_type}"' in q.get("filter", [""])[0]  # noqa: E731
    event = lambda i: {"uuid": f"evt{i}", "eventType": f"{event_type}.start"}  # noqa: E731
    fake.route("/logs", pages(event, total=5000, per_page=int(limit), path="/logs", always_next=True), when=sampled)

    code, evidence, status, client = run(name)

    assert code == 0
    assert status is None
    assert client.api_failures == []
    assert [query["limit"] for path, query in fake.calls if path == "/logs" and sampled(query)] == [[limit]]
    assert [e["uuid"] for e in kept(evidence)] == [f"evt{i}" for i in range(50)]


def test_system_log_polling_stops_at_the_first_empty_page(okta):
    fake, run, _ = okta
    event = lambda i: {"uuid": f"evt{i}", "eventType": "user.authentication.auth_via_mfa"}  # noqa: E731
    # A query with `since` and no `until` is a polling query: Okta always sends a next link.
    fake.route("/logs", pages(event, total=3, per_page=500, path="/logs", always_next=True))

    code, evidence, status, client = run("phishing_resistant_mfa")

    assert code == 0
    assert status is None
    assert client.api_failures == []
    assert fake.count("/logs") == 2
    assert evidence["summary"]["mfa_events_last_7_days"] == 3

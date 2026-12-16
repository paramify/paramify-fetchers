"""A fake Okta for tools/evidence_diff.py: runs one fetcher file against it, in this process.

Usage (evidence_diff.py does this): python -I tools/evidence_diff_okta.py <fetcher.py> <scenario>
No network and no credentials: requests.request and requests.get are replaced before the fetcher runs,
and the fetcher gets --skip-check. It serves the paths the seven okta_iam_core fetchers read: users
(Link-paged, 200 a page, by status), a user, their factors, roles and app links; groups, members and
group rules; apps, their users and groups; policies by type, a policy and its rules; authenticators
and their methods; API tokens; authorization servers, their scopes and policies; event and inline
hooks; ThreatInsight and behaviors; and the System Log, which answers a filter (eq and sw, joined by
and/or) from a fixed set of events with real event types and pages like Okta's polling: a next link
on every page, ending with an empty one.

Any other path, filter, policy or id raises AssertionError and is counted as UNMODELED in the run's last
line. A scenario named in APPLIES runs only for those fetchers. The *_unexpected_error scenarios raise
an error that isn't a request error (RuntimeError) on the path they name, for the fetcher's own handling
to show. Answers are thread-safe, since factor reads may run in parallel. A 429 carries
X-Rate-Limit-Reset 2 seconds ahead and no Retry-After, as Okta documents; every other answer carries
room in the window. time.sleep, time.monotonic and time.time are replaced too: a sleep costs no time and
moves the run's clock forward by as much, so a later read sees the wait as over. WAITED is how far the
clock moved: the sum of the waits, an upper bound when reads wait in parallel. It is printed, not compared.
"""

from __future__ import annotations

import os
import re
import runpy
import sys
import threading
import time
from typing import Any, NoReturn
from urllib.parse import parse_qs, urlencode, urlparse

SCENARIOS = ["happy", "empty", "factors_403", "factors_429_then_ok", "factors_429_twice", "all_keys_factors_403",
             "users_403", "threats_unexpected_error", "threats_not_an_object", "behaviors_unexpected_error",
             "behaviors_not_objects", "event_logs_unexpected_error"]
FACTOR_READERS = {"passwordless_authentication", "phishing_resistant_mfa", "non_user_accounts_authentication"}
SUSPICIOUS = {"suspicious_activity_management"}
# The fetchers a scenario changes; any other scenario runs for every fetcher.
APPLIES = {"factors_403": FACTOR_READERS, "factors_429_then_ok": FACTOR_READERS, "factors_429_twice": FACTOR_READERS,
           "all_keys_factors_403": FACTOR_READERS,
           "threats_unexpected_error": SUSPICIOUS, "threats_not_an_object": SUSPICIOUS,
           "behaviors_unexpected_error": SUSPICIOUS, "behaviors_not_objects": SUSPICIOUS,
           "event_logs_unexpected_error": SUSPICIOUS}

ORG = "https://fake-org.okta.example.invalid"


def person(user_id: str, status: str, name: str, **extra: Any) -> dict:
    return {"id": user_id, "status": status, "created": "2025-01-15T00:00:00.000Z",
            "profile": {"login": f"{name}@example.invalid", "email": f"{name}@example.invalid",
                        "firstName": name.capitalize(), "lastName": "Example"}, **extra}


USERS = [person(f"00u{i:05d}", "ACTIVE", f"user{i}", lastLogin=f"2026-{1 + i % 12:02d}-01T00:00:00.000Z")
         for i in range(450)]
SUSPENDED = [{**person(f"00u9{i:04d}", "SUSPENDED", f"suspended{i}"), "statusChanged": "2026-12-01T00:00:00.000Z"}
             for i in range(3)]
DEPROVISIONED = [{**person(f"00u8{i:04d}", "DEPROVISIONED", f"departed{i}"),
                  "statusChanged": "2026-11-20T00:00:00.000Z"} for i in range(2)]
PEOPLE = {u["id"]: u for u in USERS + SUSPENDED + DEPROVISIONED}
FACTOR_MIX = [
    [{"factorType": "webauthn", "provider": "FIDO", "status": "ACTIVE", "profile": {"authenticatorName": "Key"}}],
    [{"factorType": "u2f", "provider": "FIDO", "status": "ACTIVE", "profile": {}}],
    [{"factorType": "sms", "provider": "OKTA"}, {"factorType": "email", "provider": "OKTA"}],
    [{"factorType": "token:software:totp", "provider": "GOOGLE"}],
    [],
    [{"factorType": "webauthn", "provider": "FIDO", "status": "ACTIVE", "profile": {"authenticatorName": "Key"}},
     {"factorType": "u2f", "provider": "FIDO", "status": "ACTIVE", "profile": {}}],
]
ROLES = {"00u00000": [{"id": "ra1Super", "type": "SUPER_ADMIN", "label": "Super Administrator", "status": "ACTIVE"}],
         "00u00003": [{"id": "ra1ReadOnly", "type": "READ_ONLY_ADMIN", "label": "Read Only Administrator",
                       "status": "ACTIVE"}]}
AUTHENTICATORS = [
    {"id": "autPassword", "key": "okta_password", "type": "password", "name": "Password", "status": "ACTIVE"},
    {"id": "autWebauthn", "key": "webauthn", "type": "security_key", "name": "Security Key", "status": "ACTIVE"},
    {"id": "autPhone", "key": "phone_number", "type": "phone", "name": "Phone", "status": "ACTIVE"},
    {"id": "autEmail", "key": "okta_email", "type": "email", "name": "Email", "status": "ACTIVE"},
]
METHODS = {"autPassword": [{"type": "password", "settings": {"minLength": 12, "minLowerCase": 1, "minUpperCase": 1,
                                                             "minNumber": 1, "minSymbol": 1, "historyCount": 24}}]}
RULES: dict[str, dict[str, Any]] = {
    "OKTA_SIGN_ON": {"actions": {"signon": {"requireFactor": True, "primaryFactor": "PASSWORD_IDP_ANY_FACTOR"}}},
    "ACCESS_POLICY": {"actions": {"appSignOn": {"verificationMethod": {"factorMode": "2FA", "type": "ASSURANCE"}}},
                      "conditions": {"network": {"connection": "ANYWHERE"}}},
}
POLICIES = {t: {"id": f"pol{t}", "type": t, "name": f"{t} policy", "status": "ACTIVE",
                "settings": {"password": {"complexity": {"minLength": 12}}} if t == "PASSWORD" else {}}
            for t in ("PASSWORD", "MFA_ENROLL", "ACCESS_POLICY", "OKTA_SIGN_ON")}
GROUPS = [{"id": f"00g{key}", "type": kind, "profile": {"name": name, "description": f"{name} group"}}
          for key, kind, name in (("Everyone", "BUILT_IN", "Everyone"), ("Admins", "OKTA_GROUP", "Okta Administrators"),
                                  ("Service", "OKTA_GROUP", "Service Accounts"),
                                  ("Engineering", "OKTA_GROUP", "Engineering"))]
MEMBERS = {"00gEveryone": USERS, "00gAdmins": USERS[:2], "00gService": USERS[2:3], "00gEngineering": USERS[10:20]}
GROUP_RULES = [{"id": "0prEngineering", "type": "group_rule", "name": "Engineering by department", "status": "ACTIVE",
                "conditions": {"expression": {"type": "urn:okta:expression:1.0",
                                              "value": 'user.department=="Engineering"'}},
                "actions": {"assignUserToGroups": {"groupIds": ["00gEngineering"]}}}]
APPS = [{"id": f"0oa{key}", "name": name, "label": label, "status": "ACTIVE", "signOnMode": mode, "features": features}
        for key, name, label, mode, features in (
            ("AdminConsole", "saasure", "Okta Admin Console", "OPENID_CONNECT", []),
            ("Portal", "oidc_client", "Internal Portal", "OPENID_CONNECT", []),
            ("Wiki", "example_wiki", "Wiki", "SAML_2_0", []),
            ("Hr", "workday", "Workday", "SAML_2_0", ["IMPORT_NEW_USERS", "IMPORT_PROFILE_UPDATES"]))]
APP_USERS = {"0oaAdminConsole": USERS[:2] + USERS[4:5], "0oaPortal": USERS[5:6], "0oaWiki": USERS[:3], "0oaHr": []}
APP_GROUPS = {"0oaAdminConsole": [], "0oaPortal": [], "0oaWiki": [{"id": "00gEngineering", "priority": 0}],
              "0oaHr": [{"id": "00gEveryone", "priority": 0}]}
API_TOKENS = [{"id": "00Tevidence", "name": "evidence reader", "userId": "00u00003",
               "created": "2026-06-01T00:00:00.000Z", "tokenWindow": "P30D"}]
AUTH_SERVERS = [{"id": "ausDefault", "name": "default", "status": "ACTIVE", "audiences": ["api://default"]}]
SCOPES = [{"id": "scpOpenid", "name": "openid", "system": True}, {"id": "scpEvidence", "name": "evidence.read"}]
SERVER_POLICIES = [{"id": "00pDefault", "type": "OAUTH_AUTHORIZATION_POLICY", "name": "Default Policy",
                    "status": "ACTIVE"}]
EVENT_HOOKS = [{"id": "whoProvisioning", "name": "Provisioning sync", "status": "ACTIVE",
                "events": {"type": "EVENT_TYPE", "items": ["user.lifecycle.create"]},
                "channel": {"type": "HTTP", "version": "1.0.0"}}]
THREATS = {"action": "block", "excludeZones": ["nzoTrusted"]}
BEHAVIORS = [{"id": "abcNewDevice", "type": "ANOMALOUS_DEVICE", "status": "ACTIVE"},
             {"id": "abcNewCity", "type": "ANOMALOUS_LOCATION", "status": "ACTIVE"},
             {"id": "abcVelocity", "type": "VELOCITY", "status": "INACTIVE"}]
STATUS_FILTERS = {f'status eq "{s}"': s for s in ("ACTIVE", "SUSPENDED", "DEPROVISIONED")}
LISTS = {"/groups": GROUPS, "/groups/rules": GROUP_RULES, "/apps": APPS, "/api-tokens": API_TOKENS,
         "/authorizationServers": AUTH_SERVERS, "/eventHooks": EVENT_HOOKS, "/inlineHooks": []}
SYSTEM = {"id": "0oaHr", "type": "AppInstance", "alternateId": "workday", "displayName": "Workday"}


def actor(user_id: str) -> dict:
    return {"id": user_id, "type": "User", "alternateId": PEOPLE[user_id]["profile"]["login"], "displayName": user_id}


def event(n: int, event_type: str, who: dict, result: str = "SUCCESS", target: str | None = None) -> dict:
    body = {"uuid": f"evt{n:05d}", "published": f"2026-12-{n:02d}T00:00:00.000Z", "eventType": event_type,
            "severity": "INFO", "actor": who, "outcome": {"result": result}}
    if target:
        body["target"] = [{"id": target, "type": "User", "alternateId": PEOPLE[target]["profile"]["login"]}]
    return body


EVENTS = [
    event(1, "security.threat.detected", {"id": "unknown", "type": "SystemPrincipal"}, "DENY"),
    event(2, "user.session.start", actor("00u00007"), "FAILURE"),
    event(3, "user.account.lock", actor("00u00007")),
    event(4, "user.authentication.auth_via_mfa", actor("00u00008")),
    event(5, "user.lifecycle.create", SYSTEM, target="00u00449"),
    event(6, "user.lifecycle.create", actor("00u00000"), target="00u00448"),
    event(7, "user.lifecycle.deactivate", actor("00u00000"), target="00u80000"),
    event(8, "group.user_membership.add", actor("00u00006"), target="00u00011"),
    event(9, "policy.rule.update", actor("00u00006")),
    event(10, "group.lifecycle.create", actor("00u00009")),
]
# The two System Log reads the event_logs_unexpected_error scenario breaks: ThreatInsight and behavior-based events.
EVENT_FILTERS = ("security.threat", "risk")
# Users whose factor read the scenario changes (service accounts 00u00003 and 00u00004 among them); in
# all_keys_factors_403 every other user has a security key.
DENIED, LIMITED = {"00u00003", "00u00031", "00u00207"}, {"00u00004", "00u00017", "00u00018", "00u00350"}


class Response:
    def __init__(self, status: int, body: Any = None, headers: dict | None = None) -> None:
        self.status_code, self._body, self.content = status, body, b"x"
        self.reason = {200: "OK", 403: "Forbidden", 429: "Too Many Requests"}.get(status, "")
        self.headers = {"X-Rate-Limit-Limit": "600", "X-Rate-Limit-Remaining": "500",
                        "X-Rate-Limit-Reset": str(int(time.time()) + 60), **(headers or {})}

    def raise_for_status(self) -> None:
        import requests
        if self.status_code >= 400:
            raise requests.exceptions.HTTPError(f"{self.status_code} Error", response=self)

    def json(self) -> Any:
        return self._body


def denied() -> Response:
    return Response(403, {"errorCode": "E0000006", "errorSummary": "You do not have permission to perform the "
                                                                   "requested action"})


def limited() -> Response:
    return Response(429, {"errorCode": "E0000047", "errorSummary": "API call exceeded rate limit due to too many "
                                                                   "requests."},
                    {"X-Rate-Limit-Remaining": "0", "X-Rate-Limit-Reset": str(int(time.time()) + 2)})


def field(record: dict, path: str) -> list:
    """The values at a dotted path; a list along the way (target[]) gives one value per item."""
    values: list = [record]
    for key in path.split("."):
        values = [v for value in values for v in (value if isinstance(value, list) else [value])]
        values = [value[key] for value in values if isinstance(value, dict) and key in value]
    return values


def matches(record: dict, expression: str) -> bool:
    """Whether a System Log event matches a filter of `field eq|sw "value"` clauses joined by `and` and `or`."""
    def clause(text: str) -> bool:
        found = re.fullmatch(r'([\w.]+) (eq|sw) "([^"]*)"', text.strip())
        if not found:
            raise ValueError(text)
        name, op, value = found.groups()
        return any(v == value if op == "eq" else str(v).startswith(value) for v in field(record, name))

    return any(all(clause(part) for part in alternative.split(" and ")) for alternative in expression.split(" or "))


class Clock:
    """The run's clock: real time plus every wait slept so far."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.ahead = 0.0
        self.real_monotonic, self.real_time = time.monotonic, time.time

    def monotonic(self) -> float:
        return self.real_monotonic() + self.ahead

    def time(self) -> float:
        return self.real_time() + self.ahead

    def sleep(self, seconds: float) -> None:
        with self.lock:
            self.ahead += max(seconds, 0.0)


def fake_okta(scenario: str, calls: dict):
    lock = threading.Lock()
    attempts: dict = {}
    empty = scenario == "empty"

    def page(path: str, rows: list, query: dict, always_next: bool = False) -> Response:
        """One Link-paged page of rows; `after` is the offset of the first row."""
        start = int(query.get("after", ["0"])[0])
        end = min(start + int(query.get("limit", ["200"])[0]), len(rows))
        rest = {k: v[0] for k, v in query.items() if k != "after"}
        link = f'<{ORG}/api/v1{path}?{urlencode({**rest, "after": end})}>; rel="next"'
        return Response(200, rows[start:end], {"Link": link} if end < len(rows) or always_next else {})

    def users(query: dict) -> Response:
        if scenario == "users_403":
            return denied()
        status = STATUS_FILTERS[query["filter"][0]] if "filter" in query else None
        rows = {"ACTIVE": USERS, "SUSPENDED": SUSPENDED, "DEPROVISIONED": DEPROVISIONED, None: USERS + SUSPENDED}
        return page("/users", [] if empty else rows[status], query)

    def factors(user_id: str) -> Response:
        with lock:
            attempts[user_id] = attempts.get(user_id, 0) + 1
            attempt = attempts[user_id]
        if scenario in ("factors_403", "all_keys_factors_403") and user_id in DENIED:
            return denied()
        if user_id in LIMITED and (scenario == "factors_429_twice" or
                                   (scenario == "factors_429_then_ok" and attempt == 1)):
            return limited()
        mix = 0 if scenario == "all_keys_factors_403" else int(user_id[3:]) % len(FACTOR_MIX)
        return Response(200, FACTOR_MIX[mix])

    def logs(query: dict) -> Response:
        event_filter = query.get("filter", [""])[0]
        if scenario == "event_logs_unexpected_error" and any(f in event_filter for f in EVENT_FILTERS):
            raise RuntimeError(f"unexpected error reading /logs ({event_filter})")
        try:
            rows = [e for e in EVENTS if not event_filter or matches(e, event_filter)]
        except ValueError:
            unserved(f"System Log filter {event_filter!r}")
        return page("/logs", [] if empty else rows, query, always_next=True)

    def unserved(what: str) -> NoReturn:
        with lock:
            calls["unmodeled"] += 1
        raise AssertionError(f"the fake doesn't serve {what}")

    def lookup(table: dict, key: str, what: str) -> Any:
        if key not in table:
            unserved(f"{what} {key!r}")
        return table[key]

    def call(method: str, url: str, params: Any = None, **_: Any) -> Response:
        parsed = urlparse(url)
        query = parse_qs(parsed.query)
        query.update({key: [str(value)] for key, value in (params or {}).items()})
        path = parsed.path.removeprefix("/api/v1")
        with lock:
            calls["n"] += 1
        if path == "/users" and ("filter" not in query or query["filter"][0] in STATUS_FILTERS):
            return users(query)
        if path == "/logs":
            return logs(query)
        if path == "/threats/configuration":
            if scenario == "threats_unexpected_error":
                raise RuntimeError("unexpected error reading /threats/configuration")
            return Response(200, [THREATS] if scenario == "threats_not_an_object" else THREATS)
        if path == "/behaviors":
            if scenario == "behaviors_unexpected_error":
                raise RuntimeError("unexpected error reading /behaviors")
            if scenario == "behaviors_not_objects":
                return Response(200, [BEHAVIORS[0], "not an object"])
            return Response(200, [] if empty else BEHAVIORS)
        if path in LISTS:
            return page(path, [] if empty else LISTS[path], query)
        if match := re.fullmatch(r"/users/(00u\d{5})(/factors|/roles|/appLinks)?", path):
            user_id, part = match.groups()
            lookup(PEOPLE, user_id, "user")
            if part == "/factors":
                return factors(user_id)
            if part == "/roles":
                return Response(200, ROLES.get(user_id, []))
            if part == "/appLinks":
                return Response(200, [{"id": f"0ua{user_id}", "label": "Wiki", "appName": "example_wiki",
                                       "appInstanceId": "0oaWiki"}] if int(user_id[3:]) % 2 == 0 else [])
            return Response(200, PEOPLE[user_id])
        if match := re.fullmatch(r"/groups/(00g\w+)/users", path):
            return page(path, lookup(MEMBERS, match.group(1), "group"), query)
        if match := re.fullmatch(r"/apps/(0oa\w+)/(users|groups)", path):
            app_id, part = match.groups()
            return Response(200, lookup(APP_USERS if part == "users" else APP_GROUPS, app_id, "app"))
        if match := re.fullmatch(r"/authorizationServers/(aus\w+)/(scopes|policies)", path):
            lookup({s["id"]: s for s in AUTH_SERVERS}, match.group(1), "authorization server")
            return Response(200, SCOPES if match.group(2) == "scopes" else SERVER_POLICIES)
        if path == "/policies":
            return Response(200, [lookup(POLICIES, query.get("type", [""])[0], "policy type")])
        if match := re.fullmatch(r"/policies/pol(\w+?)(/rules(/rul\w+)?)?", path):
            kind, rules, rule = match.groups()
            policy = lookup(POLICIES, kind, "policy id")
            body = {"id": f"rul{kind}", "name": f"{kind} rule", "status": "ACTIVE", **RULES.get(kind, {})}
            if rule and rule != f"/{body['id']}":
                unserved(f"rule {rule[1:]!r} of policy {policy['id']!r}")
            return Response(200, policy if not rules else body if rule else [body])
        if path == "/authenticators":
            return Response(200, AUTHENTICATORS)
        if match := re.fullmatch(r"/authenticators/(aut\w+?)(/methods)?", path):
            auth_id, methods = match.groups()
            found = [a for a in AUTHENTICATORS if a["id"] == auth_id]
            if found:
                return Response(200, METHODS.get(auth_id, []) if methods else found[0])
        unserved(f"{method} {url}")

    return call


def main(fetcher: str, scenario: str) -> int:
    import requests

    calls: dict = {"n": 0, "unmodeled": 0}
    clock = Clock()
    fake = fake_okta(scenario, calls)
    for name in ("sleep", "monotonic", "time"):
        setattr(time, name, getattr(clock, name))
    requests.request = fake
    requests.get = lambda url, **kw: fake("GET", url, **kw)
    os.environ.update({"OKTA_ORG_URL": ORG, "OKTA_API_TOKEN": "fake-token"})
    sys.argv = [fetcher, "--skip-check"]
    code: object = 0
    try:
        runpy.run_path(fetcher, run_name="__main__")
    except SystemExit as exc:
        code = exc.code or 0
        if not isinstance(code, int):
            code = repr(code)  # a message with a newline stays on the EXIT line
    except Exception as exc:  # noqa: BLE001 - a traceback is a result the golden check compares
        code = f"1 (traceback: {type(exc).__name__})"
    # on a line of its own, even after output with no trailing newline
    print(f"\nEXIT {code} REQUESTS {calls['n']} WAITED {round(clock.ahead):g}s UNMODELED {calls['unmodeled']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))

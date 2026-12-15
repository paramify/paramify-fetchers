"""A fake Okta for tools/evidence_diff.py: runs one fetcher file against it, in this process.

Usage (evidence_diff.py does this): python -I tools/evidence_diff_okta.py <fetcher.py> <scenario>
No network and no credentials: requests.request and requests.get are replaced before the
fetcher runs, and the fetcher gets --skip-check. Covers the paths okta_passwordless_authentication
reads: /policies (by type), a policy and its rules, /authenticators and an authenticator's methods,
active /users (Link-paged, 200 a page) and /users/{id}/factors; and the ones
okta_suspicious_activity_management reads: suspended /users, /logs (one page per filter),
/threats/configuration and /behaviors. Any other path raises AssertionError and is counted as
UNMODELED in the run's last line. The *_unexpected_error scenarios raise an error that isn't a
request error (RuntimeError) on the path they name, for the fetcher's own handling to show. Answers are thread-safe, since factor reads may
run in parallel. A 429 carries X-Rate-Limit-Reset 2 seconds ahead and no Retry-After, as Okta documents;
every other answer carries room in the window. time.sleep, time.monotonic and time.time are replaced
too: a sleep costs no time and moves the run's clock forward by as much, so a later read sees the wait
as over. WAITED is how far the clock moved: the sum of the waits, an upper bound when reads wait in
parallel. It is printed, not compared.
"""

from __future__ import annotations

import os
import re
import runpy
import sys
import threading
import time
from typing import Any
from urllib.parse import parse_qs, urlparse

SCENARIOS = ["happy", "empty", "factors_403", "factors_429_then_ok", "factors_429_twice", "users_403",
             "threats_unexpected_error", "threats_not_an_object", "behaviors_unexpected_error", "behaviors_not_objects",
             "event_logs_unexpected_error"]

ORG = "https://fake-org.okta.example.invalid"
USERS = [{"id": f"00u{i:05d}", "status": "ACTIVE", "profile": {"login": f"user{i}@example.invalid"}} for i in range(450)]
FACTOR_MIX = [
    [{"factorType": "webauthn", "provider": "FIDO", "status": "ACTIVE", "profile": {"authenticatorName": "Key"}}],
    [{"factorType": "u2f", "provider": "FIDO", "status": "ACTIVE", "profile": {}}],
    [{"factorType": "sms", "provider": "OKTA"}, {"factorType": "email", "provider": "OKTA"}],
    [{"factorType": "token:software:totp", "provider": "GOOGLE"}],
    [],
]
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
    "ACCESS_POLICY": {"actions": {"appSignOn": {"verificationMethod": {"factorMode": "2FA", "type": "ASSURANCE"}}}},
}
POLICIES = {t: {"id": f"pol{t}", "type": t, "name": f"{t} policy", "status": "ACTIVE",
                "settings": {"password": {"complexity": {"minLength": 12}}} if t == "PASSWORD" else {}}
            for t in ("PASSWORD", "MFA_ENROLL", "ACCESS_POLICY", "OKTA_SIGN_ON")}
SUSPENDED = [{"id": f"00u9{i:04d}", "status": "SUSPENDED", "profile": {"login": f"suspended{i}@example.invalid"},
              "statusChanged": "2026-12-01T00:00:00.000Z"} for i in range(3)]
THREATS = {"action": "block", "excludeZones": ["nzoTrusted"]}
BEHAVIORS = [{"id": "abcNewDevice", "type": "ANOMALOUS_DEVICE", "status": "ACTIVE"},
             {"id": "abcNewCity", "type": "ANOMALOUS_LOCATION", "status": "ACTIVE"},
             {"id": "abcVelocity", "type": "VELOCITY", "status": "INACTIVE"}]
# The two System Log reads the event_logs_unexpected_error scenario breaks: ThreatInsight and behavior-based events.
EVENT_FILTERS = ("security.threat", "risk")
# Users whose factor read the scenario changes.
DENIED, LIMITED = {"00u00031", "00u00207"}, {"00u00017", "00u00018", "00u00350"}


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

    def users(query: dict) -> Response:
        if scenario == "users_403":
            return denied()
        if query.get("filter") == ['status eq "SUSPENDED"']:
            return Response(200, [] if scenario == "empty" else SUSPENDED)
        rows = [] if scenario == "empty" else USERS
        start = int(query.get("after", ["0"])[0])
        end = min(start + int(query.get("limit", ["200"])[0]), len(rows))
        link = {"Link": f'<{ORG}/api/v1/users?limit=200&after={end}>; rel="next"'} if end < len(rows) else {}
        return Response(200, rows[start:end], link)

    def factors(user_id: str) -> Response:
        with lock:
            attempts[user_id] = attempts.get(user_id, 0) + 1
            attempt = attempts[user_id]
        if scenario == "factors_403" and user_id in DENIED:
            return denied()
        if user_id in LIMITED and (scenario == "factors_429_twice" or
                                   (scenario == "factors_429_then_ok" and attempt == 1)):
            return limited()
        return Response(200, FACTOR_MIX[int(user_id[3:]) % len(FACTOR_MIX)])

    def call(method: str, url: str, params: Any = None, **_: Any) -> Response:
        parsed = urlparse(url)
        query = parse_qs(parsed.query)
        query.update({key: [str(value)] for key, value in (params or {}).items()})
        path = parsed.path.removeprefix("/api/v1")
        with lock:
            calls["n"] += 1
        if path == "/users" and query.get("filter") in (['status eq "ACTIVE"'], ['status eq "SUSPENDED"'], None):
            return users(query)
        if path == "/logs":
            event_filter = query.get("filter", [""])[0]
            if scenario == "event_logs_unexpected_error" and any(f in event_filter for f in EVENT_FILTERS):
                raise RuntimeError(f"unexpected error reading /logs ({event_filter})")
            event = {"uuid": "evt00001", "eventType": event_filter, "published": "2026-12-01T00:00:00.000Z"}
            return Response(200, [] if scenario == "empty" else [event])
        if path == "/threats/configuration":
            if scenario == "threats_unexpected_error":
                raise RuntimeError("unexpected error reading /threats/configuration")
            return Response(200, [THREATS] if scenario == "threats_not_an_object" else THREATS)
        if path == "/behaviors":
            if scenario == "behaviors_unexpected_error":
                raise RuntimeError("unexpected error reading /behaviors")
            if scenario == "behaviors_not_objects":
                return Response(200, [BEHAVIORS[0], "not an object"])
            return Response(200, [] if scenario == "empty" else BEHAVIORS)
        if match := re.fullmatch(r"/users/(00u\d{5})/factors", path):
            return factors(match.group(1))
        if path == "/policies":
            return Response(200, [POLICIES[query["type"][0]]])
        if match := re.fullmatch(r"/policies/pol(\w+?)(/rules(/rul\w+)?)?", path):
            kind, rules, rule = match.groups()
            body = {"id": f"rul{kind}", "name": f"{kind} rule", **RULES.get(kind, {})}
            return Response(200, POLICIES[kind] if not rules else body if rule else [body])
        if path == "/authenticators":
            return Response(200, AUTHENTICATORS)
        if match := re.fullmatch(r"/authenticators/(aut\w+?)(/methods)?", path):
            auth_id, methods = match.groups()
            found = [a for a in AUTHENTICATORS if a["id"] == auth_id]
            if found:
                return Response(200, METHODS.get(auth_id, []) if methods else found[0])
        with lock:
            calls["unmodeled"] += 1
        raise AssertionError(f"the fake doesn't serve {method} {url}")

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

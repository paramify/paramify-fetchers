"""keycloak_users_and_roles, against Admin REST API responses in tests/fixtures/keycloak_users_and_roles.

The fixture is built from Keycloak's documented representations (UserRepresentation, CredentialRepresentation,
RoleRepresentation, FederatedIdentityRepresentation, EventRepresentation) with placeholder IDs. The realm holds:
alice, an admin through realm-admin with OTP; bob, with a password only and no sign-in for 120 days; carol, brokered
from an external identity provider and holding a designated privileged realm role; dave, disabled; erin, created
10 days ago with WebAuthn and no sign-in yet; frank, with manage-users and a password only; grace, from LDAP with OTP;
and one service-account user. No network.
"""

import importlib.util
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURE = json.loads((REPO_ROOT / "tests" / "fixtures" / "keycloak_users_and_roles" / "realm.json").read_text())
sys.path.insert(0, str(REPO_ROOT / "fetchers" / "_lib"))
sys.path.insert(0, str(REPO_ROOT / "fetchers" / "keycloak" / "_shared"))
spec = importlib.util.spec_from_file_location("keycloak_users_and_roles_under_test",
                                              REPO_ROOT / "fetchers" / "keycloak" / "users_and_roles" / "fetcher.py")
ur = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ur)
client_mod = sys.modules["keycloak_client"]

BASE = "https://keycloak.admin.example.com"
NOW = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)


class _Resp:
    def __init__(self, status, body):
        self.status_code, self._body, self.text = status, body, json.dumps(body)

    def json(self):
        return self._body


class _Keycloak:
    """A client-credentials token, then GETs answered from the fixture; `refused` paths (or path endings) answer 403."""

    def __init__(self, refused=(), overrides=None):
        self.refused = tuple(refused)
        self.data = {**FIXTURE, **(overrides or {})}
        self.gets = []

    def post(self, url, data=None, timeout=None):
        return _Resp(200, {"access_token": "tok", "expires_in": 300})

    def get(self, url, params=None, timeout=None, allow_redirects=True, headers=None):
        tail = urlparse(url).path[len("/admin/realms/example-realm"):]
        params = dict(params or {})
        self.gets.append((tail, params))
        if any(tail == r or tail.endswith(r) for r in self.refused):
            return _Resp(403, {"error": "unknown_error"})
        body = self.data[tail]
        if tail == "/events":
            body = [e for e in body if e["type"] == params.get("type", e["type"])]
            if "dateTo" in params:  # inclusive of the whole day, as Keycloak reads it
                end = datetime.strptime(params["dateTo"], "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp() * 1000 + 86400000
                body = [e for e in body if e["time"] < end]
        if isinstance(body, list) and "first" in params:
            first, size = int(params["first"]), int(params["max"])
            body = body[first:first + size]
        return _Resp(200, body)


@pytest.fixture
def keycloak(monkeypatch, tmp_path):
    def serve(**kwargs):
        session = _Keycloak(**kwargs)
        monkeypatch.setattr(client_mod.requests, "Session", lambda: session)
        return session

    monkeypatch.setattr(client_mod.time, "sleep", lambda s: None)
    monkeypatch.setattr(ur, "datetime", type("FrozenDatetime", (datetime,), {"now": classmethod(lambda cls, tz=None: NOW)}))
    for name, value in (("EVIDENCE_DIR", str(tmp_path)), ("FETCHER_STATUS_FILE", str(tmp_path / "status.json")),
                        ("KEYCLOAK_BASE_URL", BASE), ("KEYCLOAK_REALM", "example-realm"),
                        ("KEYCLOAK_CLIENT_ID", "paramify-reader"), ("KEYCLOAK_CLIENT_SECRET", "client-secret-value"),
                        (ur.PRIVILEGED_ENV, "platform-admin")):
        monkeypatch.setenv(name, value)
    monkeypatch.delenv(ur.INACTIVE_ENV, raising=False)
    return serve


def _evidence(tmp_path):
    return json.loads((tmp_path / "keycloak_users_and_roles.json").read_text())


def test_realm_users_give_privilege_second_factor_and_inactivity_counts(keycloak, tmp_path, assert_summary_documented):
    keycloak()
    assert ur.main() == 0
    s = _evidence(tmp_path)["summary"]
    assert (s["users_total"], s["users_enabled"], s["users_disabled"], s["service_accounts_skipped"]) == (7, 6, 1, 1)
    assert (s["users_ldap_federated"], s["users_brokered"]) == (1, 1)
    assert (s["users_with_second_factor"], s["users_with_phishing_resistant_authenticator"]) == (3, 1)
    # bob and frank: local, enabled, password only. carol is brokered and counted apart.
    assert s["enabled_local_users_without_second_factor"] == 2
    assert s["users_with_required_actions"] == 1
    # alice (realm-admin), frank (manage-users) and carol (the designated platform-admin); disabled dave doesn't count.
    assert (s["privileged_users"], s["privileged_local_users_without_second_factor"], s["privileged_brokered_users"]) == (3, 1, 1)
    assert s["privileged_realm_roles_checked"] == ["platform-admin"]
    # bob's newest sign-in is 120 days old; erin is newer than the window; grace signed in 60 days ago.
    assert (s["sign_in_history_covers_window"], s["enabled_users_inactive"]) == (True, 1)
    assert_summary_documented("keycloak/users_and_roles", s)


def test_records_name_roles_and_recency_per_user(keycloak, tmp_path):
    keycloak()
    ur.main()
    users = {u["username"]: u for u in _evidence(tmp_path)["results"]["users"]}
    assert "service-account-ci-deployer" not in users
    assert users["alice"]["privileged_roles"] == ["manage-realm", "manage-users", "realm-admin"]
    assert users["carol"]["privileged_roles"] == ["platform-admin"] and users["carol"]["identity_providers"] == ["entra"]
    assert users["bob"]["inactive"] is True and users["bob"]["last_sign_in"] is None
    assert users["erin"]["inactive"] is False and users["erin"]["phishing_resistant"] is True
    assert users["dave"]["inactive"] is None  # disabled accounts aren't judged


def test_no_personal_details_or_credential_data_reach_the_evidence(keycloak, tmp_path):
    keycloak()
    ur.main()
    text = (tmp_path / "keycloak_users_and_roles.json").read_text()
    for value in ("@example.com", "Example", "engineering", "argon2", "hashIterations", "203.0.113.7", "entra-object-id"):
        assert value in json.dumps(FIXTURE) and value not in text, value


def test_a_refused_per_user_call_is_made_once_and_nulls_what_depends_on_it(keycloak, tmp_path):
    session = keycloak(refused=("/credentials",))
    assert ur.main() == 1
    ev = _evidence(tmp_path)
    s = ev["summary"]
    assert sum(1 for t, _ in session.gets if t.endswith("/credentials")) == 1
    assert len(ev["metadata"]["api_failures"]) == 1 and "view-users" in ev["metadata"]["api_failures"][0]["message"]
    assert s["users_with_second_factor"] is None and s["enabled_local_users_without_second_factor"] is None
    assert s["privileged_local_users_without_second_factor"] is None
    # Counts that don't need authenticators still stand.
    assert (s["privileged_users"], s["enabled_users_inactive"]) == (3, 1)


def test_unread_users_leave_every_count_null(keycloak, tmp_path, assert_summary_documented):
    keycloak(refused=("/users",))
    assert ur.main() == 1
    s = _evidence(tmp_path)["summary"]
    assert s["users_read"] is False
    assert all(v is None for k, v in s.items() if k not in ("users_read", "inactive_days", "privileged_realm_roles_checked", "realm"))
    assert_summary_documented("keycloak/users_and_roles", s)


@pytest.mark.parametrize("config, covers", [
    ({"eventsEnabled": False, "enabledEventTypes": ["LOGIN"]}, False),
    ({"eventsEnabled": True, "enabledEventTypes": ["LOGIN_ERROR"]}, False),
    ({"eventsEnabled": True, "enabledEventTypes": ["LOGIN"], "eventsExpiration": 30 * 86400}, False),
    ({"eventsEnabled": True, "enabledEventTypes": ["LOGIN"]}, True),
])
def test_inactivity_is_judged_only_when_sign_ins_are_kept_for_the_window(keycloak, tmp_path, config, covers):
    session = keycloak(overrides={"/events/config": config})
    ur.main()
    s = _evidence(tmp_path)["summary"]
    assert s["sign_in_history_covers_window"] is covers
    assert (s["enabled_users_inactive"] is None) is (not covers)
    assert any(t == "/events" for t, _ in session.gets) is covers


def test_unread_event_settings_leave_inactivity_null(keycloak, tmp_path):
    keycloak(refused=("/events/config",))
    assert ur.main() == 1
    s = _evidence(tmp_path)["summary"]
    assert (s["sign_in_history_covers_window"], s["enabled_users_inactive"]) == (None, None)
    assert s["privileged_users"] == 3


def test_without_the_designated_role_only_admin_roles_are_privileged(keycloak, tmp_path, monkeypatch):
    keycloak()
    monkeypatch.delenv(ur.PRIVILEGED_ENV)
    ur.main()
    s = _evidence(tmp_path)["summary"]
    assert (s["privileged_users"], s["privileged_brokered_users"], s["privileged_realm_roles_checked"]) == (2, 0, [])


@pytest.mark.parametrize("raw", ["0", "366", "ninety", "-5"])
def test_a_bad_inactive_days_fails_as_bad_config(keycloak, tmp_path, monkeypatch, raw):
    keycloak()
    monkeypatch.setenv(ur.INACTIVE_ENV, raw)
    assert ur.main() == 1
    ev = _evidence(tmp_path)
    assert ev["summary"]["inactive_days"] == ur.DEFAULT_INACTIVE_DAYS
    assert json.loads((tmp_path / "status.json").read_text())["code"] == "bad_config"


def test_users_are_read_page_by_page(keycloak, tmp_path, monkeypatch):
    original = client_mod.KeycloakClient.get_all
    monkeypatch.setattr(client_mod.KeycloakClient, "get_all", lambda self, op, path, role=None, page=100: original(self, op, path, role, 3))
    session = keycloak()
    assert ur.main() == 0
    assert [int(p["first"]) for t, p in session.gets if t == "/users"] == [0, 3, 6]
    assert _evidence(tmp_path)["summary"]["users_total"] == 7


# --- Review fixes: organizations, linked accounts, unknown inactivity, service-account link, realm scope ---

def _add_user(overrides, uid, username, *, created=1760616000000, creds=("password",), idps=(), admin=(), sa=None):
    base = f"/users/{uid}"
    user = {"id": uid, "username": username, "enabled": True, "createdTimestamp": created, "requiredActions": []}
    if created is None:
        user.pop("createdTimestamp")
    if sa:
        user["serviceAccountClientId"] = sa
    overrides["/users"] = overrides.get("/users", list(FIXTURE["/users"])) + [user]
    overrides[f"{base}/credentials"] = [{"id": f"c-{t}", "type": t} for t in creds]
    overrides[f"{base}/federated-identity"] = [{"identityProvider": i, "userId": "x", "userName": "x"} for i in idps]
    overrides[f"{base}/groups"] = []
    overrides[f"{base}/role-mappings/realm/composite"] = []
    overrides[f"{base}/role-mappings/clients/rm-client-id/composite"] = [{"name": r} for r in admin]
    return overrides


def test_manage_organizations_is_privileged(keycloak, tmp_path):
    keycloak(overrides=_add_user({}, "00000000-0000-0000-0000-000000000009", "orgadmin", creds=("password", "otp"),
                                 admin=("manage-organizations",)))
    assert ur.main() == 0
    users = {u["username"]: u for u in _evidence(tmp_path)["results"]["users"]}
    assert users["orgadmin"]["privileged"] is True and users["orgadmin"]["privileged_roles"] == ["manage-organizations"]
    assert _evidence(tmp_path)["summary"]["privileged_users"] == 4


def test_a_linked_account_with_a_local_password_is_in_the_local_mfa_check(keycloak, tmp_path, assert_summary_documented):
    keycloak(overrides=_add_user({}, "00000000-0000-0000-0000-000000000009", "linked", creds=("password",), idps=("entra",),
                                 admin=("manage-users",)))
    assert ur.main() == 0
    s = _evidence(tmp_path)["summary"]
    users = {u["username"]: u for u in _evidence(tmp_path)["results"]["users"]}
    assert (users["linked"]["brokered"], users["linked"]["local_password"], users["linked"]["local_sign_in"]) == (True, True, True)
    # carol is brokered with no local password: still left out. linked is brokered but can sign in with a password.
    assert users["carol"]["local_sign_in"] is False
    assert (s["brokered_users_with_local_password"], s["enabled_local_users_without_second_factor"]) == (1, 3)
    assert s["privileged_local_users_without_second_factor"] == 2
    assert_summary_documented("keycloak/users_and_roles", s)


def test_an_unknown_account_age_leaves_that_users_inactivity_unknown(keycloak, tmp_path):
    keycloak(overrides=_add_user({}, "00000000-0000-0000-0000-000000000009", "ageless", created=None))
    assert ur.main() == 0
    s = _evidence(tmp_path)["summary"]
    users = {u["username"]: u for u in _evidence(tmp_path)["results"]["users"]}
    assert users["ageless"]["inactive"] is None
    assert (s["enabled_users_age_unknown"], s["enabled_users_inactive"]) == (1, None)


def test_history_not_shown_to_reach_the_window_start_leaves_inactivity_unknown(keycloak, tmp_path):
    # Only events inside the window are stored: storage may have started inside it, so bob's silence proves nothing.
    recent = [e for e in FIXTURE["/events"] if e["time"] > NOW.timestamp() * 1000 - 90 * 86400 * 1000]
    session = keycloak(overrides={"/events": recent})
    assert ur.main() == 0
    s = _evidence(tmp_path)["summary"]
    assert (s["sign_in_history_covers_window"], s["enabled_users_inactive"]) == (None, None)
    assert any(t == "/events" and "dateTo" in p for t, p in session.gets)


def test_a_person_whose_username_looks_like_a_service_account_is_still_read(keycloak, tmp_path):
    keycloak(overrides=_add_user({}, "00000000-0000-0000-0000-000000000009", "service-account-reviewer"))
    assert ur.main() == 0
    s = _evidence(tmp_path)["summary"]
    users = {u["username"]: u for u in _evidence(tmp_path)["results"]["users"]}
    assert "service-account-reviewer" in users and "service-account-ci-deployer" not in users
    assert s["service_accounts_skipped"] == 1


def test_the_master_realm_is_refused_as_bad_config(keycloak, tmp_path, monkeypatch, assert_summary_documented):
    session = keycloak()
    monkeypatch.setenv("KEYCLOAK_REALM", "master")
    assert ur.main() == 1
    ev = _evidence(tmp_path)
    assert ev["metadata"]["api_failures"][0]["operation"] == "config KEYCLOAK_REALM" and not session.gets
    assert json.loads((tmp_path / "status.json").read_text())["code"] == "bad_config"
    assert (ev["summary"]["realm"], ev["summary"]["users_read"]) == ("master", False)
    assert_summary_documented("keycloak/users_and_roles", ev["summary"])


def test_the_realm_read_is_named_in_the_summary(keycloak, tmp_path):
    keycloak()
    ur.main()
    assert _evidence(tmp_path)["summary"]["realm"] == "example-realm"


@pytest.mark.parametrize("add_older, expected", [(False, 0), (True, None)])
@pytest.mark.parametrize("history", [None, False])
def test_account_creation_can_resolve_only_accounts_younger_than_the_window(
    keycloak, tmp_path, add_older, expected, history,
):
    users = [dict(u) for u in FIXTURE["/users"]]
    for user in users:
        if user.get("enabled"):
            user["createdTimestamp"] = int(NOW.timestamp() * 1000 - 86400 * 1000)
    if add_older:
        users[0]["createdTimestamp"] = int(NOW.timestamp() * 1000 - 100 * 86400 * 1000)
    overrides = {"/users": users, "/events": []}
    if history is False:
        overrides["/events/config"] = {"eventsEnabled": False, "enabledEventTypes": ["LOGIN"]}
    keycloak(overrides=overrides)
    assert ur.main() == 0
    evidence = _evidence(tmp_path)
    summary = evidence["summary"]
    assert summary["sign_in_history_covers_window"] is history
    assert summary["enabled_users_inactive"] == expected
    records = {user["username"]: user for user in evidence["results"]["users"]}
    assert (records["erin"]["inactive"], records["erin"]["last_sign_in"]) == (False, None)
    if add_older:
        assert records[users[0]["username"]]["inactive"] is None


@pytest.mark.parametrize("users_read", [True, False])
def test_empty_enabled_population_is_zero_only_after_a_successful_user_read(keycloak, tmp_path, users_read):
    users = [dict(user, enabled=False) for user in FIXTURE["/users"]]
    keycloak(
        refused=() if users_read else ("/users",),
        overrides={"/users": users, "/events/config": {"eventsEnabled": False}},
    )
    assert ur.main() == (0 if users_read else 1)
    summary = _evidence(tmp_path)["summary"]
    assert summary["users_read"] is users_read
    assert summary["enabled_users_inactive"] == (0 if users_read else None)

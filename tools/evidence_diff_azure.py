"""A fake Azure Resource Manager for tools/evidence_diff.py: runs one fetcher file against it, in this process.

Usage (evidence_diff.py does this): python -I tools/evidence_diff_azure.py <fetcher.py> <scenario>

Offline scenarios: no network and no credentials. requests.Session.send is replaced, so the azure-mgmt SDK
clients and azure_rest's client both reach the fake, and the azure.identity credentials return a fake token.
httpx's transports (the Microsoft Graph SDK's) are replaced too: the fake serves no Graph path, so each Graph
request is UNMODELED, except in `connection_refused`. Under both, any name lookup or connect raises and counts
as UNMODELED, so a client the fake doesn't patch still can't reach the network.
time.sleep is replaced too, so retries cost no time; the wait is printed, not compared. Bodies follow ARM's
JSON (camelCase under `properties`, `nextLink` paging, `{"error": {"code", "message"}}`). It serves
subscriptions, provider registration, Microsoft.Sql servers and their sub-resources, and Microsoft.Compute
disks; any other ARM path answers 404 and is counted as UNMODELED in the run's last line, and the golden
check doesn't count a run with any (a fetcher reads that 404 as "not configured"). `throttled` answers the
first list read with a 429 and `Retry-After: 2`, so the wait shows in the run line.

Runs that never reach the fake don't count either. The fake refuses to run without the azure SDK modules it
needs (with only azure-identity installed, each fetcher fails its own `import azure.mgmt...` before any
request, the same at base and head). A run that makes no request, outside the scenarios meant to stop
before one, ends its last line with NOT_REACHED.

`sandbox` (opt-in, never run unless named with --scenario) reads a real subscription: it needs
AZURE_CONFIG_DIR (a private az profile) and AZURE_SUBSCRIPTION_ID, and refuses to run without either, so it
never falls back to an ambient default subscription. AZURE_RESOURCE_INCLUSIONS (e.g. `rg:<group>`) is passed
through too, to hold the run to one resource group. It is read-only by code as well: any request to
any Azure Resource Manager host (every cloud azure_common knows) other than a GET, or a read-only POST
(Resource Graph, Policy Insights queries), is refused with a 403 and counted as UNMODELED. The sandbox
reads the public cloud only: AZURE_AUTHORITY_HOST is not passed to the run. Its output can carry real resource names and ids: never paste it
into a PR description or comment, since the repository is public.
"""

from __future__ import annotations

import base64
import importlib.util
import io
import json
import os
import runpy
import sys
import types
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union
from urllib.parse import parse_qs, urlparse

SCENARIOS = [
    "happy", "empty", "not_registered", "provider_read_500", "list_403", "later_page_500", "sub_read_403",
    "optional_404", "connection_refused", "token_fails", "ambient_subscription", "no_subscription",
    "excluded_rg", "bad_exclusion", "read_scope_strict", "read_scope_bad_value", "read_scope_no_subscription",
    "read_scope_bad_subscription", "throttled",
]
# Meant to stop before any request.
NO_REQUEST_SCENARIOS = {"token_fails", "bad_exclusion", "read_scope_bad_value", "read_scope_no_subscription",
                        "read_scope_bad_subscription"}
SDK_MODULES = ["azure.identity", "azure.mgmt.resource", "azure.mgmt.subscription", "azure.mgmt.sql", "azure.mgmt.compute"]
READ_POSTS = ("/providers/microsoft.resourcegraph/resources", "/providers/microsoft.policyinsights/")
EXTRA_SCENARIOS = ["sandbox"]
REQUIRED_ENV = ["AZURE_CONFIG_DIR", "AZURE_SUBSCRIPTION_ID"]
PASS_ENV = REQUIRED_ENV + ["AZURE_RESOURCE_INCLUSIONS"]
VOLATILE = {"datetime", "evaluated_at", "collected_at"}  # "now" stamps
# A window's ends, read as offsets from the run's metadata.datetime: a window that moved still shows.
SHIFTS = {"window_start", "window_end"}
CLOCK = ("metadata", "datetime")

SUB = "00000000-0000-4000-8000-000000000001"
TENANT = "00000000-0000-4000-8000-0000000000aa"
PAGE = 2


def rid(group: str, *path: str) -> str:
    return f"/subscriptions/{SUB}/resourceGroups/{group}/providers/" + "/".join(path)


def server(name: str, group: str, public: str, tls: Optional[str], admin: bool) -> Dict[str, Any]:
    props: Dict[str, Any] = {"version": "12.0", "state": "Ready", "fullyQualifiedDomainName": f"{name}.database.windows.net",
             "publicNetworkAccess": public, "restrictOutboundNetworkAccess": "Disabled", "privateEndpointConnections": []}
    if tls:
        props["minimalTlsVersion"] = tls
    if admin:
        props["administrators"] = {"administratorType": "ActiveDirectory", "principalType": "Group", "login": "sql-admins",
                                   "sid": "00000000-0000-4000-8000-0000000000bb", "tenantId": TENANT,
                                   "azureADOnlyAuthentication": True}
    else:
        props["administratorLogin"] = "sqladmin"
    return {"id": rid(group, "Microsoft.Sql/servers", name), "name": name, "type": "Microsoft.Sql/servers",
            "location": "westus3", "kind": "v12.0", "tags": {}, "properties": props}


SERVERS = [server("sql-a", "rg-golden", "Enabled", "1.2", True),
           server("sql-b", "rg-golden-b", "Enabled", None, False),
           server("sql-c", "rg-golden", "Disabled", "1.2", True)]
FIREWALL = {"sql-a": [("AllowAllWindowsAzureIps", "0.0.0.0", "0.0.0.0"), ("office", "203.0.113.0", "203.0.113.255")],
            "sql-b": [("open", "0.0.0.0", "255.255.255.255")], "sql-c": []}
AUDITING = {"sql-a": ("Enabled", 0, True), "sql-b": ("Disabled", 0, False), "sql-c": ("Enabled", 30, False)}
ALERTS = {"sql-a": "Enabled", "sql-b": "Disabled", "sql-c": "Disabled"}
PROTECTORS = {"sql-a": ("ServiceManaged", None, False),
              "sql-b": ("AzureKeyVault", "https://kv-golden.vault.azure.net/keys/sql/0123456789abcdef", True),
              "sql-c": ("ServiceManaged", None, False)}
DATABASES: Dict[str, List[Tuple[str, Optional[str]]]] = {"sql-a": [("master", None), ("app", "Enabled")], "sql-b": [("master", None), ("legacy", "Disabled")],
             "sql-c": [("master", None)]}


def disk(name: str, group: str, encryption: str, des: bool, ade: bool, policy: str, attached: bool) -> Dict[str, Any]:
    props: Dict[str, Any] = {"osType": "Linux" if attached else None, "diskSizeGB": 32, "diskState": "Attached" if attached else "Unattached",
                             "encryption": {"type": encryption}, "networkAccessPolicy": policy,
                             "publicNetworkAccess": "Disabled" if policy == "DenyAll" else "Enabled",
                             "timeCreated": "2026-12-01T00:00:00+00:00", "provisioningState": "Succeeded"}
    if des:
        props["encryption"]["diskEncryptionSetId"] = rid(group, "Microsoft.Compute/diskEncryptionSets", "des-golden")
    if ade:
        vault = {"id": rid(group, "Microsoft.KeyVault/vaults", "kv-golden")}
        props["encryptionSettingsCollection"] = {"enabled": True, "encryptionSettingsVersion": "1.1", "encryptionSettings": [
            {"diskEncryptionKey": {"sourceVault": vault, "secretUrl": "https://kv-golden.vault.azure.net/secrets/x/1"},
             "keyEncryptionKey": {"sourceVault": vault, "keyUrl": "https://kv-golden.vault.azure.net/keys/y/2"}}]}
    body = {"id": rid(group, "Microsoft.Compute/disks", name), "name": name, "type": "Microsoft.Compute/disks",
            "location": "westus3", "sku": {"name": "Standard_LRS", "tier": "Standard"}, "tags": {}, "properties": props}
    if attached:
        body["managedBy"] = rid(group, "Microsoft.Compute/virtualMachines", "vm-golden")
    return body


DISKS = [disk("disk-os", "rg-golden", "EncryptionAtRestWithPlatformKey", False, True, "AllowAll", True),
         disk("disk-cmk", "rg-golden", "EncryptionAtRestWithCustomerKey", True, False, "DenyAll", False),
         disk("disk-spare", "rg-golden-b", "EncryptionAtRestWithPlatformKey", False, False, "AllowAll", False)]


def error(status: int, code: str, message: str) -> tuple:
    return status, {"error": {"code": code, "message": message}}


FORBIDDEN = error(403, "AuthorizationFailed", "The client does not have authorization to perform action over scope "
                  f"'/subscriptions/{SUB}' or the scope is invalid.")
SERVER_ERROR = error(500, "InternalServerError", "Encountered internal server error. Diagnostic information: timestamp "
                     "'20261210T000000Z', subscription id '" + SUB + "'.")
NOT_FOUND = error(404, "ResourceNotFound", "The requested resource of type was not found.")


def page(items: List[Dict[str, Any]], url: str, skip: int) -> Dict[str, Any]:
    body: Dict[str, Any] = {"value": items[skip:skip + PAGE]}
    if skip + PAGE < len(items):
        sep = "&" if "?" in url else "?"
        body["nextLink"] = f"{url.split('&$skiptoken')[0].split('?$skiptoken')[0]}{sep}$skiptoken={skip + PAGE}"
    return body


def child(server_id: str, kind: str, name: str, props: Dict[str, Any]) -> Dict[str, Any]:
    return {"id": f"{server_id}/{kind}/{name}", "name": name, "type": f"Microsoft.Sql/servers/{kind}", "properties": props}


def route(scenario: str, path: str, query: Dict[str, str], url: str) -> tuple:
    """(status, body) for one ARM GET; None body when the path isn't modeled."""
    parts = path.strip("/").split("/")
    low = [p.lower() for p in parts]
    skip = int(query.get("$skiptoken", "0"))
    empty = scenario in ("empty", "not_registered")
    if low == ["subscriptions"]:
        subs = [] if scenario == "no_subscription" else [{"id": f"/subscriptions/{SUB}", "subscriptionId": SUB,
                                                          "tenantId": TENANT, "displayName": "golden", "state": "Enabled"}]
        return 200, {"value": subs}
    if len(low) == 4 and low[2] == "providers":
        if scenario == "provider_read_500":
            return SERVER_ERROR
        state = "NotRegistered" if scenario == "not_registered" else "Registered"
        return 200, {"id": f"/subscriptions/{SUB}/providers/{parts[3]}", "namespace": parts[3], "registrationState": state}
    if low[2:] in (["providers", "microsoft.sql", "servers"], ["providers", "microsoft.compute", "disks"]):
        if scenario == "list_403":
            return FORBIDDEN
        if scenario == "later_page_500" and skip:
            return SERVER_ERROR
        return 200, page([] if empty else (SERVERS if low[-1] == "servers" else DISKS), url, skip)
    if "microsoft.sql" in low and low.index("microsoft.sql") + 2 < len(low):
        return sql_child(scenario, parts, low)
    return None, None


def sql_child(scenario: str, parts: List[str], low: List[str]) -> tuple:
    i = low.index("microsoft.sql")
    name, rest = parts[i + 2], low[i + 3:]
    server_id = next((s["id"] for s in SERVERS if s["name"] == name), None)
    if server_id is None:
        return None, None
    if rest == ["firewallrules"]:
        if scenario == "sub_read_403":
            return FORBIDDEN
        return 200, {"value": [child(server_id, "firewallRules", n, {"startIpAddress": a, "endIpAddress": b})
                               for n, a, b in FIREWALL[name]]}
    if rest == ["auditingsettings"]:
        state, days, monitor = AUDITING[name]
        return 200, {"value": [child(server_id, "auditingSettings", "Default",
                                     {"state": state, "retentionDays": days, "isAzureMonitorTargetEnabled": monitor})]}
    # A never-configured server answers both reads with a default object, not a 404 (seen live 2026-12-10);
    # optional_404 is the 404 the fetchers also handle.
    if rest == ["securityalertpolicies", "default"]:
        if scenario == "optional_404":
            return NOT_FOUND
        return 200, child(server_id, "securityAlertPolicies", "Default", {
            "state": ALERTS[name], "emailAccountAdmins": False, "emailAddresses": [], "retentionDays": 0,
            "disabledAlerts": [""], "creationTime": "2026-12-01T00:00:00Z"})
    if rest == ["vulnerabilityassessments", "default"]:
        if scenario == "optional_404":
            return NOT_FOUND
        props: Dict[str, Any] = {"recurringScans": {"isEnabled": name == "sql-a", "emailSubscriptionAdmins": True}}
        if name == "sql-a":
            props.update(storageContainerPath="https://stgolden.blob.core.windows.net/va")
            props["recurringScans"]["emails"] = []
        return 200, child(server_id, "vulnerabilityAssessments", "Default", props)
    if rest == ["encryptionprotector", "current"]:
        if scenario == "sub_read_403":
            return FORBIDDEN
        if scenario == "optional_404":
            return NOT_FOUND
        key_type, uri, rotation = PROTECTORS[name]
        key = "ServiceManaged" if uri is None else "kv-golden_sql_0123456789abcdef"
        props = {"serverKeyName": key, "serverKeyType": key_type, "autoRotationEnabled": rotation}
        if uri:
            props["uri"] = uri
        body = child(server_id, "encryptionProtector", "current", props)
        body["kind"] = "servicemanaged" if uri is None else "azurekeyvault"
        return 200, body
    if rest == ["databases"]:
        if scenario == "sub_read_403":
            return FORBIDDEN
        return 200, {"value": [{"id": f"{server_id}/databases/{db}", "name": db, "type": "Microsoft.Sql/servers/databases",
                                "location": "westus3", "properties": {"status": "Online"}} for db, _ in DATABASES[name]]}
    if len(rest) == 4 and rest[0] == "databases" and rest[2:] == ["transparentdataencryption", "current"]:
        tde = dict(DATABASES[name]).get(parts[i + 4])
        if scenario == "optional_404" or tde is None:
            return NOT_FOUND
        return 200, {"id": f"{server_id}/databases/{parts[i + 4]}/transparentDataEncryption/Current", "name": "Current",
                     "type": "Microsoft.Sql/servers/databases/transparentDataEncryption", "properties": {"state": tde}}
    return None, None


def response(request: Any, status: int, body: Any, headers: Optional[Dict[str, str]] = None) -> Any:
    import requests
    from requests.structures import CaseInsensitiveDict

    out = requests.Response()
    out.status_code, out.url, out.request, out.encoding = status, request.url, request, "utf-8"
    out.reason = {200: "OK", 403: "Forbidden", 404: "Not Found", 429: "Too Many Requests",
                  500: "Internal Server Error"}.get(status, "")
    out.headers = CaseInsensitiveDict({"Content-Type": "application/json; charset=utf-8",
                                       "x-ms-request-id": "00000000-0000-4000-8000-00000000000f", **(headers or {})})
    out._content = json.dumps(body).encode()
    out.raw = types.SimpleNamespace(read=io.BytesIO(out._content).read)  # azure-core sets attributes on it
    return out


def install(scenario: str, calls: Dict[str, int], patch: Any = setattr) -> None:
    """Replace requests.Session.send, httpx's transports, the network calls and the azure.identity credentials;
    a test passes monkeypatch.setattr as `patch`."""
    import azure.identity
    import requests
    from azure.core.credentials import AccessToken, AccessTokenInfo
    from azure.core.exceptions import ClientAuthenticationError

    class FakeCredential:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            pass

        def get_token(self, *scopes: str, **kwargs: Any) -> AccessToken:
            if scenario == "token_fails":
                raise ClientAuthenticationError("fake: no credential in the chain could get a token")
            # A JWT-shaped token: azure_rest.token_tenant reads its tid claim.
            claims = base64.urlsafe_b64encode(json.dumps({"tid": TENANT}).encode()).decode().rstrip("=")
            return AccessToken(f"e30.{claims}.sig", 4102444800)

        def get_token_info(self, *scopes: str, **kwargs: Any) -> Any:
            token = self.get_token(*scopes)
            return AccessTokenInfo(token.token, token.expires_on)

        def close(self) -> None:
            pass

    for name in ("DefaultAzureCredential", "AzureCliCredential", "ChainedTokenCredential", "ClientSecretCredential"):
        patch(azure.identity, name, FakeCredential)
    patch(requests.Session, "send", transport(scenario, calls))
    if importlib.util.find_spec("httpx") is not None:
        graph_transport(scenario, calls, patch)
    refuse_network(calls, patch)


def graph_transport(scenario: str, calls: Dict[str, int], patch: Any = setattr) -> None:
    """Answer every httpx request (the Graph SDK's) here, so none leaves the machine."""
    import httpx

    def answer(request: Any) -> Any:
        calls["n"] += 1
        if scenario == "connection_refused":
            raise httpx.ConnectError("[Errno 61] Connection refused", request=request)
        calls["unmodeled"] += 1
        status, body = error(404, "UnmodeledByFake", f"the fake doesn't serve {request.method} {request.url.path}")
        return httpx.Response(status, json=body, request=request)

    async def handle_async(transport: Any, request: Any) -> Any:
        return answer(request)

    patch(httpx.AsyncHTTPTransport, "handle_async_request", handle_async)
    patch(httpx.HTTPTransport, "handle_request", lambda transport, request: answer(request))


# The same calls tests/conftest.py's no_network refuses.
REFUSED_LOOKUPS = ("getaddrinfo", "gethostbyname", "gethostbyname_ex")
REFUSED_SOCKET_METHODS = ("connect", "connect_ex", "sendto", "sendmsg")


def refuse_network(calls: Dict[str, int], patch: Any = setattr) -> None:
    """The backstop under both transports: a name lookup or connect raises OSError and counts as UNMODELED."""
    import socket

    def refuse(*args: Any, **kwargs: Any) -> Any:
        calls["n"] += 1
        calls["unmodeled"] += 1
        where = [a for a in args if not isinstance(a, socket.socket)]
        raise OSError(f"the fake refuses network access: {where!r}")

    for name in REFUSED_LOOKUPS:
        patch(socket, name, refuse)
    for name in REFUSED_SOCKET_METHODS:
        patch(socket.socket, name, refuse)


def transport(scenario: str, calls: Dict[str, int]) -> Any:
    """The fake's requests.Session.send for one scenario."""
    import requests

    def send(session: Any, request: Any, **kwargs: Any) -> Any:
        calls["n"] += 1
        if scenario == "connection_refused":
            raise requests.exceptions.ConnectionError("[Errno 61] Connection refused")
        parsed = urlparse(request.url)
        query = {k: v[0] for k, v in parse_qs(parsed.query).items()}
        status, body = route(scenario, parsed.path, query, request.url) if request.method == "GET" else (None, None)
        if body is None:
            calls["unmodeled"] += 1
            status, body = error(404, "UnmodeledByFake", f"the fake doesn't serve {request.method} {parsed.path}")
        elif scenario == "throttled" and "value" in body and not calls.get("throttled"):
            calls["throttled"] = 1
            status, body = error(429, "TooManyRequests", "The request is being throttled.")
            return response(request, status, body, {"Retry-After": "2"})
        return response(request, status, body)

    return send


def missing_sdk() -> List[str]:
    """The SDK modules this fake's fetchers import that can't be imported here."""
    missing = []
    for name in SDK_MODULES:
        try:
            found = importlib.util.find_spec(name) is not None
        except ImportError:  # a parent package is missing
            found = False
        if not found:
            missing.append(name)
    return missing


def arm_hosts() -> frozenset:
    """Every Resource Manager hostname azure_common maps an authority to, lower case."""
    path = Path(__file__).resolve().parent.parent / "fetchers" / "azure" / "_shared" / "azure_common.py"
    spec = importlib.util.spec_from_file_location("_sandbox_azure_common", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return frozenset((urlparse(u).hostname or "").lower() for u in module._AUTHORITY_TO_ARM_ENDPOINT.values())


def guard_writes(calls: Dict[str, int], patch: Any = setattr) -> None:
    """Sandbox: pass reads to the real transport, and refuse any other request to Resource Manager."""
    import requests

    real = requests.Session.send
    hosts = arm_hosts()

    def send(session: Any, request: Any, **kwargs: Any) -> Any:
        calls["n"] += 1
        parsed = urlparse(request.url)
        path = parsed.path.lower()
        read = request.method in ("GET", "HEAD") or (request.method == "POST" and path.endswith(READ_POSTS[0])) \
            or (request.method == "POST" and READ_POSTS[1] in path and path.endswith(("/queryresults", "/summarize")))
        if (parsed.hostname or "").lower().rstrip(".") in hosts and not read:
            calls["unmodeled"] += 1
            status, body = error(403, "WriteRefusedBySandbox", f"the sandbox run refuses {request.method} {parsed.path}")
            return response(request, status, body)
        return real(session, request, **kwargs)

    patch(requests.Session, "send", send)


def main(fetcher: str, scenario: str) -> int:
    import time

    calls: Dict[str, int] = {"n": 0, "unmodeled": 0, "throttled": 0}
    slept: list = []
    if scenario == "sandbox":
        missing = [v for v in REQUIRED_ENV if not os.environ.get(v)]
        if missing:
            print(f"REFUSED sandbox needs {' and '.join(missing)} (a private az profile and an explicit subscription)")
            return 0
    sdk = missing_sdk()
    if sdk:
        print(f"REFUSED azure extra not installed ({', '.join(sdk)}; pip install -e '.[azure]')")
        return 0
    if scenario == "sandbox":
        guard_writes(calls)
    else:
        for name in PASS_ENV:
            os.environ.pop(name, None)
        time.sleep = slept.append
        install(scenario, calls)
        if scenario not in ("ambient_subscription", "no_subscription", "read_scope_no_subscription"):
            os.environ["AZURE_SUBSCRIPTION_ID"] = SUB
        os.environ["AZURE_TENANT_ID"] = TENANT
        env = {"excluded_rg": ("AZURE_RESOURCE_EXCLUSIONS", "rg:rg-golden-b"),
               "bad_exclusion": ("AZURE_RESOURCE_EXCLUSIONS", "golden-b"),
               "read_scope_strict": ("AZURE_TARGET_SUBSCRIPTION_ONLY", "true"),
               "read_scope_bad_value": ("AZURE_TARGET_SUBSCRIPTION_ONLY", "maybe"),
               "read_scope_no_subscription": ("AZURE_TARGET_SUBSCRIPTION_ONLY", "true"),
               "read_scope_bad_subscription": ("AZURE_TARGET_SUBSCRIPTION_ONLY", "true")}.get(scenario)
        if env:
            os.environ[env[0]] = env[1]
        if scenario == "read_scope_bad_subscription":
            os.environ["AZURE_SUBSCRIPTION_ID"] = "Golden Subscription"  # a display name where the id belongs
    code: Union[int, str, None]
    try:
        runpy.run_path(fetcher, run_name="__main__")
        code = 0
    except SystemExit as exc:
        code = exc.code or 0
        if not isinstance(code, int):
            code = repr(code)  # a message with a newline stays on the EXIT line
    except Exception as exc:  # noqa: BLE001 - a traceback is a result the golden check compares
        code = f"1 (traceback: {type(exc).__name__})"
    reached = "" if calls["n"] or scenario in NO_REQUEST_SCENARIOS else " NOT_REACHED"
    # on a line of its own, even after output with no trailing newline
    print(f"\nEXIT {code} REQUESTS {calls['n']} WAITED {sum(slept):g}s UNMODELED {calls['unmodeled']}{reached}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))

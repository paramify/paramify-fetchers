"""A fake Google API for the GCP fetchers that use the discovery client: canned JSON by URL, served through the real client.

The requests are built by google-api-python-client from the API descriptions it ships, so a method name, a parameter or
a scope that Google's description doesn't have fails the test. Those descriptions are also what `unknown_fields` reads,
to keep a fixture's field names to the ones the API returns.

Needs the gcp extra. Take the `gcp_fake` fixture below (import it into the test module), which skips without it.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
GCP = REPO_ROOT / "fetchers" / "gcp"


def load_fetcher(short_name: str):
    """Import fetchers/gcp/<short_name>/fetcher.py under a name of its own, with _shared on the path as at run time."""
    shared = str(GCP / "_shared")
    if shared not in sys.path:
        sys.path.insert(0, shared)
    spec = importlib.util.spec_from_file_location(f"gcp_{short_name}_under_test", GCP / short_name / "fetcher.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ApiError:
    """An error response in the shape Google's APIs send."""

    def __init__(self, status: int, message: str, *, reason: str | None = None, grpc_status: str | None = None,
                 domain: str = "googleapis.com", metadata: dict[str, str] | None = None):
        self.status = status
        error: dict[str, Any] = {"code": status, "message": message}
        if grpc_status:
            error["status"] = grpc_status
        if reason:
            info: dict[str, Any] = {"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": reason, "domain": domain}
            if metadata:
                info["metadata"] = metadata
            error["details"] = [info]
        self.body = {"error": error}


def service_disabled(api_host: str = "example.googleapis.com", project: str = "123456789012") -> ApiError:
    """What a project answers for an API it never enabled."""
    return ApiError(
        403,
        f"Example API has not been used in project {project} before or it is disabled. Enable it by visiting "
        f"https://console.developers.google.com/apis/api/{api_host}/overview?project={project} then retry.",
        reason="SERVICE_DISABLED", grpc_status="PERMISSION_DENIED",
        metadata={"service": api_host, "consumer": f"projects/{project}", "containerInfo": project},
    )


def permission_denied(permission: str = "example.things.list", resource: str = "projects/proj-a") -> ApiError:
    return ApiError(403, f"Permission '{permission}' denied on resource '{resource}' (or it may not exist).",
                    reason="IAM_PERMISSION_DENIED", grpc_status="PERMISSION_DENIED", domain="iam.googleapis.com",
                    metadata={"resource": resource, "permission": permission})


def scope_insufficient(api_host: str = "example.googleapis.com") -> ApiError:
    """What an API answers a token whose scopes it does not accept (GCP_AUTH_SCOPES set too narrow). Never tolerable."""
    return ApiError(403, "Request had insufficient authentication scopes.", reason="ACCESS_TOKEN_SCOPE_INSUFFICIENT",
                    grpc_status="PERMISSION_DENIED", metadata={"service": api_host})


def quota_project_denied(project: str = "tools-project") -> ApiError:
    """What an API answers when the caller may not use the project the call is billed to. Never tolerable."""
    return ApiError(403, f"Caller does not have required permission to use project {project}. Grant the caller the "
                         "roles/serviceusage.serviceUsageConsumer role, or a custom role with the "
                         "serviceusage.services.use permission.", reason="USER_PROJECT_DENIED",
                    grpc_status="PERMISSION_DENIED", metadata={"consumer": f"projects/{project}"})


def not_found(resource: str = "projects/proj-a/things/none") -> ApiError:
    return ApiError(404, f"Resource '{resource}' was not found", grpc_status="NOT_FOUND")


class _Credentials:
    def __init__(self, scopes):
        self.scopes = scopes


class FakeGcp:
    """Routes each request URL to canned responses, and records what was asked.

    `on(pattern, *responses)`: `pattern` is a regular expression searched in the whole URL, query string included; the
    first route added that matches wins. Each response is a dict (sent as 200 JSON) or an ApiError. They are served in
    order and the last one repeats, so two dicts are two pages. A URL with no route is recorded in `unrouted` and
    answered 500, so finish a test with `assert_clean()`.
    """

    def __init__(self) -> None:
        self._routes: list[tuple[re.Pattern, list]] = []
        self.calls: list[str] = []          # "<METHOD> <url>"
        self.method_ids: list[str] = []     # discovery method ids, e.g. "pubsub.projects.topics.list"
        self.unrouted: list[str] = []
        self.scopes_asked: list[list[str] | None] = []
        self._apis: set[tuple[str, str]] = set()
        self._method_scopes: list[tuple[str, tuple[str, ...]]] = []  # (method id, scopes of the client that built it)
        self._pending_token: dict[int, str] = {}   # route index -> nextPageToken of the page it last served
        self.paging_errors: list[str] = []
        self.writes: list[str] = []                # "<METHOD> <method id>" for a verb other than GET

    def on(self, pattern: str, *responses: Any) -> "FakeGcp":
        assert responses, "give at least one response"
        self._routes.append((re.compile(pattern), list(responses)))
        return self

    # httplib2's interface, which the discovery client calls.
    def request(self, uri, method="GET", body=None, headers=None, redirections=None, connection_type=None):
        import httplib2

        self.calls.append(f"{method} {uri}")
        sent = (parse_qs(urlsplit(uri).query).get("pageToken") or [None])[0]
        if sent is None and body:
            try:
                sent = json.loads(body).get("pageToken")
            except (ValueError, AttributeError):
                sent = None
        for index, (pattern, responses) in enumerate(self._routes):
            if pattern.search(uri):
                # Google serves a page for the token it is sent. Serving "the next response" whatever is sent would
                # let a fetcher that drops or mangles pageToken pass here and loop on page one for real.
                expected = self._pending_token.pop(index, None)
                if sent != expected and (sent is not None or expected is not None):
                    self.paging_errors.append(
                        f"{method} {uri}: sent pageToken {sent!r}, the page before gave {expected!r}")
                response = responses.pop(0) if len(responses) > 1 else responses[0]
                if isinstance(response, dict) and response.get("nextPageToken"):
                    self._pending_token[index] = response["nextPageToken"]
                break
        else:
            self.unrouted.append(f"{method} {uri}")
            response = ApiError(500, f"gcp_fake has no route for {method} {uri}")
        status, payload = (response.status, response.body) if isinstance(response, ApiError) else (200, response)
        return httplib2.Response({"status": str(status), "content-type": "application/json"}), json.dumps(payload).encode()

    def service(self, api: str, version: str, creds: Any = None):
        """Stands in for gcp_common.rest_service."""
        from googleapiclient.discovery import build
        from googleapiclient.http import HttpRequest

        fake = self
        self._apis.add((api, version))

        scopes = tuple(getattr(creds, "scopes", None) or ())

        def builder(http, postproc, uri, method="GET", body=None, headers=None, methodId=None, resumable=None):
            fake.method_ids.append(methodId)
            fake._method_scopes.append((methodId, scopes))
            if method != "GET" and not _READ_BY_POST.match((methodId or "").rsplit(".", 1)[-1]):
                fake.writes.append(f"{method} {methodId}")
            return HttpRequest(http, postproc, uri, method=method, body=body, headers=headers, methodId=methodId,
                               resumable=resumable)

        return build(api, version, http=self, requestBuilder=builder, cache_discovery=False, static_discovery=True)

    def credentials(self, scopes=None):
        """Stands in for gcp_common.credentials, and records the scopes the fetcher asked for."""
        self.scopes_asked.append(list(scopes) if scopes else None)
        return _Credentials(scopes)

    def install(self, module, monkeypatch) -> "FakeGcp":
        monkeypatch.setattr(module, "rest_service", self.service)
        monkeypatch.setattr(module, "credentials", self.credentials)
        monkeypatch.setattr(sys.modules["gcp_common"], "API_RETRIES", 0)
        return self

    def run_main(self, module, monkeypatch, tmp_path, project: str | None = "proj-a", environment: str | None = None):
        """Run the fetcher's main() against this fake. Returns (exit code, evidence dict or None, status dict or None)."""
        self.install(module, monkeypatch)
        for name in ("GOOGLE_CLOUD_PROJECT", "GCLOUD_PROJECT", "GCP_ENVIRONMENT", "GCP_AUTH_SCOPES"):
            monkeypatch.delenv(name, raising=False)
        if project:
            monkeypatch.setenv("GOOGLE_CLOUD_PROJECT", project)
        if environment:
            monkeypatch.setenv("GCP_ENVIRONMENT", environment)
        out = tmp_path / "evidence"
        status_file = tmp_path / "status.json"
        monkeypatch.setenv("EVIDENCE_DIR", str(out))
        monkeypatch.setenv("FETCHER_STATUS_FILE", str(status_file))
        code = module.main()
        files = sorted(out.glob("*.json")) if out.exists() else []
        assert len(files) <= 1, f"one evidence file per run, got {[f.name for f in files]}"
        evidence = json.loads(files[0].read_text()) if files else None
        status = json.loads(status_file.read_text()) if status_file.exists() else None
        return code, evidence, status

    def assert_clean(self, *, capped: tuple[str, ...] = ()) -> None:
        """Every request had a route, pages were followed by their tokens to the end, nothing but reads was sent,
        and every method was called by a client whose credentials carry a scope the method accepts.

        `capped`: text of the route patterns of lists the fetcher stops reading at a documented cap.
        """
        assert not self.unrouted, f"requests with no route: {self.unrouted}"
        assert not self.paging_errors, f"page tokens not passed on as given: {self.paging_errors}"
        unread = [self._routes[i][0].pattern for i in self._pending_token
                  if not any(text in self._routes[i][0].pattern for text in capped)]
        assert not unread, f"a page named a next page that was never asked for, on routes: {unread}"
        assert not self.writes, f"an evidence fetcher only reads, but sent: {self.writes}"
        asked = {s for scopes in self.scopes_asked for s in (scopes or [])}
        assert asked, "the fetcher never asked for credentials with explicit scopes"
        methods = {}
        for api, version in self._apis:
            methods.update(_methods(api, version))
        refused = [f"{mid} (client scopes {sorted(scopes)}) accepts {sorted(methods[mid].get('scopes', []))}"
                   for mid, scopes in dict.fromkeys(self._method_scopes)
                   if not set(scopes) & set(methods[mid].get("scopes", []))]
        assert not refused, f"these methods don't accept the scopes of the credentials they were called with: {refused}"


# The last part of a method id that reads although it is sent with POST (getIamPolicy, getAncestry, entries.list,
# searchAll..., timeSeries.query, testIamPermissions, analyze..., batchGet).
_READ_BY_POST = re.compile(r"^(get|list|search|query|test|analyze|batchGet|lookup|aggregated)", re.IGNORECASE)


def _document(api: str, version: str) -> dict:
    import googleapiclient

    path = Path(googleapiclient.__file__).parent / "discovery_cache" / "documents" / f"{api}.{version}.json"
    return json.loads(path.read_text())


def _methods(api: str, version: str) -> dict[str, dict]:
    found: dict[str, dict] = {}

    def walk(node: dict) -> None:
        for method in (node.get("methods") or {}).values():
            found[method["id"]] = method
        for child in (node.get("resources") or {}).values():
            walk(child)

    walk(_document(api, version))
    return found


def unknown_fields(api: str, version: str, schema: str, value: Any) -> list[str]:
    """Paths in `value` that the API's `schema` (e.g. "Topic") doesn't define. Empty means the fixture uses real fields."""
    schemas = _document(api, version)["schemas"]
    assert schema in schemas, f"{api} {version} has no schema {schema!r}"
    problems: list[str] = []

    def kind(node: Any) -> str:
        if isinstance(node, bool):
            return "boolean"
        if isinstance(node, dict):
            return "object"
        if isinstance(node, list):
            return "array"
        if isinstance(node, str):
            return "string"
        return "integer" if isinstance(node, int) else "number"

    def walk(spec: dict, node: Any, path: str) -> None:
        if "$ref" in spec:
            spec = schemas[spec["$ref"]]
        expected = spec.get("type")
        if node is None or expected in (None, "any"):
            pass  # null is always allowed; an untyped schema cannot be checked
        elif kind(node) != expected and not (expected == "number" and kind(node) == "integer"):
            # e.g. an int64 the API sends as a string, or an object read as if it were a flag
            problems.append(f"{path}: a {kind(node)} where the API sends a {expected}")
            return
        if isinstance(node, str) and "enum" in spec and node not in spec["enum"]:
            problems.append(f"{path}: {node!r} is not one of {spec['enum']}")
        if isinstance(node, dict):
            properties = spec.get("properties")
            extra = spec.get("additionalProperties")
            for key, child in node.items():
                if properties and key in properties:
                    walk(properties[key], child, f"{path}.{key}")
                elif extra is not None:
                    walk(extra, child, f"{path}.{key}")
                elif properties is not None:
                    problems.append(f"{path}.{key}")
        elif isinstance(node, list) and "items" in spec:
            for i, child in enumerate(node):
                walk(spec["items"], child, f"{path}[{i}]")

    walk({"$ref": schema}, value, schema)
    return problems


@pytest.fixture(name="gcp_fake")
def gcp_fake_fixture() -> FakeGcp:
    pytest.importorskip("googleapiclient", reason="needs the gcp extra: pip install -e '.[gcp]'")
    return FakeGcp()

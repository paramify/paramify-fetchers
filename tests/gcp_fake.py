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

    def __init__(self, status: int, message: str, *, reason: str | None = None, grpc_status: str | None = None):
        self.status = status
        error: dict[str, Any] = {"code": status, "message": message}
        if grpc_status:
            error["status"] = grpc_status
        if reason:
            error["details"] = [{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": reason,
                                 "domain": "googleapis.com"}]
        self.body = {"error": error}


def service_disabled(api_host: str = "example.googleapis.com", project: str = "123456789012") -> ApiError:
    """What a project answers for an API it never enabled."""
    return ApiError(
        403,
        f"Example API has not been used in project {project} before or it is disabled. Enable it by visiting "
        f"https://console.developers.google.com/apis/api/{api_host}/overview?project={project} then retry.",
        reason="SERVICE_DISABLED", grpc_status="PERMISSION_DENIED",
    )


def permission_denied(permission: str = "example.things.list", resource: str = "projects/proj-a") -> ApiError:
    return ApiError(403, f"Permission '{permission}' denied on resource '{resource}' (or it may not exist).",
                    reason="IAM_PERMISSION_DENIED", grpc_status="PERMISSION_DENIED")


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

    def on(self, pattern: str, *responses: Any) -> "FakeGcp":
        assert responses, "give at least one response"
        self._routes.append((re.compile(pattern), list(responses)))
        return self

    # httplib2's interface, which the discovery client calls.
    def request(self, uri, method="GET", body=None, headers=None, redirections=None, connection_type=None):
        import httplib2

        self.calls.append(f"{method} {uri}")
        for pattern, responses in self._routes:
            if pattern.search(uri):
                response = responses.pop(0) if len(responses) > 1 else responses[0]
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

        def builder(http, postproc, uri, method="GET", body=None, headers=None, methodId=None, resumable=None):
            fake.method_ids.append(methodId)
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

    def assert_clean(self) -> None:
        """Every request had a route, and every method called accepts a scope the fetcher asked for."""
        assert not self.unrouted, f"requests with no route: {self.unrouted}"
        asked = {s for scopes in self.scopes_asked for s in (scopes or [])}
        assert asked, "the fetcher never asked for credentials with explicit scopes"
        methods = {}
        for api, version in self._apis:
            methods.update(_methods(api, version))
        refused = [f"{mid} accepts {sorted(methods[mid].get('scopes', []))}"
                   for mid in dict.fromkeys(self.method_ids) if not asked & set(methods[mid].get("scopes", []))]
        assert not refused, f"asked for {sorted(asked)}, which these methods don't accept: {refused}"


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

    def walk(spec: dict, node: Any, path: str) -> None:
        if "$ref" in spec:
            spec = schemas[spec["$ref"]]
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

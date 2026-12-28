"""A fake Compute Engine API for the GCP fetchers that use the google-cloud-compute client library.

The canned JSON is served at the HTTP layer, underneath the real clients. So the real client code builds each request
and parses each answer: a method that does not exist, a wrong URL, a REST field the library spells differently in
`to_dict()` (`IPAddress` -> `I_p_address`, `firewallPolicys` -> `firewall_policys`), paging and error mapping are all
exercised. Every request is also matched to a method of Google's API description, which is how a test says exactly
which API methods a fetcher called.

What it also checks, because the client library would not: every canned 200 answer holds only fields that the
method's response schema defines (the library silently drops a misspelled field, which would then read as "not set"),
and a request that follows a page with a nextPageToken carries that token.

What it cannot check, so a test built on it can pass where the real API would not:
  - which scopes (global, regions, zones) a real aggregatedList returns: `aggregated()` files an item under whatever
    its own `region` / `zone` says, for every resource kind;
  - the OAuth scope: the credentials are anonymous. `scopes_asked` records what the fetcher asked for, and
    `assert_clean()` does not compare it with the scopes the method lists (cloud-platform.read-only is in none of
    the Compute lists, and the 0.1.0 fetchers ran with it);
  - IAM: an answer is whatever the test routes, whatever permission the real call would need;
  - values: an enum value or a URL shape the API never sends is served as given.

Needs the gcp extra. Take the `compute_fake` fixture below (import it into the test module), which skips without it.
The discovery-client counterpart is tests/gcp_fake.py.
"""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlencode, urlsplit

import pytest

from tests.gcp_fake import ApiError, _document, _methods, unknown_fields

API_ROOT = "https://compute.googleapis.com/compute/v1/"


def _method_patterns() -> list[tuple[re.Pattern, str, str, str | None]]:
    """(path regex, HTTP method, method id, response schema) for every Compute v1 method, longest path first."""
    found = []
    for method_id, method in _methods("compute", "v1").items():
        path = re.sub(r"\\\{[^}]+\\\}", "[^/]+", re.escape(method["path"]))
        response = (method.get("response") or {}).get("$ref")
        found.append((re.compile(f"^{path}$"), method["httpMethod"], method_id, response))
    return sorted(found, key=lambda item: -len(item[0].pattern))


def filled(schema: str, *, max_depth: int = 6) -> dict:
    """A REST resource of `schema` with every field the API description defines set, nested ones included.

    Each free string is "<<path>>" (its own path in the resource), so a test can say exactly which field a value in
    the evidence came from, and prove that a secret-bearing field never gets there. Enums take their first value.
    """
    schemas = _document("compute", "v1")["schemas"]

    def value(spec: dict, path: str, depth: int):
        if "$ref" in spec:
            return obj(spec["$ref"], path, depth + 1) if depth < max_depth else None
        kind = spec.get("type")
        if kind == "string":
            if spec.get("enum"):
                return spec["enum"][0]
            if spec.get("format") in ("int64", "uint64"):
                return "7"
            if spec.get("format") == "byte":
                return "PDw="
            return f"<<{path}>>"
        if kind == "boolean":
            return True
        if kind in ("integer", "number"):
            return 7
        if kind == "array":
            item = value(spec["items"], f"{path}[]", depth)
            return [] if item is None else [item]
        if kind == "object":
            extra = spec.get("additionalProperties")
            if spec.get("properties"):
                return {k: v for k, v in ((k, value(sub, f"{path}.{k}", depth + 1)) for k, sub in spec["properties"].items())
                        if v is not None} if depth < max_depth else None
            if extra:
                item = value(extra, f"{path}{{}}", depth)
                return {} if item is None else {"key": item}
            return {}
        return None

    def obj(name: str, path: str, depth: int) -> dict:
        out = {}
        for key, spec in schemas[name].get("properties", {}).items():
            item = value(spec, f"{path}.{key}", depth)
            if item is not None:
                out[key] = item
        return out

    return obj(schema, schema, 0)


def scoped_list_key(scoped_list_schema: str) -> str:
    """The property of an aggregatedList scope entry that holds the resources, from the API description."""
    properties = _document("compute", "v1")["schemas"][scoped_list_schema]["properties"]
    arrays = [name for name, spec in properties.items() if spec.get("type") == "array"]
    assert len(arrays) == 1, f"{scoped_list_schema} has {arrays}"
    return arrays[0]


def aggregated(scoped_list_schema: str, items: list[dict], *, next_page_token: str | None = None) -> dict:
    """An aggregatedList answer holding `items`, each placed in the scope its own `zone` / `region` names.

    A region with nothing in it is added too, the way the API sends one: a warning in place of the list.
    """
    key = scoped_list_key(scoped_list_schema)
    scopes: dict[str, dict] = {}
    for item in items:
        scope = "global"
        for kind in ("zone", "region"):
            if item.get(kind):
                scope = f"{kind}s/{item[kind].rstrip('/').rsplit('/', 1)[-1]}"
                break
        scopes.setdefault(scope, {key: []})[key].append(item)
    scopes["regions/empty-region"] = {
        "warning": {"code": "NO_RESULTS_ON_PAGE", "message": "No results for the scope 'regions/empty-region'.",
                    "data": [{"key": "scope", "value": "regions/empty-region"}]}
    }
    body: dict[str, Any] = {"items": scopes}
    if next_page_token:
        body["nextPageToken"] = next_page_token
    return body


def listed(items: list[dict], *, next_page_token: str | None = None) -> dict:
    """A plain list answer."""
    body: dict[str, Any] = {"items": list(items)}
    if next_page_token:
        body["nextPageToken"] = next_page_token
    return body


class FakeCompute:
    """Routes each request URL to canned responses, and records what was asked.

    `on(pattern, *responses)`: `pattern` is a regular expression searched in the path and query string; the first
    route added that matches wins. Each response is a dict (sent as 200 JSON) or a tests.gcp_fake.ApiError. They are
    served in order and the last one repeats, so two dicts are two pages. A URL with no route is recorded in
    `unrouted` and answered 400, so finish a test with `assert_clean()`.
    """

    def __init__(self) -> None:
        self._routes: list[tuple[re.Pattern, list]] = []
        self.calls: list[str] = []         # "<path>?<query>"
        self.method_ids: list[str] = []    # discovery method ids in call order, e.g. "compute.routes.list"
        self.unrouted: list[str] = []
        self.unknown_methods: list[str] = []
        self.unknown_response_fields: list[str] = []   # canned fields the method's response schema does not define
        self.paging_errors: list[str] = []             # a page asked for without the token the last page gave
        self.scopes_asked: list[list[str] | None] = []  # recorded only; see the module docstring
        self._next_token: dict[int, str | None] = {}
        self._patterns = _method_patterns()

    def on(self, pattern: str, *responses: Any) -> "FakeCompute":
        assert responses, "give at least one response"
        self._routes.append((re.compile(pattern), list(responses)))
        return self

    def _request(self, session, method, url, data=None, headers=None, max_allowed_time=None, timeout=None, **kwargs):
        import requests

        params = kwargs.get("params") or []
        query = urlencode(params)
        assert url.startswith(API_ROOT), f"not a Compute v1 URL: {url}"
        path = urlsplit(url).path[len(urlsplit(API_ROOT).path):]
        call = f"{path}?{query}" if query else path
        self.calls.append(call)
        response_schema = None
        for regex, http_method, method_id, schema in self._patterns:
            if http_method == method and regex.match(path):
                self.method_ids.append(method_id)
                response_schema = schema
                break
        else:
            self.unknown_methods.append(f"{method} {path}")
        for index, (pattern, responses) in enumerate(self._routes):
            if pattern.search(call):
                canned = responses.pop(0) if len(responses) > 1 else responses[0]
                expected = self._next_token.get(index)
                sent = dict(params).get("pageToken") if not isinstance(params, dict) else params.get("pageToken")
                if expected and sent != expected:
                    self.paging_errors.append(f"{call}: expected pageToken={expected}")
                self._next_token[index] = canned.get("nextPageToken") if isinstance(canned, dict) else None
                break
        else:
            self.unrouted.append(call)
            canned = ApiError(400, f"gcp_compute_fake has no route for {method} {call}")
        status, payload = (canned.status, canned.body) if isinstance(canned, ApiError) else (200, canned)
        if status == 200 and response_schema:
            self.unknown_response_fields += [
                f"{self.method_ids[-1]}: {field}" for field in unknown_fields("compute", "v1", response_schema, payload)]
        response = requests.Response()
        response.status_code = status
        response._content = json.dumps(payload).encode()
        response.headers["content-type"] = "application/json"
        response.request = requests.Request(method, url).prepare()
        return response

    def install(self, module, monkeypatch) -> "FakeCompute":
        from google.auth.credentials import AnonymousCredentials
        from google.auth.transport.requests import AuthorizedSession

        fake = self
        monkeypatch.setattr(AuthorizedSession, "request", lambda session, method, url, **kw: fake._request(session, method, url, **kw))

        def credentials(scopes=None):
            fake.scopes_asked.append(list(scopes) if scopes else None)
            return AnonymousCredentials()

        monkeypatch.setattr(module, "credentials", credentials)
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
        """Every request had a route and is a method of the Compute v1 API description, every canned answer used
        only fields its response schema defines, and every later page was asked for with the token of the one before."""
        assert not self.unrouted, f"requests with no route: {self.unrouted}"
        assert not self.unknown_methods, f"requests that match no Compute v1 method: {self.unknown_methods}"
        assert not self.unknown_response_fields, (
            f"canned answers hold fields the API does not define: {sorted(set(self.unknown_response_fields))}")
        assert not self.paging_errors, f"pages asked for without the previous page's token: {self.paging_errors}"


@pytest.fixture(name="compute_fake")
def compute_fake_fixture() -> FakeCompute:
    pytest.importorskip("googleapiclient", reason="needs the gcp extra: pip install -e '.[gcp]'")
    pytest.importorskip("google.cloud.compute_v1", reason="needs the gcp extra: pip install -e '.[gcp]'")
    return FakeCompute()

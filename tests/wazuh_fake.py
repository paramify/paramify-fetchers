"""An offline Wazuh server API for the wazuh fetcher tests, with answers shaped like those of 4.14.12 and 5.0.0."""

import importlib.util
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

import requests

REPO_ROOT = Path(__file__).resolve().parents[1]
PASSWORD = "fake-Password-1"
RIGHTS = {**{r: {"agent:id:*": "allow"} for r in ("agent:read", "sca:read", "syscheck:read")}, "rules:read": {"rule:file:*": "allow"},
          "cluster:read": {"node:id:*": "allow"}, "rbac_mode": "white",
          "security:read": {f"{w}:id:*": "allow" for w in ("user", "role", "policy", "rule")}}


def load(short_name):
    for shared in ("_lib", "wazuh/_shared"):
        sys.path.insert(0, str(REPO_ROOT / "fetchers" / shared))
    spec = importlib.util.spec_from_file_location(f"wazuh_{short_name}_under_test",
                                                  REPO_ROOT / "fetchers" / "wazuh" / short_name / "fetcher.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Response:
    def __init__(self, status, body=None):
        self.status_code, self._body, self.headers = status, body, {}

    def json(self):
        if self._body is None:
            raise ValueError("no JSON")
        return self._body


def items(*rows):
    return {"affected_items": list(rows), "total_affected_items": len(rows), "total_failed_items": 0, "failed_items": []}


def error(status, code, detail):
    return Response(status, {"title": "x", "detail": detail, "error": code})


def partial(code, message):
    """What Wazuh answers with HTTP 200 when a read failed."""
    return Response(200, {"error": 1, "message": "No information was returned", "data": {
        "affected_items": [], "total_affected_items": 0, "total_failed_items": 1,
        "failed_items": [{"error": {"code": code, "message": message}, "id": ["x"]}]}})


class FakeWazuh:
    """`routes` maps a path to `data`, a list of rows to page, a Response, an exception, or a list of answers in turn (tuple)."""

    def __init__(self, routes=None, version="4.14.12", rights=None):
        self.routes = {"/": {"title": "Wazuh API REST", "api_version": version}, "/security/users/me/policies": rights or RIGHTS,
                       "/cluster/status": {"enabled": "no", "running": "no"} if version < "5" else {"running": "yes"},
                       "/security/user/authenticate": {"token": "fake-token"}, **(routes or {})}
        self.turns, self.calls, self.verify = {}, [], None

    def mount(self, *_):
        self.mounted = True

    def request(self, method, url, params=None, auth=None, timeout=None, allow_redirects=True):
        assert timeout and allow_redirects is False and auth is not None
        path = urlsplit(url).path
        assert method == ("POST" if path == "/security/user/authenticate" else "GET")
        self.calls.append((path, dict(params or {})))
        route = self.routes.get(path, Response(404, {"title": "Not Found", "detail": "404: Not Found"}))
        if isinstance(route, tuple):
            turn = self.turns[path] = self.turns.get(path, -1) + 1
            route = route[min(turn, len(route) - 1)]
        if isinstance(route, Exception):
            raise route
        if isinstance(route, list):
            rows = route[params["offset"]:params["offset"] + params["limit"]]
            route = {**items(*rows), "total_affected_items": len(route)}
        return route if isinstance(route, Response) else Response(200, {"data": route, "error": 0})

    def count(self, path):
        return sum(p == path for p, _ in self.calls)


class Harness:
    def __init__(self, monkeypatch, tmp_path, short_name):
        self.module = load(short_name)
        self.client = sys.modules["wazuh_client"]
        self.monkeypatch, self.out, self.name = monkeypatch, tmp_path, f"wazuh_{short_name}.json"
        monkeypatch.setattr(self.client.time, "sleep", lambda s: None)
        for key, value in {"WAZUH_API_URL": "https://wazuh.example.com:55000", "WAZUH_API_USER": "evidence", "WAZUH_API_PASSWORD": PASSWORD,
                           "EVIDENCE_DIR": str(tmp_path), "FETCHER_STATUS_FILE": str(tmp_path / "status.json")}.items():
            monkeypatch.setenv(key, value)

    def run(self, server):
        self.monkeypatch.setattr(self.client.requests, "Session", lambda: server)
        code = self.module.run_fetcher(self.name, self.module.collect, self.module.logger)
        self.text = (self.out / self.name).read_text()
        assert PASSWORD not in self.text and "fake-token" not in self.text
        return code, json.loads(self.text)

    def status(self):
        return json.loads((self.out / "status.json").read_text())


def unreachable():
    return requests.ConnectionError("https://wazuh.example.com:55000 refused")

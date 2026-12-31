"""An offline SonarQube for the sonarqube fetcher tests, with answers shaped like Community Build 26.12's."""

import importlib.util
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

import requests

REPO_ROOT = Path(__file__).resolve().parents[3]
TOKEN = "squ_fake-token-value"


def load(short_name):
    for shared in ("_lib", "sonarqube/_shared"):
        sys.path.insert(0, str(REPO_ROOT / "fetchers" / shared))
    spec = importlib.util.spec_from_file_location(f"sonarqube_{short_name}_under_test",
                                                  REPO_ROOT / "fetchers" / "sonarqube" / short_name / "fetcher.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Response:
    def __init__(self, status, body=None, headers=None):
        self.status_code, self._body, self.headers = status, body, headers or {}

    def json(self):
        if self._body is None:
            raise ValueError("no JSON")
        return self._body


class Paged:
    """A list endpoint: `rows` under `key`, cut into the page that was asked for."""

    def __init__(self, key, rows, total=None):
        self.key, self.rows, self.total = key, rows, total

    def answer(self, params):
        v2 = "pageIndex" in params
        page, size = (params["pageIndex"], params["pageSize"]) if v2 else (params["p"], params["ps"])
        total = len(self.rows) if self.total is None else self.total
        return {self.key: self.rows[(page - 1) * size:page * size],
                "page" if v2 else "paging": {"pageIndex": page, "pageSize": size, "total": total}}


class FakeSonarQube:
    """`routes` maps a path to a body, a Paged list, a Response, an exception, or a function of the parameters."""

    def __init__(self, routes, permissions=()):
        self.routes = {
            "/api/system/status": {"id": "x", "version": "26.12.0.136340", "status": "UP"},
            "/api/users/current": {"isLoggedIn": True, "login": "evidence-reader", "permissions": {"global": list(permissions)}},
            "/api/navigation/global": {"edition": "community"},
            **routes,
        }
        self.calls = []
        self.auth = self.verify = None

    def get(self, url, params=None, timeout=None, allow_redirects=True, headers=None):
        assert timeout and allow_redirects is False
        path = urlsplit(url).path
        self.calls.append((path, dict(params or {})))
        route = self.routes.get(path, Response(404, {"errors": [{"msg": "Unknown url"}]}))
        if callable(route):
            route = route(params or {})
        if isinstance(route, Paged):
            route = route.answer(params)
        if isinstance(route, Exception):
            raise route
        return route if isinstance(route, Response) else Response(200, route)

    def paths(self):
        return [p for p, _ in self.calls]


class Harness:
    def __init__(self, monkeypatch, tmp_path, short_name):
        self.module = load(short_name)
        self.client = sys.modules["sonarqube_client"]
        self.monkeypatch, self.out, self.name = monkeypatch, tmp_path, f"sonarqube_{short_name}.json"
        monkeypatch.setattr(self.client.time, "sleep", lambda s: None)
        for key, value in {"SONARQUBE_URL": "https://sonarqube.example.com", "SONARQUBE_TOKEN": TOKEN,
                           "EVIDENCE_DIR": str(tmp_path), "FETCHER_STATUS_FILE": str(tmp_path / "status.json")}.items():
            monkeypatch.setenv(key, value)

    def run(self, server):
        self.monkeypatch.setattr(self.client.requests, "Session", lambda: server)
        code = self.client_run()
        self.text = (self.out / self.name).read_text()
        assert TOKEN not in self.text
        return code, json.loads(self.text)

    def client_run(self):
        return self.module.run_fetcher(self.name, self.module.collect, self.module.logger)

    def status(self):
        return json.loads((self.out / "status.json").read_text())


def refused():
    return Response(403, {"errors": [{"msg": "Insufficient privileges"}]})


def unreachable():
    return requests.ConnectionError("https://sonarqube.example.com refused")

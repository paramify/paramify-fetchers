"""An offline Harbor for the harbor fetcher tests, with answers shaped like Harbor 2.16's."""

import importlib.util
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

import requests

REPO_ROOT = Path(__file__).resolve().parents[3]
SECRET = "fake-robot-secret"
API = "/api/v2.0"


def load(short_name):
    for shared in ("_lib", "harbor/_shared"):
        sys.path.insert(0, str(REPO_ROOT / "fetchers" / shared))
    spec = importlib.util.spec_from_file_location(f"harbor_{short_name}_under_test",
                                                  REPO_ROOT / "fetchers" / "harbor" / short_name / "fetcher.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Response:
    def __init__(self, status, body=None, headers=None, content=None):
        self.status_code, self._body, self.headers = status, body, headers or {}
        self.content = b"x" if content is None else content

    def json(self):
        if self._body is None:
            raise ValueError("no JSON")
        return self._body


class Paged:
    """A list endpoint: the page that was asked for, and Harbor's total in a header."""

    def __init__(self, rows, total=None):
        self.rows, self.total = rows, len(rows) if total is None else total

    def answer(self, params):
        page, size = params["page"], params["page_size"]
        assert size <= 100
        return Response(200, self.rows[(page - 1) * size:page * size], {"X-Total-Count": str(self.total)})


def project(number, name, public=False, repo_count=1, **fields):
    metadata = {"public": str(public).lower(), **fields.pop("metadata", {})}
    return {"project_id": number, "name": name, "repo_count": repo_count, "metadata": metadata,
            "cve_allowlist": {"items": [], "project_id": number}, **fields}


def quotas(*project_ids):
    return Paged([{"id": 1000 + n, "ref": {"id": n, "name": f"project-{n}"}} for n in project_ids])


class FakeHarbor:
    """`routes` maps a path to a body, a Paged list, a Response, an exception, or a function of the parameters."""

    def __init__(self, projects, routes=None):
        self.routes = {
            "/statistics": {"total_project_count": 0},
            "/systeminfo": {"harbor_version": "v2.16.0-e69b1bfa", "auth_mode": "db_auth", "self_registration": False,
                            "project_creation_restriction": "adminonly"},
            "/projects": Paged(projects), "/quotas": quotas(*(p["project_id"] for p in projects)),
            "/schedules/all/paused": {"paused": False},
            **(routes or {}),
        }
        self.calls = []
        self.auth = self.verify = None
        self.cookies = requests.cookies.RequestsCookieJar()

    def get(self, url, params=None, timeout=None, allow_redirects=True, headers=None):
        assert timeout and allow_redirects is False
        path = urlsplit(url).path
        assert path.startswith(API)
        path = path[len(API):]
        self.calls.append((path, dict(params or {})))
        route = self.routes.get(path, Response(404, {"errors": [{"code": "NOT_FOUND", "message": "not found"}]}))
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
        self.client = sys.modules["harbor_client"]
        self.monkeypatch, self.out, self.name = monkeypatch, tmp_path, f"harbor_{short_name}.json"
        monkeypatch.setattr(self.client.time, "sleep", lambda s: None)
        for key, value in {"HARBOR_URL": "https://harbor.example.com", "HARBOR_USERNAME": "robot$paramify-evidence", "HARBOR_SECRET": SECRET,
                           "EVIDENCE_DIR": str(tmp_path), "FETCHER_STATUS_FILE": str(tmp_path / "status.json")}.items():
            monkeypatch.setenv(key, value)

    def run(self, server):
        self.monkeypatch.setattr(self.client.requests, "Session", lambda: server)
        code = self.module.run_fetcher(self.name, self.module.collect, self.module.logger)
        self.text = (self.out / self.name).read_text()
        assert SECRET not in self.text
        return code, json.loads(self.text)

    def status(self):
        return json.loads((self.out / "status.json").read_text())


def refused():
    return Response(403, {"errors": [{"code": "FORBIDDEN", "message": "forbidden"}]})


def unauthorized():
    return Response(401, {"errors": [{"code": "UNAUTHORIZED", "message": "unauthorized"}]})


def empty():
    """Harbor's answer for a schedule that was never set: 200 with no body."""
    return Response(200, content=b"")

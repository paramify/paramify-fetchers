"""A fake Kubernetes API and Trivy Operator 0.37 reports, for the trivy fetchers' tests. Names are made up."""

import importlib.util
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "fetchers" / "_lib"))
sys.path.insert(0, str(REPO_ROOT / "fetchers" / "trivy" / "_shared"))
import trivy_reports as trivy  # noqa: E402


def load(name):
    spec = importlib.util.spec_from_file_location(f"trivy_{name}_under_test",
                                                  REPO_ROOT / "fetchers" / "trivy" / name / "fetcher.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


NOW = datetime(2026, 12, 30, 12, 0, tzinfo=timezone.utc)
FRESH, OLD = "2026-12-30T10:00:00Z", "2026-12-20T12:00:00Z"
D1, D2 = "sha256:" + "1" * 64, "sha256:" + "2" * 64
HUB = "docker.io/library/app"


def owner(kind, name, uid):
    return [{"kind": kind, "name": name, "uid": uid, "controller": True}]


def pod(name, ref, containers, namespace="team-a", labels=None, phase="Running", init=(), ephemeral=()):
    """`containers`, `init` and `ephemeral` are (name, image, imageID)."""
    def states(items):
        return [{"name": n, "imageID": i, "state": {"running": {}} if i else {"terminated": {}}} for n, _, i in items]
    return {"metadata": {"name": name, "namespace": namespace, "uid": f"uid-{name}", "labels": labels or {},
                         "ownerReferences": ref},
            "spec": {"containers": [{"name": n, "image": i} for n, i, _ in containers],
                     "initContainers": [{"name": n, "image": i} for n, i, _ in init],
                     "ephemeralContainers": [{"name": n, "image": i} for n, i, _ in ephemeral]},
            "status": {"phase": phase, "containerStatuses": states(containers), "initContainerStatuses": states(init),
                       "ephemeralContainerStatuses": states(ephemeral)}}


def finding(cve="CVE-2026-0001", package="libexample", **extra):
    return {"vulnerabilityID": cve, "resource": package, "installedVersion": "1.0", "fixedVersion": "1.1",
            "severity": "HIGH", "score": 7.5, "title": "a flaw", "target": "", "primaryLink": "https://example.com/1",
            "packagePURL": "pkg:apk/example@1.0", **extra}


def vuln_report(uid, container, digest=D1, tag="1.0", updated=FRESH, findings=(), os=None):
    counts = {f"{s}Count": 0 for s in (*trivy.SEVERITIES, "none")}
    counts["highCount"] = len(findings)
    return {"metadata": {"name": f"r-{uid}-{container}", "ownerReferences": owner("X", "x", uid),
                         "labels": {"trivy-operator.container.name": container}},
            "report": {"artifact": {"repository": "library/app", "tag": tag, "digest": digest},
                       "registry": {"server": "index.docker.io"}, "os": os or {"family": "alpine", "name": "3.20"},
                       "scanner": {"version": "0.77.0"}, "updateTimestamp": updated, "summary": counts,
                       "vulnerabilities": list(findings)}}


def audit(uid, updated=FRESH, high=1):
    return {"metadata": {"name": f"a-{uid}", "ownerReferences": owner("X", "x", uid)},
            "report": {"updateTimestamp": updated, "scanner": {"version": "0.37.0"},
                       "summary": {"criticalCount": 0, "highCount": high, "mediumCount": 0, "lowCount": 2}}}


def web_pod(name="web-1", image_id=f"{HUB}@{D1}", **kw):
    return pod(name, owner("ReplicaSet", "web-abc", "rs1"), [("web", "app:1.0", image_id)],
               labels={"pod-template-hash": "abc"}, **kw)


def cronjob(name, uid, containers, namespace="team-a"):
    """`containers` are (name, image)."""
    return {"metadata": {"name": name, "namespace": namespace, "uid": uid}, "spec": {"jobTemplate": {"spec": {"template": {
        "spec": {"containers": [{"name": n, "image": i} for n, i in containers]}}}}}}


class ApiError(Exception):
    def __init__(self, status):
        super().__init__(f"HTTP {status}")
        self.status, self.reason = status, "refused"


class Api:
    """The three clients in one. `data` maps pods, jobs and report plurals to items, or to an HTTP status to fail with."""

    api_client = type("S", (), {"sanitize_for_serialization": staticmethod(lambda o: o)})

    def __init__(self, page=100, **data):
        self.data, self.page, self.calls = data, page, []

    def _list(self, what, _continue, _request_timeout):
        assert _request_timeout
        self.calls.append((what, _continue))
        items, start = self.data.get(what, []), int(_continue or 0)
        if isinstance(items, int):
            raise ApiError(items)
        end = start + self.page
        return {"items": items[start:end], "metadata": {"continue": str(end)} if end < len(items) else {}}

    def list_pod_for_all_namespaces(self, limit, _continue, _request_timeout):
        return self._list("pods", _continue, _request_timeout)

    def list_job_for_all_namespaces(self, limit, _continue, _request_timeout):
        return self._list("jobs", _continue, _request_timeout)

    def list_cron_job_for_all_namespaces(self, limit, _continue, _request_timeout):
        return self._list("cronjobs", _continue, _request_timeout)

    def list_cluster_custom_object(self, group, version, plural, limit, _continue, _request_timeout):
        assert (group, version) == ("aquasecurity.github.io", "v1alpha1")
        return self._list(plural, _continue, _request_timeout)


def reader(**data):
    api = Api(**data)
    return trivy.ClusterReader(api, api, api)

"""kubernetes_workload_images, over pods built in code. Registry hosts, names and IDs are placeholders."""

import importlib.util
import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "fetchers" / "_lib"))
spec = importlib.util.spec_from_file_location("kubernetes_workload_images_under_test",
                                              REPO_ROOT / "fetchers" / "kubernetes" / "workload_images" / "fetcher.py")
wi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wi)

EXCLUDED = {"kube-system", "kube-public", "kube-node-lease"}
DIGEST_A, DIGEST_B = "sha256:" + "a" * 64, "sha256:" + "b" * 64
MIRROR = "mirror.example.test"
APPROVED = ["*/hardened.example/*"]


def pod(name, namespace, containers, init=(), statuses=None, owner_kind="ReplicaSet", owner_name=None):
    """A pod as the API lists it. `containers` and `init` are (name, image); `statuses` maps a name to its imageID."""
    statuses = statuses or {}
    meta = {"name": name, "namespace": namespace, "uid": f"uid-{name}"}
    if owner_kind:
        meta["ownerReferences"] = [{"kind": owner_kind, "name": owner_name or f"{name}-rs", "controller": True}]
    status = {"containerStatuses": [{"name": n, "imageID": statuses[n]} for n, _ in containers if n in statuses],
              "initContainerStatuses": [{"name": n, "imageID": statuses[n]} for n, _ in init if n in statuses]}
    return {"metadata": meta, "spec": {"containers": [{"name": n, "image": i} for n, i in containers],
                                       "initContainers": [{"name": n, "image": i} for n, i in init]},
            "status": status}


def cluster():
    return [
        pod("app-1", "apps", [("app", f"{MIRROR}/hardened.example/app-fips:1.2")],
            init=[("setup", f"{MIRROR}/hardened.example/setup:1.0")],
            statuses={"app": f"docker-pullable://{MIRROR}/hardened.example/app-fips@{DIGEST_A}",
                      "setup": f"{MIRROR}/hardened.example/setup@{DIGEST_B}"}),
        pod("app-2", "apps", [("app", f"{MIRROR}/hardened.example/app-fips:1.2")],
            statuses={"app": f"docker-pullable://{MIRROR}/hardened.example/app-fips@{DIGEST_A}"}),
        pod("cache-0", "cache", [("cache", "memcached:1.6")], owner_kind="StatefulSet", owner_name="cache"),
        pod("proxy", "kube-system", [("proxy", "registry.example.test/kube-proxy:1.30")], owner_kind=None),
    ]


class _Serializer:
    @staticmethod
    def sanitize_for_serialization(obj):
        return obj


class ApiError(Exception):
    def __init__(self, status):
        super().__init__(f"HTTP {status}")
        self.status, self.reason = status, "Forbidden"


class _Core:
    api_client = _Serializer()

    def __init__(self, pods=None, page_size=None, status=None):
        self.pods, self.page_size, self.status, self.calls = pods if pods is not None else cluster(), page_size, status, []

    def list_pod_for_all_namespaces(self, limit=None, _continue=None, _request_timeout=None):
        self.calls.append((_continue, _request_timeout))
        if self.status:
            raise ApiError(self.status)
        if not self.page_size:
            return {"items": self.pods, "metadata": {}}
        start = int(_continue or 0)
        more = start + self.page_size < len(self.pods)
        return {"items": self.pods[start:start + self.page_size],
                "metadata": {"continue": str(start + self.page_size) if more else None}}


@pytest.mark.parametrize("ref, source, tag, digest", [
    ("nginx", "docker.io/library/nginx", None, None),
    ("nginx:1.25", "docker.io/library/nginx", "1.25", None),
    ("org/app:2", "docker.io/org/app", "2", None),
    ("localhost:5000/team/app:3", "localhost:5000/team/app", "3", None),
    ("registry.example.test:5000/a/b", "registry.example.test:5000/a/b", None, None),
    (f"ghcr.io/org/app:1.0@{DIGEST_A}", "ghcr.io/org/app", "1.0", DIGEST_A),
    (f"{MIRROR}/hardened.example/app:1.2", f"{MIRROR}/hardened.example/app", "1.2", None),
])
def test_image_references_parse_with_docker_defaults(ref, source, tag, digest):
    parsed = wi.parse_image(ref)
    assert (parsed["source"], parsed["tag"], parsed["digest"]) == (source, tag, digest)


def test_images_are_grouped_by_source_with_pulled_digests_and_approval(monkeypatch, tmp_path, assert_summary_documented):
    reader = wi.ClusterReader(_Core())
    evidence = wi.collect(reader, EXCLUDED, APPROVED)
    s = evidence["summary"]
    assert_summary_documented("kubernetes/workload_images", s)
    assert reader.api_failures == []
    assert (s["pods"], s["containers"], s["images"]) == (3, 4, 3)  # kube-system left out
    assert s["images_by_registry"] == {"docker.io": 1, MIRROR: 2}
    assert s["containers_without_digest"] == 1  # the cache container reports no image ID
    assert s["approved_image_sources_set"] is True
    assert s["containers_from_unapproved_source"] == 1
    assert s["unapproved_images"] == ["docker.io/library/memcached"]
    by = {i["source"]: i for i in evidence["results"]["images"]}
    app = by[f"{MIRROR}/hardened.example/app-fips"]
    assert app["container_count"] == 2 and app["digests"] == [DIGEST_A] and app["tags"] == ["1.2"]
    assert app["workloads"] == ["apps/ReplicaSet/app-1-rs", "apps/ReplicaSet/app-2-rs"]
    assert (app["approved"], app["approved_by"]) == (True, "*/hardened.example/*")
    cache = by["docker.io/library/memcached"]
    assert (cache["approved"], cache["approved_by"], cache["workloads"]) == (False, None, ["cache/StatefulSet/cache"])


def test_without_approved_sources_the_approval_fields_are_null():
    evidence = wi.collect(wi.ClusterReader(_Core()), EXCLUDED, None)
    s = evidence["summary"]
    assert s["approved_image_sources_set"] is False
    assert (s["containers_from_unapproved_source"], s["unapproved_images"]) == (None, None)
    assert s["images"] == 3 and all(i["approved"] is None for i in evidence["results"]["images"])


def test_an_empty_excluded_list_includes_every_namespace():
    s = wi.collect(wi.ClusterReader(_Core()), set(), APPROVED)["summary"]
    assert (s["pods"], s["unapproved_images"]) == (4, ["docker.io/library/memcached", "registry.example.test/kube-proxy"])


def test_pods_are_read_page_by_page_with_a_timeout():
    core = _Core(page_size=2)
    s = wi.collect(wi.ClusterReader(core), EXCLUDED, APPROVED)["summary"]
    assert s["pods"] == 3 and len(core.calls) == 2
    assert all(timeout == wi.TIMEOUT for _, timeout in core.calls)


def test_no_pods_in_scope_is_zero_not_unknown():
    s = wi.collect(wi.ClusterReader(_Core(pods=[])), EXCLUDED, APPROVED)["summary"]
    assert (s["pods"], s["containers"], s["containers_from_unapproved_source"], s["unapproved_images"]) == (0, 0, 0, [])


@pytest.mark.parametrize("status, code", [(403, "not_authorized"), (401, "auth_failed"), (500, "partial_failure")])
def test_a_refused_pod_list_leaves_every_count_null(status, code):
    reader = wi.ClusterReader(_Core(status=status))
    s = wi.collect(reader, EXCLUDED, APPROVED)["summary"]
    assert reader.codes == [code] and reader.api_failures[0]["operation"] == "pods"
    if status == 403:
        assert "list pods" in reader.api_failures[0]["message"]
    assert all(s[k] is None for k in s if k != "approved_image_sources_set")


def test_main_writes_evidence_and_fails_without_a_kubeconfig(monkeypatch, tmp_path):
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("KUBERNETES_APPROVED_IMAGE_SOURCES", " */hardened.example/* , ")

    def no_config(context):
        raise RuntimeError("no kubeconfig")

    monkeypatch.setattr(wi, "clients", no_config)
    monkeypatch.setattr(wi, "report_failure", lambda *a: None)
    assert wi.main() == 1
    ev = json.loads((tmp_path / wi.OUTPUT).read_text())
    assert ev["metadata"]["partial_failure"] is True and ev["metadata"]["api_failures"][0]["operation"] == "kubernetes config"
    assert ev["summary"]["approved_image_sources_set"] is True and ev["summary"]["pods"] is None


def test_main_writes_sorted_evidence_on_success(monkeypatch, tmp_path):
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.delenv("KUBERNETES_APPROVED_IMAGE_SOURCES", raising=False)
    monkeypatch.delenv("KUBERNETES_EXCLUDED_NAMESPACES", raising=False)
    monkeypatch.setattr(wi, "clients", lambda context: _Core())
    assert wi.main() == 0
    ev = json.loads((tmp_path / wi.OUTPUT).read_text())
    assert ev["metadata"]["partial_failure"] is False and ev["results"]["excluded_namespaces"] == sorted(EXCLUDED)
    assert ev["summary"]["pods"] == 3 and ev["summary"]["unapproved_images"] is None

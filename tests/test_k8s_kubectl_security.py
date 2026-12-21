"""k8s_kubectl_security: `podSecurity` holds each pod's own settings and what every container inherits from them.

The fetcher runs for real against a fake `aws` and `kubectl` on PATH. The fake `kubectl` answers the pod list from one
state file, in the shape the API returns: a field that nobody set is absent. The fake `aws update-kubeconfig` writes the
cluster name into the per-run kubeconfig, so each cluster can answer differently.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER = REPO_ROOT / "fetchers" / "k8s" / "kubectl_security" / "fetcher.sh"

pytestmark = [pytest.mark.shell_only, pytest.mark.skipif(not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq")]

FAKE_AWS = r"""#!/usr/bin/env python3
import json, os, sys
state = json.load(open(os.environ["FAKE_STATE"]))
args = sys.argv[1:]
op = " ".join(args[:2])
def opt(name):
    return args[args.index(name) + 1] if name in args else None
if op == "eks list-clusters":
    if state.get("list_denied"):
        sys.exit("An error occurred (AccessDeniedException) when calling the ListClusters operation")
    print(json.dumps(sorted(state["clusters"])))
elif op == "eks update-kubeconfig":
    name = opt("--name")
    if state["clusters"][name].get("unreachable"):
        sys.exit("An error occurred (AccessDeniedException) when calling the DescribeCluster operation")
    path = opt("--kubeconfig") or os.path.expanduser("~/.kube/config")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    open(path, "w").write("apiVersion: v1\n# cluster: " + name + "\n")
elif op == "sts get-caller-identity":
    print("arn:aws:sts::111122223333:assumed-role/example-reader/session")
else:
    sys.exit("unexpected aws call: " + " ".join(args))
"""

FAKE_KUBECTL = r"""#!/usr/bin/env python3
import json, os, sys
args = " ".join(sys.argv[1:])
name = ""
for line in open(os.environ.get("KUBECONFIG", "/dev/null")):
    if line.startswith("# cluster: "):
        name = line[len("# cluster: "):].strip()
cluster = json.load(open(os.environ["FAKE_STATE"]))["clusters"][name]
if "--raw /version" in args:
    print('{"gitVersion":"v1.31.0"}')
elif args.startswith("get pods") and args.endswith("-o json"):
    if cluster.get("pods_denied"):
        sys.exit('Error from server (Forbidden): pods is forbidden: User "example-reader" cannot list resource "pods"')
    if not cluster.get("pods_empty_reply"):
        print(json.dumps({"apiVersion": "v1", "kind": "List", "items": cluster.get("pods", [])}))
elif args.startswith("get "):
    print("apiVersion: v1\nitems: []")
"""


def _pod(name, spec, ns="example"):
    return {"metadata": {"namespace": ns, "name": name}, "spec": spec, "status": {"phase": "Running"}}


def _container(name, **security_context):
    c = {"name": name, "image": f"registry.example.com/{name}:1"}
    return {**c, "securityContext": security_context} if security_context else c


def _run(tmp_path, state, fetcher=FETCHER):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in (("aws", FAKE_AWS), ("kubectl", FAKE_KUBECTL)):
        (bin_dir / name).write_text(body)
        (bin_dir / name).chmod(0o755)
    (tmp_path / "state.json").write_text(json.dumps(state))
    home = tmp_path / "home"
    home.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith(("AWS_", "KUBE"))} | {
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "HOME": str(home),
        "FAKE_STATE": str(tmp_path / "state.json"),
        "EVIDENCE_DIR": str(tmp_path / "evidence"),
        "FETCHER_STATUS_FILE": str(tmp_path / "status.json"),
        "AWS_DEFAULT_REGION": "us-east-1",
    }
    # cwd is tmp_path so the fetcher's `[ -f .env ]` never sources the repo's.
    r = subprocess.run(["bash", str(fetcher)], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=180)
    return r, json.loads((tmp_path / "evidence" / "k8s_kubectl_security.json").read_text())


def _pods(tmp_path, *pods):
    _, evidence = _run(tmp_path, {"clusters": {"example-cluster": {"pods": list(pods)}}})
    [cluster] = evidence["podSecurity"]
    assert cluster["clusterName"] == "example-cluster"
    return cluster["pods"]


def _can_run_as_root(container):
    """The rule a validator applies: nothing requires a non-root user, and no non-zero user ID is set."""
    e = container["effective"]
    return e["runAsNonRoot"] is not True and not e["runAsUser"]


def test_the_container_value_wins_and_otherwise_the_pod_value_applies(tmp_path):
    runtime = {"type": "RuntimeDefault"}
    [pod] = _pods(tmp_path, _pod("web", {
        "securityContext": {"runAsNonRoot": True, "runAsUser": 1000, "runAsGroup": 2000, "fsGroup": 3000,
                            "supplementalGroups": [4000], "seccompProfile": runtime},
        "containers": [
            _container("inherits"),
            # false and 0 are values, so they must override the pod and not read as unset.
            _container("overrides", runAsNonRoot=False, runAsUser=0, seccompProfile={"type": "Unconfined"}),
        ],
    }))
    assert pod["securityContext"] == {"runAsNonRoot": True, "runAsUser": 1000, "runAsGroup": 2000, "fsGroup": 3000,
                                      "supplementalGroups": [4000], "seccompProfile": runtime}
    inherits, overrides = pod["containers"]
    assert inherits["effective"] == {"runAsNonRoot": True, "runAsUser": 1000, "seccompProfile": runtime}
    assert inherits["securityContext"]["runAsNonRoot"] is None  # the container itself sets nothing
    assert overrides["effective"] == {"runAsNonRoot": False, "runAsUser": 0, "seccompProfile": {"type": "Unconfined"}}
    assert [c["name"] for c in pod["containers"] if _can_run_as_root(c)] == ["overrides"]


def test_settings_nobody_made_are_null_not_false(tmp_path):
    [pod] = _pods(tmp_path, _pod("plain", {"containers": [_container("app")]}))
    assert {pod[k] for k in ("hostNetwork", "hostPID", "hostIPC", "automountServiceAccountToken")} == {None}
    assert set(pod["securityContext"].values()) == {None}
    [app] = pod["containers"]
    assert set(app["effective"].values()) == {None}
    assert app["securityContext"].pop("capabilities") == {"add": None, "drop": None}
    assert set(app["securityContext"].values()) == {None}
    assert _can_run_as_root(app)


def test_init_and_ephemeral_containers_are_listed_with_the_same_fields(tmp_path):
    [pod] = _pods(tmp_path, _pod("job", {
        "securityContext": {"runAsUser": 1000},
        "initContainers": [_container("setup", runAsUser=0, privileged=True)],
        "containers": [_container("app", allowPrivilegeEscalation=False, readOnlyRootFilesystem=True,
                                  capabilities={"drop": ["ALL"], "add": ["NET_BIND_SERVICE"]})],
        "ephemeralContainers": [_container("debug")],
    }))
    by = {c["name"]: c for c in pod["containers"]}
    assert {n: c["type"] for n, c in by.items()} == {"app": "container", "setup": "initContainer",
                                                     "debug": "ephemeralContainer"}
    assert by["setup"].keys() == by["app"].keys() == by["debug"].keys()
    assert by["setup"]["securityContext"]["privileged"] is True and by["debug"]["effective"]["runAsUser"] == 1000
    app = by["app"]["securityContext"]
    assert (app["allowPrivilegeEscalation"], app["readOnlyRootFilesystem"]) == (False, True)
    assert app["capabilities"] == {"add": ["NET_BIND_SERVICE"], "drop": ["ALL"]}
    assert [n for n, c in by.items() if _can_run_as_root(c)] == ["setup"]


def test_host_namespaces_and_the_token_setting_are_read_from_the_pod(tmp_path):
    [pod] = _pods(tmp_path, _pod("agent", {"hostNetwork": True, "hostPID": True, "hostIPC": True,
                                           "automountServiceAccountToken": False, "containers": [_container("app")]}))
    assert (pod["hostNetwork"], pod["hostPID"], pod["hostIPC"]) == (True, True, True)
    assert pod["automountServiceAccountToken"] is False


def test_environment_variable_values_are_never_written(tmp_path):
    app = {**_container("app"), "env": [{"name": "PASSWORD", "value": "example-literal"}], "args": ["--key=example-arg"]}
    _pods(tmp_path, _pod("web", {"containers": [app]}))
    text = (tmp_path / "evidence" / "k8s_kubectl_security.json").read_text()
    assert "example-literal" not in text and "example-arg" not in text


def test_a_large_cluster_is_read_whole(tmp_path):
    """Past the size one command-line argument can hold (128 KB on Linux, 1 MB in all on macOS)."""
    pods = _pods(tmp_path, *[_pod(f"web-{i}", {"containers": [_container("app")]}) for i in range(4000)])
    assert len(pods) == 4000 and pods[-1]["name"] == "web-3999"


def test_an_empty_cluster_differs_from_one_that_was_not_read(tmp_path):
    r, evidence = _run(tmp_path, {"clusters": {"a-empty": {}, "b-denied": {"pods_denied": True},
                                               "c-unreachable": {"unreachable": True}, "d-good": {
        "pods": [_pod("web", {"containers": [_container("app")]})]}}})
    pods = {c["clusterName"]: c["pods"] for c in evidence["podSecurity"]}
    assert (pods["a-empty"], pods["b-denied"], pods["c-unreachable"]) == ([], None, None)
    assert [p["name"] for p in pods["d-good"]] == ["web"]
    assert r.returncode == 1
    assert json.loads((tmp_path / "status.json").read_text())["error"]
    # The log says which cluster failed and why.
    assert any("ERROR" in ln and "b-denied" in ln and "kubectl get pods" in ln and "pods is forbidden" in ln
               for ln in r.stderr.splitlines()), r.stderr


def test_an_empty_reply_from_kubectl_is_a_failure_and_keeps_the_evidence(tmp_path):
    r, evidence = _run(tmp_path, {"clusters": {"example-cluster": {"pods_empty_reply": True}}})
    assert evidence["podSecurity"] == [{"clusterName": "example-cluster", "pods": None}]
    assert "summary" in evidence and r.returncode == 1


def test_unread_cluster_list_is_null(tmp_path):
    r, evidence = _run(tmp_path, {"clusters": {}, "list_denied": True})
    assert evidence["podSecurity"] is None and r.returncode == 1


def test_each_cluster_has_its_own_pods_and_the_old_fields_still_count_them(tmp_path):
    r, evidence = _run(tmp_path, {"clusters": {
        "c1": {"pods": [_pod("web", {"containers": [_container("app", runAsNonRoot=True)]})]},
        "c2": {"pods": [_pod("agent", {"hostNetwork": True, "containers": [_container("agent", privileged=True)]},
                             ns="ops")]}}})
    assert r.returncode == 0, r.stderr
    by = {c["clusterName"]: c["pods"] for c in evidence["podSecurity"]}
    assert [p["name"] for p in by["c1"]] == ["web"] and [p["name"] for p in by["c2"]] == ["agent"]
    assert by["c2"][0]["hostNetwork"] is True
    total = evidence["summary"]["least_privilege_summary"]
    assert total["total_containers"] == 2 and total["run_as_non_root"] == 1
    assert total["privileged_containers"] == ["c2/ops/agent/agent"]
    assert [c["clusterName"] for c in evidence["results"]] == ["c1", "c2"]

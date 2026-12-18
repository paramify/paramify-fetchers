"""k8s (EKS) fetchers: in-cluster AWS identity, per-run kubeconfig, and failure reasons.

Why this file exists: a customer running the k8s fetchers in EKS with IRSA read
"Failed to update kubeconfig for cluster X" and nothing else, and concluded the
fetchers needed static access keys. They did not. The runner already passed the
IRSA variables through, but every fetcher discarded the AWS CLI and kubectl
error text, so the real cause (an unmapped IAM role, an unwritable $HOME, a
private endpoint) was invisible. These tests pin what a failure report SAYS.

The fetchers run for real against a fake `aws` and `kubectl` on PATH.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest

from framework.config_loader import discover_fetchers, discover_platforms
from framework.contract import ManifestEntry
from framework.runner.executor import _build_env

REPO_ROOT = Path(__file__).resolve().parent.parent
K8S = REPO_ROOT / "fetchers" / "k8s"
FETCHERS = ["eks_pod_inventory", "kubectl_security", "eks_microservice_segmentation"]

CALLER_ARN = "arn:aws:sts::111122223333:assumed-role/paramify-fetchers/botocore-session-1"

# Each fake records every call (args + the KUBECONFIG it saw) to $FAKE_CALLS.
FAKE_AWS = r"""#!/bin/bash
printf 'aws %s | KUBECONFIG=%s\n' "$*" "${KUBECONFIG:-}" >> "$FAKE_CALLS"
# The real CLI v2 creates ~/.aws (its credential cache) on every call, and fails
# on a read-only root filesystem. Seen live on EKS, 2026-12-10.
mkdir -p "$HOME/.aws" 2>/dev/null || { echo "aws: [ERROR]: [Errno 30] Read-only file system: '$HOME/.aws'" >&2; exit 255; }
case "$1 $2" in
  "eks list-clusters")
    if [ -n "${FAKE_LIST_ERR:-}" ]; then echo "$FAKE_LIST_ERR" >&2; exit 254; fi
    clusters="${FAKE_CLUSTERS:-[\"c1\"]}"
    case "$*" in *"--output json"*) echo "$clusters" ;; *) echo "$clusters" | jq -r 'join("\t")' ;; esac ;;
  "eks update-kubeconfig")
    if [ -n "${FAKE_UPDATE_ERR:-}" ]; then echo "$FAKE_UPDATE_ERR" >&2; exit 254; fi
    path=""; prev=""
    for a in "$@"; do [ "$prev" = "--kubeconfig" ] && path="$a"; prev="$a"; done
    [ -n "$path" ] || path="$HOME/.kube/config"
    name=""; prev=""
    for a in "$@"; do [ "$prev" = "--name" ] && name="$a"; prev="$a"; done
    mkdir -p "$(dirname "$path")"; printf 'apiVersion: v1\n# cluster: %s\n' "$name" > "$path"
    echo "Added new context arn:aws:eks:us-east-1:111122223333:cluster/$name to $path" ;;
  "sts get-caller-identity") echo "__ARN__" ;;
  "ec2 describe-instances") echo "" ;;
  *) echo "unexpected aws call: $*" >&2; exit 2 ;;
esac
""".replace("__ARN__", CALLER_ARN)

FAKE_KUBECTL = r"""#!/bin/bash
printf 'kubectl %s | KUBECONFIG=%s\n' "$*" "${KUBECONFIG:-}" >> "$FAKE_CALLS"
if [ -n "${FAKE_KUBECTL_ERR:-}" ]; then echo "$FAKE_KUBECTL_ERR" >&2; exit 1; fi
# The cluster the fake update-kubeconfig wrote, so each cluster can answer differently.
cluster="$(sed -n 's/^# cluster: //p' "${KUBECONFIG:-/dev/null}" 2>/dev/null)"
pods_var="FAKE_PODS_${cluster}"
case "$*" in
  *"--raw /version"*) echo '{"gitVersion":"v1.31.0"}' ;;
  "get pods --all-namespaces -o json")
    if [ -n "${!pods_var:-}" ]; then printf '%s' "${!pods_var}"; else
    echo '{"items":[{"metadata":{"namespace":"app","name":"web-1"},"spec":{"nodeName":"n1","containers":[{"name":"web","image":"r/app:1"}]},"status":{"phase":"Running"}}]}'; fi ;;
  "get validatingwebhookconfigurations"*) printf 'apiVersion: v1\nitems: []\n' ;;
  *) echo "" ;;
esac
"""


@pytest.fixture
def fakes(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in (("aws", FAKE_AWS), ("kubectl", FAKE_KUBECTL)):
        exe = bin_dir / name
        exe.write_text(body)
        exe.chmod(0o755)
    return bin_dir


def run_fetcher(tmp_path, fakes, name, **extra_env):
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    out = tmp_path / "evidence"
    status = tmp_path / "status.json"
    calls = tmp_path / "calls.log"
    calls.touch()
    env = {
        "PATH": f"{fakes}:{os.environ['PATH']}",
        "HOME": str(home),
        "EVIDENCE_DIR": str(out),
        "FETCHER_STATUS_FILE": str(status),
        "FAKE_CALLS": str(calls),
        "AWS_REGION": "us-east-1",
        **extra_env,
    }
    r = subprocess.run(["bash", str(K8S / name / "fetcher.sh")], capture_output=True, text=True,
                       env=env, cwd=tmp_path, timeout=60)
    report = json.loads(status.read_text()) if status.exists() else None
    return r, report, calls.read_text().splitlines(), home, out


def _kubeconfig_paths(calls):
    return {line.rsplit("KUBECONFIG=", 1)[1] for line in calls if "KUBECONFIG=" in line}


# --------------------------------------------------------------------------- #
# Category: the in-cluster identity variables reach the fetcher
# --------------------------------------------------------------------------- #

IN_CLUSTER_ENV = {
    # IRSA (the EKS pod identity webhook sets these).
    "AWS_WEB_IDENTITY_TOKEN_FILE": "/var/run/secrets/eks.amazonaws.com/serviceaccount/token",
    "AWS_ROLE_ARN": "arn:aws:iam::111122223333:role/paramify-fetchers",
    "AWS_STS_REGIONAL_ENDPOINTS": "regional",
    "AWS_REGION": "us-east-1",
    # EKS Pod Identity (the agent's URI plus the token file it authenticates with).
    "AWS_CONTAINER_CREDENTIALS_FULL_URI": "http://169.254.170.23/v1/credentials",
    "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE": "/var/run/secrets/pods.eks.amazonaws.com/serviceaccount/eks-pod-identity-token",
}


@pytest.mark.parametrize("category", ["aws", "k8s"])
def test_in_cluster_identity_vars_pass_through(category):
    passthrough = set(discover_platforms(REPO_ROOT)[category].passthrough_env)
    assert set(IN_CLUSTER_ENV) <= passthrough


def test_k8s_category_passes_the_same_aws_identity_as_the_aws_category():
    """k8s fetchers reach EKS through the AWS credential chain, so a variable the
    aws category learns to pass must not be missing from k8s."""
    platforms = discover_platforms(REPO_ROOT)
    assert set(platforms["aws"].passthrough_env) <= set(platforms["k8s"].passthrough_env)


@pytest.mark.parametrize("name", FETCHERS)
def test_runner_hands_irsa_env_to_each_k8s_fetcher(tmp_path, monkeypatch, name):
    for var, value in IN_CLUSTER_ENV.items():
        monkeypatch.setenv(var, value)
    for var in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        monkeypatch.delenv(var, raising=False)
    fetcher = discover_fetchers(REPO_ROOT)[f"k8s_{name}"]
    spec = discover_platforms(REPO_ROOT)["k8s"]

    env = _build_env(fetcher, ManifestEntry(use=fetcher.name), None, tmp_path, platform_spec=spec)

    for var, value in IN_CLUSTER_ENV.items():
        assert env[var] == value


# --------------------------------------------------------------------------- #
# Kubeconfig: one per run, never the operator's ~/.kube/config
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("name", FETCHERS)
def test_success_uses_a_private_kubeconfig_and_removes_it(tmp_path, fakes, name):
    r, report, calls, home, out = run_fetcher(tmp_path, fakes, name)

    assert r.returncode == 0, r.stderr
    assert report is None
    assert (out / f"k8s_{name}.json").exists()

    update = [c for c in calls if c.startswith("aws eks update-kubeconfig")]
    assert update and "--kubeconfig " in update[0]
    kubectl_paths = _kubeconfig_paths(c for c in calls if c.startswith("kubectl"))
    assert len(kubectl_paths) == 1
    path = kubectl_paths.pop()
    assert path and not path.startswith(str(home)), "kubectl must not use the operator's kubeconfig"
    assert f"--kubeconfig {path}" in update[0]
    assert not Path(path).exists(), "the per-run kubeconfig must be removed on exit"
    assert not (home / ".kube").exists()


# --------------------------------------------------------------------------- #
# Failure reports carry the CLI's own error text and a classified code
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("name", FETCHERS)
def test_list_clusters_failure_reports_the_aws_error(tmp_path, fakes, name):
    err = 'Unable to locate credentials. You can configure credentials by running "aws configure".'
    r, report, *_ = run_fetcher(tmp_path, fakes, name, FAKE_LIST_ERR=err)

    assert r.returncode == 1
    assert "Unable to locate credentials" in report["error"]
    assert report["code"] == "auth_failed"


@pytest.mark.parametrize("name", FETCHERS)
def test_update_kubeconfig_failure_reports_the_aws_error(tmp_path, fakes, name):
    err = ("An error occurred (AccessDeniedException) when calling the DescribeCluster operation: "
           f"User: {CALLER_ARN} is not authorized to perform: eks:DescribeCluster")
    r, report, *_ = run_fetcher(tmp_path, fakes, name, FAKE_UPDATE_ERR=err)

    assert r.returncode == 1
    assert "c1" in report["error"]
    assert "eks:DescribeCluster" in report["error"]
    assert report["code"] == "not_authorized"


@pytest.mark.parametrize("name", FETCHERS)
def test_unmapped_identity_names_the_access_entry_fix(tmp_path, fakes, name):
    """kubectl's 401 is what an IAM role with no EKS access entry looks like.
    It is the most likely failure for a new IRSA deployment, so the report says
    which identity to map, not only that kubectl failed."""
    r, report, *_ = run_fetcher(tmp_path, fakes, name,
                                FAKE_KUBECTL_ERR="error: You must be logged in to the server (Unauthorized)")

    assert r.returncode == 1
    assert "c1" in report["error"]
    assert "Unauthorized" in report["error"]
    assert "access entry" in report["error"]
    assert CALLER_ARN in report["error"]
    assert report["code"] == "not_authorized"


@pytest.mark.parametrize("name", FETCHERS)
def test_rbac_forbidden_is_not_authorized(tmp_path, fakes, name):
    err = ('Error from server (Forbidden): pods is forbidden: User "paramify" cannot list resource "pods" '
           'in API group "" at the cluster scope')
    r, report, *_ = run_fetcher(tmp_path, fakes, name, FAKE_KUBECTL_ERR=err)

    assert r.returncode == 1
    assert "forbidden" in report["error"]
    assert "RBAC" in report["error"]
    assert report["code"] == "not_authorized"


@pytest.mark.parametrize("name", FETCHERS)
def test_unreachable_api_server_is_target_unreachable(tmp_path, fakes, name):
    err = 'Unable to connect to the server: dial tcp 10.0.12.7:443: i/o timeout'
    r, report, *_ = run_fetcher(tmp_path, fakes, name, FAKE_KUBECTL_ERR=err)

    assert r.returncode == 1
    assert "i/o timeout" in report["error"]
    assert report["code"] == "target_unreachable"


# --------------------------------------------------------------------------- #
# kubectl_security: the least-privilege summary is computed
# --------------------------------------------------------------------------- #

def _pods(*pods):
    """A `kubectl get pods -o json` body. Each pod: (namespace, name, pod_ctx, [(container, ctx), ...])."""
    items = []
    for ns, name, pod_ctx, containers in pods:
        spec = {"containers": [{"name": c, **({"securityContext": ctx} if ctx is not None else {})}
                               for c, ctx in containers]}
        if pod_ctx is not None:
            spec["securityContext"] = pod_ctx
        items.append({"metadata": {"namespace": ns, "name": name}, "spec": spec})
    return json.dumps({"items": items})


HARDENED = {"runAsNonRoot": True, "allowPrivilegeEscalation": False,
            "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}}
PRIVILEGED = {"privileged": True, "capabilities": {"add": ["NET_ADMIN"]}}


def _security(tmp_path, fakes, **env):
    r, report, *_, out = run_fetcher(tmp_path, fakes, "kubectl_security", **env)
    assert r.returncode == 0, r.stderr
    return json.loads((out / "k8s_kubectl_security.json").read_text())


def test_kubectl_security_summarizes_security_contexts(tmp_path, fakes):
    """The reducer was a jq compile error from the first commit (an `if ... else (`
    with no `end`), so every cluster failed with "Failed to process security
    contexts" and no run ever produced a summary."""
    pods = _pods(("app", "web-1", None, [("web", HARDENED)]),
                 ("kube-system", "cni-1", None, [("cni", PRIVILEGED)]),
                 ("app", "legacy-1", None, [("legacy", None)]))

    summary = _security(tmp_path, fakes, FAKE_PODS_c1=pods)["summary"]["least_privilege_summary"]

    assert summary["total_containers"] == 3
    assert summary["run_as_non_root"] == 1
    assert summary["allow_privilege_escalation_false"] == 1
    assert summary["read_only_root_filesystem"] == 1
    assert summary["drop_all_capabilities"] == 1
    assert summary["privileged_containers"] == ["c1/kube-system/cni-1/cni"]
    assert summary["excessive_capabilities_containers"] == ["c1/kube-system/cni-1/cni"]
    assert summary["missing_context_containers"] == ["c1/app/legacy-1/legacy"]


def test_kubectl_security_counts_every_container_of_a_pod(tmp_path, fakes):
    """The jsonpath parser read only the first container of each pod, so a
    privileged sidecar was left out of the evidence (review of PR #612)."""
    pods = _pods(("app", "web-1", None, [("app", HARDENED), ("sidecar", PRIVILEGED)]))

    summary = _security(tmp_path, fakes, FAKE_PODS_c1=pods)["summary"]["least_privilege_summary"]

    assert summary["total_containers"] == 2
    assert summary["privileged_containers"] == ["c1/app/web-1/sidecar"]
    assert summary["excessive_capabilities_containers"] == ["c1/app/web-1/sidecar"]


def test_kubectl_security_summary_covers_every_cluster(tmp_path, fakes):
    """The summary was replaced for each cluster, so with two clusters it
    described only the second one (review of PR #612)."""
    c1 = _pods(("app", "web-1", None, [("web", HARDENED), ("sidecar", PRIVILEGED)]))
    c2 = _pods(("ops", "agent-1", None, [("agent", PRIVILEGED)]),
               ("ops", "job-1", None, [("job", None)]))

    data = _security(tmp_path, fakes, FAKE_CLUSTERS='["c1","c2"]', FAKE_PODS_c1=c1, FAKE_PODS_c2=c2)

    total = data["summary"]["least_privilege_summary"]
    assert total["total_containers"] == 4
    assert total["run_as_non_root"] == 1
    assert total["privileged_containers"] == ["c1/app/web-1/sidecar", "c2/ops/agent-1/agent"]
    assert total["missing_context_containers"] == ["c2/ops/job-1/job"]
    per_cluster = {c["clusterName"]: c["leastPrivilegeSummary"] for c in data["results"]}
    assert per_cluster["c1"]["total_containers"] == 2
    assert per_cluster["c2"]["total_containers"] == 2
    assert per_cluster["c2"]["privileged_containers"] == ["ops/agent-1/agent"]
    assert "c1" in data["summary"]["formatted_summary"]
    assert "c2" in data["summary"]["formatted_summary"]
    assert "Total Containers: 4" in data["summary"]["formatted_summary"]


def test_kubectl_security_run_as_non_root_inherits_the_pod_setting(tmp_path, fakes):
    """runAsNonRoot set on the pod applies to each container that does not set
    it. A container's own value wins, false included."""
    pods = _pods(("app", "web-1", {"runAsNonRoot": True},
                  [("inherits", None), ("overrides", {"runAsNonRoot": False})]))

    summary = _security(tmp_path, fakes, FAKE_PODS_c1=pods)["summary"]["least_privilege_summary"]

    assert summary["total_containers"] == 2
    assert summary["run_as_non_root"] == 1


def test_kubectl_security_keeps_successful_clusters_when_one_fails(tmp_path, fakes):
    """A failed cluster makes the run a partial failure, but the clusters that
    worked are still in the evidence and the summary."""
    fakes.joinpath("kubectl").write_text(fakes.joinpath("kubectl").read_text().replace(
        'case "$*" in',
        'if [ "$cluster" = "bad" ] && [ "$1" = "get" ] && [ "$2" = "pods" ]; then\n'
        '  echo "Error from server (Forbidden): pods is forbidden" >&2; exit 1; fi\ncase "$*" in', 1))
    pods = _pods(("app", "web-1", None, [("web", HARDENED)]))

    r, report, *_, out = run_fetcher(tmp_path, fakes, "kubectl_security",
                                     FAKE_CLUSTERS='["good","bad"]', FAKE_PODS_good=pods)

    assert r.returncode == 1
    assert "bad" in report["error"] and "forbidden" in report["error"]
    data = json.loads((out / "k8s_kubectl_security.json").read_text())
    assert [c["clusterName"] for c in data["results"]] == ["good"]
    assert data["summary"]["least_privilege_summary"]["total_containers"] == 1


@pytest.mark.parametrize("name", ["kubectl_security", "eks_microservice_segmentation"])
def test_metadata_region_comes_from_aws_region(tmp_path, fakes, name):
    """aws/_shared/aws.sh sets REGION from AWS_DEFAULT_REGION only. The IRSA
    webhook sets AWS_REGION, so the region must be read after that source."""
    r, report, *_, out = run_fetcher(tmp_path, fakes, name)  # AWS_REGION=us-east-1 only

    assert r.returncode == 0, r.stderr
    assert json.loads((out / f"k8s_{name}.json").read_text())["metadata"]["region"] == "us-east-1"


@pytest.mark.parametrize("name", FETCHERS)
def test_failed_get_token_is_an_auth_failure_not_unreachable(tmp_path, fakes, name):
    """kubectl prints "Unable to connect to the server" when the aws exec plugin
    fails, but the endpoint is fine: the credentials are the problem."""
    err = ("Unable to connect to the server: getting credentials: exec: executable aws failed "
           "with exit code 255")
    r, report, *_ = run_fetcher(tmp_path, fakes, name, FAKE_KUBECTL_ERR=err)

    assert r.returncode == 1
    assert "getting credentials" in report["error"]
    assert "not reachable" not in report["error"]
    assert report["code"] == "auth_failed"


# --------------------------------------------------------------------------- #
# Read-only root filesystem: $HOME is not writable
# --------------------------------------------------------------------------- #

@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores directory permissions")
@pytest.mark.parametrize("name", FETCHERS)
def test_unwritable_home_still_collects(tmp_path, fakes, name):
    """A hardened pod (readOnlyRootFilesystem, emptyDir on /tmp) cannot write
    $HOME. The AWS CLI then fails on its first call, before it reaches AWS."""
    home = tmp_path / "home"
    home.mkdir()
    home.chmod(0o555)
    try:
        r, report, calls, _, out = run_fetcher(tmp_path, fakes, name)
    finally:
        home.chmod(0o755)

    assert r.returncode == 0, r.stderr
    assert report is None
    assert (out / f"k8s_{name}.json").exists()
    assert not (home / ".aws").exists()


def test_unwritable_home_keeps_the_aws_config_it_holds(tmp_path, fakes):
    """Moving HOME must not lose the profiles in ~/.aws/config."""
    home = tmp_path / "home"
    (home / ".aws").mkdir(parents=True)
    (home / ".aws" / "config").write_text("[profile audit]\nregion = us-east-1\n")
    probe = fakes / "aws-env-probe"
    real = (fakes / "aws").read_text()
    (fakes / "aws").write_text(real.replace(
        'case "$1 $2" in', 'echo "AWS_CONFIG_FILE=${AWS_CONFIG_FILE:-} HOME=$HOME" >> "%s"\ncase "$1 $2" in' % probe, 1))
    (home / ".aws").chmod(0o555)
    home.chmod(0o555)
    try:
        r, *_ = run_fetcher(tmp_path, fakes, "eks_pod_inventory")
    finally:
        home.chmod(0o755)
        (home / ".aws").chmod(0o755)

    if os.geteuid() == 0:
        pytest.skip("root ignores directory permissions")
    assert r.returncode == 0, r.stderr
    seen = probe.read_text().splitlines()[0]
    assert f"AWS_CONFIG_FILE={home}/.aws/config" in seen
    assert f"HOME={home} " not in seen + " "

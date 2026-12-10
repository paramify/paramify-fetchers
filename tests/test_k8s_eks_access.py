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
    case "$*" in *"--output json"*) echo '["c1"]' ;; *) echo 'c1' ;; esac ;;
  "eks update-kubeconfig")
    if [ -n "${FAKE_UPDATE_ERR:-}" ]; then echo "$FAKE_UPDATE_ERR" >&2; exit 254; fi
    path=""; prev=""
    for a in "$@"; do [ "$prev" = "--kubeconfig" ] && path="$a"; prev="$a"; done
    [ -n "$path" ] || path="$HOME/.kube/config"
    mkdir -p "$(dirname "$path")"; echo "apiVersion: v1" > "$path"
    echo "Added new context arn:aws:eks:us-east-1:111122223333:cluster/c1 to $path" ;;
  "sts get-caller-identity") echo "__ARN__" ;;
  "ec2 describe-instances") echo "" ;;
  *) echo "unexpected aws call: $*" >&2; exit 2 ;;
esac
""".replace("__ARN__", CALLER_ARN)

FAKE_KUBECTL = r"""#!/bin/bash
printf 'kubectl %s | KUBECONFIG=%s\n' "$*" "${KUBECONFIG:-}" >> "$FAKE_CALLS"
if [ -n "${FAKE_KUBECTL_ERR:-}" ]; then echo "$FAKE_KUBECTL_ERR" >&2; exit 1; fi
case "$*" in
  *"--raw /version"*) echo '{"gitVersion":"v1.31.0"}' ;;
  "get pods --all-namespaces -o json")
    echo '{"items":[{"metadata":{"namespace":"app","name":"web-1"},"spec":{"nodeName":"n1","containers":[{"image":"r/app:1"}]},"status":{"phase":"Running"}}]}' ;;
  "get validatingwebhookconfigurations"*) printf 'apiVersion: v1\nitems: []\n' ;;
  "get pods -A -o jsonpath="*) printf '%s' "${FAKE_SECCTX:-}" ;;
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

def test_kubectl_security_summarizes_security_contexts(tmp_path, fakes):
    """The reducer was a jq compile error from the first commit (an `if ... else (`
    with no `end`), so every cluster failed with "Failed to process security
    contexts" and no run ever produced a summary."""
    hardened = json.dumps({"runAsNonRoot": True, "allowPrivilegeEscalation": False,
                           "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]}})
    privileged = json.dumps({"privileged": True, "capabilities": {"add": ["NET_ADMIN"]}})
    secctx = (f"app web-1\n container: web\n securityContext: {hardened}\n\n"
              f"kube-system cni-1\n container: cni\n securityContext: {privileged}\n\n"
              "app legacy-1\n container: legacy\n securityContext: \n\n")

    r, report, *_, out = run_fetcher(tmp_path, fakes, "kubectl_security", FAKE_SECCTX=secctx)

    assert r.returncode == 0, r.stderr
    summary = json.loads((out / "k8s_kubectl_security.json").read_text())["summary"]["least_privilege_summary"]
    assert summary["total_containers"] == 3
    assert summary["run_as_non_root"] == 1
    assert summary["drop_all_capabilities"] == 1
    assert len(summary["privileged_containers"]) == 1
    assert len(summary["excessive_capabilities_containers"]) == 1
    assert len(summary["missing_context_containers"]) == 1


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

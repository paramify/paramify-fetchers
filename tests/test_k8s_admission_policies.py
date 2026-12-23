"""k8s_admission_policies records the admission policies of each EKS cluster.

The fetcher runs for real against a fake `aws` and a fake `kubectl` on PATH. The
fake kubectl answers `kubectl get --raw <path>` from a per-cluster route table,
so a test sets out exactly which API groups a cluster serves. The tests hold the
fetcher to three distinctions: an engine that is not installed is a fact
(installed false, empty lists), a list that could not be read is null and fails
the run, and every page of a list is read.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
FETCHER = REPO_ROOT / "fetchers" / "k8s" / "admission_policies" / "fetcher.sh"

pytestmark = pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq"
)

CALLER_ARN = "arn:aws:sts::111111111111:assumed-role/example-reader/session"
NOT_FOUND = "Error from server (NotFound): the server could not find the requested resource"

FAKE_AWS = f"""#!{sys.executable}
import json, os, sys
args = sys.argv[1:]
with open(os.environ["FAKE_CALLS"], "a") as f:
    f.write("aws " + " ".join(args) + " | KUBECONFIG=" + os.environ.get("KUBECONFIG", "") + "\\n")
def opt(name):
    return args[args.index(name) + 1] if name in args else None
cmd = " ".join(args[:2])
if cmd == "eks list-clusters":
    if os.environ.get("FAKE_LIST_ERR"):
        sys.stderr.write(os.environ["FAKE_LIST_ERR"] + "\\n"); sys.exit(254)
    print(os.environ.get("FAKE_CLUSTERS", '["c1"]'))
elif cmd == "eks update-kubeconfig":
    path = opt("--kubeconfig")
    with open(path, "w") as f:
        f.write("apiVersion: v1\\n# cluster: " + opt("--name") + "\\n")
elif cmd == "sts get-caller-identity":
    print("{CALLER_ARN}")
else:
    sys.stderr.write("unexpected aws call: " + " ".join(args) + "\\n"); sys.exit(2)
"""

# Routes: {cluster: {path: body}}. A body {"__error__": text} fails the call; a
# body {"__pages__": [[items], ...]} is a paged list whose continue token holds
# "/", "+" and "=", so the fetcher must URL-encode it. A path with no route is a
# 404, which is what the API server answers for a group it does not serve.
FAKE_KUBECTL = f"""#!{sys.executable}
import json, os, sys
from urllib.parse import parse_qs
args = sys.argv[1:]
with open(os.environ["FAKE_CALLS"], "a") as f:
    f.write("kubectl " + " ".join(args) + " | KUBECONFIG=" + os.environ.get("KUBECONFIG", "") + "\\n")
cluster = ""
for line in open(os.environ.get("KUBECONFIG") or os.devnull):
    if line.startswith("# cluster: "):
        cluster = line.split(": ", 1)[1].strip()
raw = args[args.index("--raw") + 1]
path, _, query = raw.partition("?")
if path == "/version" and "/version" not in json.load(open(os.environ["FAKE_K8S"])).get(cluster, {{}}):
    print('{{"gitVersion":"v1.31.0"}}'); sys.exit(0)
body = json.load(open(os.environ["FAKE_K8S"])).get(cluster, {{}}).get(path)
if body is None:
    sys.stderr.write("{NOT_FOUND}\\n"); sys.exit(1)
if isinstance(body, dict) and "__error__" in body:
    sys.stderr.write(body["__error__"] + "\\n"); sys.exit(1)
if isinstance(body, dict) and "__pages__" in body:
    q = parse_qs(query)
    assert q.get("limit") == ["500"], query
    token = q.get("continue", ["tok/0+="])[0]
    i = int(token.split("/")[1].split("+")[0])
    pages = body["__pages__"]
    meta = {{"continue": "tok/%d+=" % (i + 1)}} if i + 1 < len(pages) else {{}}
    body = {{"kind": "List", "metadata": meta, "items": pages[i]}}
print(json.dumps(body))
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


class Run:
    def __init__(self, proc, evidence, status, calls):
        self.proc = proc
        self.evidence = evidence
        self.status = status
        self.calls = calls

    @property
    def summary(self):
        return self.evidence["summary"]

    @property
    def metadata(self):
        return self.evidence["metadata"]

    def cluster(self, name="c1"):
        return next(c for c in self.evidence["results"] if c["cluster"] == name)


def run_fetcher(tmp_path, fakes, routes, **extra_env):
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    out = tmp_path / "evidence"
    status = tmp_path / "status.json"
    calls = tmp_path / "calls.log"
    calls.write_text("")
    k8s = tmp_path / "k8s.json"
    k8s.write_text(json.dumps(routes))
    env = {
        "PATH": f"{fakes}:{os.environ['PATH']}",
        "HOME": str(home),
        "EVIDENCE_DIR": str(out),
        "FETCHER_STATUS_FILE": str(status),
        "FAKE_CALLS": str(calls),
        "FAKE_K8S": str(k8s),
        "AWS_REGION": "us-east-1",
        **extra_env,
    }
    proc = subprocess.run(["bash", str(FETCHER)], capture_output=True, text=True, env=env, cwd=tmp_path,
                          timeout=120)
    evidence_file = out / "k8s_admission_policies.json"
    evidence = json.loads(evidence_file.read_text()) if evidence_file.exists() else None
    report = json.loads(status.read_text()) if status.exists() else None
    return Run(proc, evidence, report, calls.read_text().splitlines())


# --------------------------------------------------------------------------- #
# A fake API server
# --------------------------------------------------------------------------- #

def group(name, versions):
    return {"kind": "APIGroup", "name": name,
            "versions": [{"groupVersion": f"{name}/{v}", "version": v} for v in versions],
            "preferredVersion": {"groupVersion": f"{name}/{versions[0]}", "version": versions[0]}}


def resources(gv, names, kinds=None):
    kinds = kinds or {}
    return {"kind": "APIResourceList", "groupVersion": gv,
            "resources": [{"name": n, "kind": kinds.get(n, n.title()), "verbs": ["get", "list"]} for n in names]}


def items(*objs):
    return {"kind": "List", "metadata": {}, "items": list(objs)}


def namespace(name, **labels):
    return {"metadata": {"name": name, "labels": {f"pod-security.kubernetes.io/{k.replace('_', '-')}": v
                                                  for k, v in labels.items()}}}


KCEL = "policies.kyverno.io"


def cluster_api(*, vap=None, vap_version="v1", kyverno=None, exceptions=True, gatekeeper=None,
                namespaces=None, kyverno_cel=None):
    """vap: (policies, bindings); kyverno: (clusterpolicies, policies, exceptions);
    gatekeeper: (templates, {plural: (kind, constraints)}); kyverno_cel: {plural: list body} served
    in policies.kyverno.io/v1 (a plural that is not a key is not served)."""
    ar = "admissionregistration.k8s.io"
    vap_res = ["validatingadmissionpolicies", "validatingadmissionpolicies/status", "validatingadmissionpolicybindings"]
    webhooks = ["validatingwebhookconfigurations", "mutatingwebhookconfigurations"]
    versions = ["v1", "v1beta1"] if vap_version == "v1beta1" else ["v1"]
    r = {f"/apis/{ar}": group(ar, versions),
         f"/apis/{ar}/v1": resources(f"{ar}/v1", webhooks + (vap_res if vap is not None and vap_version == "v1" else []))}
    if vap_version == "v1beta1":
        r[f"/apis/{ar}/v1beta1"] = resources(f"{ar}/v1beta1", vap_res if vap is not None else [])
    if vap is not None:
        r[f"/apis/{ar}/{vap_version}/validatingadmissionpolicies"] = vap[0]
        r[f"/apis/{ar}/{vap_version}/validatingadmissionpolicybindings"] = vap[1]
    if kyverno is not None:
        r["/apis/kyverno.io"] = group("kyverno.io", ["v1", "v2"])
        r["/apis/kyverno.io/v1"] = resources("kyverno.io/v1", ["clusterpolicies", "clusterpolicies/status",
                                                               "policies", "policies/status"])
        r["/apis/kyverno.io/v2"] = resources("kyverno.io/v2", ["cleanuppolicies"]
                                             + (["policyexceptions"] if exceptions else []))
        r["/apis/kyverno.io/v1/clusterpolicies"] = kyverno[0]
        r["/apis/kyverno.io/v1/policies"] = kyverno[1]
        if exceptions:
            r["/apis/kyverno.io/v2/policyexceptions"] = kyverno[2]
    if gatekeeper is not None:
        templates, kinds = gatekeeper
        r["/apis/templates.gatekeeper.sh"] = group("templates.gatekeeper.sh", ["v1", "v1beta1"])
        r["/apis/templates.gatekeeper.sh/v1"] = resources("templates.gatekeeper.sh/v1", ["constrainttemplates"])
        r["/apis/templates.gatekeeper.sh/v1/constrainttemplates"] = templates
        if kinds:
            r["/apis/constraints.gatekeeper.sh"] = group("constraints.gatekeeper.sh", ["v1beta1", "v1alpha1"])
            r["/apis/constraints.gatekeeper.sh/v1beta1"] = resources(
                "constraints.gatekeeper.sh/v1beta1",
                [n for p in kinds for n in (p, p + "/status")],
                {p: k for p, (k, _) in kinds.items()})
            for plural, (_kind, body) in kinds.items():
                r[f"/apis/constraints.gatekeeper.sh/v1beta1/{plural}"] = body
    if kyverno_cel is not None:
        r[f"/apis/{KCEL}"] = group(KCEL, ["v1"])
        r[f"/apis/{KCEL}/v1"] = resources(f"{KCEL}/v1", ["mutatingpolicies"] + list(kyverno_cel))
        for plural, body in kyverno_cel.items():
            r[f"/apis/{KCEL}/v1/{plural}"] = body
    r["/api/v1/namespaces"] = namespaces if namespaces is not None else items(namespace("default"))
    return r


# --------------------------------------------------------------------------- #
# Fixtures that look like real policies
# --------------------------------------------------------------------------- #

VAP_POLICY = {
    "metadata": {"name": "example-allowed-registries"},
    "spec": {
        "failurePolicy": "Fail",
        "matchConstraints": {"resourceRules": [{"apiGroups": [""], "apiVersions": ["v1"],
                                                "operations": ["CREATE", "UPDATE"], "resources": ["pods"]}]},
        "variables": [{"name": "allowed", "expression": "['mirror.example.com/', 'ghcr.io/example/']"}],
        "validations": [
            {"expression": "object.spec.containers.all(c, c.image.startsWith('registry.example.com/') "
                           "|| variables.allowed.exists(r, c.image.startsWith(r)))",
             "message": "images must come from an approved registry"},
            {"expression": "object.spec.containers.all(c, !c.image.startsWith('docker.io/'))",
             "message": "no Docker Hub"},
        ],
    },
}
VAP_PLAIN = {
    "metadata": {"name": "example-replicas"},
    "spec": {"failurePolicy": "Ignore",
             "paramKind": {"apiVersion": "v1", "kind": "ConfigMap"},
             "validations": [{"expression": "object.spec.replicas <= params.data.maxReplicas",
                              "messageExpression": "'too many replicas'", "reason": "Invalid"}]},
}
VAP_BINDING = {
    "metadata": {"name": "example-allowed-registries-binding"},
    "spec": {"policyName": "example-allowed-registries", "validationActions": ["Deny", "Audit"],
             "matchResources": {"namespaceSelector": {"matchLabels": {"env": "prod"}}},
             "paramRef": {"name": "example-params", "namespace": "default", "parameterNotFoundAction": "Deny"}},
}

KYVERNO_RESTRICT = {
    "metadata": {"name": "restrict-image-registries"},
    "spec": {
        "validationFailureAction": "Enforce",
        "background": False,
        "rules": [
            {"name": "validate-registries",
             "match": {"any": [{"resources": {"kinds": ["Pod"]}}]},
             "validate": {"message": "Unknown image registry.",
                          "pattern": {"spec": {
                              "=(initContainers)": [{"image": "registry.example.com/* | ghcr.io/example/*"}],
                              "containers": [{"image": "registry.example.com/* | ghcr.io/example/* | !*:latest"}]}}}},
            {"name": "deny-other-registries",
             "match": {"any": [{"resources": {"kinds": ["Pod"]}}]},
             "validate": {"failureAction": "Audit",
                          "deny": {"conditions": {"all": [
                              {"key": "{{ images.containers.*.registry }}", "operator": "AnyNotIn",
                               "value": ["registry.example.com", "quay.io"]},
                              {"key": "{{ images.containers.*.registry }}", "operator": "AnyIn",
                               "value": ["docker.io"]}]}}}},
            {"name": "require-tag",
             "match": {"any": [{"resources": {"kinds": ["Pod"]}}]},
             "validate": {"pattern": {"spec": {"containers": [{"image": "*:*"}]}}}},
            {"name": "verify-signature",
             "match": {"any": [{"resources": {"kinds": ["Pod"]}}]},
             "verifyImages": [{"imageReferences": ["registry.example.com/*"], "failureAction": "Enforce",
                               "attestors": [{"entries": [{"keyless": {"subject": "https://example.com/*"}}]}]}]},
            {"name": "add-label", "match": {"any": [{"resources": {"kinds": ["Pod"]}}]},
             "mutate": {"patchStrategicMerge": {"metadata": {"labels": {"team": "example"}}}}},
        ],
    },
}
KYVERNO_NS_POLICY = {
    "metadata": {"name": "require-labels", "namespace": "example-app"},
    "spec": {"rules": [{"name": "check-team", "match": {"any": [{"resources": {"kinds": ["Pod"]}}]},
                        "validate": {"pattern": {"metadata": {"labels": {"team": "?*"}}}}}]},
}
KYVERNO_EXCEPTION = {
    "metadata": {"name": "example-exception", "namespace": "kyverno"},
    "spec": {"exceptions": [{"policyName": "restrict-image-registries", "ruleNames": ["validate-registries"]}],
             "match": {"any": [{"resources": {"kinds": ["Pod"], "namespaces": ["example-tools"]}}]}},
}

GK_TEMPLATES = items(
    {"metadata": {"name": "k8sallowedrepos"},
     "spec": {"crd": {"spec": {"names": {"kind": "K8sAllowedRepos"}}}, "targets": [{"target": "admission.k8s.gatekeeper.sh", "rego": "package k8sallowedrepos"}]},
     "status": {"created": True}},
    {"metadata": {"name": "k8sdisallowedrepos"},
     "spec": {"crd": {"spec": {"names": {"kind": "K8sDisallowedRepos"}}}, "targets": [{"target": "admission.k8s.gatekeeper.sh"}]},
     "status": {"created": True}},
)
GK_ALLOWED = {"metadata": {"name": "prod-repos"}, "kind": "K8sAllowedRepos",
              "spec": {"enforcementAction": "deny",
                       "match": {"kinds": [{"apiGroups": [""], "kinds": ["Pod"]}], "namespaces": ["prod"]},
                       "parameters": {"repos": ["registry.example.com/", "public.ecr.aws/example/"]}},
              "status": {"totalViolations": 3, "auditTimestamp": "2026-12-01T00:00:00Z"}}
GK_DISALLOWED = {"metadata": {"name": "no-docker-hub"}, "kind": "K8sDisallowedRepos",
                 "spec": {"enforcementAction": "dryrun", "parameters": {"repos": ["docker.io/"]}},
                 "status": {"totalViolations": 1}}

FULL_NAMESPACES = items(
    namespace("default"),
    namespace("example-app", enforce="restricted", enforce_version="v1.31", warn="restricted"),
    namespace("example-tools", enforce="baseline", audit="restricted", audit_version="latest"),
    namespace("kube-system", enforce="privileged"),
)


def full_cluster():
    return cluster_api(
        vap=(items(VAP_POLICY, VAP_PLAIN), items(VAP_BINDING)),
        kyverno=(items(KYVERNO_RESTRICT), items(KYVERNO_NS_POLICY), items(KYVERNO_EXCEPTION)),
        gatekeeper=(GK_TEMPLATES, {"k8sallowedrepos": ("K8sAllowedRepos", items(GK_ALLOWED)),
                                   "k8sdisallowedrepos": ("K8sDisallowedRepos", items(GK_DISALLOWED))}),
        namespaces=FULL_NAMESPACES,
    )


# --------------------------------------------------------------------------- #
# Normal case
# --------------------------------------------------------------------------- #

def test_records_every_engine_and_namespace(tmp_path, fakes):
    run = run_fetcher(tmp_path, fakes, {"c1": full_cluster()})

    assert run.proc.returncode == 0, run.proc.stderr
    assert run.status is None
    assert run.metadata["partial_failure"] is False and run.metadata["api_failures"] == []
    c = run.cluster()

    vap = c["validating_admission_policy"]
    assert vap["installed"] is True
    assert vap["api_version"] == "admissionregistration.k8s.io/v1"
    assert vap["policy_count"] == 2 and vap["binding_count"] == 1
    pol = next(p for p in vap["policies"] if p["name"] == "example-allowed-registries")
    assert pol["failure_policy"] == "Fail"
    assert pol["match_constraints"]["resourceRules"][0]["resources"] == ["pods"]
    assert pol["validations"][0]["message"] == "images must come from an approved registry"
    assert "startsWith('registry.example.com/')" in pol["validations"][0]["expression"]
    plain = next(p for p in vap["policies"] if p["name"] == "example-replicas")
    assert plain["param_kind"] == {"apiVersion": "v1", "kind": "ConfigMap"}
    assert plain["validations"][0]["message_expression"] == "'too many replicas'"
    assert plain["allowed_registries"] == []
    (binding,) = vap["bindings"]
    assert binding == {"name": "example-allowed-registries-binding", "policy_name": "example-allowed-registries",
                       "validation_actions": ["Deny", "Audit"],
                       "match_resources": {"namespaceSelector": {"matchLabels": {"env": "prod"}}},
                       "param_ref": {"name": "example-params", "namespace": "default",
                                     "parameterNotFoundAction": "Deny"}}

    kyv = c["kyverno"]
    assert kyv["installed"] is True and kyv["api_version"] == "kyverno.io/v1"
    assert kyv["policy_exceptions_served"] is True
    assert (kyv["cluster_policy_count"], kyv["policy_count"], kyv["policy_exception_count"]) == (1, 1, 1)
    (cp,) = kyv["cluster_policies"]
    assert cp["kind"] == "ClusterPolicy" and cp["namespace"] is None
    assert cp["validation_failure_action"] == "Enforce"
    assert cp["background"] is False, "false must stay false, not become null"
    assert [(r["name"], r["type"]) for r in cp["rules"]] == [
        ("validate-registries", "validate"), ("deny-other-registries", "validate"), ("require-tag", "validate"),
        ("verify-signature", "verifyImages"), ("add-label", "mutate")]
    rules = {r["name"]: r for r in cp["rules"]}
    assert rules["deny-other-registries"]["failure_action"] == "Audit"
    assert rules["verify-signature"]["failure_action"] == "Enforce"
    assert rules["verify-signature"]["image_references"] == ["registry.example.com/*"]
    assert rules["verify-signature"]["raw"]["verifyImages"][0]["attestors"]
    assert rules["validate-registries"]["image_patterns"] == [
        "registry.example.com/* | ghcr.io/example/*", "registry.example.com/* | ghcr.io/example/* | !*:latest"]
    (ns_pol,) = kyv["policies"]
    assert ns_pol["namespace"] == "example-app" and ns_pol["kind"] == "Policy"
    assert ns_pol["background"] is None
    (exc,) = kyv["policy_exceptions"]
    assert exc["exceptions"] == [{"policyName": "restrict-image-registries", "ruleNames": ["validate-registries"]}]
    assert exc["match"]["any"][0]["resources"]["namespaces"] == ["example-tools"]

    gk = c["gatekeeper"]
    assert gk["installed"] is True and gk["api_version"] == "templates.gatekeeper.sh/v1"
    assert [(t["name"], t["kind"], t["created"]) for t in gk["constraint_templates"]] == [
        ("k8sallowedrepos", "K8sAllowedRepos", True), ("k8sdisallowedrepos", "K8sDisallowedRepos", True)]
    cons = {x["name"]: x for x in gk["constraints"]}
    assert cons["prod-repos"]["kind"] == "K8sAllowedRepos"
    assert cons["prod-repos"]["enforcement_action"] == "deny"
    assert cons["prod-repos"]["parameters"] == {"repos": ["registry.example.com/", "public.ecr.aws/example/"]}
    assert cons["prod-repos"]["match"]["namespaces"] == ["prod"]
    assert cons["prod-repos"]["total_violations"] == 3
    assert cons["no-docker-hub"]["enforcement_action"] == "dryrun"
    assert gk["total_violations"] == 4

    psa = {n["name"]: n for n in c["pod_security_admission"]["namespaces"]}
    assert psa["default"] == {"name": "default", "enforce": None, "enforce_version": None, "audit": None,
                              "audit_version": None, "warn": None, "warn_version": None}
    assert psa["example-app"]["enforce"] == "restricted" and psa["example-app"]["enforce_version"] == "v1.31"
    assert psa["example-app"]["warn"] == "restricted" and psa["example-app"]["warn_version"] is None
    assert psa["example-tools"]["audit_version"] == "latest"

    s = run.summary
    assert s["clusters"] == 1 and s["clusters_unreadable"] == []
    assert (s["vap_clusters"], s["kyverno_clusters"], s["gatekeeper_clusters"]) == (1, 1, 1)
    assert s["validating_admission_policies"] == 2 and s["validating_admission_policy_bindings"] == 1
    assert (s["kyverno_cluster_policies"], s["kyverno_policies"], s["kyverno_policy_exceptions"]) == (1, 1, 1)
    assert (s["gatekeeper_constraint_templates"], s["gatekeeper_constraints"]) == (2, 2)
    assert s["gatekeeper_total_violations"] == 4
    assert s["policies_with_allowed_registries"] == 3
    assert s["namespaces"] == 4
    assert s["namespaces_by_enforce_level"] == {"privileged": 1, "baseline": 1, "restricted": 1, "unset": 1}


def test_allowed_registries_are_extracted_best_effort(tmp_path, fakes):
    run = run_fetcher(tmp_path, fakes, {"c1": full_cluster()})
    assert run.proc.returncode == 0, run.proc.stderr
    c = run.cluster()

    vap = next(p for p in c["validating_admission_policy"]["policies"] if p["name"] == "example-allowed-registries")
    # startsWith literals and the list in the variable the image expression uses; the negated docker.io is not allowed.
    assert vap["allowed_registries"] == ["ghcr.io/example/", "mirror.example.com/", "registry.example.com/"]

    (cp,) = c["kyverno"]["cluster_policies"]
    rules = {r["name"]: r for r in cp["rules"]}
    # Pattern alternatives are split; "!*:latest" is a negation and "*:*" names no registry.
    assert rules["validate-registries"]["allowed_registries"] == ["ghcr.io/example/*", "registry.example.com/*"]
    # AnyNotIn lists what is allowed; the AnyIn list is what is denied.
    assert rules["deny-other-registries"]["allowed_registries"] == ["quay.io", "registry.example.com"]
    assert rules["require-tag"]["allowed_registries"] == []
    # A signature check does not restrict registries.
    assert rules["verify-signature"]["allowed_registries"] == []
    assert cp["allowed_registries"] == ["ghcr.io/example/*", "quay.io", "registry.example.com",
                                        "registry.example.com/*"]
    assert c["kyverno"]["policies"][0]["allowed_registries"] == []

    cons = {x["name"]: x for x in c["gatekeeper"]["constraints"]}
    assert cons["prod-repos"]["allowed_registries"] == ["public.ecr.aws/example/", "registry.example.com/"]
    assert cons["no-docker-hub"]["allowed_registries"] == [], "a disallowed-repos constraint allows nothing"


def test_uses_a_private_kubeconfig_and_removes_it(tmp_path, fakes):
    run = run_fetcher(tmp_path, fakes, {"c1": full_cluster()})
    assert run.proc.returncode == 0, run.proc.stderr
    paths = {line.rsplit("KUBECONFIG=", 1)[1] for line in run.calls if line.startswith("kubectl")}
    assert len(paths) == 1
    path = paths.pop()
    assert path and not path.startswith(str(tmp_path / "home"))
    assert not Path(path).exists()
    assert all("--raw" in line for line in run.calls if line.startswith("kubectl"))


def test_summary_fields_match_the_instructions(tmp_path, fakes, assert_summary_documented):
    run = run_fetcher(tmp_path, fakes, {"c1": full_cluster()})
    assert run.proc.returncode == 0, run.proc.stderr
    assert_summary_documented("k8s/admission_policies", run.summary)


# --------------------------------------------------------------------------- #
# None found: an engine that is not installed is a fact, not a failure
# --------------------------------------------------------------------------- #

def test_no_engine_installed_is_installed_false_not_a_failure(tmp_path, fakes):
    run = run_fetcher(tmp_path, fakes, {"c1": cluster_api()})

    assert run.proc.returncode == 0, run.proc.stderr
    assert run.status is None
    assert run.metadata["partial_failure"] is False
    c = run.cluster()
    assert c["validating_admission_policy"] == {
        "installed": False, "api_version": None, "policies": [], "bindings": [], "policy_count": 0,
        "binding_count": 0, "policies_with_allowed_registries": 0}
    assert c["kyverno"]["installed"] is False and c["kyverno"]["cluster_policies"] == []
    assert c["kyverno"]["policy_exceptions_served"] is False
    assert c["gatekeeper"]["installed"] is False and c["gatekeeper"]["constraints"] == []
    s = run.summary
    assert (s["vap_clusters"], s["kyverno_clusters"], s["gatekeeper_clusters"]) == (0, 0, 0)
    assert s["validating_admission_policies"] == 0 and s["kyverno_cluster_policies"] == 0
    assert s["gatekeeper_constraints"] == 0 and s["policies_with_allowed_registries"] == 0
    assert s["namespaces_by_enforce_level"] == {"privileged": 0, "baseline": 0, "restricted": 0, "unset": 1}


def test_installed_engines_with_no_policies_are_empty(tmp_path, fakes):
    run = run_fetcher(tmp_path, fakes, {"c1": cluster_api(
        vap=(items(), items()), kyverno=(items(), items(), items()), gatekeeper=(items(), {}))})

    assert run.proc.returncode == 0, run.proc.stderr
    c = run.cluster()
    assert c["validating_admission_policy"]["installed"] is True
    assert c["validating_admission_policy"]["policies"] == [] and c["validating_admission_policy"]["policy_count"] == 0
    assert c["kyverno"]["installed"] is True and c["kyverno"]["policy_exceptions"] == []
    assert c["gatekeeper"]["installed"] is True and c["gatekeeper"]["constraints"] == []
    assert c["gatekeeper"]["total_violations"] == 0
    assert run.summary["gatekeeper_clusters"] == 1 and run.summary["gatekeeper_constraints"] == 0


def test_vap_falls_back_to_v1beta1(tmp_path, fakes):
    run = run_fetcher(tmp_path, fakes, {"c1": cluster_api(vap=(items(VAP_PLAIN), items()), vap_version="v1beta1")})

    assert run.proc.returncode == 0, run.proc.stderr
    vap = run.cluster()["validating_admission_policy"]
    assert vap["installed"] is True
    assert vap["api_version"] == "admissionregistration.k8s.io/v1beta1"
    assert vap["policy_count"] == 1


def test_kyverno_without_policy_exceptions_is_not_a_failure(tmp_path, fakes):
    run = run_fetcher(tmp_path, fakes, {"c1": cluster_api(kyverno=(items(KYVERNO_NS_POLICY), items(), None),
                                                          exceptions=False)})

    assert run.proc.returncode == 0, run.proc.stderr
    kyv = run.cluster()["kyverno"]
    assert kyv["policy_exceptions_served"] is False
    assert kyv["policy_exceptions"] == [] and kyv["policy_exception_count"] == 0


# --------------------------------------------------------------------------- #
# A denied read: the evidence is still written, the field is null, the run fails
# --------------------------------------------------------------------------- #

FORBIDDEN = ('Error from server (Forbidden): clusterpolicies.kyverno.io is forbidden: User "example-reader" '
             'cannot list resource "clusterpolicies" in API group "kyverno.io" at the cluster scope')


def test_a_denied_list_is_null_and_fails_the_run(tmp_path, fakes):
    api = full_cluster()
    api["/apis/kyverno.io/v1/clusterpolicies"] = {"__error__": FORBIDDEN}

    run = run_fetcher(tmp_path, fakes, {"c1": api})

    assert run.proc.returncode == 1
    assert run.evidence is not None
    kyv = run.cluster()["kyverno"]
    assert kyv["installed"] is True
    assert kyv["cluster_policies"] is None and kyv["cluster_policy_count"] is None
    assert kyv["policies_with_allowed_registries"] is None
    assert kyv["policy_count"] == 1, "the other Kyverno lists are still read"
    assert run.cluster()["gatekeeper"]["constraint_count"] == 2, "the other engines are still read"
    assert run.summary["kyverno_cluster_policies"] is None
    assert run.summary["policies_with_allowed_registries"] is None
    assert run.summary["validating_admission_policies"] == 2
    assert run.metadata["partial_failure"] is True
    (failure,) = run.metadata["api_failures"]
    assert failure["operation"] == "list kyverno.io/v1 clusterpolicies (cluster c1)"
    assert failure["type"] == "not_authorized"
    assert "forbidden" in failure["message"]
    assert run.status["code"] == "not_authorized"
    assert "clusterpolicies" in run.status["error"] and "RBAC" in run.status["error"]


def test_a_denied_constraint_kind_makes_the_constraints_null(tmp_path, fakes):
    api = full_cluster()
    api["/apis/constraints.gatekeeper.sh/v1beta1/k8sdisallowedrepos"] = {
        "__error__": 'Error from server (Forbidden): k8sdisallowedrepos.constraints.gatekeeper.sh is forbidden'}

    run = run_fetcher(tmp_path, fakes, {"c1": api})

    assert run.proc.returncode == 1
    gk = run.cluster()["gatekeeper"]
    assert gk["constraint_templates"] is not None and gk["constraint_template_count"] == 2
    assert gk["constraints"] is None and gk["constraint_count"] is None and gk["total_violations"] is None
    assert run.summary["gatekeeper_constraints"] is None
    assert run.metadata["api_failures"][0]["operation"] == \
        "list constraints.gatekeeper.sh/v1beta1 k8sdisallowedrepos (cluster c1)"


def test_a_failed_discovery_is_null_not_installed_false(tmp_path, fakes):
    api = full_cluster()
    api["/apis/templates.gatekeeper.sh"] = {"__error__": "Error from server (InternalError): an error on the server"}

    run = run_fetcher(tmp_path, fakes, {"c1": api})

    assert run.proc.returncode == 1
    gk = run.cluster()["gatekeeper"]
    assert gk["installed"] is None
    assert gk["constraint_templates"] is None and gk["constraints"] is None
    assert run.summary["gatekeeper_clusters"] is None
    assert run.status["code"] == "partial_failure"


def test_a_denied_namespace_list_is_null(tmp_path, fakes):
    api = full_cluster()
    api["/api/v1/namespaces"] = {"__error__": 'Error from server (Forbidden): namespaces is forbidden'}

    run = run_fetcher(tmp_path, fakes, {"c1": api})

    assert run.proc.returncode == 1
    psa = run.cluster()["pod_security_admission"]
    assert psa == {"namespaces": None, "namespace_count": None, "namespaces_by_enforce_level": None}
    assert run.summary["namespaces"] is None and run.summary["namespaces_by_enforce_level"] is None


def test_an_unreachable_cluster_is_named_and_the_others_are_kept(tmp_path, fakes):
    routes = {"good": full_cluster(),
              "bad": {"/version": {"__error__": "error: You must be logged in to the server (Unauthorized)"}}}

    run = run_fetcher(tmp_path, fakes, routes, FAKE_CLUSTERS='["good", "bad"]')

    assert run.proc.returncode == 1
    assert [c["cluster"] for c in run.evidence["results"]] == ["good"]
    assert run.summary["clusters"] == 1 and run.summary["clusters_unreadable"] == ["bad"]
    assert run.summary["validating_admission_policies"] == 2
    assert run.metadata["api_failures"][0]["operation"] == "connect (cluster bad)"
    assert run.metadata["api_failures"][0]["type"] == "not_authorized"
    assert run.status["code"] == "not_authorized"
    assert "access entry" in run.status["error"] and CALLER_ARN in run.status["error"]


def test_list_clusters_failure_still_writes_the_evidence(tmp_path, fakes):
    run = run_fetcher(tmp_path, fakes, {}, FAKE_LIST_ERR="Unable to locate credentials.")

    assert run.proc.returncode == 1
    assert run.evidence["results"] == [] and run.summary["clusters"] == 0
    assert run.metadata["api_failures"][0]["operation"] == "aws eks list-clusters"
    assert run.status["code"] == "auth_failed"


def test_no_clusters_fails_like_the_other_k8s_fetchers(tmp_path, fakes):
    run = run_fetcher(tmp_path, fakes, {}, FAKE_CLUSTERS="[]")

    assert run.proc.returncode == 1
    assert "no EKS clusters found" in run.status["error"]


# --------------------------------------------------------------------------- #
# Paging and scale
# --------------------------------------------------------------------------- #

def test_every_page_is_read(tmp_path, fakes):
    api = full_cluster()
    api["/api/v1/namespaces"] = {"__pages__": [
        [namespace("ns-a", enforce="restricted"), namespace("ns-b")],
        [namespace("ns-c", enforce="baseline")],
        [namespace("ns-d", enforce="restricted")]]}
    api["/apis/kyverno.io/v1/clusterpolicies"] = {"__pages__": [
        [KYVERNO_RESTRICT], [dict(KYVERNO_NS_POLICY, metadata={"name": "second-page"})]]}

    run = run_fetcher(tmp_path, fakes, {"c1": api})

    assert run.proc.returncode == 0, run.proc.stderr
    c = run.cluster()
    assert [n["name"] for n in c["pod_security_admission"]["namespaces"]] == ["ns-a", "ns-b", "ns-c", "ns-d"]
    assert run.summary["namespaces_by_enforce_level"] == {"privileged": 0, "baseline": 1, "restricted": 2, "unset": 1}
    assert [p["name"] for p in c["kyverno"]["cluster_policies"]] == ["restrict-image-registries", "second-page"]
    # The continue token holds "/", "+" and "=", so it must reach the server URL-encoded.
    assert any("continue=tok%2F2%2B%3D" in line for line in run.calls)


def test_a_large_cluster_is_not_passed_through_argv(tmp_path, fakes):
    """Thousands of namespaces with labels: well past a command-line argument limit if passed through argv."""
    many = [namespace(f"ns-{i:05d}-{'x' * 200}", enforce="restricted") for i in range(3000)]
    api = cluster_api(namespaces=items(*many))

    run = run_fetcher(tmp_path, fakes, {"c1": api})

    assert run.proc.returncode == 0, run.proc.stderr
    assert run.summary["namespaces"] == 3000


# --------------------------------------------------------------------------- #
# No secret value in the evidence
# --------------------------------------------------------------------------- #

FAKE_SECRET = "fake-secret-value-for-tests"
FAKE_TOKEN = "fake-env-token-for-tests"
FAKE_HEADER = "fake-api-call-header-for-tests"

KYVERNO_WITH_SECRETS = {
    "metadata": {"name": "rules-with-values"},
    "spec": {"rules": [
        {"name": "make-pull-secret", "match": {"any": [{"resources": {"kinds": ["Namespace"]}}]},
         "generate": {"apiVersion": "v1", "kind": "Secret", "name": "regcred", "namespace": "{{request.object.metadata.name}}",
                      "data": {"type": "Opaque", "stringData": {"password": FAKE_SECRET}}}},
        {"name": "add-token", "match": {"any": [{"resources": {"kinds": ["Pod"]}}]},
         "mutate": {"patchStrategicMerge": {"spec": {"containers": [
             {"(name)": "*", "env": [{"name": "API_TOKEN", "value": FAKE_TOKEN}]}]}}}},
        {"name": "check-with-lookup", "match": {"any": [{"resources": {"kinds": ["Pod"]}}]},
         "context": [{"name": "allowed", "apiCall": {"method": "GET", "service": {
             "url": "https://policy.example.com/allowed",
             "headers": [{"key": "Authorization", "value": f"Bearer {FAKE_HEADER}"}]}}}],
         "validate": {"message": "registry not allowed",
                      "foreach": [{"list": "request.object.spec.containers",
                                   "context": [{"name": "inner", "apiCall": {"service": {
                                       "url": "https://policy.example.com/inner",
                                       "headers": [{"key": "X-Key", "value": FAKE_HEADER}]}}}],
                                   "pattern": {"image": "registry.example.com/*"}}]}},
    ]},
}


def test_generate_mutate_and_context_values_are_not_copied(tmp_path, fakes):
    run = run_fetcher(tmp_path, fakes, {"c1": cluster_api(kyverno=(items(KYVERNO_WITH_SECRETS), items(), items()))})

    assert run.proc.returncode == 0, run.proc.stderr
    text = (tmp_path / "evidence" / "k8s_admission_policies.json").read_text()
    for value in (FAKE_SECRET, FAKE_TOKEN, FAKE_HEADER):
        assert value not in text, f"{value} reached the evidence"
    (cp,) = run.cluster()["kyverno"]["cluster_policies"]
    rules = {r["name"]: r for r in cp["rules"]}
    assert rules["make-pull-secret"]["type"] == "generate" and rules["make-pull-secret"]["raw"] is None
    assert rules["add-token"]["type"] == "mutate" and rules["add-token"]["raw"] is None
    lookup = rules["check-with-lookup"]
    assert "context" not in lookup["raw"]
    assert "context" not in lookup["raw"]["validate"]["foreach"][0]
    assert lookup["raw"]["validate"]["foreach"][0]["pattern"] == {"image": "registry.example.com/*"}
    assert lookup["allowed_registries"] == ["registry.example.com/*"]


# A token with no space and with a "/" or ".", so it also looks like a registry.
HTTP_TOKENS = [f"fake.http/token-{i}" for i in range(12)]


def test_tokens_in_cel_http_calls_are_not_copied(tmp_path, fakes):
    t = HTTP_TOKENS

    def post(token):
        return f"http.Post('https://policy.example.com/check', object, {{'Authorization': '{token}'}})"

    spec = {
        "variables": [
            {"name": "direct", "expression": post(t[0])},
            # The literal is in a variable that only the http expression uses, one or two steps away.
            {"name": "token", "expression": f"'{t[1]}'"},
            {"name": "headers", "expression": f"{{'Authorization': variables.token, 'X-Key': \"{t[2]}\"}}"},
            {"name": "indirect", "expression": "http.Get('https://policy.example.com', variables.headers).image"},
            # An apostrophe in a comment, a raw string that ends in a backslash, and a triple-quoted string.
            {"name": "comment", "expression": f"// don't cache {t[3]}\n{post(t[4])}"},
            {"name": "raw", "expression": f"http.Get(r'c:\\', {{'A': '{t[5]}'}})"},
            {"name": "triple", "expression": f"http.Get('u', {{'A': \"\"\"it's \"{t[6]}\" \"\"\"}})"},
            {"name": "allowed", "expression": "['registry.example.com/']"},
        ],
        "matchConditions": [{"name": "remote", "expression": post(t[7])}],
        "validations": [
            {"expression": post(t[8]) + ".image.startsWith('x')", "messageExpression": post(t[9])},
            {"expression": "object.spec.containers.all(c, variables.allowed.exists(r, c.image.startsWith(r)))"}],
        "auditAnnotations": [{"key": "answer", "valueExpression": post(t[10])}],
    }
    exception = {"metadata": {"name": "e", "namespace": "kyverno"},
                 "spec": {"matchConditions": [{"name": "remote", "expression": post(t[11])}]}}
    routes = kyverno_cel_routes(
        validatingpolicies=items({"metadata": {"name": "v"}, "spec": spec}),
        imagevalidatingpolicies=items({"metadata": {"name": "i"}, "spec": spec}), policyexceptions=items(exception))
    run = run_fetcher(tmp_path, fakes, {"c1": cluster_api(kyverno_cel=routes)})

    assert run.proc.returncode == 0, run.proc.stderr
    text = (tmp_path / "evidence" / "k8s_admission_policies.json").read_text()
    assert [x for x in t if x in text] == []
    kyv = run.cluster()["kyverno"]
    (vp,) = [p for p in kyv["validating_policies"] if p["name"] == "v"]
    (ivp,) = [p for p in kyv["image_validating_policies"] if p["name"] == "i"]
    for policy in (vp, ivp):
        variables = {v["name"]: v["expression"] for v in policy["variables"]}
        assert variables["direct"] == 'http.Post("REDACTED", object, {"REDACTED": "REDACTED"})'
        assert variables["allowed"] == "['registry.example.com/']", "a literal that no http call uses is kept"
        assert policy["audit_annotations"][0]["key"] == "answer"
    assert vp["allowed_registries"] == ["registry.example.com/"]


# --------------------------------------------------------------------------- #
# allowed_registries does not list a registry that the policy blocks
# --------------------------------------------------------------------------- #

def vap_with(name, expression):
    return {"metadata": {"name": name}, "spec": {"validations": [{"expression": expression}]}}


def test_negated_cel_and_non_registry_patterns_give_no_registries(tmp_path, fakes):
    policies = items(
        vap_with("negated-call", "!object.spec.containers.exists(c, c.image.startsWith('docker.io/'))"),
        vap_with("negated-group",
                 "object.spec.containers.all(c, !(c.image.startsWith('a.example/') || c.image.startsWith('b.example/')))"),
        vap_with("tag-pattern", "object.spec.containers.all(c, c.image.matches('.+:.+'))"),
        vap_with("negated-variable", "!variables.blocked.exists(r, object.spec.containers[0].image.startsWith(r))")
        | {"spec": {"variables": [{"name": "blocked", "expression": "['quay.io/']"}],
                    "validations": [{"expression": "!variables.blocked.exists(r, "
                                                   "object.spec.containers[0].image.startsWith(r))"}]}},
        vap_with("not-equal-is-not-negation",
                 "object.spec.containers.all(c, c.image != '' && c.image.startsWith('registry.example.com/'))"),
        vap_with("host-regex", "object.spec.containers.all(c, c.image.matches('^registry\\\\.example\\\\.com/.+'))"),
    )
    run = run_fetcher(tmp_path, fakes, {"c1": cluster_api(vap=(policies, items()))})

    assert run.proc.returncode == 0, run.proc.stderr
    got = {p["name"]: p["allowed_registries"] for p in run.cluster()["validating_admission_policy"]["policies"]}
    assert got == {
        "negated-call": [], "negated-group": [], "tag-pattern": [], "negated-variable": [],
        "not-equal-is-not-negation": ["registry.example.com/"],
        "host-regex": ["^registry\\\\.example\\\\.com/.+"],
    }
    assert run.cluster()["validating_admission_policy"]["policies_with_allowed_registries"] == 2


HUB = "object.spec.containers.{}(c, c.image.startsWith('docker.io/'))"


@pytest.mark.parametrize("validation, variables", [
    ("!variables.hub", {"hub": HUB.format("exists")}),
    ("!variables.outer", {"hub": HUB.format("exists"), "outer": "variables.hub"}),
    ("variables.none", {"hub": HUB.format("exists"), "none": "!variables.hub"}),
    (HUB.format("filter") + ".size() == 0", {}),
    ("size(" + HUB.format("filter") + ") < 1", {}),
    ("0 == " + HUB.format("filter") + ".size()", {}),
    ("variables.hub.size() == 0", {"hub": HUB.format("filter")}),
    (HUB.format("exists") + " == false", {}),
    (HUB.format("exists") + " != true", {}),
    ("false == " + HUB.format("exists"), {}),
    (HUB.format("exists") + " ? false : true", {}),
])
def test_a_registry_that_a_policy_only_blocks_is_not_allowed(tmp_path, fakes, validation, variables):
    policy = {"metadata": {"name": "block"}, "spec": {
        "variables": [{"name": n, "expression": e} for n, e in variables.items()],
        "validations": [{"expression": validation}]}}
    run = run_fetcher(tmp_path, fakes, {"c1": cluster_api(vap=(items(policy), items()))})

    assert run.proc.returncode == 0, run.proc.stderr
    vap = run.cluster()["validating_admission_policy"]
    assert vap["policies"][0]["allowed_registries"] == []
    assert vap["policies_with_allowed_registries"] == 0


@pytest.mark.parametrize("validation, variables", [
    ("!has(object.spec.initContainers) || object.spec.initContainers.all(c, c.image.startsWith('registry.example.com/'))", {}),
    ("object.spec.containers.all(c, c.image.startsWith(variables.reg))", {"reg": "'registry.example.com/'"}),
    # A name that another variable's name starts with is not that variable.
    ("object.spec.containers.all(c, c.image.startsWith(variables.regs))",
     {"reg": "'docker.io/'", "regs": "'registry.example.com/'"}),
])
def test_an_allowlist_beside_a_guard_or_in_a_variable_is_found(tmp_path, fakes, validation, variables):
    policy = {"metadata": {"name": "allow"}, "spec": {
        "variables": [{"name": n, "expression": e} for n, e in variables.items()],
        "validations": [{"expression": validation}]}}
    run = run_fetcher(tmp_path, fakes, {"c1": cluster_api(vap=(items(policy), items()))})

    assert run.proc.returncode == 0, run.proc.stderr
    (got,) = run.cluster()["validating_admission_policy"]["policies"]
    assert got["allowed_registries"] == ["registry.example.com/"]


def test_kyverno_and_patterns_and_conditional_anchors(tmp_path, fakes):
    policy = {"metadata": {"name": "patterns"}, "spec": {"rules": [
        {"name": "and-pattern", "validate": {"pattern": {"spec": {"containers": [
            {"image": "registry.example.com/* & !*:latest"}]}}}},
        {"name": "equality-anchor", "validate": {"pattern": {"spec": {"containers": [
            {"=(image)": "mirror.example.com/*"}]}}}},
        {"name": "conditional-anchor", "validate": {"pattern": {"spec": {"containers": [
            {"(image)": "docker.io/*", "securityContext": {"privileged": False}}]}}}},
        {"name": "global-anchor", "validate": {"pattern": {"spec": {"containers": [
            {"<(image)": "quay.io/*", "imagePullPolicy": "Always"}]}}}},
    ]}}
    run = run_fetcher(tmp_path, fakes, {"c1": cluster_api(kyverno=(items(policy), items(), items()))})

    assert run.proc.returncode == 0, run.proc.stderr
    rules = {r["name"]: r for r in run.cluster()["kyverno"]["cluster_policies"][0]["rules"]}
    assert rules["and-pattern"]["allowed_registries"] == ["registry.example.com/*"]
    assert rules["equality-anchor"]["allowed_registries"] == ["mirror.example.com/*"]
    # A conditional or global anchor selects the images that the rest of the pattern checks. It allows nothing.
    assert rules["conditional-anchor"]["image_patterns"] == ["docker.io/*"]
    assert rules["conditional-anchor"]["allowed_registries"] == []
    assert rules["global-anchor"]["image_patterns"] == ["quay.io/*"]
    assert rules["global-anchor"]["allowed_registries"] == []


# --------------------------------------------------------------------------- #
# One bad value does not remove a cluster
# --------------------------------------------------------------------------- #

def test_an_empty_string_value_keeps_the_cluster(tmp_path, fakes):
    constraint = {"metadata": {"name": "digest"}, "spec": {"parameters": {"imageDigest": "", "repos": [""]}},
                  "status": {"totalViolations": 0}}
    policy = {"metadata": {"name": "digest-check"}, "spec": {"rules": [
        {"name": "digest", "validate": {"deny": {"conditions": {"any": [
            {"key": "{{ images.containers.*.digest }}", "operator": "NotEquals", "value": ""}]}}}}]}}
    api = cluster_api(kyverno=(items(policy), items(), items()),
                      gatekeeper=(GK_TEMPLATES, {"k8sallowedrepos": ("K8sAllowedRepos", items(constraint))}))

    run = run_fetcher(tmp_path, fakes, {"c1": api, "c2": full_cluster()}, FAKE_CLUSTERS='["c1", "c2"]')

    assert run.proc.returncode == 0, run.proc.stderr
    assert [c["cluster"] for c in run.evidence["results"]] == ["c1", "c2"]
    assert run.cluster("c1")["gatekeeper"]["constraints"][0]["allowed_registries"] == []
    assert run.summary["clusters"] == 2 and run.summary["clusters_unreadable"] == []


def test_a_cluster_that_jq_cannot_process_is_named_unreadable(tmp_path, fakes):
    broken = cluster_api(namespaces=items({"metadata": {"name": "odd", "labels": "not-an-object"}}))

    run = run_fetcher(tmp_path, fakes, {"c1": broken, "c2": full_cluster()}, FAKE_CLUSTERS='["c1", "c2"]')

    assert run.proc.returncode == 1
    assert [c["cluster"] for c in run.evidence["results"]] == ["c2"]
    assert run.summary["clusters"] == 1 and run.summary["clusters_unreadable"] == ["c1"]
    assert run.metadata["api_failures"][0]["operation"] == "admission policy summary (cluster c1)"


# --------------------------------------------------------------------------- #
# An unknown count is null, not 0
# --------------------------------------------------------------------------- #

COUNT_FIELDS = ["vap_clusters", "kyverno_clusters", "kyverno_cel_clusters", "gatekeeper_clusters",
                "validating_admission_policies", "kyverno_cluster_policies", "kyverno_validating_policies",
                "gatekeeper_constraints", "gatekeeper_total_violations", "gatekeeper_constraints_not_audited",
                "policies_with_allowed_registries", "namespaces", "namespaces_by_enforce_level"]


def test_counts_are_null_when_list_clusters_fails(tmp_path, fakes):
    run = run_fetcher(tmp_path, fakes, {}, FAKE_LIST_ERR="Unable to locate credentials.")

    assert run.proc.returncode == 1
    assert run.summary["clusters"] == 0
    assert {f: run.summary[f] for f in COUNT_FIELDS} == dict.fromkeys(COUNT_FIELDS)


def test_counts_are_null_when_no_cluster_is_reachable(tmp_path, fakes):
    routes = {"bad": {"/version": {"__error__": "error: You must be logged in to the server (Unauthorized)"}}}

    run = run_fetcher(tmp_path, fakes, routes, FAKE_CLUSTERS='["bad"]')

    assert run.proc.returncode == 1
    assert run.summary["clusters_unreadable"] == ["bad"]
    assert {f: run.summary[f] for f in COUNT_FIELDS} == dict.fromkeys(COUNT_FIELDS)


def test_a_constraint_with_no_audit_result_makes_total_violations_null(tmp_path, fakes):
    not_audited = {"metadata": {"name": "new-constraint"}, "spec": {"parameters": {"repos": ["registry.example.com/"]}}}
    api = cluster_api(gatekeeper=(GK_TEMPLATES, {
        "k8sallowedrepos": ("K8sAllowedRepos", items(GK_ALLOWED, not_audited)),
        "k8sdisallowedrepos": ("K8sDisallowedRepos", items(GK_DISALLOWED))}))

    run = run_fetcher(tmp_path, fakes, {"c1": api})

    assert run.proc.returncode == 0, run.proc.stderr
    gk = run.cluster()["gatekeeper"]
    cons = {x["name"]: x for x in gk["constraints"]}
    assert cons["new-constraint"]["total_violations"] is None
    assert gk["total_violations"] is None, "an absent totalViolations means the audit did not run"
    assert gk["constraints_not_audited"] == 1
    assert run.summary["gatekeeper_total_violations"] is None
    assert run.summary["gatekeeper_constraints_not_audited"] == 1


# --------------------------------------------------------------------------- #
# Kyverno CEL policies (policies.kyverno.io)
# --------------------------------------------------------------------------- #

KCEL_VPOL = {
    "metadata": {"name": "allowed-registries"},
    "spec": {"validationActions": ["Deny"], "failurePolicy": "Fail",
             "evaluation": {"background": {"enabled": True}},
             "matchConstraints": {"resourceRules": [{"apiGroups": [""], "apiVersions": ["v1"],
                                                     "operations": ["CREATE"], "resources": ["pods"]}]},
             "validations": [{"expression": "object.spec.containers.all(c, c.image.startsWith('registry.example.com/'))",
                              "message": "images must come from registry.example.com"}]},
}
KCEL_NVPOL = {
    "metadata": {"name": "team-labels", "namespace": "example-app"},
    "spec": {"validationActions": ["Audit"],
             "validations": [{"expression": "has(object.metadata.labels.team)"}]},
}
KCEL_IVPOL = {
    "metadata": {"name": "verify-signatures"},
    "spec": {"validationActions": ["Deny"],
             "matchImageReferences": [{"glob": "registry.example.com/*"}],
             "attestors": [{"name": "example", "cosign": {"keyless": {"identities": [
                 {"issuer": "https://token.example.com", "subject": "https://example.com/*"}]}}}],
             "credentials": {"secrets": ["regcred"]},
             "validations": [{"expression": "images.containers.map(i, verifyImageSignatures(i, [attestors.example])).all(e, e > 0)"}]},
}
KCEL_NIVPOL = {
    "metadata": {"name": "verify-team-images", "namespace": "example-app"},
    "spec": {"validationActions": ["Audit"], "matchImageReferences": [{"glob": "ghcr.io/example/*"}]},
}
KCEL_EXC = {
    "metadata": {"name": "tools-exception", "namespace": "kyverno"},
    "spec": {"policyRefs": [{"name": "allowed-registries", "kind": "ValidatingPolicy"}],
             "matchConditions": [{"name": "tools", "expression": "object.metadata.namespace == 'example-tools'"}]},
}


def kyverno_cel_routes(**overrides):
    routes = {"validatingpolicies": items(KCEL_VPOL), "namespacedvalidatingpolicies": items(KCEL_NVPOL),
              "imagevalidatingpolicies": items(KCEL_IVPOL),
              "namespacedimagevalidatingpolicies": items(KCEL_NIVPOL), "policyexceptions": items(KCEL_EXC)}
    routes.update(overrides)
    return {k: v for k, v in routes.items() if v is not None}


def test_kyverno_cel_policies_are_listed(tmp_path, fakes):
    api = full_cluster() | {k: v for k, v in cluster_api(kyverno_cel=kyverno_cel_routes()).items() if KCEL in k}

    run = run_fetcher(tmp_path, fakes, {"c1": api})

    assert run.proc.returncode == 0, run.proc.stderr
    kyv = run.cluster()["kyverno"]
    assert kyv["cel_policies_served"] is True
    assert kyv["cel_api_version"] == "policies.kyverno.io/v1"
    vps = {(p["kind"], p["name"]): p for p in kyv["validating_policies"]}
    assert set(vps) == {("ValidatingPolicy", "allowed-registries"), ("NamespacedValidatingPolicy", "team-labels")}
    vp = vps[("ValidatingPolicy", "allowed-registries")]
    assert vp["validation_actions"] == ["Deny"] and vp["failure_policy"] == "Fail"
    assert vp["evaluation"] == {"background": {"enabled": True}}
    assert vp["validations"][0]["message"] == "images must come from registry.example.com"
    assert vp["allowed_registries"] == ["registry.example.com/"]
    assert vps[("NamespacedValidatingPolicy", "team-labels")]["namespace"] == "example-app"
    ivps = {(p["kind"], p["name"]): p for p in kyv["image_validating_policies"]}
    assert set(ivps) == {("ImageValidatingPolicy", "verify-signatures"),
                         ("NamespacedImageValidatingPolicy", "verify-team-images")}
    ivp = ivps[("ImageValidatingPolicy", "verify-signatures")]
    assert ivp["match_image_references"] == [{"glob": "registry.example.com/*"}]
    assert ivp["attestors"][0]["name"] == "example"
    assert "credentials" not in ivp
    (exc,) = kyv["cel_policy_exceptions"]
    assert exc["policy_refs"] == [{"name": "allowed-registries", "kind": "ValidatingPolicy"}]
    assert (kyv["validating_policy_count"], kyv["image_validating_policy_count"],
            kyv["cel_policy_exception_count"]) == (2, 2, 1)
    # The legacy ClusterPolicy (2 registry sources: rules) and the ValidatingPolicy with a registry.
    assert kyv["policies_with_allowed_registries"] == 2
    s = run.summary
    assert s["kyverno_cel_clusters"] == 1
    assert (s["kyverno_validating_policies"], s["kyverno_image_validating_policies"],
            s["kyverno_cel_policy_exceptions"]) == (2, 2, 1)
    assert s["policies_with_allowed_registries"] == 4
    assert any(f"/apis/{KCEL}/v1/namespacedvalidatingpolicies?limit=500" in line for line in run.calls)


def test_kyverno_cel_not_served_is_not_a_failure(tmp_path, fakes):
    run = run_fetcher(tmp_path, fakes, {"c1": full_cluster()})

    assert run.proc.returncode == 0, run.proc.stderr
    kyv = run.cluster()["kyverno"]
    assert kyv["cel_policies_served"] is False and kyv["cel_api_version"] is None
    assert kyv["validating_policies"] == [] and kyv["image_validating_policies"] == []
    assert kyv["cel_policy_exceptions"] == [] and kyv["validating_policy_count"] == 0
    assert run.summary["kyverno_cel_clusters"] == 0 and run.summary["kyverno_validating_policies"] == 0


def test_kyverno_cel_only_cluster_scoped_kinds(tmp_path, fakes):
    """An older Kyverno serves ValidatingPolicy but not the namespaced kinds."""
    api = cluster_api(kyverno_cel=kyverno_cel_routes(namespacedvalidatingpolicies=None,
                                                     namespacedimagevalidatingpolicies=None, policyexceptions=None))

    run = run_fetcher(tmp_path, fakes, {"c1": api})

    assert run.proc.returncode == 0, run.proc.stderr
    kyv = run.cluster()["kyverno"]
    assert kyv["installed"] is False, "the legacy kyverno.io API is not served"
    assert kyv["cel_policies_served"] is True
    assert [p["name"] for p in kyv["validating_policies"]] == ["allowed-registries"]
    assert [p["name"] for p in kyv["image_validating_policies"]] == ["verify-signatures"]
    assert kyv["cel_policy_exceptions"] == []
    assert kyv["policies_with_allowed_registries"] == 1


def test_a_denied_kyverno_cel_list_is_null_and_fails_the_run(tmp_path, fakes):
    api = cluster_api(kyverno_cel=kyverno_cel_routes(namespacedvalidatingpolicies={"__error__": (
        'Error from server (Forbidden): namespacedvalidatingpolicies.policies.kyverno.io is forbidden')}))

    run = run_fetcher(tmp_path, fakes, {"c1": api})

    assert run.proc.returncode == 1
    kyv = run.cluster()["kyverno"]
    assert kyv["cel_policies_served"] is True
    assert kyv["validating_policies"] is None and kyv["validating_policy_count"] is None
    assert kyv["policies_with_allowed_registries"] is None
    assert kyv["image_validating_policy_count"] == 2
    assert run.summary["kyverno_validating_policies"] is None
    assert run.metadata["api_failures"][0]["operation"] == \
        f"list {KCEL}/v1 namespacedvalidatingpolicies (cluster c1)"


def test_a_failed_kyverno_cel_discovery_is_null(tmp_path, fakes):
    api = full_cluster()
    api[f"/apis/{KCEL}"] = {"__error__": "Error from server (InternalError): an error on the server"}

    run = run_fetcher(tmp_path, fakes, {"c1": api})

    assert run.proc.returncode == 1
    kyv = run.cluster()["kyverno"]
    assert kyv["installed"] is True and kyv["cluster_policy_count"] == 1
    assert kyv["cel_policies_served"] is None
    assert kyv["validating_policies"] is None and kyv["image_validating_policies"] is None
    assert run.summary["kyverno_cel_clusters"] is None

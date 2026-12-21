# k8s_admission_policies

This fetcher records the admission policies of each EKS cluster in the region. It reads three policy engines and the
Pod Security Admission labels:

- Native ValidatingAdmissionPolicy and ValidatingAdmissionPolicyBinding (`admissionregistration.k8s.io`, v1, else
  v1beta1).
- Kyverno ClusterPolicy, Policy and PolicyException (`kyverno.io`).
- OPA Gatekeeper ConstraintTemplates (`templates.gatekeeper.sh`) and every constraint of each kind that they create
  (`constraints.gatekeeper.sh`).
- The `pod-security.kubernetes.io/enforce`, `audit` and `warn` labels, and their versions, on each namespace.

The fetcher collects facts and counts. It does not decide if a policy is sufficient. A validator does that.

## Access

The fetcher reaches each cluster through the AWS credential chain, as the other [k8s fetchers](../README.md) do. Each
run writes its own kubeconfig file and removes it at the end.

AWS IAM: `eks:ListClusters` and `eks:DescribeCluster`.

Kubernetes RBAC: give the identity this ClusterRole. It allows `list` on the policy objects and namespaces, and
`get` on the API discovery URLs. The fetcher does not read Secrets or ConfigMaps, and it makes no write call.

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: admission-policies-reader}
rules:
- apiGroups: [admissionregistration.k8s.io]
  resources: [validatingadmissionpolicies, validatingadmissionpolicybindings]
  verbs: [list]
- apiGroups: [kyverno.io]
  resources: [clusterpolicies, policies, policyexceptions]
  verbs: [list]
- apiGroups: [templates.gatekeeper.sh]
  resources: [constrainttemplates]
  verbs: [list]
- apiGroups: [constraints.gatekeeper.sh]
  resources: ["*"]
  verbs: [list]
- apiGroups: [""]
  resources: [namespaces]
  verbs: [list]
# API discovery. Kubernetes gives these to every signed-in user through the
# system:discovery ClusterRole. Keep this rule if your cluster removes that grant.
- nonResourceURLs: [/apis, /apis/*, /version]
  verbs: [get]
```

You can keep the rules for an engine that a cluster does not have. Kubernetes accepts RBAC rules for API groups that
the cluster does not serve.

## Engines that are not installed

The fetcher uses API discovery to find each engine. When the cluster does not serve the API of an engine, the engine
block has `installed: false`, empty lists and counts of 0. That is a normal result, and the run does not fail.

When a read fails (for example, RBAC does not allow the list), the field that the read fills is `null`, the failure is
in `metadata.api_failures`, and the run exits non-zero. The other reads continue, and the evidence file is written.

| Situation | What the evidence shows |
|---|---|
| The cluster does not serve the API | `installed: false`, `[]`, `0` |
| The API is served, with no policies | `installed: true`, `[]`, `0` |
| Discovery failed | `installed: null`, lists and counts `null`, run fails |
| A list failed | that list and its count `null`, run fails |
| One Gatekeeper constraint kind failed | `constraints: null`, run fails |

A cluster that the fetcher cannot reach is named in `summary.clusters_unreadable`. Its data is not in the counts.

## Allowed registries are best effort

Each ValidatingAdmissionPolicy, Kyverno policy and Gatekeeper constraint has an `allowed_registries` list. The list
is **best effort**. The fetcher copies registry strings from the policy as the policy writes them. It does not
normalize them to host names. It finds them in these places:

- Kyverno `validate` rules: the `image` values in `pattern`, `anyPattern` and `foreach`, split at `|`. Negations
  (`!…`) and values that name no registry (such as `*:*`) are left out. Also the values of conditions on an image or
  registry variable with a `NotIn`-style operator (`AnyNotIn`, `AllNotIn`, `NotIn`, `NotEquals`).
- Kyverno `validate.cel` and ValidatingAdmissionPolicy CEL expressions that mention `image`: the argument of
  `startsWith` or `matches` that is not negated, string lists used with `in`, `exists` or `all`, and the string
  literals of a variable that such an expression uses.
- Gatekeeper constraint parameters whose key mentions repos, registries or images (for example, `repos` of
  `K8sAllowedRepos`). A constraint whose kind mentions disallow, block or deny gives no allowed registries.

`verifyImages` rules check image signatures. They do not block other registries, so their `image_references` are not
copied to `allowed_registries`.

The fetcher does not read params resources or ConfigMaps. When a policy gets its registries from `paramKind` or
`paramRef`, the list is empty. Each record keeps its source (the raw Kyverno rule, the CEL expressions and variables,
or the Gatekeeper parameters), so a validator can check that source when the list is empty.

## Defaults

The evidence shows what each object sets. It does not fill in defaults. When a field is not set, the engine applies
its own default:

- Kyverno `background`: true.
- Kyverno `validationFailureAction`: Audit.
- Gatekeeper `enforcementAction`: deny.
- A namespace with no `enforce` label: the cluster's own Pod Security Admission configuration. On EKS, that is
  `privileged`, so Pod Security Admission does not restrict the pods in such a namespace.

## Limits

- Kyverno 1.14 and later also have CEL policy types in `policies.kyverno.io`. The fetcher does not read them.
- ValidatingAdmissionPolicy v1alpha1 is not read.
- `gatekeeper_total_violations` uses `status.totalViolations` from the last Gatekeeper audit. A constraint with no
  audit status adds 0.

## Run it

```bash
AWS_PROFILE=<profile> AWS_DEFAULT_REGION=<region> \
  EVIDENCE_DIR=./evidence bash fetchers/k8s/admission_policies/fetcher.sh
```

# k8s_admission_policies

This fetcher records the admission policies of each EKS cluster in the region. It reads three policy engines and the
Pod Security Admission labels:

- Native ValidatingAdmissionPolicy and ValidatingAdmissionPolicyBinding (`admissionregistration.k8s.io`, v1, else
  v1beta1).
- Kyverno ClusterPolicy, Policy and PolicyException (`kyverno.io`).
- Kyverno CEL policies (`policies.kyverno.io`): ValidatingPolicy, NamespacedValidatingPolicy, ImageValidatingPolicy,
  NamespacedImageValidatingPolicy and PolicyException. Kyverno deprecates ClusterPolicy and Policy in favor of these
  types.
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

The fetcher does not copy Kyverno `generate` or `mutate` rules, because they can hold a Secret or an environment
value. For those rules, the evidence has only the name and type. The fetcher also removes `context` entries from the
raw `validate` and `verifyImages` rules, because an API call there can have request headers.

A CEL expression can also send headers, with Kyverno's `http.Get` and `http.Post`. In each expression that uses `http`,
and in each variable that such an expression uses, the fetcher replaces every string literal with `"REDACTED"` and
removes the comments. The rest of the expression stays.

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
- apiGroups: [policies.kyverno.io]
  resources: [validatingpolicies, namespacedvalidatingpolicies, imagevalidatingpolicies,
              namespacedimagevalidatingpolicies, policyexceptions]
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

The Kyverno block has two flags. `installed` tells if the cluster serves ClusterPolicy (`kyverno.io`).
`cel_policies_served` tells if the cluster serves ValidatingPolicy or ImageValidatingPolicy (`policies.kyverno.io`).
The fetcher reads each CEL kind at the version that the server prefers. A kind that the server does not serve (for
example, the namespaced kinds on an older Kyverno) gives an empty list.

When a read fails (for example, RBAC does not allow the list), the field that the read fills is `null`, the failure is
in `metadata.api_failures`, and the run exits non-zero. The other reads continue, and the evidence file is written.

| Situation | What the evidence shows |
|---|---|
| The cluster does not serve the API | `installed: false`, `[]`, `0` |
| The API is served, with no policies | `installed: true`, `[]`, `0` |
| Discovery failed | `installed: null`, lists and counts `null`, run fails |
| A list failed | that list and its count `null`, run fails |
| One Gatekeeper constraint kind failed | `constraints: null`, run fails |

A cluster that the fetcher cannot reach is named in `summary.clusters_unreadable`. A cluster whose API responses the
fetcher cannot process is also named there, and the run fails. Its data is not in the counts.

When no cluster was read because of a failure (for example, `eks:ListClusters` was denied), every summary count is
`null`, not 0.

## Allowed registries are best effort

Each ValidatingAdmissionPolicy, Kyverno policy, Kyverno ValidatingPolicy and Gatekeeper constraint has an
`allowed_registries` list. The list is **best effort**. An empty list does not prove that the policy allows all
registries. A registry in the list is copied from the policy text, and the fetcher does not prove that the policy
allows it. The fetcher copies registry strings from the policy as the policy writes them. It does not
normalize them to host names. It finds them in these places:

- Kyverno `validate` rules: the values of `image` and `=(image)` keys in `pattern`, `anyPattern` and `foreach`, split
  at `|` (OR) and `&` (AND). Negations (`!…`) and values that name no registry (such as `*:*`) are left out. A
  conditional `(image)` or global `<(image)` anchor selects the images that the rest of the pattern checks. It does
  not allow or block a registry, so its value is in `image_patterns` only. Also the values of conditions on an image
  or registry variable with a `NotIn`-style operator (`AnyNotIn`, `AllNotIn`, `NotIn`, `NotEquals`).
- Kyverno `validate.cel`, Kyverno ValidatingPolicy and ValidatingAdmissionPolicy CEL expressions that mention
  `image`: the argument of `startsWith`, string lists used with `in`, `exists` or `all`, and the string literals of a
  variable that such an expression uses. A `matches` pattern counts only when it starts with a host name and has a
  `/`. A negated expression gives no registries, because its literals can name the registries that it blocks. An
  expression is negated when it has a `!…` (but not `!=` or `!has(…)`), a comparison with false (`== false`,
  `!= true`), or a size that must be 0 (`.size() == 0`). A variable that a negated expression uses also gives none.
- Gatekeeper constraint parameters whose key mentions repos, registries or images (for example, `repos` of
  `K8sAllowedRepos`). A constraint whose kind mentions disallow, block or deny gives no allowed registries.

`verifyImages` rules and ImageValidatingPolicies check image signatures. They do not block other registries, so their
image references are not copied to `allowed_registries`.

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

- The fetcher does not read Kyverno MutatingPolicy, GeneratingPolicy or DeletingPolicy.
- ValidatingAdmissionPolicy v1alpha1 is not read.
- `gatekeeper_total_violations` uses `status.totalViolations` from the last Gatekeeper audit. The audit writes this
  value also when it is 0. A constraint without it was not audited, so the total is `null`, and
  `constraints_not_audited` counts these constraints.

## Run it

```bash
AWS_PROFILE=<profile> AWS_DEFAULT_REGION=<region> \
  EVIDENCE_DIR=./evidence bash fetchers/k8s/admission_policies/fetcher.sh
```

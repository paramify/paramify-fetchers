# Collect compliance evidence from Kubernetes on AWS (EKS)

These fetchers read the workloads and the security settings of your Amazon EKS clusters. They only read. They sign in with your AWS login, so you do not create a Kubernetes token.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to EKS.

> **Two Kubernetes pages.** Use this one for clusters in Amazon EKS. Use [Kubernetes (any cluster)](../kubernetes/README.md) for AKS, GKE and other clusters. The two have different fetchers. For more evidence from an EKS cluster, you can use both.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the access](#test-the-access) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Which pods and container images run in each cluster? | `k8s_eks_pod_inventory` | `EVD-EKS-POD-INVENTORY` | PIY-GIV |
| Do network policies and security groups divide the workloads? | `k8s_eks_microservice_segmentation` | `EVD-EKS-MICROSERVICE-SEG` | CNA-ULN, CNA-MAT |
| Do containers run with the least privilege? | `k8s_kubectl_security` | `EVD-KUBECTL-SECURITY` | CNA-DFP, CNA-MAT, CNA-ULN |
| Which rules must a workload pass before the cluster accepts it? | `k8s_admission_policies` | `EVD-K8S-ADMISSION-POLICIES` | CNA-DFP, SCR-MIT |

Each fetcher reads all the EKS clusters in one AWS region. For what each one collects, see the [full list](REFERENCE.md). For the settings of the EKS service itself, see the `aws_eks_` fetchers on the [AWS page](../aws/README.md).

## Before you start

- **An AWS administrator and a cluster administrator.** This can be one person. It is often not you, so the next section is written for them.
- **An AWS login** on the computer that runs the fetchers. To make one, see [Create access](../aws/README.md#create-access) on the AWS page.
- **The commands `aws` (version 2), `kubectl` and `jq`.** Install [the AWS CLI](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html), [kubectl](https://kubernetes.io/docs/tasks/tools/) and [jq](https://jqlang.org/download/).
- **A network path to the API server of each cluster.** For a cluster with only a private endpoint, run the fetchers inside its network.

## Create access

> **For the AWS and Kubernetes administrators.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need an AWS role that can only read your EKS clusters. The fetchers do not change anything. They do not read Kubernetes Secrets.

### Required permissions

EKS checks the user two times: first in AWS, then in each cluster.

**1. In AWS**, give the role these permissions:

| Permission | Necessary for |
|---|---|
| `eks:ListClusters` | Finds the clusters in the region |
| `eks:DescribeCluster` | Finds the address of each cluster |
| `ec2:DescribeInstances` | Only `k8s_eks_microservice_segmentation`: the security groups of the nodes |

**2. In each cluster**, a cluster administrator adds this role. Save it as `paramify-evidence.yaml`, then run `kubectl apply -f paramify-evidence.yaml`:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: paramify-evidence}
rules:
- apiGroups: [""]
  resources: [pods]
  verbs: [list]
- apiGroups: [networking.k8s.io]
  resources: [networkpolicies]
  verbs: [list]
- apiGroups: [admissionregistration.k8s.io]
  resources: [validatingwebhookconfigurations]
  verbs: [list]
- apiGroups: [apps]
  resources: [daemonsets]
  verbs: [get]
- apiGroups: [vpcresources.k8s.aws]
  resources: [securitygrouppolicies]
  verbs: [list]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: paramify-evidence}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: paramify-evidence}
subjects: [{kind: Group, name: paramify-evidence, apiGroup: rbac.authorization.k8s.io}]
```

`k8s_admission_policies` needs more. If you use it, add the rules from [its page](admission_policies/README.md#access).

> **Caution:** If the `daemonsets` or `securitygrouppolicies` rule is missing, `k8s_eks_microservice_segmentation` gives no error. That part of the evidence is empty, and the run passes.

**3. Connect the two.** For each cluster, give the AWS role an access entry in the group from step 2:

```bash
aws eks create-access-entry --cluster-name CLUSTER_NAME \
  --principal-arn arn:aws:iam::ACCOUNT_ID:role/ROLE_NAME \
  --kubernetes-groups paramify-evidence
```

For an IAM Identity Center role, use the ARN of the role in the account, with its path. AWS docs: [Create access entries](https://docs.aws.amazon.com/eks/latest/userguide/creating-access-entries.html). If the cluster uses only the older `aws-auth` ConfigMap, add the role there, with the same group.

We compared these permissions with the calls that the fetchers make to a test API server. We did not test them on a live cluster.

### Send back the names

Send the AWS account number, the name of the role or permission set, and the regions. None of these is a secret.

## Test the access

Use your own profile, region and cluster name. The last command shows if you can list pods:

```bash
aws eks list-clusters --profile eks-prod --region us-east-1
aws eks update-kubeconfig --name CLUSTER_NAME --profile eks-prod --region us-east-1 --kubeconfig /tmp/paramify-test
kubectl auth can-i list pods --all-namespaces --kubeconfig /tmp/paramify-test
```

The last answer must be `yes`. Then delete `/tmp/paramify-test`. It has no secret in it.

These are messages that you can see in a run:

| Message | Cause and fix |
|---|---|
| `The config profile (…) could not be found` | The name in `AWS_PROFILE` is wrong, or you did not make the profile. |
| `Unable to locate credentials` | There is no AWS login. Set `AWS_PROFILE`, or attach a role. |
| `The security token included in the request is invalid` | The AWS key is wrong or was deleted. |
| `not authorized to perform: eks:…` | The AWS role does not have the permission in step 1. |
| `You must be logged in to the server (Unauthorized)` | The cluster does not know the AWS role. Do step 3. The message shows the role. |
| `is forbidden` | The cluster knows the role, but the ClusterRole in step 2 is missing or not complete. |
| `Unable to connect to the server` or `connection … was refused` | The computer cannot reach the cluster. Do a check of the endpoint setting and the network. |
| `no EKS clusters found in …` | The region has no clusters. Do a check of `AWS_DEFAULT_REGION`. |

## Add it and run it

Put the profile and the region in `.env`. See [Enter the credentials](../../docs/getting_started.md#5-enter-the-credentials).

```text
AWS_PROFILE=eks-prod
AWS_DEFAULT_REGION=us-east-1
```

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `k8s_`, press `enter`, and select a fetcher. Press `a` to add it. These fetchers have no targets.
3. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest new k8s     # skip this if you have the manifest
paramify manifest add k8s_eks_pod_inventory -f k8s
paramify manifest add k8s_kubectl_security -f k8s
paramify run manifests/k8s.yaml
```

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

- **One account and one region for each run.** To read a second one, change the two values in `.env` and run again. No message tells you about clusters in other regions.
- **A region with no clusters.** `k8s_eks_microservice_segmentation` passes with an empty result. The other three fail with `no EKS clusters found`.
- **Default-deny policies.** `k8s_eks_microservice_segmentation` finds them by name: the network policy must have `deny` in its name. A policy with another name is not counted.
- **Security group policies.** The count `with_security_groups` also includes clusters with an empty list. Read the list itself in `securityGroupPolicies`.
- **Your own kubectl setup** does not change. Each run uses its own temporary file and deletes it.

To run the fetchers in a pod in EKS, see [the details](DETAILS.md).

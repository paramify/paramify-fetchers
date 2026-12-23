# Kubernetes (EKS)

Kubernetes fetchers target Amazon EKS clusters. They use the AWS CLI to enumerate clusters and update kubeconfig, then use `kubectl` to collect pod inventory, network policy configuration, and security posture data.

## Authentication

K8s fetchers authenticate to AWS using the same credential chain as the [AWS fetchers](../aws/README.md) — no separate Kubernetes token is needed. Each fetcher calls `aws eks update-kubeconfig` per cluster using your AWS identity, then queries the cluster via `kubectl`.

Static access keys are optional. The fetchers also use IRSA, EKS Pod Identity, an instance role, or a profile. See [Run in EKS with IRSA or Pod Identity](#run-in-eks-with-irsa-or-pod-identity).

Each run writes its kubeconfig to a temporary file and removes it at the end. The fetchers do not change `~/.kube/config`.

See [AWS credential setup](../aws/README.md) for how to configure a named profile or use ambient credentials (EKS IRSA / instance role).

## Prerequisites

Install the required CLI tools before running K8s fetchers:

```bash
# AWS CLI v2
# https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html

# kubectl
# https://kubernetes.io/docs/tasks/tools/

# jq
brew install jq   # macOS; or use your distro's package manager
```

All three are included in the [Docker image](../../deploy/README.md) if you're using the containerized deployment.

## Required permissions

### AWS IAM

- `eks:ListClusters`
- `eks:DescribeCluster`
- `ec2:DescribeInstances` (required by `k8s_eks_microservice_segmentation`)

### Kubernetes RBAC

Your AWS identity must be mapped into each cluster (via `aws-auth` ConfigMap or EKS access entries) with read access to:

- Pods (all namespaces)
- NetworkPolicies (all namespaces)
- Nodes (cluster-scoped)
- ValidatingWebhookConfigurations (cluster-scoped)

A `ClusterRole` with `get`/`list`/`watch` on these resources is sufficient.

`k8s_admission_policies` needs `list` on other resources: ValidatingAdmissionPolicies and their bindings, the Kyverno
and Gatekeeper policy resources, and Namespaces. Its [README](admission_policies/README.md) has the ClusterRole.

## Wiring into a manifest

K8s fetchers declare no secrets — credentials flow through the ambient AWS credential chain, not the manifest:

```bash
paramify manifest add k8s_eks_pod_inventory
# No set-secret needed
paramify validate manifest.yaml
paramify run manifest.yaml
```

Make sure the AWS environment variables are set in the shell running `paramify run`:

```bash
export AWS_PROFILE=your-profile
export AWS_DEFAULT_REGION=us-east-1
```

## Run in EKS with IRSA or Pod Identity

The fetchers can run in a pod and use the pod's IAM role. Static access keys are not necessary.

1. Create an IAM role with the [AWS IAM permissions](#aws-iam) above.
2. Attach the role to the service account of the runner pod. Use IRSA (the `eks.amazonaws.com/role-arn` annotation) or an EKS Pod Identity association.
3. Give the role access to each cluster. Add an EKS access entry for the role, or add the role to the `aws-auth` ConfigMap. Do this also for the cluster that runs the pod.
4. Give that access entry or group read access with the [Kubernetes RBAC](#kubernetes-rbac) above.
5. Make sure that the pod can write to `/tmp`. The fetchers keep the kubeconfig there. With a read-only root filesystem, they also move `HOME` there, because the AWS CLI writes to `~/.aws`.
6. Do not set `AWS_ACCESS_KEY_ID` or `AWS_SECRET_ACCESS_KEY` in the pod. The AWS CLI uses static keys before the IRSA token.

The runner passes these variables from the pod to the fetchers:

- IRSA: `AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_ROLE_ARN`, `AWS_ROLE_SESSION_NAME`, `AWS_STS_REGIONAL_ENDPOINTS`
- Pod Identity: `AWS_CONTAINER_CREDENTIALS_FULL_URI`, `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`
- Region: `AWS_REGION`, `AWS_DEFAULT_REGION`

## Troubleshooting

A failed run reports the cluster, the failed step, and the error text from the AWS CLI or `kubectl`. The table shows the usual causes.

| Error text | Cause | Fix |
|---|---|---|
| `You must be logged in to the server (Unauthorized)` | The cluster does not know the IAM role. The report shows the role ARN. | Add an EKS access entry for the role. |
| `Forbidden` or `is forbidden` | The cluster knows the role, but RBAC does not give read access. | Grant the [Kubernetes RBAC](#kubernetes-rbac) reads. |
| `Unable to connect to the server` or `i/o timeout` | The runner cannot reach the cluster API endpoint. | Check the endpoint access setting, security groups, and routes. |
| `not authorized to perform: eks:DescribeCluster` | The IAM role does not have the EKS permissions. | Add the [AWS IAM permissions](#aws-iam). |
| `Unable to locate credentials` | The AWS CLI found no identity. | Check the service account annotation and the variables above. |
| `no EKS clusters found` | The region has no clusters, or the region is incorrect. | Set `AWS_REGION` to the region of the clusters. |

## Smoke test

```bash
# Verify AWS identity
aws sts get-caller-identity --profile your-profile

# Verify EKS access
aws eks list-clusters --profile your-profile --region us-east-1

# Update kubeconfig and verify kubectl access
aws eks update-kubeconfig --name your-cluster-name \
  --profile your-profile --region us-east-1
kubectl get nodes
```

## Notes

- EKS auth errors usually mean the AWS identity is not mapped in the cluster. Check the `aws-auth` ConfigMap or EKS access entries and ensure the required RBAC permissions are granted.
- For in-cluster deployment with IRSA or Pod Identity, no profile configuration is needed. The runner passes the identity variables through `auth.passthrough_env` in `fetchers/_categories/k8s.yaml`.

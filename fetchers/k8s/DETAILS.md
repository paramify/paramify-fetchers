# EKS fetchers: details

For a person who runs the fetchers inside EKS. To set up the access, see the [EKS page](README.md).

## Run in EKS with IRSA or Pod Identity

The fetchers can run in a pod and use the IAM role of the pod. Static access keys are not necessary.

1. Create an IAM role with the [AWS permissions](README.md#required-permissions).
2. Attach the role to the service account of the pod. Use IRSA (the `eks.amazonaws.com/role-arn` annotation) or an EKS Pod Identity association.
3. Give the role an access entry on each cluster, with the ClusterRole from the same section. Do this also for the cluster that runs the pod.
4. Make sure that the pod can write to `/tmp`. The fetchers keep their temporary kubeconfig there. If the pod cannot write to its home folder, they also move `HOME` there, because the AWS CLI writes to `~/.aws`.
5. Do not set `AWS_ACCESS_KEY_ID` or `AWS_SECRET_ACCESS_KEY` in the pod. The AWS CLI uses static keys before the IRSA token.

The [Docker image](../../deploy/README.md) has `aws`, `kubectl` and `jq`.

The runner passes these variables from the pod to the fetchers. The full list is in [`_categories/k8s.yaml`](../_categories/k8s.yaml):

- IRSA: `AWS_WEB_IDENTITY_TOKEN_FILE`, `AWS_ROLE_ARN`, `AWS_ROLE_SESSION_NAME`, `AWS_STS_REGIONAL_ENDPOINTS`
- Pod Identity: `AWS_CONTAINER_CREDENTIALS_FULL_URI`, `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE`
- Region: `AWS_REGION`, `AWS_DEFAULT_REGION`. If you set both, `AWS_REGION` is used.

## Which reads each fetcher makes

| Fetcher | Reads in the cluster |
|---|---|
| `k8s_eks_pod_inventory` | Pods |
| `k8s_eks_microservice_segmentation` | Network policies, pods, the `aws-node` DaemonSet in `kube-system`, security group policies |
| `k8s_kubectl_security` | Pods, validating webhooks, network policies |
| `k8s_admission_policies` | See [its page](admission_policies/README.md#access) |

All of them also read `/version`, to test the connection. `kubectl describe` also asks for the events of the DaemonSet. The fetcher does not use them, so no permission is necessary.

## Failures

When a cluster cannot be read, the run fails and names the cluster, the step and the error text. The other clusters are still read. When all the clusters fail, the run says `No clusters were successfully processed`.

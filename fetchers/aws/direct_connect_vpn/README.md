# aws_direct_connect_vpn

This fetcher records the private network links into an AWS account in one
region. It reads two services:

- **Direct Connect.** Connections, link aggregation groups (LAGs), virtual
  interfaces, and Direct Connect gateways with their associations. For
  connections and LAGs, it records the MACsec encryption settings and the
  state of each MACsec key.
- **Site-to-site VPN.** VPN connections with their routes, tunnel options and
  tunnel status, and customer gateways.

The fetcher records facts and counts. It does not decide pass or fail. A
validator does that.

Client VPN is a different fetcher: `aws_client_vpn_endpoints`.

## Secrets that the fetcher never keeps

| Value | How the fetcher keeps it out |
|---|---|
| VPN pre-shared key (`PreSharedKey` in each tunnel) | The `--query` of `describe-vpn-connections` does not select it, so it does not leave the AWS CLI. The jq step also builds each tunnel from a fixed list of fields. |
| Customer gateway configuration (`CustomerGatewayConfiguration`, which repeats the pre-shared key) | The same as the pre-shared key. |
| BGP authentication key (`authKey` on a virtual interface and on each BGP peer) and the router configuration (`customerRouterConfig`) | The `--query` of `describe-virtual-interfaces` does not select them. The jq step also builds each record from a fixed list of fields. |
| MACsec CAK | The AWS API does not return it. The evidence keeps only the CKN (the key name), the key state and the start date. The ARN of the secret that holds the CAK is not kept. |

`pre_shared_key_in_secrets_manager` is `true` when AWS keeps the pre-shared
key in AWS Secrets Manager. The evidence does not keep the ARN of that secret.

## Minimal IAM policy

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity",
        "ec2:DescribeVpnConnections",
        "ec2:DescribeCustomerGateways",
        "directconnect:DescribeConnections",
        "directconnect:DescribeLags",
        "directconnect:DescribeVirtualInterfaces",
        "directconnect:DescribeDirectConnectGateways",
        "directconnect:DescribeDirectConnectGatewayAssociations"
      ],
      "Resource": "*"
    }
  ]
}
```

The AWS managed policies `ReadOnlyAccess` and `SecurityAudit` include these
actions.

## Results

| Situation | What the evidence shows | Exit |
|---|---|---|
| The region has none of a resource | That list is `[]` and its count is `0`. | 0 |
| A call fails (denied, throttled, a page fails) | That list is `null`, its count is `null`, and the call is in `metadata.api_failures`. The other lists are still written. | 1 |
| Direct Connect has no endpoint in the region, and EC2 answered | `direct_connect.status` is `unsupported`. The Direct Connect lists and counts are `null`. The VPN lists are read as usual. | 0 |
| Neither Direct Connect nor EC2 can be reached | `direct_connect.status` is `failed`. This is a network problem, not a region without Direct Connect. | 1 |

`direct_connect.status` is `collected`, `failed` or `unsupported`. A validator
must not read a `null` list as "none".

A tunnel that does not set its algorithms or IKE versions shows `null` for
those lists. Then AWS permits its default set of values for that tunnel.

## Scope

- **Regional.** The output file is per profile and region:
  `aws_direct_connect_vpn_<profile>_<region>.json`. Add one target for each
  region that you use.
- **Direct Connect gateways are global.** Each regional file shows the same
  gateways and associations.
- **Pages.** The fetcher reads every page of each Direct Connect list. If one
  page fails, that whole list is `null`. EC2 returns the VPN lists in one
  response.
- **Calls per gateway.** The associations call needs a gateway ID, so the
  fetcher makes one call for each Direct Connect gateway.

## Run it

```bash
AWS_PROFILE=<profile> AWS_DEFAULT_REGION=<region> \
  EVIDENCE_DIR=./evidence bash fetchers/aws/direct_connect_vpn/fetcher.sh
```

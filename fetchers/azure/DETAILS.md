# Azure fetchers: details

For a person who runs the fetchers in an unusual setup, or who investigates a result. To set up Azure, see the [Azure page](README.md). For the permissions of each fetcher, see the [access list](REFERENCE.md#access).

## How the sign-in is chosen

The fetchers use `DefaultAzureCredential` from Microsoft's `azure-identity` package. It tries these in order and uses the first that works:

1. The three variables of an app registration
2. Workload identity (AKS): `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` and `AZURE_FEDERATED_TOKEN_FILE`
3. Managed identity
4. A cached `az login`

Some fetchers try a cached `az login` first, for the account that holds the target subscription. They do this only when a subscription is set and none of these is set: `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`, `AZURE_FEDERATED_TOKEN_FILE`, `IDENTITY_ENDPOINT`, `MSI_ENDPOINT`.

The variables that the runner lets through are in [`_categories/azure.yaml`](../_categories/azure.yaml).

## More than one tenant, and other targets

Multi-tenant Entra targets need a service principal or workload identity per tenant:
a managed identity or `az login` collects its own tenant whatever `tenant_id` says,
and still names the file after the target.

Some fetchers can also read only some workspaces (`workspaces`) or projects (`projects`). For the
fetchers that have each field, see [Target fields](REFERENCE.md#target-fields).

## Other Azure clouds

`AZURE_AUTHORITY_HOST` selects the cloud. The addresses of Azure Resource Manager, Microsoft Graph and Log Analytics follow from it. Azure Government uses the GCC High Graph address (`graph.microsoft.us`), so a DoD tenant is not supported.

## Limit mixed Entra reads to one subscription

`azure_entra_emergency_accounts` and `azure_entra_dormant_identities` accept
`config.target_subscription_only: true`. Supply an explicit `subscription_id`
target and pass `AZURE_TENANT_ID` through the manifest's Azure authentication
configuration. The option defaults to false. A value other than `true` or
`false`, or `true` without a subscription or with one that isn't a subscription
id (a GUID), fails the run as `bad_config` before anything is read; the evidence
file is still written.

With it enabled, ARM requests and continuation URLs stay in the selected
subscription. The subscription tenant must match `AZURE_TENANT_ID`, and Graph's
organization must confirm the same tenant before further directory reads.
Missing, denied or mismatched tenant reads remain failures. Graph data remains
tenant-wide; selecting a subscription does not filter that directory population.

The shared Graph clients reject continuations outside the configured HTTPS
origin and refuse redirects. The selected-subscription ARM transports also
refuse redirects. These checks do not grant access or replace read-only IAM.
Unsupported cloud APIs and licensing gaps remain visible in the original result.

To limit the subscription fetchers in the same way, see [Read only one subscription](../../docs/azure_read_scope.md).

## Resource inclusions and tags

A `tag:` pattern, or an `id:` or `location:` inclusion, can make a fetcher read the resources themselves through Resource Graph. The identity then needs Reader on each subscription whose resources the pattern judges. Without it, the run fails and writes no evidence. An `rg:` inclusion alone reads nothing more. Examples: [exclusions](../../examples/azure_scope_exclusions.yaml), [inclusions](../../examples/azure_resource_inclusions.yaml).

## Reading the evidence

- Any failed API call is listed in `payload.metadata.api_failures`, sets
  `partial_failure: true` and exits non-zero. The failure reason and code follow the
  [fetcher contract](../../docs/fetcher_contract_guide.md).
- A resource provider that is not registered on the subscription is reported as
  `provider_registration_status: not_registered`, which means the service is not in
  use. It is not a failure.
- Most `*_percentage` summary fields are whole numbers rounded down, and 0 when there
  is nothing to count. Check the matching total before reading 0 as a finding.
- `paramify doctor` checks the installed Azure SDKs against the pins in
  `requirements.txt`. A wrong major version can return wrong or empty evidence rather
  than an error.
- Each `fetcher.yaml` lists the exact API calls under `evidence_set.instructions`.

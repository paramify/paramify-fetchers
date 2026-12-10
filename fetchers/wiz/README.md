# Wiz

Read-only fetchers for the Wiz cloud security platform (commercial and Wiz for
Government): eleven evidence fetchers, below, one inventory for a Paramify
inventory pipeline (see [Inventory](#inventory)), and three issue reports that
send findings to a Paramify assessment (see [Issue reports](#issue-reports)).
All fifteen share one GraphQL client (`_shared/wiz_client.py`) and one pair of
secrets. None of them writes to Wiz: the client refuses to send a GraphQL
mutation.

| Fetcher | Evidence | Wiz scopes |
|---|---|---|
| `wiz_scan_coverage` | Cloud accounts Wiz is connected to, their status and last scan time, connector status, open system health issues, and which of the connectors named in `WIZ_EXPECTED_CONNECTORS` are missing or unhealthy | `read:cloud_accounts`, `read:connectors`, `read:system_health_issues` |
| `wiz_posture_issues` | Open cloud-configuration / toxic-combination issues by severity and age, ticket linkage, resolved in window | `read:issues` |
| `wiz_infrastructure_vulnerabilities` | Open vulnerability findings on hosts and other non-container assets | `read:vulnerabilities` |
| `wiz_container_vulnerabilities` | Open vulnerability findings on container images and containers | `read:vulnerabilities` |
| `wiz_cloud_configuration_posture` | Cloud configuration rule pass/fail against one framework (default NIST SP 800-53 Rev 5) | `read:cloud_configuration`, `read:security_frameworks` |
| `wiz_host_configuration_posture` | OS benchmark pass/fail per benchmark and host (default DISA STIG) | `read:host_configuration` |

### Fetchers for Wiz modules with limited live data

These follow Wiz's published API reference (docs.wiz.us, WIN Integration
APIs). Each checks the tenant's own schema at run time
(`_shared/schema_fields.py`) and selects only fields that exist; anything
missing is listed in the evidence under `scope.fields_not_available`. A missing
scope or licence is reported as a failure, never as an empty result.

| Fetcher | Evidence | Wiz module | Wiz scopes |
|---|---|---|---|
| `wiz_threat_detections` | Detections in a look-back window and Threat issues, ticket linkage | Wiz Defend | `read:detections`, `read:threat_issues` |
| `wiz_file_integrity_monitoring` | Runtime Sensor coverage and file-integrity detections (detection, not prevention) | Runtime Sensor | `read:sensors`, `read:detections` |
| `wiz_attack_surface_findings` | External / web application findings by severity, rule, technology | Attack Surface Management | `read:attack_surface` |
| `wiz_code_findings` | SAST findings by severity, repository, CWE (no snippets) | Wiz Code | `read:sast_findings` |
| `wiz_tenant_security_settings` | The Wiz tenant's IP allowlists and portal inactivity timeout | core | `read:security_settings` |

`wiz_tenant_security_settings` describes the Wiz tenant itself. It is not
evidence that the organization's own service offers customers security-settings
tooling (FedRAMP SCG-ENH); that has to come from the organization's product.

Read the vulnerability and issue evidence together with `wiz_scan_coverage`:
zero findings only means something if every account in the boundary is being
scanned.

## Inventory

This one writes an inventory for a Paramify inventory pipeline, which builds
Inventory items from it. Setup, the record fields and the pipeline settings are
in its [README](inventory/README.md).

| Fetcher | What it sends | ID scheme | Wiz scopes |
|---|---|---|---|
| [`wiz_inventory`](inventory/README.md) | One record per cloud resource (account, region, type, IPs, OS, owner, internet exposure) under `payload.data`, keyed by the Wiz resource id | `wiz-resource-id` | `read:resources` |

## Issue reports

These write a CSV for an assessment's pipeline instead of an evidence set. Setup,
config and the `close_cycle` warning are in
[docs/wiz_pipeline_guide.md](../../docs/wiz_pipeline_guide.md).

| Fetcher | Assessment type | What it sends | Wiz scopes |
|---|---|---|---|
| [`wiz_stig_compliance_report`](stig_compliance_report/README.md) | CONFIGURATION | STIG control pass/fail per rule and resource, for one enabled framework | `read:security_frameworks`, `read:cloud_configuration`, `read:host_configuration` |
| `wiz_issues_report` | CONFIGURATION | The last completed run of a Wiz Issues report, as Wiz's own CSV. The report is created and scheduled once in Wiz; the fetcher only downloads it | `read:reports` |
| [`wiz_vulnerability_findings`](vulnerability_findings/README.md) | VULNERABILITY | Every vulnerability finding, in the legacy Paramify column layout, plus SLA columns (internet reachability, CISA SSVC, exploitability) | `read:vulnerabilities` |

## Service account

Wiz > Settings > Access Management > Service Accounts > Add Service Account,
type **Custom Integration (GraphQL API)**, all projects, `read:` scopes only
(the table above). Never grant `create:`, `update:`, `write:`, `delete:`,
`admin:` or `read:all` to a fetcher account.

## Environment variables

| Variable | Required | Description |
|---|---|---|
| `WIZ_CLIENT_ID` | Yes | Service account Client ID |
| `WIZ_CLIENT_SECRET` | Yes | Service account Client Secret |
| `WIZ_API_ENDPOINT_URL` | Yes | Tenant Info > API Endpoint URL, e.g. `https://api.us2.app.wiz.us/graphql` |
| `WIZ_AUTH_URL` | No | Tenant Info > Authentication URL. Defaults to Wiz for Gov `https://auth.app.wiz.us/oauth/token`; commercial is `https://auth.app.wiz.io/oauth/token` |
| `WIZ_MIN_REQUEST_INTERVAL` | No | Seconds between calls (default `1.0`). The tenant's rate limit is shared with every other integration |
| `WIZ_PAGE_SIZE` | No | Records per page (default 100, max 500) |

Per-fetcher settings (remediation windows, statuses, look-back) are listed by
`paramify describe <fetcher>`.

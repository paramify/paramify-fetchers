# Wiz

Read-only fetchers for the Wiz cloud security platform (commercial and Wiz for
Government): eleven evidence fetchers, below, one inventory for a Paramify
inventory pipeline (see [Inventory](#inventory)), and three issue reports that
send findings to a Paramify assessment (see [Issue reports](#issue-reports)).
All fifteen share one GraphQL client (`_shared/wiz_client.py`) and one pair of
secrets. None of them writes to Wiz by default: the client refuses to send a
GraphQL mutation. The one exception is opt-in: `wiz_issues_report` with
`manage_report` creates and reruns its own report, through the only two
mutations the client holds (see [Wiz integration certification](#wiz-integration-certification)).

| Fetcher | Evidence | Wiz scopes |
|---|---|---|
| `wiz_scan_coverage` | Cloud accounts Wiz is connected to, their status and last scan time, connector status, open system health issues | `read:cloud_accounts`, `read:connectors`, `read:system_health_issues` |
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
| `wiz_issues_report` | CONFIGURATION | The last completed run of a Wiz Issues report, as Wiz's own CSV. By default the report is created and scheduled once in Wiz and the fetcher only downloads it. With `manage_report` the fetcher creates the report and reruns it at most weekly | `read:reports`; with `manage_report` also `create:reports`, `read:issues`, `read:threat_issues` |
| [`wiz_vulnerability_findings`](vulnerability_findings/README.md) | VULNERABILITY | Every vulnerability finding, in the legacy Paramify column layout, plus SLA columns (internet reachability, CISA SSVC, exploitability) | `read:vulnerabilities` |

## Service account

Wiz > Settings > Access Management > Service Accounts > Add Service Account,
type **Custom Integration (GraphQL API)**, all projects, `read:` scopes only
(the table above). Never grant `update:`, `write:`, `delete:`, `admin:` or
`read:all` to a fetcher account, and grant `create:reports` only to run
`wiz_issues_report` with `manage_report`.

## Wiz integration certification

Wiz certifies an integration from the API traffic of its service account
([certification process](https://docs.wiz.io/dev/certification-process),
[sync requirements](https://docs.wiz.io/dev/limitations#sync-requirements-per-api)).
What the category does about each rule:

| Wiz rule | Here |
|---|---|
| A `User-Agent` of the form `WIN-<partner>-<integration>/<version>` on every request | `USER_AGENT` in `_shared/wiz_client.py`, sent on the token request and every GraphQL call |
| Cursor pagination, at least 100 a page | `wiz_issues_report`, `wiz_vulnerability_findings` and `wiz_inventory` pass `WIN_MIN_PAGE_SIZE`, so a failing page is never retried below 100 |
| The integration owns its reports: create once, then rerun; GZIP | `wiz_issues_report` with `manage_report` (`_shared/wiz_reports.py`) |
| A full pull at most weekly | `full_sync_interval_days` cannot be set below 7; a run inside the window reuses the last completed run |
| Show the error Wiz returned | A refused token request quotes Wiz's `error` and `error_description`; GraphQL errors are quoted in the failure reason |

Not done yet, and needed before a certification run: an incremental (delta)
sync for all three, the first sync of `wiz_vulnerability_findings` and
`wiz_inventory` through a Wiz report, and a check of every selected field
against the WIN API reference.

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

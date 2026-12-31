# Collect compliance evidence from Wiz

These fetchers read the Wiz cloud security platform, both commercial and Wiz for Government. They only read.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to Wiz.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the credential](#test-the-credential) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the credential](#change-the-credential)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Which cloud accounts does Wiz scan, and when was each last scanned? | `wiz_scan_coverage` | `EVD-WIZ-SCAN-COVERAGE` | PIY-GIV, CNA-EIS |
| Which cloud configuration issues are open, and for how long? | `wiz_posture_issues` | `EVD-WIZ-POSTURE-ISSUES` | CNA-EIS, SVC-EIS |
| How do our cloud resources compare with a framework? | `wiz_cloud_configuration_posture` | `EVD-WIZ-CLOUD-CONFIG-POSTURE` | MLA-EVC, CNA-EIS |
| Do our hosts pass an operating system benchmark, such as DISA STIG? | `wiz_host_configuration_posture` | `EVD-WIZ-HOST-CONFIG-POSTURE` | SVC-ACM, MLA-EVC |
| Which vulnerabilities are open on hosts? | `wiz_infrastructure_vulnerabilities` | `EVD-WIZ-INFRA-VULNS` | SVC-EIS |
| Which vulnerabilities are open on containers and images? | `wiz_container_vulnerabilities` | `EVD-WIZ-CONTAINER-VULNS` | SVC-EIS |
| Which threats did Wiz Defend detect? | `wiz_threat_detections` | `EVD-WIZ-THREAT-DETECTIONS` | MLA-OSM, IAM-SUS, INR-RPI |
| Does file integrity monitoring run on our hosts? | `wiz_file_integrity_monitoring` | `EVD-WIZ-FILE-INTEGRITY` | SVC-VRI, MLA-OSM |
| What did Wiz find on our internet-facing systems? | `wiz_attack_surface_findings` | `EVD-WIZ-ATTACK-SURFACE` | CNA-MAT, SVC-EIS |
| What did Wiz find in our source code? | `wiz_code_findings` | `EVD-WIZ-CODE-FINDINGS` | CMT-VTD, PIY-RSD |
| Who can reach the Wiz tenant, and when do its sessions end? | `wiz_tenant_security_settings` | `EVD-WIZ-TENANT-SECURITY-SETTINGS` | IAM-SNU, CNA-RNT |
| Which cloud resources do we have? | `wiz_inventory` | `EVD-WIZ-INVENTORY` | PIY-GIV |
| Which Wiz issues must go to an assessment? | `wiz_issues_report` | None | None |
| Which vulnerabilities must go to an assessment? | `wiz_vulnerability_findings` | None | None |
| Which STIG checks pass or fail? | `wiz_stig_compliance_report` | None | None |

For every fetcher and setting, see the [full list](REFERENCE.md). Always add `wiz_scan_coverage`: a result with no findings means something only if Wiz scans every account in your boundary.

The last four send data to a Paramify pipeline, so they need more setup than this page has. For `wiz_inventory`, continue with [its page](inventory/README.md). For the other three, continue with [Send Wiz scan reports](../../docs/wiz_pipeline_guide.md).

## Before you start

- **A Wiz administrator** who can create service accounts. This is often not you, so the next section is written for that person.
- **The Wiz modules that you want evidence from.** Threat detections need Wiz Defend, file integrity needs the Runtime Sensor, attack surface needs Attack Surface Management, and code findings need Wiz Code.

## Create access

> **For the Wiz administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need a service account that can only read. The fetchers do not change anything in Wiz.

### 1. Create the service account

1. In Wiz, open **Settings → Access Management → Service Accounts**.
2. Select **Add Service Account** and name it `paramify-evidence`.
3. For the type, select **Custom Integration (GraphQL API)**.
4. Leave **Projects** empty, so that the account can see all of them.
5. Select the [scopes](#required-scopes) for the fetchers that you will run. Do not select `read:all`, or a scope that starts with `create`, `update`, `write`, `delete` or `admin`.
6. Select **Add Service Account**. Copy the **Client ID** and the **Client Secret**. Wiz shows the secret only once.

> **Caution:** If you limit the account to some projects, Wiz gives no error. The evidence then has only what those projects contain.

Wiz's own documentation needs a sign-in. These steps agree with the public guides of [Panther](https://docs.panther.com/data-onboarding/supported-logs/wiz/api) and [Microsoft](https://learn.microsoft.com/en-us/security-exposure-management/wiz-data-connector).

### Required scopes

| Fetcher | Scopes |
|---|---|
| `wiz_scan_coverage` | `read:cloud_accounts`, `read:connectors`, `read:system_health_issues` |
| `wiz_posture_issues` | `read:issues` |
| `wiz_cloud_configuration_posture` | `read:cloud_configuration`, `read:security_frameworks` |
| `wiz_host_configuration_posture` | `read:host_configuration` |
| `wiz_infrastructure_vulnerabilities`, `wiz_container_vulnerabilities`, `wiz_vulnerability_findings` | `read:vulnerabilities` |
| `wiz_threat_detections` | `read:detections`, `read:threat_issues` |
| `wiz_file_integrity_monitoring` | `read:sensors`, `read:detections` |
| `wiz_attack_surface_findings` | `read:attack_surface` |
| `wiz_code_findings` | `read:sast_findings` |
| `wiz_tenant_security_settings` | `read:security_settings` |
| `wiz_inventory` | `read:resources` |
| `wiz_issues_report` | `read:reports` |
| `wiz_stig_compliance_report` | `read:security_frameworks`, `read:cloud_configuration`, `read:host_configuration` |

If a scope is not in the list that Wiz shows you, tell the person who runs the fetchers. Your tenant possibly does not have that module.

### 2. Find the two addresses

Select your profile at the top right, then **Tenant Info**. Copy the **API Endpoint URL** and the **Authentication URL**.

### 3. Send back three things

- **The client ID and the client secret.** Share them through your password manager, not by email or chat.
- **The API Endpoint URL**, for example `https://api.us2.app.wiz.us/graphql`. This is not a secret.
- **The Authentication URL.** This is not a secret.

## Test the credential

Do this on the computer that runs the fetchers. First, run this command by itself:

```bash
read -rs WIZ_TEST_ID
```

It waits. Paste the client ID and press `enter`. It does not show on the screen. Do the same for the client secret:

```bash
read -rs WIZ_TEST_SECRET
```

Then run this command, with your Authentication URL. This one is for Wiz for Government:

```bash
curl -sS -o /dev/null -w "%{http_code}\n" "https://auth.app.wiz.us/oauth/token" \
  -d grant_type=client_credentials -d audience=wiz-api \
  --data-urlencode "client_id=$WIZ_TEST_ID" --data-urlencode "client_secret=$WIZ_TEST_SECRET"
```

`200` means that the credential works. `401` means that the client ID or the secret is wrong, or that the Authentication URL is for a different type of tenant.

This does not test the scopes. The first run tests them. These are messages that you can see in a run:

| Message | Cause and fix |
|---|---|
| `returned HTTP 401; check WIZ_CLIENT_ID` | The same as `401` above. |
| `required config 'api_endpoint_url' has no value` | Set the API Endpoint URL, as in the next section. |
| `host must look like api.<data-center>.app.wiz.us` | You entered the address of the console. Enter the **API Endpoint URL** from **Tenant Info**. |
| `Wiz API failure(s); first:` | The text after it is from Wiz. If it is about permission, add the [scope](#required-scopes) of that fetcher. |

## Add it and run it

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `wiz`, press `enter`, and select a fetcher. Press `a` to add it.
3. Press `tab` until the manifest list is active, and select the fetcher.
4. Press `e` and enter the **api_endpoint_url**. If Wiz is commercial, also set **auth_url** to `https://auth.app.wiz.io/oauth/token`. Press `ctrl+s`. Do this for each fetcher.
5. Press `E`, then `enter`, to add the variable names to `.env`. Close the TUI and [enter the values](../../docs/getting_started.md#5-enter-the-credentials):

   ```text
   WIZ_CLIENT_ID=your-client-id
   WIZ_CLIENT_SECRET=your-client-secret
   ```
6. Open the TUI again. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest new wiz     # skip this if you have the manifest
paramify manifest set-platform-config wiz api_endpoint_url=https://api.us2.app.wiz.us/graphql -f wiz
paramify manifest set-platform-config wiz auth_url=https://auth.app.wiz.io/oauth/token -f wiz     # commercial only
paramify manifest add wiz_scan_coverage -f wiz
paramify manifest set-secret wiz_scan_coverage client_id WIZ_CLIENT_ID -f wiz
paramify manifest set-secret wiz_scan_coverage client_secret WIZ_CLIENT_SECRET -f wiz
paramify env -m manifests/wiz.yaml --write     # then enter the values in .env
paramify run manifests/wiz.yaml
```

`set-platform-config` sets the address for all the Wiz fetchers. Do the `add` and the two `set-secret` commands again for each fetcher.

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

| Setting | What to know |
|---|---|
| `security_framework` | For `wiz_cloud_configuration_posture`. The default is `NIST SP 800-53 Revision 5`. Enter the exact name from Wiz. |
| `host_benchmark_match` | For `wiz_host_configuration_posture`. The default keeps DISA STIG benchmarks. For CIS, enter `CIS`. |
| `sla_critical_days` and similar | The number of days that your policy permits before a fix. The defaults are 30, 30, 90 and 180 days. Change them to agree with your policy. |
| `min_request_interval` | The fetchers send one request each second, because all your Wiz integrations share one limit. |

- **Three fetchers are not proved with real data.** Threat detections, file integrity and attack surface follow Wiz's API reference, but we did not run them on a tenant with those modules. Compare the first result with the Wiz console. The evidence lists missing fields in `fields_not_available`.
- **File integrity is detection only.** It does not show that a change was blocked.
- **Tenant security settings are about Wiz.** They are not evidence that your own service gives security settings to its customers.
- **An empty result can pass.** The file then has the status `partial_or_empty`. Make sure that it is correct before you use it as evidence.

## Change the credential

1. [Create a second service account](#1-create-the-service-account) with the same scopes. Do not delete the old one yet.
2. Put the new values in `.env` or in your secret manager.
3. [Test the credential](#test-the-credential).
4. In Wiz, delete the old service account.

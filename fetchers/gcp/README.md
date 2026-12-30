# Collect compliance evidence from Google Cloud (GCP)

These fetchers read the configuration of your Google Cloud projects: encryption, network, access, logging, backup, serverless applications and builds. They only read. They sign in with a Google login, so you do not create a key file.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to GCP.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the access](#test-the-access) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Which disks and snapshots use your own encryption key? | `gcp_persistent_disk_encryption_status` | `EVD-GCP-PD-ENC` | SVC-SIN |
| Which storage buckets use your own encryption key? | `gcp_cloud_storage_encryption_status` | `EVD-GCP-STORAGE-ENC` | SVC-SIN, RPL-ABO |
| Which Cloud SQL databases use your own encryption key? | `gcp_cloud_sql_encryption_status` | `EVD-GCP-CLOUDSQL-ENC` | SVC-SIN, RPL-ABO |
| Which BigQuery datasets use your own key, and are any public? | `gcp_bigquery_dataset_configuration` | `EVD-GCP-BIGQUERY-CONFIG` | SVC-SIN, IAM-ELP |
| Are encryption keys rotated, and who can use them? | `gcp_kms_key_configuration` | `EVD-GCP-KMS-KEYS` | SVC-ASM |
| Are secrets rotated, and who can read them? | `gcp_secret_manager_configuration` | `EVD-GCP-SECRETMGR-CONFIG` | SVC-ASM |
| What traffic do the firewall rules allow? | `gcp_firewall_rules` | `EVD-GCP-FW-RULES` | CNA-RNT, CNA-MAT |
| How are the networks divided, and are flow logs on? | `gcp_vpc_network_configuration` | `EVD-GCP-VPC-CONFIG` | CNA-ULN |
| Which TLS versions do the load balancers accept? | `gcp_load_balancer_tls_configuration` | `EVD-GCP-LB-TLS` | SVC-SIN |
| Is DNSSEC on for each DNS zone? | `gcp_dns_configuration` | `EVD-GCP-DNS` | SVC-SIN |
| Can the internet reach the Cloud SQL databases? | `gcp_cloud_sql_network_configuration` | `EVD-GCP-CLOUDSQL-NET` | CNA-RNT, CNA-MAT |
| Are the Cloud SQL databases backed up? | `gcp_cloud_sql_backup_configuration` | `EVD-GCP-CLOUDSQL-BACKUP` | RPL-ABO |
| How are the virtual machines hardened? | `gcp_compute_instance_configuration` | `EVD-GCP-VM-CONFIG` | CNA-MAT, SVC-VRI, IAM-APM |
| How are the Kubernetes (GKE) clusters hardened? | `gcp_gke_cluster_configuration` | `EVD-GCP-GKE-CONFIG` | CNA-IBP, CNA-MAT, CNA-ULN, IAM-ELP, IAM-SNU, SVC-EIS, SVC-VRI |
| Which logs are kept, for how long, and what raises an alert? | `gcp_cloud_logging_configuration` | `EVD-GCP-LOGGING-CONFIG` | MLA-OSM, CMT-LMC |
| Who has which role in the project? | `gcp_iam_policy_bindings` | `EVD-GCP-IAM-BINDINGS` | IAM-ELP |
| Which service accounts have keys, and how old are they? | `gcp_iam_service_accounts` | `EVD-GCP-IAM-SA` | IAM-SNU, IAM-ELP, SVC-ASM |
| Do custom roles let a person give themselves more access? | `gcp_iam_custom_roles` | `EVD-GCP-IAM-CUSTOM-ROLES` | IAM-ELP |
| Which API keys exist, and are they restricted? | `gcp_api_keys_inventory` | `EVD-GCP-API-KEYS` | SVC-ASM, IAM-SNU, IAM-ELP |

**Beta fetchers.** These 17 are new. We tested them with made-up answers and against Google's API descriptions, but not yet on a live project. Check the evidence of your first run before you use it.

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Who can call each Cloud Run service, and which images serve traffic? | `gcp_cloud_run_services` | `EVD-GCP-CLOUD-RUN-SERVICES` | CNA-RNT, CNA-MAT, SVC-VRI |
| Who can call each Cloud Function, and is its runtime updated? | `gcp_cloud_functions_configuration` | `EVD-GCP-CLOUD-FUNCTIONS-CONFIG` | SVC-EIS, CNA-RNT |
| Does each API need a key or a sign-in token, and does it use HTTPS to its backends? | `gcp_api_gateway_configuration` | `EVD-GCP-API-GATEWAY-CONFIG` | IAM-ELP, SVC-SIN |
| How do users of your application sign in, and is multi-factor on? | `gcp_identity_platform_configuration` | `EVD-GCP-IDENTITY-PLATFORM-CONFIG` | IAM-APM |
| Which applications are behind Identity-Aware Proxy, and who can pass it? | `gcp_iap_configuration` | `EVD-GCP-IAP-CONFIG` | IAM-ELP, CNA-MAT |
| Which device and network conditions does the organization require? | `gcp_access_context_manager_levels` | `EVD-GCP-ACCESS-LEVELS` | IAM-ELP, IAM-JIT |
| Which web applications have a firewall (WAF), and does it block? | `gcp_cloud_armor_security_policies` | `EVD-GCP-CLOUD-ARMOR-POLICIES` | CNA-RVP, CNA-MAT |
| Which web addresses can workloads reach through the proxy? | `gcp_secure_web_proxy_configuration` | `EVD-GCP-SECURE-WEB-PROXY-CONFIG` | CNA-RNT, CNA-MAT |
| What was built, from which source, and who approved it? | `gcp_cloud_build` | `EVD-GCP-CLOUD-BUILD` | CMT-RMV, CMT-VTD, SVC-VRI |
| Are container images without an attestation blocked? | `gcp_binary_authorization_policy` | `EVD-GCP-BINARY-AUTHORIZATION-POLICY` | SVC-VRI, SCR-MIT |
| Which outside systems can sign in without a key? | `gcp_workload_identity_pools` | `EVD-GCP-WORKLOAD-IDENTITY-POOLS` | IAM-SNU |
| Which organization policies are in force on the project? | `gcp_org_policy_constraints` | `EVD-GCP-ORG-POLICY-CONSTRAINTS` | CNA-EIS, SVC-ACM |
| Are the Firestore databases encrypted with your own key and backed up? | `gcp_firestore_database_configuration` | `EVD-GCP-FIRESTORE-DB-CONFIG` | SVC-SIN, RPL-ABO, CNA-OFA |
| Which Pub/Sub topics use your own encryption key, and where are messages stored? | `gcp_pubsub_topic_configuration` | `EVD-GCP-PUBSUB-TOPIC-CONFIG` | SVC-SIN |
| Which data stores are scanned for sensitive data, and what was found? | `gcp_sensitive_data_protection_configuration` | `EVD-GCP-SENSITIVE-DATA-PROTECTION-CONFIG` | PIY-GIV, SVC-EIS |
| Which uptime checks exist, and do they alert someone? | `gcp_monitoring_uptime_checks` | `EVD-GCP-UPTIME-CHECKS` | CNA-OFA |
| Which resources exist in the project? This one fills an [inventory](../../docs/inventory_fetchers_guide.md). | `gcp_cloud_asset_inventory` | `EVD-GCP-CLOUD-ASSET-INVENTORY` | PIY-GIV |

Google encrypts all stored data by default. For this reason, the encryption fetchers show **which key** protects the data: Google's, or your own (a customer-managed key).

For what each fetcher collects, see the [full list](REFERENCE.md).

## Before you start

- **A project administrator** who can give roles in the project (for example, Owner or Project IAM Admin). This is often not you, so the next section is written for that person.
- **The project ID** of each project that is in scope. It is not always the same as the project name.
- **The gcloud command**, if the fetchers run on a person's computer. [Install the gcloud CLI](https://docs.cloud.google.com/sdk/docs/install).
- **The Google Cloud packages.** The usual install does not include them. Add them one time:

  ```bash
  cd ~/paramify-fetchers
  .venv/bin/pip install -e '.[all,gcp]'
  ```

## Create access

> **For the Google Cloud administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need read-only roles on the projects in scope. The fetchers do not change anything in Google Cloud. They do not read stored files, database contents or the values of secrets.

### Required permissions

Choose one way.

**Google's standard roles.** This is the easy way. These four roles contain every permission that the 19 fetchers in the first table need, and none that can make a change:

| Role | Why it is necessary |
|---|---|
| Security Reviewer (`roles/iam.securityReviewer`) | Lists most resources, and who has access to them |
| Compute Viewer (`roles/compute.viewer`) | Reads the project's Compute settings, such as OS Login |
| Logs Viewer (`roles/logging.viewer`) | Reads the settings of the log router |
| BigQuery Metadata Viewer (`roles/bigquery.metadataViewer`) | Reads the settings of datasets, not the data in them |

These four roles also cover seven of the beta fetchers: Cloud Armor, Secure Web Proxy, Cloud Build, workload identity pools, Firestore, Pub/Sub and uptime checks.

The other beta fetchers need more. Give only the roles for the fetchers that you use:

| Fetcher | Give this role also |
|---|---|
| `gcp_cloud_run_services` | Cloud Run Viewer (`roles/run.viewer`) |
| `gcp_cloud_functions_configuration` | Cloud Run Viewer (`roles/run.viewer`). The newer functions run on Cloud Run. |
| `gcp_api_gateway_configuration` | ApiGateway Viewer (`roles/apigateway.viewer`) |
| `gcp_identity_platform_configuration` | Identity Platform Viewer (`roles/identityplatform.viewer`) |
| `gcp_iap_configuration` | IAP Policy Viewer (`roles/iap.viewer`) and App Engine Viewer (`roles/appengine.appViewer`) |
| `gcp_binary_authorization_policy` | Binary Authorization Policy Viewer (`roles/binaryauthorization.policyViewer`) |
| `gcp_org_policy_constraints` | Organization Policy Viewer (`roles/orgpolicy.policyViewer`) |
| `gcp_sensitive_data_protection_configuration` | DLP Inspect Templates Reader (`roles/dlp.inspectTemplatesReader`) |
| `gcp_cloud_asset_inventory` | Cloud Asset Viewer (`roles/cloudasset.viewer`) and Service Usage Consumer (`roles/serviceusage.serviceUsageConsumer`) |
| `gcp_access_context_manager_levels` | Security Reviewer (`roles/iam.securityReviewer`) on the **organization**, not only on the project |

These roles permit more than the fetchers use. For example, they let the user read log entries.

**A custom role.** This is the least privilege. Save this as `paramify-evidence-role.yaml`. Keep the first group. After it, remove each group that you do not use:

```yaml
title: Paramify Evidence Reader
description: Read-only access for the Paramify GCP fetchers.
stage: GA
includedPermissions:
  # Always: the 19 fetchers in the first table
  - apikeys.keys.list
  - bigquery.datasets.get
  - bigquery.datasets.getIamPolicy
  - cloudkms.cryptoKeyVersions.list
  - cloudkms.cryptoKeys.getIamPolicy
  - cloudkms.cryptoKeys.list
  - cloudkms.keyRings.getIamPolicy
  - cloudkms.keyRings.list
  - cloudkms.locations.list
  - cloudsql.backupRuns.list
  - cloudsql.instances.list
  - cloudsql.users.list
  - compute.backendServices.list
  - compute.disks.list
  - compute.firewallPolicies.list
  - compute.firewalls.list
  - compute.forwardingRules.list
  - compute.globalForwardingRules.list
  - compute.images.get
  - compute.instances.list
  - compute.interconnectAttachments.list
  - compute.networkEndpointGroups.list
  - compute.networks.getEffectiveFirewalls
  - compute.networks.list
  - compute.projects.get
  - compute.regionBackendServices.list
  - compute.routers.list
  - compute.routes.list
  - compute.snapshots.list
  - compute.sslCertificates.list
  - compute.sslPolicies.list
  - compute.subnetworks.list
  - compute.targetHttpProxies.list
  - compute.targetHttpsProxies.list
  - compute.targetSslProxies.list
  - compute.targetVpnGateways.list
  - compute.urlMaps.list
  - compute.vpnGateways.list
  - compute.vpnTunnels.list
  - container.clusters.list
  - dns.managedZones.list
  - dns.policies.list
  - iam.roles.list
  - iam.serviceAccountKeys.list
  - iam.serviceAccounts.getIamPolicy
  - iam.serviceAccounts.list
  - logging.buckets.list
  - logging.logMetrics.list
  - logging.settings.get
  - logging.sinks.list
  - monitoring.alertPolicies.list
  - monitoring.notificationChannels.list
  - resourcemanager.projects.get
  - resourcemanager.projects.getIamPolicy
  - secretmanager.secrets.getIamPolicy
  - secretmanager.secrets.list
  - secretmanager.versions.list
  - storage.buckets.list
  # Cloud Run, Cloud Functions and Identity-Aware Proxy
  - cloudfunctions.functions.getIamPolicy
  - cloudfunctions.functions.list
  - run.locations.list
  - run.revisions.get
  - run.services.get
  - run.services.getIamPolicy
  - run.services.list
  # Identity-Aware Proxy
  - appengine.applications.get
  - appengine.services.list
  - iap.projects.getSettings
  - iap.tunnel.getIamPolicy
  - iap.tunnelDestGroups.getIamPolicy
  - iap.tunnelDestGroups.list
  - iap.tunnelInstances.getIamPolicy
  - iap.tunnelLocations.getIamPolicy
  - iap.tunnelZones.getIamPolicy
  - iap.web.getIamPolicy
  - iap.web.getSettings
  - iap.webServices.getIamPolicy
  - iap.webServices.getSettings
  - iap.webTypes.getIamPolicy
  - iap.webTypes.getSettings
  # API Gateway
  - apigateway.apiconfigs.get
  - apigateway.apiconfigs.list
  - apigateway.apis.list
  - apigateway.gateways.list
  # Identity Platform
  - firebaseauth.configs.get
  - identitytoolkit.tenants.list
  # Cloud Armor
  - compute.backendBuckets.list
  - compute.regionSecurityPolicies.get
  - compute.regionSecurityPolicies.list
  - compute.securityPolicies.get
  - compute.securityPolicies.list
  # Secure Web Proxy
  - networksecurity.authzPolicies.list
  - networksecurity.gatewaySecurityPolicies.list
  - networksecurity.gatewaySecurityPolicyRules.list
  - networksecurity.urlLists.list
  - networkservices.gateways.list
  - networkservices.locations.list
  # Cloud Build and Artifact Registry
  - artifactregistry.locations.list
  - artifactregistry.repositories.list
  - cloudbuild.builds.list
  - cloudbuild.locations.list
  # Binary Authorization
  - binaryauthorization.attestors.list
  - binaryauthorization.policy.get
  # Workload identity pools
  - iam.googleapis.com/workloadIdentityPoolProviders.list
  - iam.googleapis.com/workloadIdentityPools.list
  # Organization policy
  - orgpolicy.constraints.list
  - orgpolicy.policies.list
  - orgpolicy.policy.get
  # Firestore
  - datastore.backupSchedules.list
  - datastore.backups.list
  - datastore.databases.list
  # Pub/Sub
  - pubsub.topics.list
  # Sensitive Data Protection
  - dlp.connections.list
  - dlp.fileStoreProfiles.list
  - dlp.inspectTemplates.get
  - dlp.jobTriggers.list
  - dlp.jobs.list
  - dlp.tableDataProfiles.list
  # Uptime checks
  - monitoring.uptimeCheckConfigs.list
  # Cloud Asset Inventory
  - cloudasset.assets.listResource
  - cloudasset.assets.searchAllResources
  - cloudasset.feeds.list
  - serviceusage.services.use
```

The custom role leaves out `gcp_access_context_manager_levels`, because a role in a project cannot give access to the organization.

We compared these lists with the API calls in the fetchers, Google's documentation and a public list of what each Google role contains. We did not test them on a live project. If a fetcher gets a `403`, the message names the call that failed.

> **Caution:** BigQuery gives no error when `bigquery.datasets.get` is missing. The evidence then shows no datasets, and the run passes. If you use BigQuery, make sure that the evidence lists your datasets.

### 1. Turn on the APIs

The fetchers can only read a service when its API is on in the project. This command turns on all the APIs that they use:

```bash
gcloud services enable --project=PROJECT_ID \
  apikeys.googleapis.com bigquery.googleapis.com cloudkms.googleapis.com \
  cloudresourcemanager.googleapis.com compute.googleapis.com container.googleapis.com \
  dns.googleapis.com iam.googleapis.com logging.googleapis.com \
  monitoring.googleapis.com secretmanager.googleapis.com sqladmin.googleapis.com \
  storage.googleapis.com
```

For the beta fetchers, also turn on the APIs of the services that you use:

```bash
gcloud services enable --project=PROJECT_ID \
  accesscontextmanager.googleapis.com apigateway.googleapis.com appengine.googleapis.com \
  artifactregistry.googleapis.com binaryauthorization.googleapis.com cloudasset.googleapis.com \
  cloudbuild.googleapis.com cloudfunctions.googleapis.com dlp.googleapis.com \
  firestore.googleapis.com iap.googleapis.com identitytoolkit.googleapis.com \
  networksecurity.googleapis.com networkservices.googleapis.com orgpolicy.googleapis.com \
  pubsub.googleapis.com run.googleapis.com
```

You can omit the API of a service that the project does not use. See [Settings and limits](#settings-and-limits) for what the fetchers do then.

### 2. Give the roles

Choose who gets them:

- **A person**, if the fetchers run on their computer: `user:person@example.com`
- **A service account**, if the fetchers run in Google Cloud: `serviceAccount:NAME@PROJECT_ID.iam.gserviceaccount.com`

For the standard roles, run this command one time for each role:

```bash
gcloud projects add-iam-policy-binding PROJECT_ID \
  --member="user:person@example.com" --role="roles/iam.securityReviewer"
```

For a role on the organization, use this command. It needs an administrator of the organization:

```bash
gcloud organizations add-iam-policy-binding ORGANIZATION_ID \
  --member="user:person@example.com" --role="roles/iam.securityReviewer"
```

For the custom role, create it and then give it:

```bash
gcloud iam roles create paramifyEvidenceReader --project=PROJECT_ID --file=paramify-evidence-role.yaml
gcloud projects add-iam-policy-binding PROJECT_ID \
  --member="user:person@example.com" --role="projects/PROJECT_ID/roles/paramifyEvidenceReader"
```

Do this for each project in scope.

Google docs: [Give access to a project](https://docs.cloud.google.com/iam/docs/granting-changing-revoking-access), [Create a custom role](https://docs.cloud.google.com/iam/docs/creating-custom-roles)

### 3. Send back the project IDs

Send the ID of each project. It is not a secret. There is no key to send.

### 4. Sign in

**On a person's computer.** The person who collects runs this command and signs in with their Google account:

```bash
gcloud auth application-default login
```

This is not the same as `gcloud auth login`. The fetchers use only the first one.

**In Google Cloud.** Attach the service account to the place where the fetchers run, for example with [Workload Identity Federation for GKE](https://docs.cloud.google.com/kubernetes-engine/docs/how-to/workload-identity). The fetchers find it automatically. There is nothing to put in `.env`.

Do not use a service account key file. The fetchers ignore `GOOGLE_APPLICATION_CREDENTIALS` when you run them with `paramify run`.

## Test the access

Run this command on the computer that runs the fetchers. Use your own project ID.

```bash
curl -sS -o /dev/null -w "%{http_code}\n" \
  -H "Authorization: Bearer $(gcloud auth application-default print-access-token)" \
  "https://compute.googleapis.com/compute/v1/projects/PROJECT_ID/global/firewalls"
```

| Result | Cause and fix |
|---|---|
| `200` | The sign-in works, and you can read the firewall rules of the project. |
| `401` | You are not signed in. Run `gcloud auth application-default login`. |
| `403` or `404` | The project ID is wrong, the roles are missing, or the Compute Engine API is off. |

This tests one service. The first run tests the others. These are messages that you can see in a run:

| Message | Cause and fix |
|---|---|
| `Your default credentials were not found` | You are not signed in. Run `gcloud auth application-default login`. |
| `No module named 'google'` | The Google Cloud packages are not installed. See [Before you start](#before-you-start). |
| `403` with the name of a call | A permission is missing. Give the role that has it. |
| A message about a quota project | Run `gcloud auth application-default set-quota-project PROJECT_ID`. Your account needs the role Service Usage Consumer on that project. |

## Add it and run it

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `gcp`, press `enter`, and select a fetcher. Press `a` to add it.
3. Press `tab` until the manifest list is active, and select the fetcher.
4. Press `t` for its targets, then `a` to add one. Enter the **project** ID. In **environment**, you can enter a label, for example `prod`. Select **Save**.
5. Add one target for each project. Then press `esc`.
6. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest new gcp     # skip this if you have the manifest
paramify manifest add gcp_firewall_rules -f gcp
paramify manifest add-target gcp_firewall_rules project=my-prod-project environment=prod -f gcp
paramify run manifests/gcp.yaml
```

To add many fetchers at one time, copy an example to the `manifests` folder and change the project IDs: [encryption](../../examples/gcp_data_at_rest.yaml), [platform and logging](../../examples/gcp_platform_posture.yaml), [compute and network](../../examples/gcp_compute_posture.yaml), [databases and secrets](../../examples/gcp_data_platform.yaml), [identity and keys](../../examples/gcp_identity_and_keys.yaml), [serverless and application access](../../examples/gcp_serverless_and_access.yaml), [builds, web firewall and data services](../../examples/gcp_supply_chain_and_guardrails.yaml), or [the resource inventory](../../examples/gcp_asset_inventory.yaml).

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

- **Always set the project.** Without a target, a fetcher reads only the default project of your sign-in.
- **A service that is off.** Most fetchers pass when the API of their service is off, because the project does not use that service. The evidence then has a `skipped_calls` entry that says so. Look for it before you use an empty result as evidence. The fetchers for storage buckets, disks, Cloud SQL encryption, logging, service accounts, custom roles, role bindings and the resource inventory fail instead.
- **Folders and the organization.** Log sinks, custom roles, audit logging, asset feeds and access levels can also be set above the project. To include them, the administrator gives the role Browser (`roles/browser`), and Security Reviewer, at the organization level. Without this, the fetchers record the gap in `skipped_calls` and pass.
- **A service account from a different project.** Some Google APIs then answer for the project of the service account. If its API is off there, the fetcher passes with no data. On the first run, check which project each `skipped_calls` message names. Turn on `cloudasset.googleapis.com` and `accesscontextmanager.googleapis.com` in the project of the service account also.
- **Shared VPC.** Networks, firewall rules and proxies belong to the host project. Add the host project as a target.
- **Changing access.** There is no key to change. When a person leaves, remove their roles.

For how the fetchers record failures, and which API each one calls, see [the details](DETAILS.md).

# GCP

GCP fetchers pull configuration evidence from your GCP projects using the
official Google Cloud client libraries. All fetchers are **read-only** and
authenticate with **Application Default Credentials (ADC)** — there is no static
API token or service-account key file to hand over.

Encryption at rest:

| Fetcher | Evidence | GCP API |
|---------|----------|---------|
| `gcp_persistent_disk_encryption_status` | Persistent disks + snapshots: CMEK vs Google-managed | `compute.disks.aggregatedList`, `compute.snapshots.list` |
| `gcp_cloud_storage_encryption_status` | Buckets: CMEK vs Google-managed + data-protection posture | `storage.buckets.list` |
| `gcp_cloud_sql_encryption_status` | Cloud SQL: CMEK vs Google-managed + backup config | `sqladmin.instances.list` |
| `gcp_kms_key_configuration` | KMS key rings and keys across every location: purpose, protection level (SOFTWARE/HSM/EXTERNAL), rotation period vs the 90-day interval, primary version state, IAM on key and ring | `cloudkms.{locations,keyRings,cryptoKeys}.list` |
| `gcp_bigquery_dataset_configuration` | Datasets: default CMEK, ACL with public grants named per entry, default table expiration, location | `bigquery.datasets.{list,get}` |
| `gcp_secret_manager_configuration` | Secrets: replication policy, per-replica CMEK, rotation schedule and whether overdue, expiry, version state counts, who can read | `secretmanager.secrets.{list,getIamPolicy}`, `versions.list` |

Platform posture:

| Fetcher | Evidence | GCP API |
|---------|----------|---------|
| `gcp_gke_cluster_configuration` | GKE clusters: private nodes/endpoint, network policy, legacy ABAC, Workload Identity, shielded nodes, etcd CMEK, release channel, per node pool auto-upgrade/repair + boot-disk CMEK | `container.clusters.list` |
| `gcp_cloud_logging_configuration` | Log sinks (destination, filter, include_children), log buckets (retention, locked, CMEK), log-router settings, log metrics paired with alert policies | `logging.{sinks,buckets,settings,metrics}`, `monitoring.alertPolicies.list`, `cloudresourcemanager.{projects,folders}.get` |
| `gcp_compute_instance_configuration` | Instances: Shielded VM, Confidential Computing, OS Login + 2FA, serial port, IP forwarding, attached service account and scopes, public IP, deletion protection | `compute.instances.aggregatedList`, `compute.projects.get` |
| `gcp_vpc_network_configuration` | Networks: subnet mode, routing mode, peerings, whether the auto-created `default` network survives; subnets with Private Google Access and flow-log settings | `compute.{networks,subnetworks}.list` |
| `gcp_firewall_rules` | Rules: direction, allow/deny protocol and port ranges, source/destination ranges, target tags and service accounts, priority, logging — derives internet-to-admin-port exposure | `compute.firewalls.list` |
| `gcp_load_balancer_tls_configuration` | HTTPS/SSL proxies and their SSL policies: minimum TLS version, profile, resolved ciphers, and the effective floor for a proxy running Google's permissive default | `compute.target{Https,Ssl}Proxies.list`, `compute.sslPolicies.list` |
| `gcp_dns_configuration` | Managed zones: DNSSEC state and KSK/ZSK algorithms, visibility, query logging, private/forwarding/peering topology, plus DNS policies | `dns.{managedZones,policies}.list` |
| `gcp_cloud_sql_network_configuration` | Cloud SQL boundary: public IP presence, authorized networks, SSL/TLS requirement and minimum version, private connectivity, per-engine security flags | `sqladmin.instances.list` |
| `gcp_cloud_sql_backup_configuration` | Cloud SQL recovery: automated backups and window, per-engine PITR, retention counts and transaction-log days, regional vs zonal, replicas, deletion protection | `sqladmin.instances.list` |

Identity and access:

| Fetcher | Evidence | GCP API |
|---------|----------|---------|
| `gcp_iam_service_accounts` | Service accounts: user- vs system-managed keys with age/expiry, project roles (primitive/admin), who can impersonate each account | `iam.serviceAccounts.{list,keys.list,getIamPolicy}`, `cloudresourcemanager.projects.getIamPolicy` |
| `gcp_iam_policy_bindings` | The project policy read by role and by principal: primitive roles, service accounts with admin grants, `allUsers`/`allAuthenticatedUsers`, out-of-domain and cross-project members, conditional bindings, plus audit configs and their exemptions | `cloudresourcemanager.projects.getIamPolicy` (policy version 3) |
| `gcp_iam_custom_roles` | Project (and readable org) custom roles: launch stage, deleted state, full permission list classified into escalation paths — `*.setIamPolicy`, `serviceAccounts.actAs`, token signing, `roles.update`, key creation | `iam.{projects,organizations}.roles.list` |
| `gcp_api_keys_inventory` | API keys: creation and update time, age against the 90-day interval, API-service restrictions (flagging the `cloudapis.googleapis.com` wildcard) and referrer/IP/app restrictions. No key string is read | `apikeys.projects.locations.keys.list` |

Serverless and application access (beta):

| Fetcher | Evidence | GCP API |
|---------|----------|---------|
| `gcp_cloud_run_services` | Cloud Run services: who can call each, ingress, VPC egress, service account, container images with the digest each serving revision resolved, and the revisions that take traffic | `run.projects.locations.list` (v1), `run.projects.locations.services.{list,getIamPolicy}`, `services.revisions.get` (v2) |
| `gcp_cloud_functions_configuration` | Cloud Functions of both generations: runtime, base image update policy, last deploy, ingress, VPC egress, service account, who can invoke | `cloudfunctions.projects.locations.functions.{list,getIamPolicy}` (v2), `run.projects.locations.services.{get,getIamPolicy}` |
| `gcp_api_gateway_configuration` | For each API config a gateway serves: whether every operation needs an API key or JWT and whether each backend address uses HTTPS. The OpenAPI document is not stored, only its SHA-256 and the facts read from it | `apigateway.projects.locations.{gateways,apis}.list`, `apis.configs.{list,get}` |
| `gcp_identity_platform_configuration` | Sign-in methods and identity providers for the project and each tenant, whether password sign-in is off, MFA state. No client secret, key or certificate is written | `identitytoolkit.projects.getConfig`, `projects.{defaultSupportedIdpConfigs,inboundSamlConfigs,oauthIdpConfigs,tenants}.list` (v2) |
| `gcp_iap_configuration` | Which backend services, Cloud Run services and App Engine services sit behind Identity-Aware Proxy, who may pass it, and who may open tunnels | `iap.{getIamPolicy,getIapSettings}`, `iap.projects.iap_tunnel.locations.destGroups.list`, `compute.backendServices.aggregatedList`, `compute.instances.aggregatedList`, `run` and `appengine` lists |
| `gcp_access_context_manager_levels` | The organization's access levels with their device, network and identity conditions, and the user access bindings and service perimeters that require them | `accesscontextmanager.accessPolicies.{list,accessLevels.list,servicePerimeters.list}`, `organizations.gcpUserAccessBindings.list`, `cloudresourcemanager.projects.getAncestry` |

Supply chain, inventory and guardrails (beta):

| Fetcher | Evidence | GCP API |
|---------|----------|---------|
| `gcp_cloud_build` | Triggers and their approval requirement, builds of the last 30 days with source commit, pushed image digests and approval result, Artifact Registry repositories with tag immutability | `cloudbuild.projects.locations.{triggers,builds}.list` (v1), `cloudbuild.projects.locations.list` (v2), `artifactregistry.projects.locations.{list,repositories.list}` |
| `gcp_binary_authorization_policy` | Whether the project policy blocks images without attestations, its admission rules, exempt image patterns, each attestor's note and public key ids | `binaryauthorization.projects.getPolicy`, `projects.attestors.list` |
| `gcp_workload_identity_pools` | Workload identity pools and providers: issuer, allowed audiences, attribute mapping and condition; names providers that accept any token from their issuer | `iam.projects.locations.workloadIdentityPools.{list,providers.list}` |
| `gcp_cloud_asset_inventory` | **Inventory fetcher** (`kind: inventory`): every resource in the project with type, location, labels and state, keyed by full resource name (`id_scheme: gcp-full-resource-name`); also the asset feeds | `cloudasset.assets.list`, `cloudasset.searchAllResources`, `cloudasset.feeds.list` |
| `gcp_org_policy_constraints` | The organization policy in force on the project after inheritance for a watch list of 20 security constraints (resource locations, public access prevention, service account keys and more) | `orgpolicy.projects.{constraints.list,policies.list,policies.getEffectivePolicy}` (v2) |

Data and availability (beta):

| Fetcher | Evidence | GCP API |
|---------|----------|---------|
| `gcp_firestore_database_configuration` | Firestore databases: CMEK vs Google-managed, point-in-time recovery, location, backup schedules and backups, and which databases lack a key, a schedule or a recent backup | `firestore.projects.databases.{list,backupSchedules.list}`, `projects.locations.backups.list` |
| `gcp_pubsub_topic_configuration` | Pub/Sub topics: CMEK vs Google-managed and the regions allowed to store messages | `pubsub.projects.topics.list` |
| `gcp_monitoring_uptime_checks` | Uptime checks with target, period and regions, and which checks an enabled alerting policy with a working notification channel watches | `monitoring.projects.{uptimeCheckConfigs,alertPolicies,notificationChannels}.list` |
| `gcp_sensitive_data_protection_configuration` | Sensitive Data Protection scheduled and discovery scans, the data stores and information types they cover, when they last ran, finding counts by information type | `dlp.projects.locations.{jobTriggers,discoveryConfigs,connections,dlpJobs,tableDataProfiles,fileStoreDataProfiles}.list`, `inspectTemplates.get` |
| `gcp_secure_web_proxy_configuration` | Secure Web Proxy gateways with their security policy, allow and deny rules and URL lists, or that no proxy exists | `networkservices.projects.locations.{list,gateways.list}`, `networksecurity.projects.locations.{gatewaySecurityPolicies,gatewaySecurityPolicies.rules,urlLists,authzPolicies}.list` |
| `gcp_cloud_armor_security_policies` | Cloud Armor security policies with their rules in evaluation order, which WAF rules block or are only in preview, and the internet-facing backends with no policy or no blocking WAF rule | `compute.securityPolicies.{aggregatedList,get}`, `compute.regionSecurityPolicies.get`, `compute.{backendServices,backendBuckets}.aggregatedList` |

Ten of the first 19 fetchers are at 0.2.0. Every 0.1.0 field keeps its name and meaning; the additions are:

| Fetcher (0.2.0) | Added evidence | Added API calls |
|-----------------|----------------|-----------------|
| `gcp_load_balancer_tls_configuration` | Forwarding rules, plain HTTP front ends and whether they redirect to HTTPS, certificates with type, status and expiry, backend services with protocol, Cloud Armor and IAP | `compute.{forwardingRules,targetHttpProxies,urlMaps,sslCertificates,backendServices,networkEndpointGroups}.aggregatedList`, `compute.globalForwardingRules.list` |
| `gcp_firewall_rules` | Network firewall policies (global and regional) and, per network, the hierarchical and network policy rules in effect | `compute.networkFirewallPolicies.aggregatedList`, `compute.networks.{list,getEffectiveFirewalls}` |
| `gcp_vpc_network_configuration` | Peering details, routes, VPN tunnels and gateways, Cloud Routers with BGP peers and NAT, VLAN attachments | `compute.routes.list`, `compute.{vpnTunnels,vpnGateways,targetVpnGateways,routers,interconnectAttachments}.aggregatedList` |
| `gcp_compute_instance_configuration` | The image each boot disk was created from and its age and deprecation state, and how each instance starts its workload | `compute.disks.aggregatedList`, `compute.images.get` |
| `gcp_cloud_logging_configuration` | Notification channels (recipient masked to its domain) and, per alert policy, whether a channel can deliver | `monitoring.projects.notificationChannels.list` |
| `gcp_iam_policy_bindings` | Audit log configuration on each parent folder and the organization, and the effective configuration after inheritance | `cloudresourcemanager.{folders,organizations}.getIamPolicy` |
| `gcp_cloud_sql_network_configuration` | Database users of each instance with type and password policy state. No password or hash is read | `sql.users.list` |
| `gcp_cloud_sql_backup_configuration` | The 30 most recent backup runs per instance with status, times, location and key, and the age of the latest successful backup | `sql.backupRuns.list` |
| `gcp_cloud_storage_encryption_status` | Retention policy lock, lifecycle rules, soft delete retention, default event-based hold | none |
| `gcp_kms_key_configuration` | Every version of each key with state, algorithm and creation and destruction times | `cloudkms.projects.locations.keyRings.cryptoKeys.cryptoKeyVersions.list` |

> **Status of the beta fetchers and the 0.2.0 additions: built and tested against
> Google's published API descriptions, not yet run against a live project.** The
> tests serve canned answers through the real client code and check every method,
> parameter, response field, enum value and OAuth scope against the API
> description. What they cannot show is how a real project answers: which
> permission a call needs in practice, what an unset setting returns, and how
> many calls a large project takes. Treat the first live run of each as the
> verification, and read `metadata.skipped_calls` and `metadata.api_failures` in
> its output before trusting a clean summary.

> **Status of the first 19 fetchers at 0.1:** all 19 have been run against a live project and exit 0.
> The CMEK-vs-Google-managed contrast that the validators depend on is confirmed
> for Cloud Storage, persistent disks, BigQuery, Secret Manager and Cloud SQL, as
> are the finding paths for open firewall rules, weak TLS proxies, default
> service accounts, privilege-escalating custom roles, never-expiring
> service-account keys and unrestricted API keys.
>
> Two caveats remain. **The least-privilege permission list below is still
> unverified** — the live run used an owner-level account, not the custom role,
> so treat the table as a best determination and reconcile it against a real
> least-privilege run (any 403 is a permission to add). And a few fields have
> only ever returned their negative case, because the test project has no
> positive one to report: GKE private nodes, private control plane, master
> authorized networks, Binary Authorization, etcd CMEK and boot-disk CMEK, plus
> Cloud SQL minimum TLS version and database security flags.

## The one thing to get right

On GCP, **persistent disks, Cloud Storage, and Cloud SQL are all encrypted at
rest by default** with Google-managed keys. A validator asking "is it encrypted:
true?" can never fail — worthless evidence. These fetchers instead capture what
actually varies: **CMEK vs Google-managed** (`kms_key_name` present or not),
**which key**, **rotation**, **location**, and **protection level**. Write
validators against those fields, not against `encrypted: true`.

The same rule shapes the posture fetchers: they report the fields that differ
between a hardened and a default configuration (legacy ABAC on/off, a locked log
bucket, a user-managed key's age), not facts that are true of every project.

## Prerequisites

1. **Enable the APIs** in each project you collect from:
   ```bash
   gcloud services enable \
     compute.googleapis.com \
     storage.googleapis.com \
     sqladmin.googleapis.com \
     cloudkms.googleapis.com \
     container.googleapis.com \
     logging.googleapis.com \
     monitoring.googleapis.com \
     iam.googleapis.com \
     cloudresourcemanager.googleapis.com
   ```
   The beta fetchers each need their own API, in the project they read. One that
   is off is recorded as "API not enabled" and the run exits 0, except where
   noted:
   ```bash
   gcloud services enable \
     run.googleapis.com \
     cloudfunctions.googleapis.com \
     apigateway.googleapis.com \
     identitytoolkit.googleapis.com \
     iap.googleapis.com \
     accesscontextmanager.googleapis.com \
     cloudbuild.googleapis.com \
     artifactregistry.googleapis.com \
     binaryauthorization.googleapis.com \
     cloudasset.googleapis.com \
     orgpolicy.googleapis.com \
     firestore.googleapis.com \
     pubsub.googleapis.com \
     dlp.googleapis.com \
     networkservices.googleapis.com \
     networksecurity.googleapis.com
   ```
   Enable only the ones for services the project uses. Three exceptions:
   `gcp_cloud_asset_inventory` fails when `cloudasset.googleapis.com` is off (an
   inventory is all or nothing), `gcp_iap_configuration` fails when
   `cloudresourcemanager.googleapis.com` is off, and
   `accesscontextmanager.googleapis.com` and `cloudasset.googleapis.com` must be
   on in the project the credential's calls are counted against, which for a
   service account is normally the service account's own project.

   `container.googleapis.com` is the exception you can skip: a project that runs
   no GKE records "API not enabled" as evidence (`metadata.skipped_calls`,
   `summary.gke_api_readable: false`) and still exits 0, because GCP answers a
   never-enabled service with a 403 rather than an empty list.
2. **Python deps.** The top-level `requirements.txt` carries every client the
   category needs — `pip install -r requirements.txt` is enough. Cloud SQL Admin
   and Cloud DNS have no stable GAPIC client, so they go through the discovery
   client (`google-api-python-client`); `google-auth` comes transitively. One
   name to watch: the Secret Manager distribution is hyphenated
   (`google-cloud-secret-manager`) while its import is
   `google.cloud.secretmanager`, so `pip install google-cloud-secretmanager`
   fails with "no matching distribution".

## Credential setup (ADC — no key files)

We deliberately do **not** use exported service-account JSON keys
(`GOOGLE_APPLICATION_CREDENTIALS`). Use one of the two ADC paths:

### Option A: Local workstation — `gcloud` ADC
```bash
gcloud auth application-default login
gcloud auth application-default print-access-token   # should print a token
```
This writes the well-known ADC file under `~/.config/gcloud/`. The runner
inherits `HOME`, so the client libraries find it automatically. `CLOUDSDK_CONFIG`
relocates that file if you keep the gcloud config elsewhere.

> Note: `gcloud auth login` (Option in the env-setup guide) and `gcloud auth
> application-default login` are **separate** credentials — `gcloud` uses one,
> the client libraries use the other. Forgetting the second is the usual cause of
> "works in gcloud, 403s in Python."

### Option B: In-cluster — GKE Workload Identity (recommended)
Bind a Kubernetes service account to a GCP service account with the read-only
role below. The client libraries reach the GKE metadata server automatically —
**nothing to wire**, no env var, no key file.

## Required read-only permissions (least privilege)

Per the brief, use a **custom role**, not `roles/viewer`. Only these permissions
are needed:

| Permission | Used by |
|------------|---------|
| `compute.disks.list` | persistent disks |
| `compute.snapshots.list` | snapshots |
| `storage.buckets.list` | Cloud Storage |
| `storage.buckets.get` | Cloud Storage (bucket metadata; include if `list` alone under-populates the encryption block) |
| `cloudsql.instances.list` | Cloud SQL |
| `cloudkms.keyRings.list` | KMS |
| `cloudkms.cryptoKeys.list` | KMS |
| `cloudkms.locations.list` | KMS (enumerate locations) — ⚠ **verify; if denied, set `GCP_KMS_LOCATIONS` to skip enumeration (see note below)** |
| `container.clusters.list` | GKE clusters |
| `logging.sinks.list` | log sinks |
| `logging.buckets.list` | log buckets |
| `logging.settings.get` | log-router CMEK / storage location |
| `logging.logMetrics.list` | log-based metrics |
| `monitoring.alertPolicies.list` | alert policies paired with those metrics |
| `iam.serviceAccounts.list` | service accounts |
| `iam.serviceAccountKeys.list` | their keys (metadata only — never key material) |
| `iam.serviceAccounts.getIamPolicy` | who can impersonate each service account |
| `resourcemanager.projects.getIamPolicy` | project role bindings |
| `resourcemanager.projects.get` | the project's ancestry (for org/folder sinks) |

The posture rows are **unverified against a live least-privilege run** — see the
status note at the top. Two of them are also optional by design: the ancestry
walk (`resourcemanager.projects.get`, `resourcemanager.folders.get`) and the
ancestor sink listing are tolerated when denied, so a project-scoped role
collects project-level logging evidence and records the gap in
`metadata.skipped_calls` rather than failing.

Create the role and bind it (project-level; repeat per project or set at the org):

```bash
cat > paramify-evidence-role.yaml <<'YAML'
title: "Paramify Evidence Reader (encryption at rest)"
description: "Read-only access for Paramify encryption-at-rest fetchers."
stage: "GA"
includedPermissions:
  - compute.disks.list
  - compute.snapshots.list
  - storage.buckets.list
  - storage.buckets.get
  - cloudsql.instances.list
  - cloudkms.keyRings.list
  - cloudkms.cryptoKeys.list
  - cloudkms.locations.list        # ⚠ verify — remove if unrecognized (see note)
  # Platform posture — ⚠ not yet confirmed against a live run
  - container.clusters.list
  - logging.sinks.list
  - logging.buckets.list
  - logging.settings.get
  - logging.logMetrics.list
  - monitoring.alertPolicies.list
  - iam.serviceAccounts.list
  - iam.serviceAccountKeys.list
  - iam.serviceAccounts.getIamPolicy
  - resourcemanager.projects.get
  - resourcemanager.projects.getIamPolicy
YAML

gcloud iam roles create paramifyEvidenceReader \
  --project="$PROJECT_ID" --file=paramify-evidence-role.yaml

# Bind to the service account the fetchers run as (Workload Identity SA or dev SA)
gcloud projects add-iam-policy-binding "$PROJECT_ID" \
  --member="serviceAccount:evidence-reader@$PROJECT_ID.iam.gserviceaccount.com" \
  --role="projects/$PROJECT_ID/roles/paramifyEvidenceReader"
```

> **⚠ Verify the permission list by testing it.** This list is my best
> determination from the API calls each fetcher makes; I could not confirm every
> permission string against a live least-privilege run. The honest way (from the
> env-setup guide): create the role, grant it to a service account, run the
> fetchers under it, and treat any **403** as a permission to add and any unused
> permission as one to remove. In particular, confirm whether KMS location
> enumeration needs `cloudkms.locations.list` — if that string is rejected or the
> enumeration still 403s, either set `GCP_KMS_LOCATIONS` (comma-separated, e.g.
> `us-central1,us`) so the fetcher skips `locations.list` and scans only those
> locations, or grant the predefined `roles/cloudkms.viewer` as the safe fallback.
>
> **`GCP_KMS_LOCATIONS` is not read by the current code.** `gcp_kms_key_configuration`
> always calls `locations.list`, so the first of the two options above does
> nothing today; use `roles/cloudkms.viewer` if that call is denied.
>
> Broad predefined fallbacks (looser than least privilege) if you need to unblock
> a demo fast: `roles/compute.viewer`, `roles/cloudsql.viewer`,
> `roles/cloudkms.viewer`, and `roles/storage.admin` (there is no narrow
> bucket-metadata read role). For the posture fetchers the nearest predefined
> roles are `roles/container.clusterViewer`, `roles/logging.admin` (the read-only
> logging roles do not all cover `settings.get`), `roles/monitoring.viewer` and
> `roles/iam.securityReviewer` — each still to be confirmed against a real run.
> Prefer the custom role for the actual package.

## Permissions for the beta fetchers and the 0.2.0 additions

None of these has been checked against a live least-privilege run. The
permission names come from Google's IAM reference pages for each method; where a
page did not name one it is marked. Each fetcher's `fetcher.yaml` carries the
same text under `Access:`.

| Fetcher | Access it needs |
|---------|-----------------|
| `gcp_cloud_run_services` | The run.locations.list, run.services.list, run.services.getIamPolicy and run.revisions.get permissions on the project, which the Cloud Run Viewer role (roles/run.viewer) holds. |
| `gcp_cloud_functions_configuration` | The cloudfunctions.functions.list and cloudfunctions.functions.getIamPolicy permissions on the project, which the Cloud Functions Viewer role (roles/cloudfunctions.viewer) holds. For 2nd gen functions also run.services.get and run.services.getIamPolicy, which the Cloud Run Viewer role (roles/run.viewer) holds. |
| `gcp_api_gateway_configuration` | The apigateway.gateways.list, apigateway.apis.list, apigateway.apiconfigs.list and apigateway.apiconfigs.get permissions on the project, which the ApiGateway Viewer role (roles/apigateway.viewer) holds. |
| `gcp_identity_platform_configuration` | The firebaseauth.configs.get and identitytoolkit.tenants.list permissions on the project, which the Identity Platform Viewer role (roles/identityplatform.viewer) holds. |
| `gcp_iap_configuration` | On the project: resourcemanager.projects.get, resourcemanager.projects.getIamPolicy, compute.backendServices.list, compute.regionBackendServices.list, compute.instances.list, run.locations.list, run.services.list, appengine.applications.get, appengine.services.list, iap.tunnelDestGroups.list, the IAP policy reads (iap.web.getIamPolicy, iap.webTypes.getIamPolicy, iap.webServices.getIamPolicy, iap.tunnel.getIamPolicy, iap.tunnelZones.getIamPolicy, iap.tunnelInstances.getIamPolicy, iap.tunnelLocations.getIamPolicy, iap.tunnelDestGroups.getIamPolicy) and the IAP settings reads (iap.projects.getSettings, iap.web.getSettings, iap.webTypes.getSettings, iap.webServices.getSettings). Security Reviewer (roles/iam.securityReviewer) holds the IAP policy reads and IAP Settings Admin (roles/iap.settingsAdmin) or Viewer holds the settings reads. An API that answers not enabled for a project other than the one being read, such as the project the credentials belong to, fails the run: that answer says nothing about this project. |
| `gcp_access_context_manager_levels` | On the project: resourcemanager.projects.get, to find the organization above it. On that organization: accesscontextmanager.policies.list, accesscontextmanager.accessLevels.list and accesscontextmanager.servicePerimeters.list, which Access Context Manager Reader (roles/accesscontextmanager.policyReader) holds, and accesscontextmanager.gcpUserAccessBindings.list, which Cloud Access Binding Reader (roles/accesscontextmanager.gcpAccessReader) holds; Security Reviewer (roles/iam.securityReviewer) on the organization holds all four. Without the organization roles the run still succeeds: each read the organization denies is listed under metadata.skipped_calls and its readable field below is false, so nothing read is not the same as nothing defined. A read refused for another reason fails the run: a token scope the API does not accept, the calling project, billing, quota or a service perimeter. |
| `gcp_cloud_build` | The cloudbuild.builds.list and cloudbuild.locations.list permissions on the project, which the Cloud Build Viewer role (roles/cloudbuild.builds.viewer) holds, and the artifactregistry.locations.list and artifactregistry.repositories.list permissions, which the Artifact Registry Reader role (roles/artifactregistry.reader) holds. |
| `gcp_binary_authorization_policy` | The binaryauthorization.policy.get and binaryauthorization.attestors.list permissions on the project, which the Binary Authorization Policy Viewer role (roles/binaryauthorization.policyViewer) and the Binary Authorization Attestor Viewer role (roles/binaryauthorization.attestorsViewer) hold between them. |
| `gcp_workload_identity_pools` | The iam.workloadIdentityPools.list and iam.workloadIdentityPoolProviders.list permissions on the project, which the IAM Workload Identity Pool Viewer role (roles/iam.workloadIdentityPoolViewer) holds. |
| `gcp_cloud_asset_inventory` | The cloudasset.assets.listResource, cloudasset.assets.searchAllResources and cloudasset.feeds.list permissions on the project, and serviceusage.services.use on the project the credential's calls are counted against; the Cloud Asset Viewer role (roles/cloudasset.viewer) holds the first two, and cloudasset.feeds.list needs a custom role. Optional: cloudasset.feeds.list on the folders and organization above the project; without it, feeds set there are not listed and ancestor_feeds_readable is false. |
| `gcp_org_policy_constraints` | The orgpolicy.constraints.list, orgpolicy.policies.list and orgpolicy.policy.get permissions on the project, which the Organization Policy Viewer role (roles/orgpolicy.policyViewer) holds. |
| `gcp_firestore_database_configuration` | Three permissions on the project: datastore.databases.list, which the roles/datastore.viewer role holds; datastore.backupSchedules.list, which the roles/datastore.backupSchedulesViewer role holds; and datastore.backups.list, which the roles/datastore.backupsViewer role holds. The roles/datastore.viewer role alone does not hold the last two. |
| `gcp_pubsub_topic_configuration` | The pubsub.topics.list permission on the project, which the Pub/Sub Viewer role (roles/pubsub.viewer) holds. |
| `gcp_monitoring_uptime_checks` | Three permissions on the project: monitoring.uptimeCheckConfigs.list, monitoring.alertPolicies.list and monitoring.notificationChannels.list. The roles/monitoring.viewer role holds all three. |
| `gcp_sensitive_data_protection_configuration` | The dlp.jobTriggers.list (which also covers discovery configurations), dlp.connections.list, dlp.jobs.list, dlp.tableDataProfiles.list, dlp.fileStoreProfiles.list and dlp.inspectTemplates.get permissions on the project, which the DLP Viewer role (roles/dlp.viewer) holds. Optional: dlp.inspectTemplates.get on another project or the organization, for a scan that names a template kept there; without it, that template is listed as not readable and its information types are missing from info_types_scanned. |
| `gcp_secure_web_proxy_configuration` | The networkservices.locations.list and networkservices.gateways.list permissions on the project. When the project has a Secure Web Proxy gateway, also networksecurity.gatewaySecurityPolicies.list, networksecurity.gatewaySecurityPolicyRules.list, networksecurity.urlLists.list and networksecurity.authzPolicies.list. A custom role that holds only these permissions is enough. |
| `gcp_cloud_armor_security_policies` | The compute.securityPolicies.list, compute.securityPolicies.get, compute.regionSecurityPolicies.list, compute.regionSecurityPolicies.get, compute.backendServices.list, compute.regionBackendServices.list and compute.backendBuckets.list permissions on the project. The Compute Viewer role (roles/compute.viewer) is the nearest predefined role; a custom role that holds only these permissions is narrower. |

The 0.2.0 versions call more than their 0.1.0 versions did. **A role built from
the list above for 0.1.0 fails these fetchers until the new permissions are
added:**

| Fetcher (0.2.0) | New permission | If it is missing |
|-----------------|----------------|------------------|
| `gcp_cloud_logging_configuration` | `monitoring.notificationChannels.list` | run fails |
| `gcp_compute_instance_configuration` | `compute.disks.list`; `compute.images.get` on each image's project | disk list refused: run fails. An image in another project that cannot be read is recorded as not readable and the run passes |
| `gcp_cloud_sql_network_configuration` | `cloudsql.users.list` | run fails |
| `gcp_cloud_sql_backup_configuration` | `cloudsql.backupRuns.list` | run fails |
| `gcp_kms_key_configuration` | `cloudkms.cryptoKeyVersions.list` (and, as in 0.1.0, `cloudkms.keyRings.getIamPolicy`, `cloudkms.cryptoKeys.getIamPolicy`, which the table above leaves out) | run fails |
| `gcp_load_balancer_tls_configuration` | `compute.forwardingRules.list`, `compute.globalForwardingRules.list`, `compute.targetHttpProxies.list`, `compute.urlMaps.list` (name by Google's naming rule, not read from a page), `compute.sslCertificates.list`, `compute.backendServices.list`, `compute.networkEndpointGroups.list` | run fails |
| `gcp_firewall_rules` | `compute.firewallPolicies.list`, `compute.networks.list`, `compute.networks.getEffectiveFirewalls` | run fails |
| `gcp_vpc_network_configuration` | `compute.routes.list`, `compute.vpnTunnels.list`, `compute.vpnGateways.list`, `compute.targetVpnGateways.list`, `compute.routers.list`, `compute.interconnectAttachments.list` | run fails |
| `gcp_iam_policy_bindings` | `resourcemanager.folders.get`, `resourcemanager.folders.getIamPolicy`, `resourcemanager.organizations.getIamPolicy`, each above the project | recorded in `metadata.skipped_calls`, run passes, inherited audit settings read as not readable |
| `gcp_cloud_storage_encryption_status` | none | |

`roles/compute.viewer` holds every Compute permission above.

## OAuth scopes

A service account token carries exactly the OAuth scopes the fetcher asks for,
and an API refuses a token whose scopes its method does not list, with a 403
`ACCESS_TOKEN_SCOPE_INSUFFICIENT`, whatever IAM roles the account holds.
`cloud-platform.read-only` is listed by few methods, so each fetcher that calls
one outside that set names its own scopes (`SCOPES` in its `fetcher.py`):
`compute.readonly`, `monitoring.read`, `container.read-only`, `run.readonly`,
`cloudkms`, or `cloud-platform` where the API offers nothing narrower. Fetchers
whose methods all list `cloud-platform.read-only` still use it. A scope decides
which APIs a token may call. What the identity may do there is still decided by
its IAM role, so keep the role read-only. `tests/test_gcp_scopes.py` checks every
fetcher's scopes against Google's API descriptions.

`GCP_AUTH_SCOPES` (comma or space separated, short names allowed, for example
`cloud-platform`) replaces every fetcher's scopes for a run. It is there for the
case where a real API disagrees with its description. When set, the evidence says
so in `metadata.auth_scopes_override`.

## Wiring into a manifest

GCP fetchers declare **no secrets** — ADC flows through the credential chain, not
the manifest. Fanout is per project; `environment` labels each project's evidence.

```bash
paramify manifest add gcp_kms_key_configuration
paramify manifest add-target gcp_kms_key_configuration project=my-prod-project environment=prod
paramify validate manifest.yaml
paramify run manifest.yaml
```

Eight ready-to-edit manifests, split by theme rather than by wiring — merge them
into one run if you prefer:

- [`examples/gcp_data_at_rest.yaml`](../../examples/gcp_data_at_rest.yaml) — the
  encryption-at-rest fetchers.
- [`examples/gcp_platform_posture.yaml`](../../examples/gcp_platform_posture.yaml)
  — GKE cluster configuration, Cloud Logging configuration, IAM service accounts.
- [`examples/gcp_compute_posture.yaml`](../../examples/gcp_compute_posture.yaml)
  — instances, firewall rules, VPC networks, load-balancer TLS.
- [`examples/gcp_data_platform.yaml`](../../examples/gcp_data_platform.yaml)
  — BigQuery, Secret Manager, Cloud SQL network and backup configuration.
- [`examples/gcp_identity_and_keys.yaml`](../../examples/gcp_identity_and_keys.yaml)
  — IAM policy bindings, custom roles, KMS keys, DNS, API keys.
- [`examples/gcp_serverless_and_access.yaml`](../../examples/gcp_serverless_and_access.yaml):
  Cloud Run, Cloud Functions, API Gateway, Identity Platform, IAP, Access
  Context Manager.
- [`examples/gcp_supply_chain_and_guardrails.yaml`](../../examples/gcp_supply_chain_and_guardrails.yaml):
  Cloud Build, Binary Authorization, workload identity pools, organization
  policy, Firestore, Pub/Sub, uptime checks, Sensitive Data Protection, Secure
  Web Proxy.
- [`examples/gcp_asset_inventory.yaml`](../../examples/gcp_asset_inventory.yaml):
  the Cloud Asset Inventory fetcher as an inventory pipeline.

## Per-fetcher env vars

| Var | Purpose | Declared in |
|-----|---------|-------------|
| `GOOGLE_CLOUD_PROJECT` | Project to collect from (optional — falls back to the ADC default project) | `target_schema.project` |
| `GCP_ENVIRONMENT` | Environment label (prod / preprod) written into the evidence metadata | `target_schema.environment` |
| `EVIDENCE_DIR` | Output directory (defaults to `./evidence`) | runner-set |
| `FETCHER_STATUS_FILE` | Where a failing fetcher writes its reason (`{error, code}`) | runner-set |
| `CLOUDSDK_CONFIG` | Optional: relocate the gcloud/ADC config dir | platform `passthrough_env` |
| `GCP_AUTH_SCOPES` | Optional: replace every fetcher's OAuth scopes for this run (see OAuth scopes) | platform `passthrough_env` |
| `GCP_ORGANIZATION_DOMAIN` | `gcp_iam_policy_bindings`: the organization's primary domain, to tell inside members from outside ones | `config_schema.organization_domain` |
| `GCP_ASSET_TYPE_EXCLUSIONS` | `gcp_cloud_asset_inventory`: asset types to leave out, comma-separated glob patterns | `config_schema.asset_type_exclusions` |
| `GCP_ASSET_OWNER_LABEL_KEY` | `gcp_cloud_asset_inventory`: the label key that names who is responsible for a resource | `config_schema.owner_label_key` |
| `GCP_ASSET_CRITICALITY_LABEL_KEY` | `gcp_cloud_asset_inventory`: the label key that marks a critical resource | `config_schema.criticality_label_key` |
| `GCP_ORG_POLICY_EXTRA_CONSTRAINTS` | `gcp_org_policy_constraints`: more constraint ids to read besides the watch list | `config_schema.extra_constraints` |
| `GCP_CLOUD_BUILD_DAYS_BACK` | `gcp_cloud_build`: days of builds to collect (default 30) | `config_schema.days_back` |
| `GCP_CLOUD_BUILD_MAX_BUILDS` | `gcp_cloud_build`: most builds to keep, newest first (default 500) | `config_schema.max_builds` |
| `GCP_CLOUD_BUILD_REGIONS` | `gcp_cloud_build`: regions to read besides global; unset reads every region Cloud Build lists | `config_schema.regions` |
| `GCP_DLP_LOCATIONS` | `gcp_sensitive_data_protection_configuration`: locations to read; unset reads every documented location (6 list calls each) | `config_schema.locations` |
| `GCP_DLP_JOB_LOOKBACK_DAYS` | `gcp_sensitive_data_protection_configuration`: days of inspection jobs to read (default 90) | `config_schema.job_lookback_days` |

## Output & failure semantics

- One envelope per target (`aggregation: per_target`); the file name carries a
  sanitized project id.
- Output is **deterministic** — resource lists are sorted by a stable id and the
  JSON is written with sorted keys, so re-runs are byte-stable and regex
  validators stay quiet.
- **Partial failure never looks like success.** Any failed API call is recorded
  in `payload.metadata.api_failures`, sets `payload.metadata.partial_failure:
  true`, and exits non-zero — so the runner marks that target's envelope
  `status: failed`. One inaccessible project of five does not silently exit 0.
- **A failing run says why.** On the way out it writes a one-line reason and a
  category to `$FETCHER_STATUS_FILE` (`{"error": "...", "code":
  "auth_failed"}`), which the runner masks for secrets and puts in the envelope's
  `metadata.error` — the field Paramify shows whoever is triaging. Codes come from
  the contract's fixed set; `gcp_common.Collector.failure_report()` picks the
  unanimous cause (expired ADC ⇒ `auth_failed`) or `partial_failure` when the
  causes disagree. The exit code stays binary. Writing is a no-op when the env var
  is unset, so running a fetcher by hand is unchanged.
- **"Not enabled" is evidence, not failure.** A call that fails because the API
  was never enabled on the project, or because a read above the project (the
  org/folder ancestry) is outside the granted role, is recorded in
  `payload.metadata.skipped_calls` and does **not** fail the run. That key is
  absent entirely when nothing was skipped.
- **A count of zero is only a finding when the list behind it was read.** When
  a list fails or is skipped, its counts read 0 and its lists are empty, the
  same as a project with nothing in it. Every summary carries a readable flag for
  each list (`cloud_run_api_readable`, `boot_disks_readable`,
  `project_policies_readable` and so on), and a verdict that could not be worked
  out is `null`, not `false`. **A validator must require the readable flag to be
  true, or `metadata.partial_failure` to be false, alongside the count it
  checks.**
- **"API not enabled" names a project, and it may not be the one being read.**
  With a service account from another project, some Google APIs answer for the
  service account's own project. Such an answer is recorded as a skipped call
  and the run exits 0 with nothing collected. `gcp_iap_configuration` tells the
  two apart and fails; the other fetchers do not yet. On a first run, read each
  `metadata.skipped_calls[].message` and check the project it names.
- **Evidence is per project.** Resources that live elsewhere are not in a
  project's evidence: Shared VPC networks, firewall rules and proxies belong to
  the host project, so a service project reads as having none. Add the host
  project as a target.
- `environment` lives in `payload.metadata.environment`. The runner-built
  envelope schema has no `environment` field, so it is carried in the payload
  alongside `project` rather than in the envelope wrapper.

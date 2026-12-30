# GCP fetchers: details

For a person who investigates a result or writes a validator. To set up GCP, see the [GCP page](README.md).

## Which API each fetcher calls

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

Ten of the first 19 fetchers are at 0.2.0 or later. Every 0.1.0 field keeps its name and meaning; the additions are:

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

The permissions that 0.2.0 added are in the role and the custom role on the [GCP page](README.md#required-permissions). A custom role made for 0.1.0 fails these fetchers until you add them. There are two exceptions: `gcp_cloud_storage_encryption_status` makes no new call, and `gcp_iam_policy_bindings` records a refused read above the project in `skipped_calls` and passes. For `gcp_compute_instance_configuration`, an image in another project that cannot be read is recorded, and the run passes.

## What was tested

**Beta fetchers and the 0.2.0 additions: not yet run on a live project.** The tests give canned answers to the real client code, and check every method, parameter, response field, enum value and OAuth scope against Google's API descriptions. They cannot show which permission a call needs in practice, what an unset setting returns, or how many calls a large project takes. Read `metadata.skipped_calls` and `metadata.api_failures` in the first live run of each.

**The first 19 fetchers, at 0.1.** All 19 were run against a live project with an owner-level account, and passed. The lists of permissions on the GCP page were compared with Google's documentation, but not run.

A few fields have only given their negative case, because the test project had no positive one: GKE private nodes, private control plane, master authorized networks, Binary Authorization, etcd CMEK and boot-disk CMEK, plus Cloud SQL minimum TLS version and database security flags.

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

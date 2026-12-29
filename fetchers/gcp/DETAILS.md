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

## What was tested

All 19 fetchers were run against a live project with an owner-level account, and passed. The two lists of permissions on the GCP page were compared with Google's documentation, but not run.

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

## Per-fetcher env vars

| Var | Purpose | Declared in |
|-----|---------|-------------|
| `GOOGLE_CLOUD_PROJECT` | Project to collect from (optional — falls back to the ADC default project) | `target_schema.project` |
| `GCP_ENVIRONMENT` | Environment label (prod / preprod) written into the evidence metadata | `target_schema.environment` |
| `EVIDENCE_DIR` | Output directory (defaults to `./evidence`) | runner-set |
| `FETCHER_STATUS_FILE` | Where a failing fetcher writes its reason (`{error, code}`) | runner-set |
| `CLOUDSDK_CONFIG` | Optional: relocate the gcloud/ADC config dir | platform `passthrough_env` |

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
- `environment` lives in `payload.metadata.environment`. The runner-built
  envelope schema has no `environment` field, so it is carried in the payload
  alongside `project` rather than in the envelope wrapper.

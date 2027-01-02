# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/) applied
to the contract (see [`docs/versioning_guide.md`](docs/versioning_guide.md)). "The contract"
is the public API surface — the `fetcher.yaml` / category / manifest / envelope
schemas and the `paramify` CLI — not the internal code.

## [Unreleased]

### Added

- **`paramify upload --current-request-only`** delivers only to current open request batches on existing
  Evidence Sets. It fails on unavailable or changed routing and preserves existing Evidence Set settings.

### Fixed

- **The AWS storage and backup fetchers write `null` for what AWS refused to show, not an empty list or 0.** When AWS
  refused a list, these 11 fetchers wrote `[]` and totals of 0, as if the account had none. The list and its totals are
  now `null`: `aws_backup_recovery_high_availability` 0.4.0, `aws_backup_validation` 0.6.0,
  `aws_block_storage_encryption_status` 0.3.0, `aws_component_ssl_enforcement_status` 0.4.0,
  `aws_dlm_lifecycle_policies` 0.3.0, `aws_efs_encryption_status` 0.3.0, `aws_efs_high_availability` 0.3.0,
  `aws_fsx_encryption_status` 0.3.0, `aws_glacier_encryption_status` 0.4.0, `aws_s3_public_access_block` 0.2.0 and
  `aws_transfer_tls_enforcement` 0.3.0. These runs already failed. A list from more than one call keeps what was read. A
  Transfer Family server whose details could not be read keeps its record, with `null` for what is missing.
- **The AWS database fetchers write `null` for what AWS refused to show, not an empty list or 0.** When AWS refused a
  list, these 12 fetchers wrote `[]` and totals of 0, as if the account had none, or totals of half of the databases.
  The list and its totals are now `null`: `aws_database_high_availability` 0.4.0, `aws_dms_encryption_status` 0.3.0,
  `aws_documentdb_encryption_status` 0.3.0, `aws_dynamodb_encryption_status` 0.3.0, `aws_dynamodb_pitr_status` 0.3.0,
  `aws_memorydb_encryption_status` 0.3.0, `aws_neptune_encryption_status` 0.3.0, `aws_rds_auto_minor_upgrade` 0.2.0,
  `aws_rds_encryption_status` 0.4.0, `aws_rds_engine_version_history` 0.3.0, `aws_rds_pending_maintenance` 0.2.0 and
  `aws_rds_tls_configuration` 0.6.0. These runs already failed. A list from more than one call keeps what was read. A
  DynamoDB table whose details could not be read was left out; it now keeps its record, with `null` for what is missing.
- **The AWS compute and code fetchers write `null` for what AWS refused to show, not an empty list or 0.** When AWS
  refused a list, these 14 fetchers wrote `[]` and totals of 0, as if the account had none, or totals of a part of the
  list. The list and its totals are now `null`: `aws_auto_scaling_high_availability` 0.3.0,
  `aws_cloudwatch_high_availability` 0.3.0, `aws_codeartifact_encryption_status` 0.3.0,
  `aws_codecommit_repositories` 0.2.0, `aws_ec2_public_exposure` 0.3.0, `aws_eks_addon_currency` 0.2.0,
  `aws_eks_cluster_version_support` 0.3.0, `aws_eks_high_availability` 0.3.0, `aws_eks_node_ami_currency` 0.2.0,
  `aws_eks_update_events` 0.2.0, `aws_emr_encryption_status` 0.3.0, `aws_lambda_scheduled_cleanup` 0.2.0,
  `aws_sagemaker_encryption_status` 0.3.0 and `aws_ssm_patch_compliance` 0.3.0. These runs already failed. A list from
  more than one call keeps what was read. An EKS or EMR cluster, or a SageMaker resource, whose details could not be
  read was left out; it now keeps its record, with `null` for what is missing.
- **The AWS network fetchers write `null` for what AWS refused to show, not an empty list or 0.** When AWS refused a
  list, these 15 fetchers wrote `[]` and totals of 0, as if the account had none. The list and its totals are now
  `null`: `aws_acm_certificate_status` 0.3.0, `aws_client_vpn_tls` 0.2.0, `aws_cloudfront_distribution_security` 0.4.0,
  `aws_global_accelerator_ha` 0.2.0, `aws_load_balancer_encryption_status` 0.5.0,
  `aws_load_balancer_high_availability` 0.4.0, `aws_network_acls` 0.3.0,
  `aws_network_resilience_high_availability` 0.3.0, `aws_route53_high_availability` 0.3.0,
  `aws_route53_resolver_dns_security` 0.2.0, `aws_security_groups` 0.5.0, `aws_transit_gateway_routes` 0.3.0,
  `aws_vpc_flow_logs` 0.3.0, `aws_waf_all_rules` 0.3.0 and `aws_waf_dos_rules` 0.3.0. These runs already failed. A list
  from more than one call keeps what was read. A certificate, web ACL or VPC whose details could not be read was left
  out; it now keeps its record, with `null` for what is missing.
- **The AWS security, messaging and analytics fetchers write `null` for what AWS refused to show, not an empty list or
  0.** When AWS refused a list, these 16 fetchers wrote `[]` and totals of 0, as if the account had none. The list and
  its totals are now `null`: `aws_access_analyzer_findings` 0.4.0, `aws_athena_encryption_status` 0.3.0,
  `aws_cloudtrail_configuration` 0.4.0, `aws_config_monitoring` 0.2.0, `aws_firehose_encryption_status` 0.3.0,
  `aws_glue_encryption_status` 0.3.0, `aws_guard_duty_findings` 0.5.0, `aws_iam_identity_center` 0.4.0,
  `aws_iam_role_detail` 0.3.0, `aws_kafka_encryption_status` 0.3.0, `aws_kinesis_encryption_status` 0.3.0,
  `aws_macie_data_discovery` 0.3.0, `aws_resource_inventory` 0.3.0, `aws_securityhub_status` 0.2.0,
  `aws_sns_encryption_status` 0.3.0 and `aws_sqs_encryption_status` 0.4.0. These runs already failed. An Athena
  workgroup, Firehose or Kinesis stream, SNS topic, SQS queue, permission set or Resource Explorer view whose details
  could not be read was left out; it now keeps its record, with `null` for what is missing.
- **The validator `sqs_queue_encryption_flags_present` fails when no queue could be read.** It looked for the key
  `encrypted`, whatever its value. A queue whose attributes AWS refused now has that key, with `null`, so the validator
  would have passed. It now needs `true` or `false`. Its answer on every other run stays the same. To update it in a
  workspace that has it, run `paramify validators sync --update`.

## [0.13.0-beta] - 2026-12-31
### Breaking

- **Four Azure DevOps fetchers fail when the account sees no projects.** With no project named in `projects`, such a run
  passed with empty evidence. **A run that passed before can now fail** with `not_authorized`: add the account to the
  Readers group of each project. An organization that really has no projects fails too, because Azure DevOps gives the
  same answer for both. When there is no project to read, the counts and lists are now `null`, not 0 or empty. That is
  so when the account sees no projects, when it sees none of the projects that you named, and when Azure DevOps refuses
  the list. The permission entries that were read stay in the evidence. A run that reads at least one project does not
  change. This is in `azure_devops_permissions` 0.3.0, `azure_devops_pipelines` 0.2.0,
  `azure_devops_service_connections` 0.2.0 and `azure_devops_work_items` 0.9.0.
  When `projects` names one that the account can't see, the message now says how the run signed in and what to check. **If
  the account sees no projects at all, the code is `not_authorized`, not `bad_config`.**
- **`aws_resource_inventory` 0.2.0 counts the resources when Resource Explorer has an index.** `resource_count` was
  `null` in every such account. The new `resource_count_complete` is `false` when there are more than the 1,000 that AWS
  counts. **A role without `resource-explorer-2:Search` now fails the run.**
- **A DocumentDB, Neptune or Multi-AZ DB cluster is no longer called Aurora.** `Type` in `aws_database_high_availability`
  0.3.0 is now `DocumentDB_Cluster`, `Neptune_Cluster` or `RDS_Cluster`, and `type` in `aws_rds_encryption_status` 0.3.0
  is `documentdb_cluster`, `neptune_cluster` or `rds_cluster`. Aurora clusters keep their values.
  **Update validators that read `Aurora_Cluster` or `aurora_cluster` for one of these clusters.**
- **`aws_rds_tls_configuration` 0.5.0 reads the TLS settings of Aurora, and the lowest TLS version of MySQL.** For an
  instance in a DB cluster (Aurora or Multi-AZ), the cluster's parameter group decides. The fetcher read the instance's
  own group, so Aurora always counted as not enforcing TLS. `tls_configuration` now has the cluster's settings, and the
  new `cluster_parameter_groups` lists them. MySQL and MariaDB never counted in `tls_1_2_minimum_enforced`: their
  `tls_version` is now read, and a minimum of TLS 1.3 counts too. **Before you upgrade, give the role
  `rds:DescribeDBClusterParameters`** (in ViewOnlyAccess, SecurityAudit and ReadOnlyAccess). Without it, the run fails if
  there is a DB cluster. **The totals change:** a validator on them can start to pass, or to fail when a cluster turns off
  what the instance's group has on. `parameter_groups_in_sync` now looks at the cluster's group too, so an instance that
  waits for a reboot to use it no longer counts.
- **`aws_iam_identity_center` 0.3.0 reports Identity Center.** It looked for fields that AWS does not return, so it always
  said that there were no instances and no permission sets, and the `Details` of each SAML and OIDC provider were `null`.
  All three are now read. The role needs `sso:ListPermissionSets` and `sso:DescribePermissionSet` (in ReadOnlyAccess and
  SecurityAudit); without them the run fails. One case does not fail: another account owns the instance, and AWS refuses
  to list its permission sets. The instance stays in the evidence, `permission_sets` is `null`, and the new
  `PermissionSetsError` of the instance gives the reason. For the permission sets of an organization, run it in the
  management account or the delegated administrator account.
- **`aws_eks_cluster_version_support` 0.2.0 no longer calls every supported cluster `past_threshold`.** It read a status
  that AWS writes as `standard-support` and looked for `STANDARD_SUPPORT`. So no version counted as supported, and
  `latest_available`, `available_since` and `days_behind` were always `null`. `support_status` is now `STANDARD_SUPPORT`,
  `EXTENDED_SUPPORT` or `UNSUPPORTED`, and `support_calendar` takes either form. **A validator that matches
  `standard-support` or `extended-support` must match `STANDARD_SUPPORT` or `EXTENDED_SUPPORT`.**
- **The four AWS IAM fetchers with policies mask external IDs:** `aws_iam_roles` 0.5.0, `aws_iam_role_detail` 0.2.0,
  `aws_iam_policies` 0.5.0 and `aws_iam_users_groups` 0.6.0. The evidence had the whole value of each `sts:ExternalId`
  condition. It now has a `#` for each character and then the last 4 characters, or only `#` when the value is shorter
  than 16 characters. This applies to trust policies and to permission policies. A `*` or `?` in the value is a wildcard
  and stays, so the evidence still shows a condition that accepts more than one ID. A validator that finds or counts
  external IDs gives the same result. **A validator that compares an external ID with an exact value must match the
  masked one.** Evidence that you already uploaded does not change.

### Added

- **`wiz_stig_compliance_report` 0.3.0: more columns to map in Paramify.** After the existing columns: Rule
  Description, Evidence, Internet Accessible, Business Impact, Wiz Projects, Provider ID, Resource Group, Resource
  Status and Native Type. The new `tag_columns` setting adds a `Tag: <name>` column for each resource tag it names.
  Evidence can quote secrets from a machine, so it stays blank unless the new `include_evidence` setting is on.
  Cloud Platform, Region, Subscription and Subscription ID are now filled on host rows. The existing headers and
  their order are unchanged, so a preset that maps them keeps working. If Wiz refuses the extra fields, they stay blank
  and the run still passes.
- 14 community validators for Wazuh evidence, on 4 evidence sets. A manifest tracks one only when an entry lists it. `collection_succeeded` now covers the 4 Wazuh evidence sets.
- **`wazuh_agent_coverage` 0.1.1: which hosts report to Wazuh?** Each enrolled agent with its status, last sign of life
  and version (`EVD-WAZUH-AGENT-COVERAGE`). Wazuh knows only hosts that were enrolled; `expected_hosts` finds the others.
  `max_silent_hours` sets your limit; without it, nothing is judged. Maps to KSI-MLA-OSM.
- **`wazuh_endpoint_checks` 0.1.1: do file integrity monitoring and configuration assessment run on each host?** The
  running settings of each active agent, its last scans, and the score and failed checks of each assessment policy
  (`EVD-WAZUH-ENDPOINT-CHECKS`). Results from before a check was switched off are not counted. Maps to KSI-SVC-VRI and
  KSI-MLA-EVC.
- **`wazuh_detection_settings` 0.1.1: does Wazuh write alerts, and where do they go?** The processes, alert files,
  outputs and event counts of each server node, and which rules are off, custom or replaced
  (`EVD-WAZUH-DETECTION-SETTINGS`). `built_in_rules_silenced` counts built-in rules that a custom rule stops from making
  an alert. Integrations that only look things up do not count as sending alerts. Keys and webhook addresses are not copied. Maps to KSI-MLA-OSM.
- **`wazuh_api_access` 0.1.1: who can use the Wazuh server API?** Each API user with its roles and what they can change,
  the built-in accounts, and the sign-in rules that give rights to manage access (`EVD-WAZUH-API-ACCESS`). A user that may sign in for
  others also counts with the rights of the custom sign-in rules. Dashboard users
  are in the Wazuh indexer and are not listed. Maps to KSI-IAM-ELP.
- **New platform: Wazuh.** Its [page](fetchers/wazuh/README.md) has the steps for the administrator. The four fetchers are
  beta. They were tested on Wazuh 4.14.12 and 5.0.0. On Wazuh 5, `wazuh_endpoint_checks` and `wazuh_detection_settings`
  stop and say so, because their data is not in its server API. A user that can read only some agents, users, rules or
  nodes fails the run, because Wazuh leaves out the rest without an error.
- **19 community validators for GCP storage and databases, the first on five sets.** BigQuery datasets are not public.
  Cloud Storage buckets have versioning, public access prevention and uniform access on. Every primary Cloud SQL
  instance has automated backups and point-in-time recovery. Cloud SQL instances are set to keep seven or more backups,
  have a customer-managed key, have no authorized network open to the internet, and require encrypted connections. A
  project with no datasets or no instances passes the BigQuery, Cloud SQL backup and Cloud SQL network sets if the API
  was read. A manifest tracks one only when an entry lists it.
  `collection_succeeded` now covers the five sets.
- **`slack_channel_alerts` 0.1.0 (beta): do alerts reach the Slack channel where people watch for them?** The first Slack
  fetcher. One target for each channel, all in `EVD-SLACK-CHANNEL-ALERTS`. It lists each alert in the last
  `lookback_days` (30) with its time, sender, first line and link, and counts alerts for each sender. An alert is a
  message from an app, bot or webhook, or an email sent to the channel. `match_words` counts only messages that have one
  of your words, and shows the words that no message had. Messages that people post themselves are counted and not
  copied. The first line of anything an app, a workflow or an email posts is copied, also when a person wrote it. If any
  page of messages can't be read, the counts are null and the run fails. Maps to KSI-MLA-OSM. `collection_succeeded`
  covers the set, and the community validator `slack_channel_alert_received` checks that at least one alert arrived. It
  has not run against a live workspace yet.
- 21 community validators for Elastic evidence, on 4 evidence sets. A manifest tracks one only when an entry lists it. `collection_succeeded` now covers the 4 Elastic evidence sets.
- **Elastic, a new platform with four fetchers, one Elasticsearch or Kibana deployment per target.** They send only GET
  requests, with an API key that cannot read log content. A list that Elasticsearch shortens because of a missing
  privilege fails the run. Kibana hides a space without a sign, so there the run fails only if `expected_spaces` names
  the space. Tested on 9.6.0 with the free Basic license; paid features, Elastic Cloud and
  Serverless are not tested. See the [Elastic page](fetchers/elastic/README.md).
  - `elastic_index_retention` 0.1.0 (`EVD-ELASTIC-INDEX-RETENTION`): when each data stream and index is deleted, by index
    lifecycle management or a data stream lifecycle, which ones nothing manages or
    `index.lifecycle.skip` leaves out, which ones count the days from the creation of the index, failure stores, lifecycle errors, and snapshot policies
    with their last success and failure. `required_days` is optional; without it nothing is judged. KSI-MLA-OSM.
  - `elastic_log_source_freshness` 0.1.0 (`EVD-ELASTIC-LOG-SOURCE-FRESHNESS`): the newest event time of each data stream
    against an optional `max_silence_minutes`. A stream with an event dated in the future counts neither as fresh nor as
    silent. KSI-MLA-OSM and KSI-MLA-LET.
  - `elastic_detection_rules` 0.1.0 (`EVD-ELASTIC-DETECTION-RULES`): detection rules and other alerting rules in every
    Kibana space the key can open, with severity, last run, mutes and connector types. `expected_spaces` fails the run
    when a space that it names is hidden. The list of connectors is optional, because its privilege also lets a key run a connector. KSI-MLA-OSM and KSI-MLA-RVL.
  - `elastic_role_index_access` 0.1.0 (`EVD-ELASTIC-ROLE-INDEX-ACCESS`): which users, roles, role mappings and API keys can
    read or delete logs, API keys without an expiry (keys that call themselves managed are listed apart), and whether audit logging is on and the license includes it. KSI-MLA-ALA.
- 15 community validators for SonarQube evidence, on 4 evidence sets. A manifest tracks one only when an entry lists it. `collection_succeeded` now covers the 4 SonarQube evidence sets.
- **`sonarqube_quality_gates` 0.1.0: does a gate check each SonarQube project, and what was the last result?** Each
  quality gate with its conditions, the gate each project uses, and the last result with the conditions that failed
  (`EVD-SONARQUBE-QUALITY-GATES`). A project never analysed has the status `NONE`, which is counted apart from `OK`.
  `projects_ok_with_no_condition_checked` counts results of `OK` for which SonarQube checked nothing, such as the first
  analysis of a project on the default gate. A gate result does not show that the pipeline blocks a merge, and the
  evidence says so. It needs only a plain account. Maps to KSI-CMT-VTD.
- **`sonarqube_scan_coverage` 0.1.0: which SonarQube projects are analysed, and how recently?** Every project that the
  token can browse with its last analysis, and those never analysed (`EVD-SONARQUBE-SCAN-COVERAGE`).
  `max_scan_age_days` sets your limit; without it, nothing is judged. Private projects that the token cannot browse are
  missing from SonarQube's answer. Only a token with Administer System can show them; with a plain token,
  `project_list_complete` is null; the gates and findings evidence says the same. An analysis dated in the future is
  never recent. Maps to KSI-CMT-VTD and KSI-SVC-EIS.
- **`sonarqube_security_findings` 0.1.0: how many security issues are open, and for how long?** Open security issues by
  severity, age and project, and those accepted or marked as false positives (`EVD-SONARQUBE-SECURITY-FINDINGS`). It
  reads totals, not issues, so SonarQube's limit of 10,000 results does not cut a count short. The run fails if the
  parts do not add up. Issues that an update put in the sandbox are counted apart. Security hotspots are not counted.
  It needs SonarQube 10.7 or later. Maps to KSI-SVC-EIS.
- **`sonarqube_access_control` 0.1.0: who can administer SonarQube?** Forced sign-in, global permissions and how each
  account got them, last connections, and tokens with no expiry (`EVD-SONARQUBE-ACCESS-CONTROL`). It needs a token with
  Administer System, so it is a separate fetcher that you can leave out. Names, email addresses and token names are not
  copied. Maps to KSI-IAM-ELP.
- **New platform: SonarQube.** Its [page](fetchers/sonarqube/README.md) has the steps for the administrator. The four
  fetchers are beta. They were tested on SonarQube Community Build 26.12. SonarQube Cloud is not supported.
- 11 community validators for HashiCorp Vault evidence, on 4 evidence sets. A manifest tracks one only when an entry lists it. `collection_succeeded` now covers the 4 HashiCorp Vault evidence sets.
- **`vault_audit_devices` 0.1.0: does HashiCorp Vault record every request?** One record for each audit device
  (`EVD-VAULT-AUDIT-DEVICES`): type, local or replicated, the kind of destination, and whether it writes secrets in
  clear (`log_raw`), filters entries or discards them. Also the seal type and key shares. HashiCorp advises two devices,
  because Vault stops answering when it cannot write to any, so the count is a fact and not a verdict. File paths and
  addresses are not copied. Maps to KSI-MLA-LET. This is the first of four fetchers for Vault, one cluster per target,
  signed in with an AppRole or a token. They send reads only, apart from the AppRole login and the call that ends the
  token from it. An empty list, a missing path and a refused read are told apart, so a refused one is null and fails the
  run. Tested on Vault 2.2.3 Community; Enterprise, HCP Vault and the `namespace` setting are not tested.
- **`vault_key_rotation` 0.1.0: do Vault's transit keys rotate?** One record for each key (`EVD-VAULT-KEY-ROTATION`):
  rotation period, the age of the version in use, whether rotation is late, and whether the key can be exported, backed
  up in clear or deleted. `max_key_age_days` has no default, and age is not judged without it. PKI certificates are not
  read. Maps to KSI-SVC-ASM.
- **`vault_auth_configuration` 0.1.0: how do machines sign in to Vault?** Every auth method, and each AppRole,
  Kubernetes, JWT and OIDC role (`EVD-VAULT-AUTH-CONFIGURATION`): lifetimes, use limits, bound addresses and policies.
  It says what 0 means for each field, such as a secret ID that never expires. Methods whose roles are not read are
  listed. Maps to KSI-IAM-SNU.
- **`vault_policies` 0.1.0: what does each Vault policy allow?** Every ACL policy as paths and capabilities
  (`EVD-VAULT-POLICIES`), with the policies that grant every mount or give `sudo` on a wildcard path, and the auth roles
  that use each one. A policy that it cannot parse is counted as unparsed, and the counts of broad policies are then
  null. Maps to KSI-IAM-ELP.
- 7 community validators for Trivy evidence, on 2 evidence sets. A manifest tracks one only when an entry lists it. `collection_succeeded` now covers the 2 Trivy evidence sets.
- **`trivy_scan_coverage` 0.1.0: is everything that runs in the cluster scanned, and recently?** One record for each
  workload (`EVD-TRIVY-SCAN-COVERAGE`), with the Trivy Operator vulnerability report of every container and the
  workload's configuration audit: their age, scanner version and counts by severity. A report counts only when it is
  for the image digest that runs now, so the report from before an update is not coverage. `max_report_age_hours` sets
  the age limit for vulnerability reports; without it, ages are given and not judged. The age of an audit is never
  judged, because Trivy keeps one until the workload or the checks change. Maps to KSI-SCR-MON and KSI-MLA-EVC. New category `trivy`:
  a kubeconfig or the in-cluster service account that can only list pods, jobs, CronJobs and Trivy's reports. A refused read
  leaves its fields null and fails the run.
- **`trivy_cluster_compliance` 0.1.0: which NSA, CIS and Pod Security controls does the cluster fail?** One record for
  each Trivy benchmark (`EVD-TRIVY-CLUSTER-COMPLIANCE`): version, schedule, last update and failed controls with their
  severity. Trivy counts manual controls as passes; here they are separate. A control with no failure is not called
  passed, because Trivy also counts zero for a part it cannot see, which can be the
  control plane of a managed cluster. The evidence gives
  how many nodes and control plane components it did assess, and the number and age of the configuration audits that
  the benchmarks count from. With no audit, no report or a control not evaluated, the failure figures are null, not
  zero. Maps to KSI-MLA-EVC.
- **`trivy_vulnerability_report` 0.1.0: Trivy Operator's findings as a CSV for a vulnerability assessment.** One row for
  each vulnerable package in each container that runs now or in a CronJob, with image digest, fixed version, severity and CVSS score. It
  writes no file when a read fails or a container has no current report, or no container is in scope, because Paramify would resolve the
  missing findings. It needs its own CSV intake preset: the operator's reports are not Trivy's native JSON.
- 18 community validators for Argo CD evidence, on 4 evidence sets. A manifest tracks one only when an entry lists it. `collection_succeeded` now covers the 4 Argo CD evidence sets.
- **Argo CD is a new platform, with four fetchers (beta).** They read Argo CD's REST API with GET only. Argo CD leaves
  applications an account may not see out of its list without an error, so each fetcher that lists applications checks its
  permission and compares the list with the controller's own count. If any are hidden, the run fails and the figures are null.
  - **`argocd_application_sync` 0.1.0: does each application match Git, and is drift corrected?** Sync status, health, sync
    policy, the kind of revision each source follows, ignored differences, and the age of the last comparison
    (`EVD-ARGOCD-APPLICATION-SYNC`). Manual sync is reported, not judged, and drift is counted separately. Maps to
    KSI-SVC-ACM, KSI-CNA-EIS and KSI-CMT-RMV.
  - **`argocd_project_restrictions` 0.1.0: what can each project deploy, and where?** Repositories, destinations, resource
    kinds, sync windows, roles and their tokens, with what a project inherits from global projects, and the applications in
    an unrestricted project (`EVD-ARGOCD-PROJECT-RESTRICTIONS`). Maps to KSI-IAM-ELP.
  - **`argocd_deployment_history` 0.1.0: what was deployed, when, and by whom?** The deployments Argo CD keeps for each
    application (10 by default, so a window and not a full log) and its last operation (`EVD-ARGOCD-DEPLOYMENT-HISTORY`). Maps
    to KSI-CMT-LMC and KSI-CMT-RMV.
  - **`argocd_access_control` 0.1.1: who can sign in, and what can they do?** Local accounts, API key expiry, single sign-on,
    anonymous access and the RBAC policy (`EVD-ARGOCD-ACCESS-CONTROL`). The policy is not in Argo CD's API, so it also reads
    two ConfigMaps through Kubernetes; `read_configmaps: false` leaves them out and says so. Maps to KSI-IAM-ELP and
    KSI-IAM-SNU.
- **11 community validators for Azure function apps, phishing simulations and the vulnerability detail report.** Function
  apps (`EVD-AZURE-FUNCAPP-CONFIG`): every app requires HTTPS and TLS 1.2 or later, refuses unencrypted FTP, has public
  network access off, and has a managed identity. Attack simulation training (`EVD-AZURE-ATTACK-SIMULATION-TRAINING`):
  the simulations were read, one completed in the lookback, at least 90% of users were simulated, and no assigned
  training is overdue. The 90% and the 92-day lookback are defaults: set your own. Vulnerability detail report
  (`EVD-PARAMIFY-VER-RPT-VDT`): no open vulnerability is overdue, and every one has a completed evaluation. Each check
  fails when there is nothing to judge, so a subscription with no function apps or a report with no vulnerabilities
  does not pass. A manifest tracks one only when an entry lists it. `collection_succeeded` now covers the attack
  simulation and vulnerability detail report sets.
- 18 community validators for Harbor evidence, on 4 evidence sets. A manifest tracks one only when an entry lists it. `collection_succeeded` now covers the 4 Harbor evidence sets.
- **`harbor_project_policy` 0.1.0: can someone pull a vulnerable, unsigned or replaced image from Harbor?** One record for
  each project (`EVD-HARBOR-PROJECT-POLICY`): scan on push, blocking by severity, the signature rule, immutable tags, tag
  retention, public access and allowed vulnerabilities. Harbor's signature rule checks that a signature is attached, not
  who signed, and the evidence says so. A project counts as having an immutable tag rule, not immutable tags, because a rule
  can protect nothing. Maps to KSI-SCR-MIT.
- **`harbor_scan_coverage` 0.1.0: which images in Harbor were scanned, and when?** Each image with the state of its newest
  scan, the highest severity, and whether a signature is attached (`EVD-HARBOR-SCAN-COVERAGE`), and the age of the
  scanner's database. For a multi-platform image, Harbor reports success when the scan of one platform failed; these are
  counted in `images_scan_incomplete`. `max_scan_age_days` sets your limit; without it, nothing is judged. A
  multi-platform image is as old as its oldest platform, and a paused scheduler does not count as a schedule. Maps to
  KSI-SCR-MON.
- **`harbor_robot_accounts` 0.1.0: which Harbor robot accounts never expire, and what can they do?** System and project
  robot accounts with their life, state and permissions (`EVD-HARBOR-ROBOT-ACCOUNTS`). `max_robot_lifetime_days` sets
  your limit, judged from the creation and expiry dates. A robot account that can push to each project by name counts
  like one that covers all projects. Maps to KSI-IAM-SNU.
- **`harbor_access_control` 0.1.0: how do people sign in to Harbor, and who has which role?** Sign-in mode,
  self-registration, administrators and project members (`EVD-HARBOR-ACCESS-CONTROL`). Names and email addresses are not
  copied. With LDAP or OIDC, `administrator_list_complete` is null. Maps to KSI-IAM-ELP.
- **New platform: Harbor.** Its [page](fetchers/harbor/README.md) has the steps for the administrator. All four fetchers use
  one robot account that can only read. Harbor shortens the project list without saying so, and answers a wrong secret
  with the public projects; the fetchers find both. They are beta, tested on Harbor 2.16.0 with Trivy. LDAP and OIDC
  sign-in are not tested, and audit log forwarding is not collected.
- 11 community validators for Velero evidence, on 3 evidence sets. A manifest tracks one only when an entry lists it. `collection_succeeded` now covers the 3 Velero evidence sets.
- **`velero_backup_coverage` 0.1.0: is every Kubernetes namespace and volume backed up, on any cloud?** One record for
  each Velero schedule, namespace and volume claim (`EVD-VELERO-BACKUP-COVERAGE`): paused and refused schedules,
  retention, the newest completed backup and its age, and whether a backup copied the volume's data. A backup with a
  filter does not count as a backup of the namespace, and a namespace that a label excludes reads as not scheduled.
  `max_backup_age_hours` sets your recovery point objective; without it, ages are given and not judged. Snapshots that
  stay with the storage provider read as unknown, because Velero does not record which volumes they are of. Maps to
  KSI-RPL-ABO. New category `velero`: a kubeconfig or the in-cluster service account that can only list. It reads the
  cluster's own records, where `azure_velero_backups` reads the backup files in Azure storage.
- **`velero_backup_results` 0.1.0: did the backups work, and can Velero reach them?** One record for each backup and
  storage location (`EVD-VELERO-BACKUP-RESULTS`): result, errors, warnings, missing snapshots and expiry, failures with
  no later success, and how long ago Velero last checked the storage. Maps to KSI-RPL-ABO.
- **`velero_restore_tests` 0.1.0: when did a restore last work?** One record for each restore
  (`EVD-VELERO-RESTORE-TESTS`) with its backup, result, duration and the volumes it wrote back. A restore that Velero
  calls Completed but that selected nothing is its own result, and one with a filter does not count as a test. No restore on record is reported as that, not as proof
  that none was done: Velero deletes a restore with its backup. Maps to KSI-RPL-TRC.
- **`datadog_org_security_settings` 0.1.0: is a Datadog organization set up the way Datadog recommends?** One record
  for each recommendation in Datadog's secure configuration guide (`EVD-DD-ORG-SECURITY-SETTINGS`), with the value read
  and a result: `meets`, `differs`, `not_judged` (the guide gives no figure to compare it with) or `not_readable`. SSO
  setup and the password policy are always `not_readable`, because Datadog keeps them out of its API.
  `security_settings` has MFA enforcement for password sign-ins, session limits, invitations, sharing, Audit Trail and
  token limits, each with Datadog's own description. It also lists every organization setting, the IP allowlist, domain
  allowlist and SAML flags, and those changed in the last `changes_days`. Three of its reads need `org_management`,
  which can also change settings, and `read_org_management: false` skips them. That run says what it left out and why,
  and keeps every other figure. It still needs `user_access_read` and `audit_logs_read`. When Datadog answers 404 for
  the IP allowlist, the organization has none: the run passes, and `ip_allowlist_read` says so. Maps to KSI-CNA-IBP,
  KSI-MLA-LET, KSI-SVC-ACM and KSI-SVC-SIN. In this fetcher and the three below, a refused read fails the run, and the
  message starts with the permission it needs and says to check the application key's scopes.
- **8 community validators for AWS load balancers and WAF.** Load balancers (`EVD-LB-ENC-STATUS`): every TLS policy
  starts at TLS 1.2, every TLS policy is a FIPS policy, and HTTP listeners redirect to HTTPS. WAF (`EVD-WAF-ALL-RULES`,
  its first): a managed rule group is in use, and no rule only counts. Each check that counts violations has a partner
  that fails when the field was not read. A manifest tracks one only when an entry lists it. `collection_succeeded` now
  covers the WAF set.
- **`datadog_api_app_keys` 0.1.0: who owns each Datadog key, what can it do, and is it still used?** One record for each
  API key, application key and access token (`EVD-DD-API-APP-KEYS`): owner and whether that owner is active, disabled or
  gone, scopes (none means every right the owner has), age, last use and expiry. A key that comes back without its owner
  or its last use counts as unknown. It calls the list routes only, never the one that returns a key's value, and copies
  named fields, so no value or last four characters reach the evidence. Age and unused limits come from
  `max_key_age_days` (90) and `key_unused_days` (30). A last use older than Datadog shows is counted as unknown, not
  unused. `approved_keys` lists the names or ids your policy allows, and the evidence then names every key that is not
  on it; without it, keys are listed and not judged. Maps to KSI-IAM-ELP, KSI-IAM-SNU and KSI-SVC-ASM.
- **14 community validators on 4 AWS network evidence sets, the first on each.** Security groups: no all-traffic, SSH or
  RDP rule open to the internet over IPv4 or IPv6, also as part of a port range, and a strict check that only HTTPS is
  open (`EVD-SECURITY-GROUPS`). VPC flow logs: on for every VPC, for accepted and rejected traffic
  (`EVD-VPC-FLOW-LOGS`). Transit Gateway: every attachment has a route table (`EVD-AWS-TGW-ROUTES`). Network Firewall:
  unmatched traffic is dropped, and none passes uninspected by default (`EVD-NETWORK-FIREWALL`). Each check that counts
  violations has a partner that fails when the field was not read. A manifest tracks one only when an entry lists it.
  `collection_succeeded` now covers the four sets.
- **`datadog_users_roles` 0.1.0: who can do what in a Datadog organization?** One record for each account, role and SAML
  role mapping (`EVD-DD-USERS-ROLES`): status, Datadog MFA, last sign-in, each role's permissions and members. A role
  is privileged when it holds a permission on a stated list (`privileged_permissions` replaces it), never because of its
  name. `approved_privileged_users` lists who may be privileged; without it, privileged accounts are listed and not
  judged. A permission with no name leaves its role unknown. Maps to KSI-IAM-ELP.
- **11 community validators for AWS CloudTrail, KMS and RDS, the first on each set.** CloudTrail: every trail is logging
  with log file validation on, one covers all regions, and one records every management event (`EVD-CLOUDTRAIL-CONFIG`).
  KMS: encryption keys rotate, the status of every key was read, and no key waits for deletion (`EVD-KMS-ROT`). RDS:
  every database is encrypted at rest (`EVD-RDS-ENC`). Each check that counts violations has a partner that fails when
  the field was not read. A manifest tracks one only when an entry lists it. `collection_succeeded` now covers the three
  sets.
- **`datadog_audit_trail` 0.1.0: is Datadog's Audit Trail recording, and what did it record?** Sign-ins and changes to
  access, keys, the organization and its configuration in the last `audit_lookback_days` (30), counted by event type
  and listed newest first (`EVD-DD-AUDIT-TRAIL`). It keeps who, what, when and which action, never the message, URL,
  request or old and new values. No event never reads as "off": `audit_trail_recording` is true or null. Datadog
  documents a 7-day retention with Audit Trail disabled, so only an older event (`event_older_than_7_days_at`) shows
  that it was enabled. `setting_changes` counts changes to the SAML setup, allowed sign-in methods, allowlists, Audit
  Trail, Sensitive Data Scanner and security rules. A search that stops early, or that Datadog marks as timed out or
  partial, gives null counts and fails the run. It needs `audit_logs_read`. Maps to KSI-MLA-LET and KSI-MLA-OSM.
- **22 community validators for GCP identity and logging, the first on five sets.** API keys are restricted, inside
  their rotation age and never open to all Cloud APIs. The project IAM policy has no public or over-broad service
  account grant, and audit logging covers every service. Custom roles give no way to escalate privileges. Service
  accounts have no user-managed, never-expiring or old keys. Log sinks and alert policies are on, and log buckets keep
  30 days or more. A manifest tracks one only when an entry lists it. `collection_succeeded` now covers the five sets.
- **26 community validators on 8 Datadog evidence sets,** the first checks of what those sets say. They cover the
  organization's settings, who is privileged, keys and tokens, Audit Trail, log pipelines, indexes and archives, and
  monitors. A manifest tracks one only when an entry lists it. Each one fails when a field it reads is null or absent,
  and the ones on changed settings, pipelines, exclusion filters, archives being written to and monitors also fail when
  there are none to check.
  Three need a policy setting first: `max_admin_users`, `approved_privileged_users` or `approved_keys`. The
  [Datadog details page](fetchers/datadog/DETAILS.md#validators) lists them by fetcher.
- **22 community validators for GCP networks, the first on four sets.** Public DNS zones are signed, without NSEC or
  RSASHA1. No VPC firewall rule opens every port, a sensitive port, or every instance to the internet. Load balancers and
  SSL policies start at TLS 1.2 without the COMPATIBLE profile. Every subnet has flow logs, except proxy-only subnets,
  which cannot have them. The default network is gone. The DNS, load balancer and VPC sets each have a check that fails
  when the API is off, so a project with no zones or no load balancers passes only when the API was read. A manifest
  tracks one only when an entry lists it. `collection_succeeded` now covers the four sets.
- **`collection_succeeded` covers five more Datadog evidence sets:** organization security settings, users and roles, API
  and application keys, Audit Trail, and log sources. A failed or partial run of any of them now fails its set. The
  regex, statement and rules are unchanged.
- **12 community validators on 4 AWS IAM evidence sets, the first on each.** IAM users: no active access key, no console
  password, no policy on the user itself (`EVD-IAM-USERS-GROUPS`). Password policy: at least 14 characters and the last
  24 passwords blocked (`EVD-IAM-PASSWORD-POLICY`). Customer-managed policies: no Allow on changes to CloudTrail or on
  reading every secret (`EVD-IAM-POLICIES`). IAM Access Analyzer: an active analyzer for unused access
  (`EVD-ACCESS-ANALYZER`). Each check that counts violations has a partner that fails when the field was not read. A
  manifest tracks one only when an entry lists it. `iam_role_no_wildcard_trust_principal` and
  `iam_role_trust_principal_present` now also apply to `EVD-IAM-ROLES`, and `collection_succeeded` to all five sets.
- **`iam_role_no_wildcard_trust_principal` counts Allow statements only.** A trust policy that denies `*`, for example to
  keep out principals from other organizations, no longer fails. An Allow to `*` still fails, also with a condition.
- **`servicenow_advisory_tasks` 0.1.0 lists the vendor security advisory review tasks in ServiceNow.** It reads every
  task from a Scripted REST endpoint and fails if the number of tasks does not match the total that the endpoint reports.
  `include_journal` adds the work notes and comments. It is off by default. The evidence maps to KSI-SCR-MIT and
  KSI-SCR-MON.
- **25 community validators for GCP compute, keys and secrets, the first on four sets.** GKE: no legacy ABAC, shielded
  nodes, node auto-upgrade and Workload Identity. Compute Engine: OS Login and Shielded VM on every instance, no IP
  forwarding outside GKE nodes, no default service account with full API access. Cloud KMS: no public grant,
  administration apart from use, rotation within 90 days, primary versions enabled. Secret Manager: no public secret
  and no overdue rotation. A project with nothing to check passes, and one check on each set fails when the API is
  turned off. A manifest tracks one only when an entry lists it. `collection_succeeded` now covers the four sets.
- **6 more community validators for Azure.** Every virtual network has a DNS policy that blocks domains, and one that
  blocks Azure's list of malicious domains: the first checks on `EVD-AZURE-DNS-RESOLVER-POLICY`, which
  `collection_succeeded` now covers too. AKS nodes have no public IP and only approved custom CA certificates. Every
  Entra emergency account that the setting `emergency_accounts` names has a phishing-resistant method. No Azure role is
  assigned at the tenant root. A manifest tracks one only when an entry lists it.
- **A community validator for KnowBe4 awareness training.** `knowbe4_awareness_training_90_percent_complete` passes when
  90% or more of the active users passed the training campaigns that `security_awareness_campaigns` names. It fails when
  a named campaign is not found. A manifest tracks it only when an entry lists it. `collection_succeeded` now covers
  `EVD-SECURITY-AWARENESS-TRAINING`.
- **A container image for each release, on the GitHub Container Registry.** You can pull
  `ghcr.io/paramify/paramify-fetchers:<version>` and do not have to build an image. A workflow builds it from the
  release's tag, for amd64 and arm64, with the packages for every fetcher. It runs as a user that is not root, and it has
  no manifest, settings or secrets. Each image has a signed record of where it was built and a signed list of its
  packages (SBOM). The tag is the version without the `v`, and there is no `latest` tag while every release is a beta.
  Paramify builds an image one time, for its release, and does not promise to patch it. See
  [the container guide](deploy/README.md#use-the-published-image).
- **A community validator for change records on GitHub merges.** `github_merges_have_change_record` passes when every
  merged pull request links a work item or fills in the template sections you name. It needs `include_change_records` on
  in `github_pull_request_checks`. A manifest tracks it only when an entry lists it.
- **23 community validators for Kubernetes, Istio, Loki and Alertmanager, the first on five sets.** Kubernetes workloads
  have probes, replicas in more than one zone and disruption budgets, and run approved images. The Istio mesh requires
  mTLS, denies by default, limits egress in its mesh-wide setting and has a root certificate that does not expire soon.
  Loki gets logs from every expected source, and Alertmanager delivers. A manifest tracks one only when an entry lists
  it. `collection_succeeded` now covers the five sets.
- **16 community validators for Keycloak, the first on its four sets.** The realm locks accounts after failed sign-ins,
  asks for a phishing-resistant authenticator at sign-in and recovery, saves sign-in and admin events, and ends idle
  sessions in time. Users have a second factor and are active. Service accounts have an owner, are for machines only and
  are not realm admins. A manifest tracks one only when an entry lists it. `collection_succeeded` now covers the four
  sets.
- **`azure_alert_rules` 0.6.0 names the availability and rate-limit alerts that don't work.** The validator "No Disabled
  or Unrouted Azure Availability or Rate-Limit Alerts" fails on them, but the summary did not say which they are.
  `availability_rate_limit_alerts_not_working` counts them, and `availability_rate_limit_alerts_not_working_list` gives
  each one's name, id, what it watches and why it doesn't work: disabled, not routed to an enabled receiver, routing not
  known, suppressed or suppression not known. `availability_alerts` and `rate_limit_alerts` are the totals, and
  `availability_alerts_working` and `rate_limit_alerts_working` count the ones that work. All use the validators' own
  definitions. They are `null` when a list they need was not read. No validator gives another result, and the fetcher
  needs no new permission.

### Changed

- **45 more fetchers get a validator by default.** An entry in a manifest with no `validators:` line tracks each validator
  that Paramify maintains, and `collection_succeeded` now covers the evidence sets of these fetchers: 13 for AWS, 18 for
  GCP and 14 others. `aws_iam_roles` also gets `iam_role_no_wildcard_trust_principal` and
  `iam_role_trust_principal_present`, so a role that trusts `*` can show a failing validator. They reach Paramify when you
  sync validators, not when you upload evidence. To choose the validators yourself, set `validators:` on the entry.
- **`paramify upload --with-validators` can create many more validators.** It takes every validator for the evidence sets
  of the run, also the community ones, and does not read the manifest's list. This release adds 333 community validators.
  To get only the ones you list, use `paramify upload` and then `paramify validators sync -m <manifest>`.
- **`gcp_kms_key_configuration` 0.1.1 judges a key with the roles granted on its key ring.** A key inherits them, but
  administration on the ring and use on the key did not count as a violation. **`separation_of_duties_violated` on a key
  can now be true where it was false.** `kms_admin_members` and `kms_use_members` of a key now include the ring's
  members. `iam_bindings` is still the key's own policy.
- **`gcp_gke_cluster_configuration` 0.1.2 fails when Google Cloud leaves a zone out of the cluster list.** Google Cloud
  names the zones that did not answer, and the fetcher ignored them. **A run that passed before can now fail** with
  `target_unreachable`. The clusters that were read stay in the evidence.
- **The Datadog page lists the permissions of every fetcher in one table,** with the ones the Datadog Read Only role
  doesn't have and what happens without them. It says where Datadog lists no permission for a read. Each fetcher's
  application key description now names its permissions too. No fetcher reads anything new.
- **`datadog_log_pipelines` now maps to KSI-SVC-SIN as well, and `datadog_log_indexes` to KSI-MLA-OSM.** The first
  shows whether a step removes an attribute from the logs, the second how long audit logs are kept. The evidence is
  unchanged.

### Fixed

- **`gcp_firewall_rules` 0.2.0 finds every rule that opens all ports to the internet, and only those.**
  `exposes_all_ports` was `true` only for a rule without a port list. So a rule for UDP `0-65535` was missed, and a rule
  for ICMP or ESP, which have no ports, was counted. It is now `true` for protocol `all`, and for TCP, UDP or SCTP with no
  port list or with ranges that together cover 1-65535. The fetcher also reads a protocol given by number, so TCP as `6`
  now counts in `internet_exposed_sensitive_services`. **`rules_exposing_all_ports_to_internet` can
  go up or down, and `rules_exposing_sensitive_ports_to_internet` can go up.**
- **`keycloak_realm_security` 0.2.0 counts remembered sessions and reads Forgot password.** `sso_session_idle_within_max`
  looked only at the ordinary idle timeout, so it was `true` when a remembered session could sit idle for much longer.
  While remember me is on, the remembered timeout must now be within the maximum too. **A validator on
  `sso_session_idle_within_max` can now fail.** The new `remember_me_idle_timeout_minutes` shows that timeout. The new
  `forgot_password_enabled` shows if anyone can start the reset-credentials flow. It needs no new permission.
- **`aws_component_ssl_enforcement_status` 0.3.0 says that a bucket enforces TLS only when every plain HTTP request is
  denied.** A rule for some users, some actions or only the objects counted before. It now counts only if it covers
  everyone, all actions, the bucket and its objects. It can leave out AWS services with `aws:PrincipalIsAWSService`
  `false`, as AWS advises. Valid rules that were missed now count: `BoolIfExists`, a value in a list, or a policy with a
  single statement. **A bucket that passed before can now fail.** A policy or parameter group that could not be read is
  `null`, not "not enforced", and a denied bucket policy now fails the run. When the list of buckets or databases could
  not be read, its totals are `null`, not 0.
- **`aws_ebs_snapshot_status` 0.5.0 has every snapshot that the account owns.** It listed only the snapshots of volumes
  that still exist. A snapshot whose volume was deleted, or that is a copy, was left out, also when it was public. These
  are now in the new list `OtherSnapshots`, beside `results`, with the same fields as before. The volume records do not
  change. **A validator that looks for `"Public": true` or `"Encrypted": false` can now fail,** because it sees snapshots
  that were missing.
- **`deploy/run-and-upload.sh` refuses a third argument.** It ignored one without a message, so a stack name with a
  space and no quotes lost everything after the first word. It now prints the usage and exits 2 before it collects.
  **If a scheduled command has an extra argument, remove it or put the stack name in quotes.**
- **Close cycle on the Pipelines tab lists only the assessments the manifest's scan reports go to.** It could offer a
  platform default that every entry overrides, or one that belongs to another kind of fetcher, and it left out
  assessments set per target. It passed a `${env:}` reference as if it were the assessment ID. The list now follows
  the same rules as a run, and reads `.env` again each time. The list and the question before the close show the
  assessment ID beside the name. After a close that fails, the banner says so; it stayed on "Closing…".
- **The TUI no longer shows the name of another assessment.** When an entry sets its own `assessment_id` and the
  platform sets `assessment_name`, the Fetchers and Pipelines tabs showed the platform's name. They now show the ID.
- **A list that 15 AWS fetchers could not read is `null`, not empty.** When AWS refused the main list, they wrote
  `[]` and totals of 0, as if the account had none. The list and its totals are now `null`: `aws_iam_users_groups` 0.6.0,
  `aws_iam_policies` 0.5.0, `aws_iam_mfa_status` 0.4.0, `aws_secrets_manager_rotation` 0.4.0, `aws_kms_key_rotation`
  0.5.0, `aws_ec2_instance_inventory` 0.3.0, `aws_shield_dos_protection` 0.4.0, `aws_cloudformation_drift` 0.3.0,
  `aws_codebuild_pipeline_config` 0.3.0, `aws_codepipeline_config` 0.3.0, `aws_opensearch_encryption_status` 0.3.0,
  `aws_network_firewall_rules` 0.4.0, `aws_s3_encryption_status` 0.4.0, `aws_eks_least_privilege` 0.3.0 and
  `aws_ebs_snapshot_status` 0.5.0. These runs already failed. A policy, pipeline, project, domain or
  firewall whose details could not be read keeps its record, with `null` for what is missing.
- **`aws_opensearch_encryption_status` 0.3.0 and `aws_codebuild_pipeline_config` 0.3.0 no longer drop what AWS lists but
  does not return.** Such a domain or project was not in the evidence, and the run passed. It now has a record with
  `null` settings, and **the run fails**.
- **`aws_kms_key_rotation` 0.5.0 tells an unread Config rule from one that does not exist.** Without
  `config:DescribeComplianceByConfigRule`, `config_rule` was the same as in an account without the rule. It is now
  `null`. The permission is still optional, and the run does not fail without it.
- **`aws_elasticache_encryption_status` 0.3.0 counts a replication group once.** The totals counted the group and each of
  its nodes, so `encryption_percentage` gave a large group more weight. **The totals can change.** Each cache cluster now
  has a `replication_group_id`. A list that could not be read is `null`, and so are the totals.
- **`aws_kms_key_rotation` 0.5.0 finds the Config rule for key rotation in any account.** It asked for a rule by the name
  that it has in one account, so `config_rule` was empty everywhere else. It now looks for the AWS managed rule, which
  needs `config:DescribeConfigRules`. That is optional: `config_rule` is `null` when it could not be read.
- **`aws_backup_validation` 0.5.0 lists every replication destination.** The new `ReplicationDestinations` has them all;
  `ReplicationDestination` is still the first one.
- **`aws_transit_gateway_routes` 0.2.3 reports a list of routes that AWS cut off.** `routes_truncated` was always
  `false`, because boto3 drops the flag that says so. **A run with a cut list now fails.** It passed before.
- **A resource named `None` is in the evidence.** If it was the only one in a region, `aws_athena_encryption_status` 0.2.3,
  `aws_dynamodb_encryption_status` 0.2.2, `aws_dynamodb_pitr_status` 0.2.2 and
  `aws_kinesis_encryption_status` 0.2.2 read as if there were none. `aws_glacier_encryption_status` 0.3.1 always
  left out a vault with that name.
- **An empty answer from AWS about a listed resource fails the run.** `aws_acm_certificate_status` 0.2.2,
  `aws_waf_all_rules` 0.2.3, `aws_waf_dos_rules` 0.2.3, `aws_firehose_encryption_status` 0.2.2 and the Athena fetcher left the
  resource out, and the DynamoDB and Kinesis encryption fetchers called it not encrypted with a KMS key. The Firehose
  fetcher also no longer reads `NOT_ENABLED` when only a later page of the list fails.
- **A timeout in most AWS fetchers has the code `target_unreachable`.** It was `partial_failure`.
- **Failed AWS runs name their cause better.** `aws_codecommit_repositories` 0.1.3 reports a denied KMS key as
  `not_authorized`. `aws_emr_encryption_status` 0.2.2 counts one unread security configuration as one failure. The
  messages in `aws_codecommit_repositories` 0.1.3, `aws_cloudwatch_detections` 0.1.3 and `aws_direct_connect_vpn` 0.1.2
  no longer end in a space.

### Security

- **The Wolfi image gets the fixed builds of its base packages.** `deploy/Dockerfile.wolfi` runs `apk upgrade`, but the
  base image pins its packages to exact versions, so nothing was upgraded. The image kept the glibc, OpenSSL and zlib of
  the base image's date, and that glibc has known vulnerabilities. The build now removes the pins first. **If you build
  `Dockerfile.wolfi`, build it again with `--no-cache` to get them.**

## [0.12.1-beta] - 2026-12-30
### Security

- **The container image is built on a newer Python image.** `deploy/Dockerfile` pinned the `python:3.14-slim` image of
  November 5. The one of December 19 has Python 3.14.11 and fixes known vulnerabilities in glibc, OpenSSL, zlib, libzstd
  and shadow. **Rebuild your image to get them.**

## [0.12.0-beta] - 2026-12-30
### Breaking

- **`sentinelone_cloud_detection_rules` 0.2.0 moves to SentinelOne's Long Running Query API, and fails when that query
  fails.** SentinelOne retires `/sdl/api/powerQuery`, which counted the events from each data source, on February 15, 2027.
  The fetcher now uses `/sdl/v2/api/queries` with the same token. **Before you upgrade, check that the role of the service
  user has the Skylight Query API view permission:** a failed query now fails the run as partial, where the run used to
  pass. The rules are kept, and `data_sources` has the error message. The rows in `data_sources` keep their format. The
  token must read each account you want counted, because the query covers every account it can read.

- **`datadog_log_archives` 0.3.0 reads the custom log destinations too, and fails without permission to.** The new read
  needs `logs_read_config` or `logs_read_data`. The Datadog Read Only role has both, so an account with that role needs
  no change. **Before you upgrade, check an account with a custom role:** with neither permission, the run fails as
  partial, the custom destination figures are `null` and the archive figures are kept. The evidence now lists each custom
  destination Datadog forwards logs to, by host. Each archive adds its encryption, how Datadog signs in to the storage
  (an AWS role or a long-lived access key, for example), storage class and rehydration limit, and the summary names the
  Datadog site and its location. `message` says in words what Datadog answered, so that no archives and no destinations
  reads as an answer. It now maps to KSI-SVC-SIN as well. Every field from 0.2.0 is unchanged.

### Added

- **`github_org_security_settings` 0.4.0 lists outside collaborators without two-factor authentication.** The new field
  `outside_collaborators_without_two_factor` holds their logins, and the summary has the count. GitHub shows this list
  only to an organization owner: for any other token, and for managed user accounts, both are `null`. If the list cannot
  be read, the run fails.
- **The guides are now a website.** Search all the fetchers by topic, service or KSI, and open a page for each one with
  what it collects, the credentials it needs, and the commands to run it. Each push to `main` publishes the site
  ([how it is built](docs-site/README.md)). The "What changed" page starts with what to do before
  you update, and each release has its own page that you can filter by service or fetcher.
- **`web_page_text` 0.2.0 records how the page was served over TLS, and its links.** `verify_ssl` is the setting the
  run used. `tls` describes the connection that served the final URL: protocol, cipher and the certificate's subject,
  issuer, DNS names, serial number, validity dates, `days_until_expiry` and SHA-256 fingerprint (null for plain HTTP).
  A validator can now check for valid HTTPS from the evidence itself, not from the run's configuration. `links` lists
  every `<a href>` on an HTML page with its visible text, the href as written and the absolute URL, so a validator can
  check where a link points, such as a `mailto:` contact. A failed run's file now keeps `verify_ssl` and any TLS
  details already read.
- **`aws_ecr_image_inventory` 0.1.0 (beta): every container image in private ECR, as Inventory records.** AWS Config does
  not record images, so `aws_config_inventory` cannot list them. This fetcher writes one record for each image digest in
  each repository (`EVD-AWS-ECR-IMAGE-INVENTORY`), untagged and archived images included. A multi-architecture image has
  one record for each platform, with the tags of its index. Image indexes, attestations, signatures, SBOMs and other
  artifacts get no record and are listed under `left_out`. The unique ID is `<account>/<region>/<repository>@<digest>`,
  the same value as the `Asset ID` column of `aws_inspector_ecr_report` (ID scheme `aws-ecr-image`). A repository that
  cannot be read fails the run, and no records are written. **ECR counts the read of an image index as a pull of that
  index:** see the README if a lifecycle policy expires images by their last pull. Maps to KSI-PIY-GIV.
- **`aws_inspector_ecr_report` 0.3.1 names its asset ID column.** Its new `pipeline:` block has the ID scheme
  `aws-ecr-image` and the column `Asset ID`, so `paramify preset` shows it as linked to `aws_ecr_image_inventory`. The
  CSV does not change. `paramify validate` is stricter for it: see Changed.
- **`deploy/run-and-upload.sh --with-issues` sends scan reports too.** After the evidence and inventory, it runs
  `paramify issues upload` on the run it just collected, so one scheduled command sends everything. A run with only scan
  reports is not a failure. Every upload is tried, and the script exits non-zero when any step fails. It is off by
  default because an upload with `close_cycle: after_run` closes the assessment's cycle. **If you already schedule a
  manifest that collects scan reports,** nothing new is sent: the log now has a `WARN` that they were not sent. The API key
  needs the pipeline permissions ([Send scan reports too](deploy/README.md#send-scan-reports-too)). An unknown option is
  now a usage error.
- **`wiz_vulnerability_findings` 0.5.0 can read only the findings on tagged assets.** New `finding_tag_inclusions` and
  `finding_tag_exclusions` settings take `tag:<name>=<value>` patterns. Wiz applies the filter, so only matching
  findings are downloaded. A pattern needs a value, takes no `*` or `?`, and must match the tag's case in Wiz. The run
  shows the counts, and fails on a malformed pattern, an inclusion that no finding matches (unless `allow_empty` is
  true), and a finding whose asset tags match no inclusion. `wiz_inventory`'s
  `resource_inclusions` and `resource_exclusions` don't apply here, so a list set for all of Wiz changes nothing. With
  neither new setting, every finding is read, as before. Also fixes `project_id`, which failed every run because it used a field that isn't in the Wiz schema.
- **`rippling_vs_knowbe4_training` and `rippling_vs_okta_users` 0.1.0: two comparators on the Rippling roster.** The first
  compares active Rippling employees with KnowBe4 users and enrollments (`EVD-RIPPLING-VS-KNOWBE4-TRAINING`): who passed,
  who is overdue or within the grace period, who has no account, and which KnowBe4 accounts have no active employee. The
  second compares them with Okta (`EVD-RIPPLING-VS-OKTA-USERS`): accounts with no active employee, employees with no
  account, and the share of employees with access, an admin role or Super Admin. Service accounts are the ones
  listed in `service_account_emails`; any other Okta account outside Rippling, admins included, counts as orphaned. Both
  read evidence from the same run and need no access of their own. A person counts as trained only when every evaluated enrollment passed. An unresolved KnowBe4 campaign, or a `campaign_id` that matches no enrollment, fails the comparison with null training counts. Admin counts use active accounts whose detection method is an admin role or group. Map to KSI-CED-RAT, and to KSI-IAM-AAM and KSI-IAM-ELP.
- **`rippling_current_employees` 0.2.0 can read the roster from Rippling supergroups.** With `base_url` set to
  `https://rest.ripplingapis.com`, it collects the members of the group named in `everyone_group` (default `Everyone`),
  for a token that cannot read `/platform/api/employees`. It retries 429 and 5xx, refuses redirects, and sends the token
  only to `rippling.com` and `ripplingapis.com` hosts. A supergroup with `include_terminated` set, or with no members, fails the run. The default API and its records do not change.
- **`aws_securityhub_standards_findings` 0.1.0 (beta): Security Hub findings for one standard at a time.** One target per
  standard (`fsbp`, `nist-800-53`, `cis-5.0.0`, `cis-3.0.0`, `cis-1.4.0` or `cis-1.2.0`), each with its own evidence set,
  such as `EVD-AWS-SECURITYHUB-FSBP`. Run from the Security Hub administrator account in the aggregation Region, it
  covers every member account and linked Region. Passed, failed and suppressed findings are counted by account, control
  and control severity, and each suppressed finding is listed with its control ID, account, resources and note.
  Accounts with no findings are named. A failed call, no findings at all, a Region other than the aggregation Region, or
  an account that administers no members (unless `allow_single_account` is true) fails the run. Maps to KSI-MLA-EVC
  and KSI-CNA-IBP. It replaces `aws_securityhub_fsbp_findings`, which counts every enabled standard together and leaves
  out suppressed findings and most passed ones; that fetcher still works, and its description now says so.
- **`paramify_issues_past_sla` 0.1.0 (beta) counts open issues past their remediation SLA.** It pages `GET /issues` with `limit=1000` and `cursor` until `hasMore` is false, and compares each open issue's age to the SLA for its severity. A hand-set due date later than that SLA is counted as a mismatch. An unmapped severity is counted and does not drop the issue. A failed or short read keeps the issues already read and writes the summary counts as null.
- **`aws_s3_inventory`, `aws_s3_vulnerability_report` and `aws_s3_nessus_report` 0.1.0: S3 exports for Paramify
  pipelines.** The S3 versions of the Splunk data feeds, for a tool that writes exports to a bucket. Each target is one
  prefix, and the newest file under it is read. `aws_s3_inventory` turns a CSV, JSON Lines or JSON asset list into
  inventory records, with `unique_asset_identifier` from the target's `id_field` and its own evidence set
  `EVD-S3-INVENTORY-{name}` (ID scheme `s3-export-id`); a record with no ID or a duplicate ID withholds every record.
  The two report fetchers send the scanner's CSV or `.nessus` file byte for byte to a vulnerability assessment, one
  assessment per target. They are two fetchers because the uploader's content type and Paramify's parser follow the
  declared format. A report is not sent when it is empty (it would close every open issue) unless `allow_empty` is
  set, when it is cut off or not the right format, when the download stops partway, or when it is older than
  `max_age_hours` (default 168). A CSV cut exactly at the end of a row can't be seen. Every fetcher also reads the
  subfolders of its prefix, so an old file moved into one is read as the newest. `aws_s3_export` now reads S3 through
  the same shared module (`fetchers/aws/_shared/s3_files.py`), which also refuses a 0-byte file, a CSV row shorter than
  its header and a download that stops partway.

- **`aws_s3_export` 0.1.0: the newest file under an S3 prefix, as evidence.** For a tool that the runner can't
  reach but that writes exports to a bucket on a schedule. Each target is one prefix with its own evidence set,
  `EVD-S3-EXPORT-{name}`, in the same way as `servicenow_scripted_rest`. The evidence holds the file (JSON as JSON,
  JSON Lines and CSV as records, anything else as text), its key, last-modified time, size and SHA-256, and
  `summary.age_hours`, so a validator can fail when the exports stop arriving. No matching file, a file over
  `max_mb` (default 25) and a file that doesn't read as its format each fail the run with `bad_config` instead of
  writing empty evidence. Example manifest: `examples/aws_s3_export_run.yaml`.
- **`paramify_authentication_activity` and `paramify_trust_center_deliverables`, each with a validator.** The first
  reads the workspace's audit log over `lookback_days` (30 by default): every sign-in, and every change to the
  authentication, Okta, SAML, SCIM and general workspace settings, with who made it. Its validator
  `paramify_sign_ins_and_auth_changes_attributed` requires every entry to name who acted, and fails on a log with no
  sign-in. It shows activity, not the current settings, which the Paramify API doesn't return. The second asks for each
  Document Robot deliverable of a program and records which are published to its Trust Center, with size and SHA-256.
  Its validator `paramify_trust_center_expected_deliverables_published` requires every type named in
  `expected_deliverables` to be published. `paramify programs target` now adds its targets too, and
  `collection_succeeded` covers both evidence sets.
- **`zendesk_help_center_category` 0.1.0 lists the public articles in one Help Center category and reports publication freshness.** It follows `next_page` for sections and articles, fails when the collected count differs from the API `count`, and writes `articles_created_in_window` from `created_at` against `freshness_window_days`, leaving out dates after the collection time. Each article's text is recorded as its length and SHA-256; `include_article_text` adds the text itself. `zendesk_category_recent_article_created` passes when that count is at least 1. The evidence set is listed under `collection_succeeded`. Maps to KSI-CMT-LMC.

- **Four validators on `EVD-WIZ-SCAN-COVERAGE` (`validators/wiz/`, `source: community`), and the set listed under
  `collection_succeeded`.** `wiz_enabled_connectors_healthy` fails when any enabled connector reports a status other
  than `CONNECTED` or `INITIAL_SCANNING`, a null status included; `wiz_connector_status_fields_present` is its
  integrity partner. `wiz_stale_scan_threshold_within_cadence` requires `stale_scan_threshold_days` of 3 or less, for
  the FedRAMP 20x Class C VDR cadence; the fetcher's default is 7, so a run on defaults fails it until
  `WIZ_STALE_SCAN_DAYS` is set. The threshold is written into the regex rather than compared by an ordering rule,
  which may compare as strings. `wiz_no_stale_scans` requires `stale_scan_count` of 0, so the set fails when any
  cloud account is past that threshold.

- **Links to each platform's page.** `paramify describe` gives the web address of the page that says which access a
  platform needs and how to test it. `paramify doctor` gives it for each platform with a missing secret, a manifest
  error or a failed `--probe`. `paramify env` puts it above the platform's variables. With `--json`, it is
  `setup_page` in `describe` and `env`, and `setup_help` in `doctor`.
- **`paramify env` shows the whole note for each variable.** It cut notes at 100 characters, often before the part that
  says where to create the credential.
- **Corrected help text for seven platforms.** Rippling, Sophos and CrowdStrike notes name the current menu or scope.
  Tenable notes and its `403` message name the role that exporting a scan needs, not only Can View. Alertmanager's says
  that the fetcher cannot use basic authentication. Azure DevOps audit streams now has a short first sentence.
  Checkov's `soft_fail` says that findings never fail the run.
- **`aws_backup_recovery_high_availability` 0.3.0: AWS Backup plans, vaults and jobs.** Beside the EBS snapshots and
  DLM policies, `results` now has a `Backup_Plan` record for each backup plan, with its rules (schedule, retention,
  target vault, copy actions) and what each of its selections covers (resources, tags, conditions), a `Backup_Vault`
  record for each vault with its lock settings, and a `Backup_Job` record for each backup job AWS Backup still lists
  (the last 30 days, every state). A failed call sets `metadata.partial_failure` and adds an entry to
  `metadata.api_failures`. The new permissions are listed under Changed.
- **`web_tls_scan` 0.1.0: the TLS grade of each public host.** Scans every host in `WEB_TLS_SCAN_HOSTS` with
  the Qualys SSL Labs API v4 (`EVD-WEB-TLS-SCAN`) and records each endpoint's grade, protocols, forward secrecy, RC4 and
  known-vulnerability checks, and the certificate expiry. A host passes when every endpoint grades A-, A or A+ with no
  detected vulnerability and no TLS 1.1 or older. If a host or one of its endpoints cannot be tested, the pass counts are
  `null` and the run exits 1. Needs an email registered with SSL Labs, not a token. Each run shows Qualys's terms
  and service messages before it scans, and scans nothing if the messages can't be read.
  Three validators check that every host passes, that every endpoint was tested and offers no TLS 1.1 or older, and that
  the protocol fields are present. Maps to KSI-SVC-SIN.
- **`datadog_log_sources` 0.1.0: which sources send logs to Datadog, and is any of them quiet?** Lists the installed
  integrations, and each log source with its indexed log count and the last hour it sent a log (`EVD-DD-LOG-SOURCES`).
  `lookback_days` (7) sets the window, `quiet_hours` (24) says when a source counts as quiet, and `expected_sources`
  names the sources to report as missing. An organization with no logs passes with `no_logs_in_window` and a message
  that the evidence shows no log coverage. A count that timed out or whose pages overlap fails the run and reads null.
  The counts by hour are a second request: if only that one fails, the run fails, the totals stay and the last-log
  figures are null. Needs `integrations_read` on top of the Datadog Read Only role. Maps to KSI-MLA-LET and KSI-MLA-OSM.
- **`datadog_sensitive_data_scanner` 0.1.0: is sensitive data scanned, and what happens to a match?** Every Sensitive
  Data Scanner group and rule for logs, APM, RUM and events (`EVD-DD-SENSITIVE-DATA-SCANNER`): on or off, the products it
  scans, any sampling, and whether a match is redacted, partially redacted, hashed, masked (so it can be shown again)
  or left readable. A rule counts as active only when its group is on too, and a figure that needs a switch Datadog
  didn't send is null. Patterns, keywords, suppressed values and replacement text can quote real data, so they are left
  out. The scanner's groups for code, Agent Observability, AI Guard and cloud storage are not read. Needs
  `data_scanner_read`, which the Datadog Read Only role doesn't include. Maps to KSI-SVC-SIN.
- **`sentinelone_activities` 0.2.0 reports alerts nobody has reviewed within a review window.** It now also reads
  unresolved and in-progress threats and cloud-detection alerts, and records the age of each. The new `summary` counts
  those awaiting review within and past `review_window_days` (`SENTINELONE_REVIEW_WINDOW_DAYS`, default 7) and those
  with no readable timestamp. In-progress alerts are counted on their own and are never overdue. Alert status changes
  and analyst verdicts are collected as activities and listed on their own. A count whose call failed is `null` and the
  run exits 1. **Check your token:** it must now also read threats and cloud-detection (STAR) alerts, or a run that
  passes today exits 1. An empty activity list now reads `status: success`, not `partial_or_empty`, and `api_failures`
  is now under `metadata`. Two validators on `EVD-S1-ACTIVITY` check for overdue alerts and missing timestamps, and
  `collection_succeeded` now covers the set.
- **Data from Splunk: `splunk_inventory`, `splunk_vulnerability_report` and `splunk_search`.** Each target is one SPL
  query (an index, a lookup table or a saved search) with its own destination: its own evidence set, or its own
  vulnerability pipeline. A target delivers every row or none. It fails when Splunk shows that rows are missing, which
  includes a `sort` that keeps 10,000 rows, a subsearch cut by its row or time limit and an index the token cannot
  search. A query that writes, such as `outputlookup`, is refused. They need only the `search` capability. See [Pulling data from Splunk](docs/splunk_data_guide.md).
- **Per-target destinations for pipeline fetchers.** An inventory fetcher can give each target its own evidence set. A
  target of an issue-report fetcher can set its own `assessment_id`, `assessment_name` and `close_cycle`, over the
  entry's. `paramify assessments select --target <name>` writes them. A target that fails keeps only its own assessment
  open. **Check your manifests:** `assessment_id`, `assessment_name` and `close_cycle` on a target had no effect before.
  They now decide where the report goes and whether its cycle closes, also over an override in the uploader config.
- **`paramify preset`** lists the evidence set of each target for an inventory with one set per target.
- **`gitlab_merge_request_sast_results` 0.1.0: was each merged change scanned, and what did the scan find?**
  One record per merged merge request (`EVD-GITLAB-MR-SAST`): the pipeline that ran at or before the merge, the SAST
  and secret-detection jobs on it matched by a configurable job-name pattern, whether each finished before
  `merged_at`, and how many findings it reported. GitLab expires job artifacts after 30 days, so the count comes from
  `gl-sast-report.json` when it can be read and is otherwise parsed out of the analyzer's own summary line in the job
  log; `findings_source` says which, or `unavailable` when neither could be read. The report is not always readable
  even when it is there: the GitLab SAST template publishes it with `artifacts: access: developer`, so a Reporter
  token that reads the project's pipelines, jobs and traces is refused that one file. Both that 403 and the 404 on an
  expired artifact are ordinary rather than failed reads, so the log fallback runs and the run still succeeds;
  `artifact_status` on each job records which it was and `summary.sast_reports_forbidden` counts the access gap, whose
  only cost is `findings_by_severity`. GitLab's SAST template jobs run with
  `allow_failure: true` and report `success` whatever they find, so `sast_passed` counts a successful job that allows
  failure and reported findings as not passed, and reads null when that job's findings could not be read at all. An
  unreadable merge request list writes `results: null`, not the empty list a project with no merged merge requests
  writes, and a merge request whose pipelines could not be read leaves its own verdicts null. An instance that does
  not answer at all is reported as `target_unreachable` rather than `partial_failure`, so an unreachable self-hosted
  GitLab is triaged as the network problem it is. Only parsed counts are
  written — no log text, token or finding detail. Supports project targets. Maps to KSI-CMT-VTD and KSI-CMT-LMC.
  A report GitLab has already cleaned up reads `expired`, like a 404. `max_results` keeps the most recently merged, and
  `summary.truncated` and `summary.merged_mrs_in_window` say when it left some out.
- **`aws_ses_email_identities` 0.1.0: SES identity authentication and account sending posture.** Lists every SES
  identity in a region and records verification, DKIM status and key length, and custom MAIL FROM, plus account sending,
  production access, enforcement, and bounce and complaint suppression. If the identity list cannot be read, the
  identity counts are null, not zero. `aws_discovery_beta` now lists SES email
  identities (`ses_email_identity`) per region.
- **`aws_centralized_config_rules` 0.1.0 (beta): AWS Config rule compliance across an aggregator.** Every rule result
  for each account and region in a Config aggregator (`EVD-AWS-CENTRAL-CONFIG-RULES`), the results with
  `INSUFFICIENT_DATA` listed apart, and every non-compliant resource with its annotation, read in the region of its
  own rule result with no cap. Each account's rule results are counted from the full list beside AWS's own summary,
  which stops at 25 rules. `aggregator_name` is optional: left blank, the only aggregator in the region, or the only
  organization aggregator among several, is used, and the evidence records which. `target_account_id` limits the run
  to one account. Each aggregator source's last update status is recorded, and the source accounts of an account
  aggregator with no rule results are listed. A source that is not `SUCCEEDED`, a source account with no rule results,
  an unknown or ambiguous aggregator, a target account outside an account aggregator's sources, or no rule results at
  all fails the run, as does any failed call. Needs `config:DescribeConfigurationAggregators`,
  `config:DescribeConfigurationAggregatorSourcesStatus`,
  `config:DescribeAggregateComplianceByConfigRules`, `config:GetAggregateConfigRuleComplianceSummary` and
  `config:GetAggregateComplianceDetailsByConfigRule` in the aggregator's account. Maps to KSI-MLA-EVC and KSI-SVC-ACM.
- **`github_pull_request_checks` 0.4.0: change records on merged pull requests.** With `include_change_records`, each
  merged pull request reports which `change_record_sections` it filled in (an unchanged template prompt reads as not
  filled, and text under a subheading counts toward its section) and the work items it links, closing or not: GitHub
  issues are looked up and read as verified, broken (no such issue) or unverified, and Linear links as unverified. A
  pull request link, or a `#number` that is a pull request, is listed under `pull_request_references`, not as a broken
  link. Markdown and HTML links are read by their destination, so a `#553` label on a link to another repository is
  not read as `#553` in this one; code blocks and inline code are not read for links. The template is the repository's
  own, or the organization's default in a public or internal `.github` repository (`pull_request_template_repository`
  says which). `max_work_item_lookups` (2000) limits the lookups in one run, and reaching it fails the run. A lookup
  another organization denies (for example with an IP allow list) leaves that link unverified and the run continues. A
  pull request is traceable with a verified work item or with every section filled; the summary counts untraceable
  merges, split by human and bot authors, merges with broken links, merges with unverified links (with
  `unverified_work_item_links_by_reason`) and merges that reference pull requests. The description text is not kept.
- **Admitted Kubernetes Pod security validators.** For `EVD-KUBERNETES-ADMITTED-POD-SECURITY`, the
  configuration validator requires one versioned comparison with equal security-setting fingerprints.
  The existing collection-health validator checks the report's exit code. See the
  [evidence format and synthetic sample](docs/admitted_pod_security_evidence.md).
- **`k8s_admission_policies` 0.1.0 (beta): the admission policies of each EKS cluster.** One record per cluster
  (`EVD-K8S-ADMISSION-POLICIES`) with native ValidatingAdmissionPolicies and their bindings (v1, else v1beta1), Kyverno
  ClusterPolicies, Policies and PolicyExceptions with each rule's type, failure action and image patterns, the Kyverno
  CEL policies (ValidatingPolicy, ImageValidatingPolicy, their namespaced kinds and their PolicyExceptions, read only
  when the cluster serves `policies.kyverno.io`), Gatekeeper ConstraintTemplates and every constraint with its
  enforcement action, parameters and audit violations, and the Pod Security Admission enforce, audit and warn labels
  of each namespace. Each policy has a best-effort `allowed_registries` list beside its raw rule; a negated CEL
  expression and the variables it uses give no registries. Kyverno `generate` and `mutate` rules and `context` entries
  are not copied, and string literals in CEL that uses `http.Get` or `http.Post` are replaced with `"REDACTED"`,
  because they can hold secret values. An engine that the cluster does not serve is `installed: false` and the run succeeds; a
  list that could not be read is `null` and the run exits 1. The violation total is `null` when a constraint was not
  audited, and every summary count is `null` when no cluster was read because of a failure. Needs `list` only
  (ClusterRole in the fetcher's README). Maps to KSI-CNA-DFP and KSI-SCR-MIT.
- **Every evidence artifact records which code produced it.** The runner stamps each envelope's `metadata`, each
  issue-report record in `_issue_reports.json`, and `_run_metadata.json` with `code_commit`, the newest commit of
  the code that is on github.com/paramify/paramify-fetchers (never a local-only commit); `code_local_commits`, how
  many local commits on top touch `fetchers/`, `comparators/` or `framework/`; `code_dirty`, whether those folders
  held uncommitted changes or files not in git; and `code_tag`, only on an exact release. The Paramify artifact note gains
  `code=<commit>[+N][-dirty]`. `install.sh` and `paramify update` work the stamp out from git and store it in
  `framework/_code_stamp.json`, which git ignores; a container or a pipeline can pass it in `PARAMIFY_CODE_STAMP`.
  The runner never calls git. It checks a fingerprint of those folders instead: when the code has changed since it
  was stamped (a manual `git pull`, a local commit, an edited fetcher), or another clone's `paramify` ran it,
  `code_commit` is `unknown` and `code_dirty` is `true`. With no stamp every field is `unknown`. Either way the run prints why and goes on. After the update that
  brings this in, run `paramify update` once more to write the first stamp.
- **Container images carry the code stamp.** `deploy/Dockerfile` and `deploy/Dockerfile.wolfi` take a
  `PARAMIFY_CODE_STAMP` build argument and keep it in the image, and `deploy/docker-compose.yml` passes it from the
  shell. Build with `PARAMIFY_CODE_STAMP="$(python3 -I framework/code_stamp.py)" docker compose -f
  deploy/docker-compose.yml build`; the host needs `python3`, not the virtualenv. `paramify update` prints that
  command when it says to rebuild the image. An image built without it uses the stamp that `install.sh` or
  `paramify update` stored in the clone. If there is none, or the code has changed since, the image still works: the
  build prints a warning, and each run says the stamp is unknown.
- **`qualys_was_findings_csv` 0.1.0: Qualys WAS findings in the layout of the Detections list download.** For an
  assessment that already has an intake preset for the CSV people download from Qualys by hand: 11 lines, the header on
  line 12, and the same 50 columns. It reads the same findings as `qualys_was_findings`, with the same settings and
  checks. The search does not return a finding's group, so the fetcher reads one finding for each QID to fill `Group`
  and `Group Title`. A group that cannot be read fails the run, and a run that needs more of these calls than its
  timeout allows stops before the first one. Dates are in UTC. `Fixed Date` is filled for fixed findings only, and a
  fixed finding with no date fails the run. 20 columns stay empty and are listed in the README. `Criticality` is empty
  for severity 4 and `Is Found` for `PROTECTED`, with a warning in the log. Finding names are written exactly as Qualys
  gives them, with no guard against spreadsheet formulas.
- `qualys_was_findings` now reads through the new `fetchers/qualys/_shared/qualys_was.py`. Its requests and its report
  are unchanged.
- **42 community validators on 18 Azure, Checkov and Istio evidence sets.** Each one fails when a field it reads is null
  or absent. The checks that count "every X" also fail when nothing is in scope, except the scale-set Trusted Launch
  and Policy exemptions checks. The PIM and Entra role-assignable group checks also pass when there is nothing to
  count. The sets that had no validator before are Bastion (`EVD-AZURE-BASTION-CONFIGURATION`), resource PIM
  (`EVD-AZURE-PIM-ACTIVATIONS`), Azure Firewall (`EVD-AZURE-FIREWALL-CONFIGURATION`), MySQL (`EVD-AZURE-MYSQL-CONFIG`),
  managed disks (`EVD-AZURE-DISK-ENC`), VM hardening (`EVD-AZURE-VM-HARDENING`), Checkov Terraform
  (`EVD-CHECKOV-TERRAFORM`) and Istio encryption coverage (`EVD-ISTIO-ENCRYPTION-COVERAGE`: STRICT namespace defaults
  and workload policies, no unapproved workload outside the mesh or weakened port, gateways on TLS 1.3 that redirect
  HTTP). These eight sets now also list `collection_succeeded`. The other validators add checks that the existing
  validators on AKS, Defender for Cloud vulnerabilities and plans, Entra (dormant users, authentication methods,
  groups, legacy authentication), Key Vault rotation, Policy exemptions and Sentinel analytics rules do not make. On
  Entra groups, a new integrity check fails when the members of a hidden-membership group could not be read.
- **`gitlab_access_tickets` 0.1.0: access tickets and their approvals.** One record per issue in the project that has
  a configured access label (`EVD-GITLAB-ACCESS-TICKETS`): its state, author, assignees, dates, who closed it, labels
  and label events, `confidential`, `kinds` (the access labels it has), linked issues and closing merge requests.
  With `approval_label` set, the fetcher replays the add and remove events of that label in order. The approval is
  the add that was in place at the close, so a removed label takes the approval back. Each ticket records when, by
  whom, `approved_before_close` and `self_approved` (the author added the label). A ticket that has the label but no
  add event has an unknown approval (`approval_event_missing`). The summary counts `closed_without_approval`,
  `approved_after_close` and `self_approved`, with `median_days_to_close`. GitLab's `labels` filter needs every
  label it names, so the fetcher makes one list call for each label and keeps each issue once. A configured label
  that does not exist in the project or its groups is a `LabelNotFound` failure. Only the configured description
  sections are kept; comment text is not. A per-issue list that could not be read is null and the run exits 1. Needs
  `read_api` and the Reporter role. Maps to KSI-IAM-ELP, KSI-IAM-JIT, KSI-IAM-AAM and KSI-IAM-APM.
- **`gitlab_incidents` 0.1.0: incidents, their reviews and corrective actions.** One record per issue of type
  incident, or with a configured incident label (`EVD-GITLAB-INCIDENTS`): severity (from a label prefix, else the
  incident's severity field), dates, labels with the date each was added, linked issues, the linked post-incident
  review (`review_label`) and corrective actions (`action_label`) with their due dates, and the sections Root cause,
  Timeline, Impact and Corrective actions of the description. A task list in a section is content, and its lines
  stay in the text. The summary counts incidents by severity, `closed_without_review`, `missing_sections` and
  `open_corrective_actions_past_due`. A configured incident label that does not exist is a `LabelNotFound` failure.
  Incident timeline events are GraphQL-only and are not read. Needs `read_api` and the Reporter role. Maps to
  KSI-INR-RIR, KSI-INR-AAR and KSI-INR-RPI.
- Both read issues through the new `fetchers/gitlab/_shared/`. `gitlab_merge_request_summary` now imports its
  description-section parser and its rate-limited GET from there, and lists them under `Shared code:`. Its evidence
  changes only for a code block in a description (see Fixed).
- **`gitlab_project_settings` 0.1.0: the settings that control how a change reaches a GitLab project's default branch
  and environments.** One record per project (`EVD-GITLAB-PROJECT-SETTINGS`) with the merge checks (pipeline must
  succeed, discussions resolved, merge method, squash option), each protected branch with who can push, merge and
  unprotect, the approval settings and approval rules with approver user names, group paths and branches, the merge
  request approval setting with its group locks, each protected environment with its deployers and approvals, and
  the name and flags of each CI/CD variable. Variable values and descriptions are never kept. Summary counts, no
  verdicts. GitLab answers 403 or 404 both for a Premium feature on the Free tier and for a token without the role,
  so the fetcher reads `not_available_on_tier` only when the project's own answer shows that the tier lacks the
  feature and the token is a Maintainer; any other refusal fails the run. Approval rules that GitLab returns on a
  tier without approvals also read `not_available_on_tier` and are not counted, because that tier does not enforce
  them. All calls share one 480-second deadline. Needs a `read_api` token with the Maintainer role. Maps to
  KSI-CMT-VTD, KSI-CMT-LMC, KSI-IAM-JIT, KSI-PIY-RSD, KSI-IAM-SNU and KSI-SVC-ASM.
- **`aws_cloudhsm_clusters` 0.1.0 (beta): CloudHSM clusters, their HSMs and their backups.** One record per CloudHSM
  cluster in the region (`EVD-AWS-CLOUDHSM-CLUSTERS`) with its state, mode (FIPS or NON_FIPS), VPC, subnet mapping,
  security group, network type, backup policy and retention, source backup, and each HSM with its Availability Zone,
  subnet and ENI. Each cluster also has its backup count, its `READY` backup count and its 10 newest backups. The
  summary counts clusters, HSMs and clusters with `ACTIVE` HSMs in 2 or more Availability Zones. An HSM that is not
  `ACTIVE` stays in `hsms`, but its zone does not count. `cluster_id` is kept as AWS returns it, so a validator can
  join it to `cloud_hsm_cluster_id` in `aws_kms_key_rotation`. The cluster certificates and the PRECO password are not
  kept. A region where AWS does not offer CloudHSM (by AWS's published region list, read only when the standard, FIPS
  or dual-stack endpoint cannot be reached) records `service_status: unsupported` and succeeds. A region with no
  clusters succeeds with an empty result. A list whose call failed reads null and the run exits 1. Needs
  `cloudhsm:DescribeClusters` and `cloudhsm:DescribeBackups` (optional `ssm:GetParametersByPath`).
  `aws_discovery_beta` now lists CloudHSM clusters too. Supports profile/region targets. Maps to KSI-SVC-ASM.
- **`aws_direct_connect_vpn` 0.1.0 (beta): Direct Connect and site-to-site VPN in one region.** One file per region
  (`EVD-AWS-DX-VPN`) with each Direct Connect connection and LAG and its MACsec encryption mode, port encryption
  status and key states, each virtual interface with its type, VLAN, gateways and BGP peer state, each Direct Connect
  gateway with its associations, and each VPN connection with its routes, per-tunnel IKE and phase 1 and 2 settings,
  logging and tunnel status, plus customer gateways and a count of each. The pre-shared key, the customer gateway
  configuration and the BGP authentication key are left out. A failed call
  reads null and the run exits 1; none configured is an empty list. A Direct Connect endpoint that cannot be reached
  is `unsupported`, not a failure, only when the public SSM region list confirms that the region does not offer
  Direct Connect; otherwise it is a failure. Cloud WAN gateway associations and VPN concentrator attachments are
  recorded. Maps to KSI-CNA-MAT, KSI-CNA-RNT and KSI-SVC-SIN.

### Changed

- **Two changes to scan uploads can affect a schedule.** Check them if you use `--only` or `close_cycle: after_run`:
  - `paramify run --only` refuses a config value that refers to a secret of an entry that it leaves out, as a full run
    does. **A run that passed before can now fail:** keep that value in a variable that no entry uses as a secret.
  - A manifest entry whose own `assessment_id` reads a variable that is not set keeps every cycle of the run open. The
    cycles closed before, also when the variable was left unset on purpose to use the category's value. Remove the
    `assessment_id` reference from the entry, so that the category's value applies.
- **The [KSI mapping page](docs/ksi_mapping.md) is easier to read.** It starts with one table of all the KSIs, groups the
  fetchers by platform, and collapses the long lists. The links to the FedRAMP Marketplace and NIST CMVP fetchers work.
- **80 fetchers have a clearer `description`.** Each one now says which settings or records the fetcher collects, in one or
  two sentences, without KSI codes or notes on how the fetcher runs. What the fetchers collect is unchanged, and so are
  their versions. An evidence set that you already have in Paramify keeps its text.
- **`paramify validate` refuses `delivery: direct` and `no_request: direct` on `aws_inspector_ecr_report` 0.3.1.** The
  fetcher now has a `pipeline:` block, and no pipeline fetcher can have these settings. **A manifest that passed before
  can now fail:** remove the setting from the entry. It has no effect on a scan report.
- **`okta_least_privilege` 0.3.3 records each admin row's status and leaves out deprovisioned accounts.** A deactivated account found from an old log event is no longer listed or counted as an admin. Admins who are locked out, suspended or resetting a password stay listed with their status.
- **Action required: `aws_backup_recovery_high_availability` 0.3.0 needs new permissions.** Add
  `backup:ListBackupPlans`, `backup:GetBackupPlan`, `backup:ListBackupSelections`, `backup:GetBackupSelection`,
  `backup:ListBackupVaults` and `backup:ListBackupJobs` to the role before you upgrade. A role that worked with 0.2.0
  fails the run without them.
- **The AWS fetchers are now Python (boto3), with the same evidence.** This covers every bash AWS fetcher, and each one
  gets a patch version. The file name, every key and value, the exit code and the failure code are unchanged. CI
  compares each fetcher with recordings of its bash version. Three things differ. The error text in a failure reason is
  now boto3's. A target's region now wins over an `AWS_REGION` set on the runner, which the AWS CLI let override it.
  The default install (`all`) now includes boto3, so the AWS fetchers no longer need `jq`, and only
  `aws_config_inventory` and `aws_discovery_beta` need the AWS CLI. A clone installed without extras needs `pip install
  -e '.[aws]'`. The install also brings what boto3 needs to use a profile signed in with `aws login`.
- **`paramify run` shows fetcher lines that start with `NOTICE: `.** A fetcher's own output is still hidden, except a
  stdout line it marks this way for the user to see. It goes to stderr, also with `--json` and `--print-run-dir`.
- **`datadog_log_pipelines` 0.4.0: what each processor does.** Each pipeline lists its processors, nested ones too, with
  their type, whether they run (the processor and every pipeline around it are on), and whether they remove an attribute
  or write fixed text to one. The summary counts and lists both kinds. Parsing rules, sample logs and lookup tables are
  not copied. A processor that can't be read now fails the run as partial, with the pipelines kept. Every field from
  0.3.0 is unchanged.
- **`datadog_log_indexes` 0.4.0: exclusion filters.** Each index lists its exclusion filters with their query, sample
  rate and whether they are on. The summary counts them and names the indexes with a filter that matches and drops every
  log. A figure is null if an index comes back without its filters, or a filter without the switch or rate it needs. A
  filter that can't be read now fails the run as partial, with the indexes kept. Every field from 0.3.0 is unchanged; the
  evidence set's text now says that `daily_limit_gb` holds log events divided by one billion, not gigabytes.
- **`datadog_monitors_list` 0.3.0: which monitors can't alert anyone.** Each monitor adds its draft status, whether an
  active downtime mutes it and until when, where its first alert goes (its message, a notification rule or nobody),
  priority, and created and modified dates. A monitor that names someone only for a re-notification is `escalation_only`,
  or `none` when it isn't set to re-notify. The evidence also lists the active downtimes, notification rules and monitor
  policies. Muting needs `monitors_downtime`, which the Datadog Read Only role doesn't include: **without it the run
  still passes**, the mute figures are null and `metadata.not_readable` names the permission. The other new reads use
  `monitors_read`, as before, and fail the run as partial if they fail or a record can't be read. Every field from 0.2.0
  is unchanged.
- **Two targets with one destination are refused.** `paramify validate` reports, and `paramify run` does not start,
  targets whose names give the same evidence set (`net-devices` and `net devices`) or the same output file (`prod.eu` and
  `prod eu`), also in different entries. This applies to the Splunk data fetchers and `servicenow_scripted_rest`. The file
  check works for each fetcher that names a target field in `output.path`, as `splunk_search_<name>.json`.
- **An overwritten issue report is not uploaded.** When a later target writes over a report, the run drops the first
  target's record, because the file holds other rows, and no cycle closes on that run.
- **The terminal UI shows names, values and errors exactly as written.** Text from manifests, Paramify workspaces,
  fetchers and error messages could be read as console markup, so a `[` in it could disappear, change the styling or
  stop the screen from drawing. Tables, notifications, dialogs, form labels, the settings buttons, panel titles, the
  header and the catalog now treat that text as plain text.
- **Splunk README: a step-by-step access guide.** `fetchers/splunk/README.md` now shows how to create the role, user and
  token in Splunk Web, with screenshots, a test command and links to the Splunk documentation. It corrects the default for
  token authentication (on in Splunk Enterprise 10.4) and documents the 50,000-row limit on searches.
  How to build a Splunk fetcher is now in its own guide, `docs/splunk_fetchers_guide.md`.
- **The container entrypoint treats loaded secrets as data, and cron jobs get multi-line values intact.** With
  `PARAMIFY_SECRETS_ID`, each key must be a valid variable name and must not change how programs run (`PATH`, `LD_*`,
  `BASH_ENV`, `PYTHONPATH` and similar). Otherwise the container stops at startup and names the key, never the value.
  A list as a value is refused, as a nested object already was. On the Debian image, the scheduler's environment
  snapshot keeps quotes and newlines, so a PEM key reaches each job unchanged, and only the container's user can read
  the file.
- **`azure_key_vault_key_rotation` 0.8.0: keys and secrets of vaults that refuse ARM come from the data plane.**
  When a vault's network rules (a private endpoint with public network access disabled) make ARM answer `ForbiddenByConnection` to
  `keys.list()` or `secrets.list()`, the fetcher lists that vault's keys with `KeyClient.list_properties_of_keys()`
  and its secrets with `SecretClient.list_properties_of_secrets()` instead: names, dates and expiry, never a secret's
  value. Run it from inside the vault's network for this to work; if the data plane can't list them either, the run
  fails and the counts read unknown, not 0. Keys listed this way have `key_type` and `key_size` null. Each vault
  gains `management_plane_status`, `keys_source` and `secrets_source`, and the summary gains
  `management_plane_forbidden_by_connection_vaults`. `management_plane_status` reads `failed` when ARM's list failed
  for any other reason, a vault firewall included; those runs still fail. An `id:` exclusion for one key or secret
  matches whichever plane listed it. Adds the `azure-keyvault-secrets` dependency.
- **Two IAM role validators on `EVD-IAM-ROLE-DETAIL` are stricter.** `iam_role_no_admin_equivalent_grant` now counts
  any action made only of wildcards (`*:*` as well as `*`), and an Allow with `NotAction` on Resource `*` or with
  `NotResource`. `NotAction` in a Deny, on named resources or in the permissions boundary is not counted.
  `iam_role_trust_requires_external_id` now reads the `sts:ExternalId` condition key in the trust policy only, not the
  same text in a tag or another policy. **A role that passed before can now fail**, for example one with
  `PowerUserAccess`. Run `paramify validators sync --update` to update validators already in a workspace.
- **`aws_alb_waf_coverage` 0.2.0 confirms each ALB's Web ACL from both sides.** For each attached Web ACL it also
  calls `list-resources-for-web-acl`, so each ALB's new `ListedByWebAcl` says whether its Web ACL lists it back, and
  each Web ACL gains `LoadBalancers`, the ALBs it lists. New summary fields count the ALBs and internet-facing ALBs
  confirmed both ways, and `all_internet_facing_albs_confirmed_both_ways` is true when every internet-facing ALB is
  (`null` when the region has no internet-facing ALB, so an empty or wrong region does not pass).
  The fetcher needs `wafv2:ListResourcesForWebACL` (`AWSWAFReadOnlyAccess` has it). Without it, those fields read
  `null` and the run fails (exit 1); so do the one-sided counts `albs_not_listed_by_their_web_acl` and
  `web_acl_listings_not_matched` when any ALB is unread from either side. The existing fields do not change.

### Fixed

- **`okta_passwordless_authentication` 0.5.1 no longer claims "100% user enrollment" or a YubiKey model that it did not
  check.** When a sign-on policy rule required a security key, `note` said that YubiKey 5 FIPS was enforced "as evidenced
  by 100% user enrollment", even if some users had no key. It now says what was found: the rule, and how many active users
  have a key. The other fields do not change. **Do not rely on the `note` in evidence from an earlier version.**
- **`aws_ecr_image_inventory` 0.1.1: a repository deleted during the run is no longer in the failure reason.** When another
  repository failed, the reason could quote the deleted one's error first. The records do not change.
- **`paramify issues upload` no longer closes a cycle when a scan is missing from the run.** Closing marks every open
  issue the cycle never saw as resolved. With `close_cycle: after_run`, the cycle still closed when a scan of the same
  assessment was not discovered, passed without writing a file, was left out by `--only`, or never started because the
  run was stopped partway. It also closed when another entry's `assessment_id` reference could not be read, and when a
  scan could not be written to `_issue_reports.json`. The reports are now processed, the cycle stays open, and
  `close skipped` says why. When nothing shows which assessment the scan belongs to, as after a stopped run or an
  unreadable reference, no cycle of the run closes. Otherwise the other assessments still do. A scan that writes a report
  with no findings still closes. **A run collected before this version doesn't close by itself:** check that every scan
  is there, then use `paramify issues close`. `_issue_reports.json` (schema 1.2) lists the scans that did not run in
  `skipped`. Two changes can affect a schedule: see Changed.
- **`aws_backup_validation` 0.4.0 no longer says that a bucket setting is off when AWS refused to show it.** Versioning,
  replication and encryption that could not be read are `null`, and the run fails; it passed. So are the summary counts,
  and the recovery points of a vault, when they could not be read: they were `0` or an empty list.
- **A setting that AWS refused to show is `null`, not "off" or "none", and the run fails.** This changes
  `aws_s3_encryption_status` 0.3.0 (a denied bucket counted as not encrypted), `aws_iam_users_groups` 0.4.0 (a denied
  login profile, key list, MFA list or group list read as none) and `aws_glacier_encryption_status` 0.3.0 (a denied
  policy or lock read as none). **A run that passed before can now fail:** for example, when a bucket policy denies
  `s3:GetEncryptionConfiguration`. The failure names the bucket, user or vault.
- **`aws_iam_roles` 0.4.0 fails when the account password policy could not be read.** The run passed, and the evidence read
  as if the account had no policy. `Policy` is still `null` in both cases, but the run now passes only when AWS says that
  there is no policy. **A run that passed before can now fail** without `iam:GetAccountPasswordPolicy` (in ReadOnlyAccess
  and SecurityAudit, not in ViewOnlyAccess).
- **`aws_waf_all_rules`, `aws_waf_dos_rules` and `aws_athena_encryption_status` 0.2.2 read every page.** They read only
  the first page: 100 web ACLs or 50 workgroups. A later page that fails now fails the run. The fix is in the shared AWS
  library, so any other list that boto3 cannot page by itself is read whole too.
- **`aws_ssm_compliance_summary` 0.3.0 works.** Every run failed, because AWS lists compliance items only for a resource
  the request names. The fetcher now asks for each resource that is not compliant. A list that could not be read is
  `null`, with its totals, where it read as empty and 0.
- **`aws_backup_vault_encryption` 0.2.0 counts the default AWS key as AWS-managed.** The default key is listed by its ID,
  so every vault counted as customer-managed. KMS now says who manages each key, in the new field `KeyManager`.
  **Before you upgrade, give the role `kms:DescribeKey`** (in ReadOnlyAccess and SecurityAudit). Without it the run fails
  and the two counts are `null`.
- **`aws_eks_high_availability` 0.2.0 names the cluster and leaves none out.** `ClusterName` held the name of the node
  group; it now holds the cluster, and the new `NodeGroupName` holds the node group. A cluster with no managed node group
  (Fargate, Auto Mode or self-managed nodes) had no record and now has one. Subnets or a node group that could not be
  read are `null`, not empty. **A validator that matches a node group name in `ClusterName` must read `NodeGroupName`.**
- **When a run fails, its evidence no longer says "no" for what it could not read.** The value is now `null` or `UNKNOWN`:
  the MFA of the root user (`aws_iam_mfa_status` 0.3.0), snapshots and whether they are public (`aws_ebs_snapshot_status`
  0.3.0), `require_ssl` and the totals (`aws_redshift_encryption_status` 0.3.0), `health_status` and the counts
  (`aws_cloudtrail_configuration` 0.3.0), the checks and lists (`aws_detect_new_aws_resource` 0.4.0), and stages, APIs
  and domain names (`aws_apigateway_tls_enforcement` 0.3.0, which also keeps an API that has no stage). These runs
  already failed. `aws_iam_role_detail` 0.1.3 lists a failed identity call with the other failures.
- **Wrong values in eight AWS evidence sets are corrected.**
  - `aws_cloudfront_distribution_security` 0.3.0: `CloudFrontDefaultCertificate` and `LoggingEnabled` say `false` when
    they are off. They said `null`, which now means that the value was not read.
  - `aws_rds_tls_configuration` 0.4.0: a parameter group that could not be read is `null`, not "TLS not enforced". An
    instance with no parameter group no longer fails the run.
  - `aws_documentdb_encryption_status` 0.2.0: `tls` is one value. For a long parameter list, it was `"None\nenabled"`.
  - `aws_rds_engine_version_history` 0.2.0: an instance and a cluster with the same identifier have a history each. They
    shared one, with version changes that never happened.
  - `aws_load_balancer_high_availability` 0.3.0: target groups and attributes that could not be read are `null`, not `[]`.
  - `aws_sqs_encryption_status` 0.3.0: the totals are `null` when a queue could not be read. It counted as not encrypted.
  - `aws_eks_update_events` 0.1.2: the address `AWS Internal` is `aws-internal`, not `public`. A look-back of `010` is
    10 days; it was read as octal, 8 days.
  - `aws_eks_node_ami_currency` 0.1.3: a Bottlerocket build hash that is all digits is no longer compared as a date.
- **A failed identity call fails the run, also when the service is not in use.** `aws_kafka_encryption_status`
  0.2.2, `aws_memorydb_encryption_status` 0.2.2, `aws_organizations_scp` 0.3.3, `aws_resource_inventory`
  0.1.2 and `aws_shield_dos_protection` 0.3.2 passed with evidence that named no account. `aws_resource_inventory`
  also fails when the default view or the count was denied; a region with no index still passes.
- **`aws_lambda_scheduled_cleanup` 0.1.2 reports a missing setting as `bad_config`,** not as a failed AWS call.
- **`aws_guard_duty` 0.3.0 no longer calls an account with no detector healthy.** `health_status` was `HEALTHY` when
  GuardDuty was not enabled, and when the detectors could not be read. It is now `REQUIRES_ATTENTION` with the issue
  `no_detectors`, or `UNKNOWN` with the issue `detectors_not_read`. `detector_count` counts every listed detector, and is
  `null` with `detectors` when the list could not be read. **A validator that looks for `HEALTHY` can now fail on an
  account that passed before.**
- **`aws_guard_duty_findings` 0.4.0 counts critical findings apart.** `by_severity` has a new `critical` count, for a
  severity of 9.0 and up. They counted as `high`. **A limit on `high` alone no longer covers them.**
- **`aws_guard_duty_findings` 0.3.0 reads every finding.** It stopped at 2,450 for each detector and did not say so. A
  look-back of `010` now covers 10 days, as the metadata said, not 8.
- **`datadog_monitors_list` 0.4.0 no longer skips a monitor, or counts one twice, when the list changes during the
  read.** It asked for the monitors by page number, so one deleted between two pages moved a live one onto a page
  already read, and the run still passed. Each page now starts after the last id read. An answer that isn't in the order
  of the ids fails the run. It waits up to 120 seconds for an answer, not 30, because one answer can hold every monitor.
  `notification_targets` now leaves out people named only for a re-notification or a recovery: the first are in
  `escalation_targets`, and `message` is still kept whole.
- **`datadog_log_indexes` 0.5.0 counts an index that has no Standard Tier retention.** One held only in the Flex Tier
  was left out of `indexes_below_90_days` and the audit figures. It now counts as 0 days in the Standard Tier, so **a
  validator on those figures can start to fail**. `flex_retention_days` in `indexes_summary` shows how long the logs are
  kept in all. An index that gives no retention at all makes the figures that need it null, and with no index,
  `min_retention_days` and `max_retention_days` are null, not 0.
- **Datadog fetchers: a list that Datadog leaves out no longer reads as an empty one.** `datadog_log_pipelines` 0.5.0
  gives a pipeline that comes without its processors a null `processor_count`, not 0. `datadog_sensitive_data_scanner`
  0.1.1 gives null for a rule's `scans_only` or `excluded_attributes` when Datadog didn't send it. Datadog defines a
  missing setting there as the same as an empty one, so what the rule scans is not in doubt. `datadog_log_pipelines`,
  `datadog_log_indexes` and `datadog_log_archives` also no longer lose every record when one comes with a null filter,
  processor list or attributes.
- **`datadog_log_sources` 0.1.1 and `datadog_log_archives` 0.4.0 say more exactly what wasn't read.** In the first,
  hourly counts that stop short no longer add a source to the totals, and a run in which every read failed has
  `partial_failure: false`, as in the other Datadog fetchers. The second adds `custom_destinations_read`: `read`,
  `not_permitted` or `failed`. A refused read still fails the run, and the failure now names the permission.
- **`okta_least_privilege` 0.3.2 counts an assigned SUPER_ADMIN role.** `GET /api/v1/users/{id}/roles` marks a user `is_super_admin` with `detection_method: assigned_role` when a role of type `SUPER_ADMIN` is active. The configured `known_super_admins` list still applies on top of that. The roles call goes through the shared client, so a 401, 403, or a second 429 is recorded as a failed read and the run fails. A 429 is retried once. Group membership and the admin-console app still do not by themselves make someone a super admin. **Before you upgrade, check your token:** its user needs the "View roles, resources, and admin assignments" permission, or a run that passed before fails.
- **`okta_least_privilege` 0.3.4 has up to 60 minutes to run, not 10.** Since 0.3.2 it reads the roles of each active user in turn, so a run on a large Okta organization could reach the limit and leave no evidence.
- **Every Splunk fetcher fails in under three minutes when the management port can't be reached.** A connection that
  never opened, such as a Splunk Cloud port 8089 the runner's address isn't allow-listed for, waited 120 seconds and
  was tried five times, about 10 minutes for each call. Every fetcher makes at least two calls before it can fail, so
  one fetcher took over 20 minutes and all seven over two hours. A connection now gets 30 seconds to open, TLS
  handshake included (still 120 to answer). Once every attempt of one call has failed to open a connection (timed
  out, refused, or the host name did not resolve), the fetcher's later calls fail at once as `target_unreachable`
  without trying again. A connection that opened and then dropped is retried as before and does not stop later
  calls. The evidence and exit code are unchanged. The new versions:
  `splunk_alert_delivery`, `splunk_alert_rules`, `splunk_data_inputs`, `splunk_index_activity`,
  `splunk_index_retention`, `splunk_log_source_freshness` and `splunk_role_index_access`, each 0.1.1.
- **The Run tab shows each entry of the manifest on its own row.** Two entries of one fetcher shared a row, so a
  failed entry could show as OK when the other one passed. After a run that dies, rows no longer stay on RUNNING or
  QUEUED: they show STOPPED. The summary bar always shows some red when something failed. Events from `api.run` now
  carry `entry_key`, and `run_start` carries `entry_keys`.
- **Checkov fetchers no longer use a Checkov config file from the scanned repository, and pass each config value as
  one argument.** `checkov_terraform` 0.2.2, `checkov_kubernetes` 0.2.2 and `checkov_bicep` 0.3.1 ignore a
  `.checkov.yaml` or `.checkov.yml` in the repository and log a warning, so the repository cannot change which checks
  run. If you relied on one, move its settings to `skip_checks`, `skip_paths` or `external_checks_dir` in the
  manifest; findings it used to skip will otherwise appear. A config file in the collector's home directory still
  applies. In the Terraform and Kubernetes fetchers, values that contain spaces stay one argument, and `checks` and
  `skip_checks` accept spaces as well as commas between IDs.
- **Paramify VER fetchers report closed and accepted issues again.** The new versions: `paramify_accepted_vulnerabilities`,
  `paramify_historical_ver_activity` and `paramify_vulnerability_detail_report`, each 0.1.1. `GET /issues` returns only `OPEN` issues unless a
  status is sent, and the fetchers sent none, so issues closed in the report period were missing from the Vulnerability
  Detail Report and Historical VER Activity, and issues Paramify marks `ACCEPTED` were missing from every report. They
  now ask for open and accepted issues, and for issues closed in the period, and read every page, so a program with more
  than 500 issues is no longer cut short. An issue accepted through an `ACCEPTED_VULNERABILITY` deviation counts as an
  accepted vulnerability. A closed issue never does: it is `Remediated` even if it still has an accepted deviation. A
  response that can't be read fails the run instead of giving an empty report. **Run the three fetchers again** to
  replace reports with missing issues; `remediated` and accepted counts can go up.
- **Paramify VER fetchers warn when `cert_package_uri` is a cloud storage address.** Readers of the reports often can't
  open one. Use a link that opens without signing in, such as the public download link from your Trust Center:
  `paramify programs target --cert-uri <link>`.
- **A Datadog key with a line break in it, or a space or tab at its start, is no longer written to the evidence.**
  `requests` refuses such a key and quotes it in the error, and all 13 Datadog fetchers copied that error into the
  evidence file. The run still fails, and the reason now says to check the credential for a line break. **If a Datadog
  run failed with an error that says `in header value` or `Invalid header value`, replace that key.** It can be in that
  run's evidence, failure reason, run metadata and log. Delete the run's folder, any log you saved, and any copy of the
  evidence in Paramify: a failed run's evidence is uploaded unless `skip_failed` is set.
- **Significant change descriptions are read in linear time, and a malformed package URI no longer ends the run.** The
  Markdown parser shared by `github_significant_change_notifications` 0.2.2, `gitlab_significant_change_notifications`
  0.1.3, `gitlab_merge_request_summary`, `gitlab_incidents` and `gitlab_access_tickets` could take minutes on a
  description with a very long line or a long run of blank lines. No length limit is added and the output is the same.
  A Certification Package Overview URI that cannot be parsed is now a validation error on its own notification, so the
  other notifications are still collected.
- **`knowbe4_security_awareness_training`, `knowbe4_developer_specific_training`, `knowbe4_high_risk_training` and
  `knowbe4_module_based_summary` 0.1.2 pace and retry their API calls.** The four run back to back and had no pacing or
  retry, so one failed call ended paging early, kept a partial enrollment list and failed the run. They now request 500
  rows per page, wait 250 ms before each call, retry 408, 429, 5xx and connection failures, and name the failed endpoint
  and status. Campaign lists are read with `exclude_percentages=true`, because KnowBe4 otherwise returns at most 10
  campaigns per call. This removes `completion_percentage` from the campaigns listed in `developer_campaigns` and
  `role_specific_campaigns`; a validator that reads it needs updating.
- **`okta_least_privilege` 0.3.1 writes the same evidence on every run.** The admins found in the System Log (admin
  actions, strict admin activity and resource creators) were added in set order. Python seeds string hashing
  differently in each process, so that order changed from run to run on the same tenant, and so did the event type in
  `detection_method` for a user seen for two. They are now added sorted by user id, then event type.
- **`paramify env` checks variable names and keeps every note on one line.** A name under a platform's
  `auth.passthrough_env` that isn't a valid environment variable name (letters, digits and `_`, not starting with a
  digit) is now an error that says where it is, in the CLI and the TUI, and `.env` is not written. Titles, notes and
  defaults are written on a single line without control characters. Output for valid manifests is unchanged.
- **`keycloak_users_and_roles` 0.1.1: resolve inactivity for newly created accounts.** An enabled account
  created within the configured window cannot have been inactive for the full window. A successful read
  of a realm with no enabled accounts reports zero inactive accounts. Older accounts still require
  sufficient sign-in history, and unknown creation times stay unknown.
- **Ids in Paramify API paths are always encoded.** Assessment, job, batch, evidence, script and validator ids, and
  the ids that tags are added to, are percent-encoded as a single path segment. An empty id, `.` or `..` is refused
  before any request is sent. Valid ids are sent as before. This covers the client, the artifact list and
  `paramify_validator_results` 0.1.2.
- **39 bash fetchers no longer need `/dev/fd`, so they collect all their evidence on a runner without it, such as AWS
  Lambda.** They read lists through process substitution (`done < <(cmd)` or `jq --slurpfile x <(cmd)`), which needs
  `/dev/fd`. Without `/dev/fd`, the redirect failed with `/dev/fd/63: No such file or directory`. The loop then ran 0
  times. An AWS fetcher could record no failure and exit 0 with evidence that was not complete: for example,
  `aws_cloudtrail_configuration` read no trails and reported `no_trails_logging`. The k8s and KnowBe4 fetchers failed. The fetchers now write each list to a
  temp file and read the loop from that file. Where `/dev/fd` exists, the evidence is unchanged. A test now fails when a
  fetcher shell script uses process substitution. The new versions: `aws_access_analyzer_findings` 0.3.1,
  `aws_alb_waf_coverage` 0.1.1, `aws_apigateway_tls_enforcement` 0.2.1, `aws_backup_validation` 0.3.1,
  `aws_cloudformation_drift` 0.2.1, `aws_cloudfront_distribution_security` 0.2.1, `aws_cloudtrail_configuration` 0.2.1,
  `aws_cloudwatch_detections` 0.1.1, `aws_codebuild_pipeline_config` 0.2.2, `aws_codecommit_repositories` 0.1.1,
  `aws_dlm_lifecycle_policies` 0.2.1, `aws_ec2_instance_inventory` 0.2.1, `aws_efs_high_availability` 0.2.1,
  `aws_eks_addon_currency` 0.1.1, `aws_eks_cluster_version_support` 0.1.1, `aws_eks_high_availability` 0.1.1,
  `aws_eks_least_privilege` 0.2.1, `aws_eks_node_ami_currency` 0.1.1, `aws_guard_duty` 0.2.1, `aws_guard_duty_findings`
  0.2.1, `aws_iam_role_detail` 0.1.1, `aws_iam_users_groups` 0.3.1, `aws_load_balancer_encryption_status` 0.4.2,
  `aws_load_balancer_high_availability` 0.2.1, `aws_opensearch_encryption_status` 0.2.2, `aws_organizations_scp` 0.3.1,
  `aws_rds_pending_maintenance` 0.1.1, `aws_redshift_encryption_status` 0.2.1, `aws_route53_dnssec` 0.1.1,
  `aws_route53_high_availability` 0.2.1, `aws_s3_public_access_block` 0.1.1, `aws_transit_gateway_routes` 0.2.1,
  `k8s_eks_microservice_segmentation` 0.1.2, `k8s_eks_pod_inventory` 0.1.2, `k8s_kubectl_security` 0.2.1,
  `knowbe4_developer_specific_training` 0.1.1, `knowbe4_high_risk_training` 0.1.1, `knowbe4_module_based_summary` 0.1.1
  and `knowbe4_security_awareness_training` 0.1.1.
- **A credential with stray whitespace or a line break stays out of logs, run metadata and evidence.** The runner now
  masks a secret without the whitespace around it, on one line, in its escaped forms, and line by line when it has
  long lines; values under 5 characters are still left alone. The GitLab, SentinelOne, Rippling, Splunk, Loki,
  Alertmanager, Okta and Paramify fetchers and KnowBe4 discovery strip the token when they read it, so a token saved
  with a final newline now works. When a request header is refused, they and the Paramify API client name the error
  type and say to check the credential for a line break. Other error messages are unchanged.
- **`gitlab_merge_request_summary`: a heading or a rule in a code block no longer ends a description section.** The
  section parser did not know code blocks. A shell comment such as `# restart the worker` between ```` ``` ```` or
  `~~~` fences read as a heading, so the section ended there and the text after the code block was lost, with
  `truncated: false`. A `---` line in a code block did the same. Now the parser ignores headings and rules between
  fences, and keeps the code block as written in the text. A heading in a code block also no longer starts a section.
  `gitlab_access_tickets` and `gitlab_incidents` use the same parser.
- **Run-directory logs are written atomically and never through a symlink.** `upload_log.json`, `_intake_log.json` and
  `_issue_reports.json` are written to a new temp file and renamed into place, so an interrupted write leaves the
  previous file whole and a link at that name is replaced. An upload whose `_upload.lock` is a symlink stops and names
  the file to delete. A run directory that is itself reached through a link works as before.
- **`sentinelone_cloud_detection_rules` 0.2.1 fails when SentinelOne leaves events out of the data source counts.** An
  empty list of data sources still passes, but the run now prints a notice. When the query succeeds, the new
  `data_sources_query` field shows the scope and the hour that it covered. The setup steps now name the Skylight Query
  API view permission.

## [0.11.0-beta] - 2026-12-22
### Breaking

- **`kubernetes_workload_resilience` 0.2.0 needs `list` on `persistentvolumeclaims`, and shows where workloads keep
  data.** Add `list` on `persistentvolumeclaims` to the fetcher's ClusterRole before you upgrade (see
  `fetchers/kubernetes/README.md`). Without it, the claim fields are `null` and the run fails as `not_authorized`, but
  the other evidence is still written. Each workload lists its `volumes` by type, its `volume_claim_templates`
  (StatefulSets), and where each one is mounted and whether the mount is read-only. `results.persistent_volume_claims`
  lists each claim's storage class, size, access modes, bound volume, phase, the workloads that name it, the pods that
  mount it and the pod that owns it. Secrets and ConfigMaps appear by name only, and an unfamiliar volume type is listed
  as `unknown`. Seven new summary fields name the workloads that keep data, including
  `workloads_with_inline_csi_volumes`, and the claims that nothing uses. The existing fields do not change.
- **`gitlab_ci_cd_pipeline_config` 0.2.0 hides the variable values of `.gitlab-ci.yml` by default.** The new
  `redact_ci_variables` setting (`GITLAB_CI_REDACT_VARIABLES`) defaults to `true`. `content_raw` is now `null`, with
  `content_raw_status: withheld_by_setting`, and in `content_parsed` each variable value and each variable option is
  `[value not shown]`. This covers the top-level `variables:` and `services:`, and the `variables:` of each job,
  hidden job, `default:`, `workflow:`, rule and service. Any other string or number in `content_parsed` that equals a
  hidden value is hidden too, which catches values that a YAML anchor copies, and the URLs under `include:` lose their
  user name, password and query. The names and the `analysis` do not change. `metadata.ci_variables_redacted` says
  whether the values were hidden. Migration: a validator that reads `content_raw`, or a variable value in
  `content_parsed`, gets `null` or `[value not shown]`. To keep the file as written, set
  `GITLAB_CI_REDACT_VARIABLES=false`.

### Added

- **`gitlab_build_provenance` 0.1.0 (beta): how a GitLab project builds and releases software.** One file per project
  (`EVD-GITLAB-BUILD-PROVENANCE`) for a look-back window (`days_back`, default 30). It records the pipelines (up to
  `max_pipelines`, default 100) with ref, sha, source, status and user, and their jobs with stage, status,
  `allow_failure` and the security report types that a job uploads or that its name holds. It records the
  deployments (up to `max_deployments`) with environment, job, pipeline and approvals, the container image tags and
  packages created in the window, and the cosign tags and GitLab attestations for each image digest.
  Child pipelines come from a second list call with `source=parent_pipeline` and share `max_pipelines`.
  `attestations_available` is `true` when the GitLab attestations API answers (Ultimate 18.5 and later, behind a
  feature flag), and `null` when every call answers 404. The `container_tags_` counts are `null` when
  `max_tag_details` left tags unread, and a tag with no creation time (a multi-arch image index) is counted in
  `container_tags_date_unknown`. GitLab does not record which pipeline pushed an image tag, so the only link is a tag
  named after a commit sha. The base image digest is not recorded, because the fetcher does not download artifacts.
  Counts only, no verdicts. A call that fails makes its field null and the run exits 1. Needs `read_api` and the
  Reporter role. Maps to KSI-CMT-VTD, KSI-SCR-MIT, KSI-CMT-LMC, KSI-SVC-VRI, KSI-SVC-EIS, KSI-CMT-RMV and KSI-CNA-EIS.
- **`aws_cloudwatch_detections` 0.1.0 (beta): the detections on the CloudTrail log groups, and where their alerts go.**
  For each CloudWatch Logs log group that a CloudTrail trail delivers to (`EVD-AWS-CLOUDWATCH-DETECTIONS`), the
  metric filters with their patterns and metrics, the metric and composite alarms on those metrics with their state,
  threshold and actions (`AlarmActions`, `OKActions`, `InsufficientDataActions`), and the anomaly detectors on the
  log group with their status and evaluation frequency. Filters with no alarm are listed in
  `metric_filters_without_alarm`. A trail with no CloudWatch Logs log group is recorded, not failed. The
  `extra_log_groups` setting (`CLOUDWATCH_DETECTIONS_EXTRA_LOG_GROUPS`) adds more log groups, each given as an ARN.
  Each log group, its alarms and its anomaly detectors are read in the log group's own region, so one file per
  profile covers the account. A log group is identified by region, account and name, so an organization trail's
  log group never hides a local group with the same name. A list whose call failed reads null and the run exits 1.
  When a log group is in another account, the counts and lists of filters, alarms and detectors read null, not 0.
  Maps to KSI-IAM-SUS.
- **`tenable_vuln_export` 0.2.0 (beta): Tenable VM findings from the Vuln Export API as a vulnerability assessment
  report.** Writes one CSV row for each open or reopened finding last found in the past `last_found_days` days
  (`TENABLE_EXPORT_LAST_FOUND_DAYS`, default 365). It needs `TENABLE_ACCESS_KEY` and `TENABLE_SECRET_KEY` for a user
  with the Basic [16] role and Can View on the assets; a key with less access exports fewer assets without an error.
  `api_base_url` defaults to `https://fedcloud.tenable.com`; for the commercial platform set
  `https://cloud.tenable.com`. An export with no findings fails the run unless `allow_empty` is set.
- **`aws_ssm_compliance_summary` 0.2.0 lists the non-compliant items.** The new `results.non_compliant_items` has each
  failed patch, association or other compliance check, with its resource, compliance type, ID, title, severity and
  details. The fetcher needs `ssm:ListComplianceItems` (`AmazonSSMReadOnlyAccess` has it). Without it, the list reads
  `[]`, the other evidence is still written, and the run fails (exit 1).

- **`aws_workspaces` 0.1.0 (beta): Amazon WorkSpaces directories, IP access control groups and WorkSpaces.** One
  file per region (`EVD-AWS-WORKSPACES`). Each directory has its subnets, the VPCs of those subnets, its security
  group, DNS addresses, IP groups, the device types that may connect, the creation defaults (default OU, internet
  access, custom security group, maintenance mode), the self-service permissions, SAML and certificate-based
  authentication, and the client properties. Each IP group has its rules, and each WorkSpace has its directory, user,
  state, bundle, subnet, volume encryption, running mode and protocols. The security group, subnet and VPC IDs let a
  validator join `aws_security_groups` and `aws_route53_resolver_dns_security`. The WorkSpaces API does not return
  the clipboard, file transfer and printing settings of WorkSpaces Personal (they are in Group Policy), so
  `DataTransferSettings.Source` reads `not-available-through-api` and the values are null; a WorkSpaces Pools
  directory gives its clipboard and printing settings. A region that does not offer WorkSpaces reads
  `region_status: unsupported` and succeeds. A denied or failed call makes its list null and the run exits 1. The
  registration code is not collected. Maps to KSI-CNA-RNT, KSI-IAM-ELP, KSI-IAM-JIT, KSI-INR-RIR, KSI-SVC-ASM and
  KSI-SVC-SIN. `aws_discovery_beta` now lists WorkSpaces directories (`workspaces_directory`) per region, so
  discovery covers the `workspaces` service this fetcher reads.
- **`aws_route53_dnssec` 0.1.0 (beta): DNSSEC signing of public Route 53 hosted zones.** One record per public hosted
  zone (`EVD-ROUTE53-DNSSEC`) with its signing status (`serve_signature`) and each key-signing key's status, signing
  and digest algorithms, key tag, DS record and KMS key ARN. The public key is not kept. Private zones are counted
  but not read. The summary counts the public zones, the zones that sign and the zones that do not. Whether the parent
  zone publishes the DS record is not read, because Route 53 cannot show it for an external registrar. A zone whose
  DNSSEC call failed reads null and the run exits 1; a failed zone list makes `results` null. Route 53 is global, so
  the file is per profile; in GovCloud, set the region to `us-gov-west-1`. Maps to KSI-SVC-SIN.
- **`k8s_kubectl_security` 0.2.0 reads the security settings of the whole pod.** The new `podSecurity` field holds, for
  each cluster, every pod's `securityContext`, `hostNetwork`, `hostPID`, `hostIPC` and `automountServiceAccountToken`.
  It lists containers, init containers and ephemeral containers with their own `securityContext`. Each one has an
  `effective` `runAsNonRoot`, `runAsUser` and `seccompProfile`: the container's value, else the pod's value, else
  `null`. A value that nobody set stays `null`, because the image can then run as root. `pods` is `null` for a cluster
  whose pods the fetcher could not read, and `podSecurity` is `null` when the cluster list was not read. The fetcher
  reads the same pod list as before, so it needs no new permission, and the existing fields do not change. An empty
  or unreadable pod list is now a failure (exit 1); before, that cluster was left out without an error. The
  instructions are now in the standard form.
- **`aws_alb_waf_coverage`** (`EVD-AWS-ALB-WAF-COVERAGE`) — whether each Application Load Balancer in the region has a
  WAFv2 Web ACL attached (`get-web-acl-for-resource`), and for each attached Web ACL its default action, rules
  (managed rule groups, rule group references, rate limits, actions and overrides), the rules each group reference
  excludes or overrides (`ExcludedRules`, `RuleActionOverrides`), the Firewall Manager rule groups that run before and
  after them, and CloudWatch metrics settings (`get-web-acl`). The summary counts ALBs, internet-facing ALBs, and ALBs with and without a Web ACL, including
  internet-facing ALBs without one. An ALB whose Web ACL could not be read reads null, not unprotected, and the run
  exits 1. An account with no ALBs succeeds with empty lists. Supports profile/region targets. Maps to KSI-CNA-RVP.
- **`aws_inspector_findings_coverage`** (`EVD-AWS-INSPECTOR-FINDINGS-COVERAGE`) — Inspector scan coverage
  (`list-coverage`) and ACTIVE findings (`list-findings`) for EC2 instances and ECR images as evidence, with the
  account ID and resource ID kept on every coverage record, every finding and every vulnerable package. `packages`
  has one row per vulnerable package on each affected resource, so OS packages (`packageManager: OS`) are tied to
  their instance or image. Keeps every account Inspector returns, so a delegated administrator run covers member
  accounts; `account_ids` narrows it. It reads each account's Inspector, EC2 and ECR scanning status
  (`batch-get-account-status`), and a count that includes a resource type not `ENABLED` in every account reads null,
  so an account where Inspector is off does not look clean. Without `account_ids`, every member of the delegated
  administrator's organization is checked (`list-members`, which needs `inspector2:ListMembers`), including members
  with no coverage or findings; a member that is not associated counts as not scanning. The summary counts coverage
  by type, resources not actively scanned, findings by severity and resource type, and findings on resources missing
  from coverage. A failed read leaves that list
  and its counts null and exits 1. Unlike `aws_inspector_findings_report`, which writes a vulnerability-assessment
  CSV, this writes an evidence set. Maps to KSI-SCR-MON.
- **`servicenow_change_attachments` 0.1.0 (`EVD-SERVICENOW-CHANGE-ATTACHMENTS`): the files attached to change
  records.** Lists the attachments from the Paramify ITSM change attachments endpoint
  (`SERVICENOW_CHANGE_ATTACHMENTS_API_URL`), following `hasMore`/`nextSince`, then streams each file from
  `<api_url>/<attachmentId>/content`. Each attachment records its SHA-256 hash and byte count as received, whether
  that matches the record's `sizeBytes`, and whether its text (Word `.docx` or UTF-8) is readable. The text itself is
  written only with `include_text` (off by default; 100,000 characters per file, 2,000,000 in all). A file over
  `max_attachment_bytes` (default 100 MiB) is recorded as `skipped_too_large` and not read. A failed content call is
  recorded on its attachment and the run exits 1 with `partial_failure`, or with the shared code when every call
  failed the same way (`not_authorized` for all 403s, `bad_config` when no record has an `attachmentId`); an HTTP 401
  fails the run with no evidence. The ServiceNow category now requires `defusedxml`.
- **`aws_client_vpn_endpoints` 0.1.0: Client VPN associations, authorization rules and routes.** One record per
  Client VPN endpoint in the region (`EVD-AWS-CLIENT-VPN`) with its split-tunnel setting, client CIDR, authentication
  options and connection logging, the VPC and subnets it is associated with, the authorization rules that grant
  groups (or every group) a destination CIDR, and the routes it pushes. `aws_client_vpn_tls`
  (`EVD-AWS-CLIENT-VPN-TLS`) already reads these endpoints' TLS and authentication configuration from the same call;
  this fetcher adds the network associations, authorization rules and pushed routes. Active client sessions are not
  read. A list whose call failed reads null and the run exits 1. An account with no endpoints succeeds with an empty
  result. Supports profile/region targets. Maps to KSI-CNA-ULN and KSI-SVC-SIN.
- **Three new validators on `EVD-WIZ-ATTACK-SURFACE`, the first on any Wiz evidence set**, and the set now also
  lists the shared `collection_succeeded` for its completeness check.
  `wiz_attack_surface_no_findings_past_remediation_window` (configuration) requires
  `analysis.open_past_window_by_severity` to hold no non-zero count, so no open Attack Surface Management finding
  has outlived the remediation window for its severity. The windows are the fetcher's own `WIZ_SLA_*_DAYS` settings
  and are written into the evidence as `remediation_windows_days`, so the threshold sits beside the verdict instead
  of inside the regex. `wiz_attack_surface_remediation_tracking_present` (integrity) is its mandatory partner: a
  violation count of zero cannot tell "nothing is overdue" from "the key is gone".
  `wiz_attack_surface_finding_ages_readable` (integrity) is the second partner, asserting
  `analysis.open_findings_without_age` is 0 so the ageing claim covers every open finding rather than only the
  dateable ones. The set-level case file proves each partner is what catches its own drift.
  A tenant with no exposed weaknesses passes all four, which is the right reading for a findings-style collector.
  Nothing reads `payload.status`: `partial_or_empty` is written for any empty result, and the cases where an empty
  result would be *suspect* — a missing `read:attack_surface` scope, an ASM root field absent from the tenant
  schema, a null connection — are all recorded as api_failures by `wiz_client.graphql`, so they exit non-zero and
  `collection_succeeded` already catches them. 26 behaviour cases across four files.
- **`crowdstrike_hosts` 0.2.0 and `crowdstrike_host_inventory` 0.2.0 take a `host_filter`.** Any Falcon Query
  Language (FQL) expression, to collect only the hosts that match, for example by platform, host type, hostname,
  domain, tag or last seen time. The evidence records it as `filter`. Unset still collects every host. See
  `fetchers/crowdstrike/README.md` for examples.
- **`aws_shield_dos_protection` 0.3.0 records the Shield Advanced attack history.** The new
  `results.attack_history` lists the attacks that started in a look-back window, each with its `attack_id`,
  `resource_arn`, `start_time`, `end_time` (`null` while the attack continues) and `attack_vectors`, and counts them in
  `attack_count` and `ongoing_attack_count`. The window is set with `attack_lookback_days`
  (`SHIELD_ATTACK_LOOKBACK_DAYS`, 1 to 3650, default 365, read in base 10). `attack_history.status` is `ok`, `not_subscribed` (Shield
  Advanced is not active, which is not a failure), `not_read` (the subscription state could not be read) or `failed`;
  `attacks` and the counts are `null` unless it is `ok`. An answer that cannot be read also gives `failed`, and the run fails. Existing fields are unchanged. The fetcher now needs
  `shield:ListAttacks`. Without it, `attack_history` is `failed`, the other evidence is still written, and the run
  fails (exit 1).
- **`sentinelone_sites`: SentinelOne sites and their groups.** Reads `/web/api/v2.1/sites` and `/web/api/v2.1/groups`
  and writes each site with its license, data retention settings and groups, to the evidence set `EVD-S1-SITE`. The
  summary counts the groups that inherit their site's policy and the ones that override it. Both endpoints return a
  registration token, which can enroll an agent; it is never written. A failed or short read exits non-zero and
  leaves every summary field null.
- **`paramify run --only <entry>` runs selected manifest entries.** Repeatable. Names are entry keys
  (`knowbe4_security_awareness_training`, or `wiz_stig_compliance_report#1` for a second entry of the same fetcher).
  A bare fetcher name selects every entry of that fetcher. Comparator `depends_on` inputs already listed in the
  manifest are pulled in; a missing dep fails before a run directory is created. The request is recorded as `only` in
  `_run_metadata.json` and on `run_start`. Secrets, config, targets, and paramify settings still come from the
  manifest — no mini-manifest needed for iteration.
- **`aws_rds_tls_configuration` 0.3.0 reports IAM database authentication for each RDS instance and cluster.** Each
  instance gains `iam_database_authentication_enabled` and `db_cluster_identifier`, and the new `results.clusters` lists
  each DB cluster with its own setting. The value is `null`, not `false`, when AWS returns none, because not every engine
  supports IAM database authentication. The summary gains `total_clusters` and the number of instances and clusters that
  have it enabled. The fetcher needs one more permission, `rds:DescribeDBClusters`. Without it, `clusters` and its counts
  are `null`, the rest of the evidence is still written, and the run fails. Existing fields do not change.
- **`aws_access_analyzer_findings` 0.3.0 reads unused-access analyzers.** For each analyzer of type
  `ACCOUNT_UNUSED_ACCESS` or `ORGANIZATION_UNUSED_ACCESS`, the evidence now has the configured unused-access age, the
  exclusion rules, and the active findings for unused roles, access keys, passwords and permissions, with a count for
  each finding type. The new `unused_access.analyzer_status` is `not_configured` when the account and region have no
  unused-access analyzer, which is different from an analyzer with no findings. Each analyzer also gains `access_type`
  and `findings_status`. Before, the fetcher called `list-findings` on every analyzer. That operation supports
  external-access analyzers only, so an unused-access or internal-access analyzer could make the run a partial failure
  and still show `findings: []`. The fetcher now lists internal-access analyzers and unknown types without reading
  their findings. It needs one more permission, `access-analyzer:GetAnalyzer`, and only when an unused-access analyzer
  exists. Existing fields do not change.
- **`aws_ec2_instance_inventory` 0.2.0 reports the AMI, boot mode, TPM support and metadata options of each
  instance.** Each instance gains `ImageId`, `ImageStatus`, `ImageName`, `ImageOwnerId`, `ImageOwnerAlias`, `BootMode`,
  `CurrentInstanceBootMode`, `TpmSupport` and `MetadataOptions` (with `HttpTokens`). The new `results.images` has one
  record for each distinct AMI, with its name, owner, creation date, deprecation time, public flag and state, so a
  validator can compare each instance with a list of approved AMIs. `ImageStatus` is `not_found` for an AMI that AWS no
  longer returns and `read_failed` when the call failed. The fetcher needs one more permission, `ec2:DescribeImages`.
  Without it, the instances are still written and the run fails. Existing fields do not change.
- **`aws_kms_key_rotation` 0.3.0 shows where each key's material is held and whether a scheduled deletion can be
  cancelled.** Each key gains `origin`, `key_manager` and `deletion_status` (`not_scheduled` or
  `scheduled_can_be_cancelled`). Where they apply, it also has `custom_key_store_id`, `cloud_hsm_cluster_id`,
  `deletion_date`, `pending_deletion_window_in_days`, `expiration_model` and `valid_to`. These fields come from the
  `describe-key` call that the fetcher already made, and all are `null` when that call fails. The new
  `results.custom_key_stores` lists each custom key store with its type, CloudHSM cluster, connection state and
  connection error code, without the trust anchor certificate or the external proxy settings. The evidence also gains
  `metadata.partial_failure` and `metadata.api_failures`. Existing fields and counts are unchanged. The fetcher now needs
  `kms:DescribeCustomKeyStores`. Without it, `custom_key_stores` is `null`, the other evidence is still written, and the
  run fails (exit 1).
- **`qualys_was_findings`: Qualys WAS findings for a vulnerability assessment.** Reads every Web Application
  Scanning finding the API user can see with the Search Findings API (open statuses and `VULNERABILITY` by default)
  and writes one JSON in that API's own `ServiceResponse` shape, sorted by finding id. The total must match the count
  API and each page its own count; a short, failed or stalled read writes no file, and an empty read fails as
  `bad_config` unless `allow_empty` is set. Its `pipeline:` block names `webApp.id` as the asset ID (scheme
  `qualys-webapp-id`). The platform host limits do not apply to web apps, so the run fails when one is set.
- **`tools/evidence_diff.py` has a fake for Okta.** `tools/evidence_diff_okta.py` serves the paths the seven
  `okta_iam_core` fetchers read and lists its scenarios, so a change to any of them can be checked with
  `python tools/evidence_diff.py --base origin/main okta/<name>`, for example
  `okta/passwordless_authentication okta/suspicious_activity_management`. Its System Log answers each filter from a
  fixed set of events with real event types, and pages as Okta's polling does, ending with an empty page. A
  scenario runs only for the fetchers it changes (a fake's `APPLIES`). A request it doesn't model, including a
  policy type or id, reads `NOT COUNTED`. No request leaves the machine.
- **`paramify_validator_results` 0.1.0 and the validator `paramify_tagged_validators_none_failing`.** For every
  validator carrying a custom tag named in `validator_tag` (`PARAMIFY_VALIDATOR_TAG`), the fetcher reads the
  workspace's own Paramify API and records the result on each paired evidence set's latest upload. The upload is
  every artifact of the newest batch, plus the newest artifact of each other file still within the set's collection
  frequency, and a pair takes the worst result among them. NOT_SET, pending, not-run, artifact-less and stale results
  are counted apart from failures; a stale PASS counts as passing. The validator requires `failing_results` (FAIL or ERROR) to be 0. That count is
  null, and the validator fails, when the tag is unset or not in the workspace, no tagged validator has a decided
  result, or any read failed. An unset tag writes evidence saying so and fails the run with `bad_config`. The fetcher
  declares the category's `cert_package_uri` optional for itself, since only the VER reports read it.
- **`collection_succeeded` now covers `EVD-PARAMIFY-TAGGED-VALIDATOR-RESULTS`**, so a failed run of
  `paramify_validator_results` fails its evidence set. Its regex, statement and rules are unchanged.
- **`sentinelone_policies`: what the SentinelOne policies enforce.** Reads the protection policy and the automatic
  agent upgrade policies of every account, site and group, and the agents in each group, to the evidence set
  `EVD-S1-POLICY`. The summary counts the groups that block and quarantine threats, have the Static and Behavioral AI
  engines and tamper protection on, and record file changes; the agents that only detect; and the agents with no
  automatic upgrade. Any failed or short read exits non-zero and leaves every summary field null.
- **`aws_vpc_network_segmentation` 0.3.0 records the routes and the gateways.** There are four new resource types:
  `RouteTables`, `InternetGateways`, `NatGateways` and `SubnetRouteTables`. Each route has the type and ID of its target,
  and `TargetEndpointType` separates a firewall endpoint from an S3 gateway endpoint. `SubnetRouteTables` names the route
  table that each subnet uses, and whether that is its own (`explicit`) or the main one of its VPC (`main`), and whether
  it has an active route to an internet gateway. A target in a field that the fetcher does not know has the type `other`,
  and `TargetField` names that field. `Items` is null when a call failed. If the evidence cannot be written, the run
  fails. The existing entries do not change.
  The fetcher now also needs `ec2:DescribeRouteTables`, `ec2:DescribeInternetGateways` and `ec2:DescribeNatGateways`;
  without them, the run fails and keeps the other evidence.
- **`gitlab_merge_request_summary` 0.2.0 records the change record of each merge request.** New fields: the issues it
  closes and the issues it only mentions, the date and user of each label, the date of each approval and its source, and
  the configured sections of the description (change classification, security impact analysis, emergency change and its
  justification). `change_records` lists the merged merge requests that lack each part, with two lists for emergency
  changes: no approval after the merge, and no approval at all. The fetcher keeps no description text unless you set a
  heading. This adds 2 to 4 calls for each merge request, and `collect_change_records: false`
  turns them off. A failed read gives `null`, an entry in `metadata.api_failures` and exit 1, and the other evidence is
  still written. All calls now wait for `Retry-After` on a 429.
- **`gitlab_project_summary` 0.2.0 records which build inputs are pinned.** The new `pinned_inputs` has the image, tag
  and digest of each image in a FROM line, `COPY --from` or `RUN --mount=...,from=`, the dependency lock files by
  ecosystem with the manifests that have none beside them, and for each Terraform directory its `required_version`,
  `required_providers` and whether `.terraform.lock.hcl` exists. A reference to a build stage is not counted as an
  image. `resolved_from_arg_default` marks an image that comes from an ARG default, which `--build-arg` can replace. Only
  a full `sha256`, `sha384` or `sha512` digest pins an image. `Dockerfile-dev` and `Dockerfile_prod` are read too, and
  files in `vendor` are ignored like `node_modules`. A 429 answer on the file list now waits and tries again. No other file content is kept. The fetcher reads at most 200 files (`max_content_files`; `0` turns this off) of
  at most 512 KiB, and records when a limit was reached. A failed read gives `null`, an entry in `metadata.api_failures`
  and exit 1, and the other evidence is still written. Existing fields are unchanged.
- **`gitlab_ci_cd_pipeline_config` 0.2.0 records the merged configuration, so jobs from `include:` are visible.** The new
  `merged_config` comes from the project CI lint API: validity and errors, each included file with its source, each
  job with its stage, `when`, `allow_failure`, environment, image and rules, and `ref_sent`, the branch sent to the
  lint call. It keeps variable names but no values, and no scripts or merged YAML. A `read_api` token with the Reporter
  role is sufficient. If the lint call is refused, or GitLab could not read an include (a project the token cannot
  read, or a remote file that answered with an error or timed out), `merged_config.read_status` is `failed`, the
  reason is in `metadata.api_failures` and the run exits 1 with the other evidence complete; `collect_merged_config: false`
  turns the call off. See **Breaking** for the new `redact_ci_variables` setting, which is on by default.

### Changed

- **A pipeline upload no longer refuses an evidence set that has validators.** The batch is created and takes the entry's `approval`. The default is `SUBMISSION`, so the batch approves on submit and the pipeline runs. `SUBMISSION_WITH_PASSING_VALIDATORS` still holds the batch until its validators pass. The plan warns about the validators: they can FAIL on a large pipeline file, and when they hold the batch, the plan says the pipeline runs only if they pass. `paramify validate` still refuses a registry validator aimed at a pipeline set.
- **`servicenow_cases` 0.3.0 asks the cases endpoint for at most 100 cases (`limit=100`), and fails when 100 or more
  come back.** It makes one request and does not page, so a list of 100 may be cut off. The run then exits 1 with
  `partial_failure` and writes no evidence file. Set `last_run` (`SERVICENOW_CASES_LAST_RUN`) to a more recent time to
  return fewer cases. If the endpoint pages with `limit` and `offset`, use a `servicenow_scripted_rest` target named
  `cases` with `page_size` and `records_path` instead. A response that holds no list fails with `bad_config`.

- **`aws_client_vpn_endpoints` 0.2.0 summarizes the destinations each endpoint opens, and maps to KSI-CNA-RNT.**
  The endpoints move from `results` to `results.client_vpn_endpoints`, next to a new `results.summary`: endpoints and
  split-tunnel endpoints, authorization rules and routes, rules and routes to any destination (`0.0.0.0/0` or `::/0`),
  rules that authorize every group, endpoints with no authorization rules, and endpoints with a list that could not be
  read. A count over an unread list is null, not 0; rules and routes count in every status. This replaces the
  separate `aws_client_vpn_destination_cidr_segmentation` fetcher proposed in #691, which made the same calls.
- **`aws_transit_gateway_routes` 0.2.0 records which route table each attachment is on.** Each gateway now lists its
  attachments (`describe-transit-gateway-attachments`): the account and resource behind each (the VPC ID for a VPC
  attachment), its Name tag and its associated route table. Each route table now has its Name tag and the attachments
  associated with it (`get-transit-gateway-route-table-associations`). The summary adds `total_attachments`,
  `unassociated_attachments` (available attachments with no route table) and `total_associations`. A failed read
  leaves that list and its count null and fails the run. Existing fields are unchanged.
- **`aws_network_firewall_rules` 0.3.0 records the rules, their actions and the overrides, and reads AWS-managed rule
  groups.** AWS answers `describe-rule-group` for some AWS-managed rule groups and rejects it for others with
  `InvalidRequestException`. For a rejected group, the fetcher now reads `describe-rule-group-metadata` (it needs
  `network-firewall:DescribeRuleGroupMetadata`). Before, such a group failed the run. Each rule group that a policy uses now has its rules: stateless rules, 5-tuple rules, domain lists or Suricata
  rules, with the rule order and the rule variables. `StatefulRuleActionCounts` gives the number of rules for each
  action. `OverrideAction` shows `DROP_TO_ALERT`, which makes the drop rules of a group only send alerts.
  `StatelessRuleGroupReferences` and `StatefulRuleGroupReferences` list every group in the policy, with its priority and
  whether the fetcher could read it. `Managed` is `true` for an AWS-managed group and `false` for a group in an account.
  `RulesCollected` says how much of the rules is in the evidence: `all`, `truncated` (more than 200,000 characters of
  Suricata text; pass rules are kept first, and `SuricataRulesOmitted` counts the rest), `counts-only` (an AWS-managed
  group that AWS answered: the counts but not the rules), `metadata-only` (an AWS-managed group that AWS rejected: no
  rules, and the counts are `null`) or `not-exposed`. For a group that AWS returns with no rules
  source (`not-exposed`), `StatefulRuleCount` and `StatelessRuleCount` are now `null` (not known) instead of `0`.
  `FirewallEndpoints` gives the endpoint ID, subnet and status in each Availability Zone, which ties a `vpce-` route to a
  named firewall. For a firewall attached to a transit gateway, `FirewallEndpoints` is `null`, `FirewallEndpointsReason`
  is `transit-gateway-attachment`, and `TransitGatewayId` and `TransitGatewayAttachment` give the gateway and the
  attachment status.
- **`gitlab_merge_request_summary` 0.2.0 no longer reads a failed call as "none".** Before, a failed approvals,
  discussions or changes call was silent and read as no approvals, no discussions or no changed files. Now each failed
  call is recorded in `metadata.api_failures` and the run fails (exit 1), with the other evidence written. When the
  approvals call fails, that merge request's `approvals` fields, `has_approvals` and `approved_before_merge` are
  `null`, and it counts in neither `approval_rate` nor `compliance_rate`. When every approvals call fails, both rates
  are `null`. The discussions are now read page by page, so `discussions.count` is no longer capped at 20. A 403 or 404
  on `approval_state`, which GitLab Free refuses, is not a failure.
- **`gitlab_ci_cd_pipeline_config` 0.2.0 can fail where 0.1.0 passed.** It now reads the merged configuration by
  default. If `.gitlab-ci.yml` includes a file or component from another private project that the token cannot read,
  the run now exits 1 as `partial_failure`, because the merged view is incomplete. Fix: give the token access to the
  included project (for example, use a group access token), or set `collect_merged_config: false`
  (`GITLAB_CI_COLLECT_MERGED_CONFIG=false`).
- **`aws_iam_users_groups` 0.3.0 keeps the policies set on the user itself and each group's inline policies.** Each user gains `AttachedPolicies` (the
  name and ARN of each managed policy attached to the user), `InlinePolicies` (`PolicyName` and the full
  `PolicyDocument`), `HasPermissionsBoundary`, and `PermissionsBoundary` (the `PolicyArn` of the boundary, or `null`).
  A privilege that reaches a user without a group or a role is now in the evidence. `[]` and `false` mean the user has
  none. If the read fails, all four fields are `null`. Each group gains `InlinePolicies`, with the same shape and the
  same meaning of `[]` and `null`. The data comes from the `get-account-authorization-details` call that the fetcher
  already made, so it needs no new permission. The other fields do not change.
- **`aws_iam_roles` 0.3.0 keeps each role's inline policies and permissions boundary.** Each role gains `InlinePolicies`, a list of
  `PolicyName` and the full `PolicyDocument`, so a permission that a role has only through an inline policy is now in
  the evidence. Each role also gains `HasPermissionsBoundary` and `PermissionsBoundary` (the `PolicyArn` of the
  boundary, or `null`). `[]` and `false` mean the role has none. If the read fails, all three fields are `null`. The
  data comes from the `get-account-authorization-details` call that the fetcher already made, so it needs no new
  permission. The other fields do not change.
- **`aws_secrets_manager_rotation` 0.3.0 adds each secret's resource policy, owning service and primary region.**
  `resource_policy` is the full policy as JSON, so a validator can see a wildcard principal or a different account.
  `has_resource_policy` is `true`, `false` when the secret has no policy, and `null` when the policy can't be read. An
  unread policy fails the run, and `metadata.partial_failure` and `metadata.api_failures` name the call. The fetcher
  makes one `get-resource-policy` call for each secret, so its timeout is now 1800 seconds. It needs
  `secretsmanager:GetResourcePolicy`, which `SecurityAudit` and `ReadOnlyAccess` have. It never reads a secret value.
  Secrets scheduled for deletion stay out, as before. Existing fields are unchanged.
- **`aws_backup_validation` 0.3.0 adds backup plans, restore tests and job history.** `backup_plans` shows each rule's
  schedule, target vault, retention, copies and continuous backup flag, and the resources and tag conditions each plan
  selects. `restore_testing_plans` shows each plan's schedule, recovery point selection, resource types and validation
  windows. `restore_jobs` shows each restore's status, validation status, duration in seconds and the restore testing
  plan that started it. `unsuccessful_backup_jobs` shows failed, aborted, expired and partial jobs with their status
  message. The new `lookback_days` setting (`BACKUP_JOB_LOOKBACK_DAYS`, default 30, 1 to 365) sets the job window, and
  `metadata` records it. AWS Backup lists backup jobs of the last 30 days only, so a larger value applies to restore
  jobs alone. A section that can't be read is `null` and fails the run; `metadata.partial_failure` and
  `metadata.api_failures` name the call. Existing fields are unchanged. **The fetcher needs new permissions:**
  `ReadOnlyAccess` has them, but `SecurityAudit` lacks `backup:ListRestoreJobs`, `backup:ListRestoreTestingPlans`,
  `backup:GetRestoreTestingPlan` and `backup:ListRestoreTestingSelections`. `restore_testing_status` is `read`,
  `not_available` or `read_failed`, and `restore_testing_error` keeps the AWS error text. AWS doesn't offer restore
  testing in GovCloud, so there an error from `list-restore-testing-plans`, access denied included, reads as
  `not_available` and doesn't fail the run. Throttling, bad credentials, network errors and temporary AWS faults still do. Restore jobs are
  a separate feature and stay a required read in every partition.
- **`aws_load_balancer_encryption_status` 0.3.0 reports the TLS listener's policy.** `ssl_policy` is the port-443 HTTPS or TLS listener's policy, or the first HTTPS or TLS listener's when 443 is absent. It was the first listener in API order, so an HTTP listener listed first read `none` on a load balancer that also terminates TLS. `encrypted` is unchanged. Each detail appends `listeners`, `all_tls_policies`, and `plaintext_listeners_not_redirecting` after `ssl_policy`. Those three are null when the listener call failed. `plaintext_listeners_not_redirecting` lists the ports of HTTP, TCP, UDP, TCP_UDP and TCP_QUIC listeners that do not redirect to HTTPS. A TCP_QUIC listener's TCP half is pass-through TCP, like a TCP listener. QUIC listeners are not listed, because QUIC has TLS 1.3 built in.
- **`aws_load_balancer_encryption_status` 0.4.0 shows each listener's certificate and default actions.** Each entry in `listeners` appends `certificate_arn` (the listener's default certificate, null when it has none) and `default_actions` (the types of the default actions, in the order they run, for example `["redirect"]` or `["authenticate-oidc", "forward"]`). `describe-listeners` returns only the default certificate, so other certificates on the listener are not shown. The fetcher makes no new API call. The evidence set instructions now list every field and the summary fields in the standard form.
- **`aws_eks_least_privilege` 0.2.0 records the IAM roles that workloads get.** Each cluster record now also has
  `oidcIssuer`, `oidcProviderExists`, `irsaRoles` and `podIdentityRoles`. `irsaRoles` lists each IAM role whose trust
  policy allows the cluster's OIDC provider (IAM roles for service accounts, IRSA), with the service accounts in its
  `sub` conditions as written, flags for a wildcard and for a missing `sub` or `aud` condition, and the ARNs and names
  of its policies, never the policy documents. Only `StringEquals`, `StringEqualsIgnoreCase` and `StringLike` (also
  with `ForAnyValue:`, `ForAllValues:` or `IfExists`) restrict a service account; a `StringNotLike`, `Null` or `Bool`
  condition on `sub` counts as no condition, and `*` and `?` are wildcards only under `StringLike`.
  `podIdentityRoles` gives each pod-identity association its role, its `targetRoleArn` when the association reaches a
  role in another account, and the policy names of the role when it is in this account. The summary adds
  `clusters_without_oidc_provider`, `irsa_roles`, `irsa_roles_with_wildcard_service_account`,
  `irsa_roles_without_sub_condition`, `pod_identity_roles` and `pod_identity_target_roles`. These fields show which
  service accounts may assume each role, not which pods run as them. The fields that were there before are unchanged.
  The fetcher now needs `eks:DescribePodIdentityAssociation`, `iam:ListOpenIDConnectProviders`, `iam:ListRoles`,
  `iam:ListAttachedRolePolicies` and `iam:ListRolePolicies`. Without one of them, or when a trust policy cannot be
  read, the fields that come from it are `null`, the other evidence is still written, and the run fails (exit 1).
- **`aws_eks_least_privilege`: `summary.clusters.pod_identities` is `null` when the pod-identity associations of a
  cluster could not be read.** It read `0`, which looked like "no associations". The run already failed in that case.
- **`openscap_benchmark_results` 0.2.0 reads the result files from GitLab CI job artifacts.** Set
  `OPENSCAP_GITLAB_URL`, `OPENSCAP_GITLAB_PROJECT`, `OPENSCAP_GITLAB_JOB` and the new optional `openscap` category
  secret `OPENSCAP_GITLAB_TOKEN` (a `read_api` token with the Reporter role), and optionally `OPENSCAP_GITLAB_REF`
  (default: the project's default branch). The fetcher finds the newest successful run of the job on the ref in the
  project's jobs list (up to 1,000 jobs), so a scan job that runs on a schedule is found after later pipelines, and
  downloads that run's artifacts archive. It reads the same XCCDF and ARF files from it. `summary.results_source` is then
  `gitlab_job_artifacts`, and `metadata.gitlab_job` holds the project, job and ref, and the job ID, pipeline ID, commit
  and finish time of the run it read. A project that is not found, no successful run of the job, and expired artifacts
  each fail the run with `bad_config` and a message that names the cause; an unreachable host is `target_unreachable`.
  A URL with a user name or password is refused. The container and directory sources and every existing field are
  unchanged. Set only one of the three sources. For every source, a gzipped result file that decompresses past 256 MiB
  now fails as unreadable, instead of being decompressed in full.
- **`okta_passwordless_authentication` 0.3.0 reads active users' factors with a small worker pool.** Up to
  `factor_read_workers` reads run at once (default 4, 1 to 16; `OKTA_FACTOR_READ_WORKERS` when run directly), so a
  large tenant can finish inside the factor read budget. The reads share one rate limiter. A 429 still gets one retry
  after `Retry-After` or `X-Rate-Limit-Reset`, but every read waits out that pause, not only the one that got the 429,
  and the reads resume one at a time at the window's pace rather than all at once. When `X-Rate-Limit-Remaining` runs
  low, the calls left are spread until the window resets. The evidence lists the same users in the same order as a
  one-at-a-time run, and failed reads appear in `metadata.api_failures` in user order. The factor read budget,
  `TimeBudgetExceeded`, `null` counts for unread or failed reads, and a 403 failing the run are unchanged: a read
  is dispatched only inside the budget, and reads already dispatched finish, so the users read are always the first
  ones. A worker count outside 1 to 16 stops the run before any call. Other Okta reads are unchanged.
- **Datadog agent hosts 0.4.0 and infrastructure agent checks 0.3.0 read each host once.** Both page the hosts API by
  offset, which gave no order, so a list that moved between pages could return a host twice and skip another. A host
  read twice was kept twice (two records, every count one too high), and a repeat could make up for a skipped host,
  so the walk matched `total_matching` and read as complete. Both now ask for the hosts sorted by name
  (`sort_field=name`, `sort_dir=asc`), drop a host whose `id` (or `aws_id`, which an EC2 host carries instead) was
  already read, and then check the unique hosts against `total_matching`: short is `partial_failure` (exit 1), and the
  `ShortWalk` entry says how many repeats were dropped. A list still longer than the count means hosts joined during
  the walk and reads as complete. A host with neither id is never dropped. Infrastructure agent checks drops the
  repeat before it expands the host's checks. The shared `datadog_paging.paginate_offset` gains `dedupe_keys`; no
  other fetcher passes it. The Datadog fake for `tools/evidence_diff.py` gains `later_page_repeats_a_host` and
  `later_page_repeats_and_skips_a_host`, and its hosts each carry one agent check. Offset paging still can't see a
  host that stops reporting during the walk: the next host is skipped while the count still matches.
- **`azure_sql_server_configuration` 0.3.1, `azure_sql_encryption_status` 0.3.1 and `azure_disk_encryption_status`
  0.4.1 run on `azure_rest.run_subscription`,** like 28 other Azure fetchers. What they collect is unchanged. A run
  that finds no subscription, or can't build a credential, now writes empty `results` and `summary` instead of zeros
  and `unknown`. With `AZURE_TARGET_SUBSCRIPTION_ONLY=true` the evidence gains `results.read_scope`. A value other
  than `true` or `false`, or `true` without `AZURE_SUBSCRIPTION_ID`, now reads nothing and writes evidence with code
  `bad_config` (exit 1 as before), as on the other `run_subscription` fetchers. The credential is the az CLI login
  that holds the target subscription, then the default chain. `.env` is the nearest one at or above the script, else
  the working directory's. Each version moves because the fetcher's own files changed how it collects, and by a
  patch because no verdict changed.

### Fixed

- **Channel routing reads a team-owned channel's name.** A channel whose owner is a team (`type: team`, `name: …`) and has no username used to look ownerless, so a stack with one channel per team refused every upload. The owner is now the team's name, and `paramify upload --owner` / `manifest set-owner` can pick it.
- **`aws_securityhub_fsbp_findings` 0.1.1 exits 0 after a good run.** It called a log function that it did not define,
  so every successful run ended with exit 127 and was reported as failed. The evidence is unchanged.

- **`aws_load_balancer_encryption_status` 0.4.1 fails the run when `describe-listeners` answers without a list of
  listeners.** The AWS CLI can exit 0 and print `null`. The load balancer was then unread, but the run succeeded. Such
  an answer, or any other that isn't a list of listeners, is now a recorded failure, the same as a non-zero exit, and
  so is a `describe-load-balancers` answer without a list of load balancers. An unread load balancer was also counted
  as not encrypted. Its `encrypted` and `ssl_policy` are now `null` (they were `false` and `""`), like its `listeners`,
  `all_tls_policies` and `plaintext_listeners_not_redirecting`. `alb_encrypted` and `nlb_encrypted`, in `summary` and
  in `results.load_balancers`, are `null` when any load balancer of that type is unread, and `formatted_summary`
  reads, for example, `ALB: unknown/4 (1 unread), NLB: 0/3`. A fully read run writes the same evidence as before.
- **`aws_eks_least_privilege`: `summary.clusters.logging_enabled` counts a cluster that logs any type.** It read only
  the first `clusterLogging` entry. EKS returns the enabled and the disabled log types as separate entries in no fixed
  order, so a cluster that logs `api` and `audit` could count as not logging.
- **`wiz_attack_surface_findings` 0.1.1 no longer reports an undateable finding as one inside its remediation
  window.** `slim()` reads `firstSeenAt` or `createdAt`; with neither available `age_days` was `None`, and
  `summarize()` compared `(age_days or 0) > window`, so a finding nobody could date never counted as past its
  window and `open_past_window_by_severity` stayed empty. The `PUBLISHED` fallback selection — the one used when the
  tenant schema check cannot read the `AttackSurfaceFinding` type — requested neither field, so on that path *every*
  finding was undateable and the summary read clean no matter how old the findings were. The fallback now requests
  both fields, undateable open findings are excluded from the window comparison explicitly rather than by
  coincidence, and they are counted in the new `analysis.open_findings_without_age`. Findings that *could* be dated
  are still reported as overdue, so the fix flags the gap without discarding the measurement.
- **EKS pod inventory 0.1.1, kubectl security 0.1.1, and EKS microservice segmentation 0.1.1** report why a cluster
  failed. The report names the cluster, the failed step, and the error text from the AWS CLI or `kubectl`, with a
  classified code. Before, the fetchers discarded that text and reported only "Failed to update kubeconfig" or "No
  clusters were successfully processed". A `kubectl` 401 adds the IAM identity that needs an EKS access entry. Each
  run writes its kubeconfig to a temporary file, not `~/.kube/config`, so the operator's current `kubectl` context
  does not change. When `$HOME` is not writable (a read-only root filesystem), the run moves `HOME` to that temporary
  directory, because the AWS CLI creates `~/.aws` on every call. `~/.aws/config` and `~/.aws/credentials` stay in use.
  The kubectl security reducer had a jq syntax error since the first release, so every cluster failed and no summary
  was made. The fetcher now reads `kubectl get pods -o json` and counts every container of every pod, sidecars
  included. The summary adds the counts of every cluster and names each container as
  `cluster/namespace/pod/container`. Each `results` entry keeps its own cluster's counts in `leastPrivilegeSummary`,
  and `podSecurityContexts` lists each container with its own and its pod's `securityContext`. A `runAsNonRoot` set on
  the pod counts for each container that does not set its own. A failed cluster no longer removes the clusters that
  worked from the evidence. `metadata.region` now comes from `AWS_REGION` too, which the IRSA webhook sets; before, it
  was empty in an EKS pod. When `aws eks get-token` fails, the report says that the credentials failed
  (`auth_failed`), not that the endpoint is unreachable. The fetchers no longer need `timeout` or the `get nodes`
  permission to check the connection.
- **The `aws` and `k8s` categories pass `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE` and `AWS_STS_REGIONAL_ENDPOINTS`
  through.** EKS Pod Identity did not work without the token file, because the Pod Identity agent rejects a request
  without it. The `k8s` README has a new section for IRSA and Pod Identity, and a troubleshooting table.
- **`aws_iam_identity_center` 0.2.0 no longer calls `aws sso-admin list-identity-providers`.** The AWS CLI has no such command, and the SSO Admin API has no call that lists an instance's identity source. On every account with an Identity Center instance, the call failed and made the run a partial failure. The call and the `results.identity_center.identity_providers` field, which was always empty, are removed. The instances from `list-instances` still carry each instance's status and identity store ID. No permissions change. The permission sets are now read: each ARN was sent to `describe-permission-set` with its JSON quotes, so AWS rejected every one, `permission_sets` was always empty, and the run was a partial failure. The evidence set's instructions now list every command the fetcher runs.
- **`aws_cloudtrail_configuration` 0.2.0 reads the event selectors of each trail, and `read_write_type` is now correct.**
  The fetcher took `read_write_type` from the `get-trail` response, which never holds event selectors, so the value was
  always `All`. It now comes from `get-event-selectors` and covers the management events that the trail records: `All`,
  `ReadOnly`, `WriteOnly`, `None` when no selector includes management events, or `Unknown` when the selectors could not
  be read. Basic and advanced selectors both count. Selectors add up, so one `ReadOnly` and one `WriteOnly` selector give
  `All`. **A validator that expects `All` can now fail for a trail that never recorded all management events.** New in the
  evidence: `results.trail_event_selectors`, one record per trail, with the basic and advanced selectors as AWS returns
  them, the excluded management event sources and the data event resource types; and `metadata.partial_failure` and
  `metadata.api_failures`. Other fields are unchanged. The fetcher now needs `cloudtrail:GetEventSelectors`. Without it,
  the selector fields are `null`, the other evidence is still written, and the run fails (exit 1).
- **Okta passwordless authentication 0.5.0, non-user accounts 0.3.0, just-in-time authorization 0.3.0, least privilege
  0.3.0 and automated account management 0.3.0 fail the run on an unexpected error instead of reading "none".** About 30
  `except Exception` handlers in `okta_iam_core` printed the error and carried on. Since failed requests are recorded
  where they are made, those handlers caught only other errors, such as an answer of the wrong shape, and the data they
  would have read went missing or read as "none" while the run exited 0. Each now records the error in
  `metadata.api_failures` (`partial_failure`, exit 1), and the counts that depend on the read are `null`: the Password
  Authenticator methods and details and the password policy details; the service-account checks; users' app links; every
  least-privilege admin check; API tokens; and the event, inline and flow hooks, which now also fail on an answer that
  isn't a list. A 404 for a user listed moments earlier still leaves the user out without failing the run. A configured
  Super Admin, or an admin group member whose details can't be read, is added from the listed user's details, as before;
  a failed details read is recorded against `/users/{id}`. The endpoint probe of the compatibility check and the parsing
  of dates that aren't ISO 8601 stay best-effort.
- **The seven `okta_iam_core` fetchers report a setting they can't use as `bad_config`.** A bad `max_pages`
  (`OKTA_MAX_PAGES`), or for passwordless authentication a bad `factor_read_workers` or `factor_read_budget_seconds`,
  ended the run with a traceback and no status file. The run now stops before any call, the compatibility check's
  included, writes the status file with code `bad_config` and a message naming the setting and its variable, and
  exits 1. The bounds are unchanged. Phishing-resistant MFA 0.3.1 and suspicious activity 0.3.1 change only in this.
  The Okta fake for `tools/evidence_diff.py` runs its factor scenarios for non-user accounts too, with one service
  account's read denied and another's rate limited.

- **`okta_suspicious_activity_management` 0.3.0 no longer reads an unread mechanism or a failed list as "none".**
  When ThreatInsight, Behavior Detection or the `security.` System Log couldn't be read,
  `summary.suspicious_activity_detection.mechanisms` left it out (or still listed security event monitoring) and
  `description` said detection ran only through the rest. `mechanisms` is now `null`, and `description` names the
  mechanisms read and says which couldn't be read. A list in `data` whose read failed (`security_events`,
  `failed_authentications`, `account_lockouts`, `suspended_users`, `threat_insight_events`,
  `behavior_based_security_events`, `behavior_detection_rules`) and unread `threat_insight_settings` are `null`, not
  `[]` or missing, and `behavior_detection_rules` and `threat_insight_settings` read fine but empty are `[]` and
  `{}` rather than missing. A behavior rule that isn't a JSON object is recorded as `TypeError: expected JSON
  objects, got str` rather than an `AttributeError`. Counts and exit codes are unchanged.

- **`okta_phishing_resistant_mfa` 0.3.0: a sampled user whose factor read failed reads as unknown, not as having no
  phishing-resistant factor.** Such a user was listed in `data.users_mfa_status` with `factors: []`, `factor_types: []`
  and `has_phishing_resistant: false`. It now has `factors_read: false`, and `factors`, `factor_types` and
  `has_phishing_resistant` are `null`; users whose read worked are unchanged. The summary counts were already `null` and
  the run already exits 1 in that case; the new `summary.users_read` gives how many sampled users' factors were read
  (`null` when the user list itself couldn't be read). Each user's `factor_types` is now sorted: it was built from a
  set, so its order could change from one run to the next with nothing changed. `has_phishing_resistant` now needs an
  `ACTIVE` `webauthn` or `u2f` factor (or one from the FIDO provider): `token:hotp`, a one-time passcode, no longer
  counts, nor does a key still pending activation.

- **`okta_passwordless_authentication` 0.4.0 no longer reads security-key enforcement as off when a read failed.**
  `security_key_enforced_for_application_sign_on` was `false` whenever a user or factor read failed or the factor
  read budget ran out, even if every user read had a security key. With no policy requiring a key, it is now `true`
  only when every active user was read and has one, `false` when every policy was read and a user read has none,
  and otherwise `null`, with `enforced_authentication_method_for_sign_on` `null` and a `note` saying enforcement
  couldn't be determined. A policy that requires a key still makes it `true`. A key factor counts only when its
  status is `ACTIVE`: one pending activation can't be used to sign in, so it no longer sets `has_security_key`,
  though it is still listed. Three fixes to the factor-read pool come with it. A read already
  dispatched whose turn at the rate limiter comes after the budget is skipped without being sent, so sustained 429s
  at the end of the budget can no longer run the fetcher past `runtime.timeout`; the users read are still the first
  ones, and the `TimeBudgetExceeded` entry is unchanged. `features_absent` from factor reads is in user order, not
  the order the reads finished. The "retrying in Ns" log line gives the time until the retry can go out, which in the
  pool can be another read's longer hold or the slots of reads queued behind it. In the pool it reads "at least Ns",
  since a later 429 can still push the retry back, and it says when a retry would come after the budget and is
  skipped. Outside the pool the line is unchanged. `users_with_security_key_enrolled` now counts users with a
  security key, not key factors, so a user with two keys counts once and `security_key_enrollment_percentage` can no
  longer pass 100%. The Okta fake for `tools/evidence_diff.py` gains `all_keys_factors_403`, and a user with two keys.

- **The golden check's Azure fake keeps Microsoft Graph SDK fetchers offline.** `msgraph` sends through `httpx`,
  which the fake didn't replace, so the Entra fetchers on the Graph SDK reached the real Graph with the fake's token
  (and the run's request count showed 0). The fake now answers every `httpx` request itself: each is counted as
  `UNMODELED`, so those runs read `NOT COUNTED`, except in `connection_refused`, which refuses it as it does an ARM
  read. Under both transports, any name lookup or connect raises and counts as `UNMODELED`.
- **The 64 Azure fetchers off the shared runners fail a bad `AZURE_TARGET_SUBSCRIPTION_ONLY` as `bad_config`, as the
  runners do.** A value other than `true` or `false`, or `true` without `AZURE_SUBSCRIPTION_ID`, crashed 11 of them
  with a traceback and no evidence. The other 53 recorded each refused read and reported `partial_failure`. Each now
  records one failure, `config AZURE_TARGET_SUBSCRIPTION_ONLY`, in the runners' "invalid setting" wording, and reads
  nothing, not even the ambient subscription list. It writes its evidence with empty results and summary (the two
  Defender issue reports write no file, as on any failure), and reports `bad_config`. The check is shared
  (`azure_common.read_scope_ok`), and `arm_client_kwargs()` and the native ARM reads raise in the same words if a
  run gets past it. A good value changes nothing. Each of the 64 goes up a patch version.
- **`tools/failure_lint.py` no longer takes reading an exception named `error` for recording it.** A call records on a
  ledger only when it is made on a chain of names, attributes, keys and method calls whose last part is named for
  failures or errors (`api_failures.append`, `self.failures[url].append`). An assignment records only when the
  attribute, the string key or the ledger it writes to is named for one (`records.error = e`,
  `result["partial_failure"] = True`, `self.errors[url] = msg`); what a key reads no longer counts. Neither counts
  when it starts at the handler's own exception. A handler bound `as error` that only reads it
  (`error.response.json()`, `str(error).lower()`, `cache[str(error)] = None`) and then returns nothing is now
  flagged, as it already was when bound `as e`. The baseline is unchanged.
- **`tools/failure_lint.py` counts only a call that adds to a failure ledger, and finds one reached through a method
  call.** A read on a ledger (`self.errors.get(url)`, `failed_ids.copy()`) counted as recording the failure, so a
  handler that only looked something up and then returned nothing passed. Only `append`, `extend`, `insert`, `add`,
  `update`, `setdefault`, `appendleft`, `extendleft`, `put` and `put_nowait` count now. A ledger reached through a
  method call counts: `self.state().failures.append(...)`, and a `setdefault` whose string key is named for failures
  or errors (`result.setdefault("errors", []).append(...)`). Neither counts when it starts at the handler's own
  exception (`error.setdefault(...)`) or at what a plain function returns (`vars(error)["errors"]`), or when it goes
  through a method that returns a copy, a default or a removed value (`copy`, `get`, `items`, `keys`, `values`,
  `pop`), as in `result.get("meta", {}).setdefault("errors", []).append(...)`. The baseline is unchanged.
- **The golden check's Azure fake no longer reads the clock as a change.** `evaluated_at` and `collected_at` read
  `<time>`, as `datetime` already did. A window's ends, `window_start` and `window_end`, read as their offset from the
  run's own stamp (`metadata.datetime`) to the hour, such as `<clock -7d 00h>`. So a base run and a head run that fall
  on different seconds read the same, and a window that moved by an hour or more still shows. A date with no time is
  kept as it is. A fake names these keys with `SHIFTS` and its stamp with `CLOCK`.
- **`okta_passwordless_authentication` 0.3.1 no longer reads a failed factor read as "no security key".** A user
  whose factor read failed (a 403, or a second 429) was listed in `data.user_authentication_enrollments` with
  `has_security_key: false` and no factors, as if Okta had answered that the user has none. That user now has
  `factors_read: false`, and `has_security_key` and `enrolled_factors` are `null`. Users whose read worked are
  unchanged and carry no `factors_read` key. The run still fails with `partial_failure`, and the summary counts are
  still `null`.

- **The `Shared code:` test skips issue reports.** An issue report has no evidence set, so it has nowhere to list
  its shared code, and a new one could not pass the test. Evidence fetchers are checked as before. The frozen baseline
  shrinks by the 15 issue reports it held.

- **`tools/evidence_diff.py` counts a run only when its output ends in the fake's `EXIT` line.** A fake that printed
  a line and then died before `EXIT` (for example `installing fake`, then `ModuleNotFoundError`) read the same at base
  and head, and counted as unchanged. It now prints `NOT COUNTED (... ended without an EXIT line)` and fails the check,
  as a run with no output at all already did.

- **Datadog agent hosts 0.3.0 and infrastructure agent checks 0.2.0 check the host list against `total_matching`.**
  The hosts API reports on every page how many hosts match. A page that came back short with no error ended the walk,
  and the run read as complete (`success`, or `partial_or_empty`). Now a walk that ends with fewer hosts than the last
  page's `total_matching` is `partial_failure` (exit 1): the hosts read stay in `data`, the summary counts are null,
  and `metadata.api_failures` has a `ShortWalk` entry with the page where the walk ended and both counts. A hosts page
  without an integer `total_matching` is a failed page. A walk that ends with more hosts than the count is not
  checked. The shared `datadog_paging.paginate_offset` gains `total_key`; no other fetcher passes it, so their
  evidence is unchanged. The Datadog fake for `tools/evidence_diff.py` gains a `later_page_short` scenario.

- **The 28 Azure fetchers on `azure_rest.run_subscription` write evidence when `AZURE_TARGET_SUBSCRIPTION_ONLY` is
  bad.** A value other than `true` or `false` (`yes`, `1`, an empty value), or `true` without `AZURE_SUBSCRIPTION_ID`,
  ended the run with a traceback and no evidence file. The run now reads nothing, not even the ambient subscription
  list, and writes the evidence file with empty `results` and `summary` and one `api_failures` entry, operation
  `config AZURE_TARGET_SUBSCRIPTION_ONLY`. It exits 1 with code `bad_config`. A value set only in a `.env` file is
  now checked too, and `true` there adds `results.read_scope` as it does from the environment. Good values collect
  as before. Each goes up a patch version: `azure_aks_workload_security` 0.2.1, `azure_backup_vault_protection`
  0.2.1, `azure_bastion_configuration` 0.3.1, `azure_endpoint_availability` 0.3.1, `azure_entra_dormant_identities`
  0.3.1, `azure_entra_emergency_accounts` 0.2.1, `azure_entra_sign_in_logs` 0.4.1, `azure_firewall_configuration`
  0.2.1, `azure_flexible_server_backups` 0.2.1, `azure_log_analytics_deletion_rights` 0.3.1,
  `azure_log_analytics_query_audit` 0.3.1, `azure_log_storage_immutability` 0.3.1, `azure_monitor_fired_alerts`
  0.3.1, `azure_network_traffic_activity` 0.1.1, `azure_pim_activations` 0.1.1, `azure_resource_locks` 0.2.1,
  `azure_security_spend` 0.1.1, `azure_sentinel_analytics_rules` 0.6.1, `azure_sentinel_automation_rules` 0.3.1,
  `azure_sentinel_data_sources` 0.5.1, `azure_sentinel_incidents` 0.4.2, `azure_sentinel_playbooks` 0.3.1,
  `azure_service_availability` 0.2.1, `azure_service_health_advisories` 0.2.1, `azure_service_log_records` 0.3.1,
  `azure_velero_backups` 0.3.1, `azure_waf_ddos_activity` 0.2.1 and `azure_zone_redundancy` 0.2.1. The Azure fake
  (`tools/evidence_diff_azure.py`) gains the scenario `read_scope_no_subscription`.

- **The 3 Azure fetchers on `azure_rest.run_tenant` write evidence when `AZURE_TARGET_SUBSCRIPTION_ONLY` is bad.**
  A value other than `true` or `false` (`yes`, `1`, an empty value), or `true` without `AZURE_SUBSCRIPTION_ID`,
  ended the run with a traceback and no evidence file. The run now gets no credential or token and reads nothing,
  and writes the evidence file with empty `results` and `summary` and one `api_failures` entry, operation
  `config AZURE_TARGET_SUBSCRIPTION_ONLY`. The file is named for `AZURE_TENANT_ID`, or `unknown` without it. It
  exits 1 with code `bad_config`. Good values collect as before. Each goes up a patch version:
  `azure_attack_simulation_training` 0.1.1, `azure_entra_diagnostic_settings` 0.1.1 and `azure_entra_risky_users`
  0.3.1.
- **Datadog APM services 0.2.0, incidents list 0.3.0, incident timelines 0.3.0, monitors list 0.2.0, SIEM
  configuration 0.3.0, SIEM detection rules 0.3.0 and SIEM signals 0.3.0 no longer read a response with no record list
  as "none found".** A 200 page whose list was missing or null (no `data` or `host_list`, `"data": null`, or a null
  monitors body) read as an empty page, so the run reported none found with counts of 0 and exited 0. An empty list
  still means none. A missing list is now a failed page: on the first page the run fails (`error`, exit 1); on a later
  page it is `partial_failure` (exit 1), keeps the records read and nulls the summary counts. The `api_failures` entry
  says `no list at data: the key is missing or null`. SIEM configuration's notification rules read fails the same way,
  and an incident timeline read without its list leaves that incident's timeline null and the run `partial_failure`.
  The shared `datadog_paging` checks the list on every walk: `records_at` replaces `_records_at`, and
  `paginate_offset` drops `require_records_key`, which only agent hosts passed: agent hosts 0.4.1 drops that argument
  (patch: its evidence is unchanged). The walk's de-duplication and `total_matching` check are unchanged.
  Infrastructure agent checks 0.4.0 now fails every hosts page without `host_list`. That check (`ShortWalk`) caught
  one only while the walk was still short of `total_matching`: a list-less page after the walk had reached the count
  (a host count that is a multiple of the page size, 1000) read as the end of the list, and the run was `success`,
  exit 0. It is now `partial_failure`, exit 1. The `api_failures` entry names the missing list, and on the first page
  the status is `error` instead of `partial_failure`. Containers is unchanged. The Datadog fake for
  `tools/evidence_diff.py` now serves these fetchers' endpoints and gains `first_page_no_records` and
  `later_page_no_records` scenarios.
- **Datadog agent hosts 0.4.2 and infrastructure agent checks 0.4.1 no longer merge hosts on a blank `aws_id`.** The
  walk dropped a host as a repeat when its `id` or `aws_id` matched one already read, and an empty string (or a bool)
  counted as a match. Hosts with no `id` that shared `aws_id: ""` collapsed into one: the others were dropped, and the
  run then read short of `total_matching` (`ShortWalk`, `partial_failure`, exit 1). A blank or bool value now names no
  host, so the next key is tried, and a host with neither `id` nor `aws_id` is known by its `name`. Before, such a host
  was always kept, so on a list that moved during the walk a host read twice could stand in for one the walk skipped and
  the run read as complete; now the repeat is dropped and the run is a `ShortWalk`. A `ShortWalk` entry now names the
  offset where the missing hosts begin, as a failed request names the page it didn't read: a walk whose second page came
  back short at `start=1000` with 500 hosts reads `start=1500` (it read `start=1000`). `pages_completed` still counts
  the pages read. The Datadog fake for `tools/evidence_diff.py` gains a `hosts_with_blank_aws_id` scenario.
- **Datadog log archives 0.2.0, log indexes 0.3.0 and log pipelines 0.2.0 no longer read a response with no record
  list as "none found".** Each makes one read. Log archives read a 200 body without `data` as no archives, log indexes
  read a `{}` body as no indexes (another body without `indexes` failed with an unclear exception), and log pipelines
  read a dict body with neither `data` nor `pipelines` as no pipelines: the run reported none found and exited 0. All
  three now read the list with the shared `records_at`, so a missing or null list fails the run (`error`, exit 1) with
  an `api_failures` entry that names the read; an empty list still means none. All three now read through the shared
  `datadog_paging` request, so a failed read is coded as the paging fetchers' are (`auth_failed`, `not_authorized`,
  `rate_limited`, `target_unreachable`), a 429 is retried up to 3 times, and every result carries
  `metadata.partial_failure` and `metadata.api_failures`. A missing key is `bad_config`; it stopped the run with a
  traceback and no evidence. All three also move onto `datadog_client` and the shared `fetchers/_lib/fetcher_run.py`,
  and list their `Shared code:`. The Datadog fake for `tools/evidence_diff.py` now serves the log archives, indexes
  and pipelines reads.
- **Datadog log pipelines 0.3.0 reads each pipeline's enabled and read-only state.** It read `isEnabled` and
  `isReadOnly`, but the API sends `is_enabled` and `is_read_only`, so both were `null` on every pipeline:
  `enabled_pipelines` and `read_only_pipelines` were always 0, `disabled_pipelines` counted every pipeline, and
  `disabled_pipelines_with_zero_processors` counted every pipeline without processors. It now reads the API's keys, and
  a real `false` stays `false`. The evidence keeps its `isEnabled` and `isReadOnly` keys, and a body that sends them
  is still read. Both flags are optional in the API: a pipeline that sends neither key has them `null`, and one
  without `is_enabled` is no longer counted as disabled (in `disabled_pipelines` or
  `disabled_pipelines_with_zero_processors`) but in the new `enabled_state_unknown_pipelines`.
- **`okta_suspicious_activity_management` 0.2.1 fails the run on an unexpected error instead of reading "not
  configured".** An error that wasn't a failed request (an answer of the wrong shape, say) in the ThreatInsight,
  Behavior Detection, or ThreatInsight and behavior-based System Log reads was caught and dropped: ThreatInsight and
  Behavior Detection then read as not configured, or the event counts as 0, and the run exited 0. Each such error is
  now an `api_failures[]` entry, the run fails with `partial_failure`, and the summary fields that depend on the
  read are `null`. A ThreatInsight answer that isn't a JSON object counts as one. A 403 still fails the run, and a
  feature Okta says isn't enabled is still absent. The failure lint baseline drops the two ThreatInsight and Behavior
  Detection handlers.
- **The Azure and Azure DevOps runners find `.env` and read `LOG_LEVEL` as `fetcher_run` does.** `azure_rest` and
  `devops_rest` read the `.env` in the working directory and at the repo root, after logging had started, so a
  `LOG_LEVEL` set in `.env` didn't apply, and an unknown `LOG_LEVEL` stopped the run with a traceback before it wrote
  evidence. They now load the nearest `.env` at or above the fetcher's script before logging starts, and the working
  directory's only when there is none there. The search goes on above the repo root, so a git worktree inside a
  checkout that has no `.env` of its own reads the checkout's. An unknown `LOG_LEVEL` falls back to INFO. Evidence is
  unchanged.
- **The 31 Azure fetchers on `azure_rest.run_subscription` check the subscription id in strict mode.** With
  `AZURE_TARGET_SUBSCRIPTION_ONLY=true`, an `AZURE_SUBSCRIPTION_ID` that isn't a GUID (a display name, a path) now
  fails the run as `bad_config` before anything is read, with one failure, `config AZURE_SUBSCRIPTION_ID`, in the
  "invalid setting" wording. It used to try each read, have each refused by the read boundary, and report
  `partial_failure`. The evidence file is still written. Subscription ids are GUIDs, so no id that worked changes,
  and nothing changes outside strict mode. Each of the 31 goes up a patch version. The Azure fake gains the scenario
  `read_scope_bad_subscription`.
- **Every Azure fetcher reads `AZURE_SUBSCRIPTION_ID` without surrounding whitespace.** A padded id went into each
  request path with the whitespace, and in strict mode the read boundary refused every read. It's stripped once,
  where the subscription is resolved, so a padded GUID now works in both modes.
- **`tools/evidence_diff.py` goes on past a run that times out, and finds the `EXIT` line after any output.** A run
  past 120 seconds stopped the whole check with a traceback, and every other run's result was lost. That run is now
  stopped with every process it started, it prints `NOT COUNTED (... timed out)` under its fetcher and scenario, the
  other runs go ahead, and the check fails. Stopping the check (Ctrl-C, SIGTERM, or closing its terminal) stops the
  current run the same way; a signal ignored when the check starts (SIGHUP under `nohup`) stays ignored. A fetcher
  whose output ended without a newline, or that exited with a message containing one, read as `ended without an
  EXIT line` at base and head alike. Each fake (Datadog, Azure, Okta) now starts its `EXIT` line on a new line and
  writes an exit message that isn't a number with `repr()`, so it stays on that line (`EXIT 'bad\nconfig'`). The
  counters after the exit are read from the end of that line, so an exit message holding `UNMODELED 0` no longer
  hides a request the fake doesn't serve, and two exit messages that differ only after a `REQUESTS` inside them now
  compare as different. An `EXIT` line that doesn't end in the fake's counters is `NOT COUNTED (... ended without the
  fake's counters)`; it read as no request unserved.

## [0.10.0-beta] - 2026-12-14
### Added

- **`tools/evidence_diff.py` shows whether a change alters a fetcher's evidence.** It runs each fetcher twice, as it is
  at a base git ref and as it is in the working tree, against the same fake API in each scenario, and prints what
  changed in the evidence, the exit code and the status file. A refactor should print no change; a fix should print
  only the changes it means to make. A run that didn't really run (it crashed, made a request the fake doesn't
  serve, was refused, reached no request, wrote more than one evidence file, or names a fetcher that is at neither
  ref) prints `NOT COUNTED`. The tool exits 1 if any run changed or wasn't counted. Run it as
  `python tools/evidence_diff.py --base origin/main datadog/agent_hosts`, and add `--scenario <name>` (repeatable)
  to run only some scenarios. Two fakes list their scenarios: Datadog (`tools/evidence_diff_datadog.py`) and Azure
  Resource Manager (`tools/evidence_diff_azure.py`, which needs the `azure` extra). Nothing in the checkout changes
  and no request leaves the machine, except in Azure's opt-in `sandbox` scenario, which reads a real subscription:
  it runs only when named, needs `AZURE_CONFIG_DIR` and `AZURE_SUBSCRIPTION_ID`, and refuses any write to Resource
  Manager.
- **Two checks for contributors: a `Shared code:` section in the instructions, and a lint for request errors that
  leave silently.** A fetcher whose entry reaches a file under `fetchers/_lib/` or a category's `_shared/` lists
  each file in its evidence set's instructions, in a `Shared code:` section right after `Script:`: the files the
  entry calls into first, then the ones it only imports (`python tools/shared_code.py fetchers/<category>/<name>`
  prints the lines in that order). `tests/test_shared_code_lines.py` checks the list and its order against what the
  entry reaches, and the text-format check accepts the section. The fetchers that
  don't list it yet are in `tests/shared_code_baseline.txt`, which only shrinks. `tools/failure_lint.py` finds an
  `except` around an API call that only logs and then breaks, continues or returns nothing, so a failed call reads
  as done or empty; `tests/test_failure_lint.py` fails on a new one, and the handlers that predate it are in
  `tests/failure_lint_baseline.txt`. The authoring guide and the contract guide describe both.
- **`servicenow_rro` 0.1.0** fetches RRO recovery targets (`/targets`) and RTO/RPO review records (`/reviews`) from a ServiceNow scripted REST API in a single run and writes both responses as one combined JSON artifact (`EVD-SERVICENOW-RRO`). Maps to `KSI-RPL-RRO` and `KSI-RPL-TRC`.
- **A fanout fetcher can give each target its own evidence set.** In `fetcher.yaml`, a `{field}` placeholder in
  `evidence_set.reference_id` (and in `name`) takes that target field's value: `EVD-SERVICENOW-{name}` is
  `EVD-SERVICENOW-PRIORITY-CASES` for the target named `priority cases`. `{a|b}` takes the first field with a
  value. The loader refuses a placeholder that is not a required target field, and a per-target set on a
  fetcher that feeds a pipeline; the runner refuses a target that cannot fill the set, or that reads a field the set names from `${env:}`. The envelope carries the target's set with `per_target: true`, and the upload sends one
  batch to each target's set (delivery key `<entry>@<reference_id>`). Validator scoping,
  `paramify status` and the TUI give one row for each target's set. The scripts sync skips these fetchers, and
  the uploader ignores a fetcher-wide `reference_id` or `name` override for their sets.
- **`servicenow_scripted_rest` 0.1.0** reads any number of ServiceNow Scripted REST endpoints, one target for
  each, into one evidence set for each target (`EVD-SERVICENOW-<name>`). Ten endpoints are ten targets, not ten
  fetchers. Target fields: `name`, `url`, and optional `title`, `last_run`, `page_size` and `records_path`. It
  uses the same engine and failure codes as `servicenow_cases` and `servicenow_changes`. A target named `cases` or
  `changes` uses the same evidence set as those fetchers.
- **`aws_s3_public_access_block` 0.1.0 (beta) reads account and bucket Block Public Access.** A bucket with no configuration is counted apart from one whose flags are set to false. A bucket with no policy is not public. A policy that could not be read is unknown, and a named public bucket can be recorded as an explicit exception.
- **`aws_eks_addon_currency`, `aws_eks_cluster_version_support`, `aws_eks_node_ami_currency`, and `aws_eks_update_events` 0.1.0 (beta) read how current the clusters are.** Addon currency compares each add-on to the cluster's default version. Cluster version support reads the end of standard support. Node AMI currency reads how far each node group's AMI is behind the recommended release. Update events lists recent cluster update activity. A timestamp from the AWS CLI is read with its local offset, so a date is not treated as missing.
- **`aws_rds_auto_minor_upgrade` 0.1.0 (beta), `aws_rds_engine_version_history`, and `aws_rds_pending_maintenance` read how current the databases are.** Auto minor upgrade reports whether each instance and cluster has it enabled. Engine version history reads the last upgrade from CloudTrail. Pending maintenance counts how many minor versions behind each database is. A timestamp from the AWS CLI is read with its local offset, so a date is not treated as missing.
- **`aws_report_render_failed` in `fetchers/aws/_shared/aws.sh`.** An AWS fetcher that renders its evidence to a
  temp file calls it when jq fails. It reports `internal_error` against the fetcher, so a fetcher never types the
  code. The AWS fetcher count check is now a minimum (at least 88), so a new fetcher no longer edits it.
- **`servicenow_cmdb_summary` 0.1.0 and two validators on it.** The fetcher pulls a CMDB group CI count summary
  from a ServiceNow Paramify Evidence Scripted REST endpoint and writes the JSON response as evidence: the group,
  its total CI count, whether the group membership read was partial, and the count per CI class. The full endpoint
  URL comes from `SERVICENOW_CMDB_SUMMARY_API_URL`, so the fetcher works on any instance. Maps to `KSI-PIY-GIV`.
  `servicenow_cmdb_inventory_non_empty` requires a total of 1 or more, and `servicenow_cmdb_membership_complete`
  requires `membership_partial` to be false.
- **`aws_codecommit_repositories` 0.1.0 (beta) lists every CodeCommit repository in the region.** Each row holds the
  repository's ID, ARN, description, default branch, clone URLs, KMS key and dates, read 25 repositories per
  `batch-get-repositories` call. A repository whose details cannot be read, for example because its KMS key is
  disabled, keeps its row with null details and the error, and the run fails. `metadata.service_status` tells an
  account where CodeCommit is not in use (`not-enabled`) apart from one with no repositories (`enabled`) and from a
  failed list call (`unknown`). Needs `codecommit:ListRepositories` and `codecommit:BatchGetRepositories`.
- **`azure_security_spend` 0.1.0 (beta): what the resources tagged as security cost.** `security_tag`
  (`SECURITY_SPEND_TAG`, `name=value`) names the tag. Resource Graph lists the resources carrying it, and the Cost
  Management Query API returns their actual cost by resource and month (3 months by default, up to 12), following
  `nextLink`. The summary counts the tagged resources, those with and without cost under the tag, and the cost by
  month. With no tag set, nothing is read, every figure is null and the run fails as `bad_config`; a refused cost query reads `not_authorized` and
  fails the run. Cost Management Reader on the subscription is the documented role.
- **Two validators on it:** `azure_security_spend_tagged_resources_identified` (at least one resource carries the
  tag) and `azure_security_spend_tagged_cost_retrieved` (at least one tagged resource has cost under the tag; a
  tagged resource without cost, such as one tagged recently, doesn't fail it).
- **Azure REST client:** `AzureRestClient.post_json` sends an ARM read POST with a body and refuses a `nextLink` off
  ARM, and throttled calls wait for Cost Management's `x-ms-ratelimit-microsoft.costmanagement-qpu-retry-after`.
- **`aws_aoag_health` 0.1.0** downloads SQL Server Always On Availability Group state CSV
  files from S3 (one per node) and combines them into a single JSON evidence file.
  Each file entry records the S3 path, `last_modified`, `age_hours`, parsed rows
  (`AG_Name`, `Replica`, `DatabaseName`, `SyncState`, `SyncHealth`, `IsSuspended`),
  and per-file health counts. The summary reports `configured_paths`, `total_files`,
  `unhealthy_sync_health`, `unsynchronized_rows`, `suspended_rows`, and
  `oldest_file_age_hours` (all `null` when any download failed). A partial run writes
  the evidence with `metadata.partial_failure: true` and `metadata.api_failures[]`.
  S3 paths are supplied via `AOAG_S3_PATHS` (comma-separated `s3://` URIs). Maps to
  `KSI-CNA-OFA`.
- **`aws_iam_role_detail` 0.1.0: one named IAM role in depth.** Reads a single role named by the manifest target
  (bare role name or full role ARN) and records its creation date, last activity, ARN, maximum session duration,
  trust policy, permissions boundary and tags, with every attached managed policy and inline policy resolved down to
  its permission statements. It is the one AWS fetcher whose target names a resource rather than a scope: the role is
  part of the output filename, so several roles in one account do not overwrite each other. A role the account does
  not hold fails as `bad_config`, not as a flaky API, so the operator fixes the target rather than retrying. An empty
  policy list means the role carries none; a null list means the call that would have filled it failed, and the run is
  marked failed — least privilege is never inferred from a read that did not answer. Eight validators ship with it
  (`validators/aws/iam_role_*`), covering wildcard trust principals, admin-equivalent grants, external-id confused
  deputy protection, unresolved policy documents and 90-day role usage.
- **`aws_lambda_scheduled_cleanup` 0.1.0 shows that a scheduled inactive-account cleanup exists.** It reads the
  EventBridge rule named by `LAMBDA_CLEANUP_RULE_NAME` (its schedule, enabled state and Lambda targets) and the
  configuration of the function named by `LAMBDA_CLEANUP_FUNCTION_NAME`. Set both names for your account. Maps to
  `KSI-IAM-AAM` (`EVD-AWS-LAMBDA-SCHEDULED-CLEANUP`).
- **`aws_securityhub_fsbp_findings` 0.1.0 counts Security Hub FSBP findings at CRITICAL and HIGH severity.** It
  gives the PASSED and FAILED counts for each severity and the controls that fail most. Suppressed and resolved
  findings are left out. When Security Hub is not enabled in the region, `hub_enabled` is false and every count is
  zero. Maps to `KSI-MLA-OSM` and `KSI-CNA-IBP` (`EVD-SECURITYHUB-FSBP-FINDINGS`).
- **`aws_transit_gateway_routes` 0.1.0 lists Transit Gateways and their route tables.** For each table it records
  the route count, the static and propagated routes, and the blackhole routes. A table with more than 1000 routes
  sets `routes_truncated` and marks the run `partial_failure`. Maps to `KSI-CNA-RNT` and `KSI-CNA-ULN`
  (`EVD-AWS-TGW-ROUTES`).
- **`aws_s3_ecr_integrity` 0.1.0 checks image and object integrity settings.** For ECR repositories it reads
  SHA-256 image digests and tag immutability. For S3 buckets it reads versioning, Object Lock and event
  notifications. Maps to `KSI-SVC-VRI` (`EVD-S3-ECR-INTEGRITY`).
- **`fedramp_marketplace_service_filter` 0.1.0 gives the FedRAMP status of the services you name.**
  `FEDRAMP_SERVICES` is a comma-separated list of name parts, such as `CrowdStrike, Tenable, Okta`. Each part is
  matched, case ignored, against product, company and service offering names. Each match records its certification
  state, class, impact level and latest status change; a part with no match has `match_count: 0`. It reads FedRAMP's
  public marketplace data and needs no credentials. Maps to `KSI-SCR-MIT` and `KSI-SCR-MON`
  (`EVD-FEDRAMP-SERVICE-FILTER`).
- **`istio_encryption_coverage` 0.1.0 (beta) checks Istio encryption and workload enrollment.** It keeps the raw
  workload enrollment and port policy findings, and applies exact exceptions from `ISTIO_COVERAGE_EXCEPTIONS`
  (workload and port entries, each with an optional reason). A workload exception applies only when the mesh and
  namespace defaults are STRICT and the Kubernetes controller UIDs are current. The summary follows the raw
  assessment, so a text validator can tell it apart from fields of the same name in nested configuration. Maps to
  `KSI-SVC-SIN` (`EVD-ISTIO-ENCRYPTION-COVERAGE`).

### Changed

- **Datadog agent hosts 0.2.1, containers 0.2.1 and monitors list 0.1.2 run through the shared
  `fetchers/_lib/fetcher_run.py`.** Their evidence, exit codes and status files are unchanged. Two things around them
  change: an unknown `LOG_LEVEL` falls back to INFO instead of stopping the run before it writes evidence, and a
  `LOG_LEVEL` set in `.env` now applies. A fault inside the fetcher, which used to stop it with a traceback and no
  evidence, now writes error evidence with code `internal_error` and only the exception's type (for example
  `KeyError (see the run log)`); the exception's text and the traceback go only to the run log. Each evidence set's
  instructions list the shared code the fetcher runs, under `Shared code:`.
- **`paramify issues upload` waits on every assessment's job at once.** Reports for every assessment are sent and their
  processing jobs queued first, then all the jobs are polled together. A run that sends to several assessments waits as
  long as its slowest job instead of the sum of them, and the next assessment's reports no longer wait on the previous
  job. Each job's outcome is still written to `_intake_log.json` as soon as it settles, and `--wait-timeout` still
  applies to each job: its clock starts once the job leaves the server's queue or every job before it has settled, so
  a job is not timed out for waiting behind another of the run's jobs. A process reply with no job id is now recorded
  as a failed job. Job status lines now follow all the upload lines instead of each assessment's own.
- **`tenable_vuln_scan_csv` 0.2.0 keeps every field of the `.nessus` file.** The 25 columns keep their names, order
  and values. After them, the CSV has a column for each other `ReportItem` attribute and child element and each host
  property, for example `exploit_available`, `plugin_publication_date`, `cvss3_vector`, `xref`, `plugin_family`,
  `host_host_start` and `host_credentialed_scan`. Host properties have the prefix `host_`; repeated elements are joined
  with `, ` as `cve` is; the extra columns are sorted by name and depend on the fields the scan has. The fetcher reads
  the file twice, the first time for the field names only. The naming rules are in the fetcher's README. Each host
  property repeats on every row of its host, so a scan with many properties per host (patch summaries, netstat
  entries) can give a CSV several times its old size, and a scan that fit the 512 MB upload limit at 0.1.0 can exceed
  it. The fetcher now stops once the CSV passes that limit, writes no report and fails with `bad_config`; split such a
  scan in Tenable.
- **Every evidence set's `Script:` line now links to the fetcher on GitHub.** `instructions` used to open with
  the entry's path under `fetchers/` (`Script: wiz/inventory/fetcher.py`). It now opens with the entry's URL
  (`Script: https://github.com/paramify/paramify-fetchers/blob/main/fetchers/wiz/inventory/fetcher.py`), so a
  reader of the evidence set in Paramify can open the code that produced the evidence. Comparators link under
  `comparators/`. The uploader sends `instructions` only when it creates an evidence set, so sets that already
  exist in Paramify keep the text they were created with.

### Fixed

- **`aws_cloudtrail_configuration` 0.1.1 reads trails whose home region is not the run's region.** `list-trails` returns the trails of every region, but the fetcher looked each one up by name, which finds a trail only in its home region. Such a trail failed with `TrailNotFoundException`, was left out of the evidence, and made the run a partial failure. The fetcher now looks up each trail by its ARN, which works from any region. The output does not change.
- **`azure_asset_inventory` 0.1.1 reads Resource Graph once, even with a `tag:` pattern.** The resource scope's tag
  index now takes each resource's tags and region from the rows the inventory already read, instead of reading them
  again. A failed second read no longer fails the run and withholds the records. Scope results are unchanged. The
  shared tag index gains `TagIndex.seed` (and `ResourceScope.seed_tag_index`); no other fetcher uses it.
- **Okta phishing-resistant MFA, passwordless authentication, non-user accounts, just-in-time authorization, least
  privilege, suspicious activity and automated account management 0.2.0: exit code may now be non-zero.** They share
  `okta_iam_core`, which read some of Okta's answers as "nothing found" and exited 0. A 403 now records a failed call,
  and so does a 401 other than Okta's "feature not enabled" (`E0000015`). A 429 is retried once, after `Retry-After` or
  `X-Rate-Limit-Reset` (at most 60 seconds), and a second 429 records a failed call. A list that still has pages at the
  page cap records the truncation. Each of these makes the run exit 1 with `partial_failure`; the evidence file is still
  written, and its `metadata` says so: `partial_failure: true` and one `api_failures[]` entry per failed call
  (`operation`, `type`, `message`, and `status_code` for an HTTP answer). A count that comes from a failed read is
  `null`, not 0: for example `total_users` after a 403 on `/users`, `api_tokens_count` after a 403 on `/api-tokens`, or
  a user count cut short by the page cap. Counts from reads that worked are unchanged. A token whose admin role can't
  read an endpoint now fails the run instead of reading as an empty tenant: with a Read-only Administrator token, expect
  it for admin role assignments. The API token list may answer 403 or list only the token owner's tokens, which the run
  can't tell from a complete list; the README and the `api_token` descriptions name the role these reads need: a custom
  role that can view administrators and API tokens first, and Super Admin second, which gives write access. An
  `E0000015` answer is not a failure: the evidence lists the endpoint under `features_absent`. A 404 is still read as an
  empty list. The page cap goes from 10 pages (5 for the System Log) to 100 for every list, the System Log included; set
  `max_pages` under `platforms.okta.config` to change it (`OKTA_MAX_PAGES` when a fetcher runs on its own). A large
  tenant can still reach the cap on the System Log counts (MFA events over 7 days, failed sign-ins and security events
  over 30 days, user creations and deactivations over 90 days, least privilege's 180-day admin activity), and then the
  run fails rather than undercounting. Passwordless authentication reads active users 200 a page instead of 50, so it
  covers up to 20,000 of them instead of 500, with one factor read per user as before; its timeout goes from the
  runner's 600 seconds to 3,600. A factor read budget stops those reads before the timeout (`factor_read_budget_seconds`
  in the fetcher's config, `OKTA_FACTOR_READ_BUDGET_SECONDS` when run directly; default 3,000 seconds from the start of
  the run). When it runs out, the evidence keeps the users read so far, the counts that needed every user are `null`,
  and a `TimeBudgetExceeded` failure gives users read and users total; the run exits 1 instead of being stopped with no
  evidence file. Paging stops at the first empty page, so a System Log read no longer fetches empty pages up to the cap.
  Reads that keep only a sample read one page of that size and are never a truncation: the 50 active users in
  phishing-resistant MFA and just-in-time authorization, just-in-time authorization's 100 recent access events, and
  automated account management's 50 lifecycle events. Each sample is still the first records Okta lists. Versions:
  phishing-resistant MFA, non-user accounts, just-in-time authorization and least privilege 0.1.0 → 0.2.0; passwordless
  authentication, suspicious activity and automated account management 0.1.1 → 0.2.0. `okta_authenticators` doesn't use
  `okta_iam_core` and is unchanged.
- **Datadog agent hosts 0.2.0 and containers 0.2.0** no longer report a failed request as a complete or empty
  inventory. A failed later page was read as the end of the list: the evidence said `success` with the hosts or
  containers read so far, and exited 0. It is now `partial_failure` (exit 1), keeps the records read, and nulls the
  summary counts. An unreachable API, a 401 or a 403 on the first page was read as "No hosts found" or "No
  containers found" (exit 0, or exit 1 with no code); it is now a failure with its code (`target_unreachable`,
  `auth_failed`, `not_authorized`). A missing key is `bad_config`. A page whose `host_list` or `data` is missing or
  null (for example an error body sent with a 200) is a failed page, not "none found". Every result now carries
  `metadata.partial_failure` and `metadata.api_failures`, like the other Datadog fetchers. Both page through the
  shared `datadog_paging` module, which also retries a 429. A rate-limited request is retried up to 3 times, waiting
  up to 60 seconds each time, so a run can now take a few minutes longer before it fails.
- **`GET /stacks` unwraps `{"stacks": [...]}`.** Paramify now returns stacks inside an object. The client still treated the body as a bare list, so `paramify upload`, `paramify stacks`, and any TUI/CLI path that resolves a stack failed immediately with `string indices must be integers, not 'str'` before any file was sent. A bare list response still works.
- **`gitlab_significant_change_notifications` 0.1.2 and `github_significant_change_notifications` 0.2.1 leave planned dates blank instead of failing the run.** `planAndTimeline.plannedStart` and `planAndTimeline.plannedCompletion` are still parsed when the merge request or pull request has them, and a template placeholder is still omitted. Their absence no longer makes the notification incomplete under SCN-CSO-INF and no longer fails the run. The other SCN-CSO-INF fields still do.
- **Okta authenticators 0.1.1, passwordless authentication 0.1.1, suspicious activity 0.1.1, and automated account management 0.1.1** call the management API paths Okta documents. App sign-in policies come from each application's `accessPolicy` link and `GET /api/v1/policies?type=ACCESS_POLICY`, not `GET /api/v1/apps/{id}/policies`. Authenticator enrollment is `MFA_ENROLL`. ThreatInsight is `GET /api/v1/threats/configuration`. Workflows registered as event hooks are `GET /api/v1/eventHooks?category=FLOW`. Policy simulation sends `appInstance` and `policyContext`. An app with no sign-in policy is no longer a failed run. Phishing-resistant enrollment is read from the policy's `settings.authenticators`, where Okta puts `webauthn` and `security_key`.
- **Azure Monitor alert rules 0.5.2 and Activity Log Alerts 0.6.1** read a list page that omits its `value`
  array, or returns a null or non-array `value`, as a failed read, on the first page or a later one. Processing
  rules then report unknown suppression; the alert rule lists (alert rules only) and the action group list (both
  fetchers) are reported as not read, and the run fails, instead of counting zero. A page with an empty `value`
  array still counts as zero.

## [0.9.0-beta] - 2026-12-04
### Breaking

- **`tenable_vuln_scan` 0.3.0 connects to the FedRAMP platform by default.** The default `api_base_url` is now
  `https://fedcloud.tenable.com`, not `https://cloud.tenable.com`. Migration: for API keys of the commercial
  platform, set `api_base_url: https://cloud.tenable.com`; otherwise Tenable refuses the keys with HTTP 401, and the
  error names `api_base_url`.

### Changed

- **`tenable_vuln_scan` 0.3.0: run selection by day, export polling and TLS settings.** `history_today_only`
  (`TENABLE_HISTORY_TODAY_ONLY`) fails the run when no completed run ended today in `time_zone`
  (`TENABLE_TIME_ZONE`, default the host's zone); by default the newest completed run before now is still exported.
  Rollover runs are left out of the history. `export_poll_seconds` (`TENABLE_EXPORT_POLL_SECONDS`, default 5) sets how
  often the export status is checked, and `export_wait_seconds` now defaults to 900. `ssl_verify`
  (`TENABLE_SSL_VERIFY`) can turn TLS verification off or name a CA bundle. An export with status `failed` or
  `cancelled` fails at once, as `error` did.

- **Qualys fetchers: host, asset group and asset tag limits for every Qualys fetcher.** `host_ids` and
  `asset_group_ids` move from `qualys_vmdr_vulnerability_findings` to the Qualys platform settings, joined by
  `include_tags` and `exclude_tags`, so one value keeps assets out of every fetcher's evidence and reports; a host
  must pass every limit that is set. `qualys_vulnerability_findings` 0.2.0, `qualys_vulnerability_remediation` 0.2.0
  and `qualys_vmdr_vulnerability_findings` 0.2.0 pass them to the detection list, and `qualys_stig_compliance_report`
  0.2.0 to the posture list. `qualys_scan_coverage` 0.2.0 limits the host list and, under an asset group limit,
  measures IP gaps against the groups' IPs; under a host ID or tag limit its IP fields read null.
  `qualys_scan_schedules` 0.2.0 records each schedule's targeted tag names, keeps only the schedules aimed at a
  limiting group or included tag, and drops a schedule whose targeted tags are all excluded; its scan list stays
  whole. The evidence fetchers record the limits they apply under `metadata.collection_scope`, and an invalid ID list
  fails before any request. Qualys refuses an excluded tag without an included one, so `exclude_tags` on its own
  lists the hosts carrying an excluded tag and drops their results; a failed lookup fails the run rather than reading
  every host.

### Added
- **Pattern lists and target fields take `${env:VAR}`, so a manifest can name no resource.** Values that identify
  an environment, such as subscription ids, resource groups and tags, can live in `.env`, and the manifest is safe
  to publish.
  - A pattern list (`type: patterns`, such as `resource_exclusions`), at platform or entry level, can be one
    `${env:VAR}` as its whole value. The variable holds the patterns comma-separated, in the same grammar, and the
    run checks them with the same rules before handing the fetcher the same string as before. Fetcher versions don't
    change. A list that mixes patterns and references is refused, and so is a reference inside a pattern.
  - A string target field can be `${env:VAR}`, read at run time and used exactly as a literal value: in the
    fetcher's environment, the target label and the evidence metadata.
  - A pattern list whose variable is unset, empty or `none` has no patterns, like an empty list, and an entry's own
    still replaces the platform's. `validate` and the run each note which, such as
    `resource_exclusions: no patterns (${env:VAR} is unset)`. A variable that never arrives (a missing CI secret, an
    unset compose variable) runs with no patterns, so each evidence envelope also records the state in the new
    `metadata.config_patterns_unread`, such as `{"resource_exclusions": "unset"}`, with `none` for no patterns on
    purpose. The key is additive and `schema_version` stays 1.0. `paramify env --write` writes a pattern list's
    variable commented out. An unset or empty target variable fails that target. Neither may read a
    secret's variable.
  - `validate`, `doctor`, the `manifest` commands, the manifest list, the update check and the TUI read `.env` as
    `run` does. A value later
    cleared in `.env` stops applying at the next check, even in a TUI session left open. `validate` also notes how
    many patterns each referenced list holds, and which variables target values come from.
  - `paramify validate --structure` checks a manifest without its values, such as one shared without its `.env`:
    it reads no `.env` and no variable, so an unset reference isn't an error, but a malformed or partial reference, a
    mixed list and a secret's or credential-like variable still are. With `--online`, it still reads the API token,
    `.env` included. Without the flag, `validate` is as strict as before.
  - `metadata.config_patterns` gives a pattern read from a reference the source `env`.
  - `paramify manifest exclude` and `unexclude` refuse a referenced list and point to `.env`; the TUI shows one
    read-only, with its variable. `describe` says a pattern list or string target field takes a reference.
  - The values stay out of the manifest, but run logs and evidence metadata still show them.
- **`azure_asset_inventory` and `azure_defender_vulnerability_report`: an Azure inventory and scan-report pair.** Both
  use `id_scheme: azure-resource-id`, so Paramify can link each Defender vulnerability finding to its Inventory item.
  - `azure_asset_inventory` (`kind: inventory`) lists every Resource Graph resource in a subscription, one record each
    under `payload.data`, keyed by the resource ID in lowercase, with `asset_type` (the resource type), name, location,
    resource group, subscription, kind, SKU, provisioning state and tags. It runs the `Resources` query of
    `azure_resource_inventory`. Any failed page, missing ID or repeated ID writes no records and fails the run.
  - `azure_defender_vulnerability_report` (`kind: issue_report`, `VULNERABILITY`) writes every open Defender for Cloud
    vulnerability finding on container images and servers to a CSV, one row per finding on each resource. It runs the
    open-findings query of `azure_defender_vulnerability_findings` with no cap: it reads every page, or writes no
    report and fails the run. Its `Asset ID` column holds the same lowercase resource ID; choose it as "inventory
    mapping" in the vulnerability preset. It declares `pipeline: {type: vulnerability, id_scheme: azure-resource-id,
    asset_id_field: Asset ID}` and still uploads with `paramify issues upload`. Zero findings fail unless
    `allow_empty` is set.
  - Both take `resource_exclusions` and `resource_inclusions` with `rg:`, `location:`, `id:` and `tag:` patterns. Set
    them once under `platforms.azure.config`. The report compares each pattern with the region and tags of the
    resource that a finding is on, so both fetchers leave out the same resources. A failed read of the regions or
    tags writes no report. See `fetchers/azure/defender_vulnerability_report/README.md`.
- **`tenable_vuln_scan_csv` (beta) exports a Tenable VM scan as a flat CSV.** It selects and exports the run the same way
  `tenable_vuln_scan` does, then writes one row per finding instead of the `.nessus` XML: host properties, port and
  plugin, severity, CVSS, every CVE, and the values of compliance checks, with a `finding_id` to use as the intake
  preset's unique key. For an assessment with a CSV intake preset; the columns are in the fetcher's README. Needs
  `defusedxml`, now in the Tenable category's requirements.
- **`aws_inspector_findings_report` 0.1.0: every active Inspector finding as one CSV, linked to Inventory.**
  - Covers EC2 instances (package and network reachability findings), ECR images, Lambda functions and Lambda code
    in one account and region, for a Paramify VULNERABILITY assessment through `paramify issues upload`.
  - The `Resource ARN` column holds the ARN that `aws_config_inventory` writes for the same resource: the instance
    ARN built from Inspector's instance ID, the Lambda function ARN without its version qualifier, and the ECR
    repository ARN for an image finding (the digest and tags stay in their own columns). The fetcher declares it as
    `pipeline.asset_id_field` with `id_scheme: aws-arn`. `Finding ARN` is the row identity.
  - `scan_types` names the scan types to collect. Empty collects each enabled scan type and skips each disabled scan
    type. A scan type in a different status (for example `SUSPENDED`) fails the run with no report. Paramify would
    otherwise close its open issues. A named scan type that is not enabled, or no enabled scan type at all, also fails
    the run with no report.
  - All or nothing: any failed call or page, or an unexpected resource ID, writes no report and exits non-zero.
  - Shares its client, pagination, finding queries and atomic CSV publication with the Inspector ECR fetchers
    (`fetchers/aws/_shared/inspector_common.py`). Their output does not change.
- **CrowdStrike pipeline pair: `crowdstrike_host_inventory` and `crowdstrike_spotlight_vulnerability_report` 0.1.0.**
  - `crowdstrike_host_inventory` (`kind: inventory`) lists every host that runs the Falcon sensor, one record each,
    keyed by the Falcon host ID (`device_id`, lowercase). New ID scheme `crowdstrike-device-id`.
  - `crowdstrike_spotlight_vulnerability_report` (`kind: issue_report`, VULNERABILITY) builds a CSV of every open
    Spotlight finding, one row per vulnerability per host, keyed by the Spotlight vulnerability ID. It pages Spotlight to
    the end of the cursor, or writes no file and exits non-zero. Its `Host ID` column (Spotlight `aid`) equals the
    inventory's `unique_asset_identifier`: choose it as "inventory mapping" in the vulnerability preset. The
    `pipeline:` block names it as `asset_id_field`.
  - Both reuse the category's Falcon client, and the report writes its CSV with the shared `fetchers/_lib/report_csv.py`.
- **`github_secret_scanning_report` 0.1.0: secret scanning alerts as a vulnerability report.** The same shape
  for secret scanning alerts, metadata only: type, validity, first location path, state and dates. The report has
  the open alerts and the alerts resolved without a revocation (`wont_fix`, `false_positive`, `used_in_tests` and
  others). Only a `revoked` alert leaves it. The fetcher asks for alerts with `hide_secret` and copies only named
  fields, so the secret value never reaches the report.
  `github_secret_scanning` now reads its alerts through the same shared function.
- **`github_code_scanning_report` 0.1.0: code scanning alerts as a vulnerability report.** The same shape for
  the open and dismissed code scanning alerts on each default branch, with rule, tool, location and security
  severity columns. It reads the open alerts, then the dismissed alerts, because GitHub filters by one state.
- **`github_dependabot_report` 0.1.0: Dependabot alerts as a vulnerability report.** An issue report that writes
  every open or dismissed Dependabot alert in the organization as one CSV row, with the repository's inventory
  identifier in an `Asset ID` column (`pipeline: vulnerability`, `id_scheme: github-repository-url`), so findings
  link to `github_repository_inventory`. Any failed read writes no report. A dismissed alert is not a fix, so it
  stays a row: the three alert reports put GitHub's state, dismissal reason and dismissal date in the `State`,
  `Dismissed Reason` and `Dismissed At` columns. The row ID does not change, and the intake preset decides whether
  to skip these rows or to map them as risk-accepted. See `fetchers/github/README.md#alert-reports`.
- **`azure_aks_cluster_configuration` 0.8.0 shows the custom CA trust anchors on AKS nodes.** Each cluster lists the
  custom CA certificates AKS installs into its nodes' trust store (`securityProfile.customCATrustCertificates`), each
  by SHA-256 fingerprint with its subject, issuer and expiry. With `approved_trust_anchors`
  (`AZURE_AKS_APPROVED_TRUST_ANCHORS`: SHA-256 fingerprints, or `none` to approve no custom CA at all), the summary
  lists the readable ones not approved and counts the clusters that have one; unset, those fields read null. A
  certificate that cannot be parsed is not judged: `clusters_with_unverified_trust_anchor` counts the clusters that
  have one. It also counts a cluster for which Azure returned no `securityProfile`, whose empty custom CA list can't
  be confirmed; such a cluster reads `custom_ca_trust_read: false`. Only public certificate details are kept.
- **Kubernetes Keycloak bootstrap evidence.** Reads a named Keycloak StatefulSet and its selected Pods
  for bootstrap wiring, rollout, and init completion. Deployments that mirror images at admission can configure the
  exact original template image and approved runtime digest so a registry rewrite does not mask a valid bootstrap.
- **`github_pull_request_checks` 0.3.0 can report the issues each merged pull request closes.** Set
  `include_linked_issues: true` (`GITHUB_PR_INCLUDE_LINKED_ISSUES`) and each pull request lists the issues linked by a
  closing keyword or from the Development sidebar (`linked_issues`, `linked_issue_count`). Each repository and the
  summary count merges that close none, in total and for human-authored pull requests. It needs the Issues
  (repository) read permission, so it is off by default; while off, these fields read null.
- **`kubernetes_workload_images` lists every container image running in the cluster.** For pods outside the excluded
  namespaces, each image source (registry and repository, Docker's defaults filled in) with its tags, the digests nodes
  pulled, and the workloads that run it. With `approved_image_sources` (`KUBERNETES_APPROVED_IMAGE_SOURCES`, glob
  patterns), it counts containers whose source matches none; unset, those fields read null. Needs `list` on pods only.
- **`qualys_host_inventory`: a Qualys VMDR host inventory for a Paramify inventory pipeline.** One record per host that
  the API user sees, keyed by the Qualys host ID (new ID scheme `qualys-host-id`). That ID is the `Host ID` column of
  `qualys_vmdr_vulnerability_findings`, so Paramify can link each finding to its Inventory item. Each record also holds
  the name, IPv4 and IPv6 address, DNS and NetBIOS name, OS, tracking method, Qualys asset ID and last scan dates. A run
  that misses a page or a host writes no records and exits non-zero.
- **`status: beta` in `fetcher.yaml` marks a fetcher that is not proven yet.** The field takes `stable` (the default)
  or `beta`. A beta fetcher gets a BETA label after its name everywhere the TUI names it (catalog, manifest table,
  both detail panes, with a note in the details) and `[beta]` on the first line of `paramify describe`.
  `describe --json` and the catalog carry `status` for every fetcher.
- **A second container image on Chainguard's `wolfi-base`** (`deploy/Dockerfile.wolfi`, pinned by digest). It has the
  same tools and settings as `deploy/Dockerfile`, with far fewer known CVEs. Python is 3.14 from the Wolfi
  `python-3.14` package, and `aws-cli`, `kubectl` and the other tools also come from the Wolfi package repo. Build it
  with `PARAMIFY_DOCKERFILE=Dockerfile.wolfi`. It runs as the non-root user `nonroot` (UID 65532), which can write
  only to `/app/evidence` and `/app/manifests`; on a Linux host, a mounted evidence folder must be writable by UID
  65532. Its scheduler is `supercronic`, which passes the container's environment to each job, so no env snapshot is
  written to `/tmp`. The Dockerfile has two stages. In the first stage, `pip` installs the Python packages. The image
  that runs gets only the installed packages. It does not contain `pip` or the `apk` package manager.
  `deploy/Dockerfile` (Debian, root, Debian cron) stays the default for now; the Wolfi image is planned to replace it.
- **Resource inclusions for Azure fetchers.** Every fetcher that takes `resource_exclusions` also takes
  `resource_inclusions` (`AZURE_RESOURCE_INCLUSIONS`), a pattern list naming the only resources in scope, mainly by
  tag: `tag:<name>=<value glob>`, or `tag:<name>` for any value, next to `rg:`, `location:` and `id:`. Tag names
  compare without case, and so do tag values, though Azure treats values as case-sensitive: `tag:Env=prod` also
  matches `Prod`. A name or value holding a space, comma, `=` or `:` is double-quoted (`tag:"Cost Center"="Shared,
  Prod"`). A resource is in scope when an inclusion matches it and no exclusion does; exclusions win. Only a
  resource's own tags count: a resource group's or parent's tags never pass down, while an object that can't carry
  tags (a key vault key or secret, a storage container) and a record about a resource (a diagnostic setting, an
  assessment, a backup) go with the resource they belong to. A parent left out only by inclusions never takes out a
  child that carries its own tags (a NIC with its network, a flexible VM with its scale set, a container app with its
  environment). A resource group, the subscription, a management group or the tenant root is never taken out by tags.
  With inclusions, a grant, lock, policy assignment or exemption made on a resource group or the subscription stays in
  scope while it holds an in-scope resource, under every kind of inclusion, and one made on a management group or the
  root always stays, since it reaches subscriptions the run can't see. A `tag:` pattern, or an inclusion judging such
  a record, reads each subscription's resources once, in one paged Resource Graph query; if it can't be read, or
  doesn't return the subscription itself, the run fails and writes no evidence. A resource left out is listed under
  `results.excluded` with the reason `not_included` (1000 per kind, the rest counted), and the summary adds
  `resource_inclusion_patterns`, `resource_inclusion_patterns_unmatched`, `not_included_<kind>s` and
  `not_included_<kind>s_not_listed`, plus `scope_unknown_<kind>s` for a record with no id or one outside any
  subscription, which also fails the run. With a `tag:` pattern, a resource Resource Graph doesn't return (deleted, or
  newer than the read) stays in scope and is counted in `scope_not_found_resources`. A kind with resources but none
  included logs a warning. `metadata.config_patterns` records the inclusion patterns with their reasons. Under `rg:`
  inclusions alone, a record made on the subscription always stays, with no read. A `location:` inclusion judges a
  record with no region (a Defender finding) by the region of the resource it is about, and a global resource only as
  `location:global`. With no inclusions set, the evidence is unchanged.

### Changed

- **Azure resource exclusions take `tag:` patterns, and every adopter gains `resource_inclusions`.**
  `resource_exclusions` accepts `tag:<name>=<value glob>` beside `rg:`, `location:` and `id:`, so "everything except
  what's tagged `Scope=Out`" needs no inclusion list. A pattern list keeps a double-quoted run whole. `manifest
  exclude` never edits `resource_inclusions`. Each adopter's `resource_inclusions` description names its own kinds,
  and its instructions list the inclusion summary fields. `azure_defender_sql_vulnerability_report`, an issue report,
  takes both lists too; under inclusions a database follows its managed instance, so tagging the instance is enough,
  and a failed tag read writes no report. In `azure_service_health_advisories`, an event left
  out by inclusions alone reads `every_impacted_resource_not_included` and counts in `not_included_events`. In
  `azure_app_service_backups` and `azure_app_service_deployments`, `boundary_excluded_*` counts only what a pattern
  took out, and `not_included_*` the rest. Versions: `azure_flexible_server_backups` 0.1.0 → 0.2.0;
  `azure_aks_workload_security`, `azure_backup_vault_protection`, `azure_defender_vulnerability_findings`,
  `azure_firewall_configuration`, `azure_resource_locks`, `azure_service_availability`,
  `azure_service_health_advisories` and `azure_zone_redundancy` 0.1.1 → 0.2.0; `azure_bastion_configuration`,
  `azure_defender_sql_vulnerability_report`, `azure_endpoint_availability` and `azure_velero_backups` 0.2.0 → 0.3.0;
  `azure_ai_hub_configuration`, `azure_api_management_configuration`, `azure_app_gateway_backend_tls`,
  `azure_container_registry_configuration`, `azure_cosmosdb_configuration`,
  `azure_databricks_workspace_configuration`, `azure_ddos_protection`, `azure_function_app_configuration`,
  `azure_log_analytics_deletion_rights`, `azure_log_analytics_query_audit`, `azure_log_storage_immutability`,
  `azure_sentinel_automation_rules`, `azure_service_log_records`, `azure_sql_encryption_status`,
  `azure_sql_server_configuration` and `azure_virtual_wan_configuration` 0.2.1 → 0.3.0;
  `azure_ai_services_configuration`, `azure_container_workloads_configuration` and `azure_front_door_waf_policies`
  0.2.2 → 0.3.0; `azure_monitor_fired_alerts` 0.2.3 → 0.3.0; `azure_app_gateway_tls_listeners`, `azure_app_gateway_waf`,
  `azure_data_services_configuration`, `azure_disk_encryption_status`, `azure_managed_identity_configuration`,
  `azure_managed_redis_configuration`, `azure_mysql_configuration`, `azure_network_flow_logs`,
  `azure_postgresql_configuration`, `azure_rbac_custom_roles`, `azure_redis_cache_configuration` and
  `azure_vpn_gateway_configuration` 0.3.0 → 0.4.0; `azure_change_provenance`, `azure_sentinel_incidents` and
  `azure_vm_hardening_status` 0.3.1 → 0.4.0; `azure_app_service_deployments`, `azure_app_service_plans`,
  `azure_residual_resources` and `azure_vnet_egress_routing` 0.3.2 → 0.4.0; `azure_app_service_backups` and
  `azure_private_endpoint_configuration` 0.3.3 → 0.4.0; `azure_alert_rules`, `azure_log_analytics_workspaces` and
  `azure_sql_managed_instance_encryption` 0.4.0 → 0.5.0; `azure_backup_recovery_status`
  and `azure_sentinel_data_sources` 0.4.1 → 0.5.0; `azure_policy_assignments` and
  `azure_private_dns_zone_configuration` 0.4.2 → 0.5.0;
  `azure_defender_assessments` and `azure_rbac_role_assignments` 0.4.3 → 0.5.0; `azure_activity_log_alerts`,
  `azure_key_vault_configuration`, `azure_resource_inventory`, `azure_sentinel_analytics_rules`,
  `azure_sql_managed_instance_backups` and `azure_storage_encryption_status` 0.5.0 → 0.6.0;
  `azure_sql_managed_instance_configuration` 0.5.1 → 0.6.0; `azure_app_service_configuration` 0.5.2 → 0.6.0;
  `azure_resource_diagnostic_settings` 0.6.0 → 0.7.0; `azure_policy_compliance` 0.6.1 → 0.7.0;
  `azure_dns_configuration`, `azure_key_vault_key_rotation` and `azure_network_security_groups` 0.6.2 → 0.7.0;
  `azure_front_door_tls` and `azure_front_door_waf_coverage` 0.6.3 → 0.7.0; `azure_aks_cluster_configuration` 0.7.0 →
  0.8.0; `azure_front_door_origins` 0.8.3 → 0.9.0.

### Fixed

- **Azure Monitor alert rules 0.5.1.** Always attempt the processing-rule read. The artifact still reports provider registration. A refused list leaves suppression unknown instead of treating the list as empty.
- **Sentinel incident completeness** (`azure_sentinel_incidents` 0.4.1) compares ARM and Log Analytics incident IDs
  over the shared retained window, ending one hour before collection for ingestion. Recent ARM incidents still appear
  in the evidence and those awaiting history are counted separately.
- **`azure_dns_resolver_policy` 0.2.0 takes `resource_inclusions` and `tag:` patterns, like every other Azure
  fetcher with `resource_exclusions`.** It merged after the change that added them to the others, so a platform-wide
  `resource_inclusions` did not reach it and `paramify manifest exclude azure …` refused every pattern.
- **Azure Monitor fired alerts (0.2.3)** attempts the read-only alert list, summary and history even when
  `Microsoft.AlertsManagement` reports `NotRegistered`. Some subscriptions can read existing alerts in this state.
  A resource-scoped history that returns 404 is tried at its resource-group scope. History requests still
  throttled after transport retries get one additional pass after a cooldown. Unread histories remain visible,
  and rule collection still respects provider registration.
- **Scoped Azure reads accept an explicit default HTTPS port.** Azure can return continuation URLs with `:443` on
  the same trusted host. Other hosts, different effective ports, redirects and paths outside the target still fail.
- **`azure_policy_assignments` 0.4.2 resolves built-in definitions with `AZURE_TARGET_SUBSCRIPTION_ONLY=true`.** Microsoft's
  built-in policy and initiative definitions are at the tenant root (`/providers/Microsoft.Authorization/...`), outside
  the subscription, so the read boundary refused them. Every assignment of a built-in had the effect `unresolved`, and
  no assignment counted as enforcing, even one with a `deny` policy. The boundary now permits a GET of
  `policyDefinitions` and `policySetDefinitions` (the built-in list, its next pages, and one definition), which are the
  same public catalog in every tenant. Management-group and other subscriptions' custom definitions, other tenant-root
  paths and writes stay refused. Reported by a customer on 0.8.0 (3 built-in assignments, all `unresolved`).
- **Validator `azure_defender_no_deprecated_plan_reliance` passes when no deprecated plan is on.** Its rule read
  `total_plans` as group 2, after `replacement_plan`, which sits in a negative lookahead and takes no part in the
  match. Paramify then numbers the groups differently from JavaScript, the rule read nothing, and every artifact
  with no deprecated plan enabled failed. `total_plans` is now captured first, as group 1, and the rule reads group 1.
  Reproduced on a test workspace: the old form failed, the new form passed, on the same artifact. No other validator
  in the registry has a group rule after a group that can be absent.
- **The `jira_site_inventory` scope table lists `read:issue-status:jira`.** With `JIRA_PROJECTS` set, the fetcher reads
  `GET /rest/api/3/project/{id}/statuses`, which needs that scope. A scoped token without it got `401 scope does not
  match` for each project, and the run was partial. The fetcher does not change.
- **The container images include the Kubernetes API client.** `kubernetes_workload_resilience` and
  `istio_mesh_security` import the `kubernetes` package, but both images install from `pyproject.toml`, which did not
  list it. In either image, both fetchers failed with `bad_config` before reading the cluster. A new `kubernetes` extra
  installs `kubernetes` and `cryptography`, and both Dockerfiles now include it in the default `INSTALL_EXTRAS`
  (`tui,checkov,aws,kubernetes`). The build fails if the extra is selected and the client cannot be imported. The
  client is now pinned to 37.0.3 in both `requirements.txt` and the extra.
- **Four Azure fetchers work with `AZURE_TARGET_SUBSCRIPTION_ONLY=true`.** In that mode the read boundary refused a
  read that each of them needs, so the fetcher failed on every run:
  - `azure_aks_workload_security` 0.1.1: every Kubernetes read was refused ("Read origin is untrusted"), because the
    boundary compared the URL with the token audience, the AKS server application ID, which has no host.
    `AzureRestClient.get_url` now takes `origin`, the server the caller trusts (here the API server in the cluster's
    kubeconfig, read through ARM), and checks the URL against it. Without `origin`, such a read is still refused.
  - `azure_policy_compliance` 0.6.1: the SDK boundary permitted no POST except Resource Graph, and Policy Insights
    serves its reads as POST. It now also permits POST to `policyStates/{latest|default}/queryResults`,
    `policyStates/{latest|default}/summarize` (their next pages included) and `remediations/{name}/listDeployments`,
    under the same subscription check as a GET. `triggerEvaluation` and `cancel` stay refused.
  - `azure_bastion_configuration` 0.2.0: a peered virtual network's subscription is no longer read in this mode. It is
    listed in `results.peered_subscriptions_outside_read_scope`, and a virtual machine reachable only through it reads
    unknown, as it does for a subscription whose hosts the credential cannot list. The run no longer fails.
  - `azure_resource_diagnostic_settings` 0.6.0: a destination workspace in another subscription is not read in this
    mode. Its status is `outside_read_scope`, the new summary count `log_analytics_destinations_outside_read_scope`
    counts it, and a resource that sends only there reads unknown. The run no longer fails.
- **`aws_codebuild_pipeline_config` 0.2.1 and `aws_opensearch_encryption_status` 0.2.1 work with jq 1.8.** Both split
  names into batches with jq's private `_nwise`, which jq 1.8 removed. Under jq 1.8 the batching filter failed to
  compile, no batch ran, and the fetcher reported no CodeBuild projects or OpenSearch domains without an error. The
  batches now come from `range`, which gives the same batches on jq 1.7 and 1.8.

### Added

- **`qualys_vmdr_vulnerability_findings` 0.3.0: `Cloud Provider` and `Cloud Resource ID` columns.** The detection
  list is read with `host_metadata=all`. `Cloud Provider` is the cloud Qualys reports for the host. `Cloud Resource ID`
  is the host's resource ID in that provider's own format, such as an EC2 ARN.
  Only AWS is built so far; Azure and Google Cloud hosts, and hosts known by address only, leave it blank.

- **`collection_succeeded` now covers the 13 Datadog evidence sets.** `EVD-DD-AGENT-HOSTS`, `EVD-DD-APM-SERVICES`,
  `EVD-DD-CONTAINERS`, `EVD-DD-INCIDENT-TIMELINES`, `EVD-DD-INCIDENTS-LIST`, `EVD-DD-INFRA-CHECKS`,
  `EVD-DD-LOG-ARCHIVES`, `EVD-DD-LOG-INDEXES`, `EVD-DD-LOG-PIPELINES`, `EVD-DD-MONITORS`, `EVD-DD-SIEM-CONFIG`,
  `EVD-DD-SIEM-RULES` and `EVD-DD-SIEM-SIGNALS` are listed against the shared completeness validator, so a failed run
  of any Datadog fetcher fails its evidence set. Its regex, statement and rules are unchanged. This replaces the
  collection-health half of an unversioned `fetchers/datadog/validators.csv` export, which duplicated the same
  `exit_code` check into 13 separate validators and has been removed; the posture half of that export is not carried
  over, because 3 of its 13 regexes name summary keys that are absent from the evidence the fetchers actually write.

- **Twenty-eight validators for six evidence sets that had none.** Each validator checks one condition.
  Jira incident post-mortems: `jira_incidents_resolved_have_postmortems` and `jira_incident_findings_rollup_present`.
  Seven validators check report timing, one for each summary count: `jira_incidents_none_reported_late`,
  `jira_incidents_initial_reports_not_late`, `jira_incidents_initial_reports_recorded_by_due`,
  `jira_incidents_no_status_update_overdue`, `jira_incidents_reported_by_final_due`,
  `jira_incidents_last_report_by_final_due` and `jira_incidents_category_targets_met`. Five validators fail when the
  report timing of an incident cannot be measured: `jira_incidents_detected_time_recorded`,
  `jira_incidents_report_time_measurable`, `jira_incidents_report_times_parseable`,
  `jira_incidents_initial_report_due_set` and `jira_incidents_report_deadlines_parseable`. Three validators check
  post-mortem action items: `jira_incident_postmortems_have_action_items`, `jira_incident_action_items_assigned` and
  `jira_incident_action_items_not_overdue`. Jira site inventory: `jira_site_projects_have_leads` and
  `jira_site_open_issues_assigned`. Jira remediation items: `jira_remediation_open_items_assigned`,
  `jira_remediation_open_items_have_due_date` and `jira_remediation_no_open_items_overdue`. An empty selection fails
  the first and the last. Entra sign-in logs: `entra_sign_in_logs_all_successful_sign_ins_mfa` and
  `entra_sign_in_logs_service_principal_sign_ins_read`. Azure zone redundancy:
  `azure_zone_redundancy_capable_resources_all_zone_redundant` and `azure_zone_redundancy_resources_in_zone_regions`.
  GitHub access review: `github_access_review_no_outside_collaborators_with_write` and
  `github_access_review_repository_admins_owners_only`. The posture validators do not check run health.
  `collection_succeeded` and `azure_collection_succeeded` now also cover these six sets, and they fail a run that
  did not read everything.

### Added

- **`azure_attack_simulation_training` 0.1.0: phishing simulations and the training they assign.** Reads Defender
  for Office 365 Attack Simulation Training through Microsoft Graph (`AttackSimulation.Read.All`): every simulation,
  the users of each simulation in the lookback (92 days by default), and the simulation coverage, training coverage
  and repeat offenders reports. The summary shows whether a simulation completed recently, what share of users the
  simulations reached, and whether the training they assigned was completed. Up to 1000 each of the users not
  simulated in the lookback and the users with overdue training are listed by user id only, with no names or emails;
  repeat offenders are only counted. A tenant without Defender for Office 365 Plan 2 or Microsoft 365 E5 reads
  `not_licensed` and the run succeeds.

### Added

- **Four validators on the `azure_devops_work_items` security-work fields.** Each needs at least one security item
  collected and reads null as a failure: `azure_devops_open_security_work_not_stale` (`security_items_open_stale` is
  empty), `azure_devops_open_security_work_within_sla` (`security_items_open_past_sla` is empty),
  `azure_devops_finished_security_work_within_sla` (`security_items_finished_past_sla` is empty) and
  `azure_devops_open_security_work_has_sla` (`security_items_open_without_sla` is 0). They cover items
  selected by type or path as well as by tag; `azure_devops_security_work_owned_not_overdue` reads only the
  `tagged_items_*` fields.

### Changed
- **The installer gives the newest release, not `main`.** `install.sh` clones the
  newest `vX.Y.Z` tag from v0.7.0-beta on. If the repo has no such tag, it clones
  `main` as before. `PARAMIFY_REF=main` or `paramify update --to main` follows `main`.
- **The upload reports batches that wait in line.** Paramify 1.82 approves a batch only after it approves every
  earlier batch on the same channel. When the evidence set has no channel, the line is the evidence set. A batch that
  waits reads `SUBMITTED`, also when its mode is `SUBMISSION`. A rejected batch holds the line too. Before, the
  upload reported such a batch as approved on submission. Now:
  - The plan gives a warning for each open, submitted or rejected batch ahead of the entry's batch. A person or
    another tool can make these batches. More than three batches ahead give one more warning with the count.
  - After the submit, the upload reads the line again. This read also finds batches from earlier entries of the same
    upload. It also finds batches that a person made after the plan. The upload reports
    `SUBMITTED: waiting behind BCH-…`. The new `waiting_behind` field of the entry lists these batches.
  - A pipeline batch that waits is not approved. The TUI's `[WAIT]` line names the batches ahead.
  - The message for a held batch and the fix for a rejected batch say that the batch holds the line.
  Observe reads the open, submitted and rejected batches of the set (three reads). Before, it read the open batches
  on the target only. See [Batches wait in line](docs/uploader_guide.md#batches-wait-in-line).

- **`azure_devops_work_items` 0.8.0: only a forward move out of code review counts, and reviewers that can't be
  judged are listed apart.** A move out of a `code_review_states` state is a review only if it goes **forward**, to a
  later state in the item type's workflow order (the order approval already uses: by state category, then as Azure
  DevOps lists the type's states). A move back is no one's review, whoever makes it. A move between states with no
  known place in that order is read as unknown, never as a review. Each move out of review now records `forward` and
  `by_service_account`, and each judged item records `moved_forward`, `reviewer_unknown` and
  `moved_by_service_account`.
  - `code_review_items_not_reviewed` now lists every judged item that isn't in review now and was never moved forward
    out of review: one that never entered a review state, one only sent back, or one whose only moves out of review
    have an unknown direction. It used to list only items that never entered a review state.
  - `code_review_items_moved_out` counts items moved forward out of review, and
    `code_review_items_reviewed_by_change_author` lists the items a changeset's author moved forward. The author list
    now reads null only when `code_review_history_collected` isn't true.
  - New `code_review_items_reviewer_unknown` lists the items whose reviewer can't be judged: the mover has no login, a
    linked changeset's authors couldn't be read, or a move out of review has an unknown direction. One such item no
    longer makes the author list null for every item. A new validator, `azure_devops_code_review_reviewer_known`,
    needs it to be empty and at least one item moved forward out of review.
  - New `code_review_items_moved_by_service_account` lists the items moved forward out of review by a build service,
    the system or a service principal, as the mover's Azure DevOps subject descriptor marks it. It's evidence only,
    and reads null when a forward mover has no descriptor.
  - The statements of `azure_devops_changes_went_through_code_review` and
    `azure_devops_code_review_not_by_change_author` describe the forward rule; their regexes are unchanged.
  - The instructions keep one short line per summary field, at 16,175 of 20,000 characters, and the longer
    explanations move to a new README for the fetcher.

- **`azure_devops_work_items` 0.7.0: whether changes went through code review by someone other than their
  author.** `code_review_states` names the states that count as code review, such as "Code Review", matched without
  regard to case; whoever moves an item out of one of them is taken as its reviewer. `code_review_types` limits the
  check to the named work item types; empty, every type is judged. Set, each judged item linked to an in-scope
  changeset records, from the state history already read, whether it entered a review state, whether it is in one
  now, and each move out of one: who made it, when, and whether that person made or checked in any changeset the
  item links, on any branch. A not_included changeset keeps its authors in `results.excluded` for this.
  `code_review_items` counts those items, `code_review_items_not_reviewed` lists the ones that never entered a review
  state, `code_review_items_in_review` counts the ones in review now (not a failure), `code_review_items_moved_out`
  counts the ones moved out of review at least once, and `code_review_items_reviewed_by_change_author` lists the ones
  a changeset's author moved out of review.
  `code_review_history_collected` says whether every needed state history and changeset was read. The lists read
  null when a state history or any linked changeset can't be read, or when a login needed to compare people is
  missing.
  Without `code_review_states`, as by default, nothing is judged. No new API call. Two validators read the lists:
  `azure_devops_changes_went_through_code_review` and `azure_devops_code_review_not_by_change_author`, which also
  needs at least one item moved out of review; both fail until `code_review_states` is set. The fetcher now also lists KSI-PIY-RSD. A few summary field descriptions are
  shorter, so the instructions stay under 20,000 characters.

- **`azure_devops_work_items` 0.6.0: change items' owners and dates, and an approval window for emergency changes.**
  `change_items_open`, `change_items_open_unassigned` and `change_items_overdue` do for every change item what the
  `tagged_items_*` fields do for security work. `emergency_approval_days` sets the days after an emergency item's first
  in-scope linked changeset by which its approval must be in effect: `emergency_items_approval_late` lists the items
  approved later, or still unapproved once the days have passed. It reads null when the setting is unset, or when an
  emergency item's linked changes, their dates or its approval time aren't all known. Four validators read these:
  `azure_devops_open_changes_assigned`, `azure_devops_open_changes_not_overdue`,
  `azure_devops_changes_not_approved_by_change_author` (on the existing `change_items_approved_by_change_author`) and
  `azure_devops_emergency_changes_approved_in_window`.

- **`azure_devops_work_items` 0.5.0: security work by area or iteration path and type, with an age-based SLA and
  staleness.** `security_area_paths` and `security_iteration_paths` (full paths from the project name, `\` or `/`,
  spaces allowed, each taking in the paths under it without regard to case) select security work of any type, and the
  query adds `UNDER` each path; a path that selects no item is listed in `security_paths_unmatched`. Each path is first
  read from its project, and one the project doesn't have is left out of the query, so it can't null the project's
  figures.
  `security_types` makes every item of the named types security work whatever its tags; the types are queried in a
  clause of their own, need not be in `work_item_types` and enter no change figure unless it names them too, and a
  type a project doesn't define is listed in `security_types_missing`. Each item now records its
  age, its last state move and the days since, and whether it is security work. `security_sla_days` (value=days pairs
  read from `security_sla_field`, priority by default, or severity) adds the open and finished items past their SLA
  and the open items no pair matches. `security_stale_days` lists open security items with no state change for longer,
  for work not planned in dated sprints, and reads null when a needed state history couldn't be read. The `security_*`
  summary fields cover tagged, typed and path-selected items together; the `tagged_items_*` fields are unchanged.
  The fetcher now also maps to KSI-CMT-RVP.

- **`azure_collection_succeeded` now covers five more Azure evidence sets.** It is listed against
  `EVD-AZURE-FUNCAPP-CONFIG` (`azure_function_app_configuration`), `EVD-AZURE-ZONE-REDUNDANCY`
  (`azure_zone_redundancy`), `EVD-AZURE-DEFENDER-VULNERABILITY-FINDINGS` (`azure_defender_vulnerability_findings`),
  `EVD-AZURE-ENTRA-SIGN-IN-LOGS` (`azure_entra_sign_in_logs`) and `EVD-AZURE-DEVOPS-AUDIT-STREAMS`
  (`azure_devops_audit_streams`), so a failed run of any of these fetchers fails its evidence set. Its regex,
  statement and rules are unchanged.

### Fixed

- **`azure_container_workloads_configuration` 0.2.2: container counts read null when a workload list wasn't read.**
  Before, a refused Container Apps, jobs or container groups list read as empty, so `total_containers` and
  `containers_image_pinned_by_digest` counted only the lists that were read and could still match. Both now read null
  when any of the three lists is unread. The fetcher also maps to KSI-SVC-VRI.

- **The pipeline upload's access-denied message names the app's permissions.** It said the key needs `PIPELINE_INTAKE`, `PIPELINE_PROCESS` and `PIPELINE_CLOSE`; it now says View Pipelines, Queue Pipeline Processing, View Pipeline Jobs, and Retry and Cancel Pipeline Jobs. The issues uploader, Wiz STIG and Defender SQL READMEs match.

### Added

- **`azure_app_gateway_tls_listeners` 0.3.0 checks that the expected listeners exist.** The new optional
  `expected_listeners` target field (`AZURE_APPGW_EXPECTED_LISTENERS`) takes comma-separated `name:<glob>` or
  `host:<glob>` patterns. It is set on each subscription target, because each target is checked against its own
  subscription's gateways only: list on each target the listeners that subscription must hold. The summary adds
  `expected_listeners`, `expected_listeners_missing` and `expected_listeners_missing_patterns`. There is no default:
  unset, the missing count is null. An entry without a `name:` or `host:` prefix is recorded as a failure and also
  leaves the count null, so a typo can't shorten the list. A listener on an excluded gateway does not count.
  - New validator `azure_appgw_expected_listeners_present` (`EVD-AZURE-APPGW-TLS-LISTENERS`,
    `expected_listeners_missing` is 0). **It fails, and so does the TLS listeners set, on every target where
    `expected_listeners` is unset.** It is community-made, so a manifest entry does not track it unless its
    `validators:` list names it; a validator sync without a manifest (`paramify validators sync` with no `-m`, or
    `paramify upload --with-validators`) does create it and attach it to the set. Set `expected_listeners` on every
    target before you track or sync it.
- **`azure_app_gateway_waf` 0.3.0 counts listeners whose WAF is on but not confirmed enforcing.** The new summary
  field `listeners_waf_not_enforcing` counts the web listeners that have a WAF (not `none`, not Disabled) whose
  `waf_enforcing` is not true: Detection mode, a path rule that routes through a Detection policy, or a policy that
  could not be read (401, 403, 404, or outside the target subscription), so its mode is unknown.
  `listeners_waf_detection_only` is unchanged and counts none of the last two.
  - New validator `azure_appgw_waf_no_detection_only` (`EVD-AZURE-APPGW-WAF`): `listeners_waf_not_enforcing` is 0,
    with at least one web listener. For deployments where Prevention mode is expected; like the other WAF
    validators it is community-made and tracked only when a manifest entry lists it.

### Changed

- **`azure_sentinel_analytics_rules` 0.5.0: does a match reach automation?** The fetcher now lists each workspace's
  automation rules and marks every analytics rule `reaches_automation`: true when an active automation rule triggered
  on a new incident (for a rule that creates incidents) or a new alert runs for it with no conditions, or only
  rule-id conditions that include it; null when other conditions make it depend on each alert's data; false
  otherwise. `rules_reaching_automation`, `rules_possibly_reaching_automation`,
  `rules_not_reaching_automation` (enabled rules only) and `all_enabled_rules_reach_automation` summarize it. The
  counts are named outside the `enabled_rules_*` run of keys so validators that read those keys in order still match. A refused automation listing is noted and leaves them null. An automation rule that only closes the incident
  doesn't count, an alert trigger counts only for Scheduled, NRT and Microsoft security rules, and rule-id conditions
  match the full rule id, workspace and subscription included (a bare name is only possible). Fusion, Microsoft
  security, ML behavior analytics and threat intelligence rules count as creating incidents. Each rule lists the
  matched automation rules' action types in `automation_rule_actions`, a flat list of strings such as
  `"SOC: RunPlaybook"`. The verdict is null when a failed read could have hidden rules.

### Changed

- **`azure_endpoint_availability` 0.2.0: expected endpoints and a complete window.** A new `expected_endpoints` setting
  lists the URLs that must be tested; expected endpoints that no enabled, in-scope test requests are reported, and
  `expected_endpoints_fully_measured` counts those with a result in every hour. `availability_hours_missing` shows
  missing samples apart from the averages, and `measurement_window_complete` says whether every expected endpoint
  (or every enabled test) was measured for the whole lookback. Unset, the expected-endpoint counts stay null. An entry
  can add the response a test must expect, as `URL@status` (such as `@401` for an endpoint that requires
  credentials); `expected_responses_unchecked` counts expected responses that no test requesting that URL checks for,
  and a test with `IgnoreHttpStatusCode` set does not check one. URLs match after the scheme and host are lowercased
  and the default port (`:443`, `:80`) and a trailing slash are removed. Any invalid entry, or a value of only commas,
  fails the run as bad_config and makes the whole setting unusable, so the expected-endpoint counts and
  `measurement_window_complete` are null instead of judged on the entries that remain. The results list each expected
  endpoint with the tests that request it, whether it was fully measured and whether its expected response is checked.

### Changed

- **`azure_velero_backups` 0.2.0: schedule checks per storage location.** Freshness, missed runs, the RPO and expected
  schedules are judged per account/container/prefix, so one location's backups no longer hide another's missed run.
  `expected_schedules` entries can be bound to one location (`schedule:hours@account/container[/prefix]`); an unbound
  entry is checked in every location found, and when no location is found at all it is still checked once, as
  `schedule@none-found` with no backups, so the expectation counts as missing rather than disappearing. An expected
  schedule whose storage could not be read, or whose location discovery did not finish, stays listed in
  `results.schedules` with its backups, missed runs and RPO verdict null (unknown), never 0. Each schedule has one
  interval per location: an identical repeated entry is checked once, and overlapping entries (same schedule, same
  location or either unbound) with different intervals fail the run as `bad_config` in either order; bound entries
  for different locations may use different intervals. Schedule name lists now give `schedule@location`.

### Changed

- **`aws_config_conformance_packs` 0.6.0 runs on boto3.** One Python process with one Config client replaces a shell
  script that started the AWS CLI and `jq` for every API page. Resource evaluations are still requested one rule at a
  time, but eight rules are read at once, so a pack with a hundred or more rules no longer spends most of its time
  starting processes. The output, its file name, the IAM actions and the failure codes are unchanged, except that an
  unknown `fedramp_pack` now reports `bad_config`. It needs the `aws` extra (boto3), which the Docker image already
  installs.
- **`aws_config_conformance_packs` reads `FEDRAMP_PACK` from `.env`.** The shell script read it before loading `.env`,
  so a value there was ignored; it now selects the pack. A value already set in the environment still wins.

### Added

- **`run.concurrent_categories` runs the entries of up to that many categories at once.** Categories start in the order they first appear in the manifest. Entries of one category still
  run one after another, in manifest order, and comparators run last. Output lines, events, envelopes and
  `_run_metadata.json` keep manifest order, and a file name two entries share still fails the later entry, so the run
  reads as a serial one. Default `1`; `paramify validate` notes the setting when the manifest has only one
  category.

### Added

- **`azure_dns_resolver_policy` fetcher.** Reads each Azure DNS security policy (DNS resolver policy) with its
  security rules, linked virtual networks and diagnostic settings, and every virtual network in the subscription.
  Counts enabled rules by action, policies with an enabled Block rule, policies blocking Azure's threat-intelligence
  list (AzureDnsThreatIntel, visible only through the 2025-10-01-preview API; the fetcher falls back to 2025-05-01
  and leaves those fields null where a cloud doesn't serve the preview), virtual networks no blocking policy covers,
  and policies whose query logs go nowhere. Enabled Allow and Alert rules of higher priority that may let any of a
  Block rule's domains through are named in `possibly_overridden_by`; the Block rule's `takes_effect` and the coverage
  it feeds read null only when they might let all of its domains through (one matches the root `.`, one's domains
  can't be seen, or together they cover every known blocked domain). An Allow rule on named internal domains above a
  threat-intelligence Block leaves it in effect. Only virtual network links that finished provisioning count, and with
  the policy list unread, each network's coverage is null. Domain lists are counted, not copied. Takes
  `resource_exclusions`. Mapped to KSI-CNA-RNT and KSI-MLA-LET.

## [0.8.0-beta] - 2026-11-30
### Changed

- **`azure_defender_sql_vulnerability_report` 0.2.0: baselined and exempted findings are rows, and every database
  must be scanned.** Baselined (`Healthy`, `PassPerBaseline`) and exempted (`NotApplicable`, `Exempt`) results are now
  rows beside the open ones, with new `Status` and `Status Cause` columns that carry Defender's values unchanged, so
  the intake preset decides whether they are skipped like fixed findings or mapped as risk-accepted. A database with
  vulnerability assessment results but none Healthy or Unhealthy fails the run, as an instance with none already did.
  The collection code is now shared with `azure_defender_assessments` through `_shared/defender.py` instead of loading
  that fetcher's script.

- **`azure_defender_assessments` 0.4.3: collection code moved to `_shared/defender.py`.** The recommendation list,
  catalogue and severity reads and the record projection now live in a shared module that
  `azure_defender_sql_vulnerability_report` also imports. The evidence it writes is unchanged.

- **`jira_change_requests` 0.3.0: who approved, emergency approval exemption, and linked notification tickets.**
  `approved_by` names the approver, for a status-based approval whoever made the approving move.
  `emergency_approval_exempt` records the approval findings of emergency changes under `exempted`, not `findings`.
  `notification_issue_types` reads the notification tickets linked to each change (sent, sent time, and with the
  `notification_due` and `notification_sent` field roles due, overdue and sent late) and replaces the
  comments-and-watchers check; `notification_required_change_types` flags a deployed change of those types with none
  linked. A linked ticket that could not be read is unknown and makes the run partial, never a missing notification.

- **`jira_change_requests` 0.2.0: deployment by status, and emergency changes summarized on their own.**
  `deployed_statuses` names the statuses that mean deployed for workflows that deploy before closing: deployment is
  then the first move into one of them, a ticket closed without entering them is counted in
  `changes_closed_without_deployment`, and a name that is no status on the site fails the run as partial. The optional
  `emergency` field role with `emergency_values` flags emergency changes and adds `summary.emergency`. `changes_open`
  no longer counts a done ticket.

- **`jira_site_inventory` 0.3.0: service desks outside the collection are shown as left out or out of scope, not
  absent.** A `JIRA_PROJECTS` selection with no service desk in it no longer reports the site as having no Jira
  Service Management: service desks outside the selection are counted in `service_management.service_desks_left_out`.
  `service_management.basis` says how availability was decided. `out_of_scope_service_desks` names service desks that
  exist and are deliberately not collected; they are listed under `declared_out_of_scope` as stated in configuration,
  each with whether the account can see it, and when one is not visible `available` is null, not false.

- **`jira_remediation_items` 0.2.0: configurable due-date field and risk-accepted tickets counted apart.**
  `due_date_field` names the field that holds the due date for projects that do not use the built-in Due date;
  when it cannot be resolved the run is partial and the due-date counts are null. `risk_accepted_statuses` and
  `risk_accepted_resolutions` flag tickets closed by accepting the risk and add `risk_accepted`,
  `closed_risk_accepted` and `closed_excluding_risk_accepted` to the summary. A date-only due date now counts as
  passed once its day is over in the collector's timezone, not in UTC.

### Added

- **`azure_defender_sql_vulnerability_report` 0.1.0: Defender for SQL vulnerability findings as an issue report.**
  Writes every open SQL vulnerability assessment rule on each SQL managed instance database (`master` included) as one
  CSV row for a Paramify VULNERABILITY assessment, keyed by the lowercased database id and the recommendation's key.
  It reads the same recommendations, catalogue and severities as `azure_defender_assessments`, through that fetcher's
  own code, and keeps only `BuiltIn` recommendations on databases. It writes no file when any read fails, Defender
  for Cloud is not registered, no instance is in scope, an in-scope instance has no Healthy or Unhealthy vulnerability
  assessment result, or an open recommendation has no type. Baselined and exempted findings leave the CSV like fixed
  ones; the log counts them. A warning names any in-scope instance whose Defender for SQL or vulnerability
  assessment configuration recommendation is Unhealthy. The README holds the columns and the intake preset mapping.

- **`keycloak_service_accounts` fetcher.** Lists every Keycloak client with a service account, GET only with
  view-clients and view-users: its authenticator (shared secret or signed key and certificate), the secret's age,
  expiry and any rotated secret still valid, its owner from a configurable client attribute, other sign-in flows it
  allows, and its effective realm and admin roles. Counts secrets older than `max_secret_age_days` and service
  accounts without an owner only when those settings are set. An authenticator the fetcher doesn't recognize is never
  assumed to have no secret: it is counted in `service_accounts_unrecognized_authenticator` and leaves the over-age
  count null. Secrets and keys are never copied.
- **`keycloak_users_and_roles` fetcher.** Lists every user in a Keycloak realm, GET only with view-users, view-clients
  and view-events: enabled state, required actions, LDAP federation and linked identity providers, OTP and WebAuthn
  authenticators, groups, and effective realm and admin roles through groups and composites. Counts privileged users
  (realm-management admin roles, `manage-organizations` included, plus any realm roles set in `privileged_roles`), users
  who can sign in with a Keycloak-checked credential (local, or brokered but still holding a local password) without a
  second factor, and enabled accounts with no stored sign-in in `inactive_days` (default 90). Inactivity is judged only
  when sign-ins are kept that long and a stored event predates the window, and stays null for an account with no
  creation time. Service accounts are left out by their client link, not their username. The realm is named in the
  summary, and the master realm is refused as `bad_config`. Email addresses, names, attributes and credential data are
  never copied.
- **`keycloak_admin_events` fetcher.** Reads the sign-in and admin events Keycloak has stored over a window (default 7
  days), GET only with view-events: successful, failed and blocked sign-ins counted apart, brute-force lockouts, users
  created and disabled, password resets, role grants and other privileged changes, and how recently events arrived,
  leaving out the fetcher's own token requests. Usernames, IP addresses and changed objects are never copied. More
  than 20,000 events in a window leaves counts null rather than undercounted. The window ends when the run starts, and
  an event read twice while paging counts once. `newest_login_event` counts only `LOGIN` and `LOGIN_ERROR`.
  `users_disabled` is null when admin event details are off or a user update has no changed object. Client scope
  assignments count as privileged changes.
- **`keycloak` category and `keycloak_realm_security` fetcher.** Reads a Keycloak realm through the Admin REST API with a
  read-only service-account client: session and token lifetimes, brute-force lockout, password policy, the browser
  and reset-credentials flows with each step's effective requirement (so a phishing-resistant authenticator counts
  only when every sign-in must pass it), required actions such as terms and conditions, identity providers, user
  federation, and login and admin event logging. Client secrets and bind credentials are never written to the
  evidence, and an unreadable section leaves its fields null rather than empty. The local sign-in check leaves out
  session reuse, the identity provider redirector and the Organization step that Keycloak 26 adds to new realms. A
  refused call names the client that holds the missing role, `master-realm` when the realm read is `master`.
- **`kubernetes_workload_resilience` fetcher and `kubernetes` category.** Reads any cluster's Kubernetes API (GET and
  LIST only) through a kubeconfig, including AKS with kubelogin, or the in-cluster service account. For each Deployment
  and StatefulSet: replicas with any autoscaler minimum, PodDisruptionBudget coverage and budgets that block node drains,
  zone spread as configured and where ready pods actually run (the scheduler spreads by default, so placement decides),
  and readiness and liveness probes. A workload's pods are the ones it owns, found through its ReplicaSets, not every
  pod with matching labels. Each budget is judged once, over every pod it selects, with Kubernetes' rounding. When a
  pod's zone or owner, or a budget's pod count, can't be found, the workload is listed as unknown and the matching list
  is null, not empty. An API server that can't be reached is recorded as `target_unreachable`, and each call times
  out. System namespaces are left out by default. The README has the least-privilege RBAC.
- **`alertmanager_alert_delivery` fetcher and `alertmanager` category.** Reads Prometheus Alertmanager's v2 API and
  metrics endpoint, GET only: the route tree and receivers (names and integration types only, never receiver
  settings), active, silenced and inhibited alerts, silences, and the notifications started and the notifications that
  failed after all their retries. Counts are per receiver when Alertmanager runs with receiver-name-in-metrics,
  otherwise per integration type. Routes written with the older `match` and `match_re` keys show those as matchers.
  Reports receivers and routes that deliver nowhere. The counts do not show that an integration accepted a
  notification, or that a person received it. `counters_since` is when the counts started: the process start, or with
  receiver names the last successful configuration reload, which also resets them. An unread endpoint, or a response
  that is not the shape Alertmanager documents, is a failed read: its fields are null, not 0, and the run exits 1. This
  includes a `/metrics` page without `alertmanager_build_info`, a missing notification counter, a counter value that
  is not a number, and a status without its configuration.
- **`istio_mesh_security` fetcher and `istio` category.** Reads an Istio mesh (1.22 or later) through the Kubernetes
  API (GET and LIST only), with a kubeconfig (including AKS with kubelogin) or the in-cluster service account: mesh-wide
  mTLS mode and weaker namespace, workload or port overrides; allow-nothing default-deny policies and allow-all rules;
  plaintext and sub-TLS 1.2 gateway servers; DestinationRules turning TLS off; the outbound traffic policy; the root
  certificate's expiry and istiod's workload certificate lifetime. A refused call names the permission it needs; the
  README has the least-privilege RBAC.
  - Judgments follow Istio's own rules. No mesh-wide policy means PERMISSIVE. When there are several, the oldest one
    is in effect. A dry-run AuthorizationPolicy enforces nothing. A gateway server on any protocol but HTTPS or TLS is
    plaintext unless it redirects to HTTPS. A DestinationRule subset can turn TLS off.
  - Ambient namespaces count as in the mesh, as do sidecar-injected ones.
  - Settings: `control_plane_namespace` (istiod, its ConfigMaps), `mesh_configmap` (`istio-<revision>` for a revisioned
    install) and `root_namespace` (taken from the mesh config; the setting is a fallback).
  - With more than one istiod revision, the longest workload certificate lifetime is reported.
  - A ConfigMap that can't be parsed, or a call that times out, is a recorded failure that leaves only its own fields
    null.

- **Literal pattern lists.** A `type: patterns` field can declare `globs: false`; `validate`, the run and the TUI then
  refuse a pattern holding `*` or `?`, and `describe` says the field takes patterns without wildcards.

- **`azure_devops_work_items` 0.4.0: TFVC changeset inclusions.** A new `changeset_inclusions` pattern list
  (`AZURE_DEVOPS_CHANGESET_INCLUSIONS`, `path:<TFVC server path>` patterns with a reason each, edited like the Front
  Door and DNS lists) names the TFVC paths whose linked changesets are in scope. A pattern takes in its path and
  everything under it, without regard to case. Paths are literal: `validate` and the run refuse `*` and `?`, since the
  read check couldn't prove every path a wildcard covers. Set, each run first reads every included path's latest
  changeset and fails, writing no evidence, if one is missing, empty or can't be read. A linked changeset is then in
  scope only if a file it changed (or renamed from) is under an included path, read from the changeset read the
  fetcher already makes and paged to the end of its change list when that read didn't list every file; one whose
  changed files can't all be read stays in scope. Others are left out under `results.excluded`, as `not_included`,
  or as `not_readable` when the identity can't read them (TF14098, 401 or 403), which no longer fails the run. After a
  refused changeset, every included path is read again at the end of the changeset reads, and one that no longer reads
  fails the run without evidence, so access lost mid-run can't pass as changesets outside the paths. Each entry names
  the work items that link it. `changed_before_approval`, `approved_by_change_author` and `first_linked_change` use
  in-scope changesets only; an item whose changesets were all left out has none to check, as an item linked to
  nothing, and doesn't hold the summary's change-order lists unknown. Those lists can't cover a refused changeset, so
  an item that links one reads `unreadable_linked_changesets: true` and is listed in
  `change_items_with_unreadable_changesets`. New: `results.changeset_inclusion_checks`,
  `results.changeset_inclusion_recheck`, `results.excluded`, `unreadable_linked_changesets` on each work item, and in
  the summary `changeset_inclusion_patterns`, `in_scope_changesets` (null when a linked changeset couldn't be read),
  `not_included_changesets`, `not_readable_changesets`, `changeset_inclusions_rechecked` and
  `change_items_with_unreadable_changesets`. Unset, a refused changeset still fails the run and the evidence only gains
  these keys.

### Changed

- **`jira_incident_postmortems` 0.2.0: report deadlines from due-date fields, a post-mortem field, linked action
  items.** New optional roles in `JIRA_INCIDENT_FIELDS`, all off unless named. With `initial_report_due`, the initial
  report is judged against that due time instead of `report_minutes` after detection, and only the `reported_at`
  field's own value counts as the report, never the ticket's created time. `next_update_due` and `final_report_due`
  (with `last_report_sent`) add `update_overdue`, `no_report_by_final_due` and `last_report_after_final_due`.
  `reportable` with `JIRA_INCIDENT_REPORTABLE_VALUES` limits every reporting check to incidents that must be reported.
  `postmortem` names a text field on the incident that holds the post-mortem; only whether it is filled in is
  recorded. `JIRA_ACTION_ITEM_ISSUE_TYPES` counts issues linked straight to an incident as action items. `phase` may
  name the built-in Status field. Settings that contradict each other are refused as `bad_config`, and a configured
  field that cannot be resolved runs none of its checks. A site that sets none of these gets the same findings as
  before; each action item gains a `source` and each incident the new fields.

- **`azure_entra_sign_in_logs` 0.4.0: 50053 sign-in rejections.** `sign_ins_rejected_50053` counts interactive
  sign-ins Entra rejected with ResultType 50053, and `users_rejected_50053` counts the users they belong to. Entra logs
  both smart lockout and sign-ins from a malicious IP address under that code, so the counts are evidence, not a
  pass or fail on smart lockout. With the sign-in logs unread, both are null.

- **`azure_activity_log_alerts` 0.4.0: alerts on attempts to alter protected log storage.** A new fixed map,
  `log_storage_protection_coverage`, shows whether an alert that reaches a person fires on deleting or changing a
  container's immutability policy, clearing a legal hold, or deleting a blob container or storage account. An alert
  with no outcome filter fires on the attempt, so one Azure denies is seen too; one filtered on status, subStatus or
  level counts only as possible, as does any match while the action groups or processing rules are unread. With the
  alert list unread, the map and its counts are null, not uncovered. An alert scoped below the storage account gets
  no credit for deleting the account. It is kept apart from the 12 CIS operations, so their totals do not move.
  `all_log_storage_protection_operations_covered` gives one verdict.

- **`azure_resource_inventory` 0.5.0: reconciled against an expected population.** Two new settings work together.
  `required_resources` takes exact ARM ids (`id:` only, compared without case, no globs): each must itself be in the
  in-scope inventory, and no child, sibling or pattern match stands in for it; a resource group id is checked against
  the subscription's resource groups. `allowed_resources` takes `rg:`, `location:` and `id:` globs for families whose
  ids change, such as backup snapshots; a family may be empty. Resource groups are reconciled in both directions
  under the same `resource_exclusions` as resources: an excluded required group is missing, and an in-scope group
  that is neither required nor allowed, even an empty one, is unexpected. Missing required ids are counted and listed
  (`required_resources_missing`), resources and resource groups neither required nor allowed are counted by type
  (`unexpected_resources`), each records what expects it, and `inventory_matches_expected` gives one verdict.
  Unset, the fields stay null.

### Fixed

- **`jira_incident_postmortems` 0.2.1: `report_minutes` no longer has a default in `fetcher.yaml`.** A run exports
  every declared default, so the 60-minute default counted as "set" and every manifest that turned `detected_at` off,
  or named an `initial_report_due` field, was refused as `bad_config`. The window is still 60 minutes when the setting
  is absent.

- **Front Door counts and verdicts read null when a list they're built from wasn't read.** Before, a refused list
  inside one profile (endpoints, routes, custom domains, rule sets, secrets, security policies, diagnostic settings,
  origin groups, origins, metrics), or the profile list itself, read as empty: counts came out short or 0, verdicts
  were judged against nothing, and `scope_exclusion_patterns_unmatched` could name a pattern never compared with a
  profile's routes. Now every summary field reads null when any in-scope profile has an unread list it's built from;
  each fetcher's `fetcher.yaml` names those lists field by field.
  - In-scope counts follow the same rule, and each `excluded_*` count and `scope_exclusion_patterns_unmatched` read
    null with them. `in_scope_routes` needs the endpoint, route and custom domain lists, since a route leaves scope
    when every host it serves is excluded.
  - Records: each profile's own counts (`route_count`, `endpoint_count`, `custom_domain_count`, `secret_count`,
    `rule_set_count`, `origin_group_count`, `origin_count`) are null when their list wasn't read. A route that
    accepts HTTP and carries a rule set has a null `https_only` while the profile's rule sets weren't all read.
  - `azure_front_door_tls` 0.6.3: a custom domain's `routed` and `served` are null while its profile's routes
    weren't read, and its certificate status and expiry are null when it names a secret and the secret list wasn't
    read.
  - `azure_front_door_waf_coverage` 0.6.3:
    - A host-route whose profile's security policies weren't read has `effective_scope: unknown` and `protected`
      null.
    - A WAF policy that can't be found while the WAF policy list wasn't read is unknown, not `waf_unresolved`, and
      a policy whose blocking is unknown leaves `waf_blocking` and `protected` null. Such host-routes count in
      `unknown_host_routes`.
    - A profile's `waf_log_exported`, `access_log_exported`, `captured_log_categories` and `waf_log_destinations`
      are null when either log list wasn't read, and `waf_in_use` is null rather than false while its routes
      weren't read.
    - `endpoints_without_routes` and `unrouted_custom_domains` no longer list anything from a profile whose routes
      weren't read.
  - `azure_front_door_origins` 0.8.3:
    - An origin group's origin fields and connection verdict are null when its origin list wasn't read, and
      `serving`, `protocols_to_origin` and `connection_protected` are null when a route or rule set reaching it
      wasn't read. An excluded group lists `origins: null` then.
    - `in_scope_apps` and `excluded_apps` are null when the origin group scope is unknown, or when any profile's
      origin group or origin list wasn't read, excluded profiles included.
    - A group's `enabled_regions` and `active_regions` are null when its origin list wasn't read.
    - Health records read health and traffic null, for the group and each origin, region and hour, when that
      profile's metrics weren't read; `traffic_shift_count` and `traffic_shifts` too when its request metrics weren't.
    - The production app counts are also null when an excluded profile's endpoint, route or rule set list wasn't
      read, since its groups can put an app behind Front Door.
  - `azure_front_door_waf_policies` 0.2.2: when the managed rule set definitions weren't read, a default rule set's
    `rule_definition_found` is null instead of false, so the policy is no longer reported as
    `rule_definition_not_found`. Its `blocking` is null unless another reason already makes it false. The blocking,
    rule group and newest-version counts read null, and every count reads null when the policy list wasn't read.

- **`azure_network_security_groups` 0.6.2: every count and verdict from an unread list reads null, not 0.** When the
  network security group list isn't read, the group and rule counts (`total_network_security_groups`,
  `total_security_rules`, the open-to-Internet and outbound counts) and the east-west verdicts read null. When the
  virtual network list isn't read, the subnet counts, the east-west verdicts and the NIC coverage counts that need a
  subnet's group (`nics_protected_by_subnet_nsg_only`, `nics_without_any_nsg`, `nic_nsg_coverage_percentage`) read
  null; each NIC's `subnet_nsg_ids`, `unresolved_subnet_ids` and `nsg_protection_source` are null, and
  `protected_by_nsg` is true for a NIC with its own group and null otherwise. When the network interface list isn't
  read, the NIC counts read null. Each subnet's east-west fields are null while the group list is unread. Before, these
  read 0 or were judged against an empty list.

- **In-scope counts read null, not 0, when their list couldn't be read.** A failed sign-in or list call left
  `in_scope_*` at 0, as if the subscription had none. Each now reads null when the list it counts wasn't read, and 0
  only when it was read and is empty; the matching `excluded_*` count is null with it.
  `azure_network_security_groups` 0.6.1 (`in_scope_network_security_groups`, `in_scope_virtual_networks`,
  `in_scope_network_interfaces`, each by its own list), `azure_resource_inventory` 0.4.2 and
  `azure_resource_diagnostic_settings` 0.4.2 (`in_scope_resources`), `azure_private_dns_zone_configuration` 0.4.2
  (`in_scope_private_dns_zones`), `azure_private_endpoint_configuration` 0.3.3 (`in_scope_private_endpoints`),
  `azure_defender_assessments` 0.4.2 (`in_scope_assessments`, also null when the list stopped partway; still 0 when
  Defender for Cloud isn't registered) and `azure_residual_resources` 0.3.2 (`in_scope_orphaned_resources` when any
  list orphans are found from wasn't read, `in_scope_role_assignments` by its own list).

- **`azure_policy_compliance` 0.6.0: unread reads give null counts, and an
  unread remediation task can no longer read as complete.**
  - `deployments_complete` could read true on a run that missed a task's
    deployment list: a later task's read replaced the record of unread tasks.
    A task whose deployments could not be listed now keeps it false.
  - A remediation task at a scope the fetcher doesn't recognise now fails the
    run, where before it was skipped with only a log line.
  - When the compliance summary could not be read, `non_compliant_resources`,
    `non_compliant_policies`, `compliant_resources`, `resources_evaluated`,
    `resource_compliance_percentage`, `assignments_evaluated`,
    `non_compliant_assignments` and `compliant_assignments` read null, not 0.
    When the remediation task list could not be read, `remediation_tasks`,
    `remediation_tasks_by_provisioning_state` and the two deployment totals
    read null, not 0. `listed_non_compliant_states` and
    `listed_distinct_non_compliant_resources` read null when the non-compliant
    states query failed. With the provider not registered they still read 0.
  - With a `resource_exclusions` pattern set and the summary unread,
    `non_compliant_assignments` and `compliant_assignments` read null, not 0.
  - When the task list or any task's deployment list was not read,
    `remediation_deployments_listed`, `remediation_deployments_by_status` and
    the `remediated_resources_*` counts (and
    `succeeded_remediations_now_non_compliant`) read null, not counts over the
    partial list.
  - `resources_by_compliance_state` and `policies_by_compliance_state` read null,
    not `{}`, when the compliance summary could not be read.
    `non_compliant_states_truncated` reads null when the non-compliant states
    query failed, and `remediation_deployments_truncated` reads null when the
    task list or a task's deployment list was not read, not false.

- **Four Azure monitoring fetchers give null counts, not 0 or false, when a
  list could not be read.** The run still exits 1 as `partial_failure`.
  - `azure_activity_log_alerts` 0.5.0: when the alert rule list is not read,
    every alert count, both coverage maps and every coverage verdict
    (`all_monitored_operations_covered`, `service_health_alert_configured`,
    `all_change_operations_covered`) are null. Before they read 0 and false.
    The two operation totals stay 12 and 4. When the processing rule list is
    not read, `suppressed` and `reaches_human` are null per alert, and
    `alerts_suppressed`, `alerts_possibly_suppressed`, `alerts_reaching_human`,
    the change coverage fields and `monitored_operation_coverage_reaching_human`
    are null. Before they read as if no rule suppressed anything. An enabled
    alert with no deliverable action group of its own is unknown too, since a
    processing rule may add one: `routes_to_enabled_receiver` and
    `routes_to_person` read null, not false, so `reaches_human` is null and the
    alert counts in `alerts_routing_unknown` and `alerts_reaching_human_unknown`.
    `processing_rule_matches` and `suppressed_by_processing_rules` are null, not
    `[]`.
  - `azure_diagnostic_settings` 0.2.0: when the settings are not read,
    `activity_log_exported`, the counts, the coverage map and the required
    category verdicts are null. Before, `activity_log_exported` read false.
  - `azure_resource_diagnostic_settings` 0.5.0: when Resource Graph is not
    read, the resource, coverage and ingestion counts and verdicts and the
    destination counts are null. Before they read 0.
  - `azure_log_analytics_workspaces` 0.4.0: when the workspace list is not
    read, every count is null. A workspace whose tables or data exports are
    not read makes `total_tables`, `min_table_total_retention_in_days` and the
    data export counts null. `sentinel_onboarded_workspaces` is null while any workspace's
    solutions are unread, and `sentinel_onboarded` is null while any are unread
    and none is known to have Sentinel; before, it read false.

- **`azure_alert_rules` 0.4.0: suppression fields are null when the alert
  processing rule list could not be read.** The run still exits 1 as
  `partial_failure`. Before, the refused list read as empty, so every rule showed
  `suppressed: false` and counted as reaching a person. Now each enabled rule's
  `suppressed` and `reaches_human` are null, and `enabled_rules_suppressed`,
  `enabled_rules_possibly_suppressed`, `enabled_rules_reaching_human`,
  `enabled_rules_reaching_human_unknown`, `enabled_rules_not_reaching_human`,
  `reaching_human_percentage`, `all_enabled_rules_reach_human`,
  `suppressing_processing_rules_active` and `processing_rules` are null. A
  list that was read and is empty still gives 0 and false. An enabled rule
  with no deliverable action group of its own is unknown too, since a
  processing rule may add one:
  `routes_to_enabled_receiver` and `routes_to_person` read null, not false, so
  `reaches_human` is null and the rule counts in
  `enabled_rules_routing_unknown`. `processing_rule_matches` and
  `suppressed_by_processing_rules` are null, not `[]`, and
  `enabled_rules_without_action_groups` is null.

## [0.7.0-beta] - 2026-11-24
### Breaking

- **`kind: inventory` requires a `pipeline:` block.** A `fetcher.yaml` with
  `kind: inventory` and no `pipeline: {type: inventory, id_scheme: …}` fails the
  schema, and a schema failure drops the fetcher from discovery. Migration: add
  `pipeline: {type: inventory, id_scheme: <scheme>}` (the scheme list is in the
  [pipeline fetchers guide](docs/pipeline_fetchers_guide.md)).

- **Inventory records must carry `asset_type`.** Advanced config derives each
  Inventory item's parent component from it, so a `kind: inventory` record
  without a non-empty string `asset_type` now breaks the inventory contract
  and the run is not sent. `metadata.inventory.by_asset_type` counts the
  records per type (largest first). Migration: set a non-empty `asset_type`
  (such as `endpoint`) on every record; `_template_inventory` already writes it.

- **Datadog evidence: some fields are removed, renamed, or now mean something
  else.** Re-check any validator or query that reads these fields:
  - `datadog_siem_signals` 0.2.0: `status` is now the signal's triage state
    (`open`, `under_review` or `archived`), and `summary.status_counts` counts
    those states. Before, `status` held the signal's `status` attribute, which
    is its severity. `severity` now has that value; before, it was always
    null.
  - `datadog_siem_configuration` 0.2.0: each suppression rule has Datadog's
    own field names. `isEnabled` is now `enabled`, `startDate` is now
    `start_date` and `expirationDate` is now `expiration_date`. `rule_id` is
    removed; `rule_query` gives the rules that a suppression applies to.
    `data.notification_integrations` and
    `summary.notification_integrations_count` are removed (see **Removed**).
    A failure now writes `error_code`, `metadata.partial_failure` and
    `metadata.api_failures`.
  - `datadog_siem_detection_rules` 0.2.0: the evidence holds only custom
    Cloud SIEM rules (`isDefault` false, type `log_detection` or
    `signal_correlation`). Default rules and the rules of other products are
    left out, so `total_rules`, `enabled_rules` and `rules_by_type` can be
    lower. The new `summary.rules_excluded` counts the rules left out.
    `summary.rules_never_triggered_count` is removed (see **Removed**).
  - `datadog_incidents_list` 0.2.0: `postmortem_id`,
    `summary.incidents_with_postmortem` and
    `summary.resolved_without_postmortem_ids` are `null`. A v2 incident has no
    postmortem attribute, and the fetcher does not read attachments, so these
    values are unknown. Before, they read as 0 and as every resolved incident.
  - `datadog_log_indexes` 0.2.0: `summary.audit_indexes_below_90_days` is
    `null`, not 0, when no audit index has a retention to check.
  - Every Datadog fetcher that pages: when a page or a per-item read fails
    after the first page, the summary figures counted from the list are
    `null`, the status is `partial_failure`, and the run exits 1. Before, the
    figures were numbers that looked complete, and the run exited 0.

### Added

- **`loki_log_ingestion` 0.1.0 and the `loki` category: whether expected log sources are arriving in Loki.** Each
  expected source is a name and a LogQL stream selector (`LOKI_EXPECTED_SOURCES`). For each one the fetcher counts the
  lines and streams in a recent window and finds the time of the newest line within a longer search window, through
  GET calls to Loki's query API. `max_age_minutes` has no default, so `sources_stale` stays null until it is set, and
  staleness compares the exact age, not the rounded one. A response that is not the shape Loki documents is a failed
  read, not 0. A source whose silence is normal can be marked quiet (`LOKI_QUIET_SOURCES`) and judged by a heartbeat
  source, which can pick out one kind of line with a line filter; a quiet source without a heartbeat leaves the
  overall verdict null. Log lines and stream labels are never copied. The category sends `LOKI_TENANT_ID` as
  `X-Scope-OrgID` and an optional bearer token for a proxy.
- **`openscap_benchmark_results` 0.1.0 and the `openscap` category: each target's latest OpenSCAP benchmark
  result.** Reads XCCDF results and ARF reports written by `oscap xccdf eval`, gzipped or not, from an Azure Blob
  Storage container (GET only, with the run's Azure identity) or a local directory. For each target's newest scan it
  reports the profile, rule results, failed rules by severity, errors and waived rules. `expected_targets` and
  `max_age_days` have no default, so their fields stay null until set. Rule text is never copied, and XML is parsed
  with defusedxml.
- **The TUI shows which environment variables a manifest is missing, and stops a run that would fail on them.**
  - The manifest settings row has an `env` button (`✓ all set` or `✗ 2 missing`), each fetcher's status names what it
    needs (`✗ needs OKTA_API_TOKEN`), and the line under the table splits what a run needs from what only an upload needs.
  - The button (or `E`) opens a short list of just the missing variables and where to get each one, with a button that
    adds them to `.env` as blank lines, as `paramify env --write` does.
  - ctrl+r on the Run tab doesn't start while a variable a fetcher reads is empty, and says which.
  - Only whether a variable has a value is ever checked. The TUI never shows, logs or takes a value.

- **Evidence set frequency follows how often a manifest runs, and reaches sets that already exist.**
  - The manifest settings row has a `frequency` button (daily, every 3 days, weekly, …), saved as `run.schedule.every`.
    An entry can override it in its form (`e`). On the CLI: `paramify manifest set-frequency MANIFEST FREQUENCY
    [--fetcher NAME]`.
  - Order, highest first: the entry, a per-fetcher `frequency` in `upload.yaml`, `defaults.frequency` in `upload.yaml`
    (now read), the manifest's frequency, the fetcher's own default (every 3 days).
  - An upload now changes the frequency on an existing evidence set (`PATCH /evidence/{id}`) when one was chosen, and
    the upload confirm shows it: `~ EVD-IAM-MFA: frequency every 3 days → daily`. A fetcher's default never changes an
    existing set, and a key that can't edit sets skips the change, says so, and still uploads.
  - The stack, owner, frequency and env buttons widen to fit a new value straight away. They used to keep their old
    width and show `owner: t` until the window was resized.

- **Validator results and a local test in the TUI (Validators tab).**
  - Each validator shows PASS or FAIL from its latest result in Paramify, and the Paramify tab's validators cell
    counts failures (`2/2 · 1 failing`).
  - The validator window tests it against your last run with Node, as Paramify does, and shows each rule's mark and
    the value it read, with a plain reason when it fails.
  - On a failure, `a` asks Claude why (read-only `claude -p`, asked once per session before anything is sent). Any
    regex it proposes is tested on the same files before it is shown, and `w` writes a passing one to the
    validator's YAML after a confirm. Without Claude Code the key says so; `c` copies the same report to paste
    anywhere. `PARAMIFY_ASK_CLAUDE=0` turns Ask Claude off.
  - After `w` the window names the command that sends the new regex: `paramify validators sync -m MANIFEST --update`.
    The Paramify tab's sync skips validators Paramify already has, so it doesn't send it.

- **Choose the validators each fetcher tracks (TUI Validators tab, beta).** The tab lists the manifest's fetchers
  and, for each, every registry validator for its evidence set in a Paramify section and a community section.
  `space` tracks or untracks one and saves the manifest; `enter` shows the claim, regex, rules in plain words,
  evidence sets and YAML file; `a` goes back to the defaults. The choice is saved as a `validators:` list on the
  manifest entry. Validators gain an optional `source: paramify | community` field (absent = `paramify`);
  community-made validators are tracked only when an entry lists them. Untracking never changes Paramify.
- **Community-made fetchers are labelled in the TUI.** `fetcher.yaml` takes an optional
  `source: paramify | community` (absent = `paramify`), also in `paramify catalog --json`. A community fetcher gets an
  orange COMMUNITY label in the catalog, the manifest table and the Validators tab, and its detail says it was made
  by the community and to read its code before giving it secrets.
- **One-line install.** `curl -fsSL https://raw.githubusercontent.com/paramify/paramify-fetchers/main/install.sh |
  bash` clones the repo to `~/paramify-fetchers`, installs the CLI and TUI into the clone's `.venv`, and links
  `paramify` into `~/.local/bin`. In a terminal it shows a spinner and elapsed time for each step, offers to add
  `~/.local/bin` to your shell profile and to open the TUI, and installs with uv when uv is on your `PATH`.
  `PARAMIFY_DIR`, `PARAMIFY_REF`, `PARAMIFY_EXTRAS` and `PARAMIFY_REPO_URL` change the defaults. It finds a Python
  3.11 or later even when `python3` is older (as on macOS), has uv provide one when none is installed, rebuilds a
  `.venv` left on an older Python, names the install command for your OS when git or Python is missing, refuses a
  directory that is not a clone, and leaves an existing clone's code alone. A CI job shellchecks it and runs it end to
  end. The README's manual install now covers uv, choosing a Python 3.11+ explicitly, and the errors an older Python
  causes.
- **`paramify update`** brings a clone up to date: a clone on `main` is fast-forwarded to `origin/main`, a clone
  pinned to a release moves to the newest release, and `--to main` / `--to vX.Y.Z-beta` switch between them. Before it
  moves it runs the target's own `paramify validate` on each manifest in a temporary worktree and shows which of your
  fetchers change (with versions), the breaking changes that touch this clone and a few highlights. It reinstalls only
  when `pyproject.toml` changed. Also `--check` (exit 0/1/2), `--rollback`, `--yes`, `--allow-breaking`, `--json`, `--expect <sha>` (move
  only to the commit a plan showed), and
  a once-a-day notice (`PARAMIFY_NO_UPDATE_CHECK=1` turns it off). See `docs/versioning_guide.md`.
- **The TUI shows when an update is waiting and applies it.** A quiet `↑ 12 new commits on main · press U` line
  in the header and on the welcome screen (it gives way first when the header is short of room); `U` (or `u`,
  except on the Paramify tab, where `u` is upload run) opens the plan
  `paramify update` shows, with Apply (a second confirmation when breaking changes touch this clone) and Roll back.
  The update runs as a subprocess, so the running TUI never loads half-replaced code.
- **Update notes**, `releases/unreleased.yaml` and `releases/<version>.yaml`: the short rows `paramify update` shows
  instead of the CHANGELOG. Add a row with the change; format in `releases/README.md`.
- Manifest: `concurrency` on a fetcher entry (1 to 32, default 1) runs up to that many of its targets at once. Each
  concurrent target writes to its own staging directory, moved into the run directory in target order, so results,
  envelopes and `_run_metadata.json` keep target order and a file name two targets share still fails the later one
  with `output_overwritten`. Live output lines start with the target. `paramify validate` notes a `concurrency` that
  has no effect (a fetcher without targets, or fewer than two).
- **`azure_endpoint_availability` fetcher.** Reads Application Insights availability tests and their hourly
  results, and Standard load balancers' data-path (VipAvailability) and health-probe (DipAvailability)
  availability with measurement coverage, each judged against an availability target once one is set (none by
  default) and only when every hour was measured; items that cannot be judged are counted apart, so one new or
  unread test never leaves the verdict on the others unknown. A load balancer's data path is read only when it has
  load-balancing rules and its health probe only when it has probes, so outbound-only load balancers are counted
  apart instead of reading as unmeasured. Reads classic ping test URLs from their XML, and honours location:
  exclusions. Reports whether tests check the status code and content. Unread results leave verdicts null rather
  than 0.
- **Summary counts for database encryption, AKS autoscaling and node OS patching.**
  `azure_postgresql_configuration` and `azure_mysql_configuration` 0.3.0 add `customer_managed_key_servers` and
  `data_encryption_unknown_servers` from each server's data encryption type (AzureKeyVault or SystemManaged); a
  server with no type is counted apart, never as platform-managed. `azure_aks_cluster_configuration` 0.6.0 adds
  `autoscaling_agent_pools`, `node_os_auto_upgrade_clusters` (SecurityPatch or NodeImage),
  `node_os_unmanaged_clusters` (Unmanaged, where the node OS may still install its own updates, counted apart) and
  `node_os_upgrade_channel_unknown_clusters`, null like the other counts when the cluster list can't be read.
- **`azure_flexible_server_backups` fetcher.** Reads Azure Database for PostgreSQL and MySQL flexible servers: each
  server's newest completed automatic backup against a window (manual, on-demand backups reported apart, and backups
  whose labels match no known value counted as unknown, never automatic), backup retention against an optional minimum
  authorized period (unknown retention counted apart), geo-redundant backup, stopped servers, and servers created by point-in-time restore within an
  optional restore-test interval. One API version that serves both the server and backup lists is used. Read replicas are counted, not judged. Unread
  backup lists leave verdicts null rather than 0.
- **`azure_velero_backups` fetcher.** Reads Velero backup storage locations in Azure Blob Storage, from Azure APIs
  only: each backup's phase, schedule, completion time and expiry, missed runs of configured expected schedules,
  schedules past the recovery point objective, each restore's result, and whether the backup
  storage is geo-replicated and encrypted with a customer-managed key. Missed runs come from the gaps between
  Completed backups, with 10% grace, and only over the part of the lookback the backups are kept for, so a backup
  Velero deleted at the end of its retention is not a missed run. A listed schedule is judged against its own
  interval. Failed backups, incomplete snapshots and restores with errors are counted in full and again as
  current (unresolved) failures. A failed scheduled backup resolves through a later success of its schedule,
  and any failure through its own retry (`<name><retry_suffix>`) when a retry suffix is set; a failed restore resolves
  only through its own retry, since storage doesn't record which backup a restore used. No failure is excluded by
  name or label, and labelled validation backups are counted, still judged. Blob reads go only
  to endpoints Resource Manager returned for in-scope accounts in the target subscription, with redirects refused,
  retry dropped connections, and parse XML with defusedxml. Unread locations leave counts null rather than 0.
- **`wiz_inventory`**, the Wiz cloud resource inventory, as a pipeline fetcher (`kind: inventory`, `id_scheme:
  wiz-resource-id`). One record per resource from `cloudResourcesV2` under `payload.data`, keyed by the Wiz resource
  id, with its cloud ID (`external_id`), account, region, type, IPs, OS, image, environment and owner, and internet
  exposure; `asset_type` is the Wiz resource type. The Wiz id is the `Asset ID` column of
  `wiz_vulnerability_findings`, so a scan report can link to it. Other tags only with `include_tags`; a run with any
  collection failure writes no records. Scoped by resource type, account and project; needs only `read:resources`. See
  `fetchers/wiz/inventory/README.md`.
- TUI: a pipeline fetcher's "sends to" cell ends in `· pipeline`, its detail pane names the pipeline type and ID
  scheme, and its entry form hides `delivery` and offers `no_request` as `evidence` or `refuse` only. `P` on the
  Manifest tab opens the preset sheet. The upload log flags a pipeline batch that is submitted but not yet approved.
- `paramify preset <fetcher>` prints the settings to enter when building a pipeline's Paramify preset: sample file, data
  path, unique ID and scheme, the `asset_type` values of the newest run, and the other fetchers that share the ID
  scheme. `--json`, `-f` and `--output-dir` pick the output.
- `paramify validate` refuses `delivery: direct` and `no_request: direct` on a pipeline fetcher entry, and notes
  `approval: MANUAL` on one (the pipeline waits for someone to approve each batch). It also refuses a registry
  validator that targets a pipeline evidence set, since a failing validator means the batch never approves.
  Validator sync leaves pipeline sets out of an explicit `reference_ids` list.
- **`paramify env`** prints what a manifest needs from the environment: only the variables it reads, grouped by
  tool, each with a short note and whether it is required, Paramify's upload token first, so you know what to set in
  your secret manager; `--json` lists them for a script (with the fetchers that read each, and whether it is set),
  never a value. It lists what a run reads: the manifest's
  `${env:}` references (a remapped secret, one token per target, a config value, `run.platforms`) and passthrough
  variables; a required secret the manifest doesn't map yet is listed apart with the `set-secret` command that maps
  it. For local testing, `--write` appends what `.env` (or `--path`) lacks and never
  changes, reorders or prints an existing line; a CRLF file stays CRLF and a symlinked `.env` stays a link. It ends
  with the required variables that still have no value. When a `.env` exists in the repo root, `run` and `doctor`
  fill unset or empty variables from it; a variable set in the environment always wins, and a run never needs the
  file. See [`docs/cli_guide.md`](docs/cli_guide.md#what-a-manifest-needs-paramify-env).

- **TUI regression tests for batches, channels and stacks.** The `tui` job now
  covers the stack and owner pickers (online, typed, a listing error, escape),
  the entry editor's Paramify settings, and the upload plan in the confirm,
  made by the real planner against the in-process Paramify fake: a new batch on
  a channel's request, an evidence-level batch, direct delivery, batches off
  (the workspace flag, or an API with no batch routes), an API that refuses a
  batch's approval, the owner choosing a channel, the refusal without one, the
  settings-changed note, an upload, its no-op, a held entry resuming its batch
  and a dropped file. New snapshots show the stack picker, the owner picker and the upload
  plan; a second end-to-end flow picks a stack and an owner, runs, and confirms
  the plan. The smoke job's goldens add `manifest set-stack`, `set-owner` and
  the dry-run note for settings changed after the run.
- **NIST CMVP category: cryptographic module validation status.**
  `nist_cmvp_module_validation_status` reads the public CMVP certificate page
  for each certificate number in its `certificates` config and reports whether
  the module is currently validated: the page is for that number, Status is
  Active, the standard is FIPS 140-2 or FIPS 140-3, and the sunset date has not
  passed. Anything else is not validated, with a reason (`historical`,
  `revoked`, `sunset_passed`, `status_unknown` or `not_found`). A certificate
  the run could not check (`parse_error` or `fetch_error`) has `validated:
  null`, the summary's verdict counts are null, and the run exits 1. HTTP 429
  is retried with `Retry-After` and reported as `rate_limited` if it persists.
  Maps to KSI-SVC-SIN and KSI-SVC-VRI. No credential.

- **`pipeline:` block in `fetcher.yaml`.** A fetcher whose output feeds a Paramify
  pipeline declares `pipeline: {type, id_scheme}` (`asset_id_field` for a
  scan-report pipeline). `kind: issue_report` may declare `vulnerability` or
  `configuration`; evidence and discovery fetchers refuse it (for `kind:
  inventory`, see **Breaking**). The envelope records it as `metadata.pipeline` and
  `paramify describe` shows it. `github_repository_inventory` and
  `sophos_endpoint_inventory` 0.2.0 declare it, and so does `aws_config_inventory`
  (`id_scheme: aws-arn`).

- **Pipeline files upload as the full envelope, and the result says whether the
  pipeline ran.** `paramify upload` sends an inventory (or any pipeline) file as
  the whole envelope even when `artifact_payload: payload` is set, because
  Paramify's inventory pipeline reads `payload.data`. When the batch is approved on submit, the entry says `APPROVED: pipeline
  runs now` and where to look (Monitoring → Inventory); when it waits for a
  person it says `SUBMITTED: waiting for approval; the pipeline has not run`. The
  entry result in `--json` gains `pipeline: {type, approved}`. A file sent direct
  (the workspace has no batches) reports `approved: null`; `false` means a batch
  is submitted and waiting for a person. `--plan` warns when
  the batch will approve MANUAL: the entry's `approval: MANUAL` for a new batch
  (each new batch takes the entry's approval, so a MANUAL set alone does not
  hold it), or a resumed batch created MANUAL. There is no warning when the
  workspace has no batches. A batch approved on submission that has not flipped
  to APPROVED yet when read back counts as `approved: true`.
- `azure_aks_cluster_configuration` 0.4.0 adds each cluster's
  `configuration_observations`: SDK-projected RBAC, local-account, private-cluster
  and authorized API-server IP-range values before normalization. Missing values
  remain null, distinct from explicit false or empty lists. Existing normalized
  flags and summary counts keep their meanings.

- Selected-subscription collection now avoids cross-subscription discovery in
  VNet egress, Private DNS, WAF policies and alert action-group references when
  `AZURE_TARGET_SUBSCRIPTION_ONLY=true`. Foreign relationships remain unknown
  rather than deleted. Resource diagnostic settings report the selected scope.
  Sentinel data sources retain service-supplied last-data KQL without executing
  it in this mode when its workspace/function scope cannot be established.
  Default broad discovery remains unchanged.

- **`azure_entra_privileged_roles` 0.3.0: an approved principals setting.** The
  optional `approved_principal_ids` setting (`AZURE_ENTRA_APPROVED_PRINCIPAL_IDS`)
  lists the object ids of the users, groups and service principals approved to
  hold a privileged directory role, separated by commas, spaces or newlines.
  `summary.approved_principals_configured` says whether a list is set, and
  `summary.unapproved_privileged_principals` counts the distinct holders of a
  privileged role whose object id isn't on it. Only active, tenant-wide holders
  are read (a role scoped to an administrative unit isn't checked), and a group
  is matched by its own id, not its members. The count is null with no
  list, when an entry isn't an object id (the run then fails as `bad_config`), or
  when the role list or a privileged role's members or service principals can't
  be read. `results.unapproved_principals` lists those holders with the
  privileged roles each holds, and `results.approved_principal_ids` the list they
  were compared with. Without the setting the evidence is unchanged apart from
  these four keys (false or null).

- **`azure_devops_work_items` 0.3.0: approval from a person field, and types approved after the change.**
  No new API calls: the field comes from the work item batch, when it was filled
  from the updates already read, and which types define it from the type listing.
  With no new setting, approval is read exactly as in 0.2.0.
  - **`approval_field`** (`AZURE_DEVOPS_APPROVAL_FIELD`) names a person field's
    reference name, such as `Custom.ChangeApprover`. Each item records whom it names
    and since when (`field_approval`): from the last update that set it to that
    person, so a change of person restarts it. The field is a name anyone with
    edit rights can type, so the approval also records who made that update
    (`set_by`), and the new `change_items_approval_field_set_by_someone_else`
    lists the items where that wasn't the person named (`null` when who set one
    is unknown). A display name is `bad_config`.
  - **`approval_source`** (`AZURE_DEVOPS_APPROVAL_SOURCE`, `states_and_comments`
    by default): `field` counts only a filled field as approval, `both` counts it
    or a state or comment approval, whichever came first. Clearing the field
    withdraws its approval; a move back or a rejection doesn't.
  - **`approval_field_from`** (`AZURE_DEVOPS_APPROVAL_FIELD_FROM`, a date) and
    **`approval_before_field`** (`AZURE_DEVOPS_APPROVAL_BEFORE_FIELD`,
    `states_and_comments` by default): an item that finished before the date (by
    its closed date, else its resolved date, else when it entered its current
    state) is judged by states and comments, by `both`, or left out of every
    approval figure (`exclude`); an open item follows `approval_source`. Each item records the route that judged it (`approval_route`).
    `both` or `exclude` without a date is `bad_config`.
  - **`emergency_types`** (`AZURE_DEVOPS_EMERGENCY_TYPES`, none by default):
    types whose approval may come after the change, as the comparator's
    setting of the same name. Their items still need an approval, but a
    changeset made before it moves from `change_items_changed_before_approval`
    to the new `emergency_items_approved_after_change`. Each item gains
    `emergency_type`.
  - **Summary.** The five settings, plus `change_items_approved_by_field`,
    `change_items_left_out_of_approval` and `approval_field_types_missing` (the
    approval types a project defines without the field, as after a misspelt
    reference name). An approval whose time is unknown leaves the change-order
    lists `null`, as an unread changeset does. With `approval_field_from` set,
    each item also records `before_field_approval`, the approval its
    `approval_before_field` route finds, for `azure_change_work_items` to judge a
    change made before the date.

- **`azure_change_work_items` 0.3.0: a record left out of approval judging isn't
  read as unapproved.** When `azure_devops_work_items` left a record out
  (`approval_route` `exclude`: finished before its `approval_field_from` while its
  `approval_before_field` is `exclude`), the record's `approved` is `null`, its new
  `approval_judged` is `false`, and a change it records reads `approved: null`,
  neither approved nor unapproved, unless another record of it is judged and
  unapproved. Such a change no longer adds to
  `changes_recorded_without_approval` or `changes_without_approved_record`. The new
  `summary.changes_recorded_approval_not_judged` counts these recorded changes
  whose approval is unknown. Work items evidence from before
  0.3.0 has no `approval_route`, so every record is judged as before.
  A change made before a work items file's `approval_field_from` (read from its
  `results.selection`, so there is no setting here to keep in step) is judged by
  that file's `approval_before_field` route, from the record's
  `before_field_approval`, not by the field. Each record on such a change has
  `change_before_approval_field` `true`, and the new
  `summary.changes_recorded_before_approval_field` counts these changes.

- **`github_image_signing` 0.1.0 shows whether GitHub Actions signs and
  verifies container images with cosign.** It reads the workflow files on
  each default branch and records every `cosign sign` step with the kind of
  key it uses (a key management service, keyless or other), whether the
  command names the image by digest, whether it skips the transparency log,
  and whether the step can be skipped or fail without failing the run
  (an `if`, `continue-on-error`, or `|| true` in the script). It records
  every `cosign verify` step and what it checks against, and lists the
  verify steps that cannot fail the run. It lists the workflows that mention
  cosign without a cosign command in the file, where signing happens
  somewhere the file does not show, and the workflows that call a reusable
  workflow, whose signing it does not read. For each workflow that signs, it
  reads the runs in the window by outcome and the latest successful run,
  leaving out pull request runs, which it counts apart. The summary lists the repositories that sign
  without verifying. It needs Contents for the files and Actions for the
  runs; with `include_runs: false` it reads the files only and every run
  figure is null. It reads workflow files, not the registry, and copies no
  script text into the evidence. KSI-SVC-VRI. Not yet run against a live
  organization. The workflow file reader and the newest-first run walk moved
  from `github_actions_security` and `github_workflow_runs` into the shared
  GitHub client so that the three fetchers use one copy; their evidence is
  unchanged.
- **`wiz_vulnerability_findings` 0.4.0: SLA columns.** After the 43 legacy
  columns (unchanged, so existing intake presets keep mapping), the CSV adds the
  Wiz fields Paramify's remediation SLAs depend on: `Is Internet Reachable` and
  `Internet Reachable Reason` (Wiz's finding-level classification, closer to
  FedRAMP's Internet-Reachable Vulnerability than the asset-level `Asset Has Wide
  Internet Exposure`), `Asset Has Limited Internet Exposure`, the BOD 26-04 KEV
  inputs `CISA SSVC Automatable` and `CISA SSVC Technical Impact` plus `CISA KEV
  Due Date`, and four signals toward Likely Exploitable (`Exploitability
  Validation Status`, `Has Initial Access Potential`, `Code Reachability`,
  `Attack Vector`). None of the four is a Likely Exploitable verdict. Each field
  is selected only when the tenant's schema has it (read-only introspection); a
  missing one leaves its column blank and is logged, and if the schema cannot be
  read the legacy query is sent unchanged. The columns are listed in
  [the fetcher's README](fetchers/wiz/vulnerability_findings/README.md#columns).

- **`azure_entra_pim_assignments` 0.2.0: an approved principals setting.** The
  optional `approved_principal_ids` setting (`AZURE_ENTRA_APPROVED_PRINCIPAL_IDS`)
  is the same one `azure_entra_privileged_roles` takes: object ids of the users,
  groups and service principals approved to hold a privileged directory role,
  separated by commas, spaces or newlines. `summary.approved_principals_configured`
  says whether a list is set, and `summary.unapproved_eligible_privileged_principals`
  counts the distinct users, groups and apps eligible for a privileged role
  tenant-wide whose object id isn't on it. Direct eligible assignments only: a
  group is matched by its own id, not its members. The count is null with no
  list, when an entry isn't an object id (the run then fails as `bad_config`), or
  when a privileged eligible assignment has no scope; like the other figures, it
  is left out when a read fails. `results.unapproved_eligible_principals` lists
  those principals with the privileged roles each is eligible for, and
  `results.approved_principal_ids` the list they were compared with. Without the
  setting the evidence is unchanged apart from these four keys (false or null).

- **Optional selected-subscription reads for mixed Entra evidence.**
  `azure_entra_emergency_accounts` 0.2.0 and
  `azure_entra_dormant_identities` 0.3.0 accept `target_subscription_only`
  (default false). With an explicit subscription and `AZURE_TENANT_ID`, ARM
  requests stay in that subscription and both source tenant reads must agree
  before further directory reads. Shared Graph clients check continuation origins
  and refuse redirects; scoped ARM REST/SDK requests validate before token/send.
  Graph remains tenant-wide. Missing reads, licensing limits and unsupported APIs
  remain recorded failures or unknown values. No source access is changed.

- **`paramify status <manifest>` shows what each fetcher has in Paramify.** For
  each evidence fetcher in the manifest, it shows the evidence set, the script
  state, the paired validators, the solution capabilities, the artifacts, and
  whether the fetcher is ready. It changes nothing in the workspace. It exits 1
  until every fetcher is ready, so a deployment can use it as a check, and 2
  when it cannot tell: no token, a failed read such as an expired token, an
  unreadable manifest or uploader config, an unknown fetcher, or no evidence
  fetchers. A value it could not read shows as `?` (`null` in `--json`). Every
  read goes to the uploader config's `paramify.base_url` when it sets one. The
  evidence-set and capability reads now keep each validator pair.
- **`azure_sentinel_analytics_rules` 0.4.0: alert connections the tenant
  confirms.** The data connectors API doesn't list a tenant-based connector
  (Defender for Cloud's, for one), so an incident-creation rule whose product
  sent no alert read as not connected. The new optional
  `confirmed_alert_connections` setting
  (`SENTINEL_CONFIRMED_ALERT_CONNECTIONS`) lists connection kinds the tenant
  confirms; a rule for such a product, with no connection read from the API,
  reads as quiet. Its `enabled_rules_quiet` record carries
  `confirmed_by_configuration: true` and a reason saying the connection is
  confirmed by configuration, not read from the API, and the new
  `enabled_rules_confirmed_quiet` count (per workspace and in the
  summary) counts them. A connection of that kind the API does list, in any
  alert state, wins over the setting, so one listed with alerts Disabled is
  never confirmed. A kind that sends no product's alerts fails the run as
  `bad_config`. Left empty, the evidence is unchanged.
- **`aws_route53_resolver_dns_security`** (`EVD-R53-RESOLVER-DNS-SECURITY`) —
  one record per VPC in the region with its Route 53 Resolver DNSSEC validation
  status (`NOT_CONFIGURED` when the VPC has no DNSSEC config), its DNS Firewall
  rule group associations with each rule's action and domain list (or DNS
  Firewall Advanced threat protection), and its query log config associations
  with their status and error. DNSSEC configs whose VPC no longer exists are
  listed in `OrphanedDnssecConfigs`. Only `COMPLETE` firewall associations and
  `ACTIVE` query log associations count as on; a field whose AWS call failed
  reads null and the run exits 1. Supports profile/region targets. Maps to
  `KSI-SVC-VCM`, `KSI-CNA-RNT` and `KSI-MLA-LET`. `aws_discovery_beta` now
  lists DNS Firewall rule group associations (`dns_firewall_association`) per
  region, so discovery covers the `route53resolver` service this fetcher reads.
- **The TUI asks for the stack when it makes a new manifest.** After the name,
  `n` on the welcome screen shows the stacks of the workspace. Pick one, or
  skip and set it later on the manifest screen. The TUI writes the manifest
  only after this step, with `run.paramify.stack` and `stack_name` when you
  pick a stack. Without an API token, or when the stack list fails, the step
  still shows. It tells why there is no list and offers to make the manifest
  without a stack. The form refuses a name that is already in use before the
  stack step, and keeps the typed name.
- **Evidence uploads go out as batches.** `paramify upload` now sends the files
  of each fetcher entry as one batch. Paramify submits and approves a batch as
  one unit. The batch goes through the channel of the evidence set, on the
  current artifact request. A set with no channel gets the batch on the set. A
  set with several channels no longer fails: the upload uses the channel on the
  stack of the entry. It refuses one entry, and gives the fix, when no stack is
  set, the stack is unknown, or no channel is on that stack. `no_request:
  evidence` sends the batch to the set instead. A temporary failure holds the
  batch open, and the same upload resumes it. A file that fails for good is
  dropped and named, and the rest goes in. Uploading the same run again changes
  nothing, also for a run that the earlier uploader sent before batches. A file
  that the submitted batch of the run does not hold is named as dropped, not as
  already sent. When Paramify rejected the batch of the run, the upload refuses
  the entry: collect again to send new evidence. When
  the API refuses a write (400, 405, 415, 422) for one set or batch, only that
  entry fails. Only a 401 or 403 stops the upload. A 403 on the check for
  batches does not: the upload then sends every entry direct, and the plan gives
  the server's reason. A refused tag is a warning.
  Batches need Paramify API 0.14.0 or later. An entry that cannot use a batch
  is sent direct, the way the uploader sent it before batches. This covers a
  workspace without batches, a channel with no artifact request, and
  `delivery: direct`.
- **`delivery: auto | direct`** in the `paramify` block of the manifest, on the
  run or on one entry. `direct` sends the entry the way the uploader sent it
  before batches. `auto` is the default.
- **`no_request: direct`, now the default.** When a channel has no artifact
  request, the upload sends the entry direct and warns. `evidence` and `refuse`
  still work.
- **Direct delivery in the upload result.** Each entry has a `mode` (`batch`,
  `direct`, or null for an entry the upload did not route). The summary has
  `batches`, which says whether the workspace has batches and why not. In a dry
  run, `batches` is null. It is also null when the check for batches failed.
- **`paramify upload --plan`** reads the workspace and changes nothing. It
  prints the plan. For each entry it shows the set, stack, channel and artifact
  request, and whether the batch is new, resumed or done. It also shows dropped
  files and open batches from earlier runs. `--dry-run` stays offline and needs
  no token.
- **Choose the channel by owner: `run.paramify.owner`, `paramify manifest
  set-owner`, `paramify upload --owner`, and an owner setting in the TUI.**
  Paramify makes one channel for each owner on each stack. Before, the upload
  refused a set with two owners' channels on one stack. Now it uses the
  channel of the owner the manifest sets. The owner is read only in that case:
  a set with one channel on the stack uses it, whoever owns it. An entry can
  set its own owner. The plan gives a note when the manifest's owner differs
  from the run's. `paramify validate --online` gives a note for an owner who
  has no channel in the workspace.
- **`paramify upload --stack`, `paramify stacks`, `paramify manifest set-stack`,
  and the `run.paramify` manifest keys.** `run.paramify` and the `paramify`
  block of each entry hold `stack`, `stack_name`, `approval` and `no_request`.
  `paramify run` records them for each entry in `_run_metadata.json`, and the
  upload reads them from there. `paramify stacks` lists the stacks in the
  workspace. `manifest set-stack MANIFEST STACK [--fetcher NAME]` stores a
  stack. `paramify validate --online` checks stack ids.
- **`plan` event.** `upload_run` emits `plan` after planning, beside
  `upload_start`, `upload_file` and `upload_complete`.
- **`paramify run --print-run-dir`** writes only the run directory to stdout,
  and the normal progress output to stderr. Scripts use it to upload the run
  they just collected. It cannot be used with `--json`.
- **More in the `paramify run --json` summary.** It adds `skipped` (entries that
  did not run, with the reason), `setup_errors` (entries whose setup failed
  before the fetcher started) and `notes`. Each item names the entry and the
  fetcher. The record of a failed invocation adds `error` and, when the fetcher
  gave one, `error_code`. The same record goes in `_run_metadata.json`.
- **`github_workflow_runs` 0.1.0 gives the GitHub Actions run history.** For
  each repository, it records every workflow run in the window: the workflow
  file, trigger, branch, commit, actor, attempt, status and conclusion. It
  also records the artifacts that each run uploaded (name, size, digest and
  expiry, never the contents). The summary counts runs by outcome and failed
  runs on the default branch. It also lists the workflows whose newest
  finished run on the default branch failed. A run from a fork is never on
  the default branch, even when the fork's branch has the same name. The run
  reads the newest runs
  first and does not use a date filter, because a filtered list stops at
  1,000 results with no error. It fails as truncated beyond
  `GITHUB_MAX_WORKFLOW_RUNS` or `GITHUB_MAX_ARTIFACTS`. It needs the Actions
  (repository) read permission.

- **Inspector ECR findings and Paramify issue intake:** `aws_inspector_ecr_findings`
  collects active findings, package details, image inventory and coverage;
  `aws_inspector_ecr_report` converts those APIs to a documented CSV for the existing
  Paramify intake uploader, without S3/KMS exports. Both support account/region
  targets and optional repository/tag filters, retain all severities, and fail on
  incomplete pagination. Issue reports also refuse missing scan coverage and
  require an explicit opt-in for zero findings. Includes synthetic regression tests
  and an example manifest with manual cycle closure.
  Evidence retains validated partial results with `metadata.partial_failure`, an
  `api_failures` ledger, `collection_complete: false` and null summary totals,
  while still exiting nonzero. Issue reports remain all-or-nothing. Staging files
  stay outside the output directory, including after a process kill; the output
  directory and its parent must be writable and share a filesystem. CSV text
  starting with formula markers receives a leading apostrophe; JSON evidence
  keeps the original values. Contributed by Lucid.

- **`azure_entra_sign_in_logs`** (`EVD-AZURE-ENTRA-SIGN-IN-LOGS`) — Entra ID
  sign-in and policy-change evidence read from the Log Analytics (Sentinel)
  workspace the tenant exports its Entra logs to, with no Microsoft Graph
  permission. Over a lookback (`ENTRA_LOG_LOOKBACK_DAYS`, 30 by default):
  - **Interactive sign-ins (`SigninLogs`):** results, MFA and phishing-resistant
    counts and percentages, the authentication methods and requirement sources,
    Conditional Access status and risky sign-ins, plus two capped lists: each
    user's counts, and the successful single-factor sign-ins.
  - **Non-interactive user sign-ins (`AADNonInteractiveUserSignInLogs`):** counts
    only, by result, user, app, risk and Conditional Access status.
  - **Service-principal sign-ins (`AADServicePrincipalSignInLogs`):** counts, and
    one capped row per principal with its id, name, app id, counts and last
    sign-in.
  - **Policy changes (`AuditLogs`):** changes to the authentication methods, MFA,
    security defaults and Conditional Access policies and every other
    Policy-category change, counted by operation, with a capped list of events.
    Never scoped.
  - No IP addresses, locations or device details are copied.
  - **Scope.** `users` (`ENTRA_LOG_USERS`) and `app_ids` (`ENTRA_LOG_APP_IDS`)
    narrow the user sign-ins. `service_principal_app_ids`
    (`ENTRA_LOG_SERVICE_PRINCIPAL_APP_IDS`) narrows the service-principal
    sign-ins; it is kept apart because there the app id names the principal.
    `groups` (`ENTRA_LOG_GROUPS`) limits the user sign-ins to the current members
    of Entra groups, worked out inside each query from the workspace's
    `IdentityInfo` table (Sentinel UEBA), so no member list is kept. Only each
    identity's newest record in the last 21 days counts. With `users` also set,
    the listed users are added to the members. Evidence gains `group_scope`, with
    counts only.
  - **Fails closed.** With `groups` set, when `IdentityInfo` is missing, keeps
    under 14 days, has no record, is older than `identity_max_age_days`
    (`ENTRA_LOG_IDENTITY_MAX_AGE_DAYS`, default 14, 1 to 21), cannot be queried,
    or holds no member of any listed group (and `users` is empty), no user
    sign-in query is sent, every user sign-in figure is null and the run fails.
    A scope value that could break the query fails as `bad_config` before any
    query, and is not written to the message.
  - **Users are counted by Entra object id**, and by user principal name only
    where the log has no usable id, so one person is not read as several.
  - **Limits.** `IdentityInfo` records group names, not ids, so two groups with
    the same name are both in scope; membership is as of the run; whether a
    nested group's members count depends on how Sentinel records them.
  - Needs read on the workspace's logs (Reader, or a custom role with
    `workspaces/query/read` on the four tables, plus `IdentityInfo` when `groups`
    is set). Maps to KSI-IAM-APM, KSI-SVC-SIN, KSI-IAM-SNU and KSI-MLA-LET.
- **`azure_aks_workload_security`** (`EVD-AZURE-AKS-WORKLOAD-SECURITY`): workload security
  read from each AKS cluster's Kubernetes API with a Microsoft Entra token, with no
  kubectl and no stored kubeconfig. For every workload (pods grouped by the Deployment,
  StatefulSet, DaemonSet or Job that runs them) it records each container's effective
  security context: non-root, privilege escalation, read-only root filesystem, dropped and
  added capabilities, privileged, seccomp profile, plus host namespaces and host path
  volumes. For every namespace it records the Pod Security Admission levels and network
  policy coverage, including default-deny policies and workloads no policy selects, and
  for the cluster whether a network policy engine enforces those policies at all.
  System namespaces (`AKS_SYSTEM_NAMESPACES`) and Windows workloads are listed but not
  judged. Needs Azure Kubernetes Service Cluster User Role and Azure Kubernetes Service
  RBAC Reader on the cluster, Entra integration, and a network path to the API server; a
  list that cannot be read leaves its counts null and fails the run. No environment
  variables, images, secrets or logs are read.
- **`checkov_bicep` 0.3.0: the TFVC source signs in with Entra when no token is set.**
  Before, `source_type: tfvc` authenticated only with the `tfvc_token` PAT.
  - With no `tfvc_token`, the fetcher gets an Entra token for Azure DevOps from
    the same DefaultAzureCredential chain the `azure_devops_*` fetchers use (the
    `AZURE_*` service principal variables, workload or managed identity, or
    `az login`) and sends it as a Bearer header. `fetchers/checkov/_shared/ado_token.py`
    gets the token; it needs `python3` with `azure-identity`, which the `checkov`
    extra now installs.
  - The checkov category lets the same `AZURE_*` identity variables through as
    the azure category, and declares `azure-identity`. Only the TFVC sign-in
    sees them: `checkov_bicep` unsets them once its source is fetched, and
    `checkov_terraform` and `checkov_kubernetes` unset them at start, so the
    `checkov` CLI never gets the client secret.
  - When the TFVC source reads anonymously, it logs why Entra sign-in was not
    available. The message names the Python interpreter that lacked
    `azure-identity`.
  - A PAT still wins, and with neither a PAT nor an Entra identity the fetcher
    reads anonymously, as before, for a public project. An Entra identity that
    Azure DevOps refuses fails with `auth_failed`; it never falls back to an
    anonymous read, which would see only the public folders.
  - `metadata.auth_mode` records `pat`, `entra` or `anonymous`, and
    `metadata.listing_scope: readable_by_identity` records that TFVC lists only
    the folders the identity may read.
  - Failures classify as the `azure_devops_*` fetchers classify them. A refused
    PAT or Entra identity (401, or 203/302 to sign-in) is `auth_failed`, and a
    403 is `not_authorized`. So are the answers Azure DevOps gives in place of a
    403 (`TF14098`, `TF200016`, `TF401019`, `VS800075`), which were
    `bad_config` or `internal_error` before. None of these runs a scan.
  - **Fixed: the TFVC source can read a folder.** 0.2.x asked for the folder
    with `path` and `recursionLevel=Full`, which Azure DevOps refuses with a 400,
    so every TFVC run failed with `bad_config`. The fetcher now lists the folder
    with `scopePath` and downloads each `.bicep` and `.json` file in it at the
    same changeset, and no longer needs `unzip`.
  - TFVC leaves out of a listing the folders the identity may not read. A
    `tfvc_path` the identity cannot see (a 404, or a listing without it) fails
    with `not_authorized`, and so does a path that does not exist. A readable
    folder whose template subfolders are hidden fails with `no_files`.
- **Sophos Central fetchers (new `sophos` category).** Five fetchers read the
  Sophos Central REST APIs, one target for each tenant:
  - `sophos_endpoint_protection`: for each endpoint, whether its protection
    services run, whether tamper protection is on, whether Intercept X or
    Endpoint Protection is installed, and the threat status.
  - `sophos_endpoint_check_in`: for each endpoint, the hours since its agent
    last communicated, and whether it is online.
  - `sophos_agent_updates`: for each endpoint, the days since its agent last
    updated, and whether its protection package is current.
  - `sophos_threat_protection_policies`: for each threat protection policy,
    whether a scheduled scan is configured and whether on-access scanning is on.
  - `sophos_endpoint_inventory`: every endpoint, one inventory record each.

  They need a Sophos Central API credential with the **Service Principal
  Read-Only** role (`SOPHOS_CLIENT_ID`, `SOPHOS_CLIENT_SECRET`). For a partner
  or organization credential, also set the tenant id (`SOPHOS_TENANT_ID`). The
  client sends the credential and the token only to `https` hosts on
  `sophos.com`. No fetcher reads the per-endpoint tamper protection route,
  because it returns passwords. The fetchers are verified against a local test
  double only. They have not yet run against a live Sophos tenant.
- **GitHub fetchers (15).** Branch protection, pull request reviews and
  checks, Actions security, release integrity, deployment controls,
  Dependabot, code scanning and secret scanning alerts, vulnerability
  disclosure, organization security settings, access review, non-user
  credentials, the audit log (Enterprise Cloud), significant change
  notifications, and `github_repository_inventory`. One target per
  organization, on github.com, GHE.com or GitHub Enterprise Server. See
  `fetchers/github/README.md`.

- **`azure_devops_work_items` 0.2.0: approval comments that start with an @mention, and the approved percentage.**
  - **`approval_mentions`** (`AZURE_DEVOPS_APPROVAL_MENTIONS`, `false` by
    default). Set to `true`, a comment line that starts with one or more
    @mentions counts as approval when the rest of the line matches
    `approval_pattern`: with the default pattern, "@Jane Doe approved",
    "@A @B approved" and "@Jane Doe, approved" count, while "@Jane Doe not
    approved", "@Jane Doe approved?" and "@Jane Doe please approve" don't. Every
    mention then reads as the word `@mention`, so a pattern never sees the names:
    one made with the mention picker (or a markdown comment's `@<id>`) whatever
    the name's length, and an `@word` typed as plain text, which is one word
    long. Quoted text and a later move back or rejection still don't count. Off,
    comments are read exactly as in 0.1.0, where a markdown comment's
    "@<id> approved" already counted. `azure_change_work_items` reads each item's
    approval from this evidence, so with the setting on, a mention approval
    counts there too.
  - **`approval_types`** (`AZURE_DEVOPS_APPROVAL_TYPES`) names which of the
    `work_item_types` need an approval. Empty, as by default, every one does. A
    name that isn't in `work_item_types` is `bad_config`, as the comparator's
    `CHANGE_RECORD_APPROVAL_TYPES` is, since the type meant would need no
    approval. Each item gains `approval_required`, and the results' `selection`
    records both settings.
  - **Summary.** `approval_types`, `approval_mentions`,
    `finished_change_items_needing_approval`,
    `finished_change_items_needing_approval_approved` and
    `finished_change_items_approved_percentage`. They count finished change items
    of the approval types only: an open one may still be waiting on its approval,
    and a refused one (its state or reason naming Rejected, or its state named
    Removed) was turned down rather than left unapproved. The percentage is a whole
    number, 0 when no finished item needs an approval, and null when a project's
    items or any change item's history or comments couldn't be read. The tests now
    check every summary field against the instructions.
  - `examples/azure_devops_change_approvals.yaml` shows the settings.

- **`azure_defender_vulnerability_findings`**
  (`EVD-AZURE-DEFENDER-VULNERABILITY-FINDINGS`): Defender for Cloud vulnerability
  findings below the recommendation level, read from the securityresources
  sub-assessments in Azure Resource Graph. One row per container image (registry,
  repository, digest) and per server with open findings by severity, fix
  availability, latest scan and oldest open finding; the open findings themselves
  with CVE id, severity, CVSS, package and fixed version, exploit-steps flag,
  published date and age. Handles the MDVM (`AzureContainerRegistryVulnerability`)
  and legacy (`ContainerRegistryVulnerability`) container schemas and
  `ServerVulnerability`. Totals are computed by Resource Graph, so the evidence
  cap on the listed findings (`AZURE_VULN_MAX_FINDINGS`, most severe first) never
  changes a count. No sub-assessments reads as zero with
  `findings_source_present: false`; a failed read leaves its section null and
  fails the run. Reader on the subscription is enough. Ages count from each
  CVE's published date, not from first detection, which sub-assessments do not
  carry; each finding's `last_scanned_at` is the latest assessment time. Each finding is keyed to the Azure resource its sub-assessment sits
  under (the registry or machine), not to `resourceDetails.id`, which is a
  repository path in the legacy schema; exclusions match that resource, and
  `open_findings_in_scope` gives the open count after exclusions. Only
  CVE-shaped ids are reported as CVEs. Maps to KSI-SCR-MON and KSI-SVC-EIS.
- **`azure_sentinel_data_sources` 0.4.0: Basic and Auxiliary tables can be measured.**
  The query API refuses these tables. Set `basic_logs_lookback_hours`
  (`BASIC_LOGS_LOOKBACK_HOURS`, as `azure_resource_diagnostic_settings` names
  it) above 0, and each one is read through the Log Analytics `/search` endpoint
  (`AzureRestClient.search()`), one table at a time, for its newest record time
  and record count over that many hours. The hours are capped at the ingestion
  window and at the 720 `/search` reaches. The setting is off (0) by default,
  because `/search` bills per GB scanned, so the query asks for nothing else. A
  value of 0 or less leaves it off, and so does one that isn't a whole number,
  with a warning. Off, nothing changes from 0.3.0: these tables are not
  measured (which is not unknown), aren't counted as sources, and leave their
  connectors unmeasured. On:
  - **A table with data** joins `tables` and counts as a source, so
    `sources_ingesting` and `min_sources_ingesting` can rise.
  - **Connectors.** A connector whose data type is the whole table reads
    connected or not connected. One that filters a table with data stays
    unmeasured, since answering it would bill another scan.
  - **An empty table** is measured only when the search covers the whole
    window (an ingestion window of 30 days or less, since `/search` reaches 30
    days). With fewer hours, it stays not measured.
  - **A table new to the Auxiliary plan.** After a table is created on, or
    switched to, the Auxiliary plan, a search spanning the date its lake data
    starts answers with a `PartialLakeDataWarning`, until that date is older
    than the hours searched (up to the whole window). The table is then
    searched again in two parts, cut exactly at that date, and the answers are
    combined (newest record time, summed count), with the date in the table's
    new `lake_data_start` field. If `/search` includes both ends of an
    interval, a record stamped exactly at that date counts in both parts; only
    the table's `records` can be off by it. When the warning names no date,
    names two different dates or names one outside the hours searched, or when
    a part still warns, the first answer's newest record time stands, its count
    reads null, and a table with nothing found is not measured. Either way the
    workspace's `notes` say so.
  - **A failed search**, or one that returns no result row, leaves its table
    unmeasured, lists it in `tables_search_failed` and fails the run. Any
    partial error other than that warning counts as failed. `sources_ingesting`
    then reads null, as it does when the table plans couldn't be read.

  Every table gains a `plan` field. Each workspace gains `tables_searched` and
  `tables_search_failed`. `tables_not_measured` lists the Basic and Auxiliary
  tables that weren't measured, for whatever reason. The summary gains
  `basic_logs_lookback_hours`, the hours each table is searched over (0 when
  off), and the fetcher's tests now check every summary field against its
  instructions. The shared Azure query client's `QueryError` now carries the
  error's `details[]` and a partial error's result. Its message is unchanged,
  so every check that reads it (a missing table, the failure codes) reads the
  same.

- **Qualys VMDR fetchers, a new `qualys` category.** Four evidence fetchers read
  the Qualys VM/PC XML API with one read-only API user (Basic auth, the
  `X-Requested-With` header Qualys requires):
  - `qualys_scan_coverage`: each host's last vulnerability scan and last
    authenticated scan against `scan_window_days` (default 31, so a monthly scan
    counts as within it), the subscription IPs that have no host record, and
    excluded IPs. IPv4 is counted by address and IPv6 by range, so one IPv6 /64
    can't swamp the count, and excluded addresses are not counted as gaps.
  - `qualys_scan_schedules`: active scan schedules and their longest gap between
    runs, whether each option profile enables authentication, and how the scans
    launched in the window ended.
  - `qualys_vulnerability_findings`: open detections (New, Active, Re-Opened) by
    severity and type, with each one's age against `remediation_days`. The age
    counts from the last reopening when Qualys reopened a detection, and from
    first found otherwise. Ignored and disabled detections are counted, not
    dropped.
  - `qualys_vulnerability_remediation`: detections fixed within the lookback,
    fixed within or after their timeframe, and the detections reopened in it
    whatever their status now (Qualys sets a reopened detection to Active at its
    next scan).

  `QUALYS_API_URL` is required with no default, because subscriptions live on
  different platforms (US1–US4, GOV1, EU and others). Credentials go only to a
  `qualysapi.` host on a Qualys domain, or to the private cloud host named in
  `QUALYS_PRIVATE_CLOUD_HOST`; any other URL fails as `bad_config` before a
  request is sent. A Reader sees only the hosts in its asset groups, so every
  fetcher records whether the API user sees the built-in All group
  (`scope_all`). The shared client branches on the Qualys
  error code rather than the HTTP status, because 409 covers rate and concurrency
  limits, an unfinished registration and SecureID. It retries only the limits.
  Each next page re-sends the original filters with the `id_min` from Qualys's
  next-page URL, and refuses a URL on another host. A page that fails means the
  run writes no summary. Responses are parsed with `defusedxml`. It is a new
  dependency, in the new `qualys` extra and in `dev`. The `remediation_days`
  default (`5:30,4:30,3:90,2:180,1:180`) follows FedRAMP's historical
  continuous-monitoring timeframes as a convention; set your own policy's values.
  Raw scan output (`RESULTS`) is never requested, and option profiles keep only
  their title and authentication types. The fetchers are tested against a double
  built from the documented API shapes, not a live subscription; the points
  taken from the guide alone (All-group scope, tracking-method values, the option
  profile authentication element, schedule `ACTIVE` values) are stated as
  assumptions in each fetcher's instructions.

- **`azure_defender_plans` 0.3.0: security contacts.** The subscription's Defender for
  Cloud security contacts: notification addresses, whether a phone is set, whether
  alert notifications are on and from which minimal severity, and role-based
  notification. `results.security_contacts` is null (and the run fails) when the list
  could not be read, and empty when there are none. Maps to KSI-MLA-RVL as well.
  The contacts are read over raw ARM at api-version 2020-01-01-preview, because
  Azure Government offers only that and 2017-08-01-preview and answers with a bare
  JSON list that azure-mgmt-security 7.0 cannot deserialize (seen on a live run);
  both a bare list and a value page are accepted.
- **`azure_vm_hardening_status` 0.3.0: OS patch settings.** Every VM and scale set
  reports `patch_settings` (OS, patch mode, assessment mode, bypass of platform safety
  checks on a user schedule) with the derived `automatic_patching` (AutomaticByPlatform
  or AutomaticByOS; `patch_modes` tells Azure-orchestrated from in-guest Windows
  Update) and
  `assessment_automatic`, both null when Azure returned no patch mode (never read as
  Manual). The summary counts automatic, manual-or-image-default and unknown
  for VMs and scale sets.
- **`azure_aks_cluster_configuration` 0.3.0: node security per agent pool.** Each
  pool now reports `enable_fips` (the FIPS-enabled node image), `node_image_version`,
  Trusted Launch (`secure_boot_enabled`, `vtpm_enabled`) and `ssh_access`. Each is
  null, not false, when Azure did not return it; the summary counts FIPS-enabled,
  FIPS-disabled and unknown pools apart, and `all_agent_pools_fips` is null until
  every pool has answered (and when there are no pools).
- **`azure_entra_app_registrations` 0.2.0: each credential's issued lifetime.** Every
  secret and certificate gets `lifetime_days` (end date minus start date, null when
  either is missing or the end precedes the start) and `issued_beyond_approved_lifetime`.
  A credential counts as beyond the interval when its lifetime, less any 29 February in
  its span, exceeds it; one with a start date and no end date counts too, as it never
  expires. The summary adds `credentials_issued_beyond_approved_lifetime`,
  `credentials_without_lifetime` and `approved_lifetime_days`; both counts read null
  after a failed or partial applications read, and the first also while any verdict is
  unknown. The interval is the new `approved_lifetime_days` config field
  (`AZURE_ENTRA_APPROVED_CREDENTIAL_DAYS`), default 365 (a convention: FedRAMP KSI-SVC-ASM
  asks for regular rotation and sets no number), capped at 3650; a value that isn't a whole
  number from 1 up fails the run as `bad_config`. No new calls.

- **Qualys issue reports:** `qualys_vmdr_vulnerability_findings` collects
  complete scoped VMDR detections with mandatory KnowledgeBase and QVS/CISA
  enrichment. `qualys_stig_compliance_report` collects all evaluated postures
  for each selected STIG policy, preserving results and exceptions. Both use
  documented CSV intake contracts, complete pagination, and atomic report
  publication; setup and synthetic examples live under `fetchers/qualys/`.

- **`azure_entra_mfa_status` 0.4.0: a phishing-resistant count.** Each user gets
  `is_phishing_resistant`, true when `methods_registered` holds a FIDO2 security key,
  a passkey (synced or device-bound), Windows Hello for Business or a macOS platform
  credential (the same set `azure_entra_emergency_accounts` uses). Synced passkeys
  count because Microsoft treats them as phishing-resistant credentials
  (https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-authentication-passkeys-fido2). Certificate-based authentication
  isn't visible in the registration report, so a certificate-only user counts as without.
  The summary adds
  `phishing_resistant_enabled_users`, `phishing_resistant_coverage_percentage`,
  `phishing_resistant_admin_users`, `phishing_resistant_admin_coverage_percentage`
  and `admin_users_without_phishing_resistant`. They read null when the
  registration report can't be read, the admin ones also when role membership
  can't. `is_passwordless_capable` is unchanged and still counts Authenticator phone
  sign-in, which isn't phishing-resistant; the description no longer calls it that.

- **`aws_organizations_scp` can record the SCPs that apply to each account.**
  Set `effective_scp_accounts` (env `SCP_EFFECTIVE_ACCOUNTS`) to comma-separated
  account IDs, or `all`. For each account the fetcher records
  `EffectiveScps: [{AccountId, IsManagementAccount, Status, Reason, Path,
  Policies}]`, each policy tagged with the level it is attached to. A named
  account walks `list-parents` up to the root. `all` walks the organization from
  the root down, two calls per root or OU, so the cost does not grow with the
  number of accounts. It reuses the targets already collected, so a full read
  adds only the parent lookups. An account that cannot be read gets its own
  status and does not stop the others. Off by default.

- **`azure_backup_vault_protection`** (`EVD-AZURE-BACKUP-VAULT-PROTECTION`): every
  Backup vault (Microsoft.DataProtection, the vault type `azure_backup_recovery_status`
  does not read) with its vault store redundancy, soft delete, immutability,
  cross-region restore and Resource Guard settings; each policy's backup interval
  and longest retention against a threshold (default 30 days); and each backup
  instance's protection state, protection error and newest recovery point, judged
  against a window (default 48 hours), twice its policy's own interval
  (`recovery_point_overdue`) and an optional recovery point objective. Recovery
  points are read within a lookback (default 35 days) with a date filter, and
  without one when the cloud refuses it. Operational (continuous) blob backup,
  which lists no recovery points, is reported as not applicable rather than as not
  backed up. The API version is the newest stable one the cloud lists at or below
  2025-07-01, so Azure Government runs without a pinned variant. A failed vault,
  policy or instance list leaves the counts that depend on it null, not 0, and an
  instance whose retention can't be read leaves `retention_threshold_percentage`
  null. Reader is enough.
- **`azure_zone_redundancy`** (`EVD-AZURE-ZONE-REDUNDANCY`): one Resource Graph
  query over scale sets, VMs, disks, AKS clusters (per node pool), application
  gateways, load balancers (per frontend, public ones through their public IP),
  public IPs, NAT gateways, firewalls, Bastion hosts, Redis caches, storage
  accounts, App Service plans, Backup and Recovery Services vaults, Cosmos DB
  accounts (per replica), PostgreSQL and MySQL flexible servers and SQL databases,
  each classified zone_redundant, zonal, regional, mixed or unknown, with a
  geo-redundancy flag where the service has one. The subscription's region list
  gives each region's availability zones and paired region, so the summary
  measures zone redundancy only against resources of a type that has a
  zone-redundant mode (not single VMs, disks, NAT gateways or Basic SKUs) in regions
  that have zones, and reports the regions in use, `multi_region`, and the resources
  sitting in regions with no zones. A failed Resource Graph query leaves every
  count from the resources null, not 0. Reader is enough.
- **`azure_firewall_configuration`** (`EVD-AZURE-FIREWALL-CONFIGURATION`): every
  Azure Firewall and Firewall Policy with its rule collection groups and rules
  (the classic rule collections on a firewall without a policy too), the policy
  chain a firewall inherits through base policies, threat intelligence mode,
  IDPS, TLS inspection, DNS proxy, management IP configuration, public and
  private IPs, and which rule and threat log categories its diagnostic settings
  export. Flags allow-all network rules, allow-any-FQDN application rules and
  DNAT rules to port 22 or 3389 (published or translated) or from any source,
  counts rules from a policy in another subscription that a firewall here uses,
  and judges per firewall
  whether its rules filter egress: no network rule open to any destination on
  every port, whatever its source (`egress_open_network_rules`, so a rule from
  10.0.0.0/8 counts), and no any-FQDN application rule, so a firewall with no
  rules counts, since Azure Firewall
  denies whatever no rule allows. Routing is not checked here
  (`azure_vnet_egress_routing` reports it). A failed firewall or policy list
  leaves the counts that depend on it null, not 0. A policy or base policy in another
  subscription is read when the credential may; otherwise that firewall's rule
  and setting fields read null, never false. Resource exclusions apply to
  firewalls and policies. KSI-CNA-RNT, CNA-ULN, CNA-MAT, MLA-LET.
- **`azure_bastion_configuration`** (`EVD-AZURE-BASTION-CONFIGURATION`): every
  Bastion host's SKU, scale units, shareable links, IP connect, native client
  tunneling, file copy, copy-paste, Kerberos, session recording, private-only
  mode, IP allow-list, zones, whether its subnet has a network security group and
  whether BastionAuditLogs is exported; and for every virtual machine whether a
  Bastion reaches it in its own virtual network or through a connected peering
  whose link on the Bastion's side allows virtual network access (Developer SKU
  hosts do not reach peered networks), including Bastion hosts in a peered
  subscription when the credential may list them. Only hosts in the Succeeded
  state with a known SKU count as a path. A path that cannot be decided reads
  unknown and nulls the coverage counts, and unread interface data nulls the
  public IP and path counts. A failed host or machine list leaves its counts
  null, not 0. KSI-CNA-RNT, CNA-MAT, MLA-LET.
- **`azure_resource_locks`** (`EVD-AZURE-RESOURCE-LOCKS`): every management lock
  in the subscription with its level, scope and scope kind, and for each resource
  of a protected type (Log Analytics workspaces, Backup vaults, Recovery Services
  vaults, key vaults and storage accounts by default; `AZURE_LOCK_PROTECTED_TYPES`
  overrides, accepting nested types such as `microsoft.sql/servers/databases`;
  an entry that is not provider/type, or a setting with no entry, fails the run as
  `bad_config`, and a type that matches nothing is listed in
  `protected_resource_types_unmatched`) whether a CanNotDelete or ReadOnly lock on
  the resource, its resource group or the subscription is in effect. Lock fields
  read null when the lock list was not read. KSI-MLA-ALA, RPL-ABO, CNA-DFP.

- **`azure_pim_activations`** (`EVD-AZURE-PIM-ACTIVATIONS`): Azure resource PIM
  activity on the subscription. Every role assignment schedule request Azure
  still holds at the subscription and below (self-activations, admin
  assignments, extensions, renewals and removals) with its requester, role,
  scope, requested duration, justification, ticket, approval and outcome, and
  the activations in force now. Counts self-activations by role, scope level
  and outcome, those without a justification, ticket or approval, activations
  of Owner, Contributor, User Access Administrator and RBAC Administrator,
  admin assignments that grant standing access, and the oldest and newest
  request seen. A tenant without PIM (a 400 with the error code
  AadPremiumLicenseRequired or TenantNotOnboarded) reports `pim_available`
  false rather than failing; any other failed list leaves its counts null and
  fails the run, and `pim_available` is null when both lists fail. Reader is
  enough. KSI-IAM-JIT, CMT-LMC.
- **`azure_defender_assessments` 0.4.0: days open and past-SLA counts.** Each
  Unhealthy assessment reports `days_open` (from `status_change_date`, null when
  missing; it starts again at 0 when a finding turns Healthy and then Unhealthy
  again), its `sla_days` and `past_sla`. SLA days per severity come from
  `sla_days_high` / `sla_days_medium` / `sla_days_low` (`AZURE_DEFENDER_SLA_DAYS_*`,
  default 30 / 90 / 180; an invalid value fails the run as `bad_config` and has no
  default fallback). The summary adds `sla_days_by_severity`,
  `unhealthy_past_sla_by_severity`, `unhealthy_past_sla_count` and
  `unhealthy_days_open_unknown_count`. The two past-SLA counts are null, never 0,
  when the assessment list or the Resource Graph severity read failed, a severity's
  SLA days are invalid or a needed date is missing. When any Unhealthy finding took
  its severity from the catalogue, every severity's count and the total are null.
- **`azure_change_work_items`** (`EVD-AZURE-CHANGE-WORK-ITEMS`), a comparator:
  matches each Azure change made outside a pipeline in `azure_change_provenance`
  (by default, direct edits and ARM deployments a person ran) to the
  `azure_devops_work_items` records that name its caller and cover the time it
  was made. Each change is `matched`, `ambiguous`, `unmatched`, `excluded` (a
  caller in `CHANGE_RECORD_EXCLUDED_CALLERS`), `application` (reported apart,
  needing no record), or `no_caller`. A callerless row takes its caller from the
  nearest named change to the same resource within 10 minutes, as
  `azure_change_provenance` takes its origin, or else from its deployment. The
  checked origins, record types, which people on an item count (by default its
  assignee, creator or closer), and the hours before creation and after
  finishing that an item covers are settings; an emergency type (default
  `Hotfix`) may be filed up to 72 hours after the change, and an item still
  open covers changes only up to `CHANGE_RECORD_OPEN_ITEM_DAYS` (30) days after
  it was created or last changed. The summary counts
  each status, overall and by origin, the changes without a record, recorded
  without approval and without an approved record, the approved changes whose
  non-emergency record that needs an approval was approved after the change, the
  changes read and the
  shortest change window read (`change_lookback_days`), so a narrow window
  can't pass as no changes, and `work_items_cover_changes`, false when the work
  items window starts too late for the earliest change. Only the record types in
  `CHANGE_RECORD_APPROVAL_TYPES` (by default, every one) need an approval: a
  change recorded only by items of other types counts as approved and is counted
  in `changes_recorded_approval_not_required`, each change and work item says
  whether it needs one (`approval_required`), and
  `approval_types_not_record_types` lists names that match no record type. Such
  a name fails the run with `bad_config`, since the type meant would need no
  approval: before anything is read when `CHANGE_RECORD_TYPES` is set, and
  otherwise after the comparison, whose file is still written.
- **`azure_change_provenance` 0.3.0: before and after values for direct edits
  and manual deployments.** Each such change carries `property_changes`, one
  entry per changed property from Resource Graph's `changes`. A shown entry has
  `path`, `previous_value`, `new_value` and `truncated`. A withheld one has only
  `path` and `withheld`, the reason, and never the value or anything derived
  from it.
  - Values are shown only for an allowlist of security settings and tags. The
    new `value_paths` setting adds to it: a pattern list (`type: patterns`) set
    in the manifest as `path:<glob>` items, such as `path:properties.siteConfig.*`
    or `path:*`, with `paramify manifest set-config`. Like the exclusion lists,
    it takes no `${env:}`. It is marked `exclusion: false`, so
    `paramify manifest exclude` and `unexclude` never edit it, and an exclude
    can't widen what's shown. A pattern without `path:` fails the run as
    `bad_config` and keeps no values. Any other path is
    withheld as `not_allowlisted`.
  - The secret check runs first, on every path, whatever the allowlist says. A
    value is withheld as `secret` when a path segment names a secret or
    free-form content (password, pass, passphrase, passcode, secret, token, any
    name ending in key or key<n>, pwd, pw, pin, uri or url, key data, key value,
    pfx, psk, connection string, authorization, headers, queries, body, env, app
    settings, args, custom data), compared without case, `_` or `-`. It is also
    withheld when the value, as written or URL-decoded (repeatedly, up to four
    times), looks like one: a secret word anywhere in its text
    (`name: DB_PASSWORD`, `Password123!`),
    `NAME_PASSWORD=`, `pin=`, `pw=`, `--password x`, `Basic`/`Bearer`
    credentials, a URL with a user, a JWT, a PEM private key, a short
    random-looking string, or a long key-like string. The built-in allowlist
    names specific paths, so a setting name such as `status` is shown only on its
    own resource path.
  - Two things can't be caught: a short password with nothing marking it, such
    as one alone in a tag, and, under `path:*`, free-form content whose names
    don't mark a secret (a generic parameter, setting or variable value, or a
    script). `path:*` shows whatever such content holds, so it is the
    operator's risk.
  - Values are cut at 200 characters, and a change lists at most 25 entries
    (`property_changes_truncated`). `property_value_counts` counts its values
    shown, not allowlisted and secret, over every changed property. Values that
    can't be read are null (unknown), not empty.
  - Only the newest `max_value_changes` such changes keep values
    (`AZURE_CHANGE_MAX_VALUE_CHANGES`, default 500, 0 for none). An invalid
    setting fails the run as `bad_config` and keeps none.
  - The summary adds `changes_with_property_values`,
    `changes_property_values_capped`, `changes_property_values_unknown`,
    `property_values_shown` and `property_values_withheld_by_reason`. Shown and
    withheld are null when any change's values couldn't be read, and all five are
    null when a change table couldn't be read. Changes with any other origin, and excluded changes, carry no
    values.
- **Pattern-list fields take `exclusion: false`.** It marks a `type: patterns`
  field that shows more as it grows, such as an allowlist.
  `paramify manifest exclude` and `unexclude` never pick it, even with
  `--field`, so an exclude can't widen it. Set it with `set-config` or in the
  manifest. Every existing pattern list keeps the default, `true`.
- **`azure_devops_service_connections`** (`EVD-AZURE-DEVOPS-SERVICE-CONNECTIONS`):
  how an Azure DevOps organization's pipelines hold their secrets, and which runs
  used each service connection. Per connection, once however many projects share
  it:
  - how it authenticates (`auth_method`: workload identity federation, managed
    identity, or a stored service principal secret or certificate, password,
    token, key, publish profile or kubeconfig) and whether it holds a stored
    credential (`null` when that can't be told, and listed in
    `service_connections_credential_unknown`);
  - its service principal (app) and tenant ids, exactly as Azure DevOps gives
    them, and for AzureRM its subscription or management group and creation mode;
  - whether every YAML pipeline may use it (`null` when a project's pipeline
    permissions couldn't be read);
  - its execution history over the lookback, read newest first: plan type (Build
    or Release), definition, run or release id, link, times and result, plus its
    last use and last pipeline run whenever they were. A release logs a record
    per stage; runs are counted once. The read stops early only once the whole
    first page is shown newest first, and looks for the last pipeline run at most
    5 pages past the window (`last_pipeline_run_search_stopped` when it stopped
    there). A shared connection's history is read once when it shows another
    project's runs, as it then isn't filtered by project.

  `service_principals` groups connections by tenant and app id, compared
  case-insensitively, with their pipeline runs: the join key from an Azure change
  made by that app to the run that made it. Variable groups record whether they
  are Key Vault-linked, how many secret variables they hold, and each linked
  secret's expiry; secure files are listed by name. Only the service principal
  and tenant ids are kept from a connection's authorization parameters, and its
  URL is cut to scheme and host; credentials, variable values and secure file
  contents are never written. Read-only PAT scopes: Service Connections, Variable
  Groups, Secure Files, Build (pipeline permissions), and Project and Team; or an
  Entra identity with Reader on the service connections and the Library. Azure
  DevOps lists only the connections the identity holds a role on, and refuses
  nothing for the rest, so `projects_with_no_service_connections_listed` names
  each project whose list came back empty.
- **Resource exclusions for Azure fetchers.** A shared helper,
  `fetchers/azure/_shared/resource_exclusions.py`, takes whole resources out of
  scope for resources outside the authorization boundary. Patterns are
  case-insensitive globs listed in the manifest, each with a prefix:
  `rg:` (resource group, read from the resource id when a record has no field
  for it), `location:` (region, compared without case or spaces; a record with no
  location never matches one) or `id:` (a resource id, which also covers the
  resource's children). A bare pattern or any other prefix fails the run. An
  adopter reads them from its `resource_exclusions` pattern list (see
  "Pattern-list config fields"), which can be set once for every adopter with
  `platforms.azure.config.resource_exclusions`. Its evidence keeps every excluded item in `results.excluded` with the
  pattern that matched, echoes the patterns, lists the ones that matched
  nothing, and counts each excluded kind and what stayed in scope
  (`in_scope_<kind>s`). Every verdict and count covers only what remains in
  scope, or reads null where a fetcher can't recount it (see `azure_policy_compliance`); cross-references (routing, endpoint targets, failover
  partners, egress paths) are still worked out against every record, so an
  in-scope item keeps its verdict. With no patterns set the output is unchanged
  apart from those empty, zero or total fields. Adopted by:
  - `azure_resource_inventory` 0.3.0: resources by resource group, region or id.
    An excluded resource leaves every count, the by-type and by-location tallies
    (so the approved-regions check) and both coverage verdicts. Defender
    assessments and policy states are joined against the whole inventory first,
    then any about an excluded resource or its children leave every Defender and
    Policy count.
  - `azure_residual_resources` 0.2.0: orphaned resources (an empty resource group
    through its own id) and role assignments by their scope (they carry no region,
    so only `rg:` and `id:` reach them). Orphans and deleted principals are still
    found against every resource and assignment; federated credentials are read
    only for in-scope identities.
  - `azure_defender_assessments` 0.3.0: each assessment follows the resource it is
    about, by resource group or id. Assessments carry no region, so `location:`
    never matches one; subscription-level ones and on-premises machines stay.
  - `azure_policy_compliance` 0.3.0: non-compliant states and remediation
    deployments follow their resource, and assignments and remediation tasks their
    own scope. 30-day history pairs follow their resource (group, region or id)
    and are dropped before recurrence is read. Excluded states and deployments
    don't count toward their list limits and get no further reads, and excluded
    tasks no deployment read. The non-compliant side (resource and policy counts,
    each assignment's non-compliant counts, `is_compliant` and failing members,
    and `non_compliant_assignments` / `compliant_assignments`) and the remediation
    deployment totals are recounted over the in-scope lists, and read null when
    a list is cut short or a read for it fails. The service can't split its
    compliant side by resource, so with patterns set `compliant_resources`,
    `resources_evaluated` and `resource_compliance_percentage` (summary), and each
    assignment's `compliant_resources` and `compliance_percentage`, read null,
    and the by-state maps keep only their `NonCompliant` entry. No record mixes
    in-scope and subscription-wide counts, so there is no
    `service_counts_include_excluded_resources` field.
  - `azure_key_vault_configuration` 0.3.0: key vaults; an excluded vault's
    diagnostic settings are not read.
  - `azure_key_vault_key_rotation` 0.3.0: key vaults and App Service certificates;
    a vault's keys, secrets and certificates leave with it. App Service
    certificates still read Key Vault auto-renew from every vault.
  - `azure_storage_encryption_status` 0.3.0: storage accounts, whose service
    properties, geo-replication stats and containers are then not read; an `id:`
    pattern can also take a single blob container out of an in-scope account.
  - `azure_backup_recovery_status` 0.2.0: Recovery Services vaults, whose backup
    policies and protected items are then not read, and protected items in
    in-scope vaults; an item also leaves when an `rg:` or `id:` pattern matches
    the resource it protects. A vault whose items all leave stays in scope. The
    instructions move to plain lines.
  - `azure_sql_managed_instance_configuration` 0.2.0 and
    `azure_sql_managed_instance_encryption` 0.2.0: managed instances; an excluded
    instance's settings and databases are not read. An in-scope instance's audit
    logs still count when their destination is excluded.
  - `azure_sql_managed_instance_backups` 0.2.0: managed instances and instance
    failover groups. A group leaves only when every instance it pairs is out, so
    an in-scope instance's verdict holds when its partner is excluded. Excluded
    instances get no database reads, and a failed failover-group listing at a
    resource group and region holding only excluded instances is a warning, not
    a failure.
  - `azure_app_service_configuration` 0.4.0: web apps; an out-of-scope app gets
    none of the per-app reads.
  - `azure_app_service_plans` 0.2.0: plans and the web and function apps on them.
    A plan a pattern matches stays in scope, in every plan-level count, while an
    in-scope site runs on it. `number_of_sites` counts the in-scope sites listed
    under the plan, not Azure's own count.
  - `azure_app_service_backups` 0.2.0: web apps, function apps and deployment
    slots (a slot follows its app), taken out before the Resource Graph inventory
    check and the backup reads. Their counts are `boundary_excluded_web_apps`,
    `boundary_excluded_function_apps` and `boundary_excluded_deployment_slots`
    (null when the list that shows them failed); `excluded_function_apps` and
    `excluded_deployment_slots` keep their meaning and now count only in-scope
    items this fetcher doesn't assess.
  - `azure_app_service_deployments` 0.2.0: web apps, function apps and
    deployment slots (a slot follows its app), taken out before the per-app
    reads, so an excluded app's slots are neither read nor compared with
    production. Each Activity Log deployment request is put on the site of the
    event naming its requester first; one on an excluded app or slot, or on a
    site the run didn't list whose resource group or id a pattern matches,
    leaves every count, and `results.activity_log.requests_on_excluded_sites`
    counts it. A swap between in-scope production and an excluded slot counts
    once, on the side whose event names the requester. As in `azure_app_service_backups`, the counts are
    `boundary_excluded_web_apps`, `boundary_excluded_function_apps` and
    `boundary_excluded_deployment_slots`; `excluded_function_apps` keeps its
    meaning and now counts only in-scope sites that aren't web apps.
  - `azure_network_security_groups` 0.4.0: network security groups, virtual
    networks (with their subnets) and network interfaces; a NIC also leaves with
    the virtual network its subnets sit in, or with a subnet an `id:` pattern
    names (that subnet still counts in `total_subnets` and `subnets_with_nsg`).
  - `azure_private_endpoint_configuration` 0.2.0: private endpoints, which then
    get no zone group, Resource Graph or scope reads; an in-scope endpoint to an
    excluded resource keeps its verdicts, and that resource still counts in
    `total_target_resources` and `target_resources_*`.
  - `azure_private_dns_zone_configuration` 0.3.0: private DNS zones (global, so
    `rg:` and `id:` only) with their links and record sets. Every zone is still
    read in full.
  - `azure_vnet_egress_routing` 0.2.0: virtual networks, subnets, route tables,
    network interfaces, Azure Firewalls and Virtual WAN hubs; a subnet leaves with
    its VNet and a NIC with its subnet. A firewall's `routed_workload_subnets`, a
    route table's `associated` and a VNet's `subnet_count` leave excluded subnets
    out. Peerings are still read for excluded VNets.
  - `azure_log_analytics_workspaces` 0.2.0: workspaces; an excluded workspace's
    tables, data exports and solutions are not read, and excluding the Sentinel
    workspace reads `sentinel_onboarded` false.
  - `azure_resource_diagnostic_settings` 0.3.0: every inventoried resource;
    excluded resources aren't read, and an in-scope resource is still checked at
    an excluded destination workspace. `resources_enumerated` still counts
    everything Resource Graph returned.
  - `azure_alert_rules` 0.2.0: alert rules, action groups and alert processing
    rules; routing is still worked out against every action group and processing
    rule, and another subscription's action group is read only when an in-scope
    route needs it. Metric and smart detector rules carry the location `global`
    and action groups and processing rules none, so `location:` reaches only log
    search rules.
  - `azure_policy_assignments` 0.4.0: policy exemptions, by the scope they were
    made at (`rg:` and `id:` only; exemptions carry no region). Assignments stay.

  Fetchers whose records point at resources rather than list them drop the
  records whose subject is excluded. These records carry no region, so only
  `rg:` and `id:` reach them:
  - `azure_change_provenance` 0.2.1: changes by their target resource or its
    resource group; changes to the subscription itself stay. Every change is
    attributed against every change and deployment first, so an in-scope change
    keeps an origin it took from an excluded one; then every count and
    breakdown covers in-scope changes. `deployments_in_history`,
    `resource_groups_at_deployment_history_cap` and `results.deployments` still
    describe everything read. An excluded change keeps its caller, time and
    deployment in `results.excluded`, and `azure_change_work_items` 0.2.1 still
    lends that caller to a callerless in-scope change. `excluded_changes` and
    `in_scope_changes` read null when a change table couldn't be read.
  - `azure_rbac_role_assignments` 0.4.1: role assignments and PIM-eligible
    assignments by their scope when it is a resource group or a resource;
    grants on the subscription, a management group or the root stay. A grant on
    a user-assigned identity a pattern matches stays while that identity holds
    an active grant at an in-scope scope or on another identity kept this way,
    or couldn't be read (one ARM read per such identity, only when patterns set
    aside a grant on one), marked `kept_by_identity_rule` with the pattern,
    which counts as matched; a grant on the whole resource group still leaves. Each grant still takes its
    standing from the full PIM schedule list. The new `excluded_*` and
    `in_scope_*` counts read null when their list couldn't be read.
  - `azure_rbac_custom_roles` 0.2.1: a custom role leaves only when every
    assignable scope is a resource group or resource a pattern matches, listed
    with each scope and its pattern. `total_role_definitions` and
    `builtin_role_definitions` still count every role read.
    `excluded_custom_roles` and `in_scope_custom_roles` read null when the role
    list couldn't be read.
  - `azure_monitor_fired_alerts` 0.2.1: alert rules by their own resource group
    or id, and fired alerts by their target resource; alerts on the
    subscription stay. An excluded alert's history is not read, and it leaves
    every count and each rule's `fire_count`, `last_fired_at` and
    `open_alerts`; an in-scope alert fired by an excluded rule still counts.
    `all_alerts_listed` still compares every alert listed with Azure's own
    total, and `alerts_summary_total` reads null with patterns set. Like the
    other rule and alert counts, the new rule counts read null when a rule list
    couldn't be read, and the alert counts when the alert list couldn't.
  - `azure_activity_log_alerts` 0.3.0: activity log alert rules, action groups
    and alert processing rules. Rules carry the location Global, so
    `location:` reaches a rule only as `location:global`. Both coverage maps
    and the routing counts cover in-scope rules; routing is still worked out
    against every action group and processing rule, and another
    subscription's action group is read only when an in-scope route needs it.
    A kind's `in_scope_*` and `excluded_*` counts read null when its list
    couldn't be read.
  - `azure_log_analytics_deletion_rights` 0.2.0 and
    `azure_log_analytics_query_audit` 0.2.0: workspaces, which then get no
    role-assignment, diagnostic-setting or LAQueryLogs reads. An in-scope
    workspace keeps every assignment that applies at it, and one auditing to an
    excluded workspace is still queried there.
  - `azure_log_storage_immutability` 0.2.0: storage accounts, whose containers
    are then not read; an `id:` pattern can take a single log container out of
    an in-scope account. `storage_accounts_scanned` counts in-scope accounts.
    The four new counts read null when the account list couldn't be read.
  - `azure_sentinel_analytics_rules` 0.3.0, `azure_sentinel_automation_rules`
    0.2.0, `azure_sentinel_data_sources` 0.3.0 and `azure_sentinel_incidents`
    0.3.0: workspaces, taken out before their Sentinel onboarding is read, so
    an excluded workspace gets no reads and isn't counted in
    `workspaces_without_sentinel`. Incidents are never dropped by the entities
    they name. The shared `run_workspaces` and `discover_workspaces` take the
    exclusions for this. A workspace that `SENTINEL_WORKSPACES` names and a
    pattern takes out fails the run as `bad_config`, and stays listed under
    `results.excluded`; this applies to the two Log Analytics fetchers too.
    In `azure_sentinel_incidents` the incident counts then read null, as when
    a named workspace isn't found.
    In these six fetchers, `in_scope_workspaces` and `excluded_workspaces`
    read null when the workspace list couldn't be read.
  - `azure_service_log_records` 0.2.0: App Service apps and slots, and SQL
    managed instances, which get no diagnostic-setting, slot or database reads;
    records about them count toward nothing. Workspaces are not taken out on
    their own: an in-scope app sending to a workspace in an excluded group is
    still read there. App dependency rows are keyed by Application Insights
    component, not app, and are not split. The app and instance counts read
    null when their list couldn't be read.
  - `azure_app_gateway_backend_tls` 0.2.0 and `azure_app_gateway_tls_listeners`
    0.2.0: application gateways, with their backend settings or listeners. The
    Resource Graph completeness check still compares the full gateway list.
  - `azure_app_gateway_waf` 0.2.0: application gateways (with their listeners)
    and WAF policies. An in-scope listener whose policy is excluded keeps its
    WAF verdict; only the policy leaves the policy list and counts.
  - `azure_ddos_protection` 0.2.0: public IPs, DDoS protection plans and
    virtual networks. Protection is still worked out against every plan and
    network, so an in-scope public IP protected through an excluded network or
    plan keeps its verdict; a network's attached-IP counts cover in-scope IPs.
  - `azure_network_flow_logs` 0.2.0: Network Watchers, flow logs, virtual
    networks and subnets. A flow log leaves only on an `id:` pattern naming it
    or with an excluded target (`target_matched`); excluding its watcher, or
    the watcher's resource group, keeps it in scope. A subnet leaves with its
    network, and a network whose subnets are all excluded leaves too
    (`subnets_matched`). Coverage is still judged against every flow log. A
    run that read nothing (no subscription, or no client) now reports the
    virtual network figures null and `virtual_networks_read` false, as a
    refused network list already did.
  - `azure_virtual_wan_configuration` 0.2.0: virtual WANs, hubs, hub VPN
    gateways (with their connections), VPN sites, point-to-site gateways and
    VPN server configurations. A hub and a VPN site also leave with their WAN,
    and a hub's gateways with the hub.
  - `azure_vpn_gateway_configuration` 0.2.0: virtual network gateways,
    connections and local network gateways. A connection also leaves with its
    gateway (`gateway_matched`) and gets no status read; a connection to an
    excluded second gateway or local network gateway keeps its verdict.
  - `azure_dns_configuration` 0.6.0: public and private DNS zones (global, so
    `rg:`, `id:` or `location:global`), with their record sets and virtual
    network links, which are then not read. Record-set `scope_exclusions` apply
    to the zones left in scope. An alias record or link in an in-scope zone
    still counts when what it points at is excluded.
  - `azure_front_door_tls` 0.6.0 and `azure_front_door_waf_coverage` 0.6.0:
    Front Door profiles (global), with their endpoints, routes, custom domains,
    rule sets, secrets, security policies and diagnostic settings, which are
    then not read. `scope_exclusions` apply to the profiles left in scope, so a
    scope pattern that matched only an excluded profile's hosts reads
    unmatched. WAF policies are not taken out in coverage: an in-scope host
    whose policy a pattern matches keeps its verdict.
  - `azure_front_door_waf_policies` 0.2.0: Standard and Premium WAF policies
    (global). A policy linked to an excluded profile still reads `associated`,
    and `skipped_policies_by_sku` still counts every classic policy.
  - `azure_front_door_origins` 0.8.0: Front Door profiles (global), with their
    origin groups, origins and health; their metrics aren't read. Production
    apps also leave by their own resource group, region or id
    (`excluded_production_apps`). An in-scope origin whose back end is excluded
    stays and keeps every verdict. An excluded profile's routes are still read,
    so an in-scope app it fronts stays behind Front Door, but, as with an
    out-of-scope route, an excluded profile can't vouch for an app that admits
    its Front Door id.

  In the application gateway, DDoS, flow log, Virtual WAN, VPN gateway, DNS and
  Front Door fetchers, a kind's `excluded_*` and `in_scope_*` counts read null,
  not 0, when its list couldn't be read.

  - `azure_cosmosdb_configuration` 0.2.0: database accounts.
  - `azure_databricks_workspace_configuration` 0.2.0: workspaces.
  - `azure_managed_redis_configuration` 0.2.0: Redis Enterprise clusters; their
    databases leave with them and are not read.
  - `azure_redis_cache_configuration` 0.2.0: caches, which then get no firewall,
    access-policy, patch-schedule, linked-server or diagnostic reads.
  - `azure_mysql_configuration` 0.2.0: flexible servers, whose parameters are
    then not read.
  - `azure_postgresql_configuration` 0.2.0: flexible servers; their parameters,
    firewall rules and Entra administrators are not read.
  - `azure_sql_encryption_status` 0.2.0: logical servers, whose databases leave
    with them; an in-scope server whose key sits in an excluded vault keeps its
    verdict.
  - `azure_sql_server_configuration` 0.2.0: logical servers; their firewall
    rules and audit, alert and vulnerability settings are not read. An in-scope
    server auditing to an excluded destination keeps its verdict.
  - `azure_data_services_configuration` 0.2.0: Mongo vCore clusters, Data
    Explorer clusters and Event Hubs namespaces; their firewall rules,
    databases, principals, event hubs and authorization rules are not read.
  - `azure_aks_cluster_configuration` 0.2.0: managed clusters, with their agent
    pools.
  - `azure_container_registry_configuration` 0.2.0: registries, which then get
    no diagnostic-settings reads.
  - `azure_container_workloads_configuration` 0.2.0: Container Apps
    environments, apps and jobs, and container groups; an app or job also
    leaves with its environment (`environment_matched`, with `matched_id`).
  - `azure_function_app_configuration` 0.2.0: function apps, which then get no
    configuration, key or app-setting reads.
  - `azure_vm_hardening_status` 0.2.0: virtual machines and scale sets, which
    then get no extension or instance reads. A virtual machine also leaves
    with its scale set (`scale_set_matched`, with `matched_id`).
  - `azure_disk_encryption_status` 0.2.0: managed disks; a disk encryption set
    in an excluded group doesn't change an in-scope disk's verdict.
  - `azure_api_management_configuration` 0.2.0: services, with their APIs,
    products, backends, hostnames and certificates, none of them read.
  - `azure_managed_identity_configuration` 0.2.0: user-assigned identities, and
    system-assigned identities whose resource a pattern matches (the identity
    query now also returns the resource's location). Excluded identities get no
    federated-credential or Graph reads; an in-scope identity keeps every
    attachment and role assignment, even at an excluded scope. An identity a
    pattern matches stays in scope while it holds an Azure role at an in-scope
    scope or on a user-assigned identity kept this way, as an App Service plan
    stays while an in-scope site runs on it, and its record carries
    `kept_by_identity_rule` with the pattern. If the role-assignment list
    couldn't be read, every identity a pattern matches stays that way.

  In the seventeen fetchers above, from `azure_cosmosdb_configuration` on, a
  list that couldn't be read leaves the `in_scope_*` and `excluded_*` counts of
  its kind null, not 0.

  The same for the two AI fetchers below. Their `resource_exclusions` is a
  `type: patterns` list in the manifest (`rg:`, `location:` or `id:`, never bare,
  each pattern with an optional reason), like the fields above.
  - `azure_ai_hub_configuration` 0.2.0: hubs, projects and other Machine
    Learning workspaces; an excluded workspace's connections, datastores,
    endpoints, computes and diagnostic settings are not read, and every project
    of an excluded hub leaves with it (named in `matched_id`). A workspace list
    that could not be read (refused, or no credential or subscription) makes
    every count null, `in_scope_*`, `excluded_*` and `total_*` included, rather
    than 0.
  - `azure_ai_services_configuration` 0.2.0: AI services accounts and AI Search
    services; an excluded account's deployments, content filter policies,
    projects, connections and diagnostic settings are not read. An `id:` naming
    a project under an account matches nothing. An account or search service
    list that could not be read (refused, or no credential or subscription)
    makes the counts of that kind null, not 0.
- **`azure_entra_pim_assignments`** (`EVD-AZURE-ENTRA-PIM-ASSIGNMENTS`) — Privileged
  Identity Management for Entra ID directory roles: who is eligible to activate
  each role, every active assignment marked `permanent`, `time_bound` or
  `pim_activated`, and each privileged role's activation rules (MFA or an
  authentication context, justification, approval and `activation_approver_sets`,
  the users and groups named as approvers, maximum activation hours) and whether
  it allows permanent eligible or active assignments. Privileged counts take
  direct grants of privileged roles held tenant-wide, as
  `azure_entra_privileged_roles` does; grants scoped below the tenant are counted
  apart in `privileged_assignments_scoped_below_tenant`. A privileged grant with no
  scope at all could be tenant-wide, so it makes those counts null rather than
  clean. A tenant without Entra ID P2 reads
  `pim_available: false`, keeps the role names, skips the other PIM reads, and the
  run succeeds; only Graph's `AadPremiumLicenseRequired` code on the first PIM read
  counts as that, and any other refusal is a failure. When any read fails the
  summary gives no figures, so a denied read never reads as zero standing admins,
  and a failed role-definitions read leaves `is_privileged` null. A holder whose
  type wasn't returned, a privileged role's policy missing a rule, or a held
  privileged role with no policy (`privileged_roles_without_policy`) makes the
  matching user count or role lists null rather than clean. Needs
  `RoleManagement.Read.Directory`.
- **`azure_service_availability`** (`EVD-AZURE-SERVICE-AVAILABILITY`) — when each
  App Service app (web and function apps) and SQL Managed Instance was
  unavailable, from its Resource Health history over a lookback of up to 30 days:
  every Unavailable, Degraded and Unknown period with start, end, length, cause
  and the Azure incident Resource Health links to it, availability over the hours
  Resource Health knew about (with counts of resources it leaves out or only
  partly covers), and a rollup per region. A resource with no known hours has
  no outage figures. Periods the customer started (stop, restart, scale) are
  listed but are not outages; one with an outage directly on both sides, such as
  a restart during an outage, is part of that outage, and one at an outage's
  start or end is its own period. With
  `recovery_time_objective_hours` set, each resource's longest outage is checked
  against it; an Unknown period longer than the objective, or an outage that runs
  past it with the Unknown time touching it, leaves the verdict unknown. An
  objective or lookback that is not a number above 0 (nan and inf included)
  fails the run as `bad_config`; a lookback past 30 is read as 30, and the value asked for is
  kept as `settings.lookback_days_requested`.
  Front Door Standard/Premium profiles are read too, but Resource Health judges a
  profile by whether its origins answer health probes, so their periods are
  reported as origin probe failures and never as outages. For apps, the health
  check path and hourly `HealthCheckStatus` results; stopped apps get no verdict.
  A failed or refused read leaves availability unknown, never available, and fails
  the run; a failed list leaves every count over that resource type null. Takes
  `resource_exclusions`. Front Door origin health per region stays
  in `azure_front_door_origins`, and Service Health events in
  `azure_service_health_advisories`.
- **`azure_service_log_records`** (`EVD-AZURE-SERVICE-LOG-RECORDS`) — whether App
  Service HTTP logs and SQL Managed Instance audit events actually reach Log
  Analytics, read from the records: per app and slot, its state, the
  AppServiceHTTPLogs records over the lookback, the last one, status classes, hosts
  and top client IPs; per managed instance, the SQLSecurityAuditEvents that arrived,
  actions, events per database, and the principals that signed in, split into Entra
  principals and SQL logins, with names seen only in failed logins counted but not
  listed; per app role, its AppDependencies targets; and each table's interactive
  and total retention. Stopped apps are left out of the arrival percentage and
  of the count of apps without records.
  Basic and Auxiliary tables are not queried, and a refused or deleted workspace
  reads unknown or false without failing the run. Each query is guarded alone, so a
  failed one leaves only its table unread; the dependency query is best-effort.
  Counts that couldn't be read are null, and client-supplied text (hosts, methods,
  principal and database names) is emitted only when it is a plain name.
- **`azure_monitor_fired_alerts`** (`EVD-AZURE-MONITOR-FIRED-ALERTS`) — every
  Azure Monitor alert fired in the last 30 days (the time Azure keeps them): rule,
  severity, signal type, monitor condition, alert state, and fired, resolved and
  last-modified times. Each alert's state history gives `acknowledged_at` /
  `acknowledged_by`, `closed_at` / `closed_by` (with `closed_by_person` false for
  System), hours to acknowledge and close, and how many times its action groups ran
  or failed. A history that answers 404 or 403 reads unknown without failing the
  run, unless every history is refused, which fails it as not authorized. Every
  metric, log search, smart detector and activity log alert rule is listed with
  `fire_count`, `last_fired_at` and `open_alerts`, so enabled rules that never
  fired stand out (`enabled_rules_never_fired`); a rule that fired but is not in the
  subscription's rule lists is kept with `listed: false`. Built-in rules such as
  Azure Backup's and Service Health's get rule type `builtin` and are not counted as
  rules. `max_open_alert_age_hours` gives how long the oldest alert still open (New or
  Acknowledged) has been open, 0 when none is. The alert list is checked against Alerts Management's own summary total
  (`all_alerts_listed`). Counts and close times that need an alert list, a rule list
  or a history that wasn't read are null, never 0 or partial. Descriptions and
  comments are capped at 500 characters, marked when cut.
- **`azure_service_health_advisories`** (`EVD-AZURE-SERVICE-HEALTH`) — the
  Microsoft Service Health events reported to the subscription: service issues,
  planned maintenance, health advisories (retirements included) and security
  advisories, each with its status, level, impacted services and regions, impact
  start and end, published and last update times, recommended actions and the
  resources it names. The event list covers a lookback window
  (`AZURE_SERVICE_HEALTH_LOOKBACK_DAYS`, 180 by default and at most 180, because
  a 270-day window answers 502; one that is not a whole number above 0 fails the
  run as `bad_config`), and any older event Resource Graph still holds
  is added, read by its tracking id from 30 days before its last update; one
  the event API can't find is counted in `events_in_resource_graph_not_found`.
  When Resource Graph's events or one of those older events can't be read,
  every event count is null, since an older event can change any of them.
  The resources each event names come from
  Resource Graph, because the REST impactedResources list came back empty for
  the same events. Open follows Microsoft's own active rule, and Microsoft's
  `0001-01-01` "not set" time reads as null. A sensitive security advisory's
  summary and updates come from `fetchEventDetails`, and its resources from
  `listSecurityAdvisoryImpactedResources`. Reader has neither action, so without
  them those read unknown and the run does not fail. Takes
  `resource_exclusions`, applied to the resources an event names. Billing
  communications are left out. `_shared/azure_rest.py` gains `post` and
  `post_list` for ARM read actions sent as POST, and `get` takes query
  parameters.
- **`azure_devops_work_items`** (`EVD-AZURE-DEVOPS-WORK-ITEMS`): Azure DevOps
  work items that record changes and security work. The types that record
  changes (`AZURE_DEVOPS_WORK_ITEM_TYPES`, default `Change Request`) and the
  tags that mark security work (`AZURE_DEVOPS_WORK_ITEM_TAGS`, default
  `Security`) are set per manifest. Items changed in the last
  `AZURE_DEVOPS_LOOKBACK_DAYS` (default 90) are collected, along with every
  selected item still open. Per item it records:
  - type, state and its category, priority, severity, tags, owner, and the
    created, changed, closed and planned dates;
  - the state history, with each move's reason;
  - the approval in effect, with who and when: the first move into an
    `AZURE_DEVOPS_APPROVAL_STATES` state, or the first comment matching
    `AZURE_DEVOPS_APPROVAL_PATTERN` (default: a line starting "Approved" with
    no question mark; quoted text is left out), since the last withdrawal. A
    move back to a state before the approval states, or to a state or with a
    reason naming Rejected, withdraws the approvals before it. Only the
    comment's author and time are kept;
  - whether the item's creator gave that approval;
  - its linked TFVC changesets, Git commits, pull requests, builds and parent,
    child and related items.

  Linked changesets are read for their date and author, and each project's
  states for the types collected are recorded, naming any item state its type
  no longer defines. A finished change item is one in a Completed state; a
  Removed one is not. The summary lists
  finished change items without approval or a linked change, items approved by
  their creator, items changed before approval or approved by the change's
  author, and open, overdue, high-priority and unassigned security items. Git
  commits and pull requests aren't read, so the two change checks count the
  approved items they cover (`change_items_linked_changes_checked`) and read
  null when any approved item with linked changes isn't covered: it links a
  Git commit or pull request, or a changeset that couldn't be read. An item
  the query listed but the batch read didn't return is a failure. A summary
  field whose read failed is null. Read-only PAT scopes: Work Items, Code, and
  Project and Team; or an Entra identity that is a reader in each project.
- **`azure_devops_identities`** (`EVD-AZURE-DEVOPS-IDENTITIES`): who can sign in to
  an Azure DevOps organization and who holds its administrative groups. It records:
  - every user, service principal and service identity, with access level,
    origin, member or guest type, date added and last access (from user
    entitlements);
  - every group with its direct members, and each identity's direct and
    inherited groups;
  - the effective members of Project Collection Administrators, Project
    Collection Service Accounts, Project Collection Build Administrators and each
    project's Project, Build, Release and Endpoint Administrators, with the path
    of nested groups to each and whether it is held only through an Entra group;
  - users inactive past `AZURE_DEVOPS_INACTIVE_DAYS` (default 90), counting a
    never-used account from the day it was added, and people deleted in Entra ID
    who are still in the organization.

  Azure DevOps memberships never expire; `entra_groups_granting_privilege` names
  the Entra groups to check for PIM. A summary field whose read failed is null,
  not 0 or empty. Read-only PAT scopes: Graph and Member Entitlement Management;
  or an Entra identity that is an organization member.
- **`azure_entra_dormant_identities`** (`EVD-AZURE-ENTRA-DORMANT-IDENTITIES`) —
  whether any dormant, never-used, guest or deleted user or service principal still
  holds an Entra directory role or an Azure role in the subscription. Lists each
  user holding a role, each dormant user and each guest with its creation date,
  last successful sign-in and roles (direct or through a group); the user counts
  come from every user. Also lists every role-holding service principal with its
  last sign-in as a client, and every deleted principal (a deleted group
  included) an Azure role assignment still names. Dormant is no successful
  sign-in in `ENTRA_DORMANT_DAYS` days (90 by default); an account or app created
  within that many days isn't dormant yet. Only this tenant's own apps read
  dormant with no sign-in as a client on record; managed identities and other
  tenants' apps without one read unknown, or not dormant if they are disabled.
  Without sign-in activity the users holding a role and the guests are still
  listed and the dormancy figures read null, and every count reads null when a
  read it needs was refused. If Microsoft Graph answers for another tenant than
  the subscription's, the run fails without reading the directory.
  `_shared/azure_rest.py` gains `graph_pages` and `graph_list` for paged Graph
  reads on v1.0 or beta.
- **FedRAMP Marketplace category: third-party vendor certification status.**
  Two credential-free-for-FedRAMP fetchers read FedRAMP's published
  marketplace data (data.json, the status changelog and the 20x CSO-PKG
  overviews) and report, per vendor package, whether it is certified, in
  process, ready, in remediation, delisted or unknown, its certification class
  (A–D, with where the class came from), impact level, latest status change and
  marketplace link. `fedramp_marketplace_vendor_certification_status` checks a
  configured `Vendor Name=PACKAGE_ID` list;
  `fedramp_marketplace_workspace_vendor_certification_status` checks the
  `COM_FEDRAMP_SYSTEM` elements in the Paramify workspace, matching them to
  listings by name. Both map to KSI-SCR-MIT and KSI-SCR-MON and write one
  combined file or one file per vendor (`output_mode`). Six validators ship
  with them: certified, certified-or-in-process, not delisted, not in
  remediation, package ID resolves, and feed fresh.

- **`azure_entra_emergency_accounts`** (`EVD-AZURE-ENTRA-EMERGENCY-ACCOUNTS`) —
  whether the only enabled users an MFA exclusion leaves without MFA are approved,
  monitored emergency (break-glass) accounts. Reads the enforced Conditional Access
  policies that require MFA or an authentication strength and resolves who each
  includes and excludes: directly, through a group (nested included), through a
  directory role or as a guest. A user an exclusion names counts as left without
  MFA unless browsers and mobile and desktop apps are each covered by a policy that
  makes MFA mandatory (no compliant device, terms of use or password-only strength
  as an alternative), targets all cloud apps with none excluded, has no other
  narrowing condition (risk, platforms, locations, device filter), includes them
  and doesn't exclude them; one policy can cover both client types, or two
  policies one each. Each
  policy records its client app types, and
  `legacy_authentication_blocked_for_all_users` says whether an enforced policy
  blocks legacy clients for all users. For each account named in
  `ENTRA_EMERGENCY_ACCOUNTS` it records its exclusions and coverage, its last successful sign-in, its registered methods
  (phishing-resistant flagged) and the enabled Microsoft Sentinel analytics rules
  and Azure Monitor log search alert rules in the subscription whose query names
  it by whole sign-in name or object id. A multi-factor certificate counts as
  phishing-resistant, as in `azure_entra_authentication_policy`, when the X.509
  method is enabled, multi-factor by default and applies to the account, and the
  account has certificate user ids. Every other excluded user is listed too.
  With no accounts named, the users excluded from every enforced MFA policy for
  all users are reported as candidates and none counts as approved. A summary
  field whose read failed is null, not 0; a failed preview listing of Sentinel
  rules, which holds near-real-time rules, doesn't fail the run but sets
  `preview_alert_rules_readable` false and adds a note. Microsoft Graph
  Policy.Read.All, Directory.Read.All and AuditLog.Read.All, and Reader on the
  subscription that holds the Sentinel workspace and the log search alert rules.
- **`azure_entra_groups`** (`EVD-AZURE-ENTRA-GROUPS`) — every Entra ID group with
  its members and owners, its kind, whether it can hold directory roles, and
  whether membership is set by a rule (dynamic, with paused rules flagged), by hand
  or synced from on-premises. Summarizes role-assignable groups without an owner or
  with guests, groups without an owner or with only disabled owners, and groups
  holding guests, disabled users, nested groups or service principals. Members and
  owners past `$expand`'s 20-item limit are read from beta, since v1.0 leaves out
  service principals. Groups whose owners Graph doesn't return (synced,
  distribution, mail-enabled security) are left out of the owner figures, a
  hidden-membership group with no visible members reads unknown, and a partial
  group list nulls every count. Needs GroupMember.Read.All (or Directory.Read.All);
  User.Read.All, Member.Read.Hidden and Application.Read.All are optional, and
  without User.Read.All the guest, disabled-user and disabled-owner figures read
  null.
- **`azure_entra_sign_ins`** (`EVD-AZURE-ENTRA-SIGN-INS`) — how users actually
  sign in over a lookback (`ENTRA_SIGN_IN_LOOKBACK_DAYS`, 7 by default, at most
  the 30 days Entra keeps): whether each interactive sign-in required and passed
  MFA, which methods were used and whether any was phishing-resistant, whether
  Conditional Access applied, and which sign-ins Entra rated risky. Summarized for
  the tenant and per app, and per user for users with an exception; only the
  exceptions (successful single-factor, no Conditional Access, risky) are listed
  one by one, at most 1000. Reads the beta `/auditLogs/signIns`, since v1.0 has no
  `authenticationRequirement` or `authenticationDetails`. Refused or unlicensed
  logs leave every count null; a tenant without Entra ID P1 or P2 (the first
  page's 403 with that exact code) reads `not_licensed` and isn't a failed run.
  Without P2 the risky sign-in figures read null, not 0, and no sign-in is listed
  as risky. A certificate counts as phishing-resistant only when it alone
  satisfied MFA, and any client but a browser or modern app counts as legacy
  authentication (a floor: interactive sign-ins only), except one Graph reports
  as Unknown. Windows device logons (the Windows Sign In app) are counted on
  their own, in `successful_windows_device_sign_ins`, and left out of the
  single-factor, multi-factor and no-Conditional-Access figures and the MFA
  percentage. Sign-ins with no reported MFA requirement are counted apart.
  `_shared/azure_rest.py` gains `graph_pages` and `graph_list` for paged Graph
  reads on v1.0 or beta, and retries a GET that times out, once.
- **Oracle Cloud Infrastructure category** (`fetchers/oci/`, fifteen
  fetchers, `pip install -e '.[oci]'`). Authenticates with an API signing key
  the runner injects as a secret (`OCI_PRIVATE_KEY` carries the PEM content,
  never a path), or with an instance or resource principal where deployed;
  walks the compartment tree beneath a chosen root; one evidence set per
  fetcher. `oci_dependency_vulnerabilities` closes KSI-SCR-MIT, which no other
  category evidences: Application Dependency Management audits and what their
  ignore lists hide. The rest cover certificate renewal automation, Bastion
  just-in-time access, Cloud Guard, Zero Trust Packet Routing, IAM
  users/credentials/policies/password rules, Vault keys, volume and bucket
  encryption, network reachability, instance hardening, audit/logging/events
  and managed data services. Ships with 33 validators, recorded-response tests
  that replay through the real SDK (`tests/test_oci_*`), a schema check against
  the SDK's generated models (`tools/oci_schema_check.py`), a fault sweep
  (`tools/oci_fault_sweep.py`) and a read-only collector policy in
  `fetchers/oci/README.md`. Contributed by Stewart Clawson
  (paramify/paramify-fetchers#87).
- **`azure_network_traffic_activity`** (`EVD-AZURE-NETWORK-TRAFFIC-ACTIVITY`): the
  network traffic actually seen over a window, read from Log Analytics.
  - Traffic Analytics flows (`AzureNetworkAnalytics_CL` for NSG flow logs,
    `NTANetAnalytics` for VNet flow logs): flows allowed and denied per day and flow
    type, allowed inbound internet flows on ports outside
    `NETWORK_TRAFFIC_EXPECTED_INBOUND_PORTS`, ports and outbound destinations new
    against the prior window, and days whose denied flows spike past
    `NETWORK_TRAFFIC_DENIED_SPIKE_FACTOR` times the prior daily average. Each table
    is judged against its own prior window, so one without flows there (a VNet
    flow log just turned on) adds no new port, destination or spike and is
    counted apart. The traffic figures read null unless every table was read or
    doesn't exist yet.
  - Front Door access logs: requests, status classes, top hosts, origins and client
    IPs per profile.
  - Front Door's App Service origins: requests from public addresses outside the
    `AzureFrontDoor.Backend` ranges, which reached the origin without Front Door.
    Those ranges are shared by every Front Door, so a request through another
    tenant's profile counts as through Front Door; `azure_front_door_origins`
    checks that each origin requires its own profile's `X-Azure-FDID`.
  - Tables on the Basic or Auxiliary plan are queried only when
    `NETWORK_TRAFFIC_QUERY_BASIC_TABLES` is on. A workspace that refuses the read
    reads unknown and doesn't fail the run.
- **A shared engine for ServiceNow Scripted REST endpoints.**
  `fetchers/servicenow/_shared/scripted_rest.py` does the request, the retries,
  the response checks and the write for every ServiceNow fetcher. A fetcher now
  only declares its endpoint: the URL variable, the watermark parameter, and,
  for an endpoint that pages, the page size and where the records are. Paging
  by limit and offset is new. The fetcher README tells you how to add an
  endpoint.
- **`servicenow_cases` and `servicenow_changes` have `evidence_set` blocks**
  (`EVD-SERVICENOW-CASES`, `EVD-SERVICENOW-CHANGES`). Before, `paramify upload`
  skipped their evidence and counted it as an error.

- **Evidence samples for 84 fetchers.** Each one is a `sample.json` beside the
  fetcher's `fetcher.yaml`. A sample shows one sanitized record from a live run
  in a test account, for AWS, Azure, GCP and the demo fetchers. Use
  `paramify samples show <fetcher>` to read one. No sample is reviewed yet, and
  12 come from an earlier fetcher version. `paramify samples status` marks both.
  See [`docs/evidence_samples.md`](docs/evidence_samples.md).
- **Shell tab completion.** `paramify --install-completion` installs completion
  for commands and options. `paramify samples show <Tab>` completes the names of
  the fetchers that have a sample. See
  [`docs/cli_guide.md`](docs/cli_guide.md#tab-completion).
- **CI regression tests for the terminal UI and the demo CLI path.** A new
  `tui` job runs the TUI's tests on the lowest (8.0.0) and latest textual 8, and
  `--fail-on-skip` fails it if any of them skipped or xfailed, so a broken `tui`
  install can no longer pass as a page of skips. It adds SVG snapshots of every
  screen and the key modals over an offline demo workspace, compared on the
  latest textual only (the new `snapshots` extra;
  `pytest tests/test_tui_snapshots.py --snapshot-update` refreshes them, and a
  mismatch uploads a side-by-side report), one end-to-end pilot flow (open the
  demo manifest, add `demo_hello`, run it, read its evidence, upload dry-run,
  with the network blocked for the app and the fetcher it runs), a check that every
  page fits a 160x50 terminal, and a real launch of `paramify tui` and
  `python -m framework.tui` in a pseudo-terminal that presses `q` and expects a
  clean exit. The smoke job now also compares `paramify run`, `validate` and
  `upload --dry-run` on `examples/demo.yaml` with committed goldens
  (`python tools/cli_goldens.py --update` refreshes them).
- **Comparators** — a fetcher whose inputs are other fetchers' evidence from the
  same run, declared with `depends_on`. Comparators live in a separate
  `comparators/<category>/<name>/` tree and share the fetchers' namespace. The
  schema rejects a comparator with secrets, targets, non-JSON output or no
  `evidence_set`. A run takes every fetcher in manifest order, then every
  comparator. The runner runs a comparator even when an input ran and failed,
  gives it no category secrets, config or passthrough env, and passes an index
  of the inputs' files in `$COMPARATOR_INPUTS`. Inputs are read in place from
  the same run only; nothing is copied. The envelope gets an optional
  `metadata.inputs` (each input file's run, target, status and
  collection time), and the comparator's `_run_metadata.json` record carries the
  same list. `paramify manifest add <comparator>` (and the console's add picker)
  adds its inputs too. `paramify validate` reports an input missing from the
  manifest, with the fix, and a comparator whose inputs are unknown, cyclic,
  not JSON evidence, or a comparator that can't run; `run` skips that entry and
  runs the rest. The shared
  `comparators/_lib/comparator_inputs.py` holds `run(check, output,
  summary_keys)`, so a comparator is only its comparison, and applies one
  policy: failed or partial inputs, including an inventory the runner marked
  incomplete, are compared and the result is partial (exit 1); a missing input,
  a file that isn't a complete envelope from this run, or an inventory with
  `records_included: false` makes every summary value `null`; the file is
  written even when the index can't be read or the comparison fails. A `check`
  that raises `ConfigError`, a setting the inputs show is wrong, keeps its
  results and summary and exits 1 with `bad_config`. Ships with
  `comparators/_template/`, the credential-free `demo_policy_check`
  (`EVD-DEMO-POLICY-CHECK`, `examples/demo_comparator.yaml`),
  `docs/comparators.md`, `docs/comparators_guide.md` and
  `docs/comparators_design.md`. `paramify list` shows `reads=<inputs>` and
  `describe` shows `depends_on`; the `create-fetcher` skill has a comparator
  route and `wire-manifest` treats a missing input as a gap.
- **`input_failed` status code** — what a comparator reports when an input failed
  or is missing, so triage looks at that input's evidence. Accepted by
  `report_failure` in both `fetchers/_lib/fetcher_status.py` and `status.sh`.
- **Three more fetchers on `_shared/azure_rest`: `azure_sentinel_playbooks`,
  `azure_entra_diagnostic_settings` and `azure_entra_risky_users`.** Per
  subscription, `azure_sentinel_playbooks` reports what each Logic App Sentinel
  can run does (disable an account, isolate a device, notify) and who it
  notifies, Standard workflows included when an automation rule runs them. Per
  tenant, `azure_entra_diagnostic_settings` reports which Entra log categories
  reach a Sentinel workspace (unknown where a destination can't be read), and
  `azure_entra_risky_users` joins Identity Protection risky users to privileged
  directory roles; a tenant without Entra ID P2 reports that as a state, not a
  failure. It keys on the privileged-role list in `_shared/entra_graph`, the
  one `azure_entra_privileged_roles` and `azure_entra_mfa_status` use. Each
  role's service principals come from the members list's `servicePrincipal`
  cast, since the v1.0 list leaves them out, and unread directory roles leave
  the risky-user privileged figures null. `azure_entra_diagnostic_settings`
  reads the category list at api-version 2017-04-01-preview, the only one it
  answers; an unread category list leaves `categories_not_exported` null.
- **`azure_waf_ddos_activity`** (`EVD-AZURE-WAF-DDOS-ACTIVITY`): whether DoS protection is
  watched, not only switched on, over a window (default 30 days).
  - WAF: each Front Door profile with a WAF policy and each WAF-tier App Gateway
    with a policy on the gateway, a listener or a path rule, or the legacy WAF
    configuration, with its WAF log export and, from Log Analytics, requests
    blocked, logged only and allowed per policy, the most-matched rules and the
    last event. A request that
    matched several rules counts once. Detection-mode policies are flagged, and a
    request one would have blocked in Prevention mode counts as would-block: a
    Front Door blocking action, or an App Gateway's `Detected` (rule 949110).
  - Alerts: rules on WAF metrics or logs and on `IfUnderDDoSAttack` or DDoS logs,
    resolved to their receivers through `_shared/alert_routing.py`.
  - DDoS: each internet-facing public IP's own protection mode, DDoS log export,
    attack alert, hours under attack and mitigations. Without known DDoS Protection
    the attack and mitigation figures read null, not 0.
  - Basic and Auxiliary plan tables are queried only when
    `WAF_DDOS_QUERY_BASIC_TABLES` is on. Request URIs, client addresses and match
    details are never read into the evidence.
- **Scope exclusions for Azure fetchers.** A shared helper,
  `fetchers/azure/_shared/scope_exclusions.py`, takes case-insensitive glob
  patterns (a pattern list in the manifest) and answers whether a name is excluded and
  by which pattern. A fetcher that adopts it reads them from its
  `scope_exclusions` config field, and its evidence keeps every excluded item in
  `results.excluded` with the pattern that matched (or the reason it followed),
  echoes the patterns, lists the ones that matched nothing, counts each excluded
  kind, and counts what stayed in scope (`in_scope_hosts` and the like), so a
  check can require more than 0 and catch a pattern such as `*` that takes out
  everything. Every verdict, count and percentage covers only what remains in
  scope. With no patterns set the output is unchanged apart from those empty,
  zero or total fields. Adopted by:
  - `azure_front_door_origins` 0.5.0: custom-domain and endpoint host names, and
    route names through a `route:` prefix (`route:qa-*`, or `route: qa-*`); a
    bare pattern never matches a route's name, and any other prefix fails the
    run. A route is out of scope when a `route:` pattern
    matches it or every host it serves is out, an origin group when every route
    reaching it is, and a production app when only out-of-scope groups reach it,
    so multi-region redundancy is judged on the core domains. Access restrictions
    are read only for apps an in-scope group reaches.
  - `azure_front_door_tls` 0.3.0 and `azure_front_door_waf_coverage` 0.3.0:
    the same matching. TLS also leaves out certificate secrets that only
    out-of-scope domains use, and WAF coverage the host-routes of an out-of-scope
    route. Both fetcher.yaml texts move to the new description format.
  - `azure_dns_configuration` 0.4.0: public record-set names, relative (in every
    zone) or FQDN. A prefixed pattern fails the run.
- **Pattern-list config fields (`type: patterns`).** A config field can hold a
  list of glob patterns written in the manifest, each a plain pattern or a
  `pattern` with an optional `reason`:

  ```yaml
  platforms:
    azure:
      config:
        resource_exclusions:
          - pattern: location:regioneast
            reason: Region outside the authorization boundary
          - rg:rg-out-of-scope
  ```

  The field declares the prefixes a pattern may start with (`prefixes:`) and
  whether a pattern may have none (`bare:`). `validate` and the runner refuse an
  unknown prefix, a missing one where `bare: false`, an empty glob, a space or
  comma inside a pattern, a pattern listed twice, and any `${env:VAR}`
  reference, since a pattern list lives in the manifest. The runner hands the
  fetcher the patterns as one comma-separated string, so a fetcher reads them as
  before; a comma- or space-separated string value still works. The merge order
  is unchanged: an entry's list replaces the platform list, and an empty list
  clears it for that entry. `paramify manifest exclude <category|fetcher>
  <pattern> [--reason TEXT] [--field NAME]` and `unexclude` edit the lists,
  choosing the field whose prefixes take the pattern; a category-wide write is
  refused for a field its fetchers declare with different prefixes, such as
  `scope_exclusions`. A fetcher's first pattern starts from a copy of its
  category's list, which `exclude` names, so the fetcher keeps those patterns.
  When `unexclude` removes a fetcher's last pattern and its category lists
  patterns, the fetcher keeps an empty list, so the category's patterns don't
  come back to it, and `unexclude` says so. `set-config` and `set-platform-config` take a
  comma-separated list. `describe` shows what a pattern list takes instead of its
  env var. `validate` adds a note for each category-wide list, naming the entries
  that take it, the ones with their own list, and the ones without the field
  (`--json` carries them as `notes`). The TUI shows a list as its patterns, and
  its entry editor (`e`) edits one as text, one `pattern  # reason` per line:
  the box opens on the category's list while the entry inherits it, saving it
  unchanged writes nothing, an edit gives the entry its own list, and an edit
  holding a pattern the field doesn't take keeps the form open with the reason.
  A reason written on several lines shows on one, so its later lines can't
  become patterns.
  A list or a map given to a config field that isn't `type: patterns`, such as
  a category-wide list reaching a fetcher that declares the key a string, fails
  `validate` and the run instead of reaching the fetcher as Python text. A
  pattern list the manifest leaves unset reaches the fetcher as an empty
  variable, so a `.env` file can't fill it, and `passthrough_env` doesn't carry
  it.
- **The evidence names the patterns a fetcher received.** The envelope of a
  fetcher that received a pattern list gains `metadata.config_patterns`: per
  field, each pattern in manifest order, its reason (null when the manifest
  gives none) and the layer that set the list (`entry`, `platform` or
  `default`). A run that passes no pattern writes the envelope it always has,
  with no new key. `examples/azure_scope_exclusions.yaml` sets both Azure lists
  with synthetic patterns and reasons.
- **A string config field can be a `${env:VAR}` reference.** The runner
  resolves it the way it resolves a secret. An unset or empty variable gives way
  to the next value down (platform config, then the default; an error for a
  required field with neither) and leaves one run note per entry naming every
  unset variable; a malformed reference is an error. String config fields only,
  not targets: the runner refuses a reference on an integer or boolean field,
  and `manifest set-config`, `set-platform-config`, `add-target` and
  `set-target` refuse one on a typed config field or any target field (a
  target's secrets still take references), as does `validate` for a hand-edited
  one. Only the fetcher's own fields and the issue-report keys are resolved; a key
  only a sibling fetcher declares passes through untouched. A reference must be
  the whole value, and it can't read a variable whose name looks like a
  credential's (`_TOKEN`, `_SECRET`, `_API_KEY`, `_PAT` and the like) or one that
  holds a secret: any fetcher's or category's declared secret, or any variable a
  `secrets:` reference in the manifest reads. The runner and `validate` refuse
  all of these without resolving them, naming the variable; the `manifest`
  commands refuse a partial reference or a credential-like name, and the
  `validate` they run after saving reports the rest. The value an allowed
  reference reads is masked out of the fetcher's captured output and the run
  metadata like a secret. `effective_config`, and so the TUI, shows a reference
  as written, never its value, with whether it is set; the TUI and shared config
  checks compare what it reads, and `validate` names an issue-report reference
  unset in its shell.
- **`azure_app_service_deployments`** (`EVD-AZURE-APPSVC-DEPLOYMENTS`) — how each App
  Service web app and slot is deployed. Kudu's deployment records (id or commit, status,
  author, deployer, message, times, the active deployment), counted separately so an empty
  Kudu history is not read as "no deployments"; an author, deployer or message past 500
  characters is cut and marked. From the Activity Log (Microsoft.Web over `activity_log_days`, 90 by
  default, explicit start and end, paged to the end): slot swaps, publish-profile
  downloads, publishing-credential reads and package deployments through Resource
  Manager, one per request (correlation id, kept on each record) on the site of the event
  that names the requester, with who asked and when. A request that finished keeps its
  own status, so a callerless platform row can't flip it. A failed read leaves those
  counts null rather than zero; a read cut at 200,000 events keeps the newest and says
  so. Requests on sites not listed (deleted apps, function apps and other sites that
  aren't web apps) are counted apart. Apps with, without and of unknown deployment
  evidence add up to every web app. Also where each app deploys from (credentials and
  query tokens in the URL removed, a failed read counted as unknown) and each slot's
  configuration compared with production field by field, an unset FTPS state or default
  action reading as what App Service applies.
  `results.limitations` says what it cannot attribute: the content or commit a Web Deploy
  or FTP push shipped, who used shared publishing credentials, and anything older than the
  window. Reader only.
- **`azure_entra_access_reviews`** (`EVD-AZURE-ENTRA-ACCESS-REVIEWS`) — Microsoft
  Entra ID access reviews over Microsoft Graph: every review series with what it
  reviews (group membership, app assignment, directory role, access package), its
  recurrence, default decision, auto-apply setting and reviewers (per stage for a
  multi-stage series), each run's status, and the decisions of each active
  series' latest completed cycle with whether each denial was applied. A cycle is
  the runs that started at the same time, taken once all have ended (Completing
  and AutoReviewing count as ended). Lists follow
  `@odata.nextLink`, and ask for the next page with `$top`/`$skip` when Graph
  sends a full page without one. The summary says whether every active series
  runs at least monthly, denies unanswered reviews and applies its decisions
  automatically, and gives the auto-removal and the longest recurrence period
  apart from monthly so a validator can set its own cadence; also how long since
  each last finished a cycle, and how many denials were applied. A tenant without
  Entra ID P2 or ID Governance reads `access_reviews_available: false` and the run
  succeeds; only Graph's `AadPremiumLicenseRequired` code on the first read counts
  as that, and any other refusal is a failure. When any read fails the summary
  gives no figures, so a denied read never reads as no reviews. Decisions are
  read two at a time, and a list Graph still throttles after the client's own
  retries is read again after 5, 15 and 45 seconds (or a longer Retry-After, up
  to 180) before it fails as `rate_limited`. A series whose runs weren't read
  shows null in place of its in-progress and last-cycle figures. Needs
  `AccessReview.Read.All`. Reviews of Azure resource roles are kept by Azure
  Resource Manager, not Graph, and are not read.
- **`azure_devops_permissions`** (`EVD-AZURE-DEVOPS-PERMISSIONS`): who may do what
  in an Azure DevOps organization. Every explicit permission entry in the
  namespaces that govern the organization, projects, Git and TFVC repositories,
  build and release pipelines, environments, service connections, the library and
  audit streams, read with `recurse` and `includeExtendedInfo`. Each entry records:
  - the identity, resolved by descriptor (user, group, Entra group, service
    principal or service identity);
  - the scope its token denotes (organization, project, repository, branch, path,
    pipeline, release stage, environment, service connection, variable group,
    secure file) and the project;
  - the allowed, denied, inherited and effective actions by name.

  High-impact rights set on anyone other than the built-in admin groups are
  flagged: managing permissions, deleting a project, editing or bypassing
  policies, force-pushing, checking in other users' changes, administering
  builds, releases, service connections, environments and the library, and
  managing audit streams. The group named `[<project>]\Contributors` holding only
  its default rights on that project (editing and deleting build and release
  pipelines, managing release approvers) is counted apart, in
  `high_impact_grants_from_defaults`, not in
  `high_impact_grants_outside_admin_groups`. Rights given to whoever creates a
  branch, environment or service connection can't be told apart and stay in the
  outside-admin count. `branch_policy_bypass_holders` lists who may bypass Git
  branch policies, and is null when the organization has no Git repositories the
  identity can read (TFVC only, or none readable). A count reads null, not 0, when
  a namespace, the repository list, the project list or an identity lookup it
  depends on could not be read. `AZURE_DEVOPS_PROJECTS` limits
  TFVC paths too. PAT scopes: Security (Manage), because Azure DevOps has no
  read-only scope for access control lists (the fetcher only reads), plus
  Identity (Read), Code (Read) and Project and Team (Read).
- **`azure_devops_permissions` lists who can override check-in validation**
  (0.1.1 → 0.2.0). `branch_policy_bypass_holders` covers Git only, so a TFVC-only
  organization had no evidence of who can check in without a gated build. Each
  Build entry now gets `checkin_validation_override`, true when the entry allows
  Override check-in validation by build, set on it or inherited from a parent
  object, and doesn't deny it. The summary adds `checkin_validation_override_grants`,
  `checkin_validation_override_holders`, `checkin_validation_override_build_services`
  (the build service accounts and the organization's Project Collection Build
  Service Accounts group, which hold it by default), and
  `checkin_validation_override_grants_outside_admin_groups` and
  `checkin_validation_override_holders_outside_admin_groups`, which leave out the
  admin groups and those build services. The Project Collection Build Service
  Accounts group is recognised by its built-in security ID as well as its name, so
  a project group that takes the name still counts outside. They read null when
  the Build permissions can't be read, or under a project filter the project list
  can't; the build-service list and the outside-admin pair also when an identity
  can't be looked up.

### Changed

- **`jira_site_inventory` 0.2.0: limit to named projects.** A new `projects` setting (`JIRA_PROJECTS`, project keys or
  exact names) limits projects, issue types, statuses, service desks and issues to the named projects; the others are
  only counted in `metadata.projects_left_out`. Statuses then come from each project's own status list. The issue
  query is always limited to those projects, even when `jql` names others. A name that matches no visible project
  fails as `bad_config`, and an unreadable project list collects nothing site-wide. Priorities stay site-wide. Off by
  default.
- **`paramify update` shows what changed by release.** The New section groups its highlights under the release that
  shipped them, with the release date. Changes that are not in a release yet come first, under "unreleased". Each of
  your fetchers shows its release notes, newest first, instead of a commit reason. The header counts the releases the
  update crosses. The TUI update screen shows the newest note per fetcher, and the New list now holds up to ten
  highlights.

- **The TUI's validator sync (Paramify tab, `v`) now pairs and updates validators that already exist.** Before, it
  created missing validators and paired only those, and told you to pair the rest in Paramify yourself. The preview
  now lists three things and does them all on one yes:
  - creates the missing validators and pairs them;
  - pairs validators already in Paramify with the manifest's evidence sets they aren't paired with yet, and only
    those sets, not every set the validator lists;
  - updates validators whose content differs from your files, named in the confirm because it replaces edits made in
    Paramify. One that matches is not sent. Paramify's default `disposition: PASS` and a trailing newline don't
    count as a difference.
  After `w` in the validator workbench, the hint points at `v` instead of `paramify validators sync --update`.
  The CLI is unchanged, except that `--update` now skips a validator that already matches.
- **`github_non_user_credentials` 0.3.0: limit to collected repositories.** A new `scope_to_repositories` setting
  keeps apps, fine-grained tokens and organization Actions secrets only when they can reach a collected repository or
  their reach is unknown, and marks each kept row with `reaches_collected_repositories`. Apps installed on selected
  repositories stay as unknown, since GitHub shows that list only to the app itself, unless the organization's
  confirmation is named in `apps_confirmed_reaching` or `apps_confirmed_not_reaching`; those apps carry
  `reach_source: organization_confirmation` and are named in the metadata. Left-out and unknown counts are recorded.
  Organization secret rows now carry `visibility`. Off by default.
- **`github_workflow_runs` 0.3.0: scheduled-run actors.** Scheduled runs no longer name a user as `actor`, since GitHub
  credits them to whoever last changed the schedule; `triggering_actor` is kept only on a re-run. A new
  `include_actors` setting (default true) removes both fields from every run. The summary adds `runs_scheduled`.
- **Plainer TUI wording.**
  - Results read as sentences instead of key=value: "Uploaded 3 files, 1 already there.", not
    `uploaded=3 duplicates=1 errors=0`.
  - The upload confirm lists what is delivered where and anything refused, and leaves out no-op and tag steps.
  - Counts use real plurals, messages name hosts instead of full API URLs, and `esc leave field` shows only while
    you are typing.
  - The Pipelines tab is one line when a manifest has nothing to send.
  - Fixes: the Evidence tab sent you to tab 3 to run (it's 2), and the welcome screen said "1 fetchers".
- **TUI tab keys: Validators is tab 4.** Paramify moves from `4` to `5` and Pipelines from `5` to `6`.
- **`paramify validators sync -m` and the Paramify tab cover only the validators a manifest tracks.** Without a
  `validators:` list an entry tracks every Paramify-made validator for its evidence set, which is every validator
  the registry ships today, so nothing changes until an entry lists its own or a community validator is added.
- **`aws_inspector_ecr_findings` and `aws_inspector_ecr_report` 0.3.0: image counts and an opt-in for an empty scope.**
  - The evidence summary adds `repository_image_count`, every image in the selected repositories before tag,
    push-date and usage filters, next to `image_count`, the images that match them. Both are logged. No new API calls.
  - The report's "no images matched" and "missing coverage" refusals are now separate errors. No matched images is
    `bad_config` and gives both counts; coverage gaps give the gap count and the first few image IDs.
  - New report setting `allow_no_images` permits a scope that matches no images. It requires `allow_empty: true`, and
    setting it alone fails before any AWS request.
  - The report CSV adds a `Repository ARN` column after `Repository`, for matching findings to inventory. Update the
    tenant's intake preset to map or ignore it.
- **`azure_aks_cluster_configuration` 0.7.0: autoscaling for expected pools.** A new `expected_autoscaling_pools`
  setting lists the node pools that must have the cluster autoscaler on, as `pool` (every cluster) or `cluster/pool`.
  Missing pools and pools without the autoscaler are counted and named, a pool at zero nodes stays expected, and
  `all_expected_pools_autoscaling` gives one verdict. Each pool now records `min_count`. Unset, the fields stay null.

- **`paramify upload` no longer drops a file for holding `../`, `/etc/passwd`, `/bin/sh`, `/bin/bash` or
  `<script`.** It checked every file for these strings and dropped a match before sending it, with `blocked by the
  production WAF: '…'`. The WAF has exempted the upload routes from those rules since 2026-10-29, so the check only
  dropped good files, often findings whose CVE text holds one of the strings. Every file is now sent. If the WAF does
  refuse one (a 403 with no request id), the upload still drops only that file, names it `blocked by the production
  WAF`, and sends the rest. `--no-waf-check`, added for this on 2026-11-17, is still accepted but does nothing, and
  the upload says so.

- **`aws_ecr_image_scanning` 0.4.0 runs on boto3.** One Python process replaces a shell script that started
  the AWS CLI and several `jq` processes per repository. It reads eight repositories at a time and requests the
  largest page each API allows, so an enhanced scan with many findings takes a tenth of the requests, and a BASIC
  scan is read in one. The output, its file name and the IAM actions are unchanged. It needs the `aws` extra
  (boto3), which the Docker image already installs.

- `aws_ecr_image_scanning` 0.5.0 writes null, not `[]`, for what it could not read: `applied_scan_filters` when a
  repository's effective scanning configuration was not read, `registry_scanning.rules` when the registry
  configuration was not read, and `repositories` when the repository list was not read. An empty list now always
  means AWS returned none. A missing boto3 fails as `bad_config` and names the install command, instead of
  `partial_failure`. The run's failure message lists failures in repository order, so it no longer changes from run
  to run.

- `qualys_vmdr_vulnerability_findings` uses the v6 host detection and v4 KnowledgeBase endpoints in place of v2,
  which Qualys has scheduled for end of life. Requests, parameters and the report columns are unchanged.

- `qualys_vmdr_vulnerability_findings` reads QVS by change window instead of 25 CVEs per request. It walks
  `qvs_last_modified_after`/`qvs_last_modified_before` windows newest first and keeps the CVEs it needs, so QVS
  enrichment takes a few dozen requests regardless of how many CVEs the detections reference. Per-CVE lookups
  could exceed the QVS hourly rate limit in large environments. Windows too large for one response are split; CVEs
  the walk does not return are looked up individually, and a record outside its window fails the report. QVS
  requests use the v3 endpoint.

- `qualys_vmdr_vulnerability_findings` and `qualys_stig_compliance_report` failures caused by throttling name the
  endpoint, HTTP status, Qualys code, requested wait and the numeric `X-RateLimit-*` / `X-Concurrency-Limit-*` header
  values, so the limit that was hit is visible in the failure reason. Response bodies are still never reported.

- **Checkov is installed in its own environment.** `requirements.txt`, the `checkov` extra and `all` no longer install
  the `checkov` package, and the Docker image puts it in its own virtualenv with only the `checkov` executable on
  `PATH`. Checkov pins exact versions of libraries other fetchers also use, such as boto3, so sharing an environment
  held those back. Install it with `pipx install checkov`. The `checkov` extra still installs azure-identity for
  `checkov_bicep`. `INSTALL_EXTRAS` without `checkov` still builds the image without it.

- **`collection_succeeded` now covers two Entra evidence sets.** It is listed
  against `EVD-AZURE-ENTRA-APP-CREDS` (`azure_entra_app_registrations`) and
  `EVD-AZURE-ENTRA-SERVICE-PRINCIPALS` (`azure_entra_service_principals`), so a
  failed run of either fetcher fails its evidence set. Consumers that keep their
  own criteria for these sets get collection health from this registry file.

- **`aws_inspector_ecr_findings` and `aws_inspector_ecr_report` 0.2.0: new scope settings, boto3 collection and a
  smaller evidence format.**
  - New scope settings, applied as Inspector filters so out-of-scope findings are never downloaded: `in_use_only`
    (images running in ECS or EKS), `last_in_use_days`, `pushed_within_days` and `min_severity` (UNTRIAGED is always
    kept). With a usage filter, an image that Inspector has no coverage record for is out of scope rather than a gap.
  - Multi-architecture index digests (OCI image indexes, Docker manifest lists) are left out of the image inventory,
    since Inspector scans the per-platform images they point to rather than the index; they are no longer reported as
    coverage gaps. They are counted in `summary.index_digest_count`.
  - `image_tags` selects the images a tagged index points to: the collector reads each tagged index's manifest with
    ECR `BatchGetImage` (a new permission, needed only with `image_tags`) and queries those images' findings by
    digest. Before, a tag filter matched only tagged images, so multi-architecture images were left out.
  - AWS calls go through boto3 in one process instead of one `aws` CLI process per page, every paged API requests its
    largest page, and up to eight repositories' images are listed concurrently. `boto3` is now in
    `requirements.txt` and a new `aws` extra.
  - Evidence format: fields shared by every finding of a vulnerability ID (description, CVSS, references, EPSS,
    remediation and similar) are stored once under `results.vulnerabilities`; each finding keeps the rest, plus any
    shared field whose value differs, and `absent_fields` for stored fields it lacks. Images keep only the ECR fields
    used and a `resource_id`, and no longer embed their coverage record (it is in `results.coverage`). The JSON is
    written compact. The CSV report's columns and values are unchanged.
  - File names are unchanged for targets that do not use the new settings.

- **The TUI shows the catalog and the manifest on one Fetchers page.** The
  Catalog and Manifest tabs are now one tab, so the TUI has four tabs:
  Fetchers, Run, Evidence and Paramify (keys `1` to `4`). The catalog and a
  detail pane are at the top, and the manifest is across the full width below
  them. The detail pane shows the item in the list that has focus. Press `a`, or enter, on a catalog
  fetcher to add it to the manifest, and focus stays in the catalog. The
  catalog shows `[x]` before each fetcher that is in the manifest and `[ ]`
  before the rest, as the add-fetchers picker did. `a` on a fetcher that is
  already in the manifest moves the manifest cursor to it, and `a` on the
  manifest list moves to the catalog filter (its footer hint reads "find to
  add"). Enter in the filter moves to the first fetcher it shows. Tab moves
  from the catalog to the manifest list, the output dir, the stack, owner and
  Save row, and the detail pane. Escape stays in the list you were in. The
  footer shows the keys of the list that has focus. The manifest list shows
  at least twelve rows on a tall terminal and at most 65% of the page. On a
  short terminal, such as 80×24, the twelve-row floor gives way so the
  catalog keeps half the page, and the blank rows around the filter and the
  settings row are dropped. An empty manifest takes only the rows of its
  hint. The add-fetchers picker is removed.
- **The Paramify tab in the TUI can show the solution capabilities.** `[` and `]`
  switch between the view by fetcher and the view by capability. The view by
  capability lists each capability in the workspace with its validator
  pairs and the fetchers they come from. The count includes pairs whose
  evidence sets are not in the manifest, and the row says how many come from
  other evidence sets. On a short terminal the view bar is hidden (`[` and
  `]` still switch views) and the pairs pane gives way, as the fetcher
  detail does, so the capability list keeps its rows. Under it, the highlighted capability shows each
  pair: the fetcher, the function, and the validators in the pair. `/`
  filters by capability id or name. If the token cannot read the
  capabilities, the view tells you. The view by fetcher still works.
- **The TUI's Paramify tab is a setup grid.** It has one row for each evidence
  fetcher in the manifest: the evidence set, the script, the validators, the
  linked solution capabilities, the artifacts, and whether the fetcher is
  ready. Under the grid, a line counts each column. The highlighted fetcher
  shows its validators and the capabilities that its validator pairs prove.
  `/` filters the grid. `w` hides the fetchers that are ready, so the grid
  lists only what needs work, and shows them again; the footer reads
  `w hide ready` or `w show all`. The validators count is out of the
  fetchers that have validators in the registry. `s` syncs the scripts, `v` syncs the validators and `u` uploads the newest run,
  each after a preview and a confirm, and the grid then reads the workspace
  again. Without an API token, a bar says how to set one, and the three keys
  are off. A cell or count whose read failed shows `?`, as in `paramify
  status`, and an uploader config that cannot be read shows in the bar. On a
  short terminal, such as 80×24, the detail under the grid gives way so the
  grid keeps its rows. The tab reads the workspace only when it shows. The scripts force
  and reassociate options are no longer in the TUI; `paramify scripts sync`
  keeps them.
- **Scan reports are on their own Pipelines tab in the TUI.** The tabs are
  Fetchers, Run, Evidence, Paramify and Pipelines (keys `1` to `5`). The
  Pipelines tab lists the scan-report fetchers in the manifest, with the assessment
  each one sends to and its close-cycle setting, read as the manifest list
  reads them: an assessment set for the whole platform counts, and a close
  policy that is not set reads "close unset". `i` sends the reports, `j`
  lists the pipeline jobs and `C` closes a cycle, as before. The Paramify tab
  keeps the evidence upload and the scripts sync. One Paramify operation
  still runs at a time across both tabs: while an upload, sync, send or cycle
  close runs, the other tab refuses to start another and says so. The tab's
  label carries a `beta` tag.
- **Only the TUI panel that has focus has a color.** The other panels have a
  gray border, and the list in them has a gray cursor. The catalog's cursor
  stays bright while its filter has focus, because up, down and enter in the
  filter move and pick that cursor. Tables and the catalog tree have no fill
  of their own, so the panel border is the only outline.
- **Each batch the upload creates is approved on submission by default.** The
  upload now sends the entry's `approval` (default `SUBMISSION`) when it creates
  a batch. Before, a batch took the evidence set's mode, so a set made `MANUAL`
  in the app held each batch for review. Set `approval: MANUAL` or
  `SUBMISSION_WITH_PASSING_VALIDATORS` on an entry to keep review or validator
  gating. The plan says how each new batch is approved. A workspace whose API
  cannot set a batch's mode gets the batch without it, with a warning. A batch
  that is approved on submission but still reads `SUBMITTED` no longer reports
  `waiting for review`.

- **Upload result shape.** The `--json` summary and `upload_log.json` keep
  `uploaded`, `skipped_duplicate`, `skipped_failed`, `errors` and `ok` for one
  release. So do the `upload_start`, `upload_file` and `upload_complete` events.
  `results` no longer holds `evidence_id`, `artifact_id` or `channel_id` for each
  file. The summary and the log add `dropped`, `plan`, `entries` and
  `outcomes`. Each entry has a state, batch, stack, channel and artifact
  request, and its state is `planned` for a dry run. With `--with-validators`
  they add `validators`. A dry run with `--with-validators` names the sync it
  would do and syncs nothing. `dropped` counts the files that the upload
  dropped. `errors` does not count them, so `ok` is true only when `errors` is
  0. A dropped file has the outcome `dropped` in `results` and does not change
  the exit code. A file that is unreadable, not an envelope, or has no complete
  evidence set still counts in `errors` and makes `ok` false, as before. The
  other files of the entry still go in.
- **`approval` in the manifest sets the approval mode of a new evidence set.**
  The default stays `SUBMISSION`: Paramify approves each batch when the upload
  submits it. Set `SUBMISSION_WITH_PASSING_VALIDATORS` to hold a batch until its
  validators pass, or `MANUAL`. The upload never changes an existing set.
- **Run ids gain a 4-hex suffix** (`run-2026-11-01T02-00-00Z-a1b2`). Two runs
  that start together no longer share a directory. Readers accept both forms.
- **`--with-validators` now runs before delivery.** A new set has its validators
  before its first batch goes in. If the validator sync fails, the upload sends
  no batch for any entry of the run, and the run exits 1.
- **`deploy/run-and-upload.sh` uploads the run it just collected.** It reads the
  run directory from `paramify run --print-run-dir` and no longer takes the
  newest run on disk. An optional second argument names the stack. The log
  still shows the full output of the run: each fetcher, skipped entries, setup
  errors, notes and the reason for each failure. `./run_and_upload.sh` does the
  same.
- **`aws_ecr_image_scanning` 0.3.0:** retrieve newest-image scan results regardless
  of `scan_on_push`, including enhanced continuous and completed manual scans.
  Resolve repository scan frequency through AWS, select the newest image across
  pages, and retain every severity and scan timestamps. Missing/incomplete scans
  have `severity_counts: null`, rather than fabricated zero counts; collection
  errors no longer imply BASIC scanning.
  - **Required upgrade step:** grant `ecr:BatchGetRepositoryScanningConfiguration`
    to the collection role. The AWS managed `AmazonEC2ContainerRegistryReadOnly`
    policy does not include this new action.
  - **Output changes:** `latest_image_scan.severity_counts` can be null when
    counts are unavailable. Its keys now include `low`, `informational` and
    `untriaged`; `latest_image_scan` adds `scan_completed_at` and
    `vulnerability_source_updated_at`. Repositories add `scan_frequency`,
    `applied_scan_filters` and `scan_collection_status`. Validators must distinguish
    unknown counts from zero findings. Concurrent image deletion produces
    `scan_collection_status: image_deleted`, `scan_status: IMAGE_NOT_FOUND` and
    null counts without failing the run.
  - Repository configurations are joined once across all batches. Batch failures
    include AWS error details and preserve any successful repository configurations.
  - **Enhanced scanning counts:** severities are counted from every finding,
    reading all pages. AWS's `findingSeverityCounts` covers only the returned page
    for enhanced scans (a one-finding page reported 1 medium for an image with 456
    critical and 3,589 high). BASIC scans keep AWS's total. The runtime timeout is
    now 3600s, since an image with ~10k findings takes about 90s.
  - **Enhanced scanning permissions:** `ecr:DescribeImageScanFindings` also needs
    `inspector2:ListCoverage` and `inspector2:ListFindings` when the registry uses
    enhanced scanning; without them AWS denies the ECR call.
- **`github_deployment_controls` 0.2.0 records who approved each production
  deployment.** For a deployment that GitHub Actions made, the fetcher finds
  the workflow run from the oldest deployment status and reads the run's
  reviews of that environment. It reads the full status history to tell a
  deployment that got past the gate from one held there. New fields per
  deployment: `gate`, `run_id`, `approvals` (one entry per review),
  `approvals_unknown` and `independent_approval` (a person other than the
  creator approved it). New summary fields:
  `production_deployments_by_gate`, `production_deployments_held_at_gate`,
  `production_deployments_approved`, `production_deployments_without_approval`,
  `production_deployments_approval_unknown`,
  `production_deployments_approved_independently`,
  `production_deployments_without_independent_approver`,
  `production_deployments_approved_by_bot`,
  `production_deployments_self_approved` and
  `production_deployments_approver_ambiguous`. Approval is judged only for
  deployments that passed the gate. If the approval is not known, the value
  is `null`, not "not approved". This occurs when Actions did not make the
  deployment, when the status has no run link, or when GitHub deleted the
  run. The fetcher needs no new permission. It makes one more call for each
  workflow run that made a production deployment.
- **`github_actions_security` 0.2.0 records runner groups and OIDC subject
  claims.** `organization.runner_groups` gives each group with its
  visibility, the repositories that can use it, its runners, whether it
  allows public repositories and whether it limits use to some workflows.
  `organization.oidc_subject_template` gives the organization's subject
  template. Each repository with a workflow that uses OIDC gets
  `oidc_subject`, with the claim keys that its subject is built from. New
  summary fields: `runner_groups`, `runner_groups_open_to_all_repositories`,
  `runner_groups_allowing_public_repositories`,
  `runner_groups_not_restricted_to_workflows`,
  `organization_oidc_subject_claims`, `repositories_with_custom_oidc_subject`,
  `repositories_on_organization_oidc_template` and
  `repositories_oidc_subject_without_repository`. A workflow with
  `permissions: write-all` counts as using OIDC. Runner groups use the
  Self-hosted runners (organization) permission and follow
  `include_self_hosted_runners`. The repository OIDC setting needs the Actions
  (repository) read permission.

- **The uploader guide explains the collection frequency of an evidence set.**
  A new section in [`docs/uploader_guide.md`](docs/uploader_guide.md#set-the-collection-frequency)
  gives the default (`THREE_DAY`), the values, and how to set `frequency` in
  `upload.yaml`. It tells you that the upload writes the frequency only when it
  creates a set, and it gives a loop that changes the sets that exist through
  the API.

- **`azure_waf_ddos_activity` 0.2.0: DDoS figures include IPs protected by a network-level DDoS plan.**
  The existing figures `protected_ips_with_attack_alert_reaching_receiver`,
  `protected_ips_without_attack_alert`, `public_ips_attacked` and
  `ddos_mitigations_started` now include public IPs that a virtual network's DDoS
  protection plan (Network Protection) covers. So do the per-IP `attack_alert_can_fire`,
  `attack_hours` and `mitigations_*`. Before, all of these counted only IPs with IP
  Protection.
  - An attached public IP that inherits its protection is now placed in its virtual
    network, the same way `azure_ddos_protection` places it: the network of its NIC,
    gateway, firewall or Bastion host, or of a load balancer's backend pool.
  - Both SKUs give a public IP the same `IfUnderDDoSAttack` metric, the same DDoS
    log categories and the same mitigations
    (https://learn.microsoft.com/en-us/azure/ddos-protection/ddos-protection-sku-comparison,
    https://learn.microsoft.com/en-us/azure/ddos-protection/monitor-ddos-protection-reference).
  - Each IP gets `effective_protection`, plus `virtual_network_id` and
    `virtual_network_ddos_protection_plan_id` when it inherits.
  - The summary adds `public_ips_with_network_protection`, `protected_public_ips`
    and `public_ips_protection_unknown`. The first two are null when the virtual
    network, NIC or load balancer list can't be read.
  - `protected_ips_without_attack_alert`, `public_ips_attacked` and
    `ddos_mitigations_started` are null when any attached IP's protection is
    unknown, because that IP may be protected, attacked or mitigated.
  - An IP on a NAT gateway no longer counts in `public_ips_with_ip_protection`,
    because neither SKU covers it.
  - The virtual network, NIC and load balancer lists are read only when some
    attached IP inherits its protection. They need no access beyond Reader.

- **`azure_policy_compliance` 0.5.0: in-scope compliant counts under
  resource_exclusions.** With patterns set, the fetcher reads every latest
  (resource, policy) state grouped on the server (`groupby((ResourceId,
  ResourceLocation, PolicyAssignmentId, PolicyDefinitionId,
  PolicyDefinitionReferenceId, ComplianceState))`, after a count of those groups,
  up to 50,000), keeps the in-scope ones by resource id, group and region, and
  recounts both sides from them: `compliant_resources`, `resources_evaluated`,
  `resource_compliance_percentage` and every entry of
  `resources_by_compliance_state` and `policies_by_compliance_state` (Compliant,
  Exempt, Unknown and the rest), each assignment's `compliant_resources`,
  `compliance_percentage` and `resource_details`, and the non-compliant counts.
  A resource counts once under its highest-ranked state (NonCompliant, Compliant,
  Error, Conflict, Protected, Exempt, Unknown), and a policy the same way. At
  subscription scope a policy is an assignment, an initiative counting once, as
  the service counts them; 0.4.0's recount of `non_compliant_policies` counted
  each member policy of each assignment instead. The compliant side was null
  before, and the non-compliant counts no longer go null when the itemized list
  is truncated or skipped. All of them read null, map
  values included, unless the grouped read came back whole, and the new
  `in_scope_states_status` says how it went (`read`, `truncated`, `uncounted` or
  `failed`; null without patterns). A count over the 50,000 cap skips the read, and
  an empty count with no groups reads as nothing evaluated. A pattern that matches
  only compliant resources now counts as matched. Without patterns the read is not
  made and the counts are the service's, as before; the only change is one more
  summary line, `"in_scope_states_status": null`.

- **`azure_backup_recovery_status` 0.4.0: restore jobs.** Each vault now lists
  its restore jobs (`restore_jobs`) over `restore_window_days` (365 by default
  and at most, `AZURE_BACKUP_RESTORE_WINDOW_DAYS`; a value that isn't a whole
  number from 1 up fails the run as `bad_config`, and the number asked for is
  kept as `restore_job_window_days_requested`), read with `backup_jobs.list` filtered to
  operation Restore in slices of 30 days, test restores included. Each job has
  its status, start and end, duration, protected item, and from
  `job_details.get` its restore type, restore target and the recovery point it
  used, with `recovery_point_age_hours` (the restore's start minus the recovery
  point's time). The recovery point time's form is chosen by the job's
  workload type, or its backup management type when it has none: ISO 8601 for
  any, day first in 24-hour form for SQL in a VM, month first with AM/PM for
  Azure VM and Azure Files; other jobs' times stay null, with the text kept,
  until a real sample confirms their form. The summary adds total, succeeded and failed restores, counts
  by status, vaults with a succeeded restore, the newest succeeded restore and
  days since it, the longest succeeded restore in minutes and the largest
  recovery point age, each null when the vault list or a vault's jobs weren't
  read. A restore job of an excluded protected item, matched by friendly name,
  is listed under `excluded` and gets no details read, unless an in-scope item
  in the same vault shares that name. Also maps to KSI-RPL-RRO and
  KSI-RPL-TRC. **Fixed:** when the vault list couldn't be read (client set-up
  or the list call failed, or no subscription or credential), the 0.2.0
  summary counts (`total_recovery_services_vaults`, `total_protected_items`,
  `retention_threshold_percentage` and the rest) read null instead of 0.
- **`azure_sql_managed_instance_backups` 0.4.0: failover history.** Reads the
  Activity Log (resource provider Microsoft.Sql) over `failover_history_days`
  (90 by default and at most, `AZURE_SQL_MI_FAILOVER_HISTORY_DAYS`; a value
  that isn't a whole number from 1 up fails the run as `bad_config`, and the
  number asked for is kept as `failover_history_window.days_requested`) and lists
  each failover request in `results.failovers`: a failover group's planned
  failover, its forced failover allowing data loss, or a failover between one
  managed instance's replicas, with start and end, duration, final status,
  caller, the region that took over, and the failover group it moved
  (`failover_group_id`, matched by resource group and name) with its policy.
  Each failover group gains its failover count and newest succeeded failover. The
  summary adds total, group, forced, instance, succeeded and failed failovers,
  groups with a succeeded failover (by group id, so groups sharing a name in
  different resource groups count apart), the newest succeeded failover and days since
  it, and the longest succeeded failover in minutes; each is null, not 0, when
  the Activity Log wasn't read in full, and a read that failed or stopped at
  200,000 events fails the run. A failover follows its failover group or
  instance out of scope under `resource_exclusions` (`excluded_failovers` is
  null, too, when the history wasn't read in full). Also maps to KSI-RPL-RRO
  and KSI-RPL-TRC. The 0.2.0 fields are unchanged.
- **`azure_policy_assignments` 0.4.0: policy exemptions.** Every exemption in
  effect on the subscription (`results.policy_exemptions`): its own, those
  inherited from a management group, and those on resource groups and resources
  inside it, expired ones and Defender for Cloud recommendation exemptions
  included. Each names the assignment and initiative members it exempts (joined
  to their resolved effects), its scope, category (Waiver or Mitigated),
  description, metadata, creator and expiry, with `expired`, `no_expiry`,
  `days_until_expiry`, `on_defender_benchmark_assignment` and
  `lifts_enforcement` (an exempted enforcing effect on an enforced assignment).
  `lifts_enforcement` is null, with `lifts_enforcement_unknown_reason`, when the
  assignment isn't listed (usually deleted, its exemptions left behind), the
  initiative's members or an exempted member's effect can't be read, or an
  exempted reference id isn't in the initiative's current definition
  (`in_initiative: false` on that member). The category is matched without regard
  to case and written as Waiver or Mitigated. Each assignment gains
  `exemption_count`. The summary adds exemption counts by category, expiry, scope
  and enforcement, and `exemptions_read_status`. Exemptions exist only in preview
  api-versions, which the stable SDK leaves out, so they are read by a raw ARM GET
  pinned to 2024-12-01-preview. A failed read fails the run with every exemption
  count null; `exemptions_read_status` says `api_version_unavailable` when ARM
  refused that version (InvalidApiVersionParameter, NoRegisteredProviderFound or
  InvalidResourceType) and `failed` otherwise. When the assignment list fails,
  `active_exemptions_lifting_enforcement` and the counts that join exemptions to
  assignments read null, not 0. Adopts `resource_exclusions` for exemptions only: rg: and id: patterns
  match an exemption through the scope it was made at, location: never matches
  one, and assignments are not affected. One change to the 0.3.0 fields: when the
  assignment list fails, every assignment summary count reads null instead of 0
  (the run still fails); otherwise they are unchanged.
- **The Azure exclusion fields are pattern lists.** `resource_exclusions`
  (`rg:`, `location:` or `id:`, never bare) and `scope_exclusions` (Front Door:
  `route:` or a bare host name; DNS: a bare record-set name) are
  `type: patterns`. A bad pattern now fails `validate`, and stops the entry
  before the fetcher starts, rather than failing the run; a `${env:VAR}` value is
  refused, so write the patterns in the manifest. A pattern listed twice, even
  in different case (`rg:a, rg:A`), now fails `validate`; the fetchers used to
  drop the second one silently. A platform-wide
  `scope_exclusions` with a `route:` pattern fails `validate` for
  `azure_dns_configuration`. Fetcher code and evidence are unchanged. Versions:
  `azure_alert_rules`, `azure_app_service_backups`,
  `azure_app_service_deployments`, `azure_app_service_plans`,
  `azure_backup_recovery_status`, `azure_log_analytics_workspaces`,
  `azure_private_endpoint_configuration`, `azure_residual_resources`,
  `azure_sql_managed_instance_backups`, `azure_sql_managed_instance_configuration`,
  `azure_sql_managed_instance_encryption` and `azure_vnet_egress_routing` 0.2.0 →
  0.3.0; `azure_defender_assessments`, `azure_key_vault_configuration`,
  `azure_key_vault_key_rotation`, `azure_policy_compliance`,
  `azure_private_dns_zone_configuration`, `azure_resource_diagnostic_settings`,
  `azure_resource_inventory` and `azure_storage_encryption_status` 0.3.0 → 0.4.0;
  `azure_app_service_configuration`, `azure_dns_configuration`,
  `azure_front_door_tls`, `azure_front_door_waf_coverage` and
  `azure_network_security_groups` 0.4.0 → 0.5.0; `azure_front_door_origins`
  0.6.0 → 0.7.0.
- **`validate` refuses config keys no fetcher reads.** These were saved and
  silently ignored: a platform key that no fetcher of the category (nor its
  category file) declares, a `platforms:` block for no category, and an entry
  key its fetcher doesn't declare. Each is now an error with a did-you-mean
  hint, and a platform key only a comparator declares says the comparator reads
  it from its own entry.
- **`azure_sentinel_playbooks` 0.3.0: run history and last run result.** Each
  playbook now carries its runs over a lookback (`run_lookback_days`, default
  90, the default Logic Apps run-history retention; `SENTINEL_PLAYBOOK_RUN_LOOKBACK_DAYS`;
  a larger value is clamped to 90 with a warning):
  how many ran, a count per status, how many failed (failed, timed out, aborted
  or faulted), the newest run's status and time, the last success and the last
  failure, and its ten newest runs with status, start and end time, trigger and
  error code. Consumption runs come from `Microsoft.Logic/workflows/{name}/runs`
  and Standard runs through the app's workflow host runtime, both filtered on
  start time. The summary counts live playbooks whose newest run succeeded or
  failed, live playbooks with no run in the lookback, and failed runs of live
  playbooks. A runs read answered 401, 403 or 404 leaves that playbook's run
  fields null, lists it in `playbooks_run_history_unread` and adds a note; the
  run counts read null while any live playbook's runs weren't read, with
  `live_playbooks_run_history_unread` as the count. Any other error fails the
  run. Maps to `KSI-INR-RIR` too.
- **`azure_entra_conditional_access_policies` judges authentication strengths by
  their allowed sign-in methods** (0.1.0 → 0.2.0). Only a strength's name was kept,
  and any strength counted as MFA, so phishing-resistant enforcement couldn't be
  shown and a custom strength that allows a password alone read as MFA. The fetcher
  now reads `/policies/authenticationStrengthPolicies` (only when a policy uses a
  strength) as raw JSON, because the SDK reads a two-method combination such as
  `password,sms` as null. Each policy carries its strength's id and allowed
  combinations and `requires_phishing_resistant_mfa` (true only when every allowed
  combination is FIDO2 or a passkey, Windows Hello for Business or multi-factor
  certificate authentication, and no other grant control can be met instead; null
  when the strength couldn't be read). `requires_mfa` now counts a strength only
  when it satisfies MFA. New summary fields: `authentication_strengths_readable`,
  `enforced_policies_requiring_phishing_resistant_mfa`,
  `enforced_phishing_resistant_mfa_for_all_users_and_apps` and
  `phishing_resistant_mfa_role_template_ids`. The evidence set adds KSI-IAM-APM, and
  its description and instructions use the plain-text layout.

- **`azure_entra_conditional_access_policies` reads unread policies as unknown, not
  absent.** When the policies can't be read, every summary figure except
  `authentication_strengths_readable` is null; `total_policies` read 0 and
  `mfa_required_for_admin_portals` read false before. A failed strength read leaves
  `authentication_strengths` null rather than an empty list.

- **`azure_entra_conditional_access_policies` shows MFA coverage split across
  policies.** A tenant can require MFA for all users with one policy for browsers
  and another for mobile and desktop apps; no single policy then covers every
  client. The new summary list `mfa_client_app_types_for_all_users_and_apps` holds
  the client app types those policies cover together, counting only policies where
  MFA has no alternative grant control and no risk, platform, location or app
  exclusion narrows them. Each policy also carries
  `requires_mfa_without_alternative`.

- **`azure_entra_risky_users` 0.3.0: risk history and the alerts behind each
  risk.** Users at open risk or with a high risk level now carry their risk
  history (`risk_history`, oldest first, with what changed and who initiated it)
  and the last time their risk was closed (`last_closed_risk`), plus the Entra ID
  Protection alerts on their current risk (`alerts`: owner, status,
  classification and the Defender XDR incident id, which a Sentinel incident
  records as its provider incident id). An alert is on the current risk when its
  user evidence names the user and it was created at or after the first history
  entry after the last closed one (or the oldest entry, when the risk was never
  closed), so an alert from an earlier risk doesn't count as follow-up; an
  unread history leaves the user's alerts, and the counts they feed, null. The
  summary adds `open_or_high_risk_users`, `risk_histories_read`,
  `identity_protection_alerts`, `alerts_for_open_or_high_risk_users`,
  `open_high_risk_users_without_alert`, `alerts_without_owner` and
  `alerts_without_incident`, the last two over unresolved alerts only, each
  described in the instructions. Needs
  `SecurityAlert.Read.All` as well: without it the run fails as
  `not_authorized`, and the risky users and their history are still written.
  The 0.2.0 fields are unchanged.
- **`azure_sql_managed_instance_configuration` 0.4.0: subnet rules and routes,
  maintenance window and data classification.** Each instance now carries its
  `subnet_id` and subnet (address range, delegation), the subnet NSG's custom and
  default rules and the route table's routes, read by id with
  `subnets.get()`, `network_security_groups.get()` and `route_tables.get()`;
  rules and routes Azure adds for the instance are marked `service_aided`.
  `subnet_allow_any_to_any_rules` names custom rules, service-aided ones
  included, allowing every protocol and port from any address to any address, and
  `subnet_unrestricted_internet_outbound` reads the NSG the way
  `azure_network_security_groups` does. `subnet_smb_outbound_allow_rules` names
  custom rules allowing TCP 445 out to any address, and
  `subnet_public_all_ports_inbound_allow_rules` names custom rules allowing every
  port in from a source list that includes public addresses; both leave the
  service-aided rules out. `instances_subnet_rules_unknown` counts the instances
  whose subnet or NSG couldn't be read, so none of these rule fields could be
  judged. The instance's
  `maintenance_configuration_id` is resolved through
  `publicMaintenanceConfigurations` to its window (start, duration, time zone,
  recurrence), with `maintenance_window_default` for `SQL_Default` and
  `instances_maintenance_window_unknown` counting instances with no configuration
  id. The window is read only when `providers.get()` finds `Microsoft.Maintenance`
  registered (reported as `maintenance_provider_registration_status`); unregistered,
  or a 409 `MissingSubscriptionRegistration` on the read, leaves the window null
  without failing the run, and `maintenance_window_default` still comes from the
  id. Each user
  database lists how many columns carry each sensitivity label and information
  type from `managed_database_sensitivity_labels.list_current_by_database()`,
  without column names. A read that failed leaves the fields built from it
  null; summary counts count only known values, and the user-database counts are
  null, like `total_user_databases`, when any instance's database list failed.
  Like the other per-instance
  reads, these skip an instance the `resource_exclusions` patterns take out, and
  the new counts cover only in-scope instances. Reader is still enough. Adds
  KSI-CNA-DFP, KSI-CNA-RNT, KSI-SVC-PRR and KSI-PIY-GIV, and the fetcher's
  `description` and `instructions` now follow the plain-text format.
- **`azure_entra_service_principals` 0.2.0: owners and granted API permissions.**
  Each service principal now lists its owners and its application's owners
  (`has_owner`), its application permissions named from the resource's app roles,
  and its delegated grants, with privileged Microsoft Graph permissions flagged.
  Tenant-wide data permissions (mail, files, sites, chats) count as privileged only
  as application permissions, since delegated they reach only what the signed-in
  user can open; a permission that can't be named reads unknown and is counted.
  Only Graph permissions are judged: one on any other API (Exchange, SharePoint)
  reads `privileged: null` with `judged: false`, and leaves the principal's
  `has_privileged_permission` null unless it also holds a privileged Graph one.
  The summary adds ownerless principals holding credentials, principals whose
  only owners are disabled, principals holding privileged Graph permissions and
  `delegated_grants_status`; the existing fields are unchanged. Delegated grants
  need DelegatedPermissionGrant.Read.All (or Directory.Read.All) and read null
  without it (`delegated_grants_status: not_authorized`, told by the 401 or 403
  status). User owners' names and account state need User.Read.All (or
  Directory.Read.All); without it they read null, and so does the disabled-owner
  count. A principal deleted between reads reads null alone. Also maps to
  KSI-PIY-GIV and KSI-IAM-ELP.
- **One privileged Graph permission judgment.** `azure_entra_service_principals` and
  `azure_managed_identity_configuration` (0.1.1) now share it: any application
  permission with ReadWrite or FullControl in its name, tenant-wide reads, and a
  list of permissions that grant access, take over sign-in or change the tenant's
  controls, matched in any case. For managed identities the only newly flagged
  permission is User.ManageIdentities.All.
- **`azure_sentinel_data_sources` 0.2.0: last data received per connector.**
  Each workspace gains `connectors`: every connector definition installed from
  Content Hub (returned by the preview `dataConnectors` listing), every codeless
  definition (`dataConnectorDefinitions`), and each built-in connection kind
  whose definition isn't installed. Each data type carries its last data
  received in the window, measured with the definition's own
  `lastDataReceivedQuery` as the Sentinel portal does, or a built-in query for a
  connection without one. A data type that is a whole table takes its time from
  the per-table ingestion query, and the rest, parser functions and unions
  included, run as one union per 100. A query that starts with `let` can't sit
  inside a union, so it runs on its own, as written, and so does each query of
  a batch that fails as malformed. Tables on the Basic or Auxiliary plan,
  which the query API can't read, are listed in `tables_not_measured`, and data
  types on them read as unmeasured. A connector is `connected` when any data
  type received data, and lists the connections that feed it, including the
  Defender XDR connection for alert products it carries (definitions whose
  `MtpAlerts` values are all in Defender XDR's own list, so not tenant-based
  Defender for Cloud or Defender for IoT). An `alert_only`
  connector, whose data types are all SecurityAlert queries (Defender for
  Endpoint, Defender for Office 365, Defender for Identity, Defender for Cloud,
  Defender for Cloud Apps, Defender for IoT, Entra ID Protection and Insider
  Risk Management), is quiet rather than not connected when no alert fired in
  the window and a linked connection, its own or Defender XDR's, has alerts
  enabled. One never connected, or whose connection has alerts Disabled, stays
  not connected. A quiet connector still reads `connected: false`. The Cloud
  Discovery table counts against Defender for Cloud Apps only when its
  connection turns Cloud Discovery logs on. Where
  Sentinel health monitoring is on, `connector_health` holds each connection's
  latest SentinelHealth status and reason, and each connector shows the worst of
  its connections; `connectors_unhealthy` counts the connections whose latest
  status is Failure or Warning. The status is read from Data fetch status change
  events (Success or Failure) only, so the hourly Informational failure summary,
  written only after polling errors, can't hide a Failure.
  `data_connectors` now also lists kinds only the preview
  listing returns, such as Defender XDR (`MicrosoftThreatProtection`), with
  `seen_in` saying which listing returned each.
  `data_connectors_total` now includes these preview-only kinds, so its value
  rises on an existing workspace that has one.
  `connectors_configured_without_data` lists the connectors that have at
  least one connection, their own or a linked one such as Defender XDR, but
  received no data in the window and aren't quiet: unlike
  `connectors_not_connected`, it leaves out connectors installed from Content Hub
  with no connection, so a validator can require it to be 0, and the summary
  reads null if any workspace's connectors couldn't all be listed and measured,
  not just when none could. Workspaces also gain
  `connectors_total`, `connectors_connected`, `connectors_not_connected`,
  `connectors_quiet`, `connectors_configured_without_data`,
  `connectors_unhealthy`, `health_monitoring` and `notes`. The summary gains
  `connectors_connected`, `connectors_not_connected`, `connectors_quiet`,
  `connectors_configured_without_data`, `workspaces_with_health_monitoring` and
  `connectors_unhealthy`, each null when nothing could be measured, and
  `data_connectors_total` is now null rather than 0 in that case. The
  description and instructions use the plain-text layout.

- **`azure_sentinel_analytics_rules` 0.2.0: rule queries, suppression, the
  tables each rule reads and quiet incident-creation rules.** Each rule now carries its KQL query's
  `query_sha256` and `query_length` (the `query` text itself only with
  `SENTINEL_RULE_QUERY_TEXT=true`, since detection queries hold strings a web
  firewall refuses), `suppression_enabled` and
  `suppression_duration`, and `tables_read`: the local workspace tables its
  query names, in code, bracket-quoted (`['T']`) or as a string passed to
  `table()` or to a function the query defines (`tables_from: query`), else the
  data types its template lists (`tables_from: template`). Templates are listed
  at the stable api-version; a template a rule uses that only the preview
  api-version has (an NRT rule's) is read from it by name. A name
  that is also a column, such as `Operation`, or that the query assigns
  (`extend Event = …`, `datatable(Event:string)`), counts only where a table can
  stand; names the query binds (`mv-expand`, `mv-apply`, `as`, `withsource=`),
  names after a `.` (`workspace("x").T`, `parse_json(c).Event`) and wildcard
  unions don't count. A name the workspace doesn't list counts as a table it
  never provisioned where only a table can stand, unless it is one of the
  workspace's functions (read from saved searches); a template's data types
  count whether or not the workspace lists them, except `_`-prefixed parsers.
  When included, the `query` is
  the rule's full KQL as written, so it can hold the user names, IP addresses
  and file paths the rule names. Incident-creation rules read `SecurityAlert` and
  have data only when their own product sent an alert. Each workspace lists the
  tables enabled rules read with their last ingestion, the ingesting tables no
  enabled rule reads (`SecurityAlert` left out, since it also holds Sentinel's
  own alerts), the arriving tables enabled rules read only through their
  templates' data types, and the enabled rules missing data: a table their query reads
  got nothing in the window (`SENTINEL_INGESTION_WINDOW_DAYS`, default 14), or
  none of their template's data types did, since a template lists alternative
  sources. Fusion, ML Behavior Analytics and Threat Intelligence rules have no
  query and read as `tables_read: null`, counted in
  `enabled_rules_tables_unknown`. Each workspace also reports
  `enabled_rules_suppressed`, `ingestion_window_days` and
  `workspace_tables_listed`. The summary's counts are null, not 0, when no
  workspace could be checked. `templates_available` and `templates_in_use` now
  also count the preview-only templates rules use. The ingestion query
  needs Log Analytics Reader as well as Microsoft Sentinel Reader. Also mapped
  to `KSI-IAM-SUS`. An enabled incident-creation rule whose product sent no
  alert in the window stays in `enabled_rules_missing_data`. Each workspace also
  lists it in `enabled_rules_quiet`, with the connection kinds that have its
  alerts enabled and the reason, when a data connection that sends that
  product's alerts has alerts enabled: the product's own connection, or Defender
  XDR's for Entra ID Protection and Defender for Identity, Endpoint, Office 365
  and Cloud Apps. Defender XDR doesn't carry Defender for Cloud or Defender for
  IoT alerts. No alert in the window is normal for these rules, so a summary
  `enabled_rules_missing_data` equal to the new `enabled_rules_quiet` means
  every rule missing data is quiet. A rule whose product has no connection with
  alerts enabled, a scheduled rule reading `SecurityAlert`, and a rule reading
  another table with no data are never quiet. The data connectors are listed
  (stable and preview api-versions; only the preview returns Defender XDR's
  connection) only when such a rule exists. A failed stable listing is an API
  failure, a failed preview listing is a note, and either leaves
  `enabled_rules_quiet` null unless each rule is quiet through a connection
  that was read. The summary count is null if any workspace with a known
  `enabled_rules_missing_data` has an unknown `enabled_rules_quiet`. Listing the
  data connectors needs no access beyond Microsoft Sentinel Reader.
- **`azure_key_vault_key_rotation` 0.2.0 covers certificates.** Each vault now
  lists its certificates with their expiry (`expired`, `days_until_expiry`),
  thumbprint and policy: issuer, validity, key shape and lifetime actions, read as
  `auto_renew_enabled`. A vault whose certificate list answers 401 or 403 reads
  `certificates_status: not_authorized` instead of looking like a vault with no
  certificates, and any other error fails the run. New
  `results.app_service_certificates` lists every App Service certificate with its
  expiry and `source`: `key_vault`, `managed` or `uploaded`. A Key Vault-backed one
  says whether its last sync succeeded and, where the vault was readable, whether
  the certificate behind it auto-renews. The PFX, certificate blob and password are
  never read. `web_provider_registration_status` in results and summary tells "App
  Service not in use" from "no certificates"; a failing `certificates.list()` or
  Microsoft.Web `providers.get()` fails the run. Summary adds certificate and App
  Service certificate counts, expired and expiring-within-30-days counts, and
  `certificate_auto_renew_percentage` over readable policies. Adds the
  `azure-keyvault-certificates` dependency to the `azure` extra. Also mapped to
  `KSI-SVC-SIN`. Existing fields are unchanged. A read-only production run with Reader exercised the `not_authorized`
  path and the App Service list; readable vault certificates and managed or uploaded
  App Service certificates are proven by synthetic tests only.
- **`azure_rbac_role_assignments` 0.3.0: PIM eligibility, standing and activation
  rules.** Every active grant, at every scope, now carries `standing`:
  `permanent`, `time_bound` or `pim_activated`, read from its PIM schedule
  instance. PIM lists most grants, including ones made outside it, as assigned
  with no end date; a grant it lists no schedule for also reads permanent and is
  counted in `assignments_without_pim_schedule`. PIM-eligible assignments are
  listed in `eligible_role_assignments`. The over-broad roles' subscription-scope
  PIM settings are in `pim_role_policies`: MFA or authentication context,
  justification, approval, maximum activation hours, and whether permanent
  eligible or active assignments are allowed; `over_broad_role_policies_read`
  names the roles read. The policy lists read null unless all four were read
  and each has the rule the list depends on, so an unread setting never reads
  as compliant. A role with no authentication-context rule doesn't make the MFA
  list null: it is judged on MFA alone, and listed when MFA is off. The summary
  adds the standing, eligibility (`total_eligible_role_assignments` and others)
  and policy keys; each reads null
  when the PIM read it depends on fails. Without Entra ID P2 or ID Governance,
  `pim_available` is false, the PIM reads that succeeded are kept, and the run
  succeeds. Any other PIM refusal now fails the run with `not_authorized` where
  0.2.0 succeeded; the role-assignment evidence is still written. Every existing
  field and summary key is unchanged. Reader is enough; a custom role also needs
  the three `Microsoft.Authorization` PIM read actions.
- **`azure_app_service_configuration` 0.3.0: cipher suites, basic-auth publishing, Key Vault
  references and runtime end of support.** Each web app now reports its minimum TLS cipher
  suite and the suites still allowed (whether CBC or static-RSA suites remain), the SCM site's
  minimum TLS version, whether basic-auth publishing is allowed on the SCM and FTP endpoints,
  which app settings and connection strings are Key Vault references and whether each
  resolves, and whether each declared runtime is past end of support, joined to App
  Service's own runtime stack list. All Reader GETs; no setting value is read. Existing
  fields are unchanged. Also maps to KSI-SVC-VCM (client certificate mode and managed
  identity).
  - **Opt-in literal-secret scan.** With `scan_literal_secrets` on (off by default), it
    reads app settings and connection strings through config/list, which needs
    `Microsoft.Web/sites/config/list/action`, and lists the names of those holding a
    literal secret instead of a Key Vault or App Configuration reference, each with the
    reason (`credential_in_value` or `secret_like_name`). Values are classified in memory
    and never written. A 403 reads `not_authorized` for that app and a ReadOnly lock's 409
    reads `not_read`; neither is a collection failure. When apps exist but none could be
    scanned, the secret counts are null rather than 0. The same read supplies a Windows
    app's Node version (`WEBSITE_NODE_DEFAULT_VERSION`, matched to the Node stack only and
    written only when it is a version number) to runtime support; without it, a Windows
    app on the default .NET Framework v4.0 reads as unknown rather than supported.
    Production sites only; deployment slots are not read.
- **`azure_storage_encryption_status` 0.2.0 adds geo-replication, access-key age
  and containers.** Each account now carries its primary and secondary region and
  their status, and a geo-redundant account its replication health from
  `get_properties(expand=geoReplicationStats)`: status, last sync time,
  `sync_lag_minutes` (measured when each answer arrives, never below 0) and
  whether it can fail over. A `LastSyncTimeUnavailable` answer reads
  `stats_status: unavailable` rather than failing the run. Both access keys get an
  age from `keyCreationTime`, judged to the moment against the key expiry policy
  (`access_keys_within_expiration_period`); `listKeys` is never called. A key with
  no `keyCreationTime` (an older account whose keys were never rotated since Azure
  began recording it) has an unknown age, so the account's and the summary's
  maximum age and the 90-day and beyond-policy counts read null rather than
  leaving it out; the longest sync lag is null the same way while any
  geo-redundant account's lag is unknown. Every blob container is listed with its
  public access level, `anonymous_access_effective` (the account must not forbid
  it: an unset `allowBlobPublicAccess` allows it, as Azure documents; and its
  network must admit public clients, which public network access Disabled does
  not, nor, outside `SecuredByPerimeter`, a firewall that denies by default with
  no IP or virtual network rule), metadata keys (never values) and its immutability and legal-hold flags. The account's
  tags are recorded with `owner_tag` and `classification_tag`, taken from tag keys
  set by the new `owner_tag_keys` and `classification_tag_keys` config. Summary
  adds geo-replication, key-age, container and tag counts. Any other error reading
  geo stats or listing containers fails the run. Also maps to `KSI-CNA-OFA`,
  `KSI-RPL-ABO` and `KSI-PIY-GIV`. One existing field changes:
  `allow_blob_public_access` reads an unset `allowBlobPublicAccess` as true, as
  Azure treats it (the same rule as shared-key and cross-tenant access), so
  `public_blob_access_accounts` now counts those accounts.
  A read-only run on a real subscription with Reader exercised geo stats, key ages
  and container listing; `LastSyncTimeUnavailable`, key expiry policies,
  immutability policies, legal holds and container metadata are proven by
  synthetic tests only.
- **`azure_front_door_origins` 0.5.0: Kudu and silent regions.** An app whose
  Kudu (scm) site has its own access restrictions
  (`scmIpSecurityRestrictionsUseMain` off) that let every public caller in is no
  longer `locked_to_front_door`: the gap is `scm_public_access_unrestricted`,
  counted in `serving_app_service_origins_scm_public_access_unrestricted`, and
  each record lists the Kudu rules. `all_regions_healthy_last_hour` is null when
  a region with an enabled origin has no value for the last hour (false still
  wins when a region is known to be unhealthy), so a region that went silent no
  longer reads as healthy. Custom domains are now always read, for
  `in_scope_hosts`.
- **`azure_front_door_origins` 0.3.0: live origin health and traffic per region.**
  Hourly Azure Monitor metrics for each profile over `metrics_lookback_days`
  (default 7, at most 30): `OriginHealthPercentage` (average and minimum) by origin
  and group, and `OriginRequestCount` by origin, matched to origins by host name or
  origin host header. `origin_health` rolls them up per group and region: health,
  healthy hours (measured against the share of probes the group's load-balancing
  settings require), requests and request share, whether every region was healthy
  in the profile's newest hour with health data and serving in its newest hour
  with requests (taken separately, since ingestion lags per profile and per
  metric; a group silent that hour reads as not serving, and an hour older than
  the window's last 3 leaves both unknown), and `traffic_shifts`, each hour the
  set of serving regions changed. Adds KSI-RPL-TRC. `production_tag` moves from `config_schema`
  to `target_schema`, so each subscription target sets its own tag (same
  `AZURE_PRODUCTION_APP_TAG` variable). Existing fields are unchanged.
- **`azure_front_door_origins` 0.2.0: App Service origin lockdown and regional
  twins.** Each origin that is an App Service app or slot (by its azureOrigin, its
  private-link target, or the app whose host name it uses) is listed in
  `app_service_origins` with the app's access restrictions, its
  `publicNetworkAccess`, its plan's capacity and zone redundancy, and
  `locked_to_front_door`: public access is off, or the only public allow rules are
  `AzureFrontDoor.Backend` rules whose `X-Azure-FDID` value is the profile's own
  `frontDoorId` (read with `profiles.get`), or that of another profile in the
  subscription that also serves the app (listed in `fronting_front_door_ids`).
  `lockdown_gaps` names what fails; the id of a profile that doesn't serve the app
  is `other_front_door_id_allowed` (listed in `other_front_door_ids_allowed`),
  since that profile may not have the serving profile's WAF. Resource Graph lookups page
  in a stable order and fail on a truncated result or a repeated skip token. Every app in the subscription (narrowed by the
  new optional `production_tag`) is listed in `production_apps`, flagged when no
  serving origin group reaches it, when no enabled origin in another region of its
  group is its twin, or when the twin's plan has fewer instances. Existing fields
  are unchanged; `profiles` gain `front_door_id`.
- **`azure_dns_configuration` 0.2.0: public record sets.** Each public zone now
  lists `record_sets` (`record_sets.list_all_by_dns_zone`): name, FQDN, type, TTL,
  `targets` (the A, AAAA, CNAME, MX, TXT, NS, PTR, SRV, CAA or SOA values) and
  the alias target resource with its type. Each A, AAAA or CNAME record gets a
  `failover_method`: `front_door` or `traffic_manager` (an alias to one, or a CNAME
  to its `azurefd.net` / `trafficmanager.net` / `usgovtrafficmanager.net` host),
  `cdn`, or `record_update` (a fixed target, so failing over means changing the
  record within its TTL). A record that points at another record set in the zone
  (an alias, or a CNAME to a name in the zone) takes that record set's method, one
  link deep, and names it in `same_zone_target` when the zone holds a record set
  of that name and type (a name in a delegated child zone isn't a link). Dangling
  aliases and CNAMEs to deleted hosts aren't detected. New summary fields count record sets by type,
  aliases, empty endpoint records and endpoints by failover method; zones whose
  record sets can't be read are null and fail the run. Adds KSI-CNA-MAT,
  KSI-RPL-ABO and KSI-RPL-TRC. Existing fields and keys are unchanged.

- **`azure_resource_diagnostic_settings` 0.2.0 shows whether resource logs arrive.**
  A diagnostic setting naming a workspace did not show that logs reach it. For
  each Log Analytics workspace an exporting setting names, one query over
  `INGESTION_LOOKBACK_DAYS` (default 7) gives every resource in the subscription
  its newest record time and record count. Tables written whatever a setting
  says are left out, because their rows name a resource without being its logs:
  the activity log, metrics, monitoring agent tables (InsightsMetrics, Perf,
  Heartbeat, Syslog, Event) and Container Insights. `union *` skips Basic and
  Auxiliary plan tables, and querying them bills per GB scanned, so they are
  skipped unless `BASIC_LOGS_LOOKBACK_HOURS` is set above 0 (default 0); then
  each is queried on its own over that many hours through the query API's
  `/search` endpoint, since `/query` refuses these tables (the shared
  `AzureRestClient` gains `search()` for this), and one that fails stays
  unqueried without failing the run. Each resource gains
  `log_analytics_ingestion` per destination, `last_ingested` and
  `ingested_in_window`: null when a destination refused the read or has an
  unqueried table that could hold the resource's logs (a storage service's own
  Storage*Logs table, or a resource-specific table unless every setting sending
  there is explicitly in AzureDiagnostics mode); false when every destination
  was read in full or was deleted. With `APPROVED_LOG_WORKSPACES` set, each
  setting carries `workspace_approved` and each resource
  `sends_to_approved_workspace`. `results.log_analytics_destinations` and new
  summary keys (`resources_with_recent_ingestion`,
  `resources_without_recent_ingestion`, `resources_ingestion_unknown`,
  `no_recent_ingestion_by_type`, `settings_exporting_to_unapproved_workspace`,
  and others) report the totals; `all_log_analytics_resources_ingesting` is
  null, not true, when no setting exports to Log Analytics. A refused destination (401, 403, or a
  subscription the caller can't see) does not fail the run. Checked read-only
  against a production subscription. Existing fields and summary keys are
  unchanged.

- **`azure_entra_authentication_policy` 0.3.0: trusted certificate authorities and
  certificate mapping.** The fetcher reads the certificate authorities trusted for
  certificate-based sign-in from the classic store
  (`GET /organization/{id}/certificateBasedAuthConfiguration`) and the PKI-based
  trust store (`GET /directory/publicKeyInfrastructure/certificateBasedAuthConfigurations`
  and each one's `certificateAuthorities`) into `trusted_certificate_authorities`:
  trust store, issuer, subject, root or intermediate, revocation list URLs,
  thumbprint, `not_after` and `days_until_expiry` from the certificate, and
  `expired` and `has_crl`. Each store's grant is optional: the classic store needs
  `Organization.Read.All` and the PKI store `PublicKeyInfrastructure.Read.All`.
  Refused, a store reads `not_authorized` in `certificate_authority_stores` and
  `classic_store_status` or `pki_store_status`, `classic_store_missing_permission`
  or `pki_store_missing_permission` names the grant, and the run still succeeds; any
  other failure fails it. For the PKI store, a
  cloud without the API (400 or 404) reads `not_available` the same way. The CA list
  (`trusted_certificate_authorities`) is null unless both stores were read; each
  store's own CAs are listed under `certificate_authority_stores`, null when that
  store wasn't read. With the X.509 method enabled it also reads users with
  their `authorizationInfo` (from the target groups, or from the directory only when
  X.509 targets all users) and the groups the enabled methods target. It counts every
  enabled member account X.509 targets, and lists in `x509_certificate_users` the
  first 100 that fail a check (`x509_certificate_users_truncated` says when more
  did), each with whether a
  certificate user binding matches it (`mapping`: `certificate_user_id` when a
  certificateUserIds binding's field matches the type of one of its ids,
  `unverified` when only a name binding could, which depends on the certificate, or
  `none`; `mapped`, `mapped_high_affinity`), the count and types of its
  certificate user ids (never the values), and the weaker
  methods (enabled, not phishing-resistant, not X.509 or guest-only email) that
  still reach it. The X.509 settings list each `certificate_user_bindings` entry.
  The summary adds `trusted_certificate_authorities`,
  `expired_certificate_authorities`, `certificate_authorities_expiry_unknown`,
  `certificate_authorities_without_crl` (a CA in both stores counted once, by
  thumbprint or, when a certificate can't be read, key identifier; null unless both
  stores were read), `classic_store_certificate_authorities`,
  `classic_store_status`, `classic_store_missing_permission`,
  `pki_store_certificate_authorities`, `pki_store_status`,
  `pki_store_missing_permission`, `x509_targeted_users`,
  `x509_targeted_users_unmapped`, `x509_targeted_users_mapping_unverified`,
  `x509_targeted_users_without_certificate_user_ids`,
  `x509_targeted_users_with_weaker_methods` and
  `x509_targeted_users_with_weak_methods` (SMS or Voice) and
  `x509_certificate_users_truncated`. The user counts are 0 when
  X.509 is off, and null when the policy, the users or a needed group can't be read;
  the CA counts are null when the CA read fails. `authentication_methods` now reads
  null, not an empty list, when the methods policy can't be read.

- **`azure_sentinel_incidents` 0.2.0: response timeline, monthly metrics, rules
  and entities.** Besides the latest SecurityIncident row per incident, which
  still gives close times and now tasks, the fetcher reads every update row in
  the lookback. Each incident gains:
  - `acknowledged_time_utc` and `hours_to_acknowledge`: the first update by a
    person that moves it to Active or Closed or gives it an owner or a different
    one (by object id when both updates have one, so a renamed owner isn't a
    different one), up to its first close, so a reopen never counts and removing an owner
    doesn't either; a person creating it already Active or owned acknowledges
    it at creation. Updates with no modifier, and those by automation rules,
    playbooks, alert grouping, Fusion, incident creation or the Defender XDR
    sync, don't count. Microsoft doesn't document what a person's update writes
    as the modifier, so any other modifier counts as a person, an unlisted
    system included. Known only when the creation row was read; a later row
    missing doesn't undo one already found.
  - `status_changes`, `owner_changes` and `severity_changes` (time, from, to and
    who made it), and `tasks` with status and completion time. Owners compare
    by object id when both updates have one, so a rename isn't an owner change,
    and an owner known only by object id is named by it. Times are each
    update's LastModifiedTime, and rows written at the same instant always sort
    alike.
  - `hours_to_detect` (first activity to creation), `comments_count`,
    `classification_comment` and `related_analytic_rule_ids`.
  - the `entities` on its alerts, as kind and identifier, from SecurityAlert
    joined on the incident's alert ids: up to 25 of each kind, processes as image
    name and process id, URLs as scheme and host only. Entities read
    as `null` when the alerts can't be read.
  - `provider_incident_id` and `provider_incident_url`: for an incident synced
    from Defender XDR, its id and link there; Microsoft Graph alerts give the same
    id as `incidentId`.
  - `owner_object_id` and `owner_email`, beside the existing owner names. An
    owner known only by email or object id is still an owner, in
    `history_complete`, `open_new_unowned_history_incomplete` and the backlog
    by owner.
  - `history_complete`: whether every update was read: the incident was created
    inside the history read, which starts at the lookback or SecurityIncident's
    retention, whichever is later; its creation row was read; and a row tied for
    the latest time read matches its current status, severity and owner (by
    object id when both sides have one, else by name) and, if its
    `lastModifiedTimeUtc` is within the last hour, is that recent. One already
    acknowledged before its oldest update read has no acknowledgement time rather
    than a late one. `updates_read` counts the update rows read for it.

  Each workspace gains `monthly`: per calendar month of the lookback, MTTD by
  month created, MTTA by month acknowledged and MTTR by month closed over the
  in-scope incidents, and the open backlog at month end by severity and owner
  over every incident, which is `null` for month ends older than
  SecurityIncident's retention; its `updates_retained` is true when the whole
  month is inside the history read. An older incident closed in the lookback leaves
  the backlog without counting in that month's MTTR, so monthly MTTR may read
  low. It also gains `recurring_titles`, `recurrence_by_title` and
  `recurrence_by_rule` (two or more incidents created in the lookback),
  `open_unacknowledged` (open, every update read, and no person has acknowledged
  it), `open_new_unowned_history_incomplete` (open, still New with no owner, and
  not every update read, so never counted in `open_unacknowledged`), and
  `mttd_hours`, `mtta_hours` and `mttr_hours`. When the update history can't be
  read, the timeline fields, `monthly`, `acknowledged_incidents` and
  `open_unacknowledged` are `null` rather than empty. When close times can't be
  read, `close_time_status` is `unknown` and the close-time counts are `null`,
  rather than every closed incident counting as missing. A SecurityIncident
  table the query can't find, in a workspace that lists an incident over an hour
  old, is hidden by table-level access: the run records an access failure and
  exits 1, and close times and history are unknown. In a workspace that lists
  none, or only incidents under an hour old that may not be ingested yet, it
  reads as empty, with a note. SecurityAlert is treated the same way when an
  incident over an hour old has alerts. SecurityAlert is cut to the incidents'
  alert ids before it is aggregated and joined, and a query whose result is too
  large for one response (over 64 MB or 500,000 rows) is read again in halves
  of the incidents, down to 64 shares, rather than failing the run.
  The summary's counts, existing ones included, are `null` when any workspace's
  incident list failed, the workspace list or a check for Sentinel failed, or a
  workspace named in `SENTINEL_WORKSPACES` wasn't found, and the counts that
  can be unknown are `null` when any workspace's value is; with no Sentinel
  workspace found they are 0.
  Each workspace also gains `limitations`: in a workspace connected to Defender
  XDR, analysts usually work incidents in the Defender portal and
  SecurityIncident shows mostly the XDR sync's updates, so those incidents read
  as not acknowledged and an open one can count in `open_unacknowledged`; their
  acknowledgement times would need Defender XDR's incident activity history,
  which neither SecurityIncident nor Graph's `security/incidents` (its current
  state and comments, but not when an incident was first activated or assigned)
  provides.
  Other existing fields are unchanged; KSI-PIY-RES is not mapped, since it isn't
  evidenceable.

### Deprecated

- **`uploaders/paramify_evidence/uploader.py`.** It still works and keeps its
  flags. It now hands the run to the same engine as `paramify upload`, prints a
  deprecation notice, and writes the notice under `deprecations` in
  `upload_log.json`. Use `paramify upload`.

### Removed

- **Datadog evidence fields with no source in the API.**
  - `datadog_siem_detection_rules`: `summary.rules_never_triggered_count`. It
    was always 0, because the rules API gives no data about when a rule fired.
  - `datadog_siem_configuration`: `data.notification_integrations` and
    `summary.notification_integrations_count`. They came from an endpoint that
    does not exist, so they were always empty. `data.referenced_webhooks` and
    `summary.notification_types` replace them.
  - `datadog_siem_configuration`: the suppression rule field `rule_id`.

### Fixed

- **Every secret has a description, and settings the fetcher defaults are no longer required.** 19 secret env vars
  across datadog, crowdstrike, okta, knowbe4, sentinelone, github, gitlab, rippling, checkov, paramify and splunk
  had no `description`, so `paramify describe` and the TUI said nothing about what they were or where to get them.
  Each now says both, with the same wording wherever fetchers share a variable. Four were declared required though
  the fetcher runs without them; they are now `required: false`, so `paramify validate` stops demanding them and the
  runner skips them when a manifest leaves them out:
  - Datadog `base_url` (`DATADOG_BASE_URL`, default `https://api.ddog-gov.com`) on all 13 fetchers.
  - Datadog `incidents_lookback_days` (`DATADOG_INCIDENTS_LOOKBACK_DAYS`, default 90) on `datadog_incidents_list`
    and `datadog_incident_timelines`, and `signals_lookback_days` (`DATADOG_SIGNALS_LOOKBACK_DAYS`, default 30) on
    `datadog_siem_signals`. They stay under `secrets`, so manifests that map them keep working unchanged.
  - Checkov `clone_token` (`GIT_CLONE_TOKEN`) on `checkov_terraform` and `checkov_kubernetes`, which clone a public
    repo without it (`checkov_bicep` already declared it optional).

  No fetcher's output changes, so no fetcher version moves.

- **More in-scope counts read null, not 0, when their list couldn't be read.** Each `in_scope_*` count, and the
  `excluded_*` count beside it, now reads null when the list it counts wasn't read, and 0 only when it was read and is
  empty; each list is judged on its own. `azure_alert_rules` 0.3.2, `azure_app_service_backups` 0.3.3,
  `azure_app_service_configuration` 0.5.2, `azure_app_service_deployments` 0.3.2 (and its `boundary_excluded_*`
  counts), `azure_app_service_plans` 0.3.2, `azure_key_vault_key_rotation` 0.6.2, `azure_log_analytics_workspaces`
  0.3.2, `azure_policy_compliance` 0.5.2 (still 0 with Microsoft.PolicyInsights unregistered),
  `azure_sql_managed_instance_configuration` 0.5.1 and `azure_vnet_egress_routing` 0.3.2. `scope_exclusions` gains
  the same unread state, so `azure_dns_configuration` 0.6.2 (`in_scope_record_sets`, also null while one zone's
  record sets are unread) and `azure_front_door_tls`, `azure_front_door_waf_coverage` 0.6.2 and
  `azure_front_door_origins` 0.8.2 (host, route and other counts) read null when the profile list wasn't read, and
  their `scope_exclusion_patterns_unmatched` is null then too.

- **`paramify run` stops its running fetchers on Ctrl-C or SIGTERM.** Each fetcher runs in its own session, so before,
  an interrupted run left it running and writing into the run directory. The runner now kills the fetcher's process
  group before exiting, and a run with `concurrency` starts none of its queued targets. `paramify run` turns SIGTERM
  into exit code 143 so it reaches the same cleanup.

- **Jira fetchers: a scoped API token sent to the site URL now gives the fix,
  not a generic `auth_failed`.** Jira answers `401 Unauthorized; scope does not
  match` on every call when a scoped token is used with
  `JIRA_BASE_URL=https://<site>.atlassian.net`. The run now stops with
  `bad_config` and names the gateway URL to use
  (`https://api.atlassian.com/ex/jira/<cloudId>`, or the Government Cloud
  gateway) and the site's `_edge/tenant_info` link that gives the cloudId.
  Through the gateway, the same answer is reported as `not_authorized`, a
  missing scope. `fetchers/jira/README.md` now lists all four Jira fetchers that
  need no admin access. New sections say how to run without Jira admin access
  and how to read this error.
- **Disk, Key Vault, storage and SQL Managed Instance fetchers: an unread list
  gives null counts, not 0.** When a list the run needs is refused (403),
  throttled or times out, every total, count and percentage built from it is
  null. Before, they read 0, which looked like "none found". Each run still
  fails as `partial_failure`.
  - `azure_disk_encryption_status` 0.3.0: when the disk list is not read, every
    disk count and percentage is null (including `total_disks`).
  - `azure_key_vault_configuration` 0.5.0: when the vault list is not read,
    every count is null. When any vault's diagnostic settings are not read,
    `vaults_with_diagnostic_settings`, `vaults_with_audit_logging`,
    `vaults_without_audit_logging` and `audit_logging_percentage` are null too;
    `vaults_audit_logging_unknown` still says how many.
  - `azure_storage_encryption_status` 0.5.0: when the account list is not read,
    every count is null (`total_storage_accounts` included). When any account's
    container list is not read, the container counts and `in_scope_containers`
    and `excluded_containers` are null; when any geo-redundant account's
    replication status is not read, `geo_replication_live_accounts` and
    `geo_failover_ready_accounts` are null. When any account's blob or file
    service properties are not read, `blob_versioning_accounts`,
    `container_soft_delete_accounts` (blob) and `share_soft_delete_accounts`
    (file) are null; each account records `blob_properties_status` and
    `file_service_properties_status` (collected, not_supported or failed).
  - `azure_sql_managed_instance_encryption` 0.4.0: when the instance list is
    not read, every count is null (`total_managed_instances` and
    `in_scope_managed_instances` included). The key counts are null when any
    instance's protector is not read, and the TDE counts when any instance's
    database list is not read.
  - `azure_sql_managed_instance_backups` 0.5.0: when the instance list is not
    read, every instance, database and failover group count is null. The
    database retention counts are null when any instance's database list is not
    read, and `instances_in_failover_group` when any instance's failover group
    membership is unknown.

- **`azure_aks_cluster_configuration` 0.5.0, `azure_redis_cache_configuration`
  0.3.0, `azure_managed_redis_configuration` 0.3.0 and
  `azure_rbac_custom_roles` 0.3.0: a list that could not be read gives null
  counts, not 0.**
  - When the cluster, cache or role definition list is not read, every count,
    percentage and list built from it in the summary is null (including
    `total_clusters`, `total_caches`, `total_role_definitions` and
    `custom_role_definitions`). Before they read 0 or empty. The run still
    exits 1 as `partial_failure`.
  - `azure_redis_cache_configuration`: the counts built from a per-cache read
    (`access_policy_assignments`, `firewall_allows_all_ips_caches`,
    `audit_logging_enabled_caches`, `maintenance_window_caches`,
    `geo_replicated_caches`) are null while any cache's read failed. Before they
    left that cache out.
  - `azure_managed_redis_configuration`: the database counts and
    `tls_only_clusters` (and its percentage) are null while any cluster's
    database list could not be read. Before they left that cluster out.

- **`azure_sql_managed_instance_configuration` 0.5.0: only a catch-all Internet
  Deny that covers every source restricts the subnet's Internet egress.** Before,
  any catch-all Deny toward the Internet counted, whatever its source, so a Deny
  limited to one subnet's addresses marked the instance restricted. Now the Deny
  must have a source of `*`, `0.0.0.0/0` or `VirtualNetwork`, or address ranges
  that together hold the instance's whole subnet (its own range or a wider one);
  a source-limited Deny is skipped and the walk goes on to the next rule. A port
  range of `0-65535` now counts as `*`. Affects `subnet_unrestricted_internet_outbound`
  and `instances_subnet_unrestricted_internet_outbound`.

- **`paramify upload` no longer sends an inventory direct when its channel has
  no artifact request.** A Paramify inventory pipeline runs only on a file in an
  approved batch, so a direct upload was stored and built nothing. The file now
  goes in an evidence-level batch. `delivery: direct` or `no_request: direct` on
  an inventory entry is refused, and so is an evidence set with validators
  attached (its batches never approve). `--plan` warns when the set approves
  MANUAL or the workspace has no batches.

- **Re-uploading an inventory that went direct before now runs the pipeline.**
  When the workspace has batches, files of the run that an earlier upload sent
  direct (with no batch) are sent again in a batch, with a plan warning, instead
  of being reported as already delivered while Paramify built nothing. With
  batches off nothing changes. A pipeline run already in a submitted or approved
  batch is a no-op even if the set has since gained a validator, and a no-op
  result carries `pipeline: {type, approved}` too.

- **A run-level `delivery: direct` or `no_request: direct` no longer refuses
  every inventory.** A pipeline entry ignores a `direct` it inherits from
  `run.paramify` and uses `delivery: auto` and `no_request: evidence`;
  `paramify validate` notes it, `paramify run` records those settings, and the
  upload plan compares against them. `direct` on the entry itself is still a
  validate error. A run recorded before this fix still refuses at upload; the
  refusal now says to set `no_request: evidence` on the entry or remove
  `direct` from `run.paramify`, then run again.

- **`paramify preset` (and `P` in the TUI) finds the sample of a per-target
  inventory.** It looked for `sophos_endpoint_inventory.json`, but the shipped
  inventory fetchers write one file per tenant or org
  (`sophos_endpoint_inventory_<tenant>.json`), so it never found one. It now takes
  the fetcher's files from the run's invocations (else `<stem>*.json` files whose
  envelope names the fetcher), skips ghost runs as `paramify runs` does, uses the
  first file as the sample and sums `asset_type` counts across the files. An
  unreadable file says `could not read <path>`; `--json` gains `problem`.

- **Saving a pipeline entry's form in the TUI keeps its settings.** The form hid
  `no_request` and `delivery`, and the save removed every key it did not show,
  so `no_request: refuse` was lost. The form now offers `no_request` (`evidence`
  or `refuse`) on a pipeline entry, still hides `delivery`, and a save touches
  only the keys the form shows.
- `azure_private_endpoint_configuration` 0.3.2 uses the existing native strict
  subscription setting for related Resource Graph lookups and skips wider
  visibility discovery in that mode. Foreign references remain unknown; an
  invalid strict flag or missing explicit target stops before authentication. Scoped lookups
  reject out-of-scope response rows. `results.lookup_scope` records the mode;
  default broad discovery and exclusion behavior remain unchanged.

- Azure Service Health uses API `2025-04-01` for Azure Government event
  lists, individual events and both detail actions. Other clouds retain
  `2025-05-01`; evidence fields and collection scope are unchanged.
- Key Vault key rotation derives a missing ARM `vault_uri` from the selected
  Azure cloud instead of defaulting sovereign-cloud reads to the public host.
  ARM-provided URIs and rotation-policy configured/readability semantics are
  unchanged.

- **`azure_defender_plans` 0.3.1 preserves pricing observations.** Each plan
  retains `observed_configuration` with the selected SDK-projected attributes,
  including extension `additional_extension_properties` such as exclusions.
  These are projected observations, not raw HTTP or proof of effective resource
  coverage. Missing or unrecognized extension, enforcement and inheritance flags
  stay `null` rather than `false`; extension summary counts include only flags
  explicitly enabled. Existing security-contact reads and failure handling are
  unchanged.

- **`azure_managed_identity_configuration` 0.3.0: an unread list gives null
  counts, not 0, and an unread federated-credential list no longer counts an
  identity as unattached.**
  - When the user-assigned identity list or the resource list is not read,
    every count built from it is null (the totals, the federated credential
    counts, and the counts over both kinds of identity). Before they read 0.
    The run still exits 1 as `partial_failure`.
  - `graph_access` is null, not `not_read`, when an identity list was not read.
    `not_read` now means both lists were read and held no identity to look up.
  - Before, an identity whose federated credential list could not be read
    counted in `unattached_identities_with_roles`. That count and
    `federated_only_identities_with_roles` are now null while any identity's
    role assignments, attachments or federated credentials are unread, and
    `user_assigned_identities_no_resource_attached` and the federated credential
    counts are null when their lists are unread for any identity.
  - When any identity's role assignments are not read, the role counts
    (`identities_with_broad_role`, `identities_with_subscription_or_higher_role`,
    the four `identities_<capability>` counts,
    `identities_without_role_assignments` and
    `role_assignments_unresolved_role`) are null. When Microsoft Graph is not
    read (`graph_access` `not_authorized` or `failed`),
    `identities_with_graph_roles` and `identities_with_privileged_graph_roles`
    are null. Before they read 0.

- **`azure_entra_authentication_policy` no longer shows Microsoft's password
  defaults when the tenant's settings could not be read.** Before, a failed
  `/groupSettings` read fell back to the template, so `password_settings_source`
  read `template_defaults` and the banned-password and lockout fields showed
  the defaults, though the tenant may have saved other values. The source and
  those fields are now null, and the failed read still fails the run. Version
  0.3.1.

- **`azure_network_security_groups` 0.6.0: only a catch-all Internet Deny that
  covers every source restricts Internet egress.** Before, any catch-all Deny
  toward the Internet counted, whatever its source, so a Deny limited to one
  subnet's addresses marked the group restricted. Now the Deny must have a
  source of `*`, `0.0.0.0/0` or `VirtualNetwork`; a source-limited
  Deny is skipped and the walk goes on to the next rule. A port range of
  `0-65535` now counts as `*`. A group with no catch-all rule at all still reads
  restricted. Affects `unrestricted_internet_outbound_groups` and
  `restricted_internet_outbound_groups`.
- **`azure_vpn_gateway_configuration` 0.3.0: `active_active_gateways` and
  `p2s_enabled_gateways` count only Vpn-type gateways.** Before, an ExpressRoute
  gateway could be counted too, so the figures could exceed `vpn_gateways`.
- **`azure_app_gateway_waf` `total_waf_policies` is null when the WAF policy
  list could not be read.** Before, a failed
  `web_application_firewall_policies.list_all` left only the policies a gateway
  references, read one by one, so the total looked like a small number of
  policies. The failed list still fails the run. Version 0.2.2.

- **`azure_network_flow_logs` 0.3.0: flow log counts are null when a flow-log
  list was not read.** Before, a failed Network Watcher list read as 0 flow
  logs and 0 watchers, and when one watcher's flow-log list failed the counts
  covered only the watchers that were read. Now the Network Watcher list failing,
  or any watcher's flow-log list failing, makes every flow-log count (totals,
  target types, retention, Traffic Analytics, unattached and unknown targets),
  `in_scope_flow_logs`, `excluded_flow_logs` and
  `resource_exclusion_patterns_unmatched` null. When the watcher list failed,
  `total_network_watchers`, `regions_with_virtual_networks_without_network_watcher`
  and `regions_without_network_watcher_count` are null too (before: 0, [] and 0). With every list read the output is the same.

- **`azure_data_services_configuration` 0.3.0: a service list that was not
  read gives null counts, and a MongoDB cluster with public access Disabled
  reads as disabled without its firewall rules.**
  - Before, an unread MongoDB, Data Explorer or Event Hubs list left every
    total and count built from it at 0, which looks like "nothing to check".
    They are now null, so a check can't pass on an empty read. The run still
    exits 1 as `partial_failure`.
  - Before, a cluster whose public network access is Disabled had
    `public_access` null when its firewall rule list failed, so
    `mongo_clusters_public_access_unknown` counted it. It is now `disabled`.
    Other clusters stay null. Each cluster's `firewall_rules` still reads null.
- **`paramify doctor` and the note before `paramify run` find an upload token
  in `.env`.** So do `manifest set-stack` and the stack picker in the TUI.
  Before, only `paramify stacks` and `paramify upload` read `.env`, and the
  others said that no token was set.
- **The TUI manifest screen shows each entry of a fetcher that the manifest
  lists twice.** Each row, its counts and the detail pane show that entry's own
  config. `paramify manifest validate` names the second and later entries of a
  fetcher by entry key (`aws_x#1: ...`).
- **A fetcher that writes over an earlier file in the same run fails.** Before,
  the second of two entries of one fetcher, or a fan-out that used one file name
  for each target, replaced the earlier evidence and passed. That invocation now
  fails with `error_code: output_overwritten` and names the file. Its record in
  `_run_metadata.json` lists the file under `overwritten`. The runner does not
  wrap that file in an envelope, and `paramify upload` does not send it: the plan
  shows it as an error, "overwritten later in this run". Before, a fan-out could
  upload the second target's data labelled as the first target's evidence.
  `paramify validate` gives a note for two entries of a fetcher that takes no
  targets.
- **The refusal for two channels on one stack names the owners.** Paramify makes
  one channel for each owner, so the old fix, to keep one channel, was not
  possible. The message now gives each channel's owner, and the fix says to
  upload the evidence in the app.
- **The upload plan says when the Paramify settings in the manifest changed
  after the run.** The upload uses the settings that the run recorded. When the
  manifest now sets a different stack, approval, no_request or delivery for an
  entry, the plan gives a note with the fix. The upload still uses the settings
  of the run.
- **`azure_entra_conditional_access_policies` 0.3.0: the all-users MFA figures
  count only policies that apply to every sign-in.**
  `enforced_mfa_for_all_users_and_apps`,
  `enforced_phishing_resistant_mfa_for_all_users_and_apps`,
  `mfa_required_for_admin_portals`, `mfa_required_for_azure_management_api` and
  `phishing_resistant_mfa_role_template_ids` used to count a policy that
  covered all users and apps, even one limited to risky sign-ins, or one that
  accepted a compliant device instead of MFA. They now skip a policy with any
  risk, client app type, platform, location, device filter, authentication flow
  or application filter condition, and a policy where another grant control
  can stand in for MFA. The all-users figures also skip a policy that excludes
  any app; the admin-portal and management-API figures skip it only when the
  excluded app is that resource. The phishing-resistant all-users figure also
  skips a policy that excludes a role. Counts that were 1 can now be 0, and
  the two booleans can now be false.
- **`azure_entra_conditional_access_policies` 0.3.0: guest and external-user
  exclusions are counted.** The `excludeGuestsOrExternalUsers` exclusion now
  counts in `enforced_policies_with_exclusions` and
  `distinct_excluded_principals`, which undercounted a policy whose only
  exclusion was guests. Each policy's `users` records the guest types and the
  tenant scope kind (`all` or `enumerated`, never tenant ids) for both
  `include_guests_or_external_users` and `exclude_guests_or_external_users`;
  `enforced_policies_excluding_guests_or_external_users` and
  `excluded_guest_or_external_user_types` are new summary fields.

- **`azure_entra_app_registrations` 0.2.1: a failed applications read nulls
  every summary count.** When the Graph applications read was denied, failed or
  stopped part-way, the counts (credentials, expired, expiring, without expiry,
  the rotation percentage and the rest) read 0 or a short number. They are now
  null, as `credentials_issued_beyond_approved_lifetime` and
  `credentials_without_lifetime` already were; `approved_lifetime_days` and
  `rotation_threshold_days` are settings and stay. `partial_failure` and the
  exit code are unchanged.

- **`azure_ai_services_configuration` 0.2.1 names its search service counts.**
  When the search service list is not read, the counts that become null are the
  ones in an explicit `SEARCH_KEYS` set, not those whose key happens to contain
  `search_service`, and a test checks every summary key falls in exactly one
  group. Output is unchanged.
- **Azure resource exclusions: `resource_exclusion_patterns_unmatched` is null
  when a resource list was not read.** Before, a list that failed (or had no
  credential or subscription) left every configured pattern in the field and
  logged "matched nothing" for each, as if the patterns were mistyped, though
  none was compared to a resource. The field is now null, with no warning,
  whenever a list the fetcher needs was not read. The shared
  `ResourceExclusions` gains `mark_unread()`, and `summary()` does the same when
  any in-scope count is null. Each fetcher's description says so. Output
  changes only on an unread list; with every list read it is the same. Versions:
  `azure_activity_log_alerts` 0.3.1, `azure_ai_hub_configuration` 0.2.1, `azure_ai_services_configuration` 0.2.2, `azure_aks_cluster_configuration` 0.3.1, `azure_alert_rules` 0.3.1, `azure_api_management_configuration` 0.2.1, `azure_app_gateway_backend_tls` 0.2.1, `azure_app_gateway_tls_listeners` 0.2.1, `azure_app_gateway_waf` 0.2.1, `azure_app_service_backups` 0.3.2, `azure_app_service_configuration` 0.5.1, `azure_app_service_deployments` 0.3.1, `azure_app_service_plans` 0.3.1, `azure_backup_recovery_status` 0.4.1, `azure_backup_vault_protection` 0.1.1, `azure_bastion_configuration` 0.1.1, `azure_change_provenance` 0.3.1, `azure_container_registry_configuration` 0.2.1, `azure_container_workloads_configuration` 0.2.1, `azure_cosmosdb_configuration` 0.2.1, `azure_data_services_configuration` 0.2.1, `azure_databricks_workspace_configuration` 0.2.1, `azure_ddos_protection` 0.2.1, `azure_defender_assessments` 0.4.1, `azure_defender_vulnerability_findings` 0.1.1, `azure_disk_encryption_status` 0.2.1, `azure_dns_configuration` 0.6.1, `azure_firewall_configuration` 0.1.1, `azure_front_door_origins` 0.8.1, `azure_front_door_tls` 0.6.1, `azure_front_door_waf_coverage` 0.6.1, `azure_front_door_waf_policies` 0.2.1, `azure_function_app_configuration` 0.2.1, `azure_key_vault_configuration` 0.4.1, `azure_key_vault_key_rotation` 0.6.1, `azure_log_analytics_deletion_rights` 0.2.1, `azure_log_analytics_query_audit` 0.2.1, `azure_log_analytics_workspaces` 0.3.1, `azure_log_storage_immutability` 0.2.1, `azure_managed_identity_configuration` 0.2.1, `azure_managed_redis_configuration` 0.2.1, `azure_monitor_fired_alerts` 0.2.2, `azure_mysql_configuration` 0.2.1, `azure_network_flow_logs` 0.2.1, `azure_network_security_groups` 0.5.1, `azure_policy_assignments` 0.4.1, `azure_policy_compliance` 0.5.1, `azure_postgresql_configuration` 0.2.1, `azure_private_dns_zone_configuration` 0.4.1, `azure_private_endpoint_configuration` 0.3.1, `azure_rbac_custom_roles` 0.2.2, `azure_rbac_role_assignments` 0.4.3, `azure_redis_cache_configuration` 0.2.1, `azure_residual_resources` 0.3.1, `azure_resource_diagnostic_settings` 0.4.1, `azure_resource_inventory` 0.4.1, `azure_resource_locks` 0.1.1, `azure_sentinel_analytics_rules` 0.3.2, `azure_sentinel_automation_rules` 0.2.1, `azure_sentinel_data_sources` 0.4.1, `azure_sentinel_incidents` 0.3.1, `azure_service_availability` 0.1.1, `azure_service_health_advisories` 0.1.1, `azure_service_log_records` 0.2.1, `azure_sql_encryption_status` 0.2.1, `azure_sql_managed_instance_backups` 0.4.1, `azure_sql_managed_instance_configuration` 0.4.1, `azure_sql_managed_instance_encryption` 0.3.1, `azure_sql_server_configuration` 0.2.1, `azure_storage_encryption_status` 0.4.1, `azure_virtual_wan_configuration` 0.2.1, `azure_vm_hardening_status` 0.3.1, `azure_vnet_egress_routing` 0.3.1, `azure_vpn_gateway_configuration` 0.2.1, `azure_zone_redundancy` 0.1.1.
  Two fetchers also null counts that read 0 on an unread list:
  `azure_key_vault_configuration` `in_scope_key_vaults` and `excluded_key_vaults`,
  and `azure_storage_encryption_status` `in_scope_storage_accounts` and
  `excluded_storage_accounts`.
  `azure_policy_compliance` now marks a task whose deployment list failed as
  unread even after an earlier task returned rows; before, a local list took
  over the name of the caller's list, so `deployments_complete` stayed true.
  `azure_resource_inventory` also nulls the field when the Defender assessments
  or Policy states query fails, since patterns are matched against those rows
  too.
- **The TUI's Paramify tab fits a 160x50 terminal.** Below 242 columns the
  scripts-sync panel was squeezed to its border, its buttons drawn over the log,
  and a missing-token preflight error ran off the evidence panel behind a
  horizontal scrollbar. The scripts and log panels now share the space left
  under the evidence and scan-report panels, each with a minimum height, and
  preflight errors and warnings wrap under their table.
- **TUI tables no longer keep a cut-off row.** A row that arrived from a worker
  could be drawn before its table widened the column, and Textual kept that
  drawing (`demo_he` for `demo_hello` in the scripts plan) until a hover or a
  resize. Every table now redraws once its columns are sized.
- **Checkov Terraform/Kubernetes 0.2.1:** preserve Checkov summary counts when
  `--quiet` omits passed/skipped details. Terraform resource exclusions move a
  failure to skipped without dropping quiet-mode passes or changing the total.
  Clarify that `metadata.skip_checks` records CLI skips; discovered Checkov
  configuration must also be retained to review effective exclusions.

- **`azure_key_vault_key_rotation` 0.6.0: Key Vault's default rotation policy no longer counts as a
  configured one.** A key never given a rotation policy answers a default policy (a Notify
  action only, no id or creation time), not a 404, and `keys_with_rotation_policy` counted it,
  so "has a rotation policy" passed with nothing set. It now counts only a policy with an id or
  a creation time. Each key record has a new `rotation_policy_configured`; `keys_with_rotation_enabled`
  is unchanged.

- **`azure_key_vault_key_rotation` 0.5.0: unlisted vaults no longer read as zero expired certificates.**
  `expired_certificates` and `certificates_expiring_within_30_days` are null when any
  in-scope vault's certificates could not be listed (refused with 401 or 403, failed, or
  no data-plane address), where they read 0 and let a check pass with nothing read. A
  refused list still exits 0 and shows in `certificate_not_authorized_vaults`. New
  `certificates_without_expiry` counts listed certificates with no expiry date, which
  are in neither expiry count.

- **Datadog: a failed page no longer reads as a complete collection.** Before,
  a request error on any page stopped the walk, and the fetcher reported
  `success` with the records it had. An auth error on the first page read as
  "no monitors" or "no hosts", with exit 0. Paging now uses one shared helper,
  `fetchers/datadog/_shared/datadog_paging.py`. An error on the first page
  fails the run with `auth_failed`, `not_authorized`, `rate_limited` or
  `target_unreachable`. An error on a later page keeps the records collected,
  sets `status: partial_failure`, records the page reached in
  `metadata.api_failures`, sets each summary figure counted from the list to
  `null`, and exits 1 with `partial_failure`. Every result now carries
  `metadata.partial_failure` and `metadata.api_failures`, including the empty,
  `not_available` and failed results. A missing environment variable fails with
  `bad_config`. A 429 is retried up to three times, after the wait in the
  `X-RateLimit-Reset` header (at most 60 seconds). In the SIEM
  fetchers, a 403 or 404 on the first page reads as `not_available` only when
  the content pack states endpoint reports `onboarding` content packs, the same
  rule as `datadog_siem_configuration` below. Otherwise it is a failure, with
  the check's result in `siem_state`. On a later page, it is a partial failure.
  The rule lives in `fetchers/datadog/_shared/datadog_siem_state.py`. Changed:
  `datadog_apm_services`, `datadog_infra_agent_checks` and
  `datadog_monitors_list` (0.1.0 → 0.1.1), and `datadog_incidents_list`,
  `datadog_incident_timelines`, `datadog_siem_detection_rules` and
  `datadog_siem_signals` (0.1.0 → 0.2.0, with the field changes in the next
  entry and under **Breaking**). Also:
  - `datadog_incidents_list` and `datadog_incident_timelines` read only the
    first 100 incidents. They stopped on a `meta.pagination.total` field that
    the API doesn't return. They now read pages until a short page.
  - `datadog_incident_timelines` reported "No incidents found" with exit 0
    when the first incidents page failed, for example with a 401 or 403. That
    is now a failure. A failed timeline read for one incident gave an empty
    timeline. It now gives `timeline_cells: null` for that incident, an entry
    in `metadata.api_failures` and `status: partial_failure`.
  - The incidents date filter (`filter[created][start]` and
    `filter[created][end]`) is not a documented parameter. Both incident
    fetchers still send it, but they now also drop each incident created
    before the lookback window, so the evidence and the summary cover only
    the window. The new `summary.incidents_outside_lookback_dropped` counts
    the incidents dropped.
  - `is_default=false` is not a documented parameter of the detection rules
    endpoint. `datadog_siem_detection_rules` now keeps only custom Cloud SIEM
    rules itself.
  - `datadog_infra_agent_checks` reported "No hosts found" when the host count
    request timed out or returned a body that is not JSON. That is now a failure.
- **Datadog fetchers read fields where the API puts them.** Several evidence
  fields were always null, 0 or a constant, so a validator that read them
  failed, or passed on a value that never changed:
  - `datadog_incidents_list` 0.2.0: `commander_id` comes from
    `relationships.commander_user`. `resolution_hours` and
    `summary.avg_resolution_hours` parse timestamps with fractional seconds
    (`…00.000Z`). `status` reads the incident `state`.
  - `datadog_incident_timelines` 0.2.0: each timeline cell keeps its `content`
    text, `important` flag and `id`. An after-action review can now read what
    each entry says.
  - `datadog_log_archives` 0.1.1: `summary.enabled_archives` counts archives in
    state `WORKING` or `WORKING_AUTH_LEGACY`. The API has no `ENABLED` state.
    The new `summary.archives_by_state` counts each state. `includeTags`
    reads `include_tags`, and Azure archives show `storage_account`.
  - `datadog_log_indexes` 0.2.0: the audit-index figures do not pick indexes
    by keywords in the filter query, because that left other audit indexes
    out. They cover every index, or only the indexes in the new optional
    `audit_indexes` config (`DATADOG_AUDIT_INDEXES`).
    `summary.audit_index_selection`, `summary.audit_indexes`,
    `summary.audit_indexes_not_found` and the `is_audit_index` flag on each
    index show which indexes the figures count.
  - `datadog_monitors_list` 0.1.1: `thresholds`, `notify_no_data` and
    `no_data_timeframe` come from `options`. `query` and `message` keep their
    full text, not the first 200 characters. The new `notification_targets`
    lists the @-mentions in the message.
  - `datadog_siem_detection_rules` 0.2.0: each rule keeps its
    `detection_method`, `queries` and `cases`.
    `summary.rules_updated_last_90_days` reads `updatedAt` as epoch
    milliseconds. We removed `summary.rules_never_triggered_count`. It was
    always 0, and the rules API gives no data about when a rule fired.
  - `datadog_siem_signals` 0.2.0: `severity`, `status` (the triage state) and
    the rule come from the nested `attributes` of each signal, where the
    search endpoint puts them.
- **`datadog_siem_configuration` reads the documented endpoints and no longer
  reports Cloud SIEM as off by mistake** (0.1.0 → 0.2.0). It called
  `/api/v2/security_monitoring/configuration/suppression_rules`, which Datadog
  does not document, and read the 404 as "Security Monitoring (SIEM) is not
  enabled". Organizations with Cloud SIEM on got evidence that said it was off.
  It now reads `/configuration/suppressions`. Cloud SIEM is reported as not
  active only when Datadog's content pack states endpoint (in preview) returns
  `onboarding` content packs, the documented signal. If that read fails,
  `summary.siem_enabled` is `null`. A 403 or 404 on any other read now fails
  the run (exit 1) with the error in `metadata.api_failures`, and the evidence
  is still written. A read that stops on a later page, or a webhook read that
  fails with a status other than 404, gives `status: partial_failure` and exit
  1, and the figures that depend on it (for example `missing_webhooks`) are
  `null`, not empty. The fetcher now uses the shared paging and Cloud SIEM
  state helpers. The webhook list came from an endpoint that does not exist, so it
  was always empty. Datadog has no endpoint that lists webhooks, so the fetcher
  now reads only the webhooks that a notification target names
  (`@webhook-<name>`), and flags those that do not exist. `notification_types`
  came from words in webhook names. It now comes from the targets of enabled
  signal notification rules and of enabled Cloud SIEM detection rules (`email`,
  `slack`, `pagerduty`, `webhook`, `teams`, `team`, `opsgenie`, `jira`,
  `servicenow`, `incident` or `other`), and is `null` when either source can't
  be read. Output changes: new `data.siem_state`, `data.notification_rules`,
  `data.detection_rule_notifications`, `data.referenced_webhooks`,
  `summary.siem_enabled`, `summary.notification_rules_count`,
  `summary.enabled_notification_rules`,
  `summary.detection_rules_with_notifications`,
  `summary.referenced_webhooks_count`, `summary.missing_webhooks`,
  `metadata.partial_failure` and `metadata.api_failures`;
  `data.notification_integrations` and `summary.notification_integrations_count`
  are removed; each suppression rule now has Datadog's own field names
  (`enabled`, `start_date`, `expiration_date`, `rule_query`,
  `suppression_query`, `data_exclusion_query`, `version`) in place of
  `isEnabled`, `startDate`, `expirationDate` and `rule_id`. The not-active
  result has `status: not_available` as before, with a new message. The
  fetcher needs `security_monitoring_suppressions_read`,
  `security_monitoring_notification_profiles_read`,
  `security_monitoring_filters_read` (or `logs_read_index_data`) and
  `integrations_read`. **Re-check any validator or query that reads this
  evidence.**

- **`azure_app_service_backups` 0.3.1: an app with no restore point misses the RPO.**
  On a plan that supports backups, an app with no restore point at all, when both the
  restore-point read and the backup-history read succeeded, now reads
  `meets_recovery_point_objective: false` and counts in
  `apps_missing_recovery_point_objective`, not in `apps_recovery_point_objective_unknown`.
  It stays null when either read failed, or when there is one restore point inside the RPO.

- **`azure_devops_service_connections` 0.1.1: variable groups list their projects.**
  The per-project variable group list carries no `variableGroupProjectReferences`, so
  every group's `projects` came back empty. The fetcher now reads each newly seen group
  by id through its project (`{project}/variablegroups/{id}`) and takes the projects from that read; the `groupIds=` list and the organization-level reads don't return them (measured on a live organization). A group whose
  by-id read failed has `projects: null` and the failure is recorded.

- **`azure_entra_emergency_accounts` 0.1.1: a synced passkey counts as a phishing-resistant
  method.** `phishing_resistant_method_registered` and
  `emergency_accounts_with_phishing_resistant_method` now count `passKeySynced`
  alongside device-bound passkeys, as Microsoft treats synced passkeys as
  phishing-resistant credentials. The set is shared with `azure_entra_mfa_status`.

- **Paramify VER fetchers use the PAIN rating and report open N0 issues as
  `Fully Mitigated`.** `currentRating` now comes from the issue's Potential
  Agency Impact N-rating (`painRating`) when one is set, and falls back to the
  risk level only when it is not; an issue with a PAIN rating but no risk level
  previously had no `currentRating`. An issue that is still open and rated N0 is
  reported as `finalDisposition: "Fully Mitigated"`, FedRAMP's term for a
  vulnerability that is still detected at negligible impact. N1 still has
  minimal customer effects, so it is not Fully Mitigated. Closed issues remain
  `Remediated`, and an accepted `FALSE_POSITIVE` deviation still takes
  precedence.
- **Paramify VER fetchers no longer accept Fully Mitigated or False Positive
  issues after 192 days.** VER-TFR-MAV accepts a vulnerability that "is not or
  will not be fully mitigated or remediated within 192 days of evaluation". An
  open issue reported as `Fully Mitigated` already is, and one with an accepted
  `FALSE_POSITIVE` deviation is not actually present, so neither moves to the
  Accepted Vulnerability Info report by age. Both now stay in the Vulnerability
  Detail Report (and the active list of Historical VER Activity) with their
  disposition, instead of appearing as accepted with the rationale "without full
  mitigation". Partially mitigated and unrated open issues are still accepted
  after 192 days, and accepted deviations still make an issue accepted.
- **Paramify VER fetchers no longer mark Fully Mitigated or False Positive
  issues overdue, except Fully Mitigated KEVs.** An overdue vulnerability is one
  the provider "intends to fully mitigate or remediate but has not" (FedRAMP
  definition). An open issue reported as `Fully Mitigated` past its `dueDate`
  now reads `overdueStatus.isOverdue: false` instead of `true` with "not yet
  fully mitigated or remediated", and so does an issue with an accepted
  `FALSE_POSITIVE` deviation. VDR-TFR-KEV says a Known Exploited
  Vulnerability should still be remediated "even if the vulnerability has been
  fully mitigated", so a Fully Mitigated issue whose CVE IDs are in the CISA KEV
  catalog stays overdue, with an explanation that says why. When a project has
  a Fully Mitigated issue, the fetchers make one extra `GET /issues?kev=true`
  call to find them; if that call fails it is recorded in `apiFailures` and
  Fully Mitigated issues stay overdue, so no KEV is hidden. The `overdue`
  counts in the Vulnerability Detail Report and Historical VER Activity
  summaries change to match.
- **Paramify VER fetchers report closed issues as `Remediated`.** A closed
  issue is no longer detected, which FedRAMP defines as a remediated
  vulnerability; "Fully Mitigated" means still detected at negligible impact.
  Closed issues were reported as `finalDisposition: "Fully Mitigated"` and now
  report `"Remediated"`. An accepted `FALSE_POSITIVE` deviation still takes
  precedence. The `_summary` dispositions in the Vulnerability Detail Report
  and Historical VER Activity gain a `remediated` count; `fullyMitigated` is
  kept for compatibility.

- **`aws_organizations_scp` no longer reports a denied read as "no SCPs"**
  (0.2.0 → 0.3.0). From a member account that is neither the management
  account nor a delegated administrator, `describe-organization` succeeds
  but every SCP call is AccessDenied, and the evidence still said
  `"Roots": [], "ServiceControlPolicies": []`. A list that could not be read
  is now `null`, and a new `PolicyRead` block says whether the SCPs were read:
  `{"Status": "ok" | "not_enabled" | "denied" | "error", "Reason": ...}`. An
  empty list now only ever means the organization has no SCPs. Also new:
  `ScpsEnabled` (whether the SCP policy type is enabled on the root) and
  `OrganizationsInUse: true` on the in-use path; an SCP whose targets could not
  be read has `Targets: null`, and an unreadable organization is
  `Organization: null`. Existing keys keep their order. The exit code is
  unchanged. `fetchers/aws/README.md` now documents the two ways to run it
  from a non-management account: a read-only delegation policy, or a profile
  that assumes a role in the management account. The 0.2.0 evidence sample is
  removed until it is captured again.

- **`azure_entra_privileged_roles` 0.2.0 counts service principals that hold a
  role.** On a real tenant, Microsoft Graph v1.0 `/directoryRoles/{id}/members`
  left out every service principal holding the role, while beta and the
  `/members/microsoft.graph.servicePrincipal` cast listed them, so
  `service_principals_in_privileged_roles` read 0 with service principals in
  privileged roles. Each role's service principals are now read through the cast
  and added to its members, once each; the assignment and principal counts include
  them. If the cast read fails, the run fails and
  `service_principals_in_privileged_roles` reads null; each role records
  `service_principal_members_read`. A failed read no longer reads as 0 either: a
  failed role list leaves every figure null, and a failed members or cast read
  leaves null each figure over that role that it feeds (the Global Administrator
  count when it is that role); each role records `members_read`.
- **`azure_rbac_role_assignments` 0.4.2: a failed read is null, not 0.** When the
  subscription-and-above role-assignment list couldn't be read, every count over
  it read 0, so an unread scope looked like no assignments. Each count is now
  null when a list it counts couldn't be read: the subscription-and-above counts
  when that list fails, the `below_subscription_*` and `all_scopes_*` counts when
  either list fails (the below-subscription set is told apart from the other, so
  it isn't read when the other fails), the PIM standing counts when either list
  or the PIM schedules fail, and the custom, built-in and unresolved role counts
  when the role definitions fail. `results.role_assignments` and
  `results.role_assignments_below_subscription` are null when unread, and with
  patterns set `resource_exclusion_patterns_unmatched` is null when a list the
  patterns apply to wasn't read.
- **`azure_entra_conditional_access_policies` 0.2.2: an application filter
  narrows MFA coverage in either mode, and each policy shows its filter.** In
  0.2.1 a policy with an application filter still added its client app types to
  `mfa_client_app_types_for_all_users_and_apps`; now it doesn't. A filter in
  exclude mode leaves apps out, and in include mode it narrows the target, so
  both narrow. Each policy's `target_resources.application_filter` carries the
  filter's mode and rule. The `authentication_strengths_readable` description
  now says it stays true, with `authentication_strengths` null, when the
  policies couldn't be read.
- **`azure_front_door_origins` 0.6.0, `azure_front_door_tls` 0.4.0 and
  `azure_front_door_waf_coverage` 0.4.0 run on Azure Government.** Azure
  Government does not offer the Microsoft.Cdn API versions these fetchers use
  (the azure-mgmt-cdn default and the pinned 2026-07-01), so every call failed
  with `InvalidResourceType`. When `AZURE_AUTHORITY_HOST` is
  `login.microsoftonline.us`, every Microsoft.Cdn client now uses 2025-12-01,
  the newest stable version Azure Government lists for every `profiles/*` type
  read, and `origin_api_version` and `security_policies_api_version` report the
  version actually used. That version does not return a security policy's
  `isProfileLevel` or `associations[].routes`, so on Azure Government
  `azure_front_door_waf_coverage` reports a host-route that no association lists
  by host as `unknown` scope, with `protected` null, instead of as having no
  WAF. The new `unknown_host_routes` and `host_routes_unknown_scope` count them.
  While any is unknown, `protected_host_routes`, `unprotected_host_routes`,
  `protected_host_route_percentage` and the per-reason counts are null, and a
  profile whose only possibly covered host-routes are unknown has `waf_in_use`
  null, so `profiles_with_waf_in_use` is null and
  `profiles_with_waf_in_use_without_waf_log_export` is null unless that profile
  exports its WAF log. The public-cloud output is unchanged apart from the two
  new counts, which are 0 there.
- **`azure_sentinel_analytics_rules` 0.3.1: a failed SecurityAlert products
  read is null, and the KSI-IAM-SUS mapping is dropped.** When the SecurityAlert
  products query failed, enabled incident-creation rules dropped out of
  `enabled_rules_missing_data` instead of making it unknown. The workspace's
  `enabled_rules_missing_data` and `enabled_rules_quiet` are now null when that
  query fails and the workspace has an enabled incident-creation rule. The
  fetcher no longer maps to KSI-IAM-SUS: a detection rule shows the trigger, not
  the response to suspicious activity, which `azure_sentinel_automation_rules`
  covers. The Defender XDR list of products whose alerts it carries now lives in
  `_shared/sentinel_ingestion.py`, shared with `azure_sentinel_data_sources`;
  neither fetcher's output changes from the move.
- **Azure: an invalid lookback or recovery time objective fails as `bad_config`.**
  The messages matched no `bad_config` marker, so `azure_change_provenance` and
  `azure_front_door_origins` reported an invalid lookback as `partial_failure`.
- **`azure_entra_conditional_access_policies` 0.2.1: device filters,
  authentication flows and insider and service principal risk narrow MFA
  coverage.** In 0.2.0 a policy with any of these conditions still added its
  client app types to `mfa_client_app_types_for_all_users_and_apps`; now it
  doesn't, as with sign-in and user risk, platforms and locations. A transfer
  method of `none` doesn't narrow. Each policy's conditions now carry
  `service_principal_risk_levels`, `insider_risk_levels`, `device_filter` and
  `authentication_flow_transfer_methods`. When the policies couldn't be read,
  the Graph client included, `authentication_strengths` is null rather than an
  empty list.

- Evidence envelope wrapping rejects the nonstandard JSON constants `NaN`,
  `Infinity` and `-Infinity`, and no longer writes non-finite numbers from
  metadata or numeric overflow into a new envelope. Invalid files are logged
  and preserved unchanged, using the existing per-file skip behavior.

- **`azure_entra_mfa_status` 0.3.0: users the registration report omits are
  unknown in the all-users coverage.** The authentication-methods registration
  report has no row for disabled accounts, so `mfa_coverage_percentage_all_users`
  counted every one as without MFA. It is now taken over the users with a row
  (0.3.1 changes the denominator), and the new `users_with_registration_details`
  counts the users with a row. The figures over enabled users and admins are
  unchanged: there a user with no row still counts as without MFA. A failed
  read no longer reads as 0: when the users list can't be read in full every
  figure is null, and when the registration
  report can't be, every figure that relies on it.
- **`azure_entra_mfa_status` 0.3.1: an enabled user with no registration row
  counts against the all-users coverage.** 0.3.0 left every user without a row
  out of `mfa_coverage_percentage_all_users`, so an enabled user the report
  omitted raised it. Only disabled users with no row are left out now; an
  enabled one counts as without MFA, as in the enabled-user figures. The new
  `users_counted_in_all_users_coverage` is the figure's denominator, and
  `users_with_registration_details` still counts the users with a row.
- **`azure_entra_dormant_identities` 0.2.0 finds service principals that hold a
  directory role.** Microsoft Graph v1.0 `/directoryRoles/{id}/members` can leave
  out every service principal holding the role, so
  `service_principals_holding_directory_roles` could read 0 and those service
  principals were never checked for dormancy as directory role holders. Each
  role's service principals are now also read through the
  `/members/microsoft.graph.servicePrincipal` cast and added once each; if that
  read fails, `directory_roles_readable` is false and the directory counts read
  null.
- **Azure: Microsoft Graph 403, 429, 503 and 504 failures get ARM's status codes.**
  msgraph renders an HTTP status as `<message> (status 403)`, which matched none
  of the `(403)`, `(429)`, `(503)` or `(504)` markers, so a Graph fetcher that was
  refused, throttled or unreachable failed as `partial_failure`. These now read
  `not_authorized`, `rate_limited` and `target_unreachable`.
- **A Microsoft Graph 403 reads `not_authorized` with older msgraph
  dependencies too.** `classify_failure_code` in `_shared/azure_common.py`
  read msgraph's `(status 403)` but not the `Code: 403` that
  microsoft-kiota-abstractions before 1.13 prints, which the msgraph-sdk floor
  still allows. A Graph permission denial whose message named no other marker,
  such as `accessDenied` or an empty `UnknownError`, was reported as
  `partial_failure`. `Code: NNN` now classifies like `(NNN)`, and
  `accessDenied` and `Authorization_RequestDenied` read `not_authorized`. With
  kiota-abstractions 1.13 or later nothing changes.
- **`azure_devops_permissions` resolves every identity in a large
  organization** (0.1.0 → 0.1.1). Identities were looked up 50 descriptors per
  request, and Azure DevOps answers 404 when that query string runs to several
  thousand characters. The failed batches left their identities unresolved, so
  every admin-group figure read null and the run failed. Batches now also stop
  at 2,000 encoded characters, and a batch that still answers 404 is split
  until a single descriptor that answers 404 reads as not found. A 404 that
  hides a refusal (`TF401019`, `VS800075`) is reported as `not_authorized`, and
  a batch whose split finds no one is a failure, so its identities read as
  unread and the admin-group figures null, rather than every admin group read
  as an ordinary group.
- **`azure_devops_permissions` resolves the organization-level groups**
  (0.1.1 → 0.2.0). Permission entries name the organization's built-in groups,
  such as Project Collection Administrators, by a template SID, and the
  identities API answers with the group's own descriptor, so matching rows by
  descriptor left them unresolved. As looked-up groups with no name they read as
  ordinary groups, and their high-impact rights counted outside the admin groups.
  Rows come back in request order, null where a descriptor isn't found, so they
  are now matched by position; `unresolved_identities` and the outside-admin
  figures can fall. A row that answers a different descriptor from the one
  requested in its place leaves that identity unread and is reported as a
  failure, so a reordered answer can't put one identity's rights on another.
- **`azure_devops_audit_streams` no longer reads unlisted streams as no
  streams** (0.1.0 → 0.1.1). When the audit streams can't be listed, for
  example a 403 to an identity that may read the audit log but not its streams,
  `streams_delivering`, `streams_not_delivering`, `streams_by_target` and the
  two Azure Monitor counts are now null, as `streams` already was. Before, they
  read 0, an empty list and an empty map. The Azure Monitor counts are also
  null when any Azure Monitor stream's workspace couldn't be checked. The
  access text and the Azure README now say listing streams needs Manage audit
  streams, as Azure DevOps has no read-only permission for it.
- **Azure DevOps: a TFVC "Access Denied" is `not_authorized`.** Azure DevOps
  answers 500 TF14098 when the caller can't read an item in a changeset. The
  shared client now reports it as `not_authorized` and doesn't retry it.
  Before, it was retried and reported as `internal_error`.
- **`servicenow_cases` and `servicenow_changes` no longer report a failed
  collection as a success.** A 200 response that is not JSON, for example a
  single sign-on or instance hibernation page, and a response whose
  `result.status` is not `success` now fail the run, and no evidence is
  written. Before, the fetcher saved the response and exited 0.
- **The ServiceNow fetchers give the correct failure code.** HTTP 429 is
  `rate_limited`, 5xx is `target_unreachable`, and other 4xx are `bad_config`.
  Before, all of them were `partial_failure`. A redirect is not followed. It
  fails the run with `bad_config`. A URL that is not `https://` is refused,
  because basic auth sends the password with each request. HTTP 429 and 5xx
  responses are retried.

- **`azure_private_dns_zone_configuration` matches a record's IP only in the
  networks its zone resolves for** (0.1.0 → 0.2.0). An IP was matched against
  every private endpoint, NIC and load balancer in the tenant, so a stale record
  at a common address such as 10.0.0.4 read as backed, `ip_mismatch` or
  `platform_managed` when an unrelated VNet used the same address. Each IP is
  now matched only within the zone's linked VNets and the VNets peered with
  them, so an endpoint in a spoke peered with the hub the zone is linked to
  still backs it. A peering counts from either side, so this holds even when
  the credential cannot read the hub: the readable spokes whose own peering
  points at it are found with a separate query. A zone with no links reads as
  `unverified`, not backed. A linked VNet the credential cannot read stays in
  scope: a visible endpoint NIC in it still backs the record, but an IP nothing
  visible holds there is `unverified`. An IP the network match reads `stale`,
  `unverified` or `unknown` is also backed when an Approved endpoint whose NIC
  holds the record's IPs registers it through the endpoint's own private DNS
  zone group: this exact zone, this FQDN, exactly these IPs. That proof never
  overrules an `ip_mismatch`, `endpoint_not_approved` or `platform_managed`
  found in the zone's own VNets. The zone groups are read per endpoint with
  `private_dns_zone_groups.list` (Reader covers it); a failed read is recorded,
  leaves only that proof unknown (`zone_group_backed: null`) and never backs a
  record or reads it stale. The new `backed_by` names the proof (`network`,
  `zone_group` or both). Only one peering hop is followed, so in these layouts
  only hand-made records (no zone group) move from backed to `unverified`:
  Virtual WAN (spokes two hops apart through the hub), spoke to spoke through a
  hub, and Azure Virtual Network Manager mesh (no peering objects). Where
  address spaces overlap, the verdict no longer depends on which VNet sorts
  first: an IP that falls in more than one of the zone's VNets with different
  verdicts is `unverified`. The new per-record `ip_address_networks` names the
  VNets each IP was matched in, `[]` when none, `null` when a lookup it depends
  on failed. VNets are read by id (linked, then peered) instead of every VNet in
  the tenant, and a failed lookup chunk leaves only its own VNets unknown (the
  links to them and the records of zones that resolve for them), not the whole
  run. Key Vault records in Azure Government and Azure China
  (`privatelink.vaultcore.usgovcloudapi.net`, `privatelink.vaultcore.azure.cn`)
  now match their endpoints' `vault.usgovcloudapi.net` and `vault.azure.cn`
  names instead of reading `ip_mismatch`. Status counts move, so **re-check any
  validator or query that asserts on `private_endpoint_status`,
  `ip_address_statuses`, `backed_by` or the `privatelink_records_*` summary
  counts.**
- **The private DNS zone and private endpoint fetchers' expanding queries
  parse.** Four Resource Graph queries put `mv-expand`'s row limit before the
  expanded column (`mv-expand limit 2000 x = ...`), which Resource Graph
  rejects with `ParserFailure`. The private endpoint, other NIC and load
  balancer IP lookups in `azure_private_dns_zone_configuration` therefore always
  failed, every privatelink A record read `unknown` and the run exited 1. The
  subnet lookup in `azure_private_endpoint_configuration` also always failed,
  so every endpoint's subnet read `unknown`. The limit now follows the column
  (`mv-expand x = ... limit 2000`).
- **`azure_private_endpoint_configuration` reports unread IPs as unknown**
  (0.1.0 → 0.1.1). When an endpoint's network interface was not read,
  `private_ip_addresses` was `[]`, reading as "no IPs". It is now `null`. A
  failed lookup is also recorded in `metadata.api_failures`; a NIC that Resource
  Graph simply did not return (indexing lag, or a scope the credential cannot
  read) gives `null` with no failure entry. **Re-check any validator or query
  that expects `private_ip_addresses` to be a list.**

## [0.6.0-beta] - 2026-10-23

### Breaking

- **Python 3.11 is now the minimum version.** Python 3.10 reached end of life
  in October 2026 and gets no more security fixes. `requires-python` is now
  `>=3.11`, so `pip install` refuses a 3.10 interpreter. `paramify doctor` also
  reports 3.10 as too old. To upgrade, make a new virtual environment on Python
  3.11 or later and install again. The ruff and mypy targets move to 3.11 too.
- **`paramify issues upload` sends reports into Paramify pipelines.** The API
  key needs new permissions, and each issue-report entry must now set
  `close_cycle` (next entry). The command no longer calls
  `POST /assessment/{id}/intake`. Per assessment it
  uploads each report bare to `POST /pipelines/{id}/intake`, then queues one
  `POST /pipelines/{id}/process` naming exactly those artifacts, then waits for
  the job and prints its counts (created, updated, seen-closed, auto-closed). The
  call is `PROCESS_CLOSE` only when the assessment's `close_cycle` is `after_run`
  and every target bound to it in the run succeeded and uploaded; otherwise
  `PROCESS`, with the reason the close was skipped. The pipeline puts an upload
  on its oldest open cycle, so `effectiveDate` no longer routes it. The API key
  needs `PIPELINE_INTAKE`, plus `PIPELINE_PROCESS`, plus `PIPELINE_CLOSE` to
  close. A job that fails, is blocked behind a failed job, or outlasts
  `--wait-timeout` (default 900 s) fails the command; `--no-wait` queues and
  exits. The intake log now also records each job, so a re-run processes files
  an interrupted run uploaded but never processed, and waits on a job it left
  running. The TUI's issue-report panel shows the planned operation per
  assessment and warns in the confirm when a run will close a cycle.
- **Every issue-report entry must set `close_cycle`.** It is a reserved config
  key, `after_run` or `never`, with no default. Until an entry sets it, the
  uploader holds back that entry's reports. Closing a cycle auto-closes every
  open issue the cycle never saw, so it states how the customer fills the
  assessment's cycles: one report per cycle closes after each complete run;
  several files per cycle close only when the last is in. `paramify assessments
  select` asks for it (or takes `--close-cycle`), and so does the TUI's
  assessment picker. `paramify validate` reports an entry without one, reading
  entry and `platforms.<category>` config the way the runner does.
- **A manifest path or name that does not exist is now an error.** Every
  command resolves a manifest name the same way: as typed, then under
  `manifests/`, then with `.yaml`. A name that matches nothing exits 1. Before,
  some commands read it as an empty manifest, `-f demo` could create `./demo`,
  and `doctor` passed. `paramify validate demo` now works.
- **A malformed `${env:...}` reference is now an error.** A reference must name
  an upper-case variable, such as `${env:OKTA_API_TOKEN}`. A reference that does
  not match, such as a lower-case name, now fails the schema check and secret
  resolution. Before, the runner passed it through as the literal secret value.
- **A target's `profile` outranks static AWS keys in the environment.** When a
  target sets `profile`, the runner removes `AWS_ACCESS_KEY_ID`,
  `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN` for that invocation and logs a
  note. Before, keys in the environment silently won over the profile. A profile
  that uses `credential_source = Environment` no longer works, because those
  keys are gone when it runs. Categories can declare `auth.selector_env` and
  `auth.credential_env` to describe the same rule for other clouds.
- **The Okta account allowlists are configuration, not code.**
  `okta_iam_core.py` carried a hardcoded list of one service account and two named
  people's email addresses, used to seed service-account and Super Admin detection
  for a single tenant. Both lists now come from config and default to empty:
  `OKTA_KNOWN_SERVICE_ACCOUNTS` on `okta/non_user_accounts_authentication` and
  `OKTA_KNOWN_SUPER_ADMINS` on `okta/least_privilege`, each declared in that
  fetcher's `config_schema` and accepting a comma- or newline-separated list of
  logins/emails. No behaviour change for a tenant that sets them; every other
  tenant now gets only the name-independent detection methods (userType, API token
  ownership, OAuth client assignment, group membership, assigned admin roles),
  which is what it should always have been.
- **`write_status` is gone from `azure_common` and `gcp_common`.** It was an
  alias of `report_failure`, kept for older fetchers. A custom fetcher that
  imports it must import `report_failure` instead.

### Security

- **Jira fetchers** (`jira_site_inventory`, `jira_remediation_items`,
  `jira_audit_records`, `jira_access_roles`): `JIRA_BASE_URL` must now be a Jira
  Cloud site (`https://<site>.atlassian.net`, or the Government Cloud domain) or
  the API gateway for a scoped token (`https://api.atlassian.com/ex/jira/<cloudId>`).
  Any other host, a userinfo part, a query, a fragment or a port is refused before
  the token is sent, and the error no longer echoes the value. HTTP redirects are
  no longer followed; a 3xx answer is a `bad_config` failure. The README documents
  a read-only scoped token for the admin collector.
- **`jira_remediation_items`, `jira_audit_records`, `jira_access_roles`**: hitting a
  collection cap now fails the run with `partial_failure`, and every evidence file
  carries `metadata.complete` and `metadata.incomplete_reason`.
  `jira_audit_records` no longer reports `records_truncated: false` when records
  past the cap were dropped.
- **`jira_change_requests`, `jira_incident_postmortems`**: a configured field name
  that matches no Jira field, or several, now fails the run as `partial_failure`
  instead of silently skipping the checks that need it. Ambiguous names list their
  matching ids in `metadata.field_candidates`.
- **`jira_change_requests`, `jira_incident_postmortems`** (review of PR #174): a
  check whose field role is turned off no longer produces its finding on every
  ticket; `metadata.checks_disabled` lists the findings that cannot be produced,
  and a setting that depends on a turned-off field (required severities, required
  phases, category targets, report window, or no approval source at all) is
  refused as `bad_config`. A failed `issue/bulkfetch` marks its keys as not
  visible (`postmortem_not_visible`, `action_items_not_visible`) instead of
  reporting the post-mortem or action items as absent. The deployment time of a
  reopened change is its first move into the done status, so a late approval is
  still caught. A role may be pinned to several `customfield_` ids for
  team-managed projects; changelog reads with more than 10 field ids are made in
  groups instead of being cut to 10. Pinned ids are checked against the site's
  field list, a value that is neither a name, an id nor a list of ids is
  `bad_config`, the deployment time of a change is its first entry into any
  done-category status (read from `GET /rest/api/3/status`), and turning off
  `change_type` while change types are pre-approved is refused.
- **All Jira fetchers**: `metadata.partial_failure` now follows
  `metadata.complete` (a hit cap or an unresolved field is partial, not only a
  failed call). HTTP 429 and 5xx are retried with `Retry-After` or backoff, and a
  request that still gets no answer after the first success is one failed call
  rather than the end of the run. `jira_site_inventory` (0.1.1) uses the shared
  client instead of its own drifted copy.
- **`jira_access_roles`**: reads only the project roles named in a privileged
  grant (`JIRA_ACCESS_ALL_ROLES=true` reads every role), lists grants to holder
  types it cannot resolve (`reporter`, `assignee`, custom fields) as
  `unresolved_privileged_grants`, tolerates a product the site does not have in
  the `group/bulk` fallback, and states that organization admins are not included.
- **`jira_audit_records`**: sensitive changes are matched by key words in the
  category name with `summary.unclassified_categories` for what matched nothing
  (Atlassian does not publish the category list); changed values are kept only
  for sensitive records, shortened and markup-escaped; fewer records than the
  server's `total` is reported as partial.
- **`jira_access_roles`**: reading no admin group at all is a recorded failure,
  never an empty result. **`jira_site_inventory`**: a bad token is `auth_failed`
  again (the credential is checked on `/myself` before the anonymous
  `serverInfo`), and hitting the issue cap now fails the run as partial like the
  other Jira fetchers.
- **All Jira fetchers** (second review): summary counts are `null`, not `0`, for
  a section whose fetch failed or did not finish, so an assessor never reads a
  refused call as "none found". A date-only approval date is compared with the
  deployment at day granularity (same day is unknown, never a finding), and a
  date-only detected or reported time is `report_time_not_measurable` instead of
  a false `reported_late`. `jira_remediation_items` measures a done ticket with
  no `resolutiondate` from its status history and counts
  `closed_without_close_time`. `jira_change_requests` claims only KSI-CMT-LMC
  (CNA-RNT and CNA-ULN dropped). `search_issues` stops on a repeated page token.
- **All Jira fetchers** (third round, from an adversarial review of the second):
  a check that could not run because a read failed is listed per ticket under
  `unknown`, never under `findings` (`approval_unknown` when a status-based
  approval's history read failed; `phases_unknown`, `postmortem_not_visible`,
  `action_items_not_visible`; a remediation ticket's `closed_at_source:
  unknown`), and `bulk_changelogs` now says which issues' history it failed to
  read. A capped search, a stopped collection (an unexpected response shape)
  and, in `jira_access_roles`, a failed role, role-index, admin-group listing or
  membership read null the summary section they belong to and no other.
  `summary.action_items` is null when any post-mortem or action item was not
  read. Changelog times are rendered in the ticket's own UTC offset before they
  are compared with a date-only field (bulkfetch gives epoch milliseconds, which
  is UTC), so a closure at 20:00 local on the due day is no longer "after the due
  date". `is_date_only` requires a parseable date, so `10/05/2026` is
  unparseable, not unmeasurable. `jira_remediation_items`, `jira_audit_records`
  and `jira_site_inventory` now survive an unexpected response shape
  (`internal_error` with the evidence written) like the other three, and
  `jira_site_inventory` nulls its project or issue counts when that read failed
  or the issue search hit its cap. History times follow the collector's IANA
  timezone from `/myself` (DST included), not a fixed offset; a done
  remediation ticket's close time is its last entry into the done category by
  status id (`GET /rest/api/3/status`, so `jira_remediation_items` now needs
  `read:status:jira` with a scoped token), with `reopened` recorded; summary
  `changes_approval_unknown` names deployed changes whose approval could not be
  read; `jira_access_roles` marks a group whose membership read failed with
  `membership_complete: false` and null counts instead of "0 members". A done
  remediation ticket whose close time cannot be taken from the history (an
  unparseable time, or the status catalog unread) has `closed_at_source:
  unknown` rather than a guessed date; an open ticket closed once before is
  `reopened`.
- **`jira_site_inventory` scopes documented**: the README scope table had no row
  for it. Found on the first scoped-token run: `GET /rest/api/3/priority/search`
  needs `read:priority:jira`, which the other Jira fetchers do not use.
- **`jira_site_inventory` behaviour change** (from the base URL allowlist above):
  `JIRA_BASE_URL` now accepts `https://<site>.atlassian.net`,
  `https://<site>.jira.com`, the Government Cloud domain and the scoped-token
  gateway, and nothing else. A URL with a path, query, port or userinfo, which the
  old client passed through to `requests`, is now refused as `bad_config`.

### Added

- **`cornerstone` category** with four KSI-CED-RAT fetchers over Cornerstone's
  Reporting API (read-only OData views, OAuth 2.0 client credentials):
  `cornerstone_security_awareness_training`, `cornerstone_role_based_training`,
  `cornerstone_secure_development_training` and
  `cornerstone_incident_response_training`. Each resolves the configured courses
  in `vw_rpt_training`, reads every registration from `vw_rpt_transcript`, and
  reports per user (numeric Cornerstone id only) the latest status, last
  completion and whether it is inside the retraining interval, plus each
  course's version and last content change. The awareness fetcher can take a
  `vw_rpt_user` population filter so never-assigned users count as
  `not_assigned`. Every view read is counted first and checked for
  completeness; an unresolved course name reports null metrics and exits 0.
  The portal URL must be one label under `csod.com`, redirects are refused, and
  nextLinks are followed only on the same host under the views root. Covered
  offline by `tests/test_cornerstone_fetchers.py`; not yet run against a live
  portal. Review (PR #175): the user population filter is shared by all four
  fetchers with a per-fetcher override and, without one, the completion rate is
  null and the run is `partial_or_empty`; failed attempts (`user_lo_pass` false)
  and configured withdrawn/failed status ids never count as completed;
  exemptions age like completions; an overdue assignment overrides an older
  completion; `A|B` names alternatives for one course; GUIDs compare
  case-insensitively and rows read but unattributed fail the run; a URL the
  client refuses is a recorded failure, not a crash; paging and throttle
  settings are declared on the category; rows with no user id are excluded and
  counted; all course names resolve in one chunked catalog query; a token
  refresh after a 401 no longer consumes a retry attempt.


- **CI runs the tests on Python 3.15.** The test matrix is now 3.11 to 3.15.
  The 3.10 row is gone.
- **`azure_devops_audit_streams`** (`EVD-AZURE-DEVOPS-AUDIT-STREAMS`): whether an
  Azure DevOps organization exports its audit log, which it otherwise keeps for
  90 days. Records:
  - whether auditing is on, from the Log Audit Events policy when the token can
    read it, otherwise from the audit log: its newest change to that policy, else
    its newest event (a scoped PAT gets 401 on the policy, and the run notes it;
    signed in with Entra instead, the fetcher reads the policy itself);
  - every audit stream's target, status, reason and last update;
  - the newest audit event, not counting the fetcher's own reads of the log.

  For an Azure Monitor Logs stream it counts this organization's
  `AzureDevOpsAuditing` rows in the workspace over the window, and `missing_rows`
  flags an enabled stream that delivered nothing while the organization was
  active. The organization is matched on organization-level events and rows
  only: project-level rows carry the project's id, so they are counted apart
  rather than as other organizations, and a stream is only expected to have
  delivered events newer than itself. Stream tokens and keys are never written.
- **`azure_devops_pipelines`** (`EVD-AZURE-DEVOPS-PIPELINES`): the first Azure DevOps
  fetcher, one target per organization, signed in with a PAT (`AZURE_DEVOPS_PAT`)
  or, when none is set, the ambient Entra identity (az login, managed or workload
  identity, or a service principal added to the organization). Each YAML
  pipeline's final YAML comes from a preview run pinned to the default branch's
  head commit, so templates are expanded and nothing is queued. If the preview is
  refused, the file is read at that commit instead. `yaml_commit` and
  `yaml_sha256` let an assessor fetch the same YAML and re-check it. Steps are
  sorted into test, security scan, IaC validation, infrastructure and application
  deploy, signing, signature verification and SBOM. `tests_gate_deploys` reports
  whether a failing test would stop every deploy, following `continueOnError`,
  conditions such as `always()` and `succeededOrFailed()`, and stage and job
  `dependsOn`; `ungated_deploys` names the rest and why. The fetcher also collects:
  - completed runs and published test runs over the lookback; test runs are queried
    in 7-day slices, the most the API allows, and `not_passed_tests` comes from the
    totals, so triaging failures doesn't change it;
  - each environment's approvals, branch control, required-template and
    artifact-evaluation checks, as configured at collection time;
  - every deployment in the window, joined to its run's branch, commit and test
    results;
  - each repository's default-branch policies. `requires_review` doesn't count the
    author's own vote, and `self_approval_satisfies_review` flags policies the
    author can satisfy alone;
  - the project's pipeline settings;
  - a count of classic release pipelines and their deployments in the window.

  `summary.not_collected` lists what is out of scope: approval decisions, policy
  bypass permissions, and the content of classic pipelines. Signing steps are
  framed as supporting evidence for KSI-SVC-VRI. A failed call names the PAT scope
  it needs. With a PAT, environments need Environment (Read & manage), because
  Azure DevOps has no read-only scope for them; an Entra identity needs only read
  access, such as project Readers. The shared client
  (`fetchers/azure/_shared/devops_rest.py`) handles PAT or Entra sign-in
  (`metadata.auth_mode`) and continuation paging, and records the identity it
  collected as (`metadata.collecting_identity`, from `_apis/connectionData`) for
  every Azure DevOps fetcher. It sends credentials only to the host it paged from
  and never follows a redirect, and it keeps the TF/VS error code on every
  failure.
- **A ServiceNow category with two fetchers.** `servicenow_cases` collects
  compliance review cases, and `servicenow_changes` collects ITSM change records.
  Both use a bearer token (`SERVICENOW_API_TOKEN`) and take an instance URL for
  each target. An optional last-run watermark limits a pull to new records.
  Leave it unset for the first pull.
- **Four Azure Front Door fetchers.** `azure_front_door_waf_policies`,
  `azure_front_door_waf_coverage`, `azure_front_door_tls` and
  `azure_front_door_origins` read Front Door Standard and Premium profiles.
  Classic Front Door and classic CDN profiles are counted as skipped. All four
  need only Reader access and run against each subscription. The `azure` extra
  adds `azure-mgmt-frontdoor` and `azure-mgmt-cdn`.
- **`azure_defender_assessments`** collects each Defender for Cloud assessment
  for each resource, with its severity, status and resource id. Severity comes
  from the assessment itself in Resource Graph, and falls back to the
  subscription's metadata catalogue. Each record has a `severity_source`, and
  the summary counts the records whose severity came from the catalogue or is
  unknown. A failed Resource Graph query is a collection failure (exit 1). A
  subscription where `Microsoft.Security` is not registered is recorded as
  `not_registered`, not as a failure.
- **`paramify capabilities list|show` and `paramify artifacts list|pull`.** These
  read a workspace's solution capabilities and their narratives, and download
  the artifacts of an evidence set. `pull` reports whether each artifact has an
  envelope.
- **`paramify validators check`** — runs the behaviour cases in
  `validators/_cases/` through the real ECMAScript engine
  (`framework/validator_eval/`, evaluated under `node` because Paramify's engine
  is JavaScript and Python `re` cannot compile `(?<name>...)` at all). A case
  file pins what a validator must return for a given artifact; a set-level file
  combines every validator on an evidence set the way Paramify does
  (ERROR > FAIL > PASS), which is the only way to prove an `integrity` validator
  covers its partner — a violation-counting validator passes its own drifted
  artifact, because zero matches is its pass condition. Reports vacuous passes
  (a PASS reached with a rule that read nothing) and names validators with no
  cases. Deliberately not a CI gate: the cases are an authoring aid, and
  legitimate evidence-shape changes should not block a merge.
- **An `onboard-platform` skill** integrates a platform that has no fetchers
  yet. It researches the API, sets up a sandbox with real data, plans a set of
  fetchers and builds each one.
- **Illustrated guides** for the architecture, run manifest, fetcher contract,
  authoring, envelope, config injection, validators, uploader, pipelines,
  inventory and issue-report fetchers, KSI mapping, platform onboarding, private
  mirror, versioning and releasing.
- **`azure_app_service_backups`** (`EVD-AZURE-APPSVC-BACKUPS`, KSI-RPL-ABO). For
  each App Service web app, whether it is actually
  being backed up, judged from its restore points: automatic backups plus
  successful custom backups.
  - **Observed backups.** It reports `latest_restore_point_age_hours` at run time
    and `largest_restore_point_gap_hours` inside `restore_point_window_hours`
    (default 48). `backed_up` is true only when the newest restore point is inside
    that window. `effective_backup_interval_hours` is the observed interval, and
    `configured_backup_interval_hours` is kept separate.
  - **Recovery point objective.** Set the optional `recovery_point_objective_hours`
    and each app reports `meets_recovery_point_objective`.
  - **Custom backups.** It also reports each app's custom backup configuration and
    history, and restores made from custom backups within
    `restore_test_window_days`.
  - **Backup storage.** It reports the region, replication and version immutability
    of the storage accounts custom backups go to.
  - **Exclusions.** Function apps and deployment slots are listed in
    `results.exclusions` with counts and the reason.
  - **Permissions.** Reader is enough. The custom configuration needs the opt-in
    `Microsoft.Web/sites/config/list/action`. Without it the configuration is
    recorded as `not_authorized` (unknown), not as a collection failure.
  - **Checks and limits.** The web app list is checked against Azure Resource
    Graph, and `results.limitations` states what the evidence does not cover. SAS
    tokens and database connection strings are never written.
  - **Shared module.** `_shared/app_service.py` now holds the web-app client and
    kind filter that `azure_app_service_configuration` also uses.
- **`checkov_bicep`** (`EVD-CHECKOV-BICEP`) runs `checkov --framework bicep,arm`
  over a cloned repo, typically one hosted in Azure DevOps, using a PAT with
  Code (Read). It records Bicep and ARM checks together, each tagged with its
  framework, with per-framework counts.

  A scan that checked nothing never reads as clean. These cases exit non-zero:
  - no `.bicep` files and no ARM `deploymentTemplate` JSON (`no_files`; counts
    are null, not 0)
  - files present but checkov ran zero checks (`no_checks`), e.g. resources
    declared only through `br/public:avm` registry modules
  - files checkov could not parse (`partial`; each is listed, and can be
    excluded with `skip_paths` once reviewed)

  The `org@` prefix of an Azure DevOps clone URL is dropped, and `clone_token`
  is optional, so public repos can be scanned.

  `source_type: tfvc` reads Azure DevOps TFVC, which `git clone` cannot fetch.
  It looks up the project's newest changeset (or the one named in
  `tfvc_version`), then downloads `tfvc_path` at that changeset as one zip
  through the TFVC items API, using a `tfvc_token` PAT with Code (Read). The
  evidence records `source_type` and, in `metadata`, the path, `changeset` and
  `changeset_date`, where a git source records its branch and commit. Git stays
  the default. As in `checkov_terraform` 0.2.0, failed checks on
  `skip_resources` matches move to `skipped_checks`, the effective skip lists
  are recorded in `metadata`, `use_default_skip_checks` can drop the shipped
  defaults, and `metadata.branch` names the branch actually scanned.
- **`web_vulnerability_disclosure`** (`EVD-WEB-VULNERABILITY-DISCLOSURE`), the
  second `web` fetcher. Given a site or a security.txt URL, it fetches
  `/.well-known/security.txt` and records it verbatim, with its fields parsed per
  RFC 9116 and whether it carries an OpenPGP cleartext signature (not verified).
  It then follows each `Policy:` link and extracts its text as `web_page_text`
  does, and each https `Encryption:` link, where an ASCII-armored public key is
  read with the standard library (fingerprint, creation, expiry, user IDs,
  subkeys). Fixed fields come first for validators: `expires_in_days`,
  `canonical_matches_url`, `contact_emails_in_key`,
  `key_expires_after_security_txt`, `policies_all_ok` and `policy_placeholders`
  (`[X]`-style blanks left in the policy). Missing REQUIRED fields, a wrong
  content type and broken linked pages are recorded as findings. The run fails
  only when security.txt itself cannot be collected or parsed. Tested with the
  security.txt and key Paramify publishes, served locally; the key's facts match
  `gpg --show-keys`. Also run live against paramify.com. Linked URLs and their
  redirects may only reach public addresses; a link to a private, loopback or
  link-local address is recorded as `blocked_address`. No KSI mapping.
- **A `zendesk` category and its first fetcher, `zendesk_help_center_section`**
  (`EVD-ZENDESK-HELP-CENTER-SECTION`). Given a Help Center section URL, it lists
  the section's articles through the Help Center API as an anonymous user, so
  only public articles count. It follows `next_page` to the end and fails the
  run when the collected number differs from the API's `count` or any API call
  fails. Each article keeps Zendesk's own fields and body HTML, plus plain
  text, a text hash, any "Last updated" date in the text, and an anonymous GET
  of its page recording whether it was sent to a sign-in page or met a
  Cloudflare bot challenge (a challenge leaves `all_articles_public` null,
  since public access could not be checked). Fixed fields
  come first: article count, newest and oldest `updated_at`,
  `days_since_last_update`, `all_articles_public`, and two Paramify-specific
  keyword heuristics for a Secure Configuration Guide
  (`mentions_top_level_admin`, `scg_terms`) that show keyword presence, not
  adequate guidance, plus `all_user_segments_everyone` (no article is
  restricted to a user segment). An empty section is recorded, not failed.
  Run live against support.paramify.com's Recommended Secure Configuration
  section (4 articles, matching the API's `count`). There, Cloudflare
  challenged every anonymous article-page GET, so `all_articles_public`
  read null. No KSI mapping. The README's supported services grid lists
  Zendesk, using the Simple Icons `zendesk` mark (CC0) in light and dark
  variants (`fetchers/logos/zendesk.svg` and `zendesk-dark.svg`).
- **A `web` category and its first fetcher, `web_page_text`**
  (`EVD-WEB-PAGE-TEXT`). It fetches one public URL per target, with no
  credential, and records the text the page served. For HTML that is the
  visible text, one line per block element, with script, style and head
  dropped and navigation and footer kept. For JSON it is the parsed document
  plus the body verbatim, and plain text is kept as served. Fixed fields come
  first so a validator's first match lands on them: the final URL and each
  redirect, the HTTP status and content type, the `<title>`, a `last_updated`
  date copied verbatim from the first "Last updated" or "Effective date" line
  (or the line after a bare label, as www.paramify.com lays it out),
  the text length, the body's `sha256`, and `text_sha256` of the extracted text,
  which is the stable change signal because markup and per-request tokens do
  not move it. The run fails on a network or TLS
  error, any status other than 200, more than 5 redirects, a body over 5 MB, an
  unsupported content type, JSON that does not parse, or a page with no text,
  which is how a page rendered by JavaScript shows up. The evidence shows what
  the URL served when it was collected, not which version of a document is in
  force. HTML parsing uses the standard library, so there is no new
  dependency; the HTML-to-text and date capture live in `fetchers/_lib/html_text.py`
  for any category to import. Tested with synthetic fixtures. Run live only against GitHub
  pages, because www.paramify.com was not reachable from the test environment.
  No KSI mapping. The README's supported services grid lists Web, with a globe
  icon drawn for this repo (`fetchers/logos/web.svg` and `web-dark.svg`).
- **`jira_change_requests`** (`EVD-JIRA-CHANGE-REQUESTS`): change, internal
  connection and exception tickets with CCB approver and time, deployment time,
  test and security review results, watcher and comment counts, status and field
  history, and per-ticket findings (deployed without approval, approved after
  deployment, failed tests, missing security review, exceptions open past expiry
  or overdue for review). Field names are configurable and resolved by name.
- **`jira_incident_postmortems`** (`EVD-JIRA-INCIDENT-POSTMORTEMS`): incidents with
  severity, category, minutes from detection to report against a reporting window
  and per-category targets, phase history, linked post-mortems and their action
  items, with findings for late reports, missing post-mortems and unassigned or
  overdue action items.
- **`jira_remediation_items`** (`EVD-JIRA-REMEDIATION-ITEMS`): the Jira tickets a
  required JQL (`JIRA_REMEDIATION_JQL`) selects as findings, each with owner, due
  date, overdue flag and full status history from `POST /rest/api/3/changelog/bulkfetch`,
  plus open, closed, overdue, unassigned and days-to-close rollups. Browse Projects only.
- **`jira_audit_records`** (`EVD-JIRA-AUDIT-RECORDS`): the Jira site audit log over a
  lookback window (`GET /rest/api/3/auditing/record`) with actor, time, source address
  and changed values, and a rollup of permission, user, group, workflow and scheme
  changes. Needs the Administer Jira global permission.
- **`jira_access_roles`** (`EVD-JIRA-ACCESS-ROLES`): Jira site-admin and admin groups
  and their members, product access roles, and per project the privileged permission
  grants, project role members and the resolved privileged users, flagging privileged
  grants made to everyone. Needs the Administer Jira global permission.

- **`azure_vnet_egress_routing`** (`EVD-AZURE-VNET-EGRESS`) — where each subnet's
  and network interface's Internet-bound traffic goes, as `egress_path`: an
  appliance, a black hole, a gateway, a NAT gateway, or Azure's implicit default
  outbound access (`default_outbound_access_effective` reads an unset subnet flag
  as on). A default route split into halves (`0.0.0.0/1` + `128.0.0.0/1`) counts as
  the default, and on a subnet whose default goes to an appliance or gateway every
  route straight to the Internet is listed in `internet_bypass_routes`. An
  appliance next hop is resolved to what holds it (`appliance_owner`): an Azure
  Firewall, an IP-forwarding NIC, or something outside the subscription.
  Subnets connected to a Virtual WAN hub with routing intent resolve to the hub's
  firewall when the connection propagates the default route. Each subnet also lists
  its own and its peers' address ranges that are not forced through the appliance.
  Every route table says whether a subnet uses it, and every Azure Firewall carries
  its tier, policy, effective threat-intelligence mode (the strictest along the
  policy's parent chain) and the subnets routed through it. A spoke VNet is
  recognised from its own peerings even when its hub is in a separate connectivity
  subscription. The hub is then looked for in up to 50 other subscriptions the
  credential can read (`VIRTUAL_HUB_SEARCH_MAX_SUBSCRIPTIONS`), keeping only that
  hub's connections to this subscription's spokes; a spoke still not found reads
  `virtual_hub_unresolved`, not `default_outbound`. Load balancer outbound rules are
  not evaluated. Configured routes only:
  effective routes need an action Reader does not have. Tested read-only against a
  production subscription, where every count matched Resource Graph.
- **`azure_ddos_protection`** (`EVD-AZURE-DDOS`) — every public IP, what holds it,
  its virtual network and its `effective_protection`: `network_protection` (a DDoS
  plan on the VNet), `ip_protection`, `none`, `disabled`, `not_supported` (NAT
  gateway IPs, which DDoS Protection cannot cover), or `unknown` where the VNet
  cannot be resolved. A public load balancer frontend takes its backend pools' VNet.
  Also every DDoS
  protection plan and the VNets that use it. Virtual WAN hub firewall addresses are
  not public IP resources and are not listed.

- **Four Azure fetchers: flow logs, AI services, managed identities and API
  Management**, read-only on the built-in Reader role. `azure_network_flow_logs`
  reports every Network Watcher and flow log (target, retention, storage
  destination, Traffic Analytics) and works out which virtual networks and
  subnets have their traffic logged, counting subnets with workloads apart from
  empty ones and those Azure allows no NSG on; legacy NSG flow logs are marked,
  since Microsoft retires them in September 2027. A flow log with no retention
  policy keeps records indefinitely, and a filtered VNet flow log is not full
  coverage. `azure_ai_services_configuration`
  reports each Azure AI services account (Foundry, OpenAI, Language, Speech,
  Document Intelligence) and AI Search service: network exposure, whether API
  keys still work, customer-managed keys, managed identity and whether audit
  logs are exported; every model deployment with its publisher, where it may
  process data (global, data zone or regional) and its content filter and
  Prompt Shields protection, judged on the four harm categories because
  Microsoft's own default annotates some filters rather than blocking them;
  custom filter policies weaker than the default; and every Foundry connection
  agents use, with whether it holds a stored secret. `azure_managed_identity_configuration` reports every user-
  and system-assigned identity with what it is attached to, its federated
  credentials (GitHub subject breadth, flexible matching expressions,
  audiences), its Microsoft Graph application permissions, and its role
  assignments judged by what each role's permissions allow (full control,
  granting access, reading keys, full data access) rather than by name.
  `azure_api_management_configuration` reports each API Management service's
  network exposure, legacy TLS and every switchable cipher (unset switches
  follow Azure's documented defaults, which leave the CBC and RSA-key-exchange
  suites on), whether legacy management API versions are blocked, certificate
  expiry, developer portal sign-up, its subscriptions including the built-in
  all-access one, which security policies apply at global, product, API and
  operation level, how each API is protected, its backends and whether gateway
  logs are exported; policy XML, named-value contents and subscription keys are
  never written to the evidence. Adds
  azure-mgmt-cognitiveservices, azure-mgmt-msi and azure-mgmt-apimanagement.
- **Three Azure fetchers: AI hubs, container workloads and the data tier**,
  read-only on the built-in Reader role. `azure_ai_hub_configuration` reports
  each AI hub, AI project and Machine Learning workspace: network exposure,
  managed virtual network isolation and outbound rules, high business impact,
  customer-managed keys, whether system datastores are reached with the storage
  key or an identity, every datastore's credential type, every model endpoint's
  authentication mode and public access, compute public IPs and SSH, diagnostic
  log export, and every connection with whether it holds a stored secret. It
  reads ARM JSON because the Machine Learning SDK predates hubs.
  `azure_container_workloads_configuration` reports Container Apps environments
  (internal-only or public, mTLS and peer traffic encryption, log destination),
  apps and jobs (secrets stored in the app rather than Key Vault, password-based
  registry pulls, plain environment variables with secret-looking names,
  internet-facing ingress and whether Easy Auth stops an unauthenticated caller
  (AllowAnonymous does not), images running a
  mutable tag rather than pinned by digest) and Container Instances
  container groups (public IP, VNet placement, registry credentials, Azure
  Files volumes, logging). `azure_data_services_configuration` reports MongoDB
  vCore clusters (firewall rules judged on how many addresses they admit
  together, native versus Entra authentication,
  high availability), Data Explorer clusters (open allow-lists, trust of any
  external tenant, purge rights, callout policies, principal assignments) and
  Event Hubs namespaces (minimum TLS, network rules, shared keys with Manage
  rights while local auth is on at namespace and hub level, geo-replication,
  event hub retention and capture), each with customer-managed keys and audit
  log export. ARM JSON is read through the shared `arm_rest` client and log export
  through `_shared/diagnostics.py`. New shared modules: `foundry_connections.py`
  (connection auth types, also used by `azure_ai_services_configuration`) and
  `ip_ranges.py` (firewall-range width). Adds
  azure-mgmt-appcontainers, azure-mgmt-containerinstance, azure-mgmt-mongocluster,
  azure-mgmt-kusto and azure-mgmt-eventhub.

- **Default custom tags on everything the uploaders create.** Every evidence
  set, script and validator that `paramify upload`, `paramify scripts sync`
  and `paramify validators sync` create or maintain now carries two custom
  tags: a provenance tag, `Automated by Paramify Fetchers`, and a service tag
  from the category's new `display_name` (`AWS`, `Okta`, `SentinelOne`).
  Tags are added on every run and never removed, so a user's own tags on
  those resources are left alone and resources from earlier runs are
  backfilled. Both are `upload.yaml` knobs under `tags:` — rename the
  provenance string, drop either tag, or set `tags: false` for none. To
  switch the feature off without touching a file, set
  `PARAMIFY_CUSTOM_TAGS=off` in the environment, or pass `--no-tags` to any
  of the three commands for one run; the Done block says which switch is in
  effect. A token without the custom-tags permission gets one warning and
  the stage proceeds untagged. Every category file now declares a `display_name`; the category
  schema gains the optional field. `paramify validators sync` reads the
  repo's `upload.yaml` by default, as the other two stages already did.

- **`azure_redis_cache_configuration`**, for classic Azure Cache for Redis
  (`Microsoft.Cache/redis`), the sibling of `azure_managed_redis_configuration`.
  Per cache it reports the minimum TLS version and whether the non-TLS port is
  enabled, whether authentication is required at all, whether access keys are
  disabled so only Entra ID can be used, public network access, private
  endpoints, VNet injection and firewall rules, judged on the distinct addresses
  all rules admit together so a split or near-total range is visible. For an assessor it also reports who holds Entra data-access
  policies, whether connection and Entra sign-in audit logs reach a destination
  (through a new shared `_shared/diagnostics.py`), the maintenance window, and
  replication, zone redundancy (including Azure's Automatic zonal allocation),
  geo-replication and persistence, and its summary names the
  caches behind each failed expectation. `list_keys` is never called and
  the projection is an allow-list, so access keys and the storage connection
  strings in the cache's Redis configuration never reach the evidence. A cache
  without `minimumTlsVersion` accepts TLS 1.0 and is not counted as TLS-only, and
  any per-cache read that fails is recorded as unknown. Adds `azure-mgmt-redis`.
  Verified against a live subscription.

- **A third fetcher kind, `kind: inventory`**, for fetchers that list every
  asset of a kind for Paramify's Inventory. An inventory is evidence with a
  record contract: the payload holds `data`, one record per asset each with a
  unique `unique_asset_identifier`, and `records_included`. The record fields
  are each fetcher's own. It needs an `evidence_set` and goes to it through
  `paramify upload`, where an inventory pipeline attached to the set builds
  Inventory items. A pipeline reads the file as the whole estate, so the
  runner checks every inventory output when it envelopes it and records the
  verdict in `metadata.inventory`, and the uploader does not send one that is
  incomplete: a failed run, a contract break, withheld records, or no records
  at all. The TUI lists inventories in their own section. Start from
  `fetchers/_template_inventory/`; see `docs/inventory_fetchers_guide.md`.

- **Two Azure fetchers for private connectivity**, read-only on the built-in
  Reader role. `azure_private_endpoint_configuration` reports each private
  endpoint's connection status (Approved, Pending, Rejected, Disconnected, or
  Mixed when its connections differ), subnet, private IPs and private DNS zone
  groups, and whether its target resource still exists and has public network
  access disabled (SecuredByPerimeter counts as disabled). An App Service slot is
  checked on the slot, not its parent site. Per endpoint subnet it reports
  whether the subnet's NSG and route table apply to endpoint traffic, which Azure
  does only when the subnet's endpoint network policies are on.
  `azure_private_dns_zone_configuration` reports each private DNS zone's virtual
  network links and record sets, and checks every IP of each `privatelink` A
  record against the private endpoints that hold it: backed, ip_mismatch,
  endpoint_not_approved, stale, platform_managed, unverified or unknown. A record
  with a dead IP next to a live one is partially_backed, and one with no IP is
  no_addresses. An endpoint matches on the record's full name or its name under
  the zone's public suffix (privatelink.vaultcore.azure.net maps to
  vault.azure.net). Zone names that exist more than once are found across every
  subscription the credential can read. Both record whether Microsoft.Network is
  registered. A failed lookup is reported as unknown, never as deleted or stale,
  and a resource the credential cannot read as not visible. Resource Graph
  paging and the readable-scope listing live in `_shared/resource_graph.py`, the
  found / not_found / not_visible / unknown decision in `_shared/azure_common.py`.

- **Four Azure fetchers for the network edge and cache tier**, read-only on
  the built-in Reader role. `azure_managed_redis_configuration` reports each
  Azure Managed Redis cluster's minimum TLS version, public network access and
  private endpoints, and per database the client protocol (Encrypted or
  Plaintext) and whether access-key authentication is disabled. Classic Azure
  Cache for Redis is not read. `azure_dns_configuration` reports each public
  zone's DNSSEC state and signing keys, and each private zone with its virtual
  network links. The DNS SDK has no DNSSEC operation, so it is read with a
  direct ARM call, and a 404 "DNSSEC is not enabled" counts as unsigned rather
  than as a failed collection. `azure_vpn_gateway_configuration` reports VPN
  gateways, the IKE version, status and IPsec policy of each connection, and
  point-to-site protocols and sign-in types. A connection with no custom policy
  is reported against Azure's default, whose IKEv2 main mode uses DH Group 2, so
  the default does not read as free of weak algorithms. Point-to-site counts only
  when a client address pool exists, because the list call returns a placeholder
  on gateways that never set it up.
  `azure_virtual_wan_configuration` reports Virtual WANs, whether hubs are
  secured by a firewall, and the IKE version on each site link, along with
  vWAN VPN sites, point-to-site gateways and server configurations. The DNS,
  VPN and Virtual WAN fetchers record whether Microsoft.Network is registered,
  so zero resources can be told apart from a provider that is off. A read that
  fails (a Redis cluster's databases, a zone's DNSSEC config) or an IKE protocol
  Azure leaves empty is recorded as null and counted as unknown, never as
  compliant, unsigned or IKEv1. Both VPN
  fetchers keep an allow-list of fields, because Azure returns site-link
  pre-shared keys in plain text to Reader; no key reaches the evidence.
  Verified against a live subscription.

- **Evidence samples: one record per fetcher, captured once.** A fetcher can
  now carry a `sample.json` beside its `fetcher.yaml` that shows what it
  collects without anyone running it. Where the payload repeats a record (one
  entry per instance, user or subnet), the sample keeps the most filled-in
  one, with how many were seen and how often each field was filled in. New
  commands: `paramify samples status`, `paramify samples show <fetcher>` and
  `paramify samples backfill`, which builds samples from past runs under
  `./evidence`. Backfill replaces emails, person names, logins, account ids,
  UUIDs, long hex ids, IP addresses and target values with stable fakes of the
  same shape, and does not write a sample in which any identifier from any
  scanned file survives. Free text is not rewritten, so a backfilled sample
  starts `"reviewed": false` and needs a person to read it before it is
  committed. See
  [`docs/evidence_samples.md`](docs/evidence_samples.md).

- **Discovery fetchers (`kind: discovery`)**, a fourth collection kind that
  lists what a platform's credentials can see instead of collecting evidence.
  The runner writes their output to `<run>/discovery/`, which neither uploader
  reads. Every platform writes the same JSON document
  (`framework/schemas/discovery_schema.json`). Each resource type says whether
  it could be read (`ok`, `denied`, `not_enabled`, `error`, or `truncated` with
  a lower-bound count), so a type that could not be read never looks like one
  with nothing in it. Records about people are counted, never listed. The
  shared engine in `fetchers/_lib/discovery.py` handles paging, retries and the
  document, so a platform's fetcher is a table of resources plus its paging. The
  first is `knowbe4_discovery_beta`: account, groups, training campaigns, modules,
  policies, phishing campaigns and tests, and user and enrollment counts. It
  pages by cursor, since KnowBe4 retires the `page` parameter in November 2026.
  The second is `aws_discovery_beta`: about 75 resource types, at least one for every
  AWS service an AWS fetcher reads (a test keeps that true), listed in every
  enabled region through the aws CLI, plus a count per resource type from AWS
  Resource Explorer wherever it has an index, with each (type, region) pair carrying
  its own status so a region denied by a service control policy never reads as
  empty. One document per target account. See `docs/discovery.md`.
- **A Wiz category with twelve fetchers**, for Wiz commercial and Wiz for
  Government, sharing one GraphQL client and one service account. Eleven are
  evidence fetchers: `wiz_scan_coverage`, `wiz_posture_issues`,
  `wiz_infrastructure_vulnerabilities`, `wiz_container_vulnerabilities`,
  `wiz_cloud_configuration_posture`, `wiz_host_configuration_posture`,
  `wiz_threat_detections`, `wiz_file_integrity_monitoring`,
  `wiz_attack_surface_findings`, `wiz_code_findings` and
  `wiz_tenant_security_settings`. The last five read Wiz modules a tenant may
  not have; each checks the tenant's schema at run time, selects only the
  fields that exist, and lists the missing ones in the evidence. A missing
  scope or licence fails the collection rather than reading as no findings.
  The twelfth, `wiz_stig_compliance_report`, is an issue report: one CSV row per
  STIG control, rule and resource for one enabled Wiz framework, for a
  CONFIGURATION assessment's pipeline. Wiz's own compliance CSV exists only as
  a saved report, and creating or rerunning one is a write, so the rows are
  built from GraphQL queries instead, in a fixed column set and sorted order so
  the same Wiz state gives the same file. Every result is reported, not just
  PASS and FAIL, so a check that moves to ERROR is not read as fixed. Any Wiz
  error, Wiz's 10,000-row cap, an empty result, a disabled framework, or a
  finding Wiz returns without its control mapping fails the run with no file
  written.
  None of the twelve writes to Wiz: the client refuses to send a mutation.
- **Two more Wiz issue reports, `wiz_issues_report` and
  `wiz_vulnerability_findings`**, on the same read-only client and config
  names. `wiz_issues_report` sends Wiz's own Issues CSV to a CONFIGURATION
  assessment. The report is created once in Wiz and scheduled there; the
  fetcher finds it by `report_id` or exact `report_name`, and downloads its
  last run only if that run completed within `max_report_age_hours` (default
  26). It never creates, edits or reruns a report, so the service account
  needs `read:reports` and nothing that writes. `wiz_vulnerability_findings`
  pages through every vulnerability finding and writes the legacy Paramify
  column layout for a VULNERABILITY assessment, with an optional `project_id`
  filter. Both export everything on every run (no delta mode, since a delta
  processed with a cycle close resolves every issue it leaves out), and any
  read failure, an empty export (unless `allow_empty`), or an interrupted
  download fails the run with no file written. See
  `docs/wiz_pipeline_fetchers.md`.
- **`paramify issues upload` names the cycle an upload landed on**, and warns
  when newer cycles exist. Uploads land on the assessment's oldest open cycle,
  so an old cycle left open takes every new scan while the newer cycles show
  nothing. The TUI's Paramify tab shows the same warning. An HTTP 409 now
  quotes Paramify's reason instead of assuming no cycle is in progress, since
  work aimed at a cycle other than the in-progress one is refused the same way.
- **The issues uploader only reads reports inside the run's `issue-reports/`.**
  A report path in `_issue_reports.json` that resolves outside it, or a report
  that is a symlink, is refused and nothing is read, so an edited index cannot
  send another file to Paramify as a scan report.
- **`_issue_reports.json` is written atomically, and a corrupt one never closes
  a cycle.** An index that cannot be read is kept beside the new one as
  `_issue_reports.json.corrupt`, and the new index is marked `cannot_close`:
  the uploader processes that run's reports but does not close the cycle,
  because the index can no longer show that every target succeeded. The TUI's
  Run tab shows why a fetcher failed next to its status, and focus returns to
  the Paramify tab when a send finishes, so its keys work without pressing 5
  again.
- **Evidence sets carry a collection frequency.** `evidence_set.frequency` in
  `fetcher.yaml` takes Paramify's evidence frequency values (`DAILY`,
  `THREE_DAY`, `WEEKLY`, `BIWEEKLY`, `MONTHLY`, `QUARTERLY`, `BIANNUAL`,
  `ANNUAL`, `NOT_SET`) and defaults to `THREE_DAY`, so every fetcher has one
  without a change to its file. The runner copies it into the envelope's
  `metadata.evidence_set`, and both uploaders send it when they create a set.
  Sets that already exist keep the frequency they have. The uploader config can
  override it per fetcher, like `name` and `instructions`.
- **`docs/pipelines_guide.md`: sending scan reports from the TUI**, step by step
  with three recordings. It covers a manifest for the scanners, pointing each
  fetcher at an assessment and choosing its close policy, running and sending
  from the Paramify tab, and jobs and manual closes. It explains how cycles
  work, lists what each error means, and maps every step to its command.
- **`paramify issues jobs` and `paramify issues close`.** `jobs` lists an
  assessment's pipeline jobs and retries or cancels one (`--retry`, `--cancel`);
  a failed job blocks every job queued behind it on the same assessment until
  one of those happens, and nothing does it automatically. `close` closes an
  assessment's current cycle on its own, after confirmation, for assessments
  whose cycle is filled by several runs, and prints how many open issues the
  close auto-closed.
  The TUI's Paramify tab has both: `j` lists jobs and retries or cancels one,
  `C` closes one of the manifest's assessments' cycles behind a warning. The
  reports themselves are sent with `i`, which replaces `ctrl+i` (most terminals
  send the same byte for ctrl+i and Tab, so it never fired). The run console
  says when a run left issue reports to send, and the assessment picker no
  longer blocks the app while it lists the workspace's assessments.
- **Issue-report invocations in the sidecar.** `_issue_reports.json` (schema
  1.1) gains `invocations`: one entry per issue-report invocation, including a
  failed one that wrote no file and an entry that raised before running. Before
  this, a failed target that wrote nothing left no trace, and a run missing one
  framework's report looked complete.
- **A Splunk category with seven fetchers**, one Splunk Enterprise deployment per
  target, each with its own management URL (port 8089) and bearer token.
  `splunk_index_retention` (retention, archive-or-delete on freeze, data
  integrity control), `splunk_index_activity`, `splunk_log_source_freshness`,
  `splunk_data_inputs`, `splunk_alert_rules` (Splunk Web's own alert definition,
  with run and fire history from `_internal` and `_audit`),
  `splunk_alert_delivery` and `splunk_role_index_access` (effective index access
  after inheritance and denials, delete rights, dormant accounts). This closes
  KSI-MLA-ALA. Every fetcher is a `collect(client, config)` function handed to a
  shared `run()`, which checks the token's capabilities first and fails the
  collection, rather than publishing a partial list, when Splunk returns less
  than everything: a `count` cut short of `paging.total`, a search answered with
  a warning, or an index list that disagrees with `indexes.conf` and the search
  peers. Tested against Splunk Enterprise 10.4.3, where a role with no
  capabilities saw 1 of 4 users and 127 of 176 saved searches, and stock `admin`
  12 of 26 roles, each time with a `paging.total` that agreed. The collection role
  is in `fetchers/splunk/README.md`. Splunk Cloud is not yet supported.

- **A Better Stack category and its first fetcher** —
  `betterstack_public_status_page`, which GETs a public status page's own
  `/index.json` and records it as evidence. No credential: a Better Stack status
  page publishes that document to anyone who can reach the page, so the fetcher
  sends nothing and the category declares no secrets. The response is kept
  verbatim — `data` and `included` exactly as the page returns them, nothing
  removed, renamed, recomputed or flattened — alongside the URL actually
  fetched and a collection timestamp. The one field added to it,
  `lowest_reported_availability`, is a selection rather than a calculation: it
  names the component reporting the lowest availability and copies that value
  out of the response unchanged, so the evidence carries the same figure the
  status page UI shows (0.999915 reads there as "99.991% uptime"). It exists
  because a Paramify `MATCH_GROUP` rule reads one capture group while the
  number of components varies per page — naming the weakest component gives
  such a rule one field to compare that still speaks for the whole page. Ties
  break on the lowest resource id so an unchanged page selects the same
  component every run, and the field is omitted rather than invented when no
  component reports a numeric availability. Completeness is enforced rather
  than assumed: every id named under `data.relationships` and every status
  update a report references must be present in `included`, and a shortfall
  fails the collection instead of producing a populated-looking partial
  payload, as do a non-200, a body that is not JSON, and a body that is not a
  status page document. The fetcher fans out per status page and is generic —
  it knows nothing about any particular page — and `fetcher.yaml`'s
  `evidence_set.instructions` states plainly what the evidence cannot show:
  that Better Stack's `availability` counts hard downtime only, with degraded
  and maintenance periods excluded from it, and that `/index.json` carries no
  monitor configuration and so proves nothing about check frequency, what is
  actually probed, or monitoring regions.
- **A validator for the Better Stack status page set**
  (`validators/betterstack/`, with behaviour cases under `validators/_cases/`).
  One `configuration` check: a `MATCH_GROUP` rule comparing a component's
  reported `availability` against a 0.999 baseline, anchored on the shape of a
  status_page_resource rather than on any component's name, so it holds for any
  customer's page. Collection health stays where it belongs, in the shared
  `validators/common/collection_succeeded.yaml`, which the set is listed on.
- **`azure_app_service_plans`** — every App Service plan with its SKU name and
  tier, instance count (`sku.capacity`), zone redundancy and scaling settings,
  plus the web apps and function apps running on it (joined by
  `server_farm_id`). App Service availability is a property of the plan, not the
  app, so nothing in the existing Azure evidence showed whether an app survives
  losing an instance or a zone. The summary counts zone-redundant plans,
  multi-instance plans, single-instance plans, and plans on a no-SLA tier (Free,
  Shared); consumption and elastic plans are flagged `platform_scaled`, since
  their capacity is not a fixed instance count. Reader-only; evidence set
  `EVD-AZURE-APPSVC-PLANS`.

- **`azure_defender_regulatory_compliance`** (`EVD-AZURE-DEFENDER-REG-COMPLIANCE`)
  — Defender for Cloud's regulatory compliance grading, nested standard → control
  → assessment with passed / failed / skipped counts at each level, and headline
  keys for the Microsoft cloud security benchmark (`mcsb_failed_controls`,
  `mcsb_failed_control_names`, ...). `azure_defender_assessments` has the same
  results flat, one row per resource and check; this groups them by benchmark
  control. A subscription with Microsoft.Security unregistered, or with no
  Standard-tier Defender plan (the service refuses regulatory compliance on the
  free tier), reports it as `regulatory_compliance_status` and exits 0.

- **`azure_policy_compliance`** (`EVD-AZURE-POLICY-COMPLIANCE`) — what the assigned
  Azure Policies found, where `azure_policy_assignments` only says what is
  assigned. From `azure-mgmt-policyinsights` (a new pinned dependency of the
  `azure` extra): the subscription-wide and per-assignment counts of
  non-compliant resources and policies from `policy_states` summarize, a bounded
  list of the non-compliant (resource, policy) records
  (`max_non_compliant_resources`, default 1000, with a truncation flag), and the
  remediation tasks with their deployment counts. The evaluation window the
  service applied is recorded, and `resources_evaluated` tells "nothing
  non-compliant" from "nothing evaluated".

- **A Jira category, and its first fetcher: `jira_site_inventory`.** One
  evidence set covering a Jira Cloud site end to end: deployment info, every
  project the account can browse (type, lead, issue types, issue count), the
  issue types, priorities and statuses in use, Jira Service Management service
  desks where the site has JSM, and every issue updated in the lookback window
  (90 days, or an explicit `jql`) with rollups by project, type, status and
  priority, time to resolution, and separate change and incident counts.
  Account email + API token, declared once on the category; no Jira admin
  needed. See [`fetchers/jira/README.md`](fetchers/jira/README.md).
- **A fanout target editor in the TUI** (`t` on the Manifest tab). A fanout
  fetcher runs once per target, so its targets are the run plan — but the page
  showed only how many there were, and there was no way to change one: fixing a
  typo'd account id meant removing the target and retyping every field. `t` now
  opens the fetcher's targets as a table, with `a` add, `e` edit, and `x` remove
  on the highlighted row. Fields come from the fetcher's `target_schema`, so the
  form is whatever that fetcher actually takes, per-target secrets included.
- **`paramify manifest set-target <fetcher> <index> k=v …`** — the CLI half of
  the editor. A replace rather than a merge, so a field cleared in the form is
  actually cleared; the target's per-target secrets are preserved unless
  `--secret` is passed.
- **Upload artifacts through the evidence set's channel.** Where a set has one,
  the uploader now sends `channelId` with the artifact: an artifact uploaded
  outside a configured channel does not count toward validation on the solution
  capability. No configuration — a set with a channel uses it, a set with none
  uploads unchanneled exactly as before. A set with more than one channel errors
  that file rather than guessing, until the rules for choosing exist. The channel
  is recorded per file in `upload_log.json`, since the API does not report it back
  on an artifact. See [`docs/uploader_guide.md`](docs/uploader_guide.md).
- **A default uploader config at `./upload.yaml`.** Every upload stage falls back
  to it when no `--config` is given, which is how the TUI — which passes no path —
  reaches base_url and the per-fetcher overrides at all. Both front-ends now name
  the config in use before a batch runs.
- **A central `validators/` registry.** A validator is now a first-class,
  deduplicated object — one file at `validators/<category>/<key>.yaml`, checked
  against the new `framework/schemas/validator_schema.json`. It carries the
  Paramify fields as native YAML and owns its side of the fetcher link through an
  `evidence_sets` list of `reference_id`s, so a validator that applies to four
  fetchers is one file naming four sets rather than four copies drifting apart.
  A fetcher's validators are the reverse lookup on its `evidence_set.reference_id`.
  See [`docs/validators_guide.md`](docs/validators_guide.md).
- **Validator sync** — `paramify validators sync` and `paramify upload
  --with-validators` (engine in `uploaders/paramify_validators/`). Pushes registry
  validators to Paramify (`POST /validators`) and CONNECTs each to its evidence
  sets. The validators shipped here are templates that customers tune in their own
  instance, so the sync is **create-or-skip**: an existing validator is never
  modified unless `--update` is passed, association happens on create only, and
  `--dry-run` previews without writing. The per-instance Paramify id is resolved
  at sync time and cached in a gitignored `.paramify/` lock — never written back
  to the shared registry.
- **`azure_entra_service_principals`**, the tenant's non-user accounts. The
  Azure category saw app registrations but not service principals, so a managed
  identity, a principal for another tenant's app, or a secret held directly on a
  service principal was invisible. Every service principal is now reported with
  its type, its owner (Microsoft first-party, this tenant, or another tenant) and
  every credential it can present, including federated identity credentials on
  this tenant's applications. The summary counts managed-identity, federated,
  certificate-based and secret-based principals, and credentials that are
  expired, expire within 30 days, or never expire. It makes two paged Graph reads
  per tenant, never one per principal, and needs `Application.Read.All`.
- **`azure_entra_authentication_policy`** shows which sign-in methods the tenant
  allows. `azure_entra_mfa_status` shows what users have registered, but not
  whether the tenant still accepts SMS alongside the FIDO2 keys they registered.
  Every method in the authentication methods policy is reported with its state,
  targets and settings. SMS and Voice are flagged weak, and FIDO2 (passkeys
  included) and X.509 certificates phishing-resistant. The fetcher also reports
  the registration campaign, the policy's migration state (legacy MFA/SSPR
  policies still apply until it completes), security defaults, and Entra password
  protection (custom banned-password list, smart lockout). It reports the Entra
  ID licence tier too, because a custom banned-password list is only enforced
  with P1. Needs `Policy.Read.All` and `Directory.Read.All`. An `az login`
  session cannot read the methods policy, because the Azure CLI's client is not
  pre-authorized for `Policy.Read.All`.
- **`azure_resource_inventory`** — an automatically generated inventory of every
  resource in the subscription, from one Azure Resource Graph query over the
  `Resources` table: id, name, type, location, resource group, tags, SKU, kind and
  provisioning state, with counts by type and by location and the number of
  untagged resources. The per-service fetchers each see only their own resource
  types, so nothing listed the subscription as a whole. The query is paged to the
  end; a truncated result, or a page count that disagrees with Resource Graph's own
  total, is a collection failure rather than a shorter inventory. Adds the
  `azure-mgmt-resourcegraph` dependency to the `azure` extra.
- **`azure_log_analytics_workspaces`** — every Log Analytics workspace with its
  SKU, workspace retention, daily ingestion cap, public network access for
  ingestion and query, access control mode
  (`enableLogAccessUsingOnlyResourcePermissions`), and whether shared-key auth is
  disabled. Per-table retention is summarized as counts by plan and retention
  plus the minimum across tables, with only the tables that override the
  workspace default, or are custom, listed by name — a workspace carries several
  hundred built-in tables. Also the workspace's data export rules and whether
  Microsoft Sentinel is onboarded (the SecurityInsights solution is enabled).
  Nothing in the Azure category recorded where logs are kept or for how long.
  Adds the `azure-mgmt-loganalytics` dependency to the `azure` extra.
- **Seven Microsoft Sentinel and Log Analytics log-integrity fetchers.** Per
  Sentinel workspace (`SENTINEL_WORKSPACES`, or every onboarded workspace in the
  subscription): `azure_sentinel_data_sources` (connectors, plus which tables
  and alert products actually ingested in the window),
  `azure_sentinel_analytics_rules`, `azure_sentinel_incidents` (status,
  classification, time to close) and `azure_sentinel_automation_rules`. Per Log
  Analytics workspace, Sentinel or not: `azure_log_analytics_query_audit`
  (whether queries are audited, and weekly human vs app query counts) and
  `azure_log_analytics_deletion_rights` (who, active or PIM-eligible, can purge
  or delete log data, delete the workspace or shorten its retention, and
  whether through a wildcard role). Per subscription:
  `azure_log_storage_immutability` (immutability policy, legal hold and soft
  delete on the containers Azure Monitor writes logs to; only a Locked policy or
  a legal hold counts as protected). They share `_shared/azure_rest`, which
  calls ARM, Graph and the Log Analytics query API directly, since the only
  stable Sentinel SDK pins a 2021 API version, and retries throttling and
  transient server errors, honouring Retry-After. Analytics rules are listed at
  the stable and the preview API and merged, since NRT rules exist only in
  preview. Data older than a table's retention is reported as not retained,
  never as missing.

- **Three Azure SQL Managed Instance fetchers.** Nothing in the Azure category
  covered Managed Instance, which has its own API surface apart from SQL
  Database. All three are Reader-only and fan out per subscription.
  - `azure_sql_managed_instance_backups` (`EVD-AZURE-SQLMI-BACKUPS`): short- and
    long-term retention for each database, the instance's backup storage
    redundancy (requested vs current, so a pending change shows), compute zone
    redundancy, and the instance failover groups with their failover policy and
    instance pairs. Azure lists a failover group once from each region it spans,
    each with its own resource id; the fetcher merges them into one record.
  - `azure_sql_managed_instance_configuration` (`EVD-AZURE-SQLMI-CONFIG`): the
    public data endpoint, proxy override, minimum TLS version, private endpoint
    connections, the Entra admin and Entra-only authentication, and whether a
    diagnostic setting exports `SQLSecurityAuditEvents`. That shows the audit
    route only; whether a server audit is on is set in T-SQL, which no ARM call
    can read.
  - `azure_sql_managed_instance_encryption` (`EVD-AZURE-SQLMI-ENCRYPTION`): the
    TDE protector (service-managed or Key Vault key, auto-rotation) and TDE
    state for each database.

  Any system database the API lists is flagged and left out of every count. A
  failed call leaves every flag and total derived from it null rather than
  false or 0, so an unanswered call never reads as "off".

- **`azure_resource_diagnostic_settings`** (`EVD-AZURE-RESOURCE-DIAG-SETTINGS`)
  — resource-level logging across the whole subscription. `azure_diagnostic_settings`
  reads only the subscription's activity log export, and the per-service fetchers
  only their own types, so nothing showed which resources' logs go nowhere. Every
  resource Resource Graph lists, plus the blob, file, queue and table services
  each storage account's kind has, is checked for the log categories its type emits and the
  diagnostic settings that export them: `has_enabled_log_setting`,
  `destination_types`, `sends_to_log_analytics`, `uncaptured_log_categories` and
  `captures_all_audit_categories`. The summary gives log-setting and Log
  Analytics coverage of the log-emitting resources, with the uncovered ones
  counted by type; metrics-only and unsupported types are outside the
  denominator. A row count that disagrees with Resource Graph's total, or any
  read error other than an unsupported type or a since-deleted resource, fails
  the run. One `ResourceTypeNotSupported` answer covers the rest of that type.
  Reader-only; about 14 resources a second, timeout 3600s.
- **`azure_alert_rules`** (`EVD-AZURE-ALERT-RULES`) — every metric alert, log
  search alert and smart detector rule, resolved through its action groups to
  the receivers it notifies and checked against alert processing rules that
  suppress or add notifications. A processing rule scoped narrower than the
  alert is a partial match. Per rule: `routes_to_enabled_receiver`,
  `routes_to_person` (email, SMS, voice, app push, ARM role or ITSM; webhooks,
  Logic Apps, Functions, runbooks and Event Hubs may or may not reach anyone),
  `suppressed` and `reaches_human`, each true, false or null when unknown. The
  summary counts unknown verdicts apart rather than as "no". Read through raw ARM REST, since `azure-mgmt-monitor` 6.x drops
  `nextLink` on metric alerts and action groups and reads log alerts in the 2018
  schema. Reader-only.
- **`azure_change_provenance`** (`EVD-AZURE-CHANGE-PROVENANCE`) — every
  control-plane change in the subscription over Resource Graph's 14 days of change
  history, attributed by correlationId to the ARM deployment that made it, to a
  configured pipeline identity, or to a direct edit. A deployment a person ran,
  from the CLI or through the Portal's create wizards, is `manual_deployment` and
  does not count as a redeployment. Changes Azure records with no caller take the
  origin of the nearest named change to the same resource, then of a deployment
  whose run and outputs cover them, and are otherwise `platform` or
  `unattributed`. The summary gives `percent_redeployed`, a
  `percent_redeployed_conservative` that counts unattributed changes against it,
  direct edits by client, caller and resource type, and the direct changes in
  resource groups deleted since, whose deployment history went with them.
  Reader-only. Maps to `KSI-CMT-RMV`.
- **`azure_residual_resources`** (`EVD-AZURE-RESIDUAL-RESOURCES`) — leftovers in
  the subscription: unattached disks, NICs, NSGs, public IPs and NAT gateways,
  disconnected private endpoints, private DNS zones linked to no network, App
  Service plans hosting nothing, empty resource groups, user-assigned identities
  with no attachment, role or federated credential, stopped or long-untouched
  deployment slots, and role assignments whose principal Entra ID no longer has.
  Cross-tenant `ForeignGroup` principals are never reported deleted, and the run
  fails rather than guess when Microsoft Graph is signed in to a tenant other than
  the subscription's. Needs Reader, plus Microsoft Graph `Directory.Read.All`
  (admin-consented) when it runs as a service principal. Maps to `KSI-SVC-PRR`.
- **Three Azure Application Gateway fetchers.** All three are Reader-only and
  fan out per subscription. They share `_shared/app_gateway.py`, which fails
  the run when `list_all` returns a different number of gateways than Resource
  Graph counts. Resource Graph can lag behind `list_all`, so a mismatch is
  counted once more after 30 seconds before the run fails.
  - `azure_app_gateway_tls_listeners` (`EVD-AZURE-APPGW-TLS-LISTENERS`): every
    L7 and L4 listener, with its protocol, a public or private frontend,
    whether a plain-HTTP listener only redirects to HTTPS, and the effective
    minimum TLS version along with where it comes from. The source is the SSL
    profile, then the gateway's `sslPolicy`, then the default predefined policy.
    An L4 Tcp listener always counts as plaintext, even when TLS passes through
    it to the backend.
  - `azure_app_gateway_backend_tls` (`EVD-AZURE-APPGW-BACKEND-TLS`): every
    backend setting, with its protocol, whether the certificate chain and SNI
    are validated, its trusted roots and its probe protocol, plus which rules
    use it. Only settings that are in use count towards the totals.
  - `azure_app_gateway_waf` (`EVD-AZURE-APPGW-WAF`): the WAF that applies to
    each HTTP(S) listener. A path rule's policy overrides the listener's, which
    overrides the gateway's, which overrides the legacy configuration. The
    fetcher reports whether that WAF is enabled in Prevention mode, and each
    policy's disabled managed rules, exclusions and rate-limit rules. A policy
    in another subscription is read with a direct GET. If the identity is
    refused (401 or 403) or the policy no longer exists (404), the policy is
    recorded as unreadable, the listener's result is null rather than
    "enforcing", and the run does not fail. Any other error does fail it.

  These fetchers were run against a live subscription with one gateway. SSL
  profiles, attached WAF policies and L4 listeners have not yet been
  exercised against live data. `tests/test_azure_app_gateway_verdicts.py`
  covers those paths against modelled gateways.

### Changed

- **New evidence sets start their collection schedule on the day they are
  created.** Both uploaders (`paramify_evidence` and `paramify_scripts`) now send
  `startDate` (today, `YYYY-MM-DD`) alongside `frequency` when they create an
  evidence set, so the TUI and `paramify upload` no longer leave it unset.
  Existing sets are reused unchanged.
- **`aws_config_conformance_packs` maps rules to FedRAMP Low and Moderate and
  to NIST 800-53 Rev. 5 controls** (0.1.0 → 0.5.0). Deployed rule names change on
  each redeploy, so each one now resolves to its stable source identifier. The
  raw AWS response stays in the evidence. Adds Moderate pack support and a
  control-to-rule view.
- **`aws_detect_new_aws_resource` finds rules and topics with other names, and
  accepts event-driven rules** (0.1.0 → 0.2.0). New optional `rule_name` and
  `topic_name` target fields keep the old defaults. Event-pattern rules no
  longer fail the polling-interval check. Adds `validation_results.rule_checks`.
- **Azure SDK dependencies.** `azure-mgmt-resource-policy` moves from 1.0.0b3 to
  1.0.0, and `azure-mgmt-network` stays below 34. The `azure` extra adds
  `azure-mgmt-redisenterprise`, `azure-mgmt-dns`, `azure-mgmt-privatedns` and
  `azure-mgmt-resource-deployments`.
- **`azure_policy_compliance` 0.2.0: what was evaluated, whether remediation took,
  and what keeps coming back.**
  - Each listed non-compliant state now carries `evaluation_details`: the
    expressions Azure Policy evaluated, with field path, operator, actual value and
    target value, plus any ifNotExists lookup.
  - The service returns these only per resource, so they are read for at most
    `max_evaluation_detail_resources` (default 100) of the listed resources. The
    resources with the most listed states are read first.
  - `evaluation_details_status` gives the reason a state has no details. It is
    `collected` only when Azure returned an evaluated expression or an ifNotExists
    lookup; a state returned without either is `not_returned`, as Resource Provider
    mode policies (`Microsoft.KeyVault.Data` and the like) always are. A state the
    resource's query did not return at all is `not_in_detail_result`. A
    per-resource read that Azure refuses (a 403, or an AuthorizationFailed error
    code, which Policy Insights has returned with a 409) is retried once, 5 s
    later. A run makes at most 3 retries, and none after a retry is refused again,
    since the refusal is then systematic. Still refused, that resource's states
    are `not_authorized`, with the error code and refused action (never the
    principal) in `evaluation_details_reason`, and it is counted in
    `evaluation_details_not_authorized_resources`. It does not fail the run, since
    the details only enrich the states; any other error on that read, a 404 or a
    5xx included, still does.
    `evaluation_details_truncated` says when not every listed resource was read.
  - Each remediation task's per-resource deployments (status, error, times) are
    listed in `remediation_deployments`, up to `max_remediation_deployments`
    (default 1000), and each is checked against its resource's latest compliance
    state, with `current_state_evaluated_at` and `reevaluated_since_deployment`.
    The states are read only for the remediated resources. New summary keys count
    remediated resources (`remediated_resources_listed`) and those now compliant,
    now non-compliant, and whose succeeded remediation is now non-compliant. These
    count each resource once, and its latest deployment decides; tasks re-run on
    one resource add deployments, not resources. The non-compliant counts include
    resources that were fixed and later drifted back; `non_compliance_recurrence`
    shows the drift when that pair was read. `now_compliant` is null when the state
    was evaluated before the deployment last changed, and that deployment counts as
    `remediated_resources_not_yet_reevaluated` instead. When either time is
    missing, `now_compliant` comes from the state. Azure deletes a task 60 days
    after its last change, so this covers about the last 60 days at most.
  - From 30 days of history, the summary counts (resource, policy) pairs
    non-compliant throughout and pairs non-compliant only some of the time.
    `history_truncated` is also set when fewer groups come back than the service
    counts. When the history read fails, `history_collected` is false and these
    counts are null rather than 0.
  - For up to `max_recurrence_pairs` (default 100) of the part-time ones,
    `non_compliance_recurrence` counts the separate non-compliant episodes and how
    many times the pair fell back out of compliance. `recurring_non_compliant_pairs`
    counts pairs with more than one episode.
  - Every bounded list has a truncation flag; a limit of 0 skips that list and
    leaves its flag false. Existing fields are unchanged. Still Reader-only. Also
    mapped to `KSI-SVC-EIS`.
  - `runtime.timeout` is 3600 seconds: the added queries run serially, and a
    production run took about 8 minutes, near the runner's 600-second default.
- **`azure_network_security_groups` 0.3.0: east-west segmentation.** Each workload
  subnet now says which other subnets in its VNet can reach it on every port
  (`east_west_segmentation`: `segmented`, `partial`, `unsegmented`, `undetermined`
  or `no_peer_subnets`, with the subnets named on each side). Both subnets' NSGs
  are walked in priority order, default rules included, so a VNet relying on the
  platform's AllowVnetInBound reads `unsegmented`. An allow scoped to an
  application security group, or an NSG in another subscription, gives
  `undetermined` rather than a guess. A rule's port ranges are merged, so a deny
  split across `0-1023` and `1024-65535` covers every port. Platform subnets are left out. Subnets gain
  `address_prefixes` and `platform_subnet`, and rules gain their application
  security group ids. NIC-level NSGs, traffic within a subnet and peered VNets are
  not considered.
- **The TUI keeps evidence and scan reports apart.** The catalog and the
  add-fetcher picker group by kind first (**Evidence**, **Scan reports**) and
  platform second, so a platform that ships both, like Wiz, no longer lists
  them in one folder. Highlighting a section heading explains what that kind
  is and how it is sent. A fetcher's contract states its kind and where its
  output goes: the evidence set, or for a scan report the type of assessment it
  needs, its format, and how it is sent. The manifest table replaces the `mode`
  column (the `targets` column already shows `—` for a fetcher that runs once)
  with `kind`, and adds a last `sends to` column: the evidence set, or the
  assessment and close policy, or `no assessment — press A`. The manifest's
  detail pane shows the same. The TUI now says "scan report" wherever it said
  "issue report"; `kind: issue_report` in `fetcher.yaml` is unchanged. The
  catalog descriptor (`paramify catalog --json`) gains an `evidence_set` block
  and `issue_report.format`.
- **TUI fixes found while recording that walkthrough.** On a manifest with no
  evidence and no scripts, nothing on the Paramify tab held focus, so its keys
  did nothing. Enter in a picker's filter box now takes the highlighted option.
  The confirm dialog wraps long messages instead of cutting them off, which had
  hidden the auto-close warning. The jobs list shows each job's assessment by
  name and its error. A queued or running job is marked as waiting, not failed.
- **`paramify upload` and `paramify issues upload` pick the newest run of
  their own kind** when no run is named, not simply the newest run: evidence
  and pipeline manifests usually share an output directory, and each command
  used to pick up the other's run (`issues upload` then failed with "this run
  collected no issue reports" while the scan run sat beside it). Both take
  `-f MANIFEST` to use only that manifest's runs, reading its output directory
  when `--output-dir` is not given. The standalone uploaders and each panel of
  the TUI's Paramify tab choose the same way; the TUI scopes to the active
  manifest's runs once it has any.
- **AWS fetchers finish in large accounts** (67 fetchers, minor version
  bumps). Many made several AWS CLI calls, and started several `jq` processes,
  per resource, so an account with thousands of snapshots, roles or security
  groups ran past the runner's 600-second timeout. They now read each resource
  type with one paginated or batch call where AWS offers one, and build their
  records in a single `jq` pass. Measured against an account with 2,925 EBS
  snapshots, 912 IAM roles, 1,003 customer-managed policies and 1,009 security
  groups: `ebs_snapshot_status`, `iam_roles`, `iam_policies` and
  `security_groups` each timed out before and now finish in 2–26 seconds with
  2–4 calls, and every fetcher that finished before and after produced
  byte-identical evidence. Fetchers with no bulk form of their per-item call
  (S3 bucket settings, SQS queue attributes, KMS key details) still make one
  call per item, but no longer start a process or rewrite the output per item.
  The evidence-set instructions in each `fetcher.yaml` now list the commands
  the fetcher actually runs.

- **`azure_network_security_groups` shows outbound posture and NIC coverage**
  (0.1.0 → 0.2.0). Only an NSG's custom rules were read, so the platform's
  default AllowInternetOutBound — which permits all Internet egress unless a
  custom rule overrides it — never appeared, and every NSG looked like it said
  nothing about outbound traffic. Each NSG now also carries its
  `default_security_rules`, and the summary adds outbound counts, including
  `unrestricted_internet_outbound_groups` (rules evaluated in priority order).
  Network interfaces are now listed too, with the NSG on the NIC or inherited
  from its subnet; `nics_without_any_nsg` counts the ones with neither, which
  subnet coverage alone could not show. Rules gain `priority` and destination
  address fields. Existing fields and summary keys are unchanged.

- **`azure_app_service_configuration` shows access restrictions and diagnostic
  settings** (0.1.0 → 0.2.0). The access-restriction rules for the main site and
  the SCM (deployment) site were already returned by the per-app configuration
  call but dropped from the evidence, so nothing showed whether an app accepts
  traffic from anywhere. Each app's `configuration` now carries both rule lists,
  their default actions, `scm_ip_security_restrictions_use_main`, and an
  evaluated `main_site_allows_all_traffic` / `scm_site_allows_all_traffic`; the
  summary counts the apps where either site lets every caller through. Each app
  also gains `monitor_diagnostic_settings` (one `diagnostic_settings.list` per
  app, still Reader-only), counted as `apps_with_diagnostic_settings` and
  `apps_with_enabled_logs`. Existing fields and summary keys are unchanged.

- **`azure_rbac_role_assignments` 0.2.0 collects resource-group and resource-level
  grants.** The fetcher listed with `atScope()`, which returns only assignments at
  the subscription scope and above, so a role granted on one resource group or one
  resource — a Contributor on a single Key Vault, a data role on a storage account —
  never reached the evidence. A second, unfiltered listing now fills
  `results.role_assignments_below_subscription` (the unfiltered result minus the
  `atScope()` set, same record shape), with new `below_subscription_*` and
  `all_scopes_*` summary keys, including `all_scopes_assignments_by_scope_level`.
  Every existing key is still computed over the subscription-and-above set and
  means what it did. Also mapped to `KSI-CNA-DFP`, `KSI-IAM-JIT` and
  `KSI-MLA-ALA`.
- **`azure_policy_assignments` 0.2.0 resolves each assignment's policy effect.**
  `enforced` only ever meant enforcementMode Default, so an enforced assignment of
  an audit-only initiative read the same as one that denies. Each assignment now
  carries `policy_effects` — the effect of its definition, or of every member of
  its initiative, with `[parameters('effect')]`-style effects followed through the
  assignment's parameter value, then the initiative's default, then the
  definition's default, and the source of each recorded — plus `effect_class`
  (`enforcing` / `audit_only` / `disabled` / `unresolved`) and `actually_enforces`
  (an enforcing effect — deny, denyAction, modify, deployIfNotExists, append — under
  enforcementMode Default). New summary keys: `actually_enforcing_assignments`,
  `audit_effect_only_assignments`, `assignments_by_effect_class`,
  `member_policy_effect_counts` and others; the existing `audit_only_assignments`
  still means DoNotEnforce. Also mapped to `KSI-CNA-IBP` and `KSI-MLA-EVC`.
- **`azure_key_vault_configuration` 0.2.0 records each vault's audit logging.**
  A vault's data-plane operations — who read or changed which key, secret or
  certificate — are logged only if a diagnostic setting exports the `AuditEvent`
  category, and the evidence did not say whether one did. Each vault now carries
  its diagnostic settings, `audit_logging_enabled` (true when a setting with a
  destination exports `AuditEvent` directly or through the `audit` / `allLogs`
  group), and the destinations the audit events reach. The summary adds
  `vaults_with_audit_logging`, `vaults_without_audit_logging`,
  `vaults_audit_logging_unknown` (the read failed — neither logged nor unlogged)
  and `audit_logging_percentage`. Existing fields are unchanged. The fetcher now
  also maps to `KSI-MLA-LET`, and to `KSI-CNA-MAT`, `KSI-CNA-RNT` and
  `KSI-SVC-SIN`, which its network and SKU fields already evidenced.
- **`azure_activity_log_alerts` 0.2.0 says whether an alert reaches a person.**
  A rule with an action group counted as monitoring even when the group was
  disabled, had no enabled receiver, or an alert processing rule removed its
  notifications. Each rule now carries `resolved_action_groups` (enabled state
  and enabled receivers; webhook host only, phone numbers masked),
  `routes_to_enabled_receiver`, `routes_to_person`, `suppressed` and
  `reaches_human`, decided as in `azure_alert_rules` (true, false, or null when
  unknown), from raw ARM reads of action groups and processing rules. A second
  map, `change_operation_coverage`, covers App Service create / update,
  configuration, deployment and slot swap, at site and slot level, counting
  only alerts that reach a person (null where only one that might covers it);
  `monitored_operation_coverage_reaching_human` does the same for the existing
  map. `action_groups` and `monitored_operation_coverage` are
  unchanged.
- **`azure_resource_inventory` 0.2.0 shows each resource's Defender and Policy
  coverage.** Two more Resource Graph queries read Defender for Cloud assessments
  (`SecurityResources`) and Azure Policy states (`PolicyResources`). They are joined
  to the inventory by resource id in the fetcher, because Resource Graph allows one
  cross-table join per query and pages `summarize` only to its first page. Each
  resource gains `defender_assessments`, `defender_unhealthy`,
  `defender_unhealthy_high_severity` (High or Critical), `policy_evaluations` and
  `policy_non_compliant`; a result on a child resource, such as a subnet, counts for
  the inventoried parent. Only Healthy and Unhealthy assessments count:
  NotApplicable ones did not happen (off by policy, for instance) and are counted
  apart, in `defender_not_applicable` and `defender_not_applicable_total`; an
  assessment with a missing or unexpected status counts in neither, but in
  `defender_unknown_status_total`. The
  summary lists `resources_without_defender_assessment`
  and `resources_without_policy_evaluation`. A resource counts there only when the
  service covers another resource of its type in the subscription. Types it covers
  on no resource are listed apart, with counts, in `types_without_defender_assessment`
  and `types_without_policy_evaluation`, so a type Defender has no recommendations
  for is not a gap. `all_assessable_resources_assessed_by_defender` and
  `all_evaluable_resources_evaluated_by_policy` are false when the service covers
  nothing at all, and on an empty inventory, which is what Resource Graph returns
  to a caller without Reader. `defender_coverage_collected` and
  `policy_coverage_collected` say whether each coverage query was read to the end. Also new: coverage percentages, unhealthy High/Critical and
  non-compliant counts on inventoried resources, and
  `resources_covered_by_neither_by_type` (uncovered resources of every type, gaps
  and never-covered types alike). Assessments and policy states about anything not
  inventoried (the subscription, resource groups, deleted resources) are counted
  apart, with `defender_unhealthy_outside_inventory`,
  `defender_unhealthy_high_severity_outside_inventory`,
  `defender_unhealthy_without_severity_outside_inventory` and
  `policy_non_compliant_outside_inventory`, so the inventoried counts plus these add
  up to the totals; many High recommendations (owner MFA, Defender plans) are about
  the subscription itself. Assessments of AWS, GCP or on-premises machines (a
  `resourceDetails` source other than Azure) always count outside, by source.
  `results.coverage_queries` gives each query's page count, reported total and
  `outside_inventory_by_target`, the same counts for those results by the type of
  what they target (never its name). Every
  query is paged to the end; a coverage query that fails or comes back truncated
  is a collection failure, and that service's counts stay null rather than reading
  as uncovered. Also mapped to `KSI-MLA-EVC`, `KSI-CNA-EIS` and `KSI-SVC-EIS`.
  Existing fields and summary keys are unchanged.
- **`azure_defender_plans` 0.2.0 records each plan's sub-plan, enablement time
  and inheritance.** Each plan now carries `sub_plan` (Servers `P1` / `P2`,
  `DefenderForStorageV2`, `PerKeyVault`, …), `enablement_time` (the last time it
  was set to Standard; `null` when Azure does not report it, which can be the case
  for every plan, so `enabled_plan_enablement_times` can be all `null` and is not a
  reliable signal for a validator), `resources_coverage_status`, `enforce`,
  `deprecated` and `replaced_by`, and `inherited` / `inherited_from` with
  `inherited_from_scope` (`management_group`, `subscription`, `resource_group` or
  `resource`), all from the same `pricings.list` call. Azure documents inheritance as reported for
  resource-level pricing only, so at subscription scope it reads `null` and
  `plans_reporting_inheritance` says whether any plan reported it. New summary
  keys: `enabled_plans`, `enabled_plan_sub_plans`, `enabled_plan_enablement_times`,
  `enabled_plans_not_fully_covered` (an enabled plan with no coverage status is
  listed as `unknown`, so it never reads as covered), `plans_not_enabled`
  (deprecated plans left out), `deprecated_plans`, `deprecated_plans_enabled`,
  `enforced_plans`, `inherited_plans` and `plans_inherited_from_management_group`.
  The summary does
  not judge which plans a system needs. Existing fields and summary keys are
  unchanged.
- **`azure_diagnostic_settings` also maps to `KSI-MLA-OSM`**, which its
  subscription activity-log export already evidenced.
- **`KSI-SVC-PRR` counts as config-evidenceable.** Its residual elements are a
  state of the environment a fetcher can show, so `framework/reference/ksis.yaml`
  marks it evidenceable and `docs/ksi_mapping.md` lists it as covered by
  `azure_residual_resources`: 35 of 37 evidenceable indicators.
- **The TUI saves manifest edits as they are made.** Adding a fetcher, editing an
  entry, adding / editing / removing a target, picking an assessment, removing an
  entry, and changing the output dir all write the file immediately. Edits used
  to live in memory until `s`, with nothing on screen to say the file and the
  view had diverged — so quitting, or not knowing the key, discarded the work.
  `s` still saves on demand, which is also how a write that failed is retried: a
  save that cannot happen reports why and keeps the edit rather than losing it
  along with the file write.

- **Validator authoring: guards are written positively, and collection health is
  its own validator.** `validationRules[].disposition` is accepted and then
  discarded by the REST API, so a rule authored in the negative `ERROR` form
  degrades into a contradictory pass-requirement and the validator can never
  pass — measured returning FAIL on every input, including compliant evidence.
  Collection health now lives once in `validators/common/collection_succeeded.yaml`
  (listing every evidence set that wants it) with plain PASS rules; compliance
  validators no longer carry an `exit_code` anchor, so their capture groups start
  at 1. Migration when the API honours `disposition` is an inversion of two rules
  in that single file.
- **Every validator opens with a presence rule, and count-based validators get an
  `integrity` partner.** A `MATCH_GROUP` comparison over a regex that did not
  match evaluates true, and a count-of-violations rule reads a renamed upstream
  key as zero violations — both silent false passes. `role` gains a third value,
  `integrity`, for the validator that proves the counted field was present.
  `validators/aws/alb_encryption_in_transit.yaml` is reshaped accordingly; in its
  previous form it returned PASS on drifted evidence where 1 of 4 load balancers
  was encrypted.
- **The `suggest-validator` skill writes validators.** It now authors them into
  `validators/` rather than only proposing a regex, and verifies them against compliant,
  non-compliant, and **unreadable** evidence.

### Deprecated

- The inline `validators` block on `fetcher.yaml`. Nothing in the framework reads
  it and only `gitlab/significant_change_notifications` still carries one; it stays
  in the schema, marked deprecated, so that fetcher's data remains shape-checked
  until it migrates to the registry. New validators belong in `validators/`.

### Removed

- **The docs the illustrated guides replaced.** `docs/design.md`,
  `authoring_a_fetcher.md`, `config_injection_design.md`, `envelope_design.md`,
  `fetcher_contract.md`, `inventory_fetchers.md`, `issue_report_fetchers.md`,
  `pipelines.md`, `platform_onboarding.md`, `private_mirror_workflow.md`,
  `releasing.md`, `run_manifest_reference.md`, `uploader_design.md`,
  `validators_design.md` and `versioning.md` are gone. Links now point at the
  guides (`design.md`'s at `architecture_guide.md`); the onboarding source lists
  keep pinned copies.

### Fixed

- **Azure management calls go to the credential's cloud.** Every
  management-plane Azure fetcher sent its requests to commercial Azure, so a US
  Government, Germany or China subscription failed with `SubscriptionNotFound`.
  The management endpoint now follows `AZURE_AUTHORITY_HOST`, as the Entra
  fetchers already did.
- **An optional secret that cannot be resolved falls back to ambient identity.**
  The TUI wires optional secrets to default environment variables. When such a
  variable was unset, the entry failed before it ran (exit 255), even with a
  task role or workload identity present.
- **Four run-path failures that exited 0.** An unquoted YAML date in a target
  stopped the run. The timeout now stops the whole process group, so a hung
  `aws` or `curl` call cannot outlast it. Quitting the TUI during a run no
  longer marks the running fetcher failed. `guard_duty`, `guard_duty_findings`
  and `global_accelerator_ha` now record a service that is not enabled instead
  of failing.
- **`checkov_bicep` passes its list settings to checkov intact** (0.2.0 →
  0.2.1). `checks`, `skip_checks`, `skip_paths` and `skip_resources` take
  entries separated by commas or newlines, each trimmed. `checks` and
  `skip_checks` also take spaces and tabs, since check ids never contain them,
  and `_shared/skip-checks.default.txt` is read the same way, with `#`
  starting a comment anywhere on a line. Configured values reach checkov as
  `--flag=value`. Before:
  - a `skip_paths` entry with a space (`My Templates/legacy`) became two skip
    paths, and each piece could skip folders it was not meant to;
  - a `skip_paths` entry with `*` or `?` was expanded against the files in the
    fetcher's working directory, so `*.json` could reach checkov as
    `--skip-path report.json`;
  - `checks` failed the run if it had a space after a comma
    (`CKV_AZURE_3, CKV_AZURE_44`), ids separated only by spaces, or one id
    per line;
  - `skip_checks` failed the run if its ids were separated only by spaces,
    and read only its first line, so checks listed below it still ran;
  - a line of `_shared/skip-checks.default.txt` holding several ids or a
    trailing `#` comment failed the run;
  - `skip_resources` patterns on separate lines became one pattern that
    matched nothing;
  - a `skip_paths` or `repo_id` value starting with `-` was read as an option,
    and the run failed.

  `skip_paths` entries are Python regular expressions, which is how checkov
  reads them: it searches each file's path for every entry, so `.`, `*`, `?`,
  `+`, `(`, `)`, `[` and `]` need a backslash to match literally. They are
  not globs. An entry that is not a valid regular expression, such as
  `*.json`, now fails the run with `bad_config` naming it, before anything
  is fetched; checkov's Bicep scan crashed on one. The check needs `python3`
  on PATH, which the checkov category now declares.

  `metadata.skip_paths` now holds the entries checkov was given as
  `--skip-path` values. It used to disagree in three cases:
  - a path with a space was one entry, while checkov got two;
  - a `*` pattern was listed as written, while checkov got the files it
    matched;
  - entries on separate lines with no comma between them were one entry,
    while checkov got one per line.

  New `metadata.checks` lists the `checks` allowlist, so a restricted scan no
  longer reads as a full one. It is empty when every check ran.
- **`azure_policy_assignments` recognises the `AuditAction` effect** (0.2.0 →
  0.3.0). An assignment whose effect resolved to `AuditAction`, the audit
  counterpart of `DenyAction`, was reported as `unresolved` with no reason and
  raised `unresolved_effect_assignments`. It now resolves to `auditAction`, an
  audit-only effect. `mutate` and `addToNetworkGroup` (both in Microsoft's
  effects reference) and `enforceSetting` (used by built-in definitions) now
  resolve as enforcing effects. Every assignment's `policy_effects.effect_counts`
  and the summary's `member_policy_effect_counts` therefore gain four keys,
  zero unless used: `auditAction`, `mutate`, `addToNetworkGroup` and
  `enforceSetting`. Any other unrecognised value is still unresolved, but its
  `reason` now names the value (`unknown effect value 'X'`). Two new summary
  keys count unresolved member policies: `unresolved_member_policies`, and
  `unresolved_member_policies_not_enforced` for those in any assignment whose
  enforcementMode is not Default. Members of an initiative whose definition
  can't be read aren't counted; that assignment shows only in
  `unresolved_effect_assignments`. The per-assignment fields are unchanged: a
  partly resolved DoNotEnforce initiative is still classed by its resolved
  members, so its `effect_class` can read `audit_only` and
  `enforcing_effects_not_enforced` false. The new summary keys are where that
  gap shows.
- **`azure_entra_authentication_policy` counts X.509 as phishing-resistant only
  when it is multi-factor** (0.1.0 → 0.2.0). An enabled X.509 certificate method
  was always listed in `phishing_resistant_methods_enabled`, even with its default
  authentication mode set to `x509CertificateSingleFactor`, which does not satisfy
  MFA by itself. It now counts only when the default mode is
  `x509CertificateMultiFactor`; a new summary field,
  `x509_certificate_multi_factor`, reports the mode (`null` when it is not
  reported).
- **`azure_entra_mfa_status` finds every admin** (0.1.0 → 0.2.0). Admin status
  came only from the registration report's `isAdmin` flag, which exists only on
  users with a registration row, so an admin who had registered nothing was
  counted as a non-admin and `admin_mfa_coverage_percentage` was overstated.
  Admins are now the holders of privileged directory roles (the same list
  `azure_entra_privileged_roles` uses), directly or through a role-assignable
  group, plus anyone the report flags. Each user carries
  `privileged_directory_roles` and `is_admin_in_registration_report`; the summary
  adds `admin_users_without_mfa`, `admin_users_without_registration_details` and
  `admin_role_membership_readable`. The fetcher now reads `GET /directoryRoles`,
  the members of each privileged role and the transitive members of any group
  holding one: covered by `Directory.Read.All`, which the Entra fetchers already
  document (or `RoleManagement.Read.Directory` + `GroupMember.Read.All`). If that
  read is denied the run fails and the admin figures read `null`.
- **Checkov evidence no longer overstates pass rates** (`checkov_terraform` and
  `checkov_kubernetes` 0.1.0 → 0.2.0). `skip_resources` deleted failed checks on
  matching resources, so they left `total_checks` and raised
  `aggregate_percentage`; they are now moved to `skipped_checks` (marked
  `SKIPPED`, with the matching pattern in `suppress_comment`) and counted in
  `summary.skipped_by_resource_filter`. An empty pattern from a trailing comma
  no longer matches every resource. The 17 checks in
  `skip-checks-k8s.default.txt`, among them `CKV_K8S_20` and `CKV_K8S_31`, were
  always skipped and left no trace in the evidence. The effective skip list is
  now recorded in `metadata.skip_checks`, and the new `use_default_skip_checks`
  knob (default `true`, so results are unchanged) set to `false` lets
  `skip_checks` replace the defaults. When the requested branch could not be
  cloned, the scan fell back to the default branch but `metadata.branch` still
  named the requested one. `metadata.branch` now names the branch actually
  scanned, with `requested_branch` and `branch_fallback` beside it.
- **`gcp_cloud_sql_encryption_status` reads point-in-time recovery per engine**
  (0.1.0 → 0.1.1). The fetcher took the first non-null of
  `pointInTimeRecoveryEnabled` and `binaryLogEnabled`, so a MySQL instance with
  the binary log on (MySQL's PITR switch) and the generic toggle at `false`
  read as having no PITR. MySQL now reads `binaryLogEnabled` and PostgreSQL /
  SQL Server read `pointInTimeRecoveryEnabled`, the same rule
  `gcp_cloud_sql_backup_configuration` uses. Each record adds the two raw flags
  (`pitr_toggle_enabled`, `binary_log_enabled`) and the summary adds
  `point_in_time_recovery_instances`.
- **`gcp_compute_instance_configuration` counts OS Login 2FA only where OS
  Login is on** (0.1.0 → 0.1.1). `enable-oslogin-2fa` does nothing without
  `enable-oslogin`, but `os_login_2fa_enabled` (per instance and per project)
  and the `os_login_2fa_instances` / `project_os_login_2fa_enabled` summary
  fields reported the flag alone. They now report effective 2FA (OS Login on
  and the 2FA flag on, each resolved instance-first). The raw flag is kept as
  `os_login_2fa_configured`.
- **`gcp_gke_cluster_configuration` recognises Binary Authorization set by
  evaluation mode** (0.1.0 → 0.1.1). `binary_authorization_enabled` read only
  the deprecated `enabled` flag, so a cluster enforcing with
  `PROJECT_SINGLETON_POLICY_ENFORCE` read as off and was left out of
  `binary_authorization_clusters`. Any mode other than `DISABLED` now counts as
  enabled. The legacy flag decides only when no mode is set, since the API
  ignores it otherwise. It is kept as `binary_authorization_legacy_enabled`.
- **Every uploader reads "already exists" / "already connected" the same way.**
  The API refuses a repeat evidence-set create or a repeat CONNECT instead of
  ignoring it, and each uploader held its own test for that refusal: the scripts
  uploader treated a repeat CONNECT as success, the validator syncer failed on
  it, and the evidence-set fallbacks recognised the refusal only as an HTTP 400.
  API spec 0.9.2 permits the same refusal as a 409 Conflict on every operation,
  which the 400-only tests would have missed. One shared rule
  (`framework/paramify_responses.py`) now accepts 400 or 409 when the message
  names the duplicate, and nothing else, so re-running any stage stays
  idempotent on either code. The validator syncer also resolves its token like
  the other uploaders (`PARAMIFY_UPLOAD_API_TOKEN`, falling back to
  `PARAMIFY_API_TOKEN`) and reports a failed evidence-set lookup as its own
  error rather than a bare HTTP exception.
- **`aws_security_groups` shows all-traffic and IPv6 rules** (0.2.0 → 0.3.0).
  A rule with no port range — protocol `-1`, "All traffic" — was dropped from
  the evidence, so an inbound all-traffic rule from `0.0.0.0/0` and every
  default allow-all egress rule were invisible. Such rules are now kept, with
  `FromPort` and `ToPort` set to `null`. IPv6 ranges were never read, so a rule
  open only to `::/0` looked closed; each rule now carries `IPv6CIDRs` (IPv6
  ranges joined with `", "`) after `CIDRs`. Existing keys and their order are
  unchanged.

- **`aws_iam_mfa_status` reports FIDO security keys as `fido`** (0.1.0 →
  0.2.0). Every device whose serial is an ARN was typed `virtual`, so a FIDO/U2F
  security key (`arn:aws:iam::<account>:u2f/...`), the phishing-resistant
  factor, read as an authenticator app. `Type` is now `fido` for a `:u2f/`
  serial, `virtual` for a `:mfa/` serial, `hardware` for a bare serial (a
  hardware TOTP token) and `unknown` for any other shape.

- **`aws_iam_policies` lists permissions-boundary use apart from attachments**
  (0.2.0 → 0.3.0). `AttachedUsers` and `AttachedRoles` also named the users and
  roles that use the policy only as their permissions boundary, which grants
  nothing. They now hold attachments only, and two new keys after
  `AttachedRoles`, `BoundaryUsers` and `BoundaryRoles`, name the users and roles
  that use it as their boundary. Existing keys and their order are unchanged.

- **`aws_security_groups` shows rules that reference security groups and
  prefix lists** (0.3.0 → 0.4.0). Only IP ranges were read, so a rule whose
  source (outbound: destination) is another security group or a managed prefix
  list came out with empty CIDRs and no source, as if it allowed nothing. Each
  rule now ends with `SecurityGroupIds` and `PrefixListIds`, joined with `", "`
  like `CIDRs`; a group owned by another account is written
  `<account-id>/<group-id>`. Each group record also gains `GroupName` and
  `VpcId` after `Rules`. Keys are only appended.

- **`aws_network_firewall_rules` counts Suricata and domain-list rules**
  (0.1.0 → 0.2.0). `StatefulRuleCount` read only `StatefulRules`, so a stateful
  rule group written as a Suricata rules string or a domain list reported 0.
  A rules string now counts its lines that are not blank or `#` comments
  (backslash-continued lines count once); a domain list counts its domains
  (`Targets`), not the rules AWS generates per target type. A new
  `StatefulRuleSource` key names which of the three was counted.

- **`aws_auto_scaling_high_availability` lists each group's instances.** A
  query error left `Instances` empty for every Auto Scaling group.

- **`aws_organizations_scp` keeps the organization record when one SCP cannot
  be read.** A single unparseable policy used to drop the whole organization
  from the evidence.

- **AWS failure reports name the fetcher** instead of `aws__shared`, and an
  expired `aws login` session is reported as expired credentials.

## [0.5.1-beta] - 2026-09-02

### Fixed

- **An AWS failure now says *why*, not just which call broke.** 0.5.0-beta got
  all 80 AWS fetchers reporting through `$FETCHER_STATUS_FILE`, but 250 of their
  CLI calls ran as `aws ... 2>/dev/null` and the matching log line recorded only
  a label. Of 310 failure records, 8 carried the AWS error text and **302 carried
  none** — so expired credentials, a missing IAM permission and throttling all
  arrived looking identical, while being three unrelated fixes. All 80 also
  passed a hardcoded `partial_failure`, so `metadata.error_code` carried no
  information for the largest category in the repo.

  Both are fixed. `metadata.error` now carries the AWS error text behind the
  calls that failed, and `metadata.error_code` is derived from it:

  ```json
  {
    "error": "2 AWS API failure(s); first: aws sts get-caller-identity failed; aws ec2 describe-security-groups (list) failed (exit=254) -- aws: [ERROR]: An error occurred (InvalidClientTokenId) ... The security token included in the request is invalid. | aws: [ERROR]: An error occurred (AuthFailure) ... AWS was not able to validate the provided access credentials",
    "code": "auth_failed"
  }
  ```

  That `code` is what the not-enabled classification work and the
  deleted-mid-scan decision were both waiting on.

  **No call site was rewritten.** `aws` in
  [`fetchers/aws/_shared/aws.sh`](fetchers/aws/_shared/aws.sh) is now a shell
  function shadowing the CLI, so all 250 calls keep their exact text — including
  `2>/dev/null` — and still have their stderr captured. stdout, stderr and the
  exit code reach the caller unchanged, so the `2>"$_ERR"` + `grep` pattern the
  not-enabled check depends on still works, synchronously. The one constraint
  this adds: a fetcher must reach the CLI as plain `aws`, never `command aws` or
  an absolute path, or its calls go unclassified. A test enforces that.

  Classification is regex over botocore's wording, which is the only signal a
  CLI-based fetcher has — the SDK-based categories read a typed exception
  instead. A future AWS rewording can therefore downgrade a code to
  `partial_failure`; that is the safe direction, and
  `tests/test_aws_failure_classification.py` pins the current wordings verbatim.

- **A not-enabled service still exits 0.** The wrapper captures the
  `SubscriptionRequiredException` stderr like any other, so this was the
  regression risk worth naming: had it been recorded as a failure, every account
  without Macie, Inspector, or Shield would have started reporting a spurious
  `partial_failure`. `aws_service_unavailable` is still checked first and
  short-circuits, verified end-to-end and pinned by a test.

- **Failure reasons read correctly again.** The separator was built with
  `tr '\n' '; '`, and `tr` maps one character to one character — so it emitted
  `;` with no space and left a trailing one before the `(+N more)` suffix.

### Changed

- **Two Azure SDK pins widened**, and CI can now tell whether that is safe.
  `azure-mgmt-network` moves from `<32` to `<33` and
  `azure-mgmt-recoveryservicesbackup` from `<11` to `<12`, in both
  `pyproject.toml` and `requirements.txt`. Anyone installing `.[azure]` gets the
  new majors.

  The reason this is worth an entry: **CI installed `.[dev]` and `.[dev,tui]` but
  never `.[azure]`, so no test in the suite had ever imported an Azure SDK.**
  Every `azure-mgmt` major that has broken this category broke it silently —
  wrong or empty evidence rather than an exception — which meant a dependency PR
  widening an Azure pin went green on evidence that proved nothing about Azure.
  One did
  exactly that: it relaxed the load-bearing `azure-mgmt-monitor<7` and passed all
  twelve checks, while 7.0.0 removes the `diagnostic_settings` operation group
  that three fetchers read.

  A new `azure-sdk (surface)` job is now the only one that installs the Azure
  extra, and it pins the surface in the shapes a major bump actually takes it
  away: relocated client imports, vanished operation groups, vanished methods,
  and the model-field renames that produce wrong rather than empty evidence — 56
  checks across all 27 Azure fetchers. It asserts the extra really resolved
  before running, because the module opens with `pytest.importorskip` and a
  failed install would otherwise skip and report green. `azure-mgmt-monitor`
  majors are held back until the operation group returns; a test fails when it
  does, so the pin and the hold get lifted together instead of going stale.

- **The container base image moves to Python 3.14** (`deploy/Dockerfile`:
  `python:3.12-slim` → `python:3.14-slim`), and **CI now tests on 3.14** as well
  as 3.10–3.13. The interpreter the Dockerfile and the dev environments actually
  run was previously the one nothing gated.

- **Corrected the 0.5.0-beta entry below.** It said `metadata.error` "now carries
  the actual cause", and illustrated it with a report rich in AWS error text.
  That example came from one of the 8 call sites that captured stderr, out of
  310 — it was not representative, and for AWS the accurate claim at 0.5.0-beta
  was that the report *names the call that failed*. The entry now says so, and
  this release is what makes the original claim true.

## [0.5.0-beta] - 2026-09-02

### Added

- **CrowdStrike Falcon fetcher set** — seven fetchers and a fourteenth
  category, contributed by [@StewartClaw](https://github.com/StewartClaw):
  managed host inventory, Spotlight vulnerabilities, detections, prevention
  policies, Zero Trust Assessment, FileVantage file integrity, and host firewall
  policies and rules. All seven share one OAuth2 client
  ([`_shared/falcon_client.py`](fetchers/crowdstrike/_shared/falcon_client.py))
  that handles token refresh, cursor and offset pagination, and the
  `Retry-After` contract on 429s. **Commercial and GovCloud both supported** —
  `cloud_region` selects a commercial region or `us-gov-1` / `us-gov-2`, and the
  client follows the region-discovery redirect Falcon's auth endpoint issues
  when the host is wrong.

  Built without a Falcon tenant, so correctness is pinned to CrowdStrike's
  published API models rather than to hand-written fixtures:
  `tools/crowdstrike_schema.py` derives the request/response shapes,
  `tools/crowdstrike_schema_check.py` fails
  when a fetcher reads a field the published model does not define,
  `tools/crowdstrike_usage_check.py` fails when a declared API scope isn't
  exercised (and the reverse), and `examples/crowdstrike_mock_run.yaml` runs the
  whole set against a schema-derived local double — no tenant, no credentials, no
  network egress. That covers the documented contract, not a live tenant's
  responses; **prevention policies and Zero Trust Assessment are the two worth
  re-checking against a real tenant**, as no public response samples exist for
  either.

- **[`docs/ksi_mapping.md`](docs/ksi_mapping.md)** — the full fetcher ↔ KSI
  mapping, readable in both directions, with FedRAMP's verbatim statements and
  NIST control crosswalk, and the open gaps called out as fetcher backlog.
  Generated by `tools/gen_ksi_mapping.py`; the generator is idempotent, so CI can
  fail on a diff to keep it honest.

- **Issue-report fetchers (`kind: issue_report`).** A second collection kind for
  the file a scanner already produces — a Nessus export, a Wiz findings CSV —
  rather than a JSON payload asserting a configuration state. The runner writes
  those files unmodified to `<run>/issue-reports/` (no envelope: Paramify's
  intake parser reads the vendor's own structure), records identity in a sidecar
  index, and a new uploader (`paramify issues upload`) posts each file to
  `POST /assessment/{assessmentId}/intake`. The assessment is chosen by name
  (`paramify assessments list` / `select`), the same way `paramify programs
  target` picks a program UUID without anyone typing one. Start from
  [`fetchers/_template_issue_report/`](fetchers/_template_issue_report/) and
  [`docs/issue_report_fetchers.md`](https://github.com/paramify/paramify-fetchers/blob/v0.5.0-beta/docs/issue_report_fetchers.md). Written
  against Paramify REST API v0 spec 0.6.0
  ([API documentation](https://app.paramify.com/api/documentation/)).

### Changed

- **A failed fetcher now tells you *why*, in every category.** Paramify used to
  show whoever was triaging `Encountered 3 API failures during collection` — a
  count, with no hint of which call broke. Two causes, one root: **103 fetchers
  across seven categories** (`aws` 80, `okta` 8, `knowbe4` 4, `k8s` 3,
  `paramify` 3, `rippling` 3, `checkov` 2) never wrote `$FETCHER_STATUS_FILE`,
  so the runner fell back to the tail of stderr and `metadata.error` carried
  whatever the fetcher happened to log last; and the detail was being collected
  and then thrown away — every AWS fetcher recorded its causes into a temp
  failure log whose only reader, across all 80, was `wc -l`, and the exit trap
  deleted it.

  `metadata.error` now names the call that failed — for AWS that is the call
  label, not yet the AWS error text behind it (corrected in 0.5.1-beta above) —
  and `metadata.error_code` is one of seven closed values (`auth_failed`,
  `not_authorized`, `target_unreachable`, `rate_limited`, `bad_config`,
  `partial_failure`, `internal_error`). Forcing a
  credential failure on `aws_guard_duty_findings` reported
  `Encountered 2 API failures during collection` before. It now reports:

  ```json
  {
    "error": "2 AWS API failure(s); first: aws sts get-caller-identity failed;aws guardduty list-detectors failed (exit=254): aws: [ERROR]: An error occurred (UnrecognizedClientException) when calling the ListDetectors operation: The security token included in the request is invalid.",
    "code": "partial_failure"
  }
  ```

  **228 non-zero exit paths across the tree, 0 unreported.** Note that the AWS
  family reports `partial_failure` uniformly — it counts and quotes the calls
  that broke rather than classifying *why*. Distinguishing `auth_failed` from
  `rate_limited` from `not_authorized` there needs per-call classification and is
  follow-up work; the reason text is what carries that information today.

  **For fetcher authors this is a contract change.** Reporting a failure is no
  longer something you hand-roll: there is now exactly one helper per runtime —
  [`fetchers/_lib/status.sh`](fetchers/_lib/status.sh) and
  [`fetchers/_lib/fetcher_status.py`](fetchers/_lib/fetcher_status.py), both
  named `report_failure` — and
  [`docs/fetcher_contract.md`](https://github.com/paramify/paramify-fetchers/blob/v0.5.0-beta/docs/fetcher_contract.md) mandates it. It logs
  *and* reports, so it is the whole failure path; logging inside the helper is
  what guarantees the reason is the last line on stderr, which is what the
  fallback reads. The same nine-line status write previously existed as **27
  copies under two names** (`report_failure` and `write_status`) — 22 in
  individual fetchers, three in category-shared modules, and one in each
  scaffolding template — because the porting playbook printed those nine lines
  and told authors to paste them. The playbook and both templates now import the
  helper instead. A category-shared module may
  re-export it and must not reimplement it, which is how all 80 AWS fetchers
  were wired without a single per-file `source` line.

  **One known regression:** `crowdstrike` fetchers no longer set
  `metadata.error_code`. They passed their own strings (`collection_error`, a raw
  HTTP status) which the shared helper drops as outside the closed set. The error
  *text* is intact, and mapping those onto the seven real codes is a judgement
  call left to its own change.

- **Every fetcher's `ksis` re-keyed to the FedRAMP Consolidated Rules for 2026.**
  FedRAMP replaced the numeric Phase One indicators (release 25.05C, 52 of them)
  with mnemonic ones (version 2026.07.14.01, 46 of them) — `KSI-CNA-01` is now
  `KSI-CNA-RNT`. Every id changed, so every mapping in the repo did too. Beyond
  the re-key: `TPR` was deleted and `SCR` (Supply Chain Risk) added, `INR` became
  Incident Response, `SVC-SIN` absorbed both in-transit and at-rest encryption,
  `IAM-APM` absorbed both phishing-resistant MFA and passwordless, immutable
  infrastructure moved from `CNA` to `CMT`, and vulnerability management left
  `MLA` entirely.

  **No action required for existing manifests or evidence sets.** Manifests
  select fetchers by name (`use: <fetcher>`) and never referenced KSIs; no
  fetcher was renamed. `evidence_set.reference_id` is unchanged on all 176
  fetchers, so the uploader's get-or-create resolves to the same evidence sets —
  no duplicates, no re-linking. `ksis` is not carried in the envelope and is
  never transmitted to Paramify; it is repo-side reporting metadata read by
  `paramify ksi`.

  What does change: `paramify ksi` output, and the KSI ids shown in fetcher
  descriptions. Evidence sets created from now on drop the `(KSI-XXX-NN)` suffix
  from their display name — the uploader never renames, so sets that already
  exist in a tenant keep the name they were created with.

  Mappings are now documented as **suggested / related** rather than assertions
  that a fetcher satisfies an indicator on its own. Four indicators are left
  uncovered on purpose (`SVC-VCM`, `MLA-ALA`, `RPL-TRC`, `SCR-MIT`): the evidence
  does not exist yet, and an honest gap beats a mapping that has to be defended.
  Coverage is 32/36 config-evidenceable indicators.

- **Dropped "20x" from our own KSI labels** in `paramify ksi`, the fetcher
  schema, and fetcher descriptions. The reference file now carries the exact
  release string, so it is the single source of truth for which release we
  measure against. FedRAMP 20x program deliverables (the VER reports) keep the
  name.

### Deprecated

- **`write_status` in `azure_common` and `gcp_common`** is now an alias for the
  shared `report_failure`. The 46 Azure and GCP call sites still using it keep
  working and are unchanged here; they log twice as a result (their own
  `logger.error` plus the helper's), which is cosmetic in the run log and does
  not affect what Paramify receives. Renaming those call sites and dropping the
  alias is one later pass, because the static conformance scan has to stop
  crediting the old name at the same moment the call sites change.

### Fixed

- **TUI**: arrow keys now work where the layout implies they should. `left` /
  `right` move along a button row — Textual's `Button` binds only `enter`, so
  every Yes/No and Save/Cancel dialog *read* as a left-right choice while
  answering to neither, leaving `tab` as the only way across. `up` / `down`
  typed into a filter box now walk the list it filters without taking focus out
  of the box, so you can keep narrowing while you move.

  Both are bound on the container rather than on the widgets, which is what
  keeps them safe: a key bubbles up from whatever has focus, so anything that
  already owns it keeps it. An `Input`'s `left` / `right` still moves its text
  cursor; a `Tree`'s and an `OptionList`'s `up` / `down` still move their own.
  Affects the confirm, form, and picker dialogs, the catalog filter, and the
  Manifest and Paramify action rows.

- **MySQL RDS instances were reported as not enforcing TLS even when they were.**
  `rds.force_ssl` is a PostgreSQL and SQL Server parameter; MySQL uses
  `require_secure_transport`. `aws_component_ssl_enforcement_status` and
  `aws_rds_tls_configuration` only read the former, so every MySQL instance came
  back as unenforced regardless of its actual configuration. Both now accept
  either parameter, matching `ON` / `1` / `true` case-insensitively. Contributed
  by [@jazzl0ver](https://github.com/jazzl0ver).

  **The evidence payload grows** (additively): `rds_tls_configuration` gains
  `require_secure_transport`, `require_secure_transport_source`, and a derived
  `ssl_enforced` per parameter group, plus two summary counters. `ssl_enforced`
  is the either-parameter roll-up and is the field to standardize on downstream;
  `force_ssl` is still emitted alongside it. **Any validator matching on the old
  shape is worth re-checking.** Not yet exercised against a live MySQL instance —
  the parameter names follow the AWS documentation.

- **`aws_fsx_encryption_status` over-counted its own failures.** It appended raw
  multi-line stderr to the failure log that the failure count is a `wc -l` of, so
  a run with 2 failures reported 3. The stderr is now flattened to one line per
  failure.

- **One unreadable KMS key no longer fails the whole collection.**
  `aws_kms_key_rotation` exited non-zero when it could not read a single key's
  rotation status — an AWS-managed key such as `alias/aws/acm`, or a customer key
  whose policy scopes out the collecting role. The per-key `AccessDenied` was
  already handled, but every failure landed in one bucket that was checked as
  "any failure at all", so one unreadable key out of forty failed a run whose
  evidence was otherwise complete.

  An unreadable key now stays in the payload carrying the reason AWS gave
  (`rotation_status: "unreadable"`, `collection_error: "AccessDeniedException on
  GetKeyRotationStatus"`), and the run succeeds. This follows the contract's own
  guidance that a reader of the evidence file should be able to see the
  collection was incomplete; the exit code stays the only failure signal.

  Two payload changes come with it. `rotation_enabled` is now `null` for a key
  that could not be read — it was `false`, which asserted "not rotated" about a
  key nobody had read and dragged `rotation_percentage` down with it. And that
  percentage is now taken over the keys actually read, with
  `readable_keys` / `unreadable_keys` added to the summary beside `total_keys`.
  A validator keying on the old shape should be checked. This is payload, not
  contract, so no bump ([`docs/versioning.md`](https://github.com/paramify/paramify-fetchers/blob/v0.5.0-beta/docs/versioning.md)).

  Collection still fails where the evidence would be empty or wrong: the caller
  identity, `kms list-keys`, or **every** key being unreadable — that last guard
  is new, so a broken identity cannot report "0 of 0 keys rotated" as a clean
  run. Reported by [@jazzl0ver](https://github.com/jazzl0ver) (#44, fixed in #46).

- **EBS encryption-by-default was reported as disabled on accounts where it is
  enabled.** `aws_block_storage_encryption_status` read the setting with
  `--output text`, which renders the API's boolean as `True`, and compared it to
  a lowercase `"true"` that could never match. Any control keyed on
  `encryption_enabled_by_default` read as unimplemented on a correctly
  configured account — a false negative in the evidence, not a display quirk.

  This was the only site with the problem: it is the one place in the repo that
  reads a boolean through `--query … --output text` and compares it to a
  lowercase literal. Fixed by [@jazzl0ver](https://github.com/jazzl0ver) (#47).

- **`docs/porting_playbook.md` no longer tells you to derive `reference_id` from
  a KSI id.** It offered `reference_id: <stable id, e.g. KSI-IAM-01>` as the
  example, which is precisely the advice that cannot survive a renumbering —
  and FedRAMP just renumbered everything. `reference_id` is the immutable key
  the uploader get-or-creates on; changing it orphans the evidence set in every
  tenant.

- **README's category table** listed GitLab as 3 fetchers; it has 4
  (`significant_change_notifications` was missing).

- **`paramify programs target` no longer misses the manifest it should edit.**
  Its `-f/--file` defaulted to the literal `manifest.yaml` resolved against the
  *current directory*, and `read_manifest()` reads a missing file as an empty
  manifest — so running it from a subdirectory, or passing a bare name whose file
  lives under `manifests/`, silently found nothing and reported "No manifest
  entry takes a program as a target", blaming the contents for a path that
  wasn't there. Worse, the write then created a second manifest at that wrong
  path. Now: omitting `-f` offers the discovered manifests as a numbered pick
  list (annotated with how many entries take a program, since names carry no
  convention to guess from) and uses a lone candidate outright, naming it; `-f`
  accepts a bare name or stem, resolved against `manifests/` and the repo root
  so it works from anywhere in the tree; and a `-f` that resolves to nothing is
  an error that writes no file. Under `--json` (or any non-tty) several
  candidates is an error listing them rather than a guess. Other `manifest`
  subcommands still default to `./manifest.yaml`.

## [0.4.0-beta] - 2026-08-18

### Breaking

- **KnowBe4 group- and campaign-scoped fetchers now require config.** The group
  and campaign names these three fetchers match on were hardcoded to one tenant
  (see *Fixed* below); they now come from `config_schema` and are **required**, so
  a manifest that ran them before will now fail `paramify validate` — and the run
  — until the values are wired:

  | Fetcher | New required config |
  |---|---|
  | `knowbe4_high_risk_training` | `high_risk_groups`, `role_specific_campaigns` |
  | `knowbe4_developer_specific_training` | `developer_groups`, `developer_campaigns` |
  | `knowbe4_security_awareness_training` | `security_awareness_campaigns` |

  Each takes a comma-separated list of names exactly as they read in your tenant,
  set with `paramify manifest set-config <fetcher> <key>=<value>` or through the
  matching `KNOWBE4_*` env var. `retraining_interval_days` was added at the same
  time but defaults to 365 and needs nothing. `paramify doctor <manifest>` names
  any that are still missing.
- **KnowBe4 evidence changed shape.** A metric the fetcher could not measure is
  now `null` rather than `0`, and `training_module_summary` for an empty tenant is
  `{}` rather than `null`; a new `results.config_resolution` block records what was
  requested, what matched, and what the tenant actually has. **Re-check any
  validator or query that asserts on those fields** — one written against
  `"completion_rate": 0` will no longer match, which is the point: `0` used to mean
  both "measured, and it is zero" and "could not measure", and only the first of
  those is a finding.

### Added

- **Azure — 27 fetchers (new category).** Identity and access (Entra ID MFA,
  privileged roles, conditional access), compute and AKS posture, storage and
  database encryption at rest, Key Vault, App Service, monitoring and backup.
  Python against the official `azure-mgmt-*` SDKs — no `az` CLI at runtime — and
  authentication is `DefaultAzureCredential`, so a managed identity, a service
  principal or a cached `az login` all work and none of them is a key file.
  Fanned out per subscription. Installs with `pip install -e '.[azure]'` (23
  packages), deliberately **not** folded into `[all]`: it is heavier than
  everything else here combined and only matters if you run Azure. Majors are
  pinned, because six breaking changes across `azure-mgmt` majors each produced
  wrong or empty evidence rather than an error. Credential setup, and the
  tenant-vs-subscription scoping that the Entra fetchers need, are documented in
  the six themed example manifests
  ([`examples/azure_identity_and_access.yaml`](examples/azure_identity_and_access.yaml)
  and siblings); the category has no `README.md` of its own yet.
- **GCP — 19 fetchers (new category).** Compute and GKE posture, IAM and service
  accounts, KMS, Cloud Storage and Cloud SQL encryption at rest, BigQuery, logging
  and monitoring, DNS. Python against the official `google-cloud-*` clients, no
  `gcloud` at runtime, authenticating through Application Default Credentials —
  again no key file. Fanned out per project; a target that omits `project` collects
  from the ADC default ("collect where deployed"). `pip install -e '.[gcp]'` (12
  packages), also out of `[all]`. Credential setup in
  [`fetchers/gcp/README.md`](fetchers/gcp/README.md).
- **Paramify — 3 FedRAMP 20x VER report fetchers (new category).** Accepted
  Vulnerability Info (VER-RPT-AVI), the Vulnerability Detail Report, and the
  historical VER-activity snapshot, generated from Paramify issue data and fanned
  out per program. Shared logic lives in `fetchers/paramify/_shared/ver_common.py`.
  Report-period and workspace-wide knobs (`cert_package_uri`, `api_base_url`,
  `http_timeout`) are category config under `platforms.paramify.config` rather than
  per-target secrets, so one value per workspace is set once.
- **Optional secrets — `required: false` on a declared secret.** The ambient
  identity case: aws, azure, gcp and k8s all authenticate through a credential
  chain whose preferred links (an instance role, EKS IRSA or Pod Identity, a
  managed identity, workload identity, SSO, a cached CLI login) hand over no
  secret at all, while the same chain also accepts static keys. Every declared
  secret used to be mandatory, so those keys could not be declared without
  breaking the deployments that supply none — which meant `paramify describe` and
  the TUI reported that an AWS fetcher needed no credentials whatsoever. They are
  now declared and marked optional: advertised, resolvable from a `${env:...}` ref
  like any other secret (so the runner masks them out of captured output), and
  simply not injected when a manifest omits them.
- **Category-level `secrets:`** in `fetchers/_categories/<name>.yaml` — credentials
  shared by every fetcher in a category, declared once instead of repeated. Azure's
  service principal is three env vars used identically by all 27 of its fetchers.
  A per-fetcher secret of the same name still wins, mirroring how `config_schema`
  already merges; `contract.effective_secrets()` is the one place both the
  describe/TUI surface and the runner resolve through, so what is advertised and
  what is demanded cannot drift apart. `secrets[].description` was added alongside,
  and is what explains *why* an optional credential is optional.
- **`$FETCHER_STATUS_FILE` — an explicit channel for why a collection failed.**
  A fetcher that fails writes `{"error": "...", "code": "..."}` there and the runner
  puts it in the envelope as `metadata.error` / `metadata.error_code` (a new
  optional envelope field; the envelope stays additive, so `schema_version` is
  still 1.0). Previously `metadata.error` was the tail of stderr, which assumes the
  last thing a fetcher logged is why it failed — false for the 16 fetchers whose
  final line is "Evidence saved to …", so a failed collection reported a success
  message as its failure reason. The stderr tail remains the fallback, so nothing
  had to migrate. Paramify surfaces that field to whoever is triaging. (#24)
- `paramify programs` — a new command group over the Paramify workspace.
  `programs list` shows each program's readable name next to its project UUID;
  `programs target` selects programs (interactively, by name/id, or `--all`) and
  writes them as fanout targets, filling in the shared config they need. The API
  identifies programs by UUID while people know them by name; this closes that
  gap without anyone copying a UUID by hand. The shared values (`--cert-uri`,
  `--report-from`) are shown on every interactive run with what the manifest
  holds today as the prompt default and a note of where it comes from: enter
  keeps it and writes nothing, typing over it updates the category value. So the
  same command adds a program and rolls the report window forward, and neither
  requires opening the manifest to see what the next run will carry. Entries that
  resolve to different values get no default — either one offered as *the* answer
  would misreport the other.
- `program_name` — an optional target field on the Paramify VER fetchers. The
  fetcher uses it for its evidence filename and the uploader for the artifact
  title, so per-program artifacts read as `… - Alpha Cloud Services` rather than
  a bare UUID. A UUID prefix stays in the filename because program names are not
  guaranteed unique.
- **`requires:` on a category** — `fetchers/_categories/<name>.yaml` gains a
  `requires:` block naming the external binaries and the pip distributions its
  fetchers need, and `paramify doctor` checks them. With a manifest it checks only
  the categories that manifest actually uses, so a GitLab-only run is never told
  to install the aws CLI or 23 Azure SDKs. Version pins stay in
  `requirements.txt`, which remains the single source of truth for versions; a
  category file names only which distributions are its own. The declarations are
  themselves tested (`tests/test_category_requires.py`): an import or a
  shelled-out binary that nothing declares fails the suite, because doctor's
  report is only as good as what the category files say.
- **`paramify doctor --probe`** — authenticates against each cloud category
  (`aws`, `k8s`, `azure`, `gcp`) and reports which identity answered: caller ARN
  and account, Azure principal and subscriptions, GCP account and project.
  Without it doctor can only see whether variables are *set*, which is nearly
  meaningless for credential chains whose preferred links — IRSA, workload
  identity, managed identity, a cached CLI login — set no variable at all, so
  doctor reported a clean bill of health and the run failed on auth. It also
  answers "as whom", the more common silent failure: credentials that work but
  point at the wrong account produce a successful run full of empty evidence.
  Opt-in because it is the only part of doctor that touches the network, each
  probe runs in a subprocess under a hard timeout, and a failed probe is reported
  without failing the command.
- **`paramify doctor --require-upload`** — makes a missing API token count toward
  the exit code. Upload readiness (token presence and the destination URL) is
  always reported; gating is opt-in because collecting evidence without uploading
  it is a legitimate workflow that should not fail a preflight.
- **`paramify upload` asks for the API token** when none is set and it is safe to
  ask — a real terminal at both ends, no CI, not `--json`. Reaching the upload
  step means the collection is already paid for, and this is a failure a person
  can fix on the spot rather than by re-running the whole thing. The value is used
  for that run and written nowhere; persisting a credential is the user's call, so
  it prints how instead of guessing at a file. `paramify run` says the same thing
  up front, advisory only, so you learn it in the first second rather than the
  last.

### Changed

- **`paramify describe` shows each field's env var and description.** Both schemas
  said a field's `description` was shown there; it was not, so the two things
  needed to wire a field into a manifest — the env var it arrives in, and what it
  is for — were only readable by opening `fetcher.yaml`. It is also the only place
  an optional secret explains why it is optional.
- **`paramify evidence` and the TUI's evidence viewer print what the tenant wrote.**
  Both rendered their JSON with the default `ensure_ascii`, so an em dash in a
  failure reason came back as `\u2014` and any accented name was unreadable and
  unsearchable. The files on disk are unchanged.
- **The README's demo GIFs were re-recorded**, and there are four now: a run and the
  evidence it wrote, building a manifest and preflighting it with `doctor`, the
  catalog and a fetcher's contract, and the TUI. The old three were rendered the day
  before the TUI's design language changed and two weeks before its Paramify tab was
  rebuilt, and predate azure/gcp/paramify entirely — `tui.gif` showed an application
  that no longer exists. They now also show the CLI's color. The recordings are made
  against a larger set of synthetic fetchers than the repo ships, so a run of your
  own is shorter than the one on film; what the frames show of the runner, the
  envelope and each command's output is what you get.
- **gitlab, knowbe4, okta and sentinelone categories now have a `description`.**
  Four of thirteen listed as a bare name in `paramify catalog`, which is the one
  place someone browsing decides whether a category is what they want.
- The `tui` extra pins `textual>=8,<9` (was `>=1.0,<2.0`). The old range was not
  what anyone ran, and focus / `Input` behaviour differs enough across those lines
  that the TUI is not the same app on 1.x. `tests/test_tui_keys.py` (new) drives
  the real app through Textual's pilot to hold the key-and-focus contract: what
  each tab focuses, that the globals survive a repeat tab press, and that enter
  reaches an action wherever the footer says it does.
- **TUI**: the footer hint bar lists `esc` (the only way out of a focused text
  field back to the shortcut keys — an `Input` consumes every printable key) and
  the Run tab shows `enter/ctrl+r`, since focus opens on the ▶ Run button and
  `enter` presses it.
- Each VER report's `_summary` now carries a `collection` block (status + the
  API-failure ledger). `/issues` is the only call these fetchers make, so a
  failure yields empty report arrays; without this a failed report was
  indistinguishable from a genuinely clean one to anything reading the payload.
- The uploader prefers a target's `program_name` over its opaque id when titling
  an artifact. Fetchers whose id is already readable are unaffected.
- **Every timestamp in a VER report is now emitted in one format** — UTC, second
  precision, literal `Z` (`2026-07-30T09:00:00Z`). Values from the Paramify API
  (`detectedAt`, `evaluationCompletedAt`, the `dueDate` quoted in an overdue
  explanation) were previously passed through with the API's millisecond
  precision, so a single document mixed notations; they are normalized on the way
  in, and non-UTC offsets are converted rather than preserved. A `report_from` /
  `report_to` given as a bare date is expanded, with a date-only end reported as
  that day's last second (`2026-06-30` → `2026-06-30T23:59:59Z`) to match the
  window actually collected.
- **`paramify doctor` preflights the manifest, not just the environment.** It now
  runs the same validation `paramify validate` does, so it cannot pass a manifest
  the runner will refuse: a misspelled `use:`, a missing required config key, a
  `supports_targets` fetcher with no `targets[]`, or a declared secret the
  manifest never mapped. Scanning env-var references could not see any of those —
  a secret that was never mapped leaves nothing to scan, so it read as a clean
  bill of health and failed at run time. A manifest that cannot be parsed is now
  reported as a finding rather than raising a YAML traceback out of the CLI, and a
  valid one says so out loud, since silence on validity reads as "not checked".
- **Doctor checks secret *values*, not just that the variable exists.** A
  whitespace-only value counts as missing: it reads as set to a presence check and
  then fails at the API, with the variable visibly present so nothing looks wrong.
  Values shaped like copy-paste artifacts — surrounding quotes, a trailing newline
  from `$(cat file)`, a `*_URL` / `*_URI` / `*_ENDPOINT` with no scheme — are
  reported as warnings that never affect the exit code, because a legitimate value
  can look odd and a preflight that cries wolf stops being read.
- **The Paramify API token and base URL resolve in one place**
  (`framework/paramify_auth.py`), which both uploaders and doctor read, so the
  answer to "which token, which workspace" cannot differ between the preflight and
  the upload. The destination is labelled production / stage / self-hosted and
  shown as loudly as the token: pointing at stage when you meant production does
  not error, the upload just succeeds into the wrong workspace.

### Fixed

- **`paramify validate` no longer demands credentials the runner does not need.**
  An optional secret could not pass validation: the runner skips one a manifest
  omits, but validate demanded every declared secret regardless — so as soon as the
  aws, azure and k8s categories declared their static keys (above), every manifest
  naming one of their fetchers would have failed preflight while running perfectly
  well. Validate also read a fetcher's own `secrets` rather than
  `effective_secrets`, so a category-declared credential was not checked at all and
  a manifest genuinely missing a required one passed validate and died in the run.
  Both halves are the same fix: resolve secrets the way the runner does, then skip
  the optional ones. No existing manifest newly fails — every category-level secret
  shipped today is optional.
- **KnowBe4**: the three group- and campaign-scoped fetchers no longer report an
  unresolved config as a failing control. The group and campaign titles they match
  on were hardcoded to one tenant, so pointed anywhere else they emitted
  `completion_rate: 0` and exited 0 — byte-identical to a tenant where the campaign
  resolved and genuinely nobody had trained. Two very different states, one output,
  and no assertion could tell them apart. The names now come from `config_schema`
  (`high_risk_groups`, `role_specific_campaigns`, `developer_groups`,
  `developer_campaigns`, `security_awareness_campaigns`, plus
  `retraining_interval_days`), and a name that matches nothing in the tenant is
  **not** a fetcher failure — one typo must not turn a whole nightly run red. The
  fetcher exits 0 and reports every metric it could not measure as `null`, never
  `0`, alongside a `results.config_resolution` block naming what was requested,
  what matched, and what the tenant actually has. `null` means "not measured"; `0`
  still means "measured, and it is zero", so a genuine 0% remains a real finding.
  A config key that is never wired at all is caught pre-flight by
  `paramify validate`, since these are `required`.
- **KnowBe4**: names are matched exactly rather than as substrings. A group
  configured as `IT` previously also swept in `AUDIT` and `Legal-IT`, inflating the
  high-risk population.
- **KnowBe4**: config values reach `jq` as data (`--args` / `$ARGS.positional`)
  instead of being spliced into the filter text. A campaign title containing a
  quote or backslash produced a jq compile error before; making the titles
  customer-supplied would have turned that into a routine failure.
- **KnowBe4**: all four fetchers assemble their evidence in one `jq` pass. Each
  record was previously appended by re-running `jq` over the growing output file,
  which was quadratic — 1500 enrollments took 69s and 3000 took over 120s, so a
  mid-size tenant blew the runner's 600s cap. 3000 enrollments now completes in
  about 3s. `training_module_summary` for an empty tenant is `{}` rather than
  `null`.
- **KnowBe4**: a response that is not a JSON array (an error body returned with
  HTTP 200) is recorded as a failure instead of being treated as a page. Pagination
  previously looped forever on such a body, bounded only by the runner's timeout.
  Pagination also stops at a 1000-page cap, and `printf '%s'` replaces `echo` on
  every API response so a backslash in a title survives a non-bash shell.
- **TUI**: pressing the number of the tab you are already on no longer clears
  focus. Assigning `TabbedContent.active` the value it already holds fires no
  `TabActivated`, so nothing re-homed focus after it was cleared — and because a
  page's bindings only resolve while focus is inside that page, every page
  shortcut (`a`/`e`/`x`, `ctrl+r`, `j`/`k`, the arrows) silently went dead until
  you pressed escape or a different tab.
- **TUI**: `ctrl+p` on the Paramify tab runs Preview instead of opening Textual's
  command palette, which claims that key as a *priority* binding — checked ahead
  of the focused widget, so the page's own binding could never fire. `p` now does
  it too, mirroring the Manifest tab's preview key.
- **TUI**: `enter` does what the footer promises on the two tables where it did
  nothing at all — on a run it drills into that run's evidence files (where enter
  opens one), and on a manifest row it opens the entry editor.
- **TUI**: editing the manifest's output dir no longer loses the path. Textual
  selects an `Input`'s value on focus, so the first keystroke replaced the whole
  path; and an edit never submitted with `enter` was silently reverted by the next
  rebuild. Focus no longer selects the value, and leaving the field commits it.
- **TUI**: `enter` in a confirmation dialog now means No. Yes is composed first,
  so it took the default focus — on the dialogs that delete a manifest file,
  remove an entry, and upload to Paramify. `y` still confirms.
- **TUI**: config set at the category level showed as unset on every entry that
  inherited it — the manifest screen read only the entry's own `config` block and
  had no notion of `platforms.<category>.config`. Both the detail pane and the
  summary count now render `api.effective_config()`, the same merge the runner
  performs, and show which layer each value came from.
- **Paramify VER fetchers**: a pending or rejected `RISK_ADJUSTMENT` no longer
  reports `finalDisposition: "Partially Mitigated"` — mitigation now requires an
  accepted deviation, not an unapproved request.
- An issue carrying neither `poamId` nor `id` no longer raises `KeyError` and
  kills the whole report.
- `PARAMIFY_HTTP_TIMEOUT` is parsed at call time and falls back to the default on
  a malformed value, instead of aborting the run with a bare `ValueError` at
  import.
- A timestamped `report_to` no longer over-includes up to a day beyond the
  declared reporting period.
- `PARAMIFY_REPORT_TO` is now declared, so it can actually be set through a
  manifest (the runner passes only declared env vars).

## [0.3.1-beta] - 2026-07-28

### Changed

- Run manifests are no longer gitignored, and the repo no longer tracks a file at
  `./manifest.yaml`. The manifest that used to sit there ships as
  `example_manifest.yaml` instead. Manifests describe which evidence you collect,
  so teams under a compliance program generally want them in version control —
  they hold no secret values, since `${env:VAR}` resolves from the environment at
  run time. Previously `/manifest.yaml` and `/manifests/` were listed in
  `.gitignore` *and* a `manifest.yaml` was tracked; because ignore rules don't
  apply to already-tracked files, that entry had no effect and edits to the
  shipped manifest were staged by default, conflicting on every upgrade.
  **If you were relying on the tracked `manifest.yaml`,** copy
  `example_manifest.yaml` to `manifest.yaml`, or pass `--manifest` explicitly.
  `paramify manifest init` and the `manifests/` picker convention are unchanged.

### Added

- [`docs/private_mirror_workflow.md`](https://github.com/paramify/paramify-fetchers/blob/v0.3.1-beta/docs/private_mirror_workflow.md) — keeping a
  private copy of this repo that still receives upstream releases, for teams whose
  fetcher work can't be public.

## [0.3.0-beta] - 2026-07-23

### Added

- 13 Datadog fetchers (new category): Cloud SIEM detection rules & signals, SIEM
  operational configuration, log pipelines / indexes / archives, host & container
  inventory, agent check results, the APM service catalog, and incident records with
  timelines. Credential setup in [`fetchers/datadog/README.md`](fetchers/datadog/README.md).
- `paramify scripts sync` — push each fetcher's entry script (`fetcher.py` /
  `fetcher.sh`) to Paramify and CONNECT it to that fetcher's evidence set, so the
  tenant records *how* each piece of evidence is generated. A provisioning step
  separate from `paramify upload`: it reconciles the tenant to the repo GitOps-style
  (marker-keyed identity in the script description, `fetcher.yaml` `version` as the
  update signal, a sha256 drift guard). **Scoped to a manifest by default** — it
  provisions scripts only for the fetchers you collect, mirroring how `upload` is
  run-scoped — with `--all` to push the whole catalog, plus `--dry-run` / `--force` /
  `--reassociate` / `--json`. Backed by the `uploaders/paramify_scripts/` uploader.
  Only `SCRIPT` associations are automated; control / solution-capability / validator
  linkage stays Paramify-side.
- [`docs/uploader_design.md`](https://github.com/paramify/paramify-fetchers/blob/v0.3.0-beta/docs/uploader_design.md) — a dedicated uploader design
  doc covering both built uploaders and the shared evidence-set identity model, and
  a README section + docs-table entries pointing to it.

### Changed

- **TUI Paramify tab redesigned** into stacked *evidence upload* and *scripts sync*
  panels. Scripts sync gained a **Preview** action that runs a read-only dry-run and
  surfaces the per-fetcher plan (create / update / drift / noop) in a table — flagging
  which drifted scripts `--force` would push — and syncs the active manifest's fetchers.

### Fixed

- TUI: page keyboard shortcuts (`ctrl+r` / `ctrl+u` / `ctrl+s`) now fire regardless of
  which control is focused, and default focus lands in the active pane on mount, on tab
  switches (mouse clicks included), and after `escape` — previously they worked only
  right after a number-key tab switch.
- TUI: the *Add fetchers* picker no longer drops a category once all its fetchers are in
  the manifest; already-added fetchers show greyed-out and non-selectable, so a
  fully-added category (e.g. `datadog`) stays visible.
- TUI: the Paramify action row (Preview / Sync Scripts / force / reassociate) now uses
  uniform control sizes instead of content-sized widths and mismatched heights.

## [0.2.1-beta] - 2026-07-10

### Changed

- The `deploy/` bundle is now **Docker-only** (Dockerfile + compose + cron) — a
  smaller, less prescriptive deployment footprint for public use.

### Removed

- The Kubernetes deployment manifests and the multi-account hub-and-spoke
  Terraform (`deploy/k8s/`). The Kubernetes *fetchers* (`fetchers/k8s/`) are
  unaffected.

### Fixed

- The containerized deploy no longer defaults evidence uploads to Paramify
  staging; it uses production (`app.paramify.com`), matching the uploader's own
  default.

## [0.2.0-beta] - 2026-07-10

First public release — a beta / pre-release. Pre-1.0, so the contract may still
change before 1.0 (see [`docs/versioning.md`](https://github.com/paramify/paramify-fetchers/blob/v0.2.0-beta/docs/versioning.md)).

### Added

- Fetcher framework: the `paramify` CLI (list · catalog · describe · manifests ·
  validate · run · runs · evidence · upload · manifest builder) plus the
  `paramify tui` front-end, both talking only to `framework.api`.
- `paramify doctor` — a preflight that checks the Python version, the external
  CLIs each category needs on `PATH`, and (given a manifest) whether its secret
  env vars are set.
- 108 fetchers across 8 categories (aws 79, okta 8, sentinelone 5, knowbe4 4,
  gitlab 3, k8s 3, rippling 3, checkov 2). The AWS category collects where
  deployed via the ambient credential chain, with optional per-target
  profile/region fanout.
- Evidence envelope (`{schema_version, metadata, payload}`, `schema_version`
  `1.0`) wrapped around every fetcher output by the runner.
- Paramify evidence uploader (`uploaders/paramify_evidence/`).
- A containerized deployment bundle (`deploy/`) — a Docker image + compose that
  runs the collector on a schedule and uploads, with secrets injected at run time
  (environment or AWS Secrets Manager).
- A credential-free demo (`demo_hello` fetcher + `examples/demo.yaml`) that emits
  synthetic evidence, so the whole collect → envelope pipeline runs with no cloud
  account.
- KSI metadata: an optional `ksis` array on `fetcher.yaml`, mappings populated
  for 89 fetchers, and `paramify ksi` — a FedRAMP 20x KSI coverage view over
  `api.ksi_coverage()`.
- Optional `validators` metadata on `fetcher.yaml` (regex checks over the
  evidence payload).
- Versioning & contract policy ([`docs/versioning.md`](https://github.com/paramify/paramify-fetchers/blob/v0.2.0-beta/docs/versioning.md)), this
  changelog, and the manual release runbook
  ([`docs/releasing.md`](https://github.com/paramify/paramify-fetchers/blob/v0.2.0-beta/docs/releasing.md)).

### Changed

- Licensed under GPL-3.0-only.
- Documentation rewritten for public consumption; the README leads with the TUI,
  then the AI-agent path, then the CLI.
- TUI restyled — border titles, status pills, denser controls, and hatched empty
  states.

[Unreleased]: https://github.com/paramify/paramify-fetchers/compare/v0.13.0-beta...HEAD
[0.13.0-beta]: https://github.com/paramify/paramify-fetchers/compare/v0.12.1-beta...v0.13.0-beta
[0.12.1-beta]: https://github.com/paramify/paramify-fetchers/compare/v0.12.0-beta...v0.12.1-beta
[0.12.0-beta]: https://github.com/paramify/paramify-fetchers/compare/v0.11.0-beta...v0.12.0-beta
[0.11.0-beta]: https://github.com/paramify/paramify-fetchers/compare/v0.10.0-beta...v0.11.0-beta
[0.10.0-beta]: https://github.com/paramify/paramify-fetchers/compare/v0.9.0-beta...v0.10.0-beta
[0.9.0-beta]: https://github.com/paramify/paramify-fetchers/compare/v0.8.0-beta...v0.9.0-beta
[0.8.0-beta]: https://github.com/paramify/paramify-fetchers/compare/v0.7.0-beta...v0.8.0-beta
[0.7.0-beta]: https://github.com/paramify/paramify-fetchers/compare/v0.6.0-beta...v0.7.0-beta
[0.6.0-beta]: https://github.com/paramify/paramify-fetchers/compare/v0.5.1-beta...v0.6.0-beta
[0.5.1-beta]: https://github.com/paramify/paramify-fetchers/compare/v0.5.0-beta...v0.5.1-beta
[0.5.0-beta]: https://github.com/paramify/paramify-fetchers/compare/v0.4.0-beta...v0.5.0-beta
[0.4.0-beta]: https://github.com/paramify/paramify-fetchers/compare/v0.3.1-beta...v0.4.0-beta
[0.3.1-beta]: https://github.com/paramify/paramify-fetchers/compare/v0.3.0-beta...v0.3.1-beta
[0.3.0-beta]: https://github.com/paramify/paramify-fetchers/compare/v0.2.1-beta...v0.3.0-beta
[0.2.1-beta]: https://github.com/paramify/paramify-fetchers/compare/v0.2.0-beta...v0.2.1-beta
[0.2.0-beta]: https://github.com/paramify/paramify-fetchers/releases/tag/v0.2.0-beta

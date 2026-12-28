# Fetcher ↔ KSI mapping

**FedRAMP Consolidated Rules for 2026 — KSI release 2026.07.14.01**

Source of truth for the indicators: [`fedramp-consolidated-rules.json`](https://github.com/FedRAMP/rules/blob/main/fedramp-consolidated-rules.json). Statements below are verbatim from it.

> [!IMPORTANT]
> These are **suggested / related** mappings. A `ksis` entry says *this evidence speaks to this indicator* — not that the fetcher alone satisfies it. Treat the mapping as the starting point for an assessor conversation, not a substitute for one. Where a claim would need a generous reading of the statement, the indicator is left uncovered on purpose: an honest gap is more useful than a mapping that has to be defended.

Generated — do not hand-edit. Change a fetcher's `ksis:` (or the reference) and regenerate:

```
python tools/gen_ksi_mapping.py
```

## Coverage

**37 of 37** config-evidenceable indicators covered — **100.0%**. Plus 9 organizational indicators (evidenced by HR, training or process, not cloud config), for 46 total.

| Family | | Covered | Gaps |
|---|---|---|---|
| `CNA` | Cloud Native Architecture | `██████████` 8/8 | — |
| `SVC` | Service Configuration | `██████████` 7/7 | — |
| `MLA` | Monitoring, Logging, and Auditing | `██████████` 5/5 | — |
| `IAM` | Identity and Access Management | `██████████` 6/6 | — |
| `CMT` | Change Management | `██████████` 3/3 | — |
| `RPL` | Recovery Planning | `██████████` 2/2 | — |
| `PIY` | Policy and Inventory | `██████████` 1/1 | — |
| `SCR` | Supply Chain Risk | `██████████` 2/2 | — |
| `CED` | Cybersecurity Education | `██████████` 1/1 | — |
| `INR` | Incident Response | `██████████` 2/2 | — |

## Indicators, and what covers them

### CNA — Cloud Native Architecture  (8/8)

#### `KSI-CNA-DFP` — Defining Functionality and Privileges

> The functionality and privileges for infrastructure and services are strictly defined.

*Controls:* `cm-2`, `si-3`

*11 fetchers:* [`aws_organizations_scp`](../fetchers/aws/organizations_scp), [`azure_aks_workload_security`](../fetchers/azure/aks_workload_security), [`azure_app_service_configuration`](../fetchers/azure/app_service_configuration), [`azure_network_security_groups`](../fetchers/azure/network_security_groups), [`azure_rbac_custom_roles`](../fetchers/azure/rbac_custom_roles), [`azure_rbac_role_assignments`](../fetchers/azure/rbac_role_assignments), [`azure_resource_locks`](../fetchers/azure/resource_locks), [`azure_sql_managed_instance_configuration`](../fetchers/azure/sql_managed_instance_configuration), [`azure_vnet_egress_routing`](../fetchers/azure/vnet_egress_routing), [`k8s_admission_policies`](../fetchers/k8s/admission_policies), [`k8s_kubectl_security`](../fetchers/k8s/kubectl_security)

#### `KSI-CNA-EIS` — Enforcing Intended State *(optional at Low)*

> Automated services are used to persistently assess the security of all machine-based information resources and automatically enforce their intended operational state.

*Controls:* `ca-2.1`, `ca-7.1`

*17 fetchers:* [`azure_defender_assessments`](../fetchers/azure/defender_assessments), [`azure_defender_plans`](../fetchers/azure/defender_plans), [`azure_policy_assignments`](../fetchers/azure/policy_assignments), [`azure_policy_compliance`](../fetchers/azure/policy_compliance), [`azure_resource_inventory`](../fetchers/azure/resource_inventory), [`crowdstrike_prevention_policies`](../fetchers/crowdstrike/prevention_policies), [`gcp_org_policy_constraints`](../fetchers/gcp/org_policy_constraints), [`github_org_security_settings`](../fetchers/github/org_security_settings), [`gitlab_build_provenance`](../fetchers/gitlab/build_provenance), [`oci_cloud_guard_posture`](../fetchers/oci/cloud_guard_posture), [`qualys_scan_coverage`](../fetchers/qualys/scan_coverage), [`qualys_scan_schedules`](../fetchers/qualys/scan_schedules), [`sentinelone_agents`](../fetchers/sentinelone/agents), [`sentinelone_policies`](../fetchers/sentinelone/policies), [`wiz_cloud_configuration_posture`](../fetchers/wiz/cloud_configuration_posture), [`wiz_posture_issues`](../fetchers/wiz/posture_issues), [`wiz_scan_coverage`](../fetchers/wiz/scan_coverage)

#### `KSI-CNA-IBP` — Implementing Best Practices

> The use and configuration of third-party machine-based information resources is persistently compared against the original provider's best practices and guidance.

*Controls:* `ac-17.3`, `cm-2`, `pl-10`

*9 fetchers:* [`aws_config_conformance_packs`](../fetchers/aws/config_conformance_packs), [`aws_securityhub_fsbp_findings`](../fetchers/aws/securityhub_fsbp_findings), [`aws_securityhub_status`](../fetchers/aws/securityhub_status), [`azure_defender_regulatory_compliance`](../fetchers/azure/defender_regulatory_compliance), [`azure_policy_assignments`](../fetchers/azure/policy_assignments), [`azure_service_health_advisories`](../fetchers/azure/service_health_advisories), [`crowdstrike_zero_trust_assessment`](../fetchers/crowdstrike/zero_trust_assessment), [`gcp_gke_cluster_configuration`](../fetchers/gcp/gke_cluster_configuration), [`sophos_agent_updates`](../fetchers/sophos/agent_updates)

#### `KSI-CNA-MAT` — Minimizing Attack Surface

> Machine-based information resources are persistently reviewed to ensure they have a minimal attack surface and that lateral movement is minimized if compromised.

*Controls:* `ac-17.3`, `ac-18.1`, `ac-18.3`, `ac-20.1`, `ca-9`, `sc-7.3`, `sc-7.4`, `sc-7.5`, `sc-7.8`, `sc-8`, `sc-10`, `si-10`, `si-11`, `si-16`

*47 fetchers:* [`aws_direct_connect_vpn`](../fetchers/aws/direct_connect_vpn), [`aws_ec2_public_exposure`](../fetchers/aws/ec2_public_exposure), [`aws_s3_public_access_block`](../fetchers/aws/s3_public_access_block), [`aws_security_groups`](../fetchers/aws/security_groups), [`azure_ai_hub_configuration`](../fetchers/azure/ai_hub_configuration), [`azure_ai_services_configuration`](../fetchers/azure/ai_services_configuration), [`azure_aks_cluster_configuration`](../fetchers/azure/aks_cluster_configuration), [`azure_aks_workload_security`](../fetchers/azure/aks_workload_security), [`azure_api_management_configuration`](../fetchers/azure/api_management_configuration), [`azure_app_gateway_tls_listeners`](../fetchers/azure/app_gateway_tls_listeners), [`azure_app_gateway_waf`](../fetchers/azure/app_gateway_waf), [`azure_app_service_configuration`](../fetchers/azure/app_service_configuration), [`azure_bastion_configuration`](../fetchers/azure/bastion_configuration), [`azure_container_registry_configuration`](../fetchers/azure/container_registry_configuration), [`azure_container_workloads_configuration`](../fetchers/azure/container_workloads_configuration), [`azure_data_services_configuration`](../fetchers/azure/data_services_configuration), [`azure_databricks_workspace_configuration`](../fetchers/azure/databricks_workspace_configuration), [`azure_dns_configuration`](../fetchers/azure/dns_configuration), [`azure_firewall_configuration`](../fetchers/azure/firewall_configuration), [`azure_front_door_tls`](../fetchers/azure/front_door_tls), [`azure_front_door_waf_coverage`](../fetchers/azure/front_door_waf_coverage), [`azure_front_door_waf_policies`](../fetchers/azure/front_door_waf_policies), [`azure_function_app_configuration`](../fetchers/azure/function_app_configuration), [`azure_key_vault_configuration`](../fetchers/azure/key_vault_configuration), [`azure_mysql_configuration`](../fetchers/azure/mysql_configuration), [`azure_network_security_groups`](../fetchers/azure/network_security_groups), [`azure_private_endpoint_configuration`](../fetchers/azure/private_endpoint_configuration), [`azure_sql_managed_instance_configuration`](../fetchers/azure/sql_managed_instance_configuration), [`azure_sql_server_configuration`](../fetchers/azure/sql_server_configuration), [`azure_vm_hardening_status`](../fetchers/azure/vm_hardening_status), [`crowdstrike_firewall_policies`](../fetchers/crowdstrike/firewall_policies), [`gcp_cloud_armor_security_policies`](../fetchers/gcp/cloud_armor_security_policies), [`gcp_cloud_run_services`](../fetchers/gcp/cloud_run_services), [`gcp_cloud_sql_network_configuration`](../fetchers/gcp/cloud_sql_network_configuration), [`gcp_compute_instance_configuration`](../fetchers/gcp/compute_instance_configuration), [`gcp_firewall_rules`](../fetchers/gcp/firewall_rules), [`gcp_gke_cluster_configuration`](../fetchers/gcp/gke_cluster_configuration), [`gcp_iap_configuration`](../fetchers/gcp/iap_configuration), [`gcp_secure_web_proxy_configuration`](../fetchers/gcp/secure_web_proxy_configuration), [`github_actions_security`](../fetchers/github/actions_security), [`istio_mesh_security`](../fetchers/istio/mesh_security), [`k8s_eks_microservice_segmentation`](../fetchers/k8s/eks_microservice_segmentation), [`k8s_kubectl_security`](../fetchers/k8s/kubectl_security), [`oci_compute_instances`](../fetchers/oci/compute_instances), [`oci_data_service_exposure`](../fetchers/oci/data_service_exposure), [`oci_network_exposure`](../fetchers/oci/network_exposure), [`wiz_attack_surface_findings`](../fetchers/wiz/attack_surface_findings)

#### `KSI-CNA-OFA` — Optimizing for Availability

> Machine-based information resources are persistently reviewed to ensure they are appropriately optimized for high availability and rapid recovery.

*31 fetchers:* [`aws_aoag_health`](../fetchers/aws/aoag_health), [`aws_auto_scaling_high_availability`](../fetchers/aws/auto_scaling_high_availability), [`aws_backup_recovery_high_availability`](../fetchers/aws/backup_recovery_high_availability), [`aws_cloudwatch_high_availability`](../fetchers/aws/cloudwatch_high_availability), [`aws_database_high_availability`](../fetchers/aws/database_high_availability), [`aws_ec2_instance_inventory`](../fetchers/aws/ec2_instance_inventory), [`aws_efs_high_availability`](../fetchers/aws/efs_high_availability), [`aws_eks_high_availability`](../fetchers/aws/eks_high_availability), [`aws_global_accelerator_ha`](../fetchers/aws/global_accelerator_ha), [`aws_load_balancer_high_availability`](../fetchers/aws/load_balancer_high_availability), [`aws_network_resilience_high_availability`](../fetchers/aws/network_resilience_high_availability), [`aws_route53_high_availability`](../fetchers/aws/route53_high_availability), [`azure_aks_cluster_configuration`](../fetchers/azure/aks_cluster_configuration), [`azure_app_service_plans`](../fetchers/azure/app_service_plans), [`azure_backup_vault_protection`](../fetchers/azure/backup_vault_protection), [`azure_cosmosdb_configuration`](../fetchers/azure/cosmosdb_configuration), [`azure_data_services_configuration`](../fetchers/azure/data_services_configuration), [`azure_endpoint_availability`](../fetchers/azure/endpoint_availability), [`azure_front_door_origins`](../fetchers/azure/front_door_origins), [`azure_managed_redis_configuration`](../fetchers/azure/managed_redis_configuration), [`azure_mysql_configuration`](../fetchers/azure/mysql_configuration), [`azure_postgresql_configuration`](../fetchers/azure/postgresql_configuration), [`azure_redis_cache_configuration`](../fetchers/azure/redis_cache_configuration), [`azure_sql_managed_instance_backups`](../fetchers/azure/sql_managed_instance_backups), [`azure_storage_encryption_status`](../fetchers/azure/storage_encryption_status), [`azure_vpn_gateway_configuration`](../fetchers/azure/vpn_gateway_configuration), [`azure_zone_redundancy`](../fetchers/azure/zone_redundancy), [`betterstack_public_status_page`](../fetchers/betterstack/public_status_page), [`gcp_firestore_database_configuration`](../fetchers/gcp/firestore_database_configuration), [`gcp_monitoring_uptime_checks`](../fetchers/gcp/monitoring_uptime_checks), [`kubernetes_workload_resilience`](../fetchers/kubernetes/workload_resilience)

#### `KSI-CNA-RNT` — Restricting Network Traffic

> Machine-based information resources are persistently reviewed to ensure they are appropriately configured to limit inbound and outbound network traffic.

*Controls:* `ac-17.3`, `ca-9`, `cm-7.1`, `sc-7.5`, `si-8`

*44 fetchers:* [`aws_client_vpn_endpoints`](../fetchers/aws/client_vpn_endpoints), [`aws_direct_connect_vpn`](../fetchers/aws/direct_connect_vpn), [`aws_network_acls`](../fetchers/aws/network_acls), [`aws_network_firewall_rules`](../fetchers/aws/network_firewall_rules), [`aws_route53_resolver_dns_security`](../fetchers/aws/route53_resolver_dns_security), [`aws_s3_public_access_block`](../fetchers/aws/s3_public_access_block), [`aws_security_groups`](../fetchers/aws/security_groups), [`aws_transit_gateway_routes`](../fetchers/aws/transit_gateway_routes), [`aws_workspaces`](../fetchers/aws/workspaces), [`azure_ai_hub_configuration`](../fetchers/azure/ai_hub_configuration), [`azure_aks_cluster_configuration`](../fetchers/azure/aks_cluster_configuration), [`azure_api_management_configuration`](../fetchers/azure/api_management_configuration), [`azure_app_gateway_waf`](../fetchers/azure/app_gateway_waf), [`azure_app_service_configuration`](../fetchers/azure/app_service_configuration), [`azure_bastion_configuration`](../fetchers/azure/bastion_configuration), [`azure_cosmosdb_configuration`](../fetchers/azure/cosmosdb_configuration), [`azure_dns_resolver_policy`](../fetchers/azure/dns_resolver_policy), [`azure_firewall_configuration`](../fetchers/azure/firewall_configuration), [`azure_front_door_origins`](../fetchers/azure/front_door_origins), [`azure_front_door_waf_coverage`](../fetchers/azure/front_door_waf_coverage), [`azure_front_door_waf_policies`](../fetchers/azure/front_door_waf_policies), [`azure_key_vault_configuration`](../fetchers/azure/key_vault_configuration), [`azure_managed_redis_configuration`](../fetchers/azure/managed_redis_configuration), [`azure_network_security_groups`](../fetchers/azure/network_security_groups), [`azure_postgresql_configuration`](../fetchers/azure/postgresql_configuration), [`azure_private_dns_zone_configuration`](../fetchers/azure/private_dns_zone_configuration), [`azure_private_endpoint_configuration`](../fetchers/azure/private_endpoint_configuration), [`azure_redis_cache_configuration`](../fetchers/azure/redis_cache_configuration), [`azure_sql_managed_instance_configuration`](../fetchers/azure/sql_managed_instance_configuration), [`azure_sql_server_configuration`](../fetchers/azure/sql_server_configuration), [`azure_storage_encryption_status`](../fetchers/azure/storage_encryption_status), [`azure_virtual_wan_configuration`](../fetchers/azure/virtual_wan_configuration), [`azure_vnet_egress_routing`](../fetchers/azure/vnet_egress_routing), [`azure_vpn_gateway_configuration`](../fetchers/azure/vpn_gateway_configuration), [`crowdstrike_firewall_policies`](../fetchers/crowdstrike/firewall_policies), [`gcp_cloud_functions_configuration`](../fetchers/gcp/cloud_functions_configuration), [`gcp_cloud_run_services`](../fetchers/gcp/cloud_run_services), [`gcp_cloud_sql_network_configuration`](../fetchers/gcp/cloud_sql_network_configuration), [`gcp_firewall_rules`](../fetchers/gcp/firewall_rules), [`gcp_secure_web_proxy_configuration`](../fetchers/gcp/secure_web_proxy_configuration), [`oci_data_service_exposure`](../fetchers/oci/data_service_exposure), [`oci_network_exposure`](../fetchers/oci/network_exposure), [`oci_zpr_policies`](../fetchers/oci/zpr_policies), [`wiz_tenant_security_settings`](../fetchers/wiz/tenant_security_settings)

#### `KSI-CNA-RVP` — Reviewing Protections

> The effectiveness of protection against denial of service attacks and other unwanted activity for machine-based information resources is persistently reviewed.

*Controls:* `sc-5`, `si-8`, `si-8.2`

*13 fetchers:* [`aws_alb_waf_coverage`](../fetchers/aws/alb_waf_coverage), [`aws_cloudfront_distribution_security`](../fetchers/aws/cloudfront_distribution_security), [`aws_shield_dos_protection`](../fetchers/aws/shield_dos_protection), [`aws_waf_all_rules`](../fetchers/aws/waf_all_rules), [`aws_waf_dos_rules`](../fetchers/aws/waf_dos_rules), [`azure_app_gateway_waf`](../fetchers/azure/app_gateway_waf), [`azure_ddos_protection`](../fetchers/azure/ddos_protection), [`azure_front_door_waf_coverage`](../fetchers/azure/front_door_waf_coverage), [`azure_front_door_waf_policies`](../fetchers/azure/front_door_waf_policies), [`azure_waf_ddos_activity`](../fetchers/azure/waf_ddos_activity), [`gcp_cloud_armor_security_policies`](../fetchers/gcp/cloud_armor_security_policies), [`sophos_endpoint_protection`](../fetchers/sophos/endpoint_protection), [`sophos_threat_protection_policies`](../fetchers/sophos/threat_protection_policies)

#### `KSI-CNA-ULN` — Using Logical Networking

> Logical networking and related capabilities are used and persistently reviewed to enforce traffic flow controls.

*Controls:* `ac-12`, `ac-17.3`, `ca-9`, `sc-4`, `sc-7`, `sc-7.7`, `sc-8`, `sc-10`

*24 fetchers:* [`aws_client_vpn_endpoints`](../fetchers/aws/client_vpn_endpoints), [`aws_network_acls`](../fetchers/aws/network_acls), [`aws_network_firewall_rules`](../fetchers/aws/network_firewall_rules), [`aws_transit_gateway_routes`](../fetchers/aws/transit_gateway_routes), [`aws_vpc_network_segmentation`](../fetchers/aws/vpc_network_segmentation), [`azure_aks_cluster_configuration`](../fetchers/azure/aks_cluster_configuration), [`azure_aks_workload_security`](../fetchers/azure/aks_workload_security), [`azure_app_service_configuration`](../fetchers/azure/app_service_configuration), [`azure_container_workloads_configuration`](../fetchers/azure/container_workloads_configuration), [`azure_databricks_workspace_configuration`](../fetchers/azure/databricks_workspace_configuration), [`azure_firewall_configuration`](../fetchers/azure/firewall_configuration), [`azure_network_security_groups`](../fetchers/azure/network_security_groups), [`azure_network_traffic_activity`](../fetchers/azure/network_traffic_activity), [`azure_private_dns_zone_configuration`](../fetchers/azure/private_dns_zone_configuration), [`azure_private_endpoint_configuration`](../fetchers/azure/private_endpoint_configuration), [`azure_sentinel_incidents`](../fetchers/azure/sentinel_incidents), [`azure_virtual_wan_configuration`](../fetchers/azure/virtual_wan_configuration), [`azure_vnet_egress_routing`](../fetchers/azure/vnet_egress_routing), [`gcp_gke_cluster_configuration`](../fetchers/gcp/gke_cluster_configuration), [`gcp_vpc_network_configuration`](../fetchers/gcp/vpc_network_configuration), [`istio_mesh_security`](../fetchers/istio/mesh_security), [`k8s_eks_microservice_segmentation`](../fetchers/k8s/eks_microservice_segmentation), [`k8s_kubectl_security`](../fetchers/k8s/kubectl_security), [`oci_zpr_policies`](../fetchers/oci/zpr_policies)

### SVC — Service Configuration  (7/7)

#### `KSI-SVC-ACM` — Automating Configuration Management

> The configuration of machine-based information resources is managed using automation and persistently reviewed for drift.

*Controls:* `ac-2.4`, `cm-2`, `cm-2.2`, `cm-2.3`, `cm-6`, `cm-7.1`, `pl-9`, `pl-10`, `sa-5`, `si-5`, `sr-10`

*7 fetchers:* [`aws_cloudformation_drift`](../fetchers/aws/cloudformation_drift), [`aws_config_monitoring`](../fetchers/aws/config_monitoring), [`azure_change_work_items`](../comparators/azure/change_work_items), [`azure_policy_assignments`](../fetchers/azure/policy_assignments), [`azure_policy_compliance`](../fetchers/azure/policy_compliance), [`gcp_org_policy_constraints`](../fetchers/gcp/org_policy_constraints), [`wiz_host_configuration_posture`](../fetchers/wiz/host_configuration_posture)

#### `KSI-SVC-ASM` — Automating Secret Management

> Management, protection, and regular rotation of digital keys, certificates, and other secrets is automated and persistently reviewed.

*Controls:* `ac-17.2`, `ia-5.2`, `ia-5.6`, `sc-12`, `sc-17`

*22 fetchers:* [`aws_acm_certificate_status`](../fetchers/aws/acm_certificate_status), [`aws_cloudhsm_clusters`](../fetchers/aws/cloudhsm_clusters), [`aws_kms_key_rotation`](../fetchers/aws/kms_key_rotation), [`aws_secrets_manager_rotation`](../fetchers/aws/secrets_manager_rotation), [`aws_workspaces`](../fetchers/aws/workspaces), [`azure_ai_services_configuration`](../fetchers/azure/ai_services_configuration), [`azure_api_management_configuration`](../fetchers/azure/api_management_configuration), [`azure_app_service_configuration`](../fetchers/azure/app_service_configuration), [`azure_container_workloads_configuration`](../fetchers/azure/container_workloads_configuration), [`azure_databricks_workspace_configuration`](../fetchers/azure/databricks_workspace_configuration), [`azure_devops_service_connections`](../fetchers/azure/devops_service_connections), [`azure_entra_app_registrations`](../fetchers/azure/entra_app_registrations), [`azure_key_vault_key_rotation`](../fetchers/azure/key_vault_key_rotation), [`azure_storage_encryption_status`](../fetchers/azure/storage_encryption_status), [`gcp_api_keys_inventory`](../fetchers/gcp/api_keys_inventory), [`gcp_iam_service_accounts`](../fetchers/gcp/iam_service_accounts), [`gcp_kms_key_configuration`](../fetchers/gcp/kms_key_configuration), [`gcp_secret_manager_configuration`](../fetchers/gcp/secret_manager_configuration), [`github_non_user_credentials`](../fetchers/github/non_user_credentials), [`github_secret_scanning`](../fetchers/github/secret_scanning), [`gitlab_project_settings`](../fetchers/gitlab/project_settings), [`oci_vault_keys`](../fetchers/oci/vault_keys)

#### `KSI-SVC-EIS` — Evaluating and Improving Security

> Information resources are persistently evaluated for opportunities to improve security and those improvements are persistently made.

*Controls:* `cm-7.1`, `cm-12.1`, `ma-2`, `pl-8`, `sc-7`, `sc-39`, `si-2.2`, `si-4`, `sr-10`

*39 fetchers:* [`aws_eks_addon_currency`](../fetchers/aws/eks_addon_currency), [`aws_eks_cluster_version_support`](../fetchers/aws/eks_cluster_version_support), [`aws_eks_node_ami_currency`](../fetchers/aws/eks_node_ami_currency), [`aws_eks_update_events`](../fetchers/aws/eks_update_events), [`aws_guard_duty_findings`](../fetchers/aws/guard_duty_findings), [`aws_inspector_vulnerability_scanning`](../fetchers/aws/inspector_vulnerability_scanning), [`aws_rds_auto_minor_upgrade`](../fetchers/aws/rds_auto_minor_upgrade), [`aws_rds_engine_version_history`](../fetchers/aws/rds_engine_version_history), [`aws_rds_pending_maintenance`](../fetchers/aws/rds_pending_maintenance), [`aws_ssm_compliance_summary`](../fetchers/aws/ssm_compliance_summary), [`aws_ssm_patch_compliance`](../fetchers/aws/ssm_patch_compliance), [`azure_aks_cluster_configuration`](../fetchers/azure/aks_cluster_configuration), [`azure_app_service_configuration`](../fetchers/azure/app_service_configuration), [`azure_defender_assessments`](../fetchers/azure/defender_assessments), [`azure_defender_plans`](../fetchers/azure/defender_plans), [`azure_defender_vulnerability_findings`](../fetchers/azure/defender_vulnerability_findings), [`azure_policy_compliance`](../fetchers/azure/policy_compliance), [`azure_resource_inventory`](../fetchers/azure/resource_inventory), [`azure_sql_server_configuration`](../fetchers/azure/sql_server_configuration), [`crowdstrike_spotlight_vulnerabilities`](../fetchers/crowdstrike/spotlight_vulnerabilities), [`gcp_cloud_functions_configuration`](../fetchers/gcp/cloud_functions_configuration), [`gcp_gke_cluster_configuration`](../fetchers/gcp/gke_cluster_configuration), [`gcp_sensitive_data_protection_configuration`](../fetchers/gcp/sensitive_data_protection_configuration), [`github_code_scanning_alerts`](../fetchers/github/code_scanning_alerts), [`github_dependabot_alerts`](../fetchers/github/dependabot_alerts), [`gitlab_build_provenance`](../fetchers/gitlab/build_provenance), [`gitlab_issue_records`](../fetchers/gitlab/issue_records), [`paramify_accepted_vulnerabilities`](../fetchers/paramify/accepted_vulnerabilities), [`paramify_historical_ver_activity`](../fetchers/paramify/historical_ver_activity), [`paramify_vulnerability_detail_report`](../fetchers/paramify/vulnerability_detail_report), [`qualys_scan_coverage`](../fetchers/qualys/scan_coverage), [`qualys_vulnerability_findings`](../fetchers/qualys/vulnerability_findings), [`qualys_vulnerability_remediation`](../fetchers/qualys/vulnerability_remediation), [`sophos_endpoint_protection`](../fetchers/sophos/endpoint_protection), [`sophos_threat_protection_policies`](../fetchers/sophos/threat_protection_policies), [`wiz_attack_surface_findings`](../fetchers/wiz/attack_surface_findings), [`wiz_container_vulnerabilities`](../fetchers/wiz/container_vulnerabilities), [`wiz_infrastructure_vulnerabilities`](../fetchers/wiz/infrastructure_vulnerabilities), [`wiz_posture_issues`](../fetchers/wiz/posture_issues)

#### `KSI-SVC-PRR` — Preventing Residual Risk *(optional at Low)*

> Plans, procedures, and the state of information resources are persistently reviewed after making changes to limit and remove unwanted residual elements that would likely negatively affect the confidentiality, integrity, or availability of federal customer data.

*Controls:* `sc-4`

*4 fetchers:* [`azure_app_service_configuration`](../fetchers/azure/app_service_configuration), [`azure_residual_resources`](../fetchers/azure/residual_resources), [`azure_service_health_advisories`](../fetchers/azure/service_health_advisories), [`azure_sql_managed_instance_configuration`](../fetchers/azure/sql_managed_instance_configuration)

#### `KSI-SVC-RUD` — Removing Unwanted Data *(optional at Low)*

> Unwanted federal customer data is removed promptly when requested by an agency in alignment with customer agreements, including from backups if appropriate; this typically applies when a customer spills information or when a customer seeks to remove information from a service due to a change in usage.

*Controls:* `si-12.3`, `si-18.4`

*2 fetchers:* [`azure_flexible_server_backups`](../fetchers/azure/flexible_server_backups), [`azure_velero_backups`](../fetchers/azure/velero_backups)

#### `KSI-SVC-SIN` — Securing Information

> Information is encrypted or otherwise secured from unwanted access or modification.

*Controls:* `ac-1`, `ac-17.2`, `cp-9.8`, `sc-8`, `sc-8.1`, `sc-13`, `sc-20`, `sc-21`, `sc-22`, `sc-23`, `sc-28`, `sc-28.1`

*88 fetchers:* [`aws_apigateway_tls_enforcement`](../fetchers/aws/apigateway_tls_enforcement), [`aws_athena_encryption_status`](../fetchers/aws/athena_encryption_status), [`aws_backup_vault_encryption`](../fetchers/aws/backup_vault_encryption), [`aws_block_storage_encryption_status`](../fetchers/aws/block_storage_encryption_status), [`aws_client_vpn_endpoints`](../fetchers/aws/client_vpn_endpoints), [`aws_client_vpn_tls`](../fetchers/aws/client_vpn_tls), [`aws_cloudfront_distribution_security`](../fetchers/aws/cloudfront_distribution_security), [`aws_codeartifact_encryption_status`](../fetchers/aws/codeartifact_encryption_status), [`aws_component_ssl_enforcement_status`](../fetchers/aws/component_ssl_enforcement_status), [`aws_direct_connect_vpn`](../fetchers/aws/direct_connect_vpn), [`aws_dms_encryption_status`](../fetchers/aws/dms_encryption_status), [`aws_documentdb_encryption_status`](../fetchers/aws/documentdb_encryption_status), [`aws_dynamodb_encryption_status`](../fetchers/aws/dynamodb_encryption_status), [`aws_ebs_snapshot_status`](../fetchers/aws/ebs_snapshot_status), [`aws_efs_encryption_status`](../fetchers/aws/efs_encryption_status), [`aws_elasticache_encryption_status`](../fetchers/aws/elasticache_encryption_status), [`aws_emr_encryption_status`](../fetchers/aws/emr_encryption_status), [`aws_firehose_encryption_status`](../fetchers/aws/firehose_encryption_status), [`aws_fsx_encryption_status`](../fetchers/aws/fsx_encryption_status), [`aws_glacier_encryption_status`](../fetchers/aws/glacier_encryption_status), [`aws_glue_encryption_status`](../fetchers/aws/glue_encryption_status), [`aws_kafka_encryption_status`](../fetchers/aws/kafka_encryption_status), [`aws_kinesis_encryption_status`](../fetchers/aws/kinesis_encryption_status), [`aws_load_balancer_encryption_status`](../fetchers/aws/load_balancer_encryption_status), [`aws_macie_data_discovery`](../fetchers/aws/macie_data_discovery), [`aws_memorydb_encryption_status`](../fetchers/aws/memorydb_encryption_status), [`aws_neptune_encryption_status`](../fetchers/aws/neptune_encryption_status), [`aws_opensearch_encryption_status`](../fetchers/aws/opensearch_encryption_status), [`aws_rds_encryption_status`](../fetchers/aws/rds_encryption_status), [`aws_rds_tls_configuration`](../fetchers/aws/rds_tls_configuration), [`aws_redshift_encryption_status`](../fetchers/aws/redshift_encryption_status), [`aws_route53_dnssec`](../fetchers/aws/route53_dnssec), [`aws_s3_encryption_status`](../fetchers/aws/s3_encryption_status), [`aws_sagemaker_encryption_status`](../fetchers/aws/sagemaker_encryption_status), [`aws_ses_email_identities`](../fetchers/aws/ses_email_identities), [`aws_sns_encryption_status`](../fetchers/aws/sns_encryption_status), [`aws_sqs_encryption_status`](../fetchers/aws/sqs_encryption_status), [`aws_transfer_tls_enforcement`](../fetchers/aws/transfer_tls_enforcement), [`aws_workspaces`](../fetchers/aws/workspaces), [`azure_ai_hub_configuration`](../fetchers/azure/ai_hub_configuration), [`azure_ai_services_configuration`](../fetchers/azure/ai_services_configuration), [`azure_api_management_configuration`](../fetchers/azure/api_management_configuration), [`azure_app_gateway_backend_tls`](../fetchers/azure/app_gateway_backend_tls), [`azure_app_gateway_tls_listeners`](../fetchers/azure/app_gateway_tls_listeners), [`azure_app_service_configuration`](../fetchers/azure/app_service_configuration), [`azure_container_registry_configuration`](../fetchers/azure/container_registry_configuration), [`azure_container_workloads_configuration`](../fetchers/azure/container_workloads_configuration), [`azure_cosmosdb_configuration`](../fetchers/azure/cosmosdb_configuration), [`azure_data_services_configuration`](../fetchers/azure/data_services_configuration), [`azure_databricks_workspace_configuration`](../fetchers/azure/databricks_workspace_configuration), [`azure_disk_encryption_status`](../fetchers/azure/disk_encryption_status), [`azure_dns_configuration`](../fetchers/azure/dns_configuration), [`azure_entra_sign_in_logs`](../fetchers/azure/entra_sign_in_logs), [`azure_front_door_tls`](../fetchers/azure/front_door_tls), [`azure_function_app_configuration`](../fetchers/azure/function_app_configuration), [`azure_key_vault_configuration`](../fetchers/azure/key_vault_configuration), [`azure_key_vault_key_rotation`](../fetchers/azure/key_vault_key_rotation), [`azure_managed_redis_configuration`](../fetchers/azure/managed_redis_configuration), [`azure_mysql_configuration`](../fetchers/azure/mysql_configuration), [`azure_postgresql_configuration`](../fetchers/azure/postgresql_configuration), [`azure_redis_cache_configuration`](../fetchers/azure/redis_cache_configuration), [`azure_sql_encryption_status`](../fetchers/azure/sql_encryption_status), [`azure_sql_managed_instance_configuration`](../fetchers/azure/sql_managed_instance_configuration), [`azure_sql_managed_instance_encryption`](../fetchers/azure/sql_managed_instance_encryption), [`azure_sql_server_configuration`](../fetchers/azure/sql_server_configuration), [`azure_storage_encryption_status`](../fetchers/azure/storage_encryption_status), [`azure_velero_backups`](../fetchers/azure/velero_backups), [`azure_virtual_wan_configuration`](../fetchers/azure/virtual_wan_configuration), [`azure_vm_hardening_status`](../fetchers/azure/vm_hardening_status), [`azure_vpn_gateway_configuration`](../fetchers/azure/vpn_gateway_configuration), [`gcp_api_gateway_configuration`](../fetchers/gcp/api_gateway_configuration), [`gcp_bigquery_dataset_configuration`](../fetchers/gcp/bigquery_dataset_configuration), [`gcp_cloud_sql_encryption_status`](../fetchers/gcp/cloud_sql_encryption_status), [`gcp_cloud_storage_encryption_status`](../fetchers/gcp/cloud_storage_encryption_status), [`gcp_dns_configuration`](../fetchers/gcp/dns_configuration), [`gcp_firestore_database_configuration`](../fetchers/gcp/firestore_database_configuration), [`gcp_load_balancer_tls_configuration`](../fetchers/gcp/load_balancer_tls_configuration), [`gcp_persistent_disk_encryption_status`](../fetchers/gcp/persistent_disk_encryption_status), [`gcp_pubsub_topic_configuration`](../fetchers/gcp/pubsub_topic_configuration), [`istio_encryption_coverage`](../fetchers/istio/encryption_coverage), [`istio_mesh_security`](../fetchers/istio/mesh_security), `nist_cmvp_module_validation_status`, [`oci_block_volume_encryption`](../fetchers/oci/block_volume_encryption), [`oci_certificates`](../fetchers/oci/certificates), [`oci_compute_instances`](../fetchers/oci/compute_instances), [`oci_data_service_exposure`](../fetchers/oci/data_service_exposure), [`oci_object_storage_buckets`](../fetchers/oci/object_storage_buckets), [`oci_vault_keys`](../fetchers/oci/vault_keys)

#### `KSI-SVC-VCM` — Validating Communications *(optional at Low)*

> The authenticity and integrity of communications between machine-based information resources is persistently validated using automation.

*Controls:* `sc-23`, `si-7.1`

*6 fetchers:* [`aws_route53_resolver_dns_security`](../fetchers/aws/route53_resolver_dns_security), [`azure_app_gateway_backend_tls`](../fetchers/azure/app_gateway_backend_tls), [`azure_app_service_configuration`](../fetchers/azure/app_service_configuration), [`azure_front_door_origins`](../fetchers/azure/front_door_origins), [`istio_mesh_security`](../fetchers/istio/mesh_security), [`oci_certificates`](../fetchers/oci/certificates)

#### `KSI-SVC-VRI` — Validating Resource Integrity

> Use cryptographic methods to validate the integrity of machine-based information resources.

*Controls:* `cm-2.2`, `cm-8.3`, `sc-13`, `sc-23`, `si-7`, `si-7.1`, `sr-10`

*17 fetchers:* [`aws_s3_ecr_integrity`](../fetchers/aws/s3_ecr_integrity), [`azure_container_registry_configuration`](../fetchers/azure/container_registry_configuration), [`azure_container_workloads_configuration`](../fetchers/azure/container_workloads_configuration), [`azure_devops_pipelines`](../fetchers/azure/devops_pipelines), [`azure_vm_hardening_status`](../fetchers/azure/vm_hardening_status), [`gcp_binary_authorization_policy`](../fetchers/gcp/binary_authorization_policy), [`gcp_cloud_build`](../fetchers/gcp/cloud_build), [`gcp_cloud_run_services`](../fetchers/gcp/cloud_run_services), [`gcp_compute_instance_configuration`](../fetchers/gcp/compute_instance_configuration), [`gcp_gke_cluster_configuration`](../fetchers/gcp/gke_cluster_configuration), [`github_branch_protection`](../fetchers/github/branch_protection), [`github_image_signing`](../fetchers/github/image_signing), [`github_release_integrity`](../fetchers/github/release_integrity), [`gitlab_build_provenance`](../fetchers/gitlab/build_provenance), `nist_cmvp_module_validation_status`, [`oci_compute_instances`](../fetchers/oci/compute_instances), [`wiz_file_integrity_monitoring`](../fetchers/wiz/file_integrity_monitoring)

### MLA — Monitoring, Logging, and Auditing  (5/5)

#### `KSI-MLA-ALA` — Authorizing Log Access *(optional at Low)*

> A least-privileged, role and attribute-based, and just-in-time access authorization model is used and persistently reviewed for access to log data based on organizationally defined data sensitivity.

*Controls:* `si-11`

*4 fetchers:* [`azure_log_analytics_workspaces`](../fetchers/azure/log_analytics_workspaces), [`azure_rbac_role_assignments`](../fetchers/azure/rbac_role_assignments), [`azure_resource_locks`](../fetchers/azure/resource_locks), [`splunk_role_index_access`](../fetchers/splunk/role_index_access)

#### `KSI-MLA-EVC` — Evaluating Configurations

> The configuration of machine-based information resources, especially infrastructure as code, is persistently evaluated and tested.

*Controls:* `ca-7`, `cm-2`, `cm-6`, `si-7.7`

*14 fetchers:* [`aws_cloudformation_drift`](../fetchers/aws/cloudformation_drift), [`aws_config_conformance_packs`](../fetchers/aws/config_conformance_packs), [`aws_config_monitoring`](../fetchers/aws/config_monitoring), [`azure_policy_assignments`](../fetchers/azure/policy_assignments), [`azure_policy_compliance`](../fetchers/azure/policy_compliance), [`azure_resource_inventory`](../fetchers/azure/resource_inventory), [`checkov_bicep`](../fetchers/checkov/bicep), [`checkov_kubernetes`](../fetchers/checkov/kubernetes), [`checkov_terraform`](../fetchers/checkov/terraform), [`datadog_infra_agent_checks`](../fetchers/datadog/infra_agent_checks), [`github_code_scanning_alerts`](../fetchers/github/code_scanning_alerts), [`oci_cloud_guard_posture`](../fetchers/oci/cloud_guard_posture), [`wiz_cloud_configuration_posture`](../fetchers/wiz/cloud_configuration_posture), [`wiz_host_configuration_posture`](../fetchers/wiz/host_configuration_posture)

#### `KSI-MLA-LET` — Logging Event Types

> A list of information resources and event types that will be logged, monitored, and audited is maintained and persistently reviewed to ensure these activities occur.

*Controls:* `ac-2.4`, `ac-6.9`, `ac-17.1`, `ac-20.1`, `au-2`, `au-7.1`, `au-12`, `si-4.4`, `si-4.5`, `si-7.7`

*35 fetchers:* [`aws_route53_resolver_dns_security`](../fetchers/aws/route53_resolver_dns_security), [`aws_vpc_flow_logs`](../fetchers/aws/vpc_flow_logs), [`azure_ai_hub_configuration`](../fetchers/azure/ai_hub_configuration), [`azure_ai_services_configuration`](../fetchers/azure/ai_services_configuration), [`azure_app_service_configuration`](../fetchers/azure/app_service_configuration), [`azure_bastion_configuration`](../fetchers/azure/bastion_configuration), [`azure_container_workloads_configuration`](../fetchers/azure/container_workloads_configuration), [`azure_data_services_configuration`](../fetchers/azure/data_services_configuration), [`azure_devops_audit_streams`](../fetchers/azure/devops_audit_streams), [`azure_diagnostic_settings`](../fetchers/azure/diagnostic_settings), [`azure_dns_resolver_policy`](../fetchers/azure/dns_resolver_policy), [`azure_entra_diagnostic_settings`](../fetchers/azure/entra_diagnostic_settings), [`azure_entra_sign_in_logs`](../fetchers/azure/entra_sign_in_logs), [`azure_firewall_configuration`](../fetchers/azure/firewall_configuration), [`azure_front_door_waf_coverage`](../fetchers/azure/front_door_waf_coverage), [`azure_key_vault_configuration`](../fetchers/azure/key_vault_configuration), [`azure_mysql_configuration`](../fetchers/azure/mysql_configuration), [`azure_network_flow_logs`](../fetchers/azure/network_flow_logs), [`azure_postgresql_configuration`](../fetchers/azure/postgresql_configuration), [`azure_redis_cache_configuration`](../fetchers/azure/redis_cache_configuration), [`azure_resource_diagnostic_settings`](../fetchers/azure/resource_diagnostic_settings), [`azure_sentinel_data_sources`](../fetchers/azure/sentinel_data_sources), [`azure_service_log_records`](../fetchers/azure/service_log_records), [`azure_sql_managed_instance_configuration`](../fetchers/azure/sql_managed_instance_configuration), [`azure_sql_server_configuration`](../fetchers/azure/sql_server_configuration), [`datadog_log_indexes`](../fetchers/datadog/log_indexes), [`datadog_log_pipelines`](../fetchers/datadog/log_pipelines), [`github_audit_log`](../fetchers/github/audit_log), [`keycloak_admin_events`](../fetchers/keycloak/admin_events), [`keycloak_realm_security`](../fetchers/keycloak/realm_security), [`oci_audit_logging_events`](../fetchers/oci/audit_logging_events), [`oci_network_exposure`](../fetchers/oci/network_exposure), [`oci_object_storage_buckets`](../fetchers/oci/object_storage_buckets), [`splunk_data_inputs`](../fetchers/splunk/data_inputs), [`splunk_log_source_freshness`](../fetchers/splunk/log_source_freshness)

#### `KSI-MLA-OSM` — Operating SIEM Capability

> A Security Information and Event Management (SIEM) or similar system(s) is used and persistently reviewed for centralized, tamper-resistant logging of events, activities, and changes.

*Controls:* `ac-17.1`, `ac-20.1`, `au-2`, `au-3`, `au-3.1`, `au-4`, `au-5`, `au-6.1`, `au-6.3`, `au-7`, `au-7.1`, `au-8`, `au-9`, `au-11`, `ir-4.1`, `si-4.2`, `si-4.4`, `si-7.7`

*26 fetchers:* [`alertmanager_alert_delivery`](../fetchers/alertmanager/alert_delivery), [`aws_cloudtrail_configuration`](../fetchers/aws/cloudtrail_configuration), [`aws_securityhub_fsbp_findings`](../fetchers/aws/securityhub_fsbp_findings), [`aws_securityhub_status`](../fetchers/aws/securityhub_status), [`azure_diagnostic_settings`](../fetchers/azure/diagnostic_settings), [`azure_entra_diagnostic_settings`](../fetchers/azure/entra_diagnostic_settings), [`azure_log_analytics_deletion_rights`](../fetchers/azure/log_analytics_deletion_rights), [`azure_log_analytics_workspaces`](../fetchers/azure/log_analytics_workspaces), [`azure_log_storage_immutability`](../fetchers/azure/log_storage_immutability), [`azure_network_flow_logs`](../fetchers/azure/network_flow_logs), [`azure_resource_diagnostic_settings`](../fetchers/azure/resource_diagnostic_settings), [`azure_sentinel_analytics_rules`](../fetchers/azure/sentinel_analytics_rules), [`azure_sentinel_data_sources`](../fetchers/azure/sentinel_data_sources), [`azure_service_log_records`](../fetchers/azure/service_log_records), [`datadog_log_archives`](../fetchers/datadog/log_archives), [`datadog_siem_configuration`](../fetchers/datadog/siem_configuration), [`datadog_siem_detection_rules`](../fetchers/datadog/siem_detection_rules), [`gcp_cloud_logging_configuration`](../fetchers/gcp/cloud_logging_configuration), [`github_audit_log`](../fetchers/github/audit_log), [`oci_audit_logging_events`](../fetchers/oci/audit_logging_events), [`splunk_alert_rules`](../fetchers/splunk/alert_rules), [`splunk_index_activity`](../fetchers/splunk/index_activity), [`splunk_index_retention`](../fetchers/splunk/index_retention), [`splunk_log_source_freshness`](../fetchers/splunk/log_source_freshness), [`wiz_file_integrity_monitoring`](../fetchers/wiz/file_integrity_monitoring), [`wiz_threat_detections`](../fetchers/wiz/threat_detections)

#### `KSI-MLA-RVL` — Reviewing Logs

> Logs are persistently reviewed and audited.

*Controls:* `ac-2.4`, `ac-6.9`, `au-2`, `au-6`, `au-6.1`, `si-4`, `si-4.4`

*20 fetchers:* [`aws_cloudwatch_high_availability`](../fetchers/aws/cloudwatch_high_availability), [`aws_guard_duty`](../fetchers/aws/guard_duty), [`aws_guard_duty_findings`](../fetchers/aws/guard_duty_findings), [`azure_activity_log_alerts`](../fetchers/azure/activity_log_alerts), [`azure_alert_rules`](../fetchers/azure/alert_rules), [`azure_defender_plans`](../fetchers/azure/defender_plans), [`azure_log_analytics_query_audit`](../fetchers/azure/log_analytics_query_audit), [`azure_monitor_fired_alerts`](../fetchers/azure/monitor_fired_alerts), [`azure_sentinel_analytics_rules`](../fetchers/azure/sentinel_analytics_rules), [`azure_sentinel_automation_rules`](../fetchers/azure/sentinel_automation_rules), [`azure_sentinel_incidents`](../fetchers/azure/sentinel_incidents), [`azure_sentinel_playbooks`](../fetchers/azure/sentinel_playbooks), [`crowdstrike_detections`](../fetchers/crowdstrike/detections), [`datadog_monitors_list`](../fetchers/datadog/monitors_list), [`datadog_siem_detection_rules`](../fetchers/datadog/siem_detection_rules), [`datadog_siem_signals`](../fetchers/datadog/siem_signals), [`sentinelone_activities`](../fetchers/sentinelone/activities), [`sentinelone_cloud_detection_rules`](../fetchers/sentinelone/cloud_detection_rules), [`splunk_alert_delivery`](../fetchers/splunk/alert_delivery), [`splunk_alert_rules`](../fetchers/splunk/alert_rules)

### IAM — Identity and Access Management  (6/6)

#### `KSI-IAM-AAM` — Automating Account Management

> The lifecycle and privileges of all accounts, roles, and groups are securely managed using automation.

*Controls:* `ac-2.2`, `ac-2.3`, `ac-2.13`, `ac-6.7`, `ia-4.4`, `ia-12`, `ia-12.2`, `ia-12.3`, `ia-12.5`

*13 fetchers:* [`aws_iam_identity_center`](../fetchers/aws/iam_identity_center), [`aws_lambda_scheduled_cleanup`](../fetchers/aws/lambda_scheduled_cleanup), [`azure_devops_identities`](../fetchers/azure/devops_identities), [`azure_entra_access_reviews`](../fetchers/azure/entra_access_reviews), [`azure_entra_dormant_identities`](../fetchers/azure/entra_dormant_identities), [`azure_entra_groups`](../fetchers/azure/entra_groups), [`github_access_review`](../fetchers/github/access_review), [`gitlab_access_tickets`](../fetchers/gitlab/access_tickets), [`keycloak_admin_events`](../fetchers/keycloak/admin_events), [`kubernetes_keycloak_bootstrap`](../fetchers/kubernetes/keycloak_bootstrap), [`okta_automated_account_management`](../fetchers/okta/automated_account_management), [`rippling_all_employees`](../fetchers/rippling/all_employees), [`rippling_current_employees`](../fetchers/rippling/current_employees)

#### `KSI-IAM-APM` — Adopting Passwordless Methods

> Secure passwordless methods are used for user authentication and authorization when feasible, otherwise strong passwords with phishing-resistant MFA is used.

*Controls:* `ac-3`, `ia-5.1`, `ia-5.2`, `ia-5.6`, `ia-6`, `ac-2`, `ia-2`, `ia-2.1`, `ia-2.2`, `ia-2.8`, `ia-5`, `ia-8`, `sc-23`

*24 fetchers:* [`aws_iam_mfa_status`](../fetchers/aws/iam_mfa_status), [`aws_iam_password_policy`](../fetchers/aws/iam_password_policy), [`aws_iam_users_groups`](../fetchers/aws/iam_users_groups), [`azure_entra_authentication_policy`](../fetchers/azure/entra_authentication_policy), [`azure_entra_conditional_access_policies`](../fetchers/azure/entra_conditional_access_policies), [`azure_entra_emergency_accounts`](../fetchers/azure/entra_emergency_accounts), [`azure_entra_mfa_status`](../fetchers/azure/entra_mfa_status), [`azure_entra_sign_in_logs`](../fetchers/azure/entra_sign_in_logs), [`azure_entra_sign_ins`](../fetchers/azure/entra_sign_ins), [`azure_postgresql_configuration`](../fetchers/azure/postgresql_configuration), [`azure_sql_managed_instance_configuration`](../fetchers/azure/sql_managed_instance_configuration), [`azure_sql_server_configuration`](../fetchers/azure/sql_server_configuration), [`azure_vm_hardening_status`](../fetchers/azure/vm_hardening_status), [`gcp_compute_instance_configuration`](../fetchers/gcp/compute_instance_configuration), [`gcp_identity_platform_configuration`](../fetchers/gcp/identity_platform_configuration), [`github_org_security_settings`](../fetchers/github/org_security_settings), [`gitlab_access_tickets`](../fetchers/gitlab/access_tickets), [`keycloak_realm_security`](../fetchers/keycloak/realm_security), [`oci_iam_password_policy`](../fetchers/oci/iam_password_policy), [`oci_iam_users_credentials`](../fetchers/oci/iam_users_credentials), [`okta_authenticators`](../fetchers/okta/authenticators), [`okta_passwordless_authentication`](../fetchers/okta/passwordless_authentication), [`okta_phishing_resistant_mfa`](../fetchers/okta/phishing_resistant_mfa), [`sentinelone_user_config`](../fetchers/sentinelone/user_config)

#### `KSI-IAM-ELP` — Ensuring Least Privilege

> Identity and access management measures are used and persistently reviewed to ensure each user or device can only access the resources they need.

*Controls:* `ac-2.5`, `ac-2.6`, `ac-3`, `ac-4`, `ac-6`, `ac-12`, `ac-14`, `ac-17`, `ac-17.1`, `ac-17.2`, `ac-17.3`, `ac-20`, `ac-20.1`, `cm-2.7`, `cm-9`, `ia-2`, `ia-3`, `ia-4`, `ia-4.4`, `ia-5.2`, `ia-5.6`, `ia-11`, `ps-2`, `ps-3`, `ps-4`, `ps-5`, `ps-6`, `sc-4`, `sc-20`, `sc-21`, `sc-22`, `sc-23`, `sc-39`, `si-3`

*42 fetchers:* [`aws_access_analyzer_findings`](../fetchers/aws/access_analyzer_findings), [`aws_iam_policies`](../fetchers/aws/iam_policies), [`aws_iam_role_detail`](../fetchers/aws/iam_role_detail), [`aws_iam_roles`](../fetchers/aws/iam_roles), [`aws_iam_users_groups`](../fetchers/aws/iam_users_groups), [`aws_organizations_scp`](../fetchers/aws/organizations_scp), [`aws_workspaces`](../fetchers/aws/workspaces), [`azure_aks_cluster_configuration`](../fetchers/azure/aks_cluster_configuration), [`azure_container_registry_configuration`](../fetchers/azure/container_registry_configuration), [`azure_data_services_configuration`](../fetchers/azure/data_services_configuration), [`azure_devops_permissions`](../fetchers/azure/devops_permissions), [`azure_entra_access_reviews`](../fetchers/azure/entra_access_reviews), [`azure_entra_conditional_access_policies`](../fetchers/azure/entra_conditional_access_policies), [`azure_entra_dormant_identities`](../fetchers/azure/entra_dormant_identities), [`azure_entra_pim_assignments`](../fetchers/azure/entra_pim_assignments), [`azure_entra_privileged_roles`](../fetchers/azure/entra_privileged_roles), [`azure_entra_service_principals`](../fetchers/azure/entra_service_principals), [`azure_key_vault_configuration`](../fetchers/azure/key_vault_configuration), [`azure_managed_identity_configuration`](../fetchers/azure/managed_identity_configuration), [`azure_rbac_custom_roles`](../fetchers/azure/rbac_custom_roles), [`azure_rbac_role_assignments`](../fetchers/azure/rbac_role_assignments), [`gcp_access_context_manager_levels`](../fetchers/gcp/access_context_manager_levels), [`gcp_api_gateway_configuration`](../fetchers/gcp/api_gateway_configuration), [`gcp_api_keys_inventory`](../fetchers/gcp/api_keys_inventory), [`gcp_bigquery_dataset_configuration`](../fetchers/gcp/bigquery_dataset_configuration), [`gcp_gke_cluster_configuration`](../fetchers/gcp/gke_cluster_configuration), [`gcp_iam_custom_roles`](../fetchers/gcp/iam_custom_roles), [`gcp_iam_policy_bindings`](../fetchers/gcp/iam_policy_bindings), [`gcp_iam_service_accounts`](../fetchers/gcp/iam_service_accounts), [`gcp_iap_configuration`](../fetchers/gcp/iap_configuration), [`github_access_review`](../fetchers/github/access_review), [`github_org_security_settings`](../fetchers/github/org_security_settings), [`gitlab_access_tickets`](../fetchers/gitlab/access_tickets), [`istio_mesh_security`](../fetchers/istio/mesh_security), [`jira_access_roles`](../fetchers/jira/access_roles), [`keycloak_realm_security`](../fetchers/keycloak/realm_security), [`oci_bastion_sessions`](../fetchers/oci/bastion_sessions), [`oci_iam_policies`](../fetchers/oci/iam_policies), [`oci_iam_users_credentials`](../fetchers/oci/iam_users_credentials), [`oci_object_storage_buckets`](../fetchers/oci/object_storage_buckets), [`okta_least_privilege`](../fetchers/okta/least_privilege), [`sentinelone_user_config`](../fetchers/sentinelone/user_config)

#### `KSI-IAM-JIT` — Authorizing Just-in-Time

> A least-privileged, role and attribute-based, and just-in-time security authorization model is used and persistently reviewed for all user and non-user accounts and services.

*Controls:* `ac-2`, `ac-2.1`, `ac-2.2`, `ac-2.3`, `ac-2.4`, `ac-2.6`, `ac-3`, `ac-4`, `ac-5`, `ac-6`, `ac-6.1`, `ac-6.2`, `ac-6.5`, `ac-6.7`, `ac-6.9`, `ac-6.10`, `ac-7`, `ac-20.1`, `ac-17`, `au-9.4`, `cm-5`, `cm-7`, `cm-7.2`, `cm-7.5`, `cm-9`, `ia-4`, `ia-4.4`, `ia-7`, `ps-2`, `ps-3`, `ps-4`, `ps-5`, `ps-6`, `ps-9`, `ra-5.5`, `sc-2`, `sc-23`, `sc-39`

*12 fetchers:* [`aws_iam_identity_center`](../fetchers/aws/iam_identity_center), [`aws_workspaces`](../fetchers/aws/workspaces), [`azure_devops_identities`](../fetchers/azure/devops_identities), [`azure_entra_conditional_access_policies`](../fetchers/azure/entra_conditional_access_policies), [`azure_entra_pim_assignments`](../fetchers/azure/entra_pim_assignments), [`azure_pim_activations`](../fetchers/azure/pim_activations), [`azure_rbac_role_assignments`](../fetchers/azure/rbac_role_assignments), [`gcp_access_context_manager_levels`](../fetchers/gcp/access_context_manager_levels), [`gitlab_access_tickets`](../fetchers/gitlab/access_tickets), [`gitlab_project_settings`](../fetchers/gitlab/project_settings), [`oci_bastion_sessions`](../fetchers/oci/bastion_sessions), [`okta_just_in_time_authorization`](../fetchers/okta/just_in_time_authorization)

#### `KSI-IAM-SNU` — Securing Non-User Authentication

> Appropriately secure authentication methods are used and persistently reviewed for non-user accounts and services.

*Controls:* `ac-2`, `ac-2.2`, `ac-4`, `ac-6.5`, `ia-3`, `ia-5.2`, `ra-5.5`

*27 fetchers:* [`aws_eks_least_privilege`](../fetchers/aws/eks_least_privilege), [`aws_iam_role_detail`](../fetchers/aws/iam_role_detail), [`aws_iam_roles`](../fetchers/aws/iam_roles), [`azure_ai_hub_configuration`](../fetchers/azure/ai_hub_configuration), [`azure_ai_services_configuration`](../fetchers/azure/ai_services_configuration), [`azure_aks_cluster_configuration`](../fetchers/azure/aks_cluster_configuration), [`azure_app_service_configuration`](../fetchers/azure/app_service_configuration), [`azure_cosmosdb_configuration`](../fetchers/azure/cosmosdb_configuration), [`azure_data_services_configuration`](../fetchers/azure/data_services_configuration), [`azure_entra_app_registrations`](../fetchers/azure/entra_app_registrations), [`azure_entra_service_principals`](../fetchers/azure/entra_service_principals), [`azure_entra_sign_in_logs`](../fetchers/azure/entra_sign_in_logs), [`azure_managed_identity_configuration`](../fetchers/azure/managed_identity_configuration), [`azure_managed_redis_configuration`](../fetchers/azure/managed_redis_configuration), [`azure_redis_cache_configuration`](../fetchers/azure/redis_cache_configuration), [`azure_service_log_records`](../fetchers/azure/service_log_records), [`gcp_api_keys_inventory`](../fetchers/gcp/api_keys_inventory), [`gcp_gke_cluster_configuration`](../fetchers/gcp/gke_cluster_configuration), [`gcp_iam_service_accounts`](../fetchers/gcp/iam_service_accounts), [`gcp_workload_identity_pools`](../fetchers/gcp/workload_identity_pools), [`github_actions_security`](../fetchers/github/actions_security), [`github_non_user_credentials`](../fetchers/github/non_user_credentials), [`gitlab_project_settings`](../fetchers/gitlab/project_settings), [`oci_iam_policies`](../fetchers/oci/iam_policies), [`oci_iam_users_credentials`](../fetchers/oci/iam_users_credentials), [`okta_non_user_accounts_authentication`](../fetchers/okta/non_user_accounts_authentication), [`wiz_tenant_security_settings`](../fetchers/wiz/tenant_security_settings)

#### `KSI-IAM-SUS` — Responding to Suspicious Activity

> Accounts with privileged access are disabled or otherwise secured in response to suspicious activity.

*Controls:* `ac-2`, `ac-2.1`, `ac-2.3`, `ac-2.13`, `ac-7`, `ps-4`, `ps-8`

*12 fetchers:* [`aws_cloudwatch_detections`](../fetchers/aws/cloudwatch_detections), [`azure_entra_conditional_access_policies`](../fetchers/azure/entra_conditional_access_policies), [`azure_entra_risky_users`](../fetchers/azure/entra_risky_users), [`azure_entra_sign_ins`](../fetchers/azure/entra_sign_ins), [`azure_sentinel_automation_rules`](../fetchers/azure/sentinel_automation_rules), [`azure_sentinel_incidents`](../fetchers/azure/sentinel_incidents), [`azure_sentinel_playbooks`](../fetchers/azure/sentinel_playbooks), [`github_audit_log`](../fetchers/github/audit_log), [`keycloak_admin_events`](../fetchers/keycloak/admin_events), [`keycloak_realm_security`](../fetchers/keycloak/realm_security), [`okta_suspicious_activity_management`](../fetchers/okta/suspicious_activity_management), [`wiz_threat_detections`](../fetchers/wiz/threat_detections)

### CMT — Change Management  (3/3)

#### `KSI-CMT-LMC` — Logging Changes

> Modifications to the cloud service offering are logged and monitored.

*Controls:* `au-2`, `cm-3`, `cm-3.2`, `cm-4.2`, `cm-6`, `cm-8.3`, `ma-2`

*24 fetchers:* [`aws_cloudtrail_configuration`](../fetchers/aws/cloudtrail_configuration), [`aws_config_monitoring`](../fetchers/aws/config_monitoring), [`aws_detect_new_aws_resource`](../fetchers/aws/detect_new_aws_resource), [`aws_eks_update_events`](../fetchers/aws/eks_update_events), [`azure_activity_log_alerts`](../fetchers/azure/activity_log_alerts), [`azure_change_work_items`](../comparators/azure/change_work_items), [`azure_devops_work_items`](../fetchers/azure/devops_work_items), [`azure_diagnostic_settings`](../fetchers/azure/diagnostic_settings), [`azure_pim_activations`](../fetchers/azure/pim_activations), [`crowdstrike_filevantage`](../fetchers/crowdstrike/filevantage), [`gcp_cloud_logging_configuration`](../fetchers/gcp/cloud_logging_configuration), [`github_branch_protection`](../fetchers/github/branch_protection), [`github_deployment_controls`](../fetchers/github/deployment_controls), [`github_pull_request_checks`](../fetchers/github/pull_request_checks), [`github_significant_change_notifications`](../fetchers/github/significant_change_notifications), [`gitlab_build_provenance`](../fetchers/gitlab/build_provenance), [`gitlab_issue_records`](../fetchers/gitlab/issue_records), [`gitlab_merge_request_sast_results`](../fetchers/gitlab/merge_request_sast_results), [`gitlab_merge_request_summary`](../fetchers/gitlab/merge_request_summary), [`gitlab_project_settings`](../fetchers/gitlab/project_settings), [`gitlab_significant_change_notifications`](../fetchers/gitlab/significant_change_notifications), [`jira_audit_records`](../fetchers/jira/audit_records), [`jira_change_requests`](../fetchers/jira/change_requests), [`jira_site_inventory`](../fetchers/jira/site_inventory)

#### `KSI-CMT-RMV` — Redeploying vs Modifying

> Changes to machine-based information resources are executed through the redeployment of version controlled resources rather than direct modification wherever reasonable.

*Controls:* `cm-2`, `cm-3`, `cm-5`, `cm-6`, `cm-7`, `cm-8.1`, `si-3`

*12 fetchers:* [`aws_cloudformation_drift`](../fetchers/aws/cloudformation_drift), [`aws_codepipeline_config`](../fetchers/aws/codepipeline_config), [`azure_app_service_deployments`](../fetchers/azure/app_service_deployments), [`azure_change_provenance`](../fetchers/azure/change_provenance), [`azure_change_work_items`](../comparators/azure/change_work_items), [`azure_container_workloads_configuration`](../fetchers/azure/container_workloads_configuration), [`azure_devops_pipelines`](../fetchers/azure/devops_pipelines), [`gcp_cloud_build`](../fetchers/gcp/cloud_build), [`github_deployment_controls`](../fetchers/github/deployment_controls), [`github_workflow_runs`](../fetchers/github/workflow_runs), [`gitlab_build_provenance`](../fetchers/gitlab/build_provenance), [`gitlab_ci_cd_pipeline_config`](../fetchers/gitlab/ci_cd_pipeline_config)

#### `KSI-CMT-RVP` — Reviewing Change Procedures

> The effectiveness of documented change management procedures is persistently reviewed.

*Controls:* `cm-3`, `cm-3.2`, `cm-3.4`, `cm-5`, `cm-7.1`, `cm-9`

*1 fetcher:* [`azure_devops_work_items`](../fetchers/azure/devops_work_items)

#### `KSI-CMT-VTD` — Validating Throughout Deployment

> Persistent testing and validation of changes throughout deployment is automated.

*Controls:* `cm-3`, `cm-3.2`, `cm-4.2`, `si-2`

*14 fetchers:* [`aws_codebuild_pipeline_config`](../fetchers/aws/codebuild_pipeline_config), [`aws_codepipeline_config`](../fetchers/aws/codepipeline_config), [`azure_devops_pipelines`](../fetchers/azure/devops_pipelines), [`gcp_cloud_build`](../fetchers/gcp/cloud_build), [`github_actions_security`](../fetchers/github/actions_security), [`github_branch_protection`](../fetchers/github/branch_protection), [`github_deployment_controls`](../fetchers/github/deployment_controls), [`github_pull_request_checks`](../fetchers/github/pull_request_checks), [`github_workflow_runs`](../fetchers/github/workflow_runs), [`gitlab_build_provenance`](../fetchers/gitlab/build_provenance), [`gitlab_ci_cd_pipeline_config`](../fetchers/gitlab/ci_cd_pipeline_config), [`gitlab_merge_request_sast_results`](../fetchers/gitlab/merge_request_sast_results), [`gitlab_project_settings`](../fetchers/gitlab/project_settings), [`wiz_code_findings`](../fetchers/wiz/code_findings)

### RPL — Recovery Planning  (2/2)

#### `KSI-RPL-ABO` — Aligning Backups with Objectives

> The alignment of machine-based information resource backups with defined recovery objectives is persistently reviewed.

*Controls:* `cm-2.3`, `cp-6`, `cp-9`, `cp-10`, `cp-10.2`, `si-12`

*22 fetchers:* [`aws_backup_recovery_high_availability`](../fetchers/aws/backup_recovery_high_availability), [`aws_backup_validation`](../fetchers/aws/backup_validation), [`aws_backup_vault_encryption`](../fetchers/aws/backup_vault_encryption), [`aws_dlm_lifecycle_policies`](../fetchers/aws/dlm_lifecycle_policies), [`aws_dynamodb_pitr_status`](../fetchers/aws/dynamodb_pitr_status), [`aws_ebs_snapshot_status`](../fetchers/aws/ebs_snapshot_status), [`azure_app_service_backups`](../fetchers/azure/app_service_backups), [`azure_backup_recovery_status`](../fetchers/azure/backup_recovery_status), [`azure_backup_vault_protection`](../fetchers/azure/backup_vault_protection), [`azure_cosmosdb_configuration`](../fetchers/azure/cosmosdb_configuration), [`azure_dns_configuration`](../fetchers/azure/dns_configuration), [`azure_flexible_server_backups`](../fetchers/azure/flexible_server_backups), [`azure_mysql_configuration`](../fetchers/azure/mysql_configuration), [`azure_postgresql_configuration`](../fetchers/azure/postgresql_configuration), [`azure_resource_locks`](../fetchers/azure/resource_locks), [`azure_sql_managed_instance_backups`](../fetchers/azure/sql_managed_instance_backups), [`azure_storage_encryption_status`](../fetchers/azure/storage_encryption_status), [`azure_velero_backups`](../fetchers/azure/velero_backups), [`gcp_cloud_sql_backup_configuration`](../fetchers/gcp/cloud_sql_backup_configuration), [`gcp_cloud_sql_encryption_status`](../fetchers/gcp/cloud_sql_encryption_status), [`gcp_cloud_storage_encryption_status`](../fetchers/gcp/cloud_storage_encryption_status), [`gcp_firestore_database_configuration`](../fetchers/gcp/firestore_database_configuration)

#### `KSI-RPL-ARP` — Aligning Recovery Plan

> The alignment of recovery plans with defined recovery objectives is persistently reviewed.

*Controls:* `cp-2`, `cp-2.1`, `cp-2.3`, `cp-4.1`, `cp-6`, `cp-6.1`, `cp-6.3`, `cp-7`, `cp-7.1`, `cp-7.2`, `cp-7.3`, `cp-8`, `cp-8.1`, `cp-8.2`, `cp-10`, `cp-10.2`

*2 fetchers:* [`azure_flexible_server_backups`](../fetchers/azure/flexible_server_backups), [`azure_velero_backups`](../fetchers/azure/velero_backups)

#### `KSI-RPL-RRO` — Reviewing Recovery Objectives

> The desired Recovery Time Objectives (RTO) and Recovery Point Objectives (RPO) are defined and persistently reviewed for alignment with the provider's business needs and capabilities.

*Controls:* `cp-2.3`, `cp-10`

*4 fetchers:* [`azure_backup_recovery_status`](../fetchers/azure/backup_recovery_status), [`azure_service_availability`](../fetchers/azure/service_availability), [`azure_sql_managed_instance_backups`](../fetchers/azure/sql_managed_instance_backups), [`servicenow_rro`](../fetchers/servicenow/rro)

#### `KSI-RPL-TRC` — Testing Recovery Capabilities

> The capability to recover from incidents and contingencies aligned with defined recovery objectives is persistently tested.

*Controls:* `cp-2.1`, `cp-2.3`, `cp-4`, `cp-4.1`, `cp-6`, `cp-6.1`, `cp-9.1`, `cp-10`, `ir-3`, `ir-3.2`

*9 fetchers:* [`azure_backup_recovery_status`](../fetchers/azure/backup_recovery_status), [`azure_dns_configuration`](../fetchers/azure/dns_configuration), [`azure_flexible_server_backups`](../fetchers/azure/flexible_server_backups), [`azure_front_door_origins`](../fetchers/azure/front_door_origins), [`azure_service_availability`](../fetchers/azure/service_availability), [`azure_sql_managed_instance_backups`](../fetchers/azure/sql_managed_instance_backups), [`azure_velero_backups`](../fetchers/azure/velero_backups), [`jira_remediation_items`](../fetchers/jira/remediation_items), [`servicenow_rro`](../fetchers/servicenow/rro)

### PIY — Policy and Inventory  (1/1)

#### `KSI-PIY-GIV` — Generating Inventories

> Authoritative sources are used to automatically generate real-time inventories of all information resources when needed.

*Controls:* `cm-2.2`, `cm-7.5`, `cm-8`, `cm-8.1`, `cm-12`, `cm-12.1`, `cp-2.8`

*27 fetchers:* [`aws_config_inventory`](../fetchers/aws/config_inventory), [`aws_detect_new_aws_resource`](../fetchers/aws/detect_new_aws_resource), [`aws_resource_inventory`](../fetchers/aws/resource_inventory), [`azure_asset_inventory`](../fetchers/azure/asset_inventory), [`azure_entra_service_principals`](../fetchers/azure/entra_service_principals), [`azure_resource_inventory`](../fetchers/azure/resource_inventory), [`azure_sql_managed_instance_configuration`](../fetchers/azure/sql_managed_instance_configuration), [`azure_storage_encryption_status`](../fetchers/azure/storage_encryption_status), [`crowdstrike_host_inventory`](../fetchers/crowdstrike/host_inventory), [`crowdstrike_hosts`](../fetchers/crowdstrike/hosts), [`datadog_agent_hosts`](../fetchers/datadog/agent_hosts), [`datadog_apm_services`](../fetchers/datadog/apm_services), [`datadog_containers`](../fetchers/datadog/containers), [`gcp_cloud_asset_inventory`](../fetchers/gcp/cloud_asset_inventory), [`gcp_sensitive_data_protection_configuration`](../fetchers/gcp/sensitive_data_protection_configuration), [`github_repository_inventory`](../fetchers/github/repository_inventory), [`gitlab_project_summary`](../fetchers/gitlab/project_summary), [`k8s_eks_pod_inventory`](../fetchers/k8s/eks_pod_inventory), [`qualys_host_inventory`](../fetchers/qualys/host_inventory), [`rippling_devices`](../fetchers/rippling/devices), [`sentinelone_agents`](../fetchers/sentinelone/agents), [`sentinelone_xdr_assets`](../fetchers/sentinelone/xdr_assets), [`servicenow_cmdb_summary`](../fetchers/servicenow/cmdb_summary), [`sophos_endpoint_inventory`](../fetchers/sophos/endpoint_inventory), [`splunk_inventory`](../fetchers/splunk/inventory), [`wiz_inventory`](../fetchers/wiz/inventory), [`wiz_scan_coverage`](../fetchers/wiz/scan_coverage)

#### `KSI-PIY-RES` — Reviewing Executive Support

> Executive support for achieving the provider's security goals is persistently reviewed and demonstrated.

*1 fetcher:* [`azure_devops_work_items`](../fetchers/azure/devops_work_items)

#### `KSI-PIY-RIS` — Reviewing Investments in Security

> The effectiveness of the provider's investments in achieving security goals is persistently reviewed.

*Controls:* `ac-5`, `ca-2`, `cp-2.1`, `cp-4.1`, `ir-3.2`, `pm-3`, `sa-2`, `sa-3`, `sr-2.1`

*2 fetchers:* [`azure_security_spend`](../fetchers/azure/security_spend), [`paramify_validator_results`](../fetchers/paramify/validator_results)

#### `KSI-PIY-RSD` — Reviewing Security in the SDLC

> The effectiveness of building security and privacy considerations into the Software Development Lifecycle and aligning with CISA Secure By Design principles is persistently reviewed.

*Controls:* `ac-5`, `au-3.3`, `cm-3.4`, `pl-8`, `pm-7`, `sa-3`, `sa-8`, `sc-4`, `sc-18`, `si-10`, `si-11`, `si-16`

*3 fetchers:* [`azure_devops_work_items`](../fetchers/azure/devops_work_items), [`gitlab_project_settings`](../fetchers/gitlab/project_settings), [`wiz_code_findings`](../fetchers/wiz/code_findings)

#### `KSI-PIY-RVD` — Reviewing Vulnerability Disclosures

> The effectiveness of the provider's vulnerability disclosure program is persistently reviewed.

*Controls:* `ra-5.11`

*1 fetcher:* [`github_vulnerability_disclosure`](../fetchers/github/vulnerability_disclosure)

### SCR — Supply Chain Risk  (2/2)

#### `KSI-SCR-MIT` — Mitigating Supply Chain Risk

> Persistently identify, review, and mitigate potential supply chain risks.

*Controls:* `ac-20`, `ra-3.1`, `sa-9`, `sa-10`, `sa-11`, `sa-15.3`, `sa-22`, `si-7.1`, `sr-5`, `sr-6`, `ca-7.4`, `sc-18`

*9 fetchers:* `fedramp_marketplace_service_filter`, `fedramp_marketplace_vendor_certification_status`, `fedramp_marketplace_workspace_vendor_certification_status`, [`gcp_binary_authorization_policy`](../fetchers/gcp/binary_authorization_policy), [`github_actions_security`](../fetchers/github/actions_security), [`github_release_integrity`](../fetchers/github/release_integrity), [`gitlab_build_provenance`](../fetchers/gitlab/build_provenance), [`k8s_admission_policies`](../fetchers/k8s/admission_policies), [`oci_dependency_vulnerabilities`](../fetchers/oci/dependency_vulnerabilities)

#### `KSI-SCR-MON` — Monitoring Supply Chain Risk

> Third party software information resources are automatically monitored for upstream vulnerabilities using mechanisms that may include contractual notification requirements or active monitoring services.

*Controls:* `ac-20`, `ca-3`, `ir-6.3`, `ps-7`, `ra-5`, `sa-9`, `si-5`, `sr-5`, `sr-6`, `sr-8`

*12 fetchers:* [`aws_ecr_image_scanning`](../fetchers/aws/ecr_image_scanning), [`aws_inspector_ecr_findings`](../fetchers/aws/inspector_ecr_findings), [`aws_inspector_findings_coverage`](../fetchers/aws/inspector_findings_coverage), [`aws_inspector_vulnerability_scanning`](../fetchers/aws/inspector_vulnerability_scanning), [`azure_defender_vulnerability_findings`](../fetchers/azure/defender_vulnerability_findings), [`azure_service_health_advisories`](../fetchers/azure/service_health_advisories), `fedramp_marketplace_service_filter`, `fedramp_marketplace_vendor_certification_status`, `fedramp_marketplace_workspace_vendor_certification_status`, [`github_dependabot_alerts`](../fetchers/github/dependabot_alerts), [`oci_dependency_vulnerabilities`](../fetchers/oci/dependency_vulnerabilities), [`qualys_vulnerability_findings`](../fetchers/qualys/vulnerability_findings)

### CED — Cybersecurity Education  (1/1)

#### `KSI-CED-RAT` — Reviewing All Training

> The effectiveness of relevant cybersecurity education and training is persistently reviewed, including at least general training for all employees, role-specific training for employees in high risk roles, training for development and engineering staff on secure software delivery, and training for staff involved with incident response or disaster recovery.

*Controls:* `cp-3`, `ir-2`, `ps-6`, `at-2`, `at-2.2`, `at-2.3`, `at-3.5`, `at-4`, `ir-2.3`, `at-3`, `sr-11.1`

*9 fetchers:* [`azure_attack_simulation_training`](../fetchers/azure/attack_simulation_training), [`cornerstone_incident_response_training`](../fetchers/cornerstone/incident_response_training), [`cornerstone_role_based_training`](../fetchers/cornerstone/role_based_training), [`cornerstone_secure_development_training`](../fetchers/cornerstone/secure_development_training), [`cornerstone_security_awareness_training`](../fetchers/cornerstone/security_awareness_training), [`knowbe4_developer_specific_training`](../fetchers/knowbe4/developer_specific_training), [`knowbe4_high_risk_training`](../fetchers/knowbe4/high_risk_training), [`knowbe4_module_based_summary`](../fetchers/knowbe4/module_based_summary), [`knowbe4_security_awareness_training`](../fetchers/knowbe4/security_awareness_training)

### INR — Incident Response  (2/2)

#### `KSI-INR-AAR` — Generating After Action Reports

> Incident after action reports are generated and lessons learned are persistently incorporated.

*Controls:* `ir-3`, `ir-4`, `ir-4.1`, `ir-8`

*5 fetchers:* [`azure_sentinel_incidents`](../fetchers/azure/sentinel_incidents), [`datadog_incident_timelines`](../fetchers/datadog/incident_timelines), [`gitlab_incidents`](../fetchers/gitlab/incidents), [`jira_incident_postmortems`](../fetchers/jira/incident_postmortems), [`servicenow_after_action_reports`](../fetchers/servicenow/after_action_reports)

#### `KSI-INR-RIR` — Reviewing Incident Response Procedures

> The effectiveness of documented incident response procedures is persistently reviewed.

*Controls:* `ir-4`, `ir-4.1`, `ir-6`, `ir-6.1`, `ir-6.3`, `ir-7`, `ir-7.1`, `ir-8`, `ir-8.1`, `si-4.5`

*4 fetchers:* [`alertmanager_alert_delivery`](../fetchers/alertmanager/alert_delivery), [`aws_workspaces`](../fetchers/aws/workspaces), [`azure_sentinel_playbooks`](../fetchers/azure/sentinel_playbooks), [`gitlab_incidents`](../fetchers/gitlab/incidents)

#### `KSI-INR-RPI` — Reviewing Past Incidents

> Past incidents are persistently reviewed for patterns or vulnerabilities that were not previously apparent or identified.

*Controls:* `ir-3`, `ir-4`, `ir-4.1`, `ir-5`, `ir-8`

*6 fetchers:* [`azure_sentinel_incidents`](../fetchers/azure/sentinel_incidents), [`datadog_incidents_list`](../fetchers/datadog/incidents_list), [`gitlab_incidents`](../fetchers/gitlab/incidents), [`jira_incident_postmortems`](../fetchers/jira/incident_postmortems), [`jira_site_inventory`](../fetchers/jira/site_inventory), [`wiz_threat_detections`](../fetchers/wiz/threat_detections)

## By fetcher

407 of 446 fetchers carry a mapping.

### alertmanager  (1)

| Fetcher | Indicators |
|---|---|
| [`alertmanager_alert_delivery`](../fetchers/alertmanager/alert_delivery) | `KSI-INR-RIR`, `KSI-MLA-OSM` |

### aws  (110)

| Fetcher | Indicators |
|---|---|
| [`aws_access_analyzer_findings`](../fetchers/aws/access_analyzer_findings) | `KSI-IAM-ELP` |
| [`aws_acm_certificate_status`](../fetchers/aws/acm_certificate_status) | `KSI-SVC-ASM` |
| [`aws_alb_waf_coverage`](../fetchers/aws/alb_waf_coverage) | `KSI-CNA-RVP` |
| [`aws_aoag_health`](../fetchers/aws/aoag_health) | `KSI-CNA-OFA` |
| [`aws_apigateway_tls_enforcement`](../fetchers/aws/apigateway_tls_enforcement) | `KSI-SVC-SIN` |
| [`aws_athena_encryption_status`](../fetchers/aws/athena_encryption_status) | `KSI-SVC-SIN` |
| [`aws_auto_scaling_high_availability`](../fetchers/aws/auto_scaling_high_availability) | `KSI-CNA-OFA` |
| [`aws_backup_recovery_high_availability`](../fetchers/aws/backup_recovery_high_availability) | `KSI-CNA-OFA`, `KSI-RPL-ABO` |
| [`aws_backup_validation`](../fetchers/aws/backup_validation) | `KSI-RPL-ABO` |
| [`aws_backup_vault_encryption`](../fetchers/aws/backup_vault_encryption) | `KSI-RPL-ABO`, `KSI-SVC-SIN` |
| [`aws_block_storage_encryption_status`](../fetchers/aws/block_storage_encryption_status) | `KSI-SVC-SIN` |
| [`aws_client_vpn_endpoints`](../fetchers/aws/client_vpn_endpoints) | `KSI-CNA-RNT`, `KSI-CNA-ULN`, `KSI-SVC-SIN` |
| [`aws_client_vpn_tls`](../fetchers/aws/client_vpn_tls) | `KSI-SVC-SIN` |
| [`aws_cloudformation_drift`](../fetchers/aws/cloudformation_drift) | `KSI-CMT-RMV`, `KSI-MLA-EVC`, `KSI-SVC-ACM` |
| [`aws_cloudfront_distribution_security`](../fetchers/aws/cloudfront_distribution_security) | `KSI-CNA-RVP`, `KSI-SVC-SIN` |
| [`aws_cloudhsm_clusters`](../fetchers/aws/cloudhsm_clusters) | `KSI-SVC-ASM` |
| [`aws_cloudtrail_configuration`](../fetchers/aws/cloudtrail_configuration) | `KSI-CMT-LMC`, `KSI-MLA-OSM` |
| [`aws_cloudwatch_detections`](../fetchers/aws/cloudwatch_detections) | `KSI-IAM-SUS` |
| [`aws_cloudwatch_high_availability`](../fetchers/aws/cloudwatch_high_availability) | `KSI-CNA-OFA`, `KSI-MLA-RVL` |
| [`aws_codeartifact_encryption_status`](../fetchers/aws/codeartifact_encryption_status) | `KSI-SVC-SIN` |
| [`aws_codebuild_pipeline_config`](../fetchers/aws/codebuild_pipeline_config) | `KSI-CMT-VTD` |
| [`aws_codepipeline_config`](../fetchers/aws/codepipeline_config) | `KSI-CMT-RMV`, `KSI-CMT-VTD` |
| [`aws_component_ssl_enforcement_status`](../fetchers/aws/component_ssl_enforcement_status) | `KSI-SVC-SIN` |
| [`aws_config_conformance_packs`](../fetchers/aws/config_conformance_packs) | `KSI-CNA-IBP`, `KSI-MLA-EVC` |
| [`aws_config_inventory`](../fetchers/aws/config_inventory) | `KSI-PIY-GIV` |
| [`aws_config_monitoring`](../fetchers/aws/config_monitoring) | `KSI-CMT-LMC`, `KSI-MLA-EVC`, `KSI-SVC-ACM` |
| [`aws_database_high_availability`](../fetchers/aws/database_high_availability) | `KSI-CNA-OFA` |
| [`aws_detect_new_aws_resource`](../fetchers/aws/detect_new_aws_resource) | `KSI-CMT-LMC`, `KSI-PIY-GIV` |
| [`aws_direct_connect_vpn`](../fetchers/aws/direct_connect_vpn) | `KSI-CNA-MAT`, `KSI-CNA-RNT`, `KSI-SVC-SIN` |
| [`aws_dlm_lifecycle_policies`](../fetchers/aws/dlm_lifecycle_policies) | `KSI-RPL-ABO` |
| [`aws_dms_encryption_status`](../fetchers/aws/dms_encryption_status) | `KSI-SVC-SIN` |
| [`aws_documentdb_encryption_status`](../fetchers/aws/documentdb_encryption_status) | `KSI-SVC-SIN` |
| [`aws_dynamodb_encryption_status`](../fetchers/aws/dynamodb_encryption_status) | `KSI-SVC-SIN` |
| [`aws_dynamodb_pitr_status`](../fetchers/aws/dynamodb_pitr_status) | `KSI-RPL-ABO` |
| [`aws_ebs_snapshot_status`](../fetchers/aws/ebs_snapshot_status) | `KSI-RPL-ABO`, `KSI-SVC-SIN` |
| [`aws_ec2_instance_inventory`](../fetchers/aws/ec2_instance_inventory) | `KSI-CNA-OFA` |
| [`aws_ec2_public_exposure`](../fetchers/aws/ec2_public_exposure) | `KSI-CNA-MAT` |
| [`aws_ecr_image_scanning`](../fetchers/aws/ecr_image_scanning) | `KSI-SCR-MON` |
| [`aws_efs_encryption_status`](../fetchers/aws/efs_encryption_status) | `KSI-SVC-SIN` |
| [`aws_efs_high_availability`](../fetchers/aws/efs_high_availability) | `KSI-CNA-OFA` |
| [`aws_eks_addon_currency`](../fetchers/aws/eks_addon_currency) | `KSI-SVC-EIS` |
| [`aws_eks_cluster_version_support`](../fetchers/aws/eks_cluster_version_support) | `KSI-SVC-EIS` |
| [`aws_eks_high_availability`](../fetchers/aws/eks_high_availability) | `KSI-CNA-OFA` |
| [`aws_eks_least_privilege`](../fetchers/aws/eks_least_privilege) | `KSI-IAM-SNU` |
| [`aws_eks_node_ami_currency`](../fetchers/aws/eks_node_ami_currency) | `KSI-SVC-EIS` |
| [`aws_eks_update_events`](../fetchers/aws/eks_update_events) | `KSI-CMT-LMC`, `KSI-SVC-EIS` |
| [`aws_elasticache_encryption_status`](../fetchers/aws/elasticache_encryption_status) | `KSI-SVC-SIN` |
| [`aws_emr_encryption_status`](../fetchers/aws/emr_encryption_status) | `KSI-SVC-SIN` |
| [`aws_firehose_encryption_status`](../fetchers/aws/firehose_encryption_status) | `KSI-SVC-SIN` |
| [`aws_fsx_encryption_status`](../fetchers/aws/fsx_encryption_status) | `KSI-SVC-SIN` |
| [`aws_glacier_encryption_status`](../fetchers/aws/glacier_encryption_status) | `KSI-SVC-SIN` |
| [`aws_global_accelerator_ha`](../fetchers/aws/global_accelerator_ha) | `KSI-CNA-OFA` |
| [`aws_glue_encryption_status`](../fetchers/aws/glue_encryption_status) | `KSI-SVC-SIN` |
| [`aws_guard_duty`](../fetchers/aws/guard_duty) | `KSI-MLA-RVL` |
| [`aws_guard_duty_findings`](../fetchers/aws/guard_duty_findings) | `KSI-MLA-RVL`, `KSI-SVC-EIS` |
| [`aws_iam_identity_center`](../fetchers/aws/iam_identity_center) | `KSI-IAM-AAM`, `KSI-IAM-JIT` |
| [`aws_iam_mfa_status`](../fetchers/aws/iam_mfa_status) | `KSI-IAM-APM` |
| [`aws_iam_password_policy`](../fetchers/aws/iam_password_policy) | `KSI-IAM-APM` |
| [`aws_iam_policies`](../fetchers/aws/iam_policies) | `KSI-IAM-ELP` |
| [`aws_iam_role_detail`](../fetchers/aws/iam_role_detail) | `KSI-IAM-ELP`, `KSI-IAM-SNU` |
| [`aws_iam_roles`](../fetchers/aws/iam_roles) | `KSI-IAM-ELP`, `KSI-IAM-SNU` |
| [`aws_iam_users_groups`](../fetchers/aws/iam_users_groups) | `KSI-IAM-APM`, `KSI-IAM-ELP` |
| [`aws_inspector_ecr_findings`](../fetchers/aws/inspector_ecr_findings) | `KSI-SCR-MON` |
| [`aws_inspector_findings_coverage`](../fetchers/aws/inspector_findings_coverage) | `KSI-SCR-MON` |
| [`aws_inspector_vulnerability_scanning`](../fetchers/aws/inspector_vulnerability_scanning) | `KSI-SCR-MON`, `KSI-SVC-EIS` |
| [`aws_kafka_encryption_status`](../fetchers/aws/kafka_encryption_status) | `KSI-SVC-SIN` |
| [`aws_kinesis_encryption_status`](../fetchers/aws/kinesis_encryption_status) | `KSI-SVC-SIN` |
| [`aws_kms_key_rotation`](../fetchers/aws/kms_key_rotation) | `KSI-SVC-ASM` |
| [`aws_lambda_scheduled_cleanup`](../fetchers/aws/lambda_scheduled_cleanup) | `KSI-IAM-AAM` |
| [`aws_load_balancer_encryption_status`](../fetchers/aws/load_balancer_encryption_status) | `KSI-SVC-SIN` |
| [`aws_load_balancer_high_availability`](../fetchers/aws/load_balancer_high_availability) | `KSI-CNA-OFA` |
| [`aws_macie_data_discovery`](../fetchers/aws/macie_data_discovery) | `KSI-SVC-SIN` |
| [`aws_memorydb_encryption_status`](../fetchers/aws/memorydb_encryption_status) | `KSI-SVC-SIN` |
| [`aws_neptune_encryption_status`](../fetchers/aws/neptune_encryption_status) | `KSI-SVC-SIN` |
| [`aws_network_acls`](../fetchers/aws/network_acls) | `KSI-CNA-RNT`, `KSI-CNA-ULN` |
| [`aws_network_firewall_rules`](../fetchers/aws/network_firewall_rules) | `KSI-CNA-RNT`, `KSI-CNA-ULN` |
| [`aws_network_resilience_high_availability`](../fetchers/aws/network_resilience_high_availability) | `KSI-CNA-OFA` |
| [`aws_opensearch_encryption_status`](../fetchers/aws/opensearch_encryption_status) | `KSI-SVC-SIN` |
| [`aws_organizations_scp`](../fetchers/aws/organizations_scp) | `KSI-CNA-DFP`, `KSI-IAM-ELP` |
| [`aws_rds_auto_minor_upgrade`](../fetchers/aws/rds_auto_minor_upgrade) | `KSI-SVC-EIS` |
| [`aws_rds_encryption_status`](../fetchers/aws/rds_encryption_status) | `KSI-SVC-SIN` |
| [`aws_rds_engine_version_history`](../fetchers/aws/rds_engine_version_history) | `KSI-SVC-EIS` |
| [`aws_rds_pending_maintenance`](../fetchers/aws/rds_pending_maintenance) | `KSI-SVC-EIS` |
| [`aws_rds_tls_configuration`](../fetchers/aws/rds_tls_configuration) | `KSI-SVC-SIN` |
| [`aws_redshift_encryption_status`](../fetchers/aws/redshift_encryption_status) | `KSI-SVC-SIN` |
| [`aws_resource_inventory`](../fetchers/aws/resource_inventory) | `KSI-PIY-GIV` |
| [`aws_route53_dnssec`](../fetchers/aws/route53_dnssec) | `KSI-SVC-SIN` |
| [`aws_route53_high_availability`](../fetchers/aws/route53_high_availability) | `KSI-CNA-OFA` |
| [`aws_route53_resolver_dns_security`](../fetchers/aws/route53_resolver_dns_security) | `KSI-CNA-RNT`, `KSI-MLA-LET`, `KSI-SVC-VCM` |
| [`aws_s3_ecr_integrity`](../fetchers/aws/s3_ecr_integrity) | `KSI-SVC-VRI` |
| [`aws_s3_encryption_status`](../fetchers/aws/s3_encryption_status) | `KSI-SVC-SIN` |
| [`aws_s3_public_access_block`](../fetchers/aws/s3_public_access_block) | `KSI-CNA-MAT`, `KSI-CNA-RNT` |
| [`aws_sagemaker_encryption_status`](../fetchers/aws/sagemaker_encryption_status) | `KSI-SVC-SIN` |
| [`aws_secrets_manager_rotation`](../fetchers/aws/secrets_manager_rotation) | `KSI-SVC-ASM` |
| [`aws_security_groups`](../fetchers/aws/security_groups) | `KSI-CNA-MAT`, `KSI-CNA-RNT` |
| [`aws_securityhub_fsbp_findings`](../fetchers/aws/securityhub_fsbp_findings) | `KSI-CNA-IBP`, `KSI-MLA-OSM` |
| [`aws_securityhub_status`](../fetchers/aws/securityhub_status) | `KSI-CNA-IBP`, `KSI-MLA-OSM` |
| [`aws_ses_email_identities`](../fetchers/aws/ses_email_identities) | `KSI-SVC-SIN` |
| [`aws_shield_dos_protection`](../fetchers/aws/shield_dos_protection) | `KSI-CNA-RVP` |
| [`aws_sns_encryption_status`](../fetchers/aws/sns_encryption_status) | `KSI-SVC-SIN` |
| [`aws_sqs_encryption_status`](../fetchers/aws/sqs_encryption_status) | `KSI-SVC-SIN` |
| [`aws_ssm_compliance_summary`](../fetchers/aws/ssm_compliance_summary) | `KSI-SVC-EIS` |
| [`aws_ssm_patch_compliance`](../fetchers/aws/ssm_patch_compliance) | `KSI-SVC-EIS` |
| [`aws_transfer_tls_enforcement`](../fetchers/aws/transfer_tls_enforcement) | `KSI-SVC-SIN` |
| [`aws_transit_gateway_routes`](../fetchers/aws/transit_gateway_routes) | `KSI-CNA-RNT`, `KSI-CNA-ULN` |
| [`aws_vpc_flow_logs`](../fetchers/aws/vpc_flow_logs) | `KSI-MLA-LET` |
| [`aws_vpc_network_segmentation`](../fetchers/aws/vpc_network_segmentation) | `KSI-CNA-ULN` |
| [`aws_waf_all_rules`](../fetchers/aws/waf_all_rules) | `KSI-CNA-RVP` |
| [`aws_waf_dos_rules`](../fetchers/aws/waf_dos_rules) | `KSI-CNA-RVP` |
| [`aws_workspaces`](../fetchers/aws/workspaces) | `KSI-CNA-RNT`, `KSI-IAM-ELP`, `KSI-IAM-JIT`, `KSI-INR-RIR`, `KSI-SVC-ASM`, `KSI-SVC-SIN` |

### azure  (112)

| Fetcher | Indicators |
|---|---|
| [`azure_activity_log_alerts`](../fetchers/azure/activity_log_alerts) | `KSI-CMT-LMC`, `KSI-MLA-RVL` |
| [`azure_ai_hub_configuration`](../fetchers/azure/ai_hub_configuration) | `KSI-CNA-MAT`, `KSI-CNA-RNT`, `KSI-IAM-SNU`, `KSI-MLA-LET`, `KSI-SVC-SIN` |
| [`azure_ai_services_configuration`](../fetchers/azure/ai_services_configuration) | `KSI-CNA-MAT`, `KSI-IAM-SNU`, `KSI-MLA-LET`, `KSI-SVC-ASM`, `KSI-SVC-SIN` |
| [`azure_aks_cluster_configuration`](../fetchers/azure/aks_cluster_configuration) | `KSI-CNA-MAT`, `KSI-CNA-OFA`, `KSI-CNA-RNT`, `KSI-CNA-ULN`, `KSI-IAM-ELP`, `KSI-IAM-SNU`, `KSI-SVC-EIS` |
| [`azure_aks_workload_security`](../fetchers/azure/aks_workload_security) | `KSI-CNA-DFP`, `KSI-CNA-MAT`, `KSI-CNA-ULN` |
| [`azure_alert_rules`](../fetchers/azure/alert_rules) | `KSI-MLA-RVL` |
| [`azure_api_management_configuration`](../fetchers/azure/api_management_configuration) | `KSI-CNA-MAT`, `KSI-CNA-RNT`, `KSI-SVC-ASM`, `KSI-SVC-SIN` |
| [`azure_app_gateway_backend_tls`](../fetchers/azure/app_gateway_backend_tls) | `KSI-SVC-SIN`, `KSI-SVC-VCM` |
| [`azure_app_gateway_tls_listeners`](../fetchers/azure/app_gateway_tls_listeners) | `KSI-CNA-MAT`, `KSI-SVC-SIN` |
| [`azure_app_gateway_waf`](../fetchers/azure/app_gateway_waf) | `KSI-CNA-MAT`, `KSI-CNA-RNT`, `KSI-CNA-RVP` |
| [`azure_app_service_backups`](../fetchers/azure/app_service_backups) | `KSI-RPL-ABO` |
| [`azure_app_service_configuration`](../fetchers/azure/app_service_configuration) | `KSI-CNA-DFP`, `KSI-CNA-MAT`, `KSI-CNA-RNT`, `KSI-CNA-ULN`, `KSI-IAM-SNU`, `KSI-MLA-LET`, `KSI-SVC-ASM`, `KSI-SVC-EIS`, `KSI-SVC-PRR`, `KSI-SVC-SIN`, `KSI-SVC-VCM` |
| [`azure_app_service_deployments`](../fetchers/azure/app_service_deployments) | `KSI-CMT-RMV` |
| [`azure_app_service_plans`](../fetchers/azure/app_service_plans) | `KSI-CNA-OFA` |
| [`azure_asset_inventory`](../fetchers/azure/asset_inventory) | `KSI-PIY-GIV` |
| [`azure_attack_simulation_training`](../fetchers/azure/attack_simulation_training) | `KSI-CED-RAT` |
| [`azure_backup_recovery_status`](../fetchers/azure/backup_recovery_status) | `KSI-RPL-ABO`, `KSI-RPL-RRO`, `KSI-RPL-TRC` |
| [`azure_backup_vault_protection`](../fetchers/azure/backup_vault_protection) | `KSI-CNA-OFA`, `KSI-RPL-ABO` |
| [`azure_bastion_configuration`](../fetchers/azure/bastion_configuration) | `KSI-CNA-MAT`, `KSI-CNA-RNT`, `KSI-MLA-LET` |
| [`azure_change_provenance`](../fetchers/azure/change_provenance) | `KSI-CMT-RMV` |
| [`azure_change_work_items`](../comparators/azure/change_work_items) | `KSI-CMT-LMC`, `KSI-CMT-RMV`, `KSI-SVC-ACM` |
| [`azure_container_registry_configuration`](../fetchers/azure/container_registry_configuration) | `KSI-CNA-MAT`, `KSI-IAM-ELP`, `KSI-SVC-SIN`, `KSI-SVC-VRI` |
| [`azure_container_workloads_configuration`](../fetchers/azure/container_workloads_configuration) | `KSI-CMT-RMV`, `KSI-CNA-MAT`, `KSI-CNA-ULN`, `KSI-MLA-LET`, `KSI-SVC-ASM`, `KSI-SVC-SIN`, `KSI-SVC-VRI` |
| [`azure_cosmosdb_configuration`](../fetchers/azure/cosmosdb_configuration) | `KSI-CNA-OFA`, `KSI-CNA-RNT`, `KSI-IAM-SNU`, `KSI-RPL-ABO`, `KSI-SVC-SIN` |
| [`azure_data_services_configuration`](../fetchers/azure/data_services_configuration) | `KSI-CNA-MAT`, `KSI-CNA-OFA`, `KSI-IAM-ELP`, `KSI-IAM-SNU`, `KSI-MLA-LET`, `KSI-SVC-SIN` |
| [`azure_databricks_workspace_configuration`](../fetchers/azure/databricks_workspace_configuration) | `KSI-CNA-MAT`, `KSI-CNA-ULN`, `KSI-SVC-ASM`, `KSI-SVC-SIN` |
| [`azure_ddos_protection`](../fetchers/azure/ddos_protection) | `KSI-CNA-RVP` |
| [`azure_defender_assessments`](../fetchers/azure/defender_assessments) | `KSI-CNA-EIS`, `KSI-SVC-EIS` |
| [`azure_defender_plans`](../fetchers/azure/defender_plans) | `KSI-CNA-EIS`, `KSI-MLA-RVL`, `KSI-SVC-EIS` |
| [`azure_defender_regulatory_compliance`](../fetchers/azure/defender_regulatory_compliance) | `KSI-CNA-IBP` |
| [`azure_defender_vulnerability_findings`](../fetchers/azure/defender_vulnerability_findings) | `KSI-SCR-MON`, `KSI-SVC-EIS` |
| [`azure_devops_audit_streams`](../fetchers/azure/devops_audit_streams) | `KSI-MLA-LET` |
| [`azure_devops_identities`](../fetchers/azure/devops_identities) | `KSI-IAM-AAM`, `KSI-IAM-JIT` |
| [`azure_devops_permissions`](../fetchers/azure/devops_permissions) | `KSI-IAM-ELP` |
| [`azure_devops_pipelines`](../fetchers/azure/devops_pipelines) | `KSI-CMT-RMV`, `KSI-CMT-VTD`, `KSI-SVC-VRI` |
| [`azure_devops_service_connections`](../fetchers/azure/devops_service_connections) | `KSI-SVC-ASM` |
| [`azure_devops_work_items`](../fetchers/azure/devops_work_items) | `KSI-CMT-LMC`, `KSI-CMT-RVP`, `KSI-PIY-RES`, `KSI-PIY-RSD` |
| [`azure_diagnostic_settings`](../fetchers/azure/diagnostic_settings) | `KSI-CMT-LMC`, `KSI-MLA-LET`, `KSI-MLA-OSM` |
| [`azure_disk_encryption_status`](../fetchers/azure/disk_encryption_status) | `KSI-SVC-SIN` |
| [`azure_dns_configuration`](../fetchers/azure/dns_configuration) | `KSI-CNA-MAT`, `KSI-RPL-ABO`, `KSI-RPL-TRC`, `KSI-SVC-SIN` |
| [`azure_dns_resolver_policy`](../fetchers/azure/dns_resolver_policy) | `KSI-CNA-RNT`, `KSI-MLA-LET` |
| [`azure_endpoint_availability`](../fetchers/azure/endpoint_availability) | `KSI-CNA-OFA` |
| [`azure_entra_access_reviews`](../fetchers/azure/entra_access_reviews) | `KSI-IAM-AAM`, `KSI-IAM-ELP` |
| [`azure_entra_app_registrations`](../fetchers/azure/entra_app_registrations) | `KSI-IAM-SNU`, `KSI-SVC-ASM` |
| [`azure_entra_authentication_policy`](../fetchers/azure/entra_authentication_policy) | `KSI-IAM-APM` |
| [`azure_entra_conditional_access_policies`](../fetchers/azure/entra_conditional_access_policies) | `KSI-IAM-APM`, `KSI-IAM-ELP`, `KSI-IAM-JIT`, `KSI-IAM-SUS` |
| [`azure_entra_diagnostic_settings`](../fetchers/azure/entra_diagnostic_settings) | `KSI-MLA-LET`, `KSI-MLA-OSM` |
| [`azure_entra_dormant_identities`](../fetchers/azure/entra_dormant_identities) | `KSI-IAM-AAM`, `KSI-IAM-ELP` |
| [`azure_entra_emergency_accounts`](../fetchers/azure/entra_emergency_accounts) | `KSI-IAM-APM` |
| [`azure_entra_groups`](../fetchers/azure/entra_groups) | `KSI-IAM-AAM` |
| [`azure_entra_mfa_status`](../fetchers/azure/entra_mfa_status) | `KSI-IAM-APM` |
| [`azure_entra_pim_assignments`](../fetchers/azure/entra_pim_assignments) | `KSI-IAM-ELP`, `KSI-IAM-JIT` |
| [`azure_entra_privileged_roles`](../fetchers/azure/entra_privileged_roles) | `KSI-IAM-ELP` |
| [`azure_entra_risky_users`](../fetchers/azure/entra_risky_users) | `KSI-IAM-SUS` |
| [`azure_entra_service_principals`](../fetchers/azure/entra_service_principals) | `KSI-IAM-ELP`, `KSI-IAM-SNU`, `KSI-PIY-GIV` |
| [`azure_entra_sign_in_logs`](../fetchers/azure/entra_sign_in_logs) | `KSI-IAM-APM`, `KSI-IAM-SNU`, `KSI-MLA-LET`, `KSI-SVC-SIN` |
| [`azure_entra_sign_ins`](../fetchers/azure/entra_sign_ins) | `KSI-IAM-APM`, `KSI-IAM-SUS` |
| [`azure_firewall_configuration`](../fetchers/azure/firewall_configuration) | `KSI-CNA-MAT`, `KSI-CNA-RNT`, `KSI-CNA-ULN`, `KSI-MLA-LET` |
| [`azure_flexible_server_backups`](../fetchers/azure/flexible_server_backups) | `KSI-RPL-ABO`, `KSI-RPL-ARP`, `KSI-RPL-TRC`, `KSI-SVC-RUD` |
| [`azure_front_door_origins`](../fetchers/azure/front_door_origins) | `KSI-CNA-OFA`, `KSI-CNA-RNT`, `KSI-RPL-TRC`, `KSI-SVC-VCM` |
| [`azure_front_door_tls`](../fetchers/azure/front_door_tls) | `KSI-CNA-MAT`, `KSI-SVC-SIN` |
| [`azure_front_door_waf_coverage`](../fetchers/azure/front_door_waf_coverage) | `KSI-CNA-MAT`, `KSI-CNA-RNT`, `KSI-CNA-RVP`, `KSI-MLA-LET` |
| [`azure_front_door_waf_policies`](../fetchers/azure/front_door_waf_policies) | `KSI-CNA-MAT`, `KSI-CNA-RNT`, `KSI-CNA-RVP` |
| [`azure_function_app_configuration`](../fetchers/azure/function_app_configuration) | `KSI-CNA-MAT`, `KSI-SVC-SIN` |
| [`azure_key_vault_configuration`](../fetchers/azure/key_vault_configuration) | `KSI-CNA-MAT`, `KSI-CNA-RNT`, `KSI-IAM-ELP`, `KSI-MLA-LET`, `KSI-SVC-SIN` |
| [`azure_key_vault_key_rotation`](../fetchers/azure/key_vault_key_rotation) | `KSI-SVC-ASM`, `KSI-SVC-SIN` |
| [`azure_log_analytics_deletion_rights`](../fetchers/azure/log_analytics_deletion_rights) | `KSI-MLA-OSM` |
| [`azure_log_analytics_query_audit`](../fetchers/azure/log_analytics_query_audit) | `KSI-MLA-RVL` |
| [`azure_log_analytics_workspaces`](../fetchers/azure/log_analytics_workspaces) | `KSI-MLA-ALA`, `KSI-MLA-OSM` |
| [`azure_log_storage_immutability`](../fetchers/azure/log_storage_immutability) | `KSI-MLA-OSM` |
| [`azure_managed_identity_configuration`](../fetchers/azure/managed_identity_configuration) | `KSI-IAM-ELP`, `KSI-IAM-SNU` |
| [`azure_managed_redis_configuration`](../fetchers/azure/managed_redis_configuration) | `KSI-CNA-OFA`, `KSI-CNA-RNT`, `KSI-IAM-SNU`, `KSI-SVC-SIN` |
| [`azure_monitor_fired_alerts`](../fetchers/azure/monitor_fired_alerts) | `KSI-MLA-RVL` |
| [`azure_mysql_configuration`](../fetchers/azure/mysql_configuration) | `KSI-CNA-MAT`, `KSI-CNA-OFA`, `KSI-MLA-LET`, `KSI-RPL-ABO`, `KSI-SVC-SIN` |
| [`azure_network_flow_logs`](../fetchers/azure/network_flow_logs) | `KSI-MLA-LET`, `KSI-MLA-OSM` |
| [`azure_network_security_groups`](../fetchers/azure/network_security_groups) | `KSI-CNA-DFP`, `KSI-CNA-MAT`, `KSI-CNA-RNT`, `KSI-CNA-ULN` |
| [`azure_network_traffic_activity`](../fetchers/azure/network_traffic_activity) | `KSI-CNA-ULN` |
| [`azure_pim_activations`](../fetchers/azure/pim_activations) | `KSI-CMT-LMC`, `KSI-IAM-JIT` |
| [`azure_policy_assignments`](../fetchers/azure/policy_assignments) | `KSI-CNA-EIS`, `KSI-CNA-IBP`, `KSI-MLA-EVC`, `KSI-SVC-ACM` |
| [`azure_policy_compliance`](../fetchers/azure/policy_compliance) | `KSI-CNA-EIS`, `KSI-MLA-EVC`, `KSI-SVC-ACM`, `KSI-SVC-EIS` |
| [`azure_postgresql_configuration`](../fetchers/azure/postgresql_configuration) | `KSI-CNA-OFA`, `KSI-CNA-RNT`, `KSI-IAM-APM`, `KSI-MLA-LET`, `KSI-RPL-ABO`, `KSI-SVC-SIN` |
| [`azure_private_dns_zone_configuration`](../fetchers/azure/private_dns_zone_configuration) | `KSI-CNA-RNT`, `KSI-CNA-ULN` |
| [`azure_private_endpoint_configuration`](../fetchers/azure/private_endpoint_configuration) | `KSI-CNA-MAT`, `KSI-CNA-RNT`, `KSI-CNA-ULN` |
| [`azure_rbac_custom_roles`](../fetchers/azure/rbac_custom_roles) | `KSI-CNA-DFP`, `KSI-IAM-ELP` |
| [`azure_rbac_role_assignments`](../fetchers/azure/rbac_role_assignments) | `KSI-CNA-DFP`, `KSI-IAM-ELP`, `KSI-IAM-JIT`, `KSI-MLA-ALA` |
| [`azure_redis_cache_configuration`](../fetchers/azure/redis_cache_configuration) | `KSI-CNA-OFA`, `KSI-CNA-RNT`, `KSI-IAM-SNU`, `KSI-MLA-LET`, `KSI-SVC-SIN` |
| [`azure_residual_resources`](../fetchers/azure/residual_resources) | `KSI-SVC-PRR` |
| [`azure_resource_diagnostic_settings`](../fetchers/azure/resource_diagnostic_settings) | `KSI-MLA-LET`, `KSI-MLA-OSM` |
| [`azure_resource_inventory`](../fetchers/azure/resource_inventory) | `KSI-CNA-EIS`, `KSI-MLA-EVC`, `KSI-PIY-GIV`, `KSI-SVC-EIS` |
| [`azure_resource_locks`](../fetchers/azure/resource_locks) | `KSI-CNA-DFP`, `KSI-MLA-ALA`, `KSI-RPL-ABO` |
| [`azure_security_spend`](../fetchers/azure/security_spend) | `KSI-PIY-RIS` |
| [`azure_sentinel_analytics_rules`](../fetchers/azure/sentinel_analytics_rules) | `KSI-MLA-OSM`, `KSI-MLA-RVL` |
| [`azure_sentinel_automation_rules`](../fetchers/azure/sentinel_automation_rules) | `KSI-IAM-SUS`, `KSI-MLA-RVL` |
| [`azure_sentinel_data_sources`](../fetchers/azure/sentinel_data_sources) | `KSI-MLA-LET`, `KSI-MLA-OSM` |
| [`azure_sentinel_incidents`](../fetchers/azure/sentinel_incidents) | `KSI-CNA-ULN`, `KSI-IAM-SUS`, `KSI-INR-AAR`, `KSI-INR-RPI`, `KSI-MLA-RVL` |
| [`azure_sentinel_playbooks`](../fetchers/azure/sentinel_playbooks) | `KSI-IAM-SUS`, `KSI-INR-RIR`, `KSI-MLA-RVL` |
| [`azure_service_availability`](../fetchers/azure/service_availability) | `KSI-RPL-RRO`, `KSI-RPL-TRC` |
| [`azure_service_health_advisories`](../fetchers/azure/service_health_advisories) | `KSI-CNA-IBP`, `KSI-SCR-MON`, `KSI-SVC-PRR` |
| [`azure_service_log_records`](../fetchers/azure/service_log_records) | `KSI-IAM-SNU`, `KSI-MLA-LET`, `KSI-MLA-OSM` |
| [`azure_sql_encryption_status`](../fetchers/azure/sql_encryption_status) | `KSI-SVC-SIN` |
| [`azure_sql_managed_instance_backups`](../fetchers/azure/sql_managed_instance_backups) | `KSI-CNA-OFA`, `KSI-RPL-ABO`, `KSI-RPL-RRO`, `KSI-RPL-TRC` |
| [`azure_sql_managed_instance_configuration`](../fetchers/azure/sql_managed_instance_configuration) | `KSI-CNA-DFP`, `KSI-CNA-MAT`, `KSI-CNA-RNT`, `KSI-IAM-APM`, `KSI-MLA-LET`, `KSI-PIY-GIV`, `KSI-SVC-PRR`, `KSI-SVC-SIN` |
| [`azure_sql_managed_instance_encryption`](../fetchers/azure/sql_managed_instance_encryption) | `KSI-SVC-SIN` |
| [`azure_sql_server_configuration`](../fetchers/azure/sql_server_configuration) | `KSI-CNA-MAT`, `KSI-CNA-RNT`, `KSI-IAM-APM`, `KSI-MLA-LET`, `KSI-SVC-EIS`, `KSI-SVC-SIN` |
| [`azure_storage_encryption_status`](../fetchers/azure/storage_encryption_status) | `KSI-CNA-OFA`, `KSI-CNA-RNT`, `KSI-PIY-GIV`, `KSI-RPL-ABO`, `KSI-SVC-ASM`, `KSI-SVC-SIN` |
| [`azure_velero_backups`](../fetchers/azure/velero_backups) | `KSI-RPL-ABO`, `KSI-RPL-ARP`, `KSI-RPL-TRC`, `KSI-SVC-RUD`, `KSI-SVC-SIN` |
| [`azure_virtual_wan_configuration`](../fetchers/azure/virtual_wan_configuration) | `KSI-CNA-RNT`, `KSI-CNA-ULN`, `KSI-SVC-SIN` |
| [`azure_vm_hardening_status`](../fetchers/azure/vm_hardening_status) | `KSI-CNA-MAT`, `KSI-IAM-APM`, `KSI-SVC-SIN`, `KSI-SVC-VRI` |
| [`azure_vnet_egress_routing`](../fetchers/azure/vnet_egress_routing) | `KSI-CNA-DFP`, `KSI-CNA-RNT`, `KSI-CNA-ULN` |
| [`azure_vpn_gateway_configuration`](../fetchers/azure/vpn_gateway_configuration) | `KSI-CNA-OFA`, `KSI-CNA-RNT`, `KSI-SVC-SIN` |
| [`azure_waf_ddos_activity`](../fetchers/azure/waf_ddos_activity) | `KSI-CNA-RVP` |
| [`azure_zone_redundancy`](../fetchers/azure/zone_redundancy) | `KSI-CNA-OFA` |

### betterstack  (1)

| Fetcher | Indicators |
|---|---|
| [`betterstack_public_status_page`](../fetchers/betterstack/public_status_page) | `KSI-CNA-OFA` |

### checkov  (3)

| Fetcher | Indicators |
|---|---|
| [`checkov_bicep`](../fetchers/checkov/bicep) | `KSI-MLA-EVC` |
| [`checkov_kubernetes`](../fetchers/checkov/kubernetes) | `KSI-MLA-EVC` |
| [`checkov_terraform`](../fetchers/checkov/terraform) | `KSI-MLA-EVC` |

### cornerstone  (4)

| Fetcher | Indicators |
|---|---|
| [`cornerstone_incident_response_training`](../fetchers/cornerstone/incident_response_training) | `KSI-CED-RAT` |
| [`cornerstone_role_based_training`](../fetchers/cornerstone/role_based_training) | `KSI-CED-RAT` |
| [`cornerstone_secure_development_training`](../fetchers/cornerstone/secure_development_training) | `KSI-CED-RAT` |
| [`cornerstone_security_awareness_training`](../fetchers/cornerstone/security_awareness_training) | `KSI-CED-RAT` |

### crowdstrike  (8)

| Fetcher | Indicators |
|---|---|
| [`crowdstrike_detections`](../fetchers/crowdstrike/detections) | `KSI-MLA-RVL` |
| [`crowdstrike_filevantage`](../fetchers/crowdstrike/filevantage) | `KSI-CMT-LMC` |
| [`crowdstrike_firewall_policies`](../fetchers/crowdstrike/firewall_policies) | `KSI-CNA-MAT`, `KSI-CNA-RNT` |
| [`crowdstrike_host_inventory`](../fetchers/crowdstrike/host_inventory) | `KSI-PIY-GIV` |
| [`crowdstrike_hosts`](../fetchers/crowdstrike/hosts) | `KSI-PIY-GIV` |
| [`crowdstrike_prevention_policies`](../fetchers/crowdstrike/prevention_policies) | `KSI-CNA-EIS` |
| [`crowdstrike_spotlight_vulnerabilities`](../fetchers/crowdstrike/spotlight_vulnerabilities) | `KSI-SVC-EIS` |
| [`crowdstrike_zero_trust_assessment`](../fetchers/crowdstrike/zero_trust_assessment) | `KSI-CNA-IBP` |

### datadog  (13)

| Fetcher | Indicators |
|---|---|
| [`datadog_agent_hosts`](../fetchers/datadog/agent_hosts) | `KSI-PIY-GIV` |
| [`datadog_apm_services`](../fetchers/datadog/apm_services) | `KSI-PIY-GIV` |
| [`datadog_containers`](../fetchers/datadog/containers) | `KSI-PIY-GIV` |
| [`datadog_incident_timelines`](../fetchers/datadog/incident_timelines) | `KSI-INR-AAR` |
| [`datadog_incidents_list`](../fetchers/datadog/incidents_list) | `KSI-INR-RPI` |
| [`datadog_infra_agent_checks`](../fetchers/datadog/infra_agent_checks) | `KSI-MLA-EVC` |
| [`datadog_log_archives`](../fetchers/datadog/log_archives) | `KSI-MLA-OSM` |
| [`datadog_log_indexes`](../fetchers/datadog/log_indexes) | `KSI-MLA-LET` |
| [`datadog_log_pipelines`](../fetchers/datadog/log_pipelines) | `KSI-MLA-LET` |
| [`datadog_monitors_list`](../fetchers/datadog/monitors_list) | `KSI-MLA-RVL` |
| [`datadog_siem_configuration`](../fetchers/datadog/siem_configuration) | `KSI-MLA-OSM` |
| [`datadog_siem_detection_rules`](../fetchers/datadog/siem_detection_rules) | `KSI-MLA-OSM`, `KSI-MLA-RVL` |
| [`datadog_siem_signals`](../fetchers/datadog/siem_signals) | `KSI-MLA-RVL` |

### fedramp  (3)

| Fetcher | Indicators |
|---|---|
| `fedramp_marketplace_service_filter` | `KSI-SCR-MIT`, `KSI-SCR-MON` |
| `fedramp_marketplace_vendor_certification_status` | `KSI-SCR-MIT`, `KSI-SCR-MON` |
| `fedramp_marketplace_workspace_vendor_certification_status` | `KSI-SCR-MIT`, `KSI-SCR-MON` |

### gcp  (36)

| Fetcher | Indicators |
|---|---|
| [`gcp_access_context_manager_levels`](../fetchers/gcp/access_context_manager_levels) | `KSI-IAM-ELP`, `KSI-IAM-JIT` |
| [`gcp_api_gateway_configuration`](../fetchers/gcp/api_gateway_configuration) | `KSI-IAM-ELP`, `KSI-SVC-SIN` |
| [`gcp_api_keys_inventory`](../fetchers/gcp/api_keys_inventory) | `KSI-IAM-ELP`, `KSI-IAM-SNU`, `KSI-SVC-ASM` |
| [`gcp_bigquery_dataset_configuration`](../fetchers/gcp/bigquery_dataset_configuration) | `KSI-IAM-ELP`, `KSI-SVC-SIN` |
| [`gcp_binary_authorization_policy`](../fetchers/gcp/binary_authorization_policy) | `KSI-SCR-MIT`, `KSI-SVC-VRI` |
| [`gcp_cloud_armor_security_policies`](../fetchers/gcp/cloud_armor_security_policies) | `KSI-CNA-MAT`, `KSI-CNA-RVP` |
| [`gcp_cloud_asset_inventory`](../fetchers/gcp/cloud_asset_inventory) | `KSI-PIY-GIV` |
| [`gcp_cloud_build`](../fetchers/gcp/cloud_build) | `KSI-CMT-RMV`, `KSI-CMT-VTD`, `KSI-SVC-VRI` |
| [`gcp_cloud_functions_configuration`](../fetchers/gcp/cloud_functions_configuration) | `KSI-CNA-RNT`, `KSI-SVC-EIS` |
| [`gcp_cloud_logging_configuration`](../fetchers/gcp/cloud_logging_configuration) | `KSI-CMT-LMC`, `KSI-MLA-OSM` |
| [`gcp_cloud_run_services`](../fetchers/gcp/cloud_run_services) | `KSI-CNA-MAT`, `KSI-CNA-RNT`, `KSI-SVC-VRI` |
| [`gcp_cloud_sql_backup_configuration`](../fetchers/gcp/cloud_sql_backup_configuration) | `KSI-RPL-ABO` |
| [`gcp_cloud_sql_encryption_status`](../fetchers/gcp/cloud_sql_encryption_status) | `KSI-RPL-ABO`, `KSI-SVC-SIN` |
| [`gcp_cloud_sql_network_configuration`](../fetchers/gcp/cloud_sql_network_configuration) | `KSI-CNA-MAT`, `KSI-CNA-RNT` |
| [`gcp_cloud_storage_encryption_status`](../fetchers/gcp/cloud_storage_encryption_status) | `KSI-RPL-ABO`, `KSI-SVC-SIN` |
| [`gcp_compute_instance_configuration`](../fetchers/gcp/compute_instance_configuration) | `KSI-CNA-MAT`, `KSI-IAM-APM`, `KSI-SVC-VRI` |
| [`gcp_dns_configuration`](../fetchers/gcp/dns_configuration) | `KSI-SVC-SIN` |
| [`gcp_firestore_database_configuration`](../fetchers/gcp/firestore_database_configuration) | `KSI-CNA-OFA`, `KSI-RPL-ABO`, `KSI-SVC-SIN` |
| [`gcp_firewall_rules`](../fetchers/gcp/firewall_rules) | `KSI-CNA-MAT`, `KSI-CNA-RNT` |
| [`gcp_gke_cluster_configuration`](../fetchers/gcp/gke_cluster_configuration) | `KSI-CNA-IBP`, `KSI-CNA-MAT`, `KSI-CNA-ULN`, `KSI-IAM-ELP`, `KSI-IAM-SNU`, `KSI-SVC-EIS`, `KSI-SVC-VRI` |
| [`gcp_iam_custom_roles`](../fetchers/gcp/iam_custom_roles) | `KSI-IAM-ELP` |
| [`gcp_iam_policy_bindings`](../fetchers/gcp/iam_policy_bindings) | `KSI-IAM-ELP` |
| [`gcp_iam_service_accounts`](../fetchers/gcp/iam_service_accounts) | `KSI-IAM-ELP`, `KSI-IAM-SNU`, `KSI-SVC-ASM` |
| [`gcp_iap_configuration`](../fetchers/gcp/iap_configuration) | `KSI-CNA-MAT`, `KSI-IAM-ELP` |
| [`gcp_identity_platform_configuration`](../fetchers/gcp/identity_platform_configuration) | `KSI-IAM-APM` |
| [`gcp_kms_key_configuration`](../fetchers/gcp/kms_key_configuration) | `KSI-SVC-ASM` |
| [`gcp_load_balancer_tls_configuration`](../fetchers/gcp/load_balancer_tls_configuration) | `KSI-SVC-SIN` |
| [`gcp_monitoring_uptime_checks`](../fetchers/gcp/monitoring_uptime_checks) | `KSI-CNA-OFA` |
| [`gcp_org_policy_constraints`](../fetchers/gcp/org_policy_constraints) | `KSI-CNA-EIS`, `KSI-SVC-ACM` |
| [`gcp_persistent_disk_encryption_status`](../fetchers/gcp/persistent_disk_encryption_status) | `KSI-SVC-SIN` |
| [`gcp_pubsub_topic_configuration`](../fetchers/gcp/pubsub_topic_configuration) | `KSI-SVC-SIN` |
| [`gcp_secret_manager_configuration`](../fetchers/gcp/secret_manager_configuration) | `KSI-SVC-ASM` |
| [`gcp_secure_web_proxy_configuration`](../fetchers/gcp/secure_web_proxy_configuration) | `KSI-CNA-MAT`, `KSI-CNA-RNT` |
| [`gcp_sensitive_data_protection_configuration`](../fetchers/gcp/sensitive_data_protection_configuration) | `KSI-PIY-GIV`, `KSI-SVC-EIS` |
| [`gcp_vpc_network_configuration`](../fetchers/gcp/vpc_network_configuration) | `KSI-CNA-ULN` |
| [`gcp_workload_identity_pools`](../fetchers/gcp/workload_identity_pools) | `KSI-IAM-SNU` |

### github  (17)

| Fetcher | Indicators |
|---|---|
| [`github_access_review`](../fetchers/github/access_review) | `KSI-IAM-AAM`, `KSI-IAM-ELP` |
| [`github_actions_security`](../fetchers/github/actions_security) | `KSI-CMT-VTD`, `KSI-CNA-MAT`, `KSI-IAM-SNU`, `KSI-SCR-MIT` |
| [`github_audit_log`](../fetchers/github/audit_log) | `KSI-IAM-SUS`, `KSI-MLA-LET`, `KSI-MLA-OSM` |
| [`github_branch_protection`](../fetchers/github/branch_protection) | `KSI-CMT-LMC`, `KSI-CMT-VTD`, `KSI-SVC-VRI` |
| [`github_code_scanning_alerts`](../fetchers/github/code_scanning_alerts) | `KSI-MLA-EVC`, `KSI-SVC-EIS` |
| [`github_dependabot_alerts`](../fetchers/github/dependabot_alerts) | `KSI-SCR-MON`, `KSI-SVC-EIS` |
| [`github_deployment_controls`](../fetchers/github/deployment_controls) | `KSI-CMT-LMC`, `KSI-CMT-RMV`, `KSI-CMT-VTD` |
| [`github_image_signing`](../fetchers/github/image_signing) | `KSI-SVC-VRI` |
| [`github_non_user_credentials`](../fetchers/github/non_user_credentials) | `KSI-IAM-SNU`, `KSI-SVC-ASM` |
| [`github_org_security_settings`](../fetchers/github/org_security_settings) | `KSI-CNA-EIS`, `KSI-IAM-APM`, `KSI-IAM-ELP` |
| [`github_pull_request_checks`](../fetchers/github/pull_request_checks) | `KSI-CMT-LMC`, `KSI-CMT-VTD` |
| [`github_release_integrity`](../fetchers/github/release_integrity) | `KSI-SCR-MIT`, `KSI-SVC-VRI` |
| [`github_repository_inventory`](../fetchers/github/repository_inventory) | `KSI-PIY-GIV` |
| [`github_secret_scanning`](../fetchers/github/secret_scanning) | `KSI-SVC-ASM` |
| [`github_significant_change_notifications`](../fetchers/github/significant_change_notifications) | `KSI-CMT-LMC` |
| [`github_vulnerability_disclosure`](../fetchers/github/vulnerability_disclosure) | `KSI-PIY-RVD` |
| [`github_workflow_runs`](../fetchers/github/workflow_runs) | `KSI-CMT-RMV`, `KSI-CMT-VTD` |

### gitlab  (10)

| Fetcher | Indicators |
|---|---|
| [`gitlab_access_tickets`](../fetchers/gitlab/access_tickets) | `KSI-IAM-AAM`, `KSI-IAM-APM`, `KSI-IAM-ELP`, `KSI-IAM-JIT` |
| [`gitlab_build_provenance`](../fetchers/gitlab/build_provenance) | `KSI-CMT-LMC`, `KSI-CMT-RMV`, `KSI-CMT-VTD`, `KSI-CNA-EIS`, `KSI-SCR-MIT`, `KSI-SVC-EIS`, `KSI-SVC-VRI` |
| [`gitlab_ci_cd_pipeline_config`](../fetchers/gitlab/ci_cd_pipeline_config) | `KSI-CMT-RMV`, `KSI-CMT-VTD` |
| [`gitlab_incidents`](../fetchers/gitlab/incidents) | `KSI-INR-AAR`, `KSI-INR-RIR`, `KSI-INR-RPI` |
| [`gitlab_issue_records`](../fetchers/gitlab/issue_records) | `KSI-CMT-LMC`, `KSI-SVC-EIS` |
| [`gitlab_merge_request_sast_results`](../fetchers/gitlab/merge_request_sast_results) | `KSI-CMT-LMC`, `KSI-CMT-VTD` |
| [`gitlab_merge_request_summary`](../fetchers/gitlab/merge_request_summary) | `KSI-CMT-LMC` |
| [`gitlab_project_settings`](../fetchers/gitlab/project_settings) | `KSI-CMT-LMC`, `KSI-CMT-VTD`, `KSI-IAM-JIT`, `KSI-IAM-SNU`, `KSI-PIY-RSD`, `KSI-SVC-ASM` |
| [`gitlab_project_summary`](../fetchers/gitlab/project_summary) | `KSI-PIY-GIV` |
| [`gitlab_significant_change_notifications`](../fetchers/gitlab/significant_change_notifications) | `KSI-CMT-LMC` |

### istio  (2)

| Fetcher | Indicators |
|---|---|
| [`istio_encryption_coverage`](../fetchers/istio/encryption_coverage) | `KSI-SVC-SIN` |
| [`istio_mesh_security`](../fetchers/istio/mesh_security) | `KSI-CNA-MAT`, `KSI-CNA-ULN`, `KSI-IAM-ELP`, `KSI-SVC-SIN`, `KSI-SVC-VCM` |

### jira  (6)

| Fetcher | Indicators |
|---|---|
| [`jira_access_roles`](../fetchers/jira/access_roles) | `KSI-IAM-ELP` |
| [`jira_audit_records`](../fetchers/jira/audit_records) | `KSI-CMT-LMC` |
| [`jira_change_requests`](../fetchers/jira/change_requests) | `KSI-CMT-LMC` |
| [`jira_incident_postmortems`](../fetchers/jira/incident_postmortems) | `KSI-INR-AAR`, `KSI-INR-RPI` |
| [`jira_remediation_items`](../fetchers/jira/remediation_items) | `KSI-RPL-TRC` |
| [`jira_site_inventory`](../fetchers/jira/site_inventory) | `KSI-CMT-LMC`, `KSI-INR-RPI` |

### k8s  (4)

| Fetcher | Indicators |
|---|---|
| [`k8s_admission_policies`](../fetchers/k8s/admission_policies) | `KSI-CNA-DFP`, `KSI-SCR-MIT` |
| [`k8s_eks_microservice_segmentation`](../fetchers/k8s/eks_microservice_segmentation) | `KSI-CNA-MAT`, `KSI-CNA-ULN` |
| [`k8s_eks_pod_inventory`](../fetchers/k8s/eks_pod_inventory) | `KSI-PIY-GIV` |
| [`k8s_kubectl_security`](../fetchers/k8s/kubectl_security) | `KSI-CNA-DFP`, `KSI-CNA-MAT`, `KSI-CNA-ULN` |

### keycloak  (2)

| Fetcher | Indicators |
|---|---|
| [`keycloak_admin_events`](../fetchers/keycloak/admin_events) | `KSI-IAM-AAM`, `KSI-IAM-SUS`, `KSI-MLA-LET` |
| [`keycloak_realm_security`](../fetchers/keycloak/realm_security) | `KSI-IAM-APM`, `KSI-IAM-ELP`, `KSI-IAM-SUS`, `KSI-MLA-LET` |

### knowbe4  (4)

| Fetcher | Indicators |
|---|---|
| [`knowbe4_developer_specific_training`](../fetchers/knowbe4/developer_specific_training) | `KSI-CED-RAT` |
| [`knowbe4_high_risk_training`](../fetchers/knowbe4/high_risk_training) | `KSI-CED-RAT` |
| [`knowbe4_module_based_summary`](../fetchers/knowbe4/module_based_summary) | `KSI-CED-RAT` |
| [`knowbe4_security_awareness_training`](../fetchers/knowbe4/security_awareness_training) | `KSI-CED-RAT` |

### kubernetes  (2)

| Fetcher | Indicators |
|---|---|
| [`kubernetes_keycloak_bootstrap`](../fetchers/kubernetes/keycloak_bootstrap) | `KSI-IAM-AAM` |
| [`kubernetes_workload_resilience`](../fetchers/kubernetes/workload_resilience) | `KSI-CNA-OFA` |

### nist  (1)

| Fetcher | Indicators |
|---|---|
| `nist_cmvp_module_validation_status` | `KSI-SVC-SIN`, `KSI-SVC-VRI` |

### oci  (15)

| Fetcher | Indicators |
|---|---|
| [`oci_audit_logging_events`](../fetchers/oci/audit_logging_events) | `KSI-MLA-LET`, `KSI-MLA-OSM` |
| [`oci_bastion_sessions`](../fetchers/oci/bastion_sessions) | `KSI-IAM-ELP`, `KSI-IAM-JIT` |
| [`oci_block_volume_encryption`](../fetchers/oci/block_volume_encryption) | `KSI-SVC-SIN` |
| [`oci_certificates`](../fetchers/oci/certificates) | `KSI-SVC-SIN`, `KSI-SVC-VCM` |
| [`oci_cloud_guard_posture`](../fetchers/oci/cloud_guard_posture) | `KSI-CNA-EIS`, `KSI-MLA-EVC` |
| [`oci_compute_instances`](../fetchers/oci/compute_instances) | `KSI-CNA-MAT`, `KSI-SVC-SIN`, `KSI-SVC-VRI` |
| [`oci_data_service_exposure`](../fetchers/oci/data_service_exposure) | `KSI-CNA-MAT`, `KSI-CNA-RNT`, `KSI-SVC-SIN` |
| [`oci_dependency_vulnerabilities`](../fetchers/oci/dependency_vulnerabilities) | `KSI-SCR-MIT`, `KSI-SCR-MON` |
| [`oci_iam_password_policy`](../fetchers/oci/iam_password_policy) | `KSI-IAM-APM` |
| [`oci_iam_policies`](../fetchers/oci/iam_policies) | `KSI-IAM-ELP`, `KSI-IAM-SNU` |
| [`oci_iam_users_credentials`](../fetchers/oci/iam_users_credentials) | `KSI-IAM-APM`, `KSI-IAM-ELP`, `KSI-IAM-SNU` |
| [`oci_network_exposure`](../fetchers/oci/network_exposure) | `KSI-CNA-MAT`, `KSI-CNA-RNT`, `KSI-MLA-LET` |
| [`oci_object_storage_buckets`](../fetchers/oci/object_storage_buckets) | `KSI-IAM-ELP`, `KSI-MLA-LET`, `KSI-SVC-SIN` |
| [`oci_vault_keys`](../fetchers/oci/vault_keys) | `KSI-SVC-ASM`, `KSI-SVC-SIN` |
| [`oci_zpr_policies`](../fetchers/oci/zpr_policies) | `KSI-CNA-RNT`, `KSI-CNA-ULN` |

### okta  (8)

| Fetcher | Indicators |
|---|---|
| [`okta_authenticators`](../fetchers/okta/authenticators) | `KSI-IAM-APM` |
| [`okta_automated_account_management`](../fetchers/okta/automated_account_management) | `KSI-IAM-AAM` |
| [`okta_just_in_time_authorization`](../fetchers/okta/just_in_time_authorization) | `KSI-IAM-JIT` |
| [`okta_least_privilege`](../fetchers/okta/least_privilege) | `KSI-IAM-ELP` |
| [`okta_non_user_accounts_authentication`](../fetchers/okta/non_user_accounts_authentication) | `KSI-IAM-SNU` |
| [`okta_passwordless_authentication`](../fetchers/okta/passwordless_authentication) | `KSI-IAM-APM` |
| [`okta_phishing_resistant_mfa`](../fetchers/okta/phishing_resistant_mfa) | `KSI-IAM-APM` |
| [`okta_suspicious_activity_management`](../fetchers/okta/suspicious_activity_management) | `KSI-IAM-SUS` |

### paramify  (4)

| Fetcher | Indicators |
|---|---|
| [`paramify_accepted_vulnerabilities`](../fetchers/paramify/accepted_vulnerabilities) | `KSI-SVC-EIS` |
| [`paramify_historical_ver_activity`](../fetchers/paramify/historical_ver_activity) | `KSI-SVC-EIS` |
| [`paramify_validator_results`](../fetchers/paramify/validator_results) | `KSI-PIY-RIS` |
| [`paramify_vulnerability_detail_report`](../fetchers/paramify/vulnerability_detail_report) | `KSI-SVC-EIS` |

### qualys  (5)

| Fetcher | Indicators |
|---|---|
| [`qualys_host_inventory`](../fetchers/qualys/host_inventory) | `KSI-PIY-GIV` |
| [`qualys_scan_coverage`](../fetchers/qualys/scan_coverage) | `KSI-CNA-EIS`, `KSI-SVC-EIS` |
| [`qualys_scan_schedules`](../fetchers/qualys/scan_schedules) | `KSI-CNA-EIS` |
| [`qualys_vulnerability_findings`](../fetchers/qualys/vulnerability_findings) | `KSI-SCR-MON`, `KSI-SVC-EIS` |
| [`qualys_vulnerability_remediation`](../fetchers/qualys/vulnerability_remediation) | `KSI-SVC-EIS` |

### rippling  (3)

| Fetcher | Indicators |
|---|---|
| [`rippling_all_employees`](../fetchers/rippling/all_employees) | `KSI-IAM-AAM` |
| [`rippling_current_employees`](../fetchers/rippling/current_employees) | `KSI-IAM-AAM` |
| [`rippling_devices`](../fetchers/rippling/devices) | `KSI-PIY-GIV` |

### sentinelone  (6)

| Fetcher | Indicators |
|---|---|
| [`sentinelone_activities`](../fetchers/sentinelone/activities) | `KSI-MLA-RVL` |
| [`sentinelone_agents`](../fetchers/sentinelone/agents) | `KSI-CNA-EIS`, `KSI-PIY-GIV` |
| [`sentinelone_cloud_detection_rules`](../fetchers/sentinelone/cloud_detection_rules) | `KSI-MLA-RVL` |
| [`sentinelone_policies`](../fetchers/sentinelone/policies) | `KSI-CNA-EIS` |
| [`sentinelone_user_config`](../fetchers/sentinelone/user_config) | `KSI-IAM-APM`, `KSI-IAM-ELP` |
| [`sentinelone_xdr_assets`](../fetchers/sentinelone/xdr_assets) | `KSI-PIY-GIV` |

### servicenow  (3)

| Fetcher | Indicators |
|---|---|
| [`servicenow_after_action_reports`](../fetchers/servicenow/after_action_reports) | `KSI-INR-AAR` |
| [`servicenow_cmdb_summary`](../fetchers/servicenow/cmdb_summary) | `KSI-PIY-GIV` |
| [`servicenow_rro`](../fetchers/servicenow/rro) | `KSI-RPL-RRO`, `KSI-RPL-TRC` |

### sophos  (4)

| Fetcher | Indicators |
|---|---|
| [`sophos_agent_updates`](../fetchers/sophos/agent_updates) | `KSI-CNA-IBP` |
| [`sophos_endpoint_inventory`](../fetchers/sophos/endpoint_inventory) | `KSI-PIY-GIV` |
| [`sophos_endpoint_protection`](../fetchers/sophos/endpoint_protection) | `KSI-CNA-RVP`, `KSI-SVC-EIS` |
| [`sophos_threat_protection_policies`](../fetchers/sophos/threat_protection_policies) | `KSI-CNA-RVP`, `KSI-SVC-EIS` |

### splunk  (8)

| Fetcher | Indicators |
|---|---|
| [`splunk_alert_delivery`](../fetchers/splunk/alert_delivery) | `KSI-MLA-RVL` |
| [`splunk_alert_rules`](../fetchers/splunk/alert_rules) | `KSI-MLA-OSM`, `KSI-MLA-RVL` |
| [`splunk_data_inputs`](../fetchers/splunk/data_inputs) | `KSI-MLA-LET` |
| [`splunk_index_activity`](../fetchers/splunk/index_activity) | `KSI-MLA-OSM` |
| [`splunk_index_retention`](../fetchers/splunk/index_retention) | `KSI-MLA-OSM` |
| [`splunk_inventory`](../fetchers/splunk/inventory) | `KSI-PIY-GIV` |
| [`splunk_log_source_freshness`](../fetchers/splunk/log_source_freshness) | `KSI-MLA-LET`, `KSI-MLA-OSM` |
| [`splunk_role_index_access`](../fetchers/splunk/role_index_access) | `KSI-MLA-ALA` |

### wiz  (12)

| Fetcher | Indicators |
|---|---|
| [`wiz_attack_surface_findings`](../fetchers/wiz/attack_surface_findings) | `KSI-CNA-MAT`, `KSI-SVC-EIS` |
| [`wiz_cloud_configuration_posture`](../fetchers/wiz/cloud_configuration_posture) | `KSI-CNA-EIS`, `KSI-MLA-EVC` |
| [`wiz_code_findings`](../fetchers/wiz/code_findings) | `KSI-CMT-VTD`, `KSI-PIY-RSD` |
| [`wiz_container_vulnerabilities`](../fetchers/wiz/container_vulnerabilities) | `KSI-SVC-EIS` |
| [`wiz_file_integrity_monitoring`](../fetchers/wiz/file_integrity_monitoring) | `KSI-MLA-OSM`, `KSI-SVC-VRI` |
| [`wiz_host_configuration_posture`](../fetchers/wiz/host_configuration_posture) | `KSI-MLA-EVC`, `KSI-SVC-ACM` |
| [`wiz_infrastructure_vulnerabilities`](../fetchers/wiz/infrastructure_vulnerabilities) | `KSI-SVC-EIS` |
| [`wiz_inventory`](../fetchers/wiz/inventory) | `KSI-PIY-GIV` |
| [`wiz_posture_issues`](../fetchers/wiz/posture_issues) | `KSI-CNA-EIS`, `KSI-SVC-EIS` |
| [`wiz_scan_coverage`](../fetchers/wiz/scan_coverage) | `KSI-CNA-EIS`, `KSI-PIY-GIV` |
| [`wiz_tenant_security_settings`](../fetchers/wiz/tenant_security_settings) | `KSI-CNA-RNT`, `KSI-IAM-SNU` |
| [`wiz_threat_detections`](../fetchers/wiz/threat_detections) | `KSI-IAM-SUS`, `KSI-INR-RPI`, `KSI-MLA-OSM` |

### Unmapped

[`aws_codecommit_repositories`](../fetchers/aws/codecommit_repositories), [`aws_discovery_beta`](../fetchers/aws/discovery_beta), [`aws_inspector_ecr_report`](../fetchers/aws/inspector_ecr_report), [`aws_inspector_findings_report`](../fetchers/aws/inspector_findings_report), [`azure_defender_sql_vulnerability_report`](../fetchers/azure/defender_sql_vulnerability_report), [`azure_defender_vulnerability_report`](../fetchers/azure/defender_vulnerability_report), [`crowdstrike_spotlight_vulnerability_report`](../fetchers/crowdstrike/spotlight_vulnerability_report), [`demo_hello`](../fetchers/demo/hello), [`demo_policy_check`](../comparators/demo/policy_check), [`github_code_scanning_report`](../fetchers/github/code_scanning_report), [`github_dependabot_report`](../fetchers/github/dependabot_report), [`github_secret_scanning_report`](../fetchers/github/secret_scanning_report), [`keycloak_service_accounts`](../fetchers/keycloak/service_accounts), [`keycloak_users_and_roles`](../fetchers/keycloak/users_and_roles), [`knowbe4_discovery_beta`](../fetchers/knowbe4/discovery_beta), [`kubernetes_workload_images`](../fetchers/kubernetes/workload_images), [`loki_log_ingestion`](../fetchers/loki/log_ingestion), [`openscap_benchmark_results`](../fetchers/openscap/benchmark_results), [`qualys_stig_compliance_report`](../fetchers/qualys/stig_compliance_report), [`qualys_vmdr_vulnerability_findings`](../fetchers/qualys/vmdr_vulnerability_findings), [`qualys_was_findings`](../fetchers/qualys/was_findings), [`qualys_was_findings_csv`](../fetchers/qualys/was_findings_csv), [`sentinelone_sites`](../fetchers/sentinelone/sites), [`servicenow_cases`](../fetchers/servicenow/cases), [`servicenow_change_attachments`](../fetchers/servicenow/change_attachments), [`servicenow_changes`](../fetchers/servicenow/changes), [`servicenow_scripted_rest`](../fetchers/servicenow/scripted_rest), [`sophos_endpoint_check_in`](../fetchers/sophos/endpoint_check_in), [`splunk_search`](../fetchers/splunk/search), [`splunk_vulnerability_report`](../fetchers/splunk/vulnerability_report), [`tenable_vuln_export`](../fetchers/tenable/vuln_export), [`tenable_vuln_scan`](../fetchers/tenable/vuln_scan), [`tenable_vuln_scan_csv`](../fetchers/tenable/vuln_scan_csv), [`web_page_text`](../fetchers/web/page_text), [`web_vulnerability_disclosure`](../fetchers/web/vulnerability_disclosure), [`wiz_issues_report`](../fetchers/wiz/issues_report), [`wiz_stig_compliance_report`](../fetchers/wiz/stig_compliance_report), [`wiz_vulnerability_findings`](../fetchers/wiz/vulnerability_findings), [`zendesk_help_center_section`](../fetchers/zendesk/help_center_section) — deliberately carry no mapping.

# FedRAMP 20x KSI evidence mapping

Find the fetchers that collect evidence for each FedRAMP 20x Key Security Indicator (KSI).

These mappings are suggestions. Confirm them with your assessor ([what a mapping claims](#what-a-mapping-claims)).

## Coverage

Fetchers cover **37 of the 37** KSIs that configuration can show. The other 9 need evidence from HR, training or a process. Select a KSI to see its fetchers.

| KSI | Name | Fetchers | Platforms |
|---|---|---|---|
| [`KSI-CNA-DFP`](#ksi-cna-dfp--defining-functionality-and-privileges) | Defining Functionality and Privileges | 11 | Azure, Kubernetes and AWS |
| [`KSI-CNA-EIS`](#ksi-cna-eis--enforcing-intended-state-optional-at-low) | Enforcing Intended State | 17 | Azure, Wiz, Qualys and 6 more |
| [`KSI-CNA-IBP`](#ksi-cna-ibp--implementing-best-practices) | Implementing Best Practices | 11 | AWS, Azure, CrowdStrike and 3 more |
| [`KSI-CNA-MAT`](#ksi-cna-mat--minimizing-attack-surface) | Minimizing Attack Surface | 43 | Azure, AWS, GCP and 6 more |
| [`KSI-CNA-OFA`](#ksi-cna-ofa--optimizing-for-availability) | Optimizing for Availability | 29 | Azure, AWS, Better Stack and Kubernetes (any cluster) |
| [`KSI-CNA-RNT`](#ksi-cna-rnt--restricting-network-traffic) | Restricting Network Traffic | 41 | Azure, AWS, Oracle Cloud and 3 more |
| [`KSI-CNA-RVP`](#ksi-cna-rvp--reviewing-protections) | Reviewing Protections | 12 | AWS, Azure and Sophos Central |
| [`KSI-CNA-ULN`](#ksi-cna-uln--using-logical-networking) | Using Logical Networking | 24 | Azure, AWS, GCP and 3 more |
| [`KSI-SVC-ACM`](#ksi-svc-acm--automating-configuration-management) | Automating Configuration Management | 9 | AWS, Azure, Argo CD and 2 more |
| [`KSI-SVC-ASM`](#ksi-svc-asm--automating-secret-management) | Automating Secret Management | 24 | Azure, AWS, GCP and 5 more |
| [`KSI-SVC-EIS`](#ksi-svc-eis--evaluating-and-improving-security) | Evaluating and Improving Security | 39 | AWS, Azure, Paramify and 8 more |
| [`KSI-SVC-PRR`](#ksi-svc-prr--preventing-residual-risk-optional-at-low) | Preventing Residual Risk | 4 | Azure |
| [`KSI-SVC-RUD`](#ksi-svc-rud--removing-unwanted-data-optional-at-low) | Removing Unwanted Data | 2 | Azure |
| [`KSI-SVC-SIN`](#ksi-svc-sin--securing-information) | Securing Information | 90 | AWS, Azure, GCP and 5 more |
| [`KSI-SVC-VCM`](#ksi-svc-vcm--validating-communications-optional-at-low) | Validating Communications | 6 | Azure, AWS, Istio and Oracle Cloud |
| [`KSI-SVC-VRI`](#ksi-svc-vri--validating-resource-integrity) | Validating Resource Integrity | 15 | Azure, GitHub, GCP and 6 more |
| [`KSI-MLA-ALA`](#ksi-mla-ala--authorizing-log-access-optional-at-low) | Authorizing Log Access | 5 | Azure, Elastic and Splunk |
| [`KSI-MLA-EVC`](#ksi-mla-evc--evaluating-configurations) | Evaluating Configurations | 19 | AWS, Azure, Checkov and 6 more |
| [`KSI-MLA-LET`](#ksi-mla-let--logging-event-types) | Logging Event Types | 41 | Azure, Datadog, Oracle Cloud and 7 more |
| [`KSI-MLA-OSM`](#ksi-mla-osm--operating-siem-capability) | Operating SIEM Capability | 35 | Azure, Datadog, Splunk and 9 more |
| [`KSI-MLA-RVL`](#ksi-mla-rvl--reviewing-logs) | Reviewing Logs | 21 | Azure, AWS, Datadog and 4 more |
| [`KSI-IAM-AAM`](#ksi-iam-aam--automating-account-management) | Automating Account Management | 14 | Azure, Rippling, AWS and 5 more |
| [`KSI-IAM-APM`](#ksi-iam-apm--adopting-passwordless-methods) | Adopting Passwordless Methods | 23 | Azure, AWS, Okta and 6 more |
| [`KSI-IAM-ELP`](#ksi-iam-elp--ensuring-least-privilege) | Ensuring Least Privilege | 48 | Azure, AWS, GCP and 15 more |
| [`KSI-IAM-JIT`](#ksi-iam-jit--authorizing-just-in-time) | Authorizing Just-in-Time | 11 | Azure, AWS, GitLab and 2 more |
| [`KSI-IAM-SNU`](#ksi-iam-snu--securing-non-user-authentication) | Securing Non-User Authentication | 30 | Azure, AWS, GCP and 9 more |
| [`KSI-IAM-SUS`](#ksi-iam-sus--responding-to-suspicious-activity) | Responding to Suspicious Activity | 12 | Azure, Keycloak, AWS and 3 more |
| [`KSI-CMT-LMC`](#ksi-cmt-lmc--logging-changes) | Logging Changes | 25 | Azure, GitLab, AWS and 6 more |
| [`KSI-CMT-RMV`](#ksi-cmt-rmv--redeploying-vs-modifying) | Redeploying vs Modifying | 13 | Azure, Argo CD, AWS and 2 more |
| [`KSI-CMT-RVP`](#ksi-cmt-rvp--reviewing-change-procedures) | Reviewing Change Procedures | 1 | Azure |
| [`KSI-CMT-VTD`](#ksi-cmt-vtd--validating-throughout-deployment) | Validating Throughout Deployment | 15 | GitHub, GitLab, AWS and 3 more |
| [`KSI-RPL-ABO`](#ksi-rpl-abo--aligning-backups-with-objectives) | Aligning Backups with Objectives | 23 | Azure, AWS, GCP and Velero |
| [`KSI-RPL-ARP`](#ksi-rpl-arp--aligning-recovery-plan) | Aligning Recovery Plan | 2 | Azure |
| [`KSI-RPL-RRO`](#ksi-rpl-rro--reviewing-recovery-objectives) | Reviewing Recovery Objectives | 4 | Azure and ServiceNow |
| [`KSI-RPL-TRC`](#ksi-rpl-trc--testing-recovery-capabilities) | Testing Recovery Capabilities | 10 | Azure, Jira, ServiceNow and Velero |
| [`KSI-PIY-GIV`](#ksi-piy-giv--generating-inventories) | Generating Inventories | 26 | Azure, AWS, Datadog and 11 more |
| [`KSI-PIY-RES`](#ksi-piy-res--reviewing-executive-support) | Reviewing Executive Support | 1 | Azure |
| [`KSI-PIY-RIS`](#ksi-piy-ris--reviewing-investments-in-security) | Reviewing Investments in Security | 2 | Azure and Paramify |
| [`KSI-PIY-RSD`](#ksi-piy-rsd--reviewing-security-in-the-sdlc) | Reviewing Security in the SDLC | 3 | Azure, GitLab and Wiz |
| [`KSI-PIY-RVD`](#ksi-piy-rvd--reviewing-vulnerability-disclosures) | Reviewing Vulnerability Disclosures | 1 | GitHub |
| [`KSI-SCR-MIT`](#ksi-scr-mit--mitigating-supply-chain-risk) | Mitigating Supply Chain Risk | 10 | FedRAMP Marketplace, GitHub, GitLab and 4 more |
| [`KSI-SCR-MON`](#ksi-scr-mon--monitoring-supply-chain-risk) | Monitoring Supply Chain Risk | 15 | AWS, FedRAMP Marketplace, Azure and 6 more |
| [`KSI-CED-RAT`](#ksi-ced-rat--reviewing-all-training) | Reviewing All Training | 10 | Cornerstone, KnowBe4, Azure and Rippling |
| [`KSI-INR-AAR`](#ksi-inr-aar--generating-after-action-reports) | Generating After Action Reports | 5 | Azure, Datadog, GitLab and 2 more |
| [`KSI-INR-RIR`](#ksi-inr-rir--reviewing-incident-response-procedures) | Reviewing Incident Response Procedures | 4 | Alertmanager, AWS, Azure and GitLab |
| [`KSI-INR-RPI`](#ksi-inr-rpi--reviewing-past-incidents) | Reviewing Past Incidents | 6 | Jira, Azure, Datadog and 2 more |

## Indicators, and what covers them

### Cloud Native Architecture (CNA)

#### `KSI-CNA-DFP` — Defining Functionality and Privileges

The functionality and privileges for infrastructure and services are strictly defined.

<details><summary><b>11 fetchers</b>: Azure, Kubernetes and AWS</summary>

| Platform | Fetchers |
|---|---|
| AWS | [Organizations Service Control Policies](../fetchers/aws/organizations_scp) |
| Azure | [AKS Workload Security](../fetchers/azure/aks_workload_security), [App Service Configuration](../fetchers/azure/app_service_configuration), [Network Security Groups](../fetchers/azure/network_security_groups), [RBAC Custom Role Definitions](../fetchers/azure/rbac_custom_roles), [RBAC Role Assignments](../fetchers/azure/rbac_role_assignments), [Resource Locks](../fetchers/azure/resource_locks), [SQL Managed Instance Configuration](../fetchers/azure/sql_managed_instance_configuration), [VNet Egress Routing](../fetchers/azure/vnet_egress_routing) |
| Kubernetes | [Admission Policies](../fetchers/k8s/admission_policies), [Kubectl Security](../fetchers/k8s/kubectl_security) |

NIST 800-53 controls: CM-2, SI-3

</details>

#### `KSI-CNA-EIS` — Enforcing Intended State *(optional at Low)*

Automated services are used to persistently assess the security of all machine-based information resources and automatically enforce their intended operational state.

<details><summary><b>17 fetchers</b>: Azure, Wiz, Qualys and 6 more</summary>

| Platform | Fetchers |
|---|---|
| Argo CD | [Application Sync](../fetchers/argocd/application_sync) |
| Azure | [Microsoft Defender for Cloud Security Assessments](../fetchers/azure/defender_assessments), [Microsoft Defender for Cloud Plans](../fetchers/azure/defender_plans), [Policy Assignments](../fetchers/azure/policy_assignments), [Policy Compliance State](../fetchers/azure/policy_compliance), [Resource Inventory](../fetchers/azure/resource_inventory) |
| CrowdStrike | [Prevention Policies](../fetchers/crowdstrike/prevention_policies) |
| GitHub | [Organization Security Settings](../fetchers/github/org_security_settings) |
| GitLab | [Build Provenance](../fetchers/gitlab/build_provenance) |
| Oracle Cloud | [Continuous Security Posture Assessment and Enforcement](../fetchers/oci/cloud_guard_posture) |
| Qualys | [Scan Coverage](../fetchers/qualys/scan_coverage), [Scan Schedules](../fetchers/qualys/scan_schedules) |
| SentinelOne | [Agents](../fetchers/sentinelone/agents), [Policies](../fetchers/sentinelone/policies) |
| Wiz | [Cloud Configuration Posture](../fetchers/wiz/cloud_configuration_posture), [Posture Issues](../fetchers/wiz/posture_issues), [Scan Coverage](../fetchers/wiz/scan_coverage) |

NIST 800-53 controls: CA-2.1, CA-7.1

</details>

#### `KSI-CNA-IBP` — Implementing Best Practices

The use and configuration of third-party machine-based information resources is persistently compared against the original provider's best practices and guidance.

<details><summary><b>11 fetchers</b>: AWS, Azure, CrowdStrike and 3 more</summary>

| Platform | Fetchers |
|---|---|
| AWS | [Config Conformance Packs](../fetchers/aws/config_conformance_packs), [Security Hub FSBP Findings Summary](../fetchers/aws/securityhub_fsbp_findings), [Security Hub Findings {standard}](../fetchers/aws/securityhub_standards_findings), [Security Hub Status](../fetchers/aws/securityhub_status) |
| Azure | [Microsoft Defender for Cloud Regulatory Compliance](../fetchers/azure/defender_regulatory_compliance), [Policy Assignments](../fetchers/azure/policy_assignments), [Service Health Advisories](../fetchers/azure/service_health_advisories) |
| CrowdStrike | [Zero Trust Assessment](../fetchers/crowdstrike/zero_trust_assessment) |
| Datadog | [Organization Security Settings](../fetchers/datadog/org_security_settings) |
| GCP | [GKE Cluster Configuration](../fetchers/gcp/gke_cluster_configuration) |
| Sophos Central | [Agent Updates](../fetchers/sophos/agent_updates) |

NIST 800-53 controls: AC-17.3, CM-2, PL-10

</details>

#### `KSI-CNA-MAT` — Minimizing Attack Surface

Machine-based information resources are persistently reviewed to ensure they have a minimal attack surface and that lateral movement is minimized if compromised.

<details><summary><b>43 fetchers</b>: Azure, AWS, GCP and 6 more</summary>

| Platform | Fetchers |
|---|---|
| AWS | [Direct Connect and Site-to-Site VPN](../fetchers/aws/direct_connect_vpn), [EC2 Public Exposure](../fetchers/aws/ec2_public_exposure), [S3 Block Public Access](../fetchers/aws/s3_public_access_block), [Security Groups](../fetchers/aws/security_groups) |
| Azure | [AI Hub and Project Configuration](../fetchers/azure/ai_hub_configuration), [AI Services Configuration](../fetchers/azure/ai_services_configuration), [Kubernetes Service Cluster Configuration](../fetchers/azure/aks_cluster_configuration), [AKS Workload Security](../fetchers/azure/aks_workload_security), [API Management Configuration](../fetchers/azure/api_management_configuration), [Application Gateway TLS Listeners](../fetchers/azure/app_gateway_tls_listeners), [Application Gateway WAF](../fetchers/azure/app_gateway_waf), [App Service Configuration](../fetchers/azure/app_service_configuration), [Bastion Configuration](../fetchers/azure/bastion_configuration), [Container Registry Configuration](../fetchers/azure/container_registry_configuration), [Container Workloads Configuration](../fetchers/azure/container_workloads_configuration), [Data Services Configuration](../fetchers/azure/data_services_configuration), [Databricks Workspace Configuration](../fetchers/azure/databricks_workspace_configuration), [DNS Zone Configuration and DNSSEC](../fetchers/azure/dns_configuration), [Firewall Configuration](../fetchers/azure/firewall_configuration), [Front Door TLS](../fetchers/azure/front_door_tls), [Front Door WAF Coverage](../fetchers/azure/front_door_waf_coverage), [Front Door WAF Policies](../fetchers/azure/front_door_waf_policies), [Function App Configuration](../fetchers/azure/function_app_configuration), [Key Vault Configuration](../fetchers/azure/key_vault_configuration), [MySQL Flexible Server Configuration](../fetchers/azure/mysql_configuration), [Network Security Groups](../fetchers/azure/network_security_groups), [Private Endpoint Configuration](../fetchers/azure/private_endpoint_configuration), [SQL Managed Instance Configuration](../fetchers/azure/sql_managed_instance_configuration), [SQL Server Configuration](../fetchers/azure/sql_server_configuration), [Virtual Machine Hardening](../fetchers/azure/vm_hardening_status) |
| CrowdStrike | [Firewall Policies](../fetchers/crowdstrike/firewall_policies) |
| GCP | [Cloud SQL Network Configuration](../fetchers/gcp/cloud_sql_network_configuration), [Compute Engine Instance Configuration](../fetchers/gcp/compute_instance_configuration), [VPC Firewall Rules](../fetchers/gcp/firewall_rules), [GKE Cluster Configuration](../fetchers/gcp/gke_cluster_configuration) |
| GitHub | [Actions Security](../fetchers/github/actions_security) |
| Istio | [Mesh Security](../fetchers/istio/mesh_security) |
| Kubernetes | [EKS Microservice Segmentation](../fetchers/k8s/eks_microservice_segmentation), [Kubectl Security](../fetchers/k8s/kubectl_security) |
| Oracle Cloud | [Instance Hardening and Exposure](../fetchers/oci/compute_instances), [Managed Data Service Exposure and Encryption](../fetchers/oci/data_service_exposure), [Network Traffic Rules and Internet Reachability](../fetchers/oci/network_exposure) |
| Wiz | [Attack Surface Findings](../fetchers/wiz/attack_surface_findings) |

NIST 800-53 controls: AC-17.3, AC-18.1, AC-18.3, AC-20.1, CA-9, SC-7.3, SC-7.4, SC-7.5, SC-7.8, SC-8, SC-10, SI-10, SI-11, SI-16

</details>

#### `KSI-CNA-OFA` — Optimizing for Availability

Machine-based information resources are persistently reviewed to ensure they are appropriately optimized for high availability and rapid recovery.

<details><summary><b>29 fetchers</b>: Azure, AWS, Better Stack and Kubernetes (any cluster)</summary>

| Platform | Fetchers |
|---|---|
| AWS | [AOAG Health](../fetchers/aws/aoag_health), [Auto Scaling High Availability](../fetchers/aws/auto_scaling_high_availability), [Backup Recovery High Availability](../fetchers/aws/backup_recovery_high_availability), [CloudWatch High Availability](../fetchers/aws/cloudwatch_high_availability), [Database High Availability](../fetchers/aws/database_high_availability), [EC2 Instance Inventory](../fetchers/aws/ec2_instance_inventory), [EFS High Availability](../fetchers/aws/efs_high_availability), [EKS High Availability](../fetchers/aws/eks_high_availability), [Global Accelerator High Availability](../fetchers/aws/global_accelerator_ha), [Load Balancer High Availability](../fetchers/aws/load_balancer_high_availability), [Network Resilience High Availability](../fetchers/aws/network_resilience_high_availability), [Route 53 High Availability](../fetchers/aws/route53_high_availability) |
| Azure | [Kubernetes Service Cluster Configuration](../fetchers/azure/aks_cluster_configuration), [App Service Plans](../fetchers/azure/app_service_plans), [Backup Vault Protection](../fetchers/azure/backup_vault_protection), [Cosmos DB Account Configuration](../fetchers/azure/cosmosdb_configuration), [Data Services Configuration](../fetchers/azure/data_services_configuration), [Endpoint Availability](../fetchers/azure/endpoint_availability), [Front Door Origins](../fetchers/azure/front_door_origins), [Managed Redis Configuration](../fetchers/azure/managed_redis_configuration), [MySQL Flexible Server Configuration](../fetchers/azure/mysql_configuration), [PostgreSQL Flexible Server Configuration](../fetchers/azure/postgresql_configuration), [Cache for Redis Configuration](../fetchers/azure/redis_cache_configuration), [SQL Managed Instance Backups](../fetchers/azure/sql_managed_instance_backups), [Storage Encryption](../fetchers/azure/storage_encryption_status), [VPN Gateway and Connection Configuration](../fetchers/azure/vpn_gateway_configuration), [Zone Redundancy](../fetchers/azure/zone_redundancy) |
| Better Stack | [Public Status Page](../fetchers/betterstack/public_status_page) |
| Kubernetes (any cluster) | [Kubernetes Workload Resilience](../fetchers/kubernetes/workload_resilience) |

</details>

#### `KSI-CNA-RNT` — Restricting Network Traffic

Machine-based information resources are persistently reviewed to ensure they are appropriately configured to limit inbound and outbound network traffic.

<details><summary><b>41 fetchers</b>: Azure, AWS, Oracle Cloud and 3 more</summary>

| Platform | Fetchers |
|---|---|
| AWS | [Client VPN Endpoints](../fetchers/aws/client_vpn_endpoints), [Direct Connect and Site-to-Site VPN](../fetchers/aws/direct_connect_vpn), [Network ACLs](../fetchers/aws/network_acls), [Network Firewall Rules](../fetchers/aws/network_firewall_rules), [Route 53 Resolver DNS Security](../fetchers/aws/route53_resolver_dns_security), [S3 Block Public Access](../fetchers/aws/s3_public_access_block), [Security Groups](../fetchers/aws/security_groups), [Transit Gateway Routes](../fetchers/aws/transit_gateway_routes), [Amazon WorkSpaces Directories and WorkSpaces](../fetchers/aws/workspaces) |
| Azure | [AI Hub and Project Configuration](../fetchers/azure/ai_hub_configuration), [Kubernetes Service Cluster Configuration](../fetchers/azure/aks_cluster_configuration), [API Management Configuration](../fetchers/azure/api_management_configuration), [Application Gateway WAF](../fetchers/azure/app_gateway_waf), [App Service Configuration](../fetchers/azure/app_service_configuration), [Bastion Configuration](../fetchers/azure/bastion_configuration), [Cosmos DB Account Configuration](../fetchers/azure/cosmosdb_configuration), [DNS Security Policy](../fetchers/azure/dns_resolver_policy), [Firewall Configuration](../fetchers/azure/firewall_configuration), [Front Door Origins](../fetchers/azure/front_door_origins), [Front Door WAF Coverage](../fetchers/azure/front_door_waf_coverage), [Front Door WAF Policies](../fetchers/azure/front_door_waf_policies), [Key Vault Configuration](../fetchers/azure/key_vault_configuration), [Managed Redis Configuration](../fetchers/azure/managed_redis_configuration), [Network Security Groups](../fetchers/azure/network_security_groups), [PostgreSQL Flexible Server Configuration](../fetchers/azure/postgresql_configuration), [Private DNS Zone Configuration](../fetchers/azure/private_dns_zone_configuration), [Private Endpoint Configuration](../fetchers/azure/private_endpoint_configuration), [Cache for Redis Configuration](../fetchers/azure/redis_cache_configuration), [SQL Managed Instance Configuration](../fetchers/azure/sql_managed_instance_configuration), [SQL Server Configuration](../fetchers/azure/sql_server_configuration), [Storage Encryption](../fetchers/azure/storage_encryption_status), [Virtual WAN, Hub and VPN Configuration](../fetchers/azure/virtual_wan_configuration), [VNet Egress Routing](../fetchers/azure/vnet_egress_routing), [VPN Gateway and Connection Configuration](../fetchers/azure/vpn_gateway_configuration) |
| CrowdStrike | [Firewall Policies](../fetchers/crowdstrike/firewall_policies) |
| GCP | [Cloud SQL Network Configuration](../fetchers/gcp/cloud_sql_network_configuration), [VPC Firewall Rules](../fetchers/gcp/firewall_rules) |
| Oracle Cloud | [Managed Data Service Exposure and Encryption](../fetchers/oci/data_service_exposure), [Network Traffic Rules and Internet Reachability](../fetchers/oci/network_exposure), [Zero Trust Network Flow Policy](../fetchers/oci/zpr_policies) |
| Wiz | [Tenant Security Settings](../fetchers/wiz/tenant_security_settings) |

NIST 800-53 controls: AC-17.3, CA-9, CM-7.1, SC-7.5, SI-8

</details>

#### `KSI-CNA-RVP` — Reviewing Protections

The effectiveness of protection against denial of service attacks and other unwanted activity for machine-based information resources is persistently reviewed.

<details><summary><b>12 fetchers</b>: AWS, Azure and Sophos Central</summary>

| Platform | Fetchers |
|---|---|
| AWS | [ALB WAF Coverage](../fetchers/aws/alb_waf_coverage), [CloudFront Distribution Security](../fetchers/aws/cloudfront_distribution_security), [Shield Advanced DoS Protection](../fetchers/aws/shield_dos_protection), [WAF All Rules](../fetchers/aws/waf_all_rules), [WAF DoS Rules](../fetchers/aws/waf_dos_rules) |
| Azure | [Application Gateway WAF](../fetchers/azure/app_gateway_waf), [DDoS Protection](../fetchers/azure/ddos_protection), [Front Door WAF Coverage](../fetchers/azure/front_door_waf_coverage), [Front Door WAF Policies](../fetchers/azure/front_door_waf_policies), [WAF and DDoS Activity](../fetchers/azure/waf_ddos_activity) |
| Sophos Central | [Endpoint Protection](../fetchers/sophos/endpoint_protection), [Threat Protection Policies](../fetchers/sophos/threat_protection_policies) |

NIST 800-53 controls: SC-5, SI-8, SI-8.2

</details>

#### `KSI-CNA-ULN` — Using Logical Networking

Logical networking and related capabilities are used and persistently reviewed to enforce traffic flow controls.

<details><summary><b>24 fetchers</b>: Azure, AWS, GCP and 3 more</summary>

| Platform | Fetchers |
|---|---|
| AWS | [Client VPN Endpoints](../fetchers/aws/client_vpn_endpoints), [Network ACLs](../fetchers/aws/network_acls), [Network Firewall Rules](../fetchers/aws/network_firewall_rules), [Transit Gateway Routes](../fetchers/aws/transit_gateway_routes), [VPC Network Segmentation](../fetchers/aws/vpc_network_segmentation) |
| Azure | [Kubernetes Service Cluster Configuration](../fetchers/azure/aks_cluster_configuration), [AKS Workload Security](../fetchers/azure/aks_workload_security), [App Service Configuration](../fetchers/azure/app_service_configuration), [Container Workloads Configuration](../fetchers/azure/container_workloads_configuration), [Databricks Workspace Configuration](../fetchers/azure/databricks_workspace_configuration), [Firewall Configuration](../fetchers/azure/firewall_configuration), [Network Security Groups](../fetchers/azure/network_security_groups), [Network Traffic Activity](../fetchers/azure/network_traffic_activity), [Private DNS Zone Configuration](../fetchers/azure/private_dns_zone_configuration), [Private Endpoint Configuration](../fetchers/azure/private_endpoint_configuration), [Sentinel Incidents](../fetchers/azure/sentinel_incidents), [Virtual WAN, Hub and VPN Configuration](../fetchers/azure/virtual_wan_configuration), [VNet Egress Routing](../fetchers/azure/vnet_egress_routing) |
| GCP | [GKE Cluster Configuration](../fetchers/gcp/gke_cluster_configuration), [VPC Network Configuration](../fetchers/gcp/vpc_network_configuration) |
| Istio | [Mesh Security](../fetchers/istio/mesh_security) |
| Kubernetes | [EKS Microservice Segmentation](../fetchers/k8s/eks_microservice_segmentation), [Kubectl Security](../fetchers/k8s/kubectl_security) |
| Oracle Cloud | [Zero Trust Network Flow Policy](../fetchers/oci/zpr_policies) |

NIST 800-53 controls: AC-12, AC-17.3, CA-9, SC-4, SC-7, SC-7.7, SC-8, SC-10

</details>

### Service Configuration (SVC)

#### `KSI-SVC-ACM` — Automating Configuration Management

The configuration of machine-based information resources is managed using automation and persistently reviewed for drift.

<details><summary><b>9 fetchers</b>: AWS, Azure, Argo CD and 2 more</summary>

| Platform | Fetchers |
|---|---|
| Argo CD | [Application Sync](../fetchers/argocd/application_sync) |
| AWS | [Centralized Config Rules](../fetchers/aws/centralized_config_rules), [CloudFormation Drift](../fetchers/aws/cloudformation_drift), [Config Monitoring](../fetchers/aws/config_monitoring) |
| Azure | [Changes Outside a Pipeline and Their Work Items](../comparators/azure/change_work_items), [Policy Assignments](../fetchers/azure/policy_assignments), [Policy Compliance State](../fetchers/azure/policy_compliance) |
| Datadog | [Organization Security Settings](../fetchers/datadog/org_security_settings) |
| Wiz | [Host Configuration Posture (OS STIG)](../fetchers/wiz/host_configuration_posture) |

NIST 800-53 controls: AC-2.4, CM-2, CM-2.2, CM-2.3, CM-6, CM-7.1, PL-9, PL-10, SA-5, SI-5, SR-10

</details>

#### `KSI-SVC-ASM` — Automating Secret Management

Management, protection, and regular rotation of digital keys, certificates, and other secrets is automated and persistently reviewed.

<details><summary><b>24 fetchers</b>: Azure, AWS, GCP and 5 more</summary>

| Platform | Fetchers |
|---|---|
| AWS | [ACM Certificate Status](../fetchers/aws/acm_certificate_status), [CloudHSM Clusters](../fetchers/aws/cloudhsm_clusters), [KMS Key Rotation](../fetchers/aws/kms_key_rotation), [Secrets Manager Rotation](../fetchers/aws/secrets_manager_rotation), [Amazon WorkSpaces Directories and WorkSpaces](../fetchers/aws/workspaces) |
| Azure | [AI Services Configuration](../fetchers/azure/ai_services_configuration), [API Management Configuration](../fetchers/azure/api_management_configuration), [App Service Configuration](../fetchers/azure/app_service_configuration), [Container Workloads Configuration](../fetchers/azure/container_workloads_configuration), [Databricks Workspace Configuration](../fetchers/azure/databricks_workspace_configuration), [DevOps Service Connections](../fetchers/azure/devops_service_connections), [Microsoft Entra ID App Registration Credentials](../fetchers/azure/entra_app_registrations), [Key Vault Key Rotation](../fetchers/azure/key_vault_key_rotation), [Storage Encryption](../fetchers/azure/storage_encryption_status) |
| Datadog | [API and Application Keys](../fetchers/datadog/api_app_keys) |
| GCP | [API Keys Inventory and Restrictions](../fetchers/gcp/api_keys_inventory), [IAM Service Accounts and Keys](../fetchers/gcp/iam_service_accounts), [Cloud KMS Key Configuration and Rotation](../fetchers/gcp/kms_key_configuration), [Secret Manager Configuration](../fetchers/gcp/secret_manager_configuration) |
| GitHub | [Non-User Credentials](../fetchers/github/non_user_credentials), [Secret Scanning](../fetchers/github/secret_scanning) |
| GitLab | [Project Settings](../fetchers/gitlab/project_settings) |
| HashiCorp Vault | [Vault Key Rotation](../fetchers/vault/key_rotation) |
| Oracle Cloud | [Key Protection and Rotation](../fetchers/oci/vault_keys) |

NIST 800-53 controls: AC-17.2, IA-5.2, IA-5.6, SC-12, SC-17

</details>

#### `KSI-SVC-EIS` — Evaluating and Improving Security

Information resources are persistently evaluated for opportunities to improve security and those improvements are persistently made.

<details><summary><b>39 fetchers</b>: AWS, Azure, Paramify and 8 more</summary>

| Platform | Fetchers |
|---|---|
| AWS | [EKS Add-on Version Currency](../fetchers/aws/eks_addon_currency), [EKS Cluster Version Support](../fetchers/aws/eks_cluster_version_support), [EKS Node Group AMI Currency](../fetchers/aws/eks_node_ami_currency), [EKS Update Events](../fetchers/aws/eks_update_events), [GuardDuty Findings](../fetchers/aws/guard_duty_findings), [Inspector Vulnerability Scanning Status](../fetchers/aws/inspector_vulnerability_scanning), [RDS Automatic Minor Version Upgrade](../fetchers/aws/rds_auto_minor_upgrade), [RDS Engine Version History](../fetchers/aws/rds_engine_version_history), [RDS Pending Maintenance and Version Currency](../fetchers/aws/rds_pending_maintenance), [SSM Compliance Summary](../fetchers/aws/ssm_compliance_summary), [SSM Patch Compliance](../fetchers/aws/ssm_patch_compliance) |
| Azure | [Kubernetes Service Cluster Configuration](../fetchers/azure/aks_cluster_configuration), [App Service Configuration](../fetchers/azure/app_service_configuration), [Microsoft Defender for Cloud Security Assessments](../fetchers/azure/defender_assessments), [Microsoft Defender for Cloud Plans](../fetchers/azure/defender_plans), [Defender Vulnerability Findings by Image and Server](../fetchers/azure/defender_vulnerability_findings), [Policy Compliance State](../fetchers/azure/policy_compliance), [Resource Inventory](../fetchers/azure/resource_inventory), [SQL Server Configuration](../fetchers/azure/sql_server_configuration) |
| CrowdStrike | [Spotlight Vulnerabilities](../fetchers/crowdstrike/spotlight_vulnerabilities) |
| GCP | [GKE Cluster Configuration](../fetchers/gcp/gke_cluster_configuration) |
| GitHub | [Code Scanning Alerts](../fetchers/github/code_scanning_alerts), [Dependabot Alerts](../fetchers/github/dependabot_alerts) |
| GitLab | [Build Provenance](../fetchers/gitlab/build_provenance) |
| Paramify | [Accepted Vulnerability Info (VER-RPT-AVI)](../fetchers/paramify/accepted_vulnerabilities), [Historical VER Activity (VER-TFR-MRH)](../fetchers/paramify/historical_ver_activity), [Issues Past Remediation SLA](../fetchers/paramify/issues_past_sla), [Vulnerability Detail Report (VER-RPT-VDT)](../fetchers/paramify/vulnerability_detail_report) |
| Qualys | [Scan Coverage](../fetchers/qualys/scan_coverage), [Vulnerability Findings](../fetchers/qualys/vulnerability_findings), [Vulnerability Remediation](../fetchers/qualys/vulnerability_remediation) |
| SonarQube | [Scan Coverage](../fetchers/sonarqube/scan_coverage), [Security Findings](../fetchers/sonarqube/security_findings) |
| Sophos Central | [Endpoint Protection](../fetchers/sophos/endpoint_protection), [Threat Protection Policies](../fetchers/sophos/threat_protection_policies) |
| Wiz | [Attack Surface Findings](../fetchers/wiz/attack_surface_findings), [Container Vulnerabilities](../fetchers/wiz/container_vulnerabilities), [Infrastructure Vulnerabilities](../fetchers/wiz/infrastructure_vulnerabilities), [Posture Issues](../fetchers/wiz/posture_issues) |

NIST 800-53 controls: CM-7.1, CM-12.1, MA-2, PL-8, SC-7, SC-39, SI-2.2, SI-4, SR-10

</details>

#### `KSI-SVC-PRR` — Preventing Residual Risk *(optional at Low)*

Plans, procedures, and the state of information resources are persistently reviewed after making changes to limit and remove unwanted residual elements that would likely negatively affect the confidentiality, integrity, or availability of federal customer data.

<details><summary><b>4 fetchers</b>: Azure</summary>

| Platform | Fetchers |
|---|---|
| Azure | [App Service Configuration](../fetchers/azure/app_service_configuration), [Residual Resources](../fetchers/azure/residual_resources), [Service Health Advisories](../fetchers/azure/service_health_advisories), [SQL Managed Instance Configuration](../fetchers/azure/sql_managed_instance_configuration) |

NIST 800-53 controls: SC-4

</details>

#### `KSI-SVC-RUD` — Removing Unwanted Data *(optional at Low)*

Unwanted federal customer data is removed promptly when requested by an agency in alignment with customer agreements, including from backups if appropriate; this typically applies when a customer spills information or when a customer seeks to remove information from a service due to a change in usage.

*Configuration alone cannot show this. It also needs evidence from HR, training or a process.*

<details><summary><b>2 fetchers</b>: Azure</summary>

| Platform | Fetchers |
|---|---|
| Azure | [PostgreSQL and MySQL Backups](../fetchers/azure/flexible_server_backups), [Velero Backups and Restores](../fetchers/azure/velero_backups) |

NIST 800-53 controls: SI-12.3, SI-18.4

</details>

#### `KSI-SVC-SIN` — Securing Information

Information is encrypted or otherwise secured from unwanted access or modification.

<details><summary><b>90 fetchers</b>: AWS, Azure, GCP and 5 more</summary>

| Platform | Fetchers |
|---|---|
| AWS | [API Gateway TLS Enforcement](../fetchers/aws/apigateway_tls_enforcement), [Athena Workgroup Query-Result Encryption](../fetchers/aws/athena_encryption_status), [Backup Vault Encryption](../fetchers/aws/backup_vault_encryption), [Block Storage Encryption](../fetchers/aws/block_storage_encryption_status), [Client VPN Endpoints](../fetchers/aws/client_vpn_endpoints), [Client VPN TLS Configuration](../fetchers/aws/client_vpn_tls), [CloudFront Distribution Security](../fetchers/aws/cloudfront_distribution_security), [CodeArtifact Domain Encryption](../fetchers/aws/codeartifact_encryption_status), [Component SSL Enforcement](../fetchers/aws/component_ssl_enforcement_status), [Direct Connect and Site-to-Site VPN](../fetchers/aws/direct_connect_vpn), [DMS Encryption](../fetchers/aws/dms_encryption_status), [DocumentDB Encryption](../fetchers/aws/documentdb_encryption_status), [DynamoDB Encryption](../fetchers/aws/dynamodb_encryption_status), [EBS Snapshot Status](../fetchers/aws/ebs_snapshot_status), [EFS Encryption at Rest](../fetchers/aws/efs_encryption_status), [ElastiCache Encryption](../fetchers/aws/elasticache_encryption_status), [EMR Encryption](../fetchers/aws/emr_encryption_status), [Firehose Encryption](../fetchers/aws/firehose_encryption_status), [FSx Encryption](../fetchers/aws/fsx_encryption_status), [S3 Glacier Vault Encryption and Lock](../fetchers/aws/glacier_encryption_status), [Glue Encryption](../fetchers/aws/glue_encryption_status), [MSK (Kafka) Encryption](../fetchers/aws/kafka_encryption_status), [Kinesis Data Stream Encryption](../fetchers/aws/kinesis_encryption_status), [Load Balancer Encryption Status](../fetchers/aws/load_balancer_encryption_status), [Macie Data Discovery](../fetchers/aws/macie_data_discovery), [MemoryDB Encryption](../fetchers/aws/memorydb_encryption_status), [Neptune Encryption](../fetchers/aws/neptune_encryption_status), [OpenSearch Encryption](../fetchers/aws/opensearch_encryption_status), [RDS Encryption](../fetchers/aws/rds_encryption_status), [RDS TLS Configuration](../fetchers/aws/rds_tls_configuration), [Redshift Encryption](../fetchers/aws/redshift_encryption_status), [Route 53 DNSSEC Signing](../fetchers/aws/route53_dnssec), [S3 Encryption](../fetchers/aws/s3_encryption_status), [SageMaker Encryption](../fetchers/aws/sagemaker_encryption_status), [SES Email Identities](../fetchers/aws/ses_email_identities), [SNS Encryption](../fetchers/aws/sns_encryption_status), [SQS Queue Encryption](../fetchers/aws/sqs_encryption_status), [Transfer Family TLS Enforcement](../fetchers/aws/transfer_tls_enforcement), [Amazon WorkSpaces Directories and WorkSpaces](../fetchers/aws/workspaces) |
| Azure | [AI Hub and Project Configuration](../fetchers/azure/ai_hub_configuration), [AI Services Configuration](../fetchers/azure/ai_services_configuration), [API Management Configuration](../fetchers/azure/api_management_configuration), [Application Gateway Backend TLS](../fetchers/azure/app_gateway_backend_tls), [Application Gateway TLS Listeners](../fetchers/azure/app_gateway_tls_listeners), [App Service Configuration](../fetchers/azure/app_service_configuration), [Container Registry Configuration](../fetchers/azure/container_registry_configuration), [Container Workloads Configuration](../fetchers/azure/container_workloads_configuration), [Cosmos DB Account Configuration](../fetchers/azure/cosmosdb_configuration), [Data Services Configuration](../fetchers/azure/data_services_configuration), [Databricks Workspace Configuration](../fetchers/azure/databricks_workspace_configuration), [Managed Disk Encryption](../fetchers/azure/disk_encryption_status), [DNS Zone Configuration and DNSSEC](../fetchers/azure/dns_configuration), [Entra Sign-in Logs](../fetchers/azure/entra_sign_in_logs), [Front Door TLS](../fetchers/azure/front_door_tls), [Function App Configuration](../fetchers/azure/function_app_configuration), [Key Vault Configuration](../fetchers/azure/key_vault_configuration), [Key Vault Key Rotation](../fetchers/azure/key_vault_key_rotation), [Managed Redis Configuration](../fetchers/azure/managed_redis_configuration), [MySQL Flexible Server Configuration](../fetchers/azure/mysql_configuration), [PostgreSQL Flexible Server Configuration](../fetchers/azure/postgresql_configuration), [Cache for Redis Configuration](../fetchers/azure/redis_cache_configuration), [SQL Transparent Data Encryption](../fetchers/azure/sql_encryption_status), [SQL Managed Instance Configuration](../fetchers/azure/sql_managed_instance_configuration), [SQL Managed Instance Encryption](../fetchers/azure/sql_managed_instance_encryption), [SQL Server Configuration](../fetchers/azure/sql_server_configuration), [Storage Encryption](../fetchers/azure/storage_encryption_status), [Velero Backups and Restores](../fetchers/azure/velero_backups), [Virtual WAN, Hub and VPN Configuration](../fetchers/azure/virtual_wan_configuration), [Virtual Machine Hardening](../fetchers/azure/vm_hardening_status), [VPN Gateway and Connection Configuration](../fetchers/azure/vpn_gateway_configuration) |
| Datadog | [Log Archives](../fetchers/datadog/log_archives), [Log Pipelines](../fetchers/datadog/log_pipelines), [Organization Security Settings](../fetchers/datadog/org_security_settings), [Sensitive Data Scanner](../fetchers/datadog/sensitive_data_scanner) |
| GCP | [BigQuery Dataset Configuration](../fetchers/gcp/bigquery_dataset_configuration), [Cloud SQL Encryption](../fetchers/gcp/cloud_sql_encryption_status), [Cloud Storage Encryption](../fetchers/gcp/cloud_storage_encryption_status), [Cloud DNS Zone and DNSSEC Configuration](../fetchers/gcp/dns_configuration), [Load Balancer TLS Configuration](../fetchers/gcp/load_balancer_tls_configuration), [Persistent Disk Encryption](../fetchers/gcp/persistent_disk_encryption_status) |
| Istio | [Encryption Coverage](../fetchers/istio/encryption_coverage), [Mesh Security](../fetchers/istio/mesh_security) |
| NIST CMVP | [Module Validation Status](../fetchers/nist_cmvp/module_validation_status) |
| Oracle Cloud | [Volume Encryption Keys and In-Transit Encryption](../fetchers/oci/block_volume_encryption), [Certificate Lifecycle and Automatic Renewal](../fetchers/oci/certificates), [Instance Hardening and Exposure](../fetchers/oci/compute_instances), [Managed Data Service Exposure and Encryption](../fetchers/oci/data_service_exposure), [Bucket Access, Encryption and Data Logging](../fetchers/oci/object_storage_buckets), [Key Protection and Rotation](../fetchers/oci/vault_keys) |
| Web | [Public TLS Scan](../fetchers/web/tls_scan) |

NIST 800-53 controls: AC-1, AC-17.2, CP-9.8, SC-8, SC-8.1, SC-13, SC-20, SC-21, SC-22, SC-23, SC-28, SC-28.1

</details>

#### `KSI-SVC-VCM` — Validating Communications *(optional at Low)*

The authenticity and integrity of communications between machine-based information resources is persistently validated using automation.

<details><summary><b>6 fetchers</b>: Azure, AWS, Istio and Oracle Cloud</summary>

| Platform | Fetchers |
|---|---|
| AWS | [Route 53 Resolver DNS Security](../fetchers/aws/route53_resolver_dns_security) |
| Azure | [Application Gateway Backend TLS](../fetchers/azure/app_gateway_backend_tls), [App Service Configuration](../fetchers/azure/app_service_configuration), [Front Door Origins](../fetchers/azure/front_door_origins) |
| Istio | [Mesh Security](../fetchers/istio/mesh_security) |
| Oracle Cloud | [Certificate Lifecycle and Automatic Renewal](../fetchers/oci/certificates) |

NIST 800-53 controls: SC-23, SI-7.1

</details>

#### `KSI-SVC-VRI` — Validating Resource Integrity

Use cryptographic methods to validate the integrity of machine-based information resources.

<details><summary><b>15 fetchers</b>: Azure, GitHub, GCP and 6 more</summary>

| Platform | Fetchers |
|---|---|
| AWS | [S3 and ECR Integrity](../fetchers/aws/s3_ecr_integrity) |
| Azure | [Container Registry Configuration](../fetchers/azure/container_registry_configuration), [Container Workloads Configuration](../fetchers/azure/container_workloads_configuration), [DevOps Pipelines](../fetchers/azure/devops_pipelines), [Virtual Machine Hardening](../fetchers/azure/vm_hardening_status) |
| GCP | [Compute Engine Instance Configuration](../fetchers/gcp/compute_instance_configuration), [GKE Cluster Configuration](../fetchers/gcp/gke_cluster_configuration) |
| GitHub | [Default Branch Protection](../fetchers/github/branch_protection), [Image Signing](../fetchers/github/image_signing), [Release Integrity](../fetchers/github/release_integrity) |
| GitLab | [Build Provenance](../fetchers/gitlab/build_provenance) |
| NIST CMVP | [Module Validation Status](../fetchers/nist_cmvp/module_validation_status) |
| Oracle Cloud | [Instance Hardening and Exposure](../fetchers/oci/compute_instances) |
| Wazuh | [Endpoint Checks](../fetchers/wazuh/endpoint_checks) |
| Wiz | [File Integrity Monitoring](../fetchers/wiz/file_integrity_monitoring) |

NIST 800-53 controls: CM-2.2, CM-8.3, SC-13, SC-23, SI-7, SI-7.1, SR-10

</details>

### Monitoring, Logging, and Auditing (MLA)

#### `KSI-MLA-ALA` — Authorizing Log Access *(optional at Low)*

A least-privileged, role and attribute-based, and just-in-time access authorization model is used and persistently reviewed for access to log data based on organizationally defined data sensitivity.

<details><summary><b>5 fetchers</b>: Azure, Elastic and Splunk</summary>

| Platform | Fetchers |
|---|---|
| Azure | [Log Analytics Workspaces](../fetchers/azure/log_analytics_workspaces), [RBAC Role Assignments](../fetchers/azure/rbac_role_assignments), [Resource Locks](../fetchers/azure/resource_locks) |
| Elastic | [Role and Index Access](../fetchers/elastic/role_index_access) |
| Splunk | [Role and Index Access](../fetchers/splunk/role_index_access) |

NIST 800-53 controls: SI-11

</details>

#### `KSI-MLA-EVC` — Evaluating Configurations

The configuration of machine-based information resources, especially infrastructure as code, is persistently evaluated and tested.

<details><summary><b>19 fetchers</b>: AWS, Azure, Checkov and 6 more</summary>

| Platform | Fetchers |
|---|---|
| AWS | [Centralized Config Rules](../fetchers/aws/centralized_config_rules), [CloudFormation Drift](../fetchers/aws/cloudformation_drift), [Config Conformance Packs](../fetchers/aws/config_conformance_packs), [Config Monitoring](../fetchers/aws/config_monitoring), [Security Hub Findings {standard}](../fetchers/aws/securityhub_standards_findings) |
| Azure | [Policy Assignments](../fetchers/azure/policy_assignments), [Policy Compliance State](../fetchers/azure/policy_compliance), [Resource Inventory](../fetchers/azure/resource_inventory) |
| Checkov | [Bicep/ARM IaC Scan](../fetchers/checkov/bicep), [Kubernetes IaC Scan](../fetchers/checkov/kubernetes), [Terraform IaC Scan](../fetchers/checkov/terraform) |
| Datadog | [Infrastructure Agent Checks](../fetchers/datadog/infra_agent_checks) |
| GitHub | [Code Scanning Alerts](../fetchers/github/code_scanning_alerts) |
| Oracle Cloud | [Continuous Security Posture Assessment and Enforcement](../fetchers/oci/cloud_guard_posture) |
| Trivy | [Cluster Compliance](../fetchers/trivy/cluster_compliance), [Scan Coverage](../fetchers/trivy/scan_coverage) |
| Wazuh | [Endpoint Checks](../fetchers/wazuh/endpoint_checks) |
| Wiz | [Cloud Configuration Posture](../fetchers/wiz/cloud_configuration_posture), [Host Configuration Posture (OS STIG)](../fetchers/wiz/host_configuration_posture) |

NIST 800-53 controls: CA-7, CM-2, CM-6, SI-7.7

</details>

#### `KSI-MLA-LET` — Logging Event Types

A list of information resources and event types that will be logged, monitored, and audited is maintained and persistently reviewed to ensure these activities occur.

<details><summary><b>41 fetchers</b>: Azure, Datadog, Oracle Cloud and 7 more</summary>

| Platform | Fetchers |
|---|---|
| AWS | [Route 53 Resolver DNS Security](../fetchers/aws/route53_resolver_dns_security), [VPC Flow Logs](../fetchers/aws/vpc_flow_logs) |
| Azure | [AI Hub and Project Configuration](../fetchers/azure/ai_hub_configuration), [AI Services Configuration](../fetchers/azure/ai_services_configuration), [App Service Configuration](../fetchers/azure/app_service_configuration), [Bastion Configuration](../fetchers/azure/bastion_configuration), [Container Workloads Configuration](../fetchers/azure/container_workloads_configuration), [Data Services Configuration](../fetchers/azure/data_services_configuration), [DevOps Audit Streams](../fetchers/azure/devops_audit_streams), [Activity Log Diagnostic Settings](../fetchers/azure/diagnostic_settings), [DNS Security Policy](../fetchers/azure/dns_resolver_policy), [Entra ID Diagnostic Settings](../fetchers/azure/entra_diagnostic_settings), [Entra Sign-in Logs](../fetchers/azure/entra_sign_in_logs), [Firewall Configuration](../fetchers/azure/firewall_configuration), [Front Door WAF Coverage](../fetchers/azure/front_door_waf_coverage), [Key Vault Configuration](../fetchers/azure/key_vault_configuration), [MySQL Flexible Server Configuration](../fetchers/azure/mysql_configuration), [Network Watcher and Flow Logs](../fetchers/azure/network_flow_logs), [PostgreSQL Flexible Server Configuration](../fetchers/azure/postgresql_configuration), [Cache for Redis Configuration](../fetchers/azure/redis_cache_configuration), [Resource Diagnostic Settings](../fetchers/azure/resource_diagnostic_settings), [Sentinel Data Sources](../fetchers/azure/sentinel_data_sources), [Service Log Records](../fetchers/azure/service_log_records), [SQL Managed Instance Configuration](../fetchers/azure/sql_managed_instance_configuration), [SQL Server Configuration](../fetchers/azure/sql_server_configuration) |
| Datadog | [Audit Trail](../fetchers/datadog/audit_trail), [Log Indexes](../fetchers/datadog/log_indexes), [Log Pipelines](../fetchers/datadog/log_pipelines), [Log Sources](../fetchers/datadog/log_sources), [Organization Security Settings](../fetchers/datadog/org_security_settings) |
| Elastic | [Log Source Freshness](../fetchers/elastic/log_source_freshness) |
| GitHub | [Organization Audit Log](../fetchers/github/audit_log) |
| HashiCorp Vault | [Vault Audit Devices](../fetchers/vault/audit_devices) |
| Keycloak | [Sign-In and Admin Events](../fetchers/keycloak/admin_events), [Realm Security](../fetchers/keycloak/realm_security) |
| Oracle Cloud | [Audit Retention, Logging Coverage and Change Monitoring](../fetchers/oci/audit_logging_events), [Network Traffic Rules and Internet Reachability](../fetchers/oci/network_exposure), [Bucket Access, Encryption and Data Logging](../fetchers/oci/object_storage_buckets) |
| Paramify | [Sign-ins and Authentication Changes](../fetchers/paramify/authentication_activity) |
| Splunk | [Data Inputs](../fetchers/splunk/data_inputs), [Log Source Freshness](../fetchers/splunk/log_source_freshness) |

NIST 800-53 controls: AC-2.4, AC-6.9, AC-17.1, AC-20.1, AU-2, AU-7.1, AU-12, SI-4.4, SI-4.5, SI-7.7

</details>

#### `KSI-MLA-OSM` — Operating SIEM Capability

A Security Information and Event Management (SIEM) or similar system(s) is used and persistently reviewed for centralized, tamper-resistant logging of events, activities, and changes.

<details><summary><b>35 fetchers</b>: Azure, Datadog, Splunk and 9 more</summary>

| Platform | Fetchers |
|---|---|
| Alertmanager | [Alert Delivery](../fetchers/alertmanager/alert_delivery) |
| AWS | [CloudTrail Configuration](../fetchers/aws/cloudtrail_configuration), [Security Hub FSBP Findings Summary](../fetchers/aws/securityhub_fsbp_findings), [Security Hub Status](../fetchers/aws/securityhub_status) |
| Azure | [Activity Log Diagnostic Settings](../fetchers/azure/diagnostic_settings), [Entra ID Diagnostic Settings](../fetchers/azure/entra_diagnostic_settings), [Log Analytics Deletion Rights](../fetchers/azure/log_analytics_deletion_rights), [Log Analytics Workspaces](../fetchers/azure/log_analytics_workspaces), [Log Storage Immutability](../fetchers/azure/log_storage_immutability), [Network Watcher and Flow Logs](../fetchers/azure/network_flow_logs), [Resource Diagnostic Settings](../fetchers/azure/resource_diagnostic_settings), [Sentinel Analytics Rules](../fetchers/azure/sentinel_analytics_rules), [Sentinel Data Sources](../fetchers/azure/sentinel_data_sources), [Service Log Records](../fetchers/azure/service_log_records) |
| Datadog | [Audit Trail](../fetchers/datadog/audit_trail), [Log Archives](../fetchers/datadog/log_archives), [Log Indexes](../fetchers/datadog/log_indexes), [Log Sources](../fetchers/datadog/log_sources), [SIEM Configuration](../fetchers/datadog/siem_configuration), [SIEM Detection Rules](../fetchers/datadog/siem_detection_rules) |
| Elastic | [Detection Rules](../fetchers/elastic/detection_rules), [Index Retention](../fetchers/elastic/index_retention), [Log Source Freshness](../fetchers/elastic/log_source_freshness) |
| GCP | [Cloud Logging Configuration](../fetchers/gcp/cloud_logging_configuration) |
| GitHub | [Organization Audit Log](../fetchers/github/audit_log) |
| Oracle Cloud | [Audit Retention, Logging Coverage and Change Monitoring](../fetchers/oci/audit_logging_events) |
| Slack | [Channel Alerts](../fetchers/slack/channel_alerts) |
| Splunk | [Alert Rules](../fetchers/splunk/alert_rules), [Index Activity](../fetchers/splunk/index_activity), [Index Retention and Integrity](../fetchers/splunk/index_retention), [Log Source Freshness](../fetchers/splunk/log_source_freshness) |
| Wazuh | [Agent Coverage](../fetchers/wazuh/agent_coverage), [Detection Settings](../fetchers/wazuh/detection_settings) |
| Wiz | [File Integrity Monitoring](../fetchers/wiz/file_integrity_monitoring), [Threat Detections](../fetchers/wiz/threat_detections) |

NIST 800-53 controls: AC-17.1, AC-20.1, AU-2, AU-3, AU-3.1, AU-4, AU-5, AU-6.1, AU-6.3, AU-7, AU-7.1, AU-8, AU-9, AU-11, IR-4.1, SI-4.2, SI-4.4, SI-7.7

</details>

#### `KSI-MLA-RVL` — Reviewing Logs

Logs are persistently reviewed and audited.

<details><summary><b>21 fetchers</b>: Azure, AWS, Datadog and 4 more</summary>

| Platform | Fetchers |
|---|---|
| AWS | [CloudWatch High Availability](../fetchers/aws/cloudwatch_high_availability), [GuardDuty Configuration](../fetchers/aws/guard_duty), [GuardDuty Findings](../fetchers/aws/guard_duty_findings) |
| Azure | [Activity Log Alerts](../fetchers/azure/activity_log_alerts), [Monitor Alert Rules](../fetchers/azure/alert_rules), [Microsoft Defender for Cloud Plans](../fetchers/azure/defender_plans), [Log Analytics Query Audit](../fetchers/azure/log_analytics_query_audit), [Monitor Fired Alerts](../fetchers/azure/monitor_fired_alerts), [Sentinel Analytics Rules](../fetchers/azure/sentinel_analytics_rules), [Sentinel Automation Rules](../fetchers/azure/sentinel_automation_rules), [Sentinel Incidents](../fetchers/azure/sentinel_incidents), [Sentinel Playbooks](../fetchers/azure/sentinel_playbooks) |
| CrowdStrike | [Falcon Detections](../fetchers/crowdstrike/detections) |
| Datadog | [Monitors List](../fetchers/datadog/monitors_list), [SIEM Detection Rules](../fetchers/datadog/siem_detection_rules), [SIEM Signals](../fetchers/datadog/siem_signals) |
| Elastic | [Detection Rules](../fetchers/elastic/detection_rules) |
| SentinelOne | [Activities](../fetchers/sentinelone/activities), [Cloud Detection Rules](../fetchers/sentinelone/cloud_detection_rules) |
| Splunk | [Alert Delivery](../fetchers/splunk/alert_delivery), [Alert Rules](../fetchers/splunk/alert_rules) |

NIST 800-53 controls: AC-2.4, AC-6.9, AU-2, AU-6, AU-6.1, SI-4, SI-4.4

</details>

### Identity and Access Management (IAM)

#### `KSI-IAM-AAM` — Automating Account Management

The lifecycle and privileges of all accounts, roles, and groups are securely managed using automation.

<details><summary><b>14 fetchers</b>: Azure, Rippling, AWS and 5 more</summary>

| Platform | Fetchers |
|---|---|
| AWS | [IAM Identity Center](../fetchers/aws/iam_identity_center), [Lambda Scheduled Cleanup](../fetchers/aws/lambda_scheduled_cleanup) |
| Azure | [DevOps Identities](../fetchers/azure/devops_identities), [Microsoft Entra ID Access Reviews](../fetchers/azure/entra_access_reviews), [Microsoft Entra ID Dormant, Guest and Deleted Identities Holding Roles](../fetchers/azure/entra_dormant_identities), [Microsoft Entra ID Groups, Members and Owners](../fetchers/azure/entra_groups) |
| GitHub | [Organization Access Review](../fetchers/github/access_review) |
| GitLab | [Access Tickets](../fetchers/gitlab/access_tickets) |
| Keycloak | [Sign-In and Admin Events](../fetchers/keycloak/admin_events) |
| Kubernetes (any cluster) | [Keycloak Kubernetes Bootstrap](../fetchers/kubernetes/keycloak_bootstrap) |
| Okta | [Automated Account Management](../fetchers/okta/automated_account_management) |
| Rippling | [All Employees](../fetchers/rippling/all_employees), [Current Employees](../fetchers/rippling/current_employees), [vs Okta User Access Cross-Reference](../comparators/rippling/vs_okta_users) |

NIST 800-53 controls: AC-2.2, AC-2.3, AC-2.13, AC-6.7, IA-4.4, IA-12, IA-12.2, IA-12.3, IA-12.5

</details>

#### `KSI-IAM-APM` — Adopting Passwordless Methods

Secure passwordless methods are used for user authentication and authorization when feasible, otherwise strong passwords with phishing-resistant MFA is used.

<details><summary><b>23 fetchers</b>: Azure, AWS, Okta and 6 more</summary>

| Platform | Fetchers |
|---|---|
| AWS | [IAM MFA Status](../fetchers/aws/iam_mfa_status), [IAM Account Password Policy](../fetchers/aws/iam_password_policy), [IAM Users and Groups](../fetchers/aws/iam_users_groups) |
| Azure | [Microsoft Entra ID Authentication Methods Policy](../fetchers/azure/entra_authentication_policy), [Microsoft Entra ID Conditional Access Policies](../fetchers/azure/entra_conditional_access_policies), [Microsoft Entra ID Emergency Accounts and MFA Exclusions](../fetchers/azure/entra_emergency_accounts), [Microsoft Entra ID MFA Coverage](../fetchers/azure/entra_mfa_status), [Entra Sign-in Logs](../fetchers/azure/entra_sign_in_logs), [Microsoft Entra ID Sign-ins (MFA, Methods, Conditional Access and Risk)](../fetchers/azure/entra_sign_ins), [PostgreSQL Flexible Server Configuration](../fetchers/azure/postgresql_configuration), [SQL Managed Instance Configuration](../fetchers/azure/sql_managed_instance_configuration), [SQL Server Configuration](../fetchers/azure/sql_server_configuration), [Virtual Machine Hardening](../fetchers/azure/vm_hardening_status) |
| GCP | [Compute Engine Instance Configuration](../fetchers/gcp/compute_instance_configuration) |
| GitHub | [Organization Security Settings](../fetchers/github/org_security_settings) |
| GitLab | [Access Tickets](../fetchers/gitlab/access_tickets) |
| Keycloak | [Realm Security](../fetchers/keycloak/realm_security) |
| Okta | [Authenticators](../fetchers/okta/authenticators), [Passwordless Authentication](../fetchers/okta/passwordless_authentication), [Phishing-Resistant MFA](../fetchers/okta/phishing_resistant_mfa) |
| Oracle Cloud | [Password Policy Strength](../fetchers/oci/iam_password_policy), [User MFA and Standing Credentials](../fetchers/oci/iam_users_credentials) |
| SentinelOne | [User Config](../fetchers/sentinelone/user_config) |

NIST 800-53 controls: AC-3, IA-5.1, IA-5.2, IA-5.6, IA-6, AC-2, IA-2, IA-2.1, IA-2.2, IA-2.8, IA-5, IA-8, SC-23

</details>

#### `KSI-IAM-ELP` — Ensuring Least Privilege

Identity and access management measures are used and persistently reviewed to ensure each user or device can only access the resources they need.

<details><summary><b>48 fetchers</b>: Azure, AWS, GCP and 15 more</summary>

| Platform | Fetchers |
|---|---|
| Argo CD | [Access Control](../fetchers/argocd/access_control), [Project Restrictions](../fetchers/argocd/project_restrictions) |
| AWS | [IAM Access Analyzer Findings](../fetchers/aws/access_analyzer_findings), [IAM Policies](../fetchers/aws/iam_policies), [IAM Role Detail](../fetchers/aws/iam_role_detail), [IAM Roles](../fetchers/aws/iam_roles), [IAM Users and Groups](../fetchers/aws/iam_users_groups), [Organizations Service Control Policies](../fetchers/aws/organizations_scp), [Amazon WorkSpaces Directories and WorkSpaces](../fetchers/aws/workspaces) |
| Azure | [Kubernetes Service Cluster Configuration](../fetchers/azure/aks_cluster_configuration), [Container Registry Configuration](../fetchers/azure/container_registry_configuration), [Data Services Configuration](../fetchers/azure/data_services_configuration), [DevOps Permissions](../fetchers/azure/devops_permissions), [Microsoft Entra ID Access Reviews](../fetchers/azure/entra_access_reviews), [Microsoft Entra ID Conditional Access Policies](../fetchers/azure/entra_conditional_access_policies), [Microsoft Entra ID Dormant, Guest and Deleted Identities Holding Roles](../fetchers/azure/entra_dormant_identities), [Microsoft Entra ID PIM Role Assignments](../fetchers/azure/entra_pim_assignments), [Microsoft Entra ID Privileged Directory Roles](../fetchers/azure/entra_privileged_roles), [Microsoft Entra ID Service Principals and Non-User Account Credentials](../fetchers/azure/entra_service_principals), [Key Vault Configuration](../fetchers/azure/key_vault_configuration), [Managed Identity Configuration](../fetchers/azure/managed_identity_configuration), [RBAC Custom Role Definitions](../fetchers/azure/rbac_custom_roles), [RBAC Role Assignments](../fetchers/azure/rbac_role_assignments) |
| Datadog | [API and Application Keys](../fetchers/datadog/api_app_keys), [Users and Roles](../fetchers/datadog/users_roles) |
| GCP | [API Keys Inventory and Restrictions](../fetchers/gcp/api_keys_inventory), [BigQuery Dataset Configuration](../fetchers/gcp/bigquery_dataset_configuration), [GKE Cluster Configuration](../fetchers/gcp/gke_cluster_configuration), [IAM Custom Role Definitions](../fetchers/gcp/iam_custom_roles), [IAM Policy Bindings and Audit Configuration](../fetchers/gcp/iam_policy_bindings), [IAM Service Accounts and Keys](../fetchers/gcp/iam_service_accounts) |
| GitHub | [Organization Access Review](../fetchers/github/access_review), [Organization Security Settings](../fetchers/github/org_security_settings) |
| GitLab | [Access Tickets](../fetchers/gitlab/access_tickets) |
| Harbor | [Access Control](../fetchers/harbor/access_control) |
| HashiCorp Vault | [Vault Policies](../fetchers/vault/policies) |
| Istio | [Mesh Security](../fetchers/istio/mesh_security) |
| Jira | [Privileged Access and Project Roles](../fetchers/jira/access_roles) |
| Keycloak | [Realm Security](../fetchers/keycloak/realm_security) |
| Okta | [Least Privilege](../fetchers/okta/least_privilege) |
| Oracle Cloud | [Just-in-Time Administrative Access](../fetchers/oci/bastion_sessions), [IAM Policy Least Privilege Review](../fetchers/oci/iam_policies), [User MFA and Standing Credentials](../fetchers/oci/iam_users_credentials), [Bucket Access, Encryption and Data Logging](../fetchers/oci/object_storage_buckets) |
| Rippling | [vs Okta User Access Cross-Reference](../comparators/rippling/vs_okta_users) |
| SentinelOne | [User Config](../fetchers/sentinelone/user_config) |
| SonarQube | [Access Control](../fetchers/sonarqube/access_control) |
| Wazuh | [API Access](../fetchers/wazuh/api_access) |

NIST 800-53 controls: AC-2.5, AC-2.6, AC-3, AC-4, AC-6, AC-12, AC-14, AC-17, AC-17.1, AC-17.2, AC-17.3, AC-20, AC-20.1, CM-2.7, CM-9, IA-2, IA-3, IA-4, IA-4.4, IA-5.2, IA-5.6, IA-11, PS-2, PS-3, PS-4, PS-5, PS-6, SC-4, SC-20, SC-21, SC-22, SC-23, SC-39, SI-3

</details>

#### `KSI-IAM-JIT` — Authorizing Just-in-Time

A least-privileged, role and attribute-based, and just-in-time security authorization model is used and persistently reviewed for all user and non-user accounts and services.

<details><summary><b>11 fetchers</b>: Azure, AWS, GitLab and 2 more</summary>

| Platform | Fetchers |
|---|---|
| AWS | [IAM Identity Center](../fetchers/aws/iam_identity_center), [Amazon WorkSpaces Directories and WorkSpaces](../fetchers/aws/workspaces) |
| Azure | [DevOps Identities](../fetchers/azure/devops_identities), [Microsoft Entra ID Conditional Access Policies](../fetchers/azure/entra_conditional_access_policies), [Microsoft Entra ID PIM Role Assignments](../fetchers/azure/entra_pim_assignments), [PIM Role Activations](../fetchers/azure/pim_activations), [RBAC Role Assignments](../fetchers/azure/rbac_role_assignments) |
| GitLab | [Access Tickets](../fetchers/gitlab/access_tickets), [Project Settings](../fetchers/gitlab/project_settings) |
| Okta | [Just-in-Time Authorization](../fetchers/okta/just_in_time_authorization) |
| Oracle Cloud | [Just-in-Time Administrative Access](../fetchers/oci/bastion_sessions) |

NIST 800-53 controls: AC-2, AC-2.1, AC-2.2, AC-2.3, AC-2.4, AC-2.6, AC-3, AC-4, AC-5, AC-6, AC-6.1, AC-6.2, AC-6.5, AC-6.7, AC-6.9, AC-6.10, AC-7, AC-20.1, AC-17, AU-9.4, CM-5, CM-7, CM-7.2, CM-7.5, CM-9, IA-4, IA-4.4, IA-7, PS-2, PS-3, PS-4, PS-5, PS-6, PS-9, RA-5.5, SC-2, SC-23, SC-39

</details>

#### `KSI-IAM-SNU` — Securing Non-User Authentication

Appropriately secure authentication methods are used and persistently reviewed for non-user accounts and services.

<details><summary><b>30 fetchers</b>: Azure, AWS, GCP and 9 more</summary>

| Platform | Fetchers |
|---|---|
| Argo CD | [Access Control](../fetchers/argocd/access_control) |
| AWS | [EKS Least Privilege](../fetchers/aws/eks_least_privilege), [IAM Role Detail](../fetchers/aws/iam_role_detail), [IAM Roles](../fetchers/aws/iam_roles) |
| Azure | [AI Hub and Project Configuration](../fetchers/azure/ai_hub_configuration), [AI Services Configuration](../fetchers/azure/ai_services_configuration), [Kubernetes Service Cluster Configuration](../fetchers/azure/aks_cluster_configuration), [App Service Configuration](../fetchers/azure/app_service_configuration), [Cosmos DB Account Configuration](../fetchers/azure/cosmosdb_configuration), [Data Services Configuration](../fetchers/azure/data_services_configuration), [Microsoft Entra ID App Registration Credentials](../fetchers/azure/entra_app_registrations), [Microsoft Entra ID Service Principals and Non-User Account Credentials](../fetchers/azure/entra_service_principals), [Entra Sign-in Logs](../fetchers/azure/entra_sign_in_logs), [Managed Identity Configuration](../fetchers/azure/managed_identity_configuration), [Managed Redis Configuration](../fetchers/azure/managed_redis_configuration), [Cache for Redis Configuration](../fetchers/azure/redis_cache_configuration), [Service Log Records](../fetchers/azure/service_log_records) |
| Datadog | [API and Application Keys](../fetchers/datadog/api_app_keys) |
| GCP | [API Keys Inventory and Restrictions](../fetchers/gcp/api_keys_inventory), [GKE Cluster Configuration](../fetchers/gcp/gke_cluster_configuration), [IAM Service Accounts and Keys](../fetchers/gcp/iam_service_accounts) |
| GitHub | [Actions Security](../fetchers/github/actions_security), [Non-User Credentials](../fetchers/github/non_user_credentials) |
| GitLab | [Project Settings](../fetchers/gitlab/project_settings) |
| Harbor | [Robot Accounts](../fetchers/harbor/robot_accounts) |
| HashiCorp Vault | [Vault Auth Configuration](../fetchers/vault/auth_configuration) |
| Okta | [Non-User Accounts](../fetchers/okta/non_user_accounts_authentication) |
| Oracle Cloud | [IAM Policy Least Privilege Review](../fetchers/oci/iam_policies), [User MFA and Standing Credentials](../fetchers/oci/iam_users_credentials) |
| Wiz | [Tenant Security Settings](../fetchers/wiz/tenant_security_settings) |

NIST 800-53 controls: AC-2, AC-2.2, AC-4, AC-6.5, IA-3, IA-5.2, RA-5.5

</details>

#### `KSI-IAM-SUS` — Responding to Suspicious Activity

Accounts with privileged access are disabled or otherwise secured in response to suspicious activity.

<details><summary><b>12 fetchers</b>: Azure, Keycloak, AWS and 3 more</summary>

| Platform | Fetchers |
|---|---|
| AWS | [CloudWatch Detections on the Audit Trail](../fetchers/aws/cloudwatch_detections) |
| Azure | [Microsoft Entra ID Conditional Access Policies](../fetchers/azure/entra_conditional_access_policies), [Entra ID Risky Users](../fetchers/azure/entra_risky_users), [Microsoft Entra ID Sign-ins (MFA, Methods, Conditional Access and Risk)](../fetchers/azure/entra_sign_ins), [Sentinel Automation Rules](../fetchers/azure/sentinel_automation_rules), [Sentinel Incidents](../fetchers/azure/sentinel_incidents), [Sentinel Playbooks](../fetchers/azure/sentinel_playbooks) |
| GitHub | [Organization Audit Log](../fetchers/github/audit_log) |
| Keycloak | [Sign-In and Admin Events](../fetchers/keycloak/admin_events), [Realm Security](../fetchers/keycloak/realm_security) |
| Okta | [Suspicious Activity](../fetchers/okta/suspicious_activity_management) |
| Wiz | [Threat Detections](../fetchers/wiz/threat_detections) |

NIST 800-53 controls: AC-2, AC-2.1, AC-2.3, AC-2.13, AC-7, PS-4, PS-8

</details>

### Change Management (CMT)

#### `KSI-CMT-LMC` — Logging Changes

Modifications to the cloud service offering are logged and monitored.

<details><summary><b>25 fetchers</b>: Azure, GitLab, AWS and 6 more</summary>

| Platform | Fetchers |
|---|---|
| Argo CD | [Deployment History](../fetchers/argocd/deployment_history) |
| AWS | [CloudTrail Configuration](../fetchers/aws/cloudtrail_configuration), [Config Monitoring](../fetchers/aws/config_monitoring), [Detect New AWS Resource](../fetchers/aws/detect_new_aws_resource), [EKS Update Events](../fetchers/aws/eks_update_events) |
| Azure | [Activity Log Alerts](../fetchers/azure/activity_log_alerts), [Changes Outside a Pipeline and Their Work Items](../comparators/azure/change_work_items), [DevOps Work Items](../fetchers/azure/devops_work_items), [Activity Log Diagnostic Settings](../fetchers/azure/diagnostic_settings), [PIM Role Activations](../fetchers/azure/pim_activations) |
| CrowdStrike | [Falcon File Integrity Changes](../fetchers/crowdstrike/filevantage) |
| GCP | [Cloud Logging Configuration](../fetchers/gcp/cloud_logging_configuration) |
| GitHub | [Default Branch Protection](../fetchers/github/branch_protection), [Deployment Controls](../fetchers/github/deployment_controls), [Pull Request Reviews and Checks](../fetchers/github/pull_request_checks), [FedRAMP Significant Change Notifications](../fetchers/github/significant_change_notifications) |
| GitLab | [Build Provenance](../fetchers/gitlab/build_provenance), [Merge Request SAST Results](../fetchers/gitlab/merge_request_sast_results), [Merge Request Summary](../fetchers/gitlab/merge_request_summary), [Project Settings](../fetchers/gitlab/project_settings), [FedRAMP Significant Change Notifications](../fetchers/gitlab/significant_change_notifications) |
| Jira | [Administrative Audit Log](../fetchers/jira/audit_records), [Change Requests and CCB Approvals](../fetchers/jira/change_requests), [Site Inventory and Issue Activity](../fetchers/jira/site_inventory) |
| Zendesk | [Help Center Category Articles](../fetchers/zendesk/help_center_category) |

NIST 800-53 controls: AU-2, CM-3, CM-3.2, CM-4.2, CM-6, CM-8.3, MA-2

</details>

#### `KSI-CMT-RMV` — Redeploying vs Modifying

Changes to machine-based information resources are executed through the redeployment of version controlled resources rather than direct modification wherever reasonable.

<details><summary><b>13 fetchers</b>: Azure, Argo CD, AWS and 2 more</summary>

| Platform | Fetchers |
|---|---|
| Argo CD | [Application Sync](../fetchers/argocd/application_sync), [Deployment History](../fetchers/argocd/deployment_history) |
| AWS | [CloudFormation Drift](../fetchers/aws/cloudformation_drift), [CodePipeline Configuration](../fetchers/aws/codepipeline_config) |
| Azure | [App Service Deployments](../fetchers/azure/app_service_deployments), [Change Provenance](../fetchers/azure/change_provenance), [Changes Outside a Pipeline and Their Work Items](../comparators/azure/change_work_items), [Container Workloads Configuration](../fetchers/azure/container_workloads_configuration), [DevOps Pipelines](../fetchers/azure/devops_pipelines) |
| GitHub | [Deployment Controls](../fetchers/github/deployment_controls), [Workflow Runs](../fetchers/github/workflow_runs) |
| GitLab | [Build Provenance](../fetchers/gitlab/build_provenance), [CI/CD Pipeline Configuration](../fetchers/gitlab/ci_cd_pipeline_config) |

NIST 800-53 controls: CM-2, CM-3, CM-5, CM-6, CM-7, CM-8.1, SI-3

</details>

#### `KSI-CMT-RVP` — Reviewing Change Procedures

The effectiveness of documented change management procedures is persistently reviewed.

*Configuration alone cannot show this. It also needs evidence from HR, training or a process.*

<details><summary><b>1 fetcher</b>: Azure</summary>

| Platform | Fetchers |
|---|---|
| Azure | [DevOps Work Items](../fetchers/azure/devops_work_items) |

NIST 800-53 controls: CM-3, CM-3.2, CM-3.4, CM-5, CM-7.1, CM-9

</details>

#### `KSI-CMT-VTD` — Validating Throughout Deployment

Persistent testing and validation of changes throughout deployment is automated.

<details><summary><b>15 fetchers</b>: GitHub, GitLab, AWS and 3 more</summary>

| Platform | Fetchers |
|---|---|
| AWS | [CodeBuild Pipeline Configuration](../fetchers/aws/codebuild_pipeline_config), [CodePipeline Configuration](../fetchers/aws/codepipeline_config) |
| Azure | [DevOps Pipelines](../fetchers/azure/devops_pipelines) |
| GitHub | [Actions Security](../fetchers/github/actions_security), [Default Branch Protection](../fetchers/github/branch_protection), [Deployment Controls](../fetchers/github/deployment_controls), [Pull Request Reviews and Checks](../fetchers/github/pull_request_checks), [Workflow Runs](../fetchers/github/workflow_runs) |
| GitLab | [Build Provenance](../fetchers/gitlab/build_provenance), [CI/CD Pipeline Configuration](../fetchers/gitlab/ci_cd_pipeline_config), [Merge Request SAST Results](../fetchers/gitlab/merge_request_sast_results), [Project Settings](../fetchers/gitlab/project_settings) |
| SonarQube | [Quality Gates](../fetchers/sonarqube/quality_gates), [Scan Coverage](../fetchers/sonarqube/scan_coverage) |
| Wiz | [Code Findings (SAST)](../fetchers/wiz/code_findings) |

NIST 800-53 controls: CM-3, CM-3.2, CM-4.2, SI-2

</details>

### Recovery Planning (RPL)

#### `KSI-RPL-ABO` — Aligning Backups with Objectives

The alignment of machine-based information resource backups with defined recovery objectives is persistently reviewed.

<details><summary><b>23 fetchers</b>: Azure, AWS, GCP and Velero</summary>

| Platform | Fetchers |
|---|---|
| AWS | [Backup Recovery High Availability](../fetchers/aws/backup_recovery_high_availability), [Backup Validation](../fetchers/aws/backup_validation), [Backup Vault Encryption](../fetchers/aws/backup_vault_encryption), [Data Lifecycle Manager Policies](../fetchers/aws/dlm_lifecycle_policies), [DynamoDB Point-in-Time Recovery Status](../fetchers/aws/dynamodb_pitr_status), [EBS Snapshot Status](../fetchers/aws/ebs_snapshot_status) |
| Azure | [App Service Backups](../fetchers/azure/app_service_backups), [Backup and Recovery Status](../fetchers/azure/backup_recovery_status), [Backup Vault Protection](../fetchers/azure/backup_vault_protection), [Cosmos DB Account Configuration](../fetchers/azure/cosmosdb_configuration), [DNS Zone Configuration and DNSSEC](../fetchers/azure/dns_configuration), [PostgreSQL and MySQL Backups](../fetchers/azure/flexible_server_backups), [MySQL Flexible Server Configuration](../fetchers/azure/mysql_configuration), [PostgreSQL Flexible Server Configuration](../fetchers/azure/postgresql_configuration), [Resource Locks](../fetchers/azure/resource_locks), [SQL Managed Instance Backups](../fetchers/azure/sql_managed_instance_backups), [Storage Encryption](../fetchers/azure/storage_encryption_status), [Velero Backups and Restores](../fetchers/azure/velero_backups) |
| GCP | [Cloud SQL Backup Configuration](../fetchers/gcp/cloud_sql_backup_configuration), [Cloud SQL Encryption](../fetchers/gcp/cloud_sql_encryption_status), [Cloud Storage Encryption](../fetchers/gcp/cloud_storage_encryption_status) |
| Velero | [Backup Schedules and Coverage](../fetchers/velero/backup_coverage), [Backup Results and Storage](../fetchers/velero/backup_results) |

NIST 800-53 controls: CM-2.3, CP-6, CP-9, CP-10, CP-10.2, SI-12

</details>

#### `KSI-RPL-ARP` — Aligning Recovery Plan

The alignment of recovery plans with defined recovery objectives is persistently reviewed.

*Configuration alone cannot show this. It also needs evidence from HR, training or a process.*

<details><summary><b>2 fetchers</b>: Azure</summary>

| Platform | Fetchers |
|---|---|
| Azure | [PostgreSQL and MySQL Backups](../fetchers/azure/flexible_server_backups), [Velero Backups and Restores](../fetchers/azure/velero_backups) |

NIST 800-53 controls: CP-2, CP-2.1, CP-2.3, CP-4.1, CP-6, CP-6.1, CP-6.3, CP-7, CP-7.1, CP-7.2, CP-7.3, CP-8, CP-8.1, CP-8.2, CP-10, CP-10.2

</details>

#### `KSI-RPL-RRO` — Reviewing Recovery Objectives

The desired Recovery Time Objectives (RTO) and Recovery Point Objectives (RPO) are defined and persistently reviewed for alignment with the provider's business needs and capabilities.

*Configuration alone cannot show this. It also needs evidence from HR, training or a process.*

<details><summary><b>4 fetchers</b>: Azure and ServiceNow</summary>

| Platform | Fetchers |
|---|---|
| Azure | [Backup and Recovery Status](../fetchers/azure/backup_recovery_status), [Service Availability](../fetchers/azure/service_availability), [SQL Managed Instance Backups](../fetchers/azure/sql_managed_instance_backups) |
| ServiceNow | [RRO Recovery Targets and Reviews](../fetchers/servicenow/rro) |

NIST 800-53 controls: CP-2.3, CP-10

</details>

#### `KSI-RPL-TRC` — Testing Recovery Capabilities

The capability to recover from incidents and contingencies aligned with defined recovery objectives is persistently tested.

<details><summary><b>10 fetchers</b>: Azure, Jira, ServiceNow and Velero</summary>

| Platform | Fetchers |
|---|---|
| Azure | [Backup and Recovery Status](../fetchers/azure/backup_recovery_status), [DNS Zone Configuration and DNSSEC](../fetchers/azure/dns_configuration), [PostgreSQL and MySQL Backups](../fetchers/azure/flexible_server_backups), [Front Door Origins](../fetchers/azure/front_door_origins), [Service Availability](../fetchers/azure/service_availability), [SQL Managed Instance Backups](../fetchers/azure/sql_managed_instance_backups), [Velero Backups and Restores](../fetchers/azure/velero_backups) |
| Jira | [Remediation Items Tracked to Resolution](../fetchers/jira/remediation_items) |
| ServiceNow | [RRO Recovery Targets and Reviews](../fetchers/servicenow/rro) |
| Velero | [Restore Tests](../fetchers/velero/restore_tests) |

NIST 800-53 controls: CP-2.1, CP-2.3, CP-4, CP-4.1, CP-6, CP-6.1, CP-9.1, CP-10, IR-3, IR-3.2

</details>

### Policy and Inventory (PIY)

#### `KSI-PIY-GIV` — Generating Inventories

Authoritative sources are used to automatically generate real-time inventories of all information resources when needed.

<details><summary><b>26 fetchers</b>: Azure, AWS, Datadog and 11 more</summary>

| Platform | Fetchers |
|---|---|
| AWS | [Config Asset Inventory](../fetchers/aws/config_inventory), [Detect New AWS Resource](../fetchers/aws/detect_new_aws_resource), [ECR Image Inventory](../fetchers/aws/ecr_image_inventory), [Resource Inventory](../fetchers/aws/resource_inventory) |
| Azure | [Asset Inventory](../fetchers/azure/asset_inventory), [Microsoft Entra ID Service Principals and Non-User Account Credentials](../fetchers/azure/entra_service_principals), [Resource Inventory](../fetchers/azure/resource_inventory), [SQL Managed Instance Configuration](../fetchers/azure/sql_managed_instance_configuration), [Storage Encryption](../fetchers/azure/storage_encryption_status) |
| CrowdStrike | [Falcon Host Inventory](../fetchers/crowdstrike/host_inventory), [Falcon Managed Hosts](../fetchers/crowdstrike/hosts) |
| Datadog | [Agent Hosts](../fetchers/datadog/agent_hosts), [APM Services](../fetchers/datadog/apm_services), [Containers](../fetchers/datadog/containers) |
| GitHub | [Repository Inventory](../fetchers/github/repository_inventory) |
| GitLab | [Project Summary](../fetchers/gitlab/project_summary) |
| Kubernetes | [EKS Pod Inventory](../fetchers/k8s/eks_pod_inventory) |
| Qualys | [VMDR Host Inventory](../fetchers/qualys/host_inventory) |
| Rippling | [Devices](../fetchers/rippling/devices) |
| SentinelOne | [Agents](../fetchers/sentinelone/agents), [XDR Assets](../fetchers/sentinelone/xdr_assets) |
| ServiceNow | [CMDB Summary](../fetchers/servicenow/cmdb_summary) |
| Sophos Central | [Endpoint Inventory](../fetchers/sophos/endpoint_inventory) |
| Splunk | [Inventory: {name}](../fetchers/splunk/inventory) |
| Wiz | [Cloud Resource Inventory](../fetchers/wiz/inventory), [Scan Coverage](../fetchers/wiz/scan_coverage) |

NIST 800-53 controls: CM-2.2, CM-7.5, CM-8, CM-8.1, CM-12, CM-12.1, CP-2.8

</details>

#### `KSI-PIY-RES` — Reviewing Executive Support

Executive support for achieving the provider's security goals is persistently reviewed and demonstrated.

*Configuration alone cannot show this. It also needs evidence from HR, training or a process.*

<details><summary><b>1 fetcher</b>: Azure</summary>

| Platform | Fetchers |
|---|---|
| Azure | [DevOps Work Items](../fetchers/azure/devops_work_items) |

</details>

#### `KSI-PIY-RIS` — Reviewing Investments in Security

The effectiveness of the provider's investments in achieving security goals is persistently reviewed.

*Configuration alone cannot show this. It also needs evidence from HR, training or a process.*

<details><summary><b>2 fetchers</b>: Azure and Paramify</summary>

| Platform | Fetchers |
|---|---|
| Azure | [Security Spend by Tag](../fetchers/azure/security_spend) |
| Paramify | [Tagged Validator Results](../fetchers/paramify/validator_results) |

NIST 800-53 controls: AC-5, CA-2, CP-2.1, CP-4.1, IR-3.2, PM-3, SA-2, SA-3, SR-2.1

</details>

#### `KSI-PIY-RSD` — Reviewing Security in the SDLC

The effectiveness of building security and privacy considerations into the Software Development Lifecycle and aligning with CISA Secure By Design principles is persistently reviewed.

*Configuration alone cannot show this. It also needs evidence from HR, training or a process.*

<details><summary><b>3 fetchers</b>: Azure, GitLab and Wiz</summary>

| Platform | Fetchers |
|---|---|
| Azure | [DevOps Work Items](../fetchers/azure/devops_work_items) |
| GitLab | [Project Settings](../fetchers/gitlab/project_settings) |
| Wiz | [Code Findings (SAST)](../fetchers/wiz/code_findings) |

NIST 800-53 controls: AC-5, AU-3.3, CM-3.4, PL-8, PM-7, SA-3, SA-8, SC-4, SC-18, SI-10, SI-11, SI-16

</details>

#### `KSI-PIY-RVD` — Reviewing Vulnerability Disclosures

The effectiveness of the provider's vulnerability disclosure program is persistently reviewed.

*Configuration alone cannot show this. It also needs evidence from HR, training or a process.*

<details><summary><b>1 fetcher</b>: GitHub</summary>

| Platform | Fetchers |
|---|---|
| GitHub | [Vulnerability Disclosure](../fetchers/github/vulnerability_disclosure) |

NIST 800-53 controls: RA-5.11

</details>

### Supply Chain Risk (SCR)

#### `KSI-SCR-MIT` — Mitigating Supply Chain Risk

Persistently identify, review, and mitigate potential supply chain risks.

<details><summary><b>10 fetchers</b>: FedRAMP Marketplace, GitHub, GitLab and 4 more</summary>

| Platform | Fetchers |
|---|---|
| FedRAMP Marketplace | [FedRAMP Certified Services](../fetchers/fedramp_marketplace/service_filter), [FedRAMP Vendor Certification Status](../fetchers/fedramp_marketplace/vendor_certification_status), [FedRAMP Workspace Vendor Certification Status](../fetchers/fedramp_marketplace/workspace_vendor_certification_status) |
| GitHub | [Actions Security](../fetchers/github/actions_security), [Release Integrity](../fetchers/github/release_integrity) |
| GitLab | [Build Provenance](../fetchers/gitlab/build_provenance) |
| Harbor | [Project Policy](../fetchers/harbor/project_policy) |
| Kubernetes | [Admission Policies](../fetchers/k8s/admission_policies) |
| Oracle Cloud | [Third-Party Dependency Vulnerabilities](../fetchers/oci/dependency_vulnerabilities) |
| ServiceNow | [Advisory Review Tasks](../fetchers/servicenow/advisory_tasks) |

NIST 800-53 controls: AC-20, RA-3.1, SA-9, SA-10, SA-11, SA-15.3, SA-22, SI-7.1, SR-5, SR-6, CA-7.4, SC-18

</details>

#### `KSI-SCR-MON` — Monitoring Supply Chain Risk

Third party software information resources are automatically monitored for upstream vulnerabilities using mechanisms that may include contractual notification requirements or active monitoring services.

<details><summary><b>15 fetchers</b>: AWS, FedRAMP Marketplace, Azure and 6 more</summary>

| Platform | Fetchers |
|---|---|
| AWS | [ECR Image Scanning Configuration](../fetchers/aws/ecr_image_scanning), [Inspector ECR Vulnerability Findings and Coverage](../fetchers/aws/inspector_ecr_findings), [Inspector Findings and Coverage (EC2 and ECR)](../fetchers/aws/inspector_findings_coverage), [Inspector Vulnerability Scanning Status](../fetchers/aws/inspector_vulnerability_scanning) |
| Azure | [Defender Vulnerability Findings by Image and Server](../fetchers/azure/defender_vulnerability_findings), [Service Health Advisories](../fetchers/azure/service_health_advisories) |
| FedRAMP Marketplace | [FedRAMP Certified Services](../fetchers/fedramp_marketplace/service_filter), [FedRAMP Vendor Certification Status](../fetchers/fedramp_marketplace/vendor_certification_status), [FedRAMP Workspace Vendor Certification Status](../fetchers/fedramp_marketplace/workspace_vendor_certification_status) |
| GitHub | [Dependabot Alerts](../fetchers/github/dependabot_alerts) |
| Harbor | [Scan Coverage](../fetchers/harbor/scan_coverage) |
| Oracle Cloud | [Third-Party Dependency Vulnerabilities](../fetchers/oci/dependency_vulnerabilities) |
| Qualys | [Vulnerability Findings](../fetchers/qualys/vulnerability_findings) |
| ServiceNow | [Advisory Review Tasks](../fetchers/servicenow/advisory_tasks) |
| Trivy | [Scan Coverage](../fetchers/trivy/scan_coverage) |

NIST 800-53 controls: AC-20, CA-3, IR-6.3, PS-7, RA-5, SA-9, SI-5, SR-5, SR-6, SR-8

</details>

### Cybersecurity Education (CED)

#### `KSI-CED-RAT` — Reviewing All Training

The effectiveness of relevant cybersecurity education and training is persistently reviewed, including at least general training for all employees, role-specific training for employees in high risk roles, training for development and engineering staff on secure software delivery, and training for staff involved with incident response or disaster recovery.

<details><summary><b>10 fetchers</b>: Cornerstone, KnowBe4, Azure and Rippling</summary>

| Platform | Fetchers |
|---|---|
| Azure | [Microsoft Defender for Office 365 Attack Simulation Training](../fetchers/azure/attack_simulation_training) |
| Cornerstone | [Incident Response and Contingency Training](../fetchers/cornerstone/incident_response_training), [Role-Based Training for High-Risk Roles](../fetchers/cornerstone/role_based_training), [Secure Development Training](../fetchers/cornerstone/secure_development_training), [Security Awareness Training](../fetchers/cornerstone/security_awareness_training) |
| KnowBe4 | [Developer Specific Training](../fetchers/knowbe4/developer_specific_training), [Role Specific Training for High Risk Users](../fetchers/knowbe4/high_risk_training), [Module Based Summary](../fetchers/knowbe4/module_based_summary), [Security Awareness Training](../fetchers/knowbe4/security_awareness_training) |
| Rippling | [vs KnowBe4 Security Awareness Training](../comparators/rippling/vs_knowbe4_training) |

NIST 800-53 controls: CP-3, IR-2, PS-6, AT-2, AT-2.2, AT-2.3, AT-3.5, AT-4, IR-2.3, AT-3, SR-11.1

</details>

### Incident Response (INR)

#### `KSI-INR-AAR` — Generating After Action Reports

Incident after action reports are generated and lessons learned are persistently incorporated.

<details><summary><b>5 fetchers</b>: Azure, Datadog, GitLab and 2 more</summary>

| Platform | Fetchers |
|---|---|
| Azure | [Sentinel Incidents](../fetchers/azure/sentinel_incidents) |
| Datadog | [Incident Timelines](../fetchers/datadog/incident_timelines) |
| GitLab | [Incidents](../fetchers/gitlab/incidents) |
| Jira | [Incidents, Post-mortems and Action Items](../fetchers/jira/incident_postmortems) |
| ServiceNow | [Incident After Action Reports](../fetchers/servicenow/after_action_reports) |

NIST 800-53 controls: IR-3, IR-4, IR-4.1, IR-8

</details>

#### `KSI-INR-RIR` — Reviewing Incident Response Procedures

The effectiveness of documented incident response procedures is persistently reviewed.

*Configuration alone cannot show this. It also needs evidence from HR, training or a process.*

<details><summary><b>4 fetchers</b>: Alertmanager, AWS, Azure and GitLab</summary>

| Platform | Fetchers |
|---|---|
| Alertmanager | [Alert Delivery](../fetchers/alertmanager/alert_delivery) |
| AWS | [Amazon WorkSpaces Directories and WorkSpaces](../fetchers/aws/workspaces) |
| Azure | [Sentinel Playbooks](../fetchers/azure/sentinel_playbooks) |
| GitLab | [Incidents](../fetchers/gitlab/incidents) |

NIST 800-53 controls: IR-4, IR-4.1, IR-6, IR-6.1, IR-6.3, IR-7, IR-7.1, IR-8, IR-8.1, SI-4.5

</details>

#### `KSI-INR-RPI` — Reviewing Past Incidents

Past incidents are persistently reviewed for patterns or vulnerabilities that were not previously apparent or identified.

<details><summary><b>6 fetchers</b>: Jira, Azure, Datadog and 2 more</summary>

| Platform | Fetchers |
|---|---|
| Azure | [Sentinel Incidents](../fetchers/azure/sentinel_incidents) |
| Datadog | [Incidents List](../fetchers/datadog/incidents_list) |
| GitLab | [Incidents](../fetchers/gitlab/incidents) |
| Jira | [Incidents, Post-mortems and Action Items](../fetchers/jira/incident_postmortems), [Site Inventory and Issue Activity](../fetchers/jira/site_inventory) |
| Wiz | [Threat Detections](../fetchers/wiz/threat_detections) |

NIST 800-53 controls: IR-3, IR-4, IR-4.1, IR-5, IR-8

</details>

## By fetcher

435 of 480 fetchers have a mapping. Select a platform to see the KSIs of each fetcher.

<details><summary><b>Alertmanager</b>: 1 fetcher</summary>

| Fetcher | KSIs |
|---|---|
| [`alertmanager_alert_delivery`](../fetchers/alertmanager/alert_delivery) | INR-RIR, MLA-OSM |

</details>

<details><summary><b>Argo CD</b>: 4 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`argocd_access_control`](../fetchers/argocd/access_control) | IAM-ELP, IAM-SNU |
| [`argocd_application_sync`](../fetchers/argocd/application_sync) | CMT-RMV, CNA-EIS, SVC-ACM |
| [`argocd_deployment_history`](../fetchers/argocd/deployment_history) | CMT-LMC, CMT-RMV |
| [`argocd_project_restrictions`](../fetchers/argocd/project_restrictions) | IAM-ELP |

</details>

<details><summary><b>AWS</b>: 113 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`aws_access_analyzer_findings`](../fetchers/aws/access_analyzer_findings) | IAM-ELP |
| [`aws_acm_certificate_status`](../fetchers/aws/acm_certificate_status) | SVC-ASM |
| [`aws_alb_waf_coverage`](../fetchers/aws/alb_waf_coverage) | CNA-RVP |
| [`aws_aoag_health`](../fetchers/aws/aoag_health) | CNA-OFA |
| [`aws_apigateway_tls_enforcement`](../fetchers/aws/apigateway_tls_enforcement) | SVC-SIN |
| [`aws_athena_encryption_status`](../fetchers/aws/athena_encryption_status) | SVC-SIN |
| [`aws_auto_scaling_high_availability`](../fetchers/aws/auto_scaling_high_availability) | CNA-OFA |
| [`aws_backup_recovery_high_availability`](../fetchers/aws/backup_recovery_high_availability) | CNA-OFA, RPL-ABO |
| [`aws_backup_validation`](../fetchers/aws/backup_validation) | RPL-ABO |
| [`aws_backup_vault_encryption`](../fetchers/aws/backup_vault_encryption) | RPL-ABO, SVC-SIN |
| [`aws_block_storage_encryption_status`](../fetchers/aws/block_storage_encryption_status) | SVC-SIN |
| [`aws_centralized_config_rules`](../fetchers/aws/centralized_config_rules) | MLA-EVC, SVC-ACM |
| [`aws_client_vpn_endpoints`](../fetchers/aws/client_vpn_endpoints) | CNA-RNT, CNA-ULN, SVC-SIN |
| [`aws_client_vpn_tls`](../fetchers/aws/client_vpn_tls) | SVC-SIN |
| [`aws_cloudformation_drift`](../fetchers/aws/cloudformation_drift) | CMT-RMV, MLA-EVC, SVC-ACM |
| [`aws_cloudfront_distribution_security`](../fetchers/aws/cloudfront_distribution_security) | CNA-RVP, SVC-SIN |
| [`aws_cloudhsm_clusters`](../fetchers/aws/cloudhsm_clusters) | SVC-ASM |
| [`aws_cloudtrail_configuration`](../fetchers/aws/cloudtrail_configuration) | CMT-LMC, MLA-OSM |
| [`aws_cloudwatch_detections`](../fetchers/aws/cloudwatch_detections) | IAM-SUS |
| [`aws_cloudwatch_high_availability`](../fetchers/aws/cloudwatch_high_availability) | CNA-OFA, MLA-RVL |
| [`aws_codeartifact_encryption_status`](../fetchers/aws/codeartifact_encryption_status) | SVC-SIN |
| [`aws_codebuild_pipeline_config`](../fetchers/aws/codebuild_pipeline_config) | CMT-VTD |
| [`aws_codepipeline_config`](../fetchers/aws/codepipeline_config) | CMT-RMV, CMT-VTD |
| [`aws_component_ssl_enforcement_status`](../fetchers/aws/component_ssl_enforcement_status) | SVC-SIN |
| [`aws_config_conformance_packs`](../fetchers/aws/config_conformance_packs) | CNA-IBP, MLA-EVC |
| [`aws_config_inventory`](../fetchers/aws/config_inventory) | PIY-GIV |
| [`aws_config_monitoring`](../fetchers/aws/config_monitoring) | CMT-LMC, MLA-EVC, SVC-ACM |
| [`aws_database_high_availability`](../fetchers/aws/database_high_availability) | CNA-OFA |
| [`aws_detect_new_aws_resource`](../fetchers/aws/detect_new_aws_resource) | CMT-LMC, PIY-GIV |
| [`aws_direct_connect_vpn`](../fetchers/aws/direct_connect_vpn) | CNA-MAT, CNA-RNT, SVC-SIN |
| [`aws_dlm_lifecycle_policies`](../fetchers/aws/dlm_lifecycle_policies) | RPL-ABO |
| [`aws_dms_encryption_status`](../fetchers/aws/dms_encryption_status) | SVC-SIN |
| [`aws_documentdb_encryption_status`](../fetchers/aws/documentdb_encryption_status) | SVC-SIN |
| [`aws_dynamodb_encryption_status`](../fetchers/aws/dynamodb_encryption_status) | SVC-SIN |
| [`aws_dynamodb_pitr_status`](../fetchers/aws/dynamodb_pitr_status) | RPL-ABO |
| [`aws_ebs_snapshot_status`](../fetchers/aws/ebs_snapshot_status) | RPL-ABO, SVC-SIN |
| [`aws_ec2_instance_inventory`](../fetchers/aws/ec2_instance_inventory) | CNA-OFA |
| [`aws_ec2_public_exposure`](../fetchers/aws/ec2_public_exposure) | CNA-MAT |
| [`aws_ecr_image_inventory`](../fetchers/aws/ecr_image_inventory) | PIY-GIV |
| [`aws_ecr_image_scanning`](../fetchers/aws/ecr_image_scanning) | SCR-MON |
| [`aws_efs_encryption_status`](../fetchers/aws/efs_encryption_status) | SVC-SIN |
| [`aws_efs_high_availability`](../fetchers/aws/efs_high_availability) | CNA-OFA |
| [`aws_eks_addon_currency`](../fetchers/aws/eks_addon_currency) | SVC-EIS |
| [`aws_eks_cluster_version_support`](../fetchers/aws/eks_cluster_version_support) | SVC-EIS |
| [`aws_eks_high_availability`](../fetchers/aws/eks_high_availability) | CNA-OFA |
| [`aws_eks_least_privilege`](../fetchers/aws/eks_least_privilege) | IAM-SNU |
| [`aws_eks_node_ami_currency`](../fetchers/aws/eks_node_ami_currency) | SVC-EIS |
| [`aws_eks_update_events`](../fetchers/aws/eks_update_events) | CMT-LMC, SVC-EIS |
| [`aws_elasticache_encryption_status`](../fetchers/aws/elasticache_encryption_status) | SVC-SIN |
| [`aws_emr_encryption_status`](../fetchers/aws/emr_encryption_status) | SVC-SIN |
| [`aws_firehose_encryption_status`](../fetchers/aws/firehose_encryption_status) | SVC-SIN |
| [`aws_fsx_encryption_status`](../fetchers/aws/fsx_encryption_status) | SVC-SIN |
| [`aws_glacier_encryption_status`](../fetchers/aws/glacier_encryption_status) | SVC-SIN |
| [`aws_global_accelerator_ha`](../fetchers/aws/global_accelerator_ha) | CNA-OFA |
| [`aws_glue_encryption_status`](../fetchers/aws/glue_encryption_status) | SVC-SIN |
| [`aws_guard_duty`](../fetchers/aws/guard_duty) | MLA-RVL |
| [`aws_guard_duty_findings`](../fetchers/aws/guard_duty_findings) | MLA-RVL, SVC-EIS |
| [`aws_iam_identity_center`](../fetchers/aws/iam_identity_center) | IAM-AAM, IAM-JIT |
| [`aws_iam_mfa_status`](../fetchers/aws/iam_mfa_status) | IAM-APM |
| [`aws_iam_password_policy`](../fetchers/aws/iam_password_policy) | IAM-APM |
| [`aws_iam_policies`](../fetchers/aws/iam_policies) | IAM-ELP |
| [`aws_iam_role_detail`](../fetchers/aws/iam_role_detail) | IAM-ELP, IAM-SNU |
| [`aws_iam_roles`](../fetchers/aws/iam_roles) | IAM-ELP, IAM-SNU |
| [`aws_iam_users_groups`](../fetchers/aws/iam_users_groups) | IAM-APM, IAM-ELP |
| [`aws_inspector_ecr_findings`](../fetchers/aws/inspector_ecr_findings) | SCR-MON |
| [`aws_inspector_findings_coverage`](../fetchers/aws/inspector_findings_coverage) | SCR-MON |
| [`aws_inspector_vulnerability_scanning`](../fetchers/aws/inspector_vulnerability_scanning) | SCR-MON, SVC-EIS |
| [`aws_kafka_encryption_status`](../fetchers/aws/kafka_encryption_status) | SVC-SIN |
| [`aws_kinesis_encryption_status`](../fetchers/aws/kinesis_encryption_status) | SVC-SIN |
| [`aws_kms_key_rotation`](../fetchers/aws/kms_key_rotation) | SVC-ASM |
| [`aws_lambda_scheduled_cleanup`](../fetchers/aws/lambda_scheduled_cleanup) | IAM-AAM |
| [`aws_load_balancer_encryption_status`](../fetchers/aws/load_balancer_encryption_status) | SVC-SIN |
| [`aws_load_balancer_high_availability`](../fetchers/aws/load_balancer_high_availability) | CNA-OFA |
| [`aws_macie_data_discovery`](../fetchers/aws/macie_data_discovery) | SVC-SIN |
| [`aws_memorydb_encryption_status`](../fetchers/aws/memorydb_encryption_status) | SVC-SIN |
| [`aws_neptune_encryption_status`](../fetchers/aws/neptune_encryption_status) | SVC-SIN |
| [`aws_network_acls`](../fetchers/aws/network_acls) | CNA-RNT, CNA-ULN |
| [`aws_network_firewall_rules`](../fetchers/aws/network_firewall_rules) | CNA-RNT, CNA-ULN |
| [`aws_network_resilience_high_availability`](../fetchers/aws/network_resilience_high_availability) | CNA-OFA |
| [`aws_opensearch_encryption_status`](../fetchers/aws/opensearch_encryption_status) | SVC-SIN |
| [`aws_organizations_scp`](../fetchers/aws/organizations_scp) | CNA-DFP, IAM-ELP |
| [`aws_rds_auto_minor_upgrade`](../fetchers/aws/rds_auto_minor_upgrade) | SVC-EIS |
| [`aws_rds_encryption_status`](../fetchers/aws/rds_encryption_status) | SVC-SIN |
| [`aws_rds_engine_version_history`](../fetchers/aws/rds_engine_version_history) | SVC-EIS |
| [`aws_rds_pending_maintenance`](../fetchers/aws/rds_pending_maintenance) | SVC-EIS |
| [`aws_rds_tls_configuration`](../fetchers/aws/rds_tls_configuration) | SVC-SIN |
| [`aws_redshift_encryption_status`](../fetchers/aws/redshift_encryption_status) | SVC-SIN |
| [`aws_resource_inventory`](../fetchers/aws/resource_inventory) | PIY-GIV |
| [`aws_route53_dnssec`](../fetchers/aws/route53_dnssec) | SVC-SIN |
| [`aws_route53_high_availability`](../fetchers/aws/route53_high_availability) | CNA-OFA |
| [`aws_route53_resolver_dns_security`](../fetchers/aws/route53_resolver_dns_security) | CNA-RNT, MLA-LET, SVC-VCM |
| [`aws_s3_ecr_integrity`](../fetchers/aws/s3_ecr_integrity) | SVC-VRI |
| [`aws_s3_encryption_status`](../fetchers/aws/s3_encryption_status) | SVC-SIN |
| [`aws_s3_public_access_block`](../fetchers/aws/s3_public_access_block) | CNA-MAT, CNA-RNT |
| [`aws_sagemaker_encryption_status`](../fetchers/aws/sagemaker_encryption_status) | SVC-SIN |
| [`aws_secrets_manager_rotation`](../fetchers/aws/secrets_manager_rotation) | SVC-ASM |
| [`aws_security_groups`](../fetchers/aws/security_groups) | CNA-MAT, CNA-RNT |
| [`aws_securityhub_fsbp_findings`](../fetchers/aws/securityhub_fsbp_findings) | CNA-IBP, MLA-OSM |
| [`aws_securityhub_standards_findings`](../fetchers/aws/securityhub_standards_findings) | CNA-IBP, MLA-EVC |
| [`aws_securityhub_status`](../fetchers/aws/securityhub_status) | CNA-IBP, MLA-OSM |
| [`aws_ses_email_identities`](../fetchers/aws/ses_email_identities) | SVC-SIN |
| [`aws_shield_dos_protection`](../fetchers/aws/shield_dos_protection) | CNA-RVP |
| [`aws_sns_encryption_status`](../fetchers/aws/sns_encryption_status) | SVC-SIN |
| [`aws_sqs_encryption_status`](../fetchers/aws/sqs_encryption_status) | SVC-SIN |
| [`aws_ssm_compliance_summary`](../fetchers/aws/ssm_compliance_summary) | SVC-EIS |
| [`aws_ssm_patch_compliance`](../fetchers/aws/ssm_patch_compliance) | SVC-EIS |
| [`aws_transfer_tls_enforcement`](../fetchers/aws/transfer_tls_enforcement) | SVC-SIN |
| [`aws_transit_gateway_routes`](../fetchers/aws/transit_gateway_routes) | CNA-RNT, CNA-ULN |
| [`aws_vpc_flow_logs`](../fetchers/aws/vpc_flow_logs) | MLA-LET |
| [`aws_vpc_network_segmentation`](../fetchers/aws/vpc_network_segmentation) | CNA-ULN |
| [`aws_waf_all_rules`](../fetchers/aws/waf_all_rules) | CNA-RVP |
| [`aws_waf_dos_rules`](../fetchers/aws/waf_dos_rules) | CNA-RVP |
| [`aws_workspaces`](../fetchers/aws/workspaces) | CNA-RNT, IAM-ELP, IAM-JIT, INR-RIR, SVC-ASM, SVC-SIN |

</details>

<details><summary><b>Azure</b>: 112 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`azure_activity_log_alerts`](../fetchers/azure/activity_log_alerts) | CMT-LMC, MLA-RVL |
| [`azure_ai_hub_configuration`](../fetchers/azure/ai_hub_configuration) | CNA-MAT, CNA-RNT, IAM-SNU, MLA-LET, SVC-SIN |
| [`azure_ai_services_configuration`](../fetchers/azure/ai_services_configuration) | CNA-MAT, IAM-SNU, MLA-LET, SVC-ASM, SVC-SIN |
| [`azure_aks_cluster_configuration`](../fetchers/azure/aks_cluster_configuration) | CNA-MAT, CNA-OFA, CNA-RNT, CNA-ULN, IAM-ELP, IAM-SNU, SVC-EIS |
| [`azure_aks_workload_security`](../fetchers/azure/aks_workload_security) | CNA-DFP, CNA-MAT, CNA-ULN |
| [`azure_alert_rules`](../fetchers/azure/alert_rules) | MLA-RVL |
| [`azure_api_management_configuration`](../fetchers/azure/api_management_configuration) | CNA-MAT, CNA-RNT, SVC-ASM, SVC-SIN |
| [`azure_app_gateway_backend_tls`](../fetchers/azure/app_gateway_backend_tls) | SVC-SIN, SVC-VCM |
| [`azure_app_gateway_tls_listeners`](../fetchers/azure/app_gateway_tls_listeners) | CNA-MAT, SVC-SIN |
| [`azure_app_gateway_waf`](../fetchers/azure/app_gateway_waf) | CNA-MAT, CNA-RNT, CNA-RVP |
| [`azure_app_service_backups`](../fetchers/azure/app_service_backups) | RPL-ABO |
| [`azure_app_service_configuration`](../fetchers/azure/app_service_configuration) | CNA-DFP, CNA-MAT, CNA-RNT, CNA-ULN, IAM-SNU, MLA-LET, SVC-ASM, SVC-EIS, SVC-PRR, SVC-SIN, SVC-VCM |
| [`azure_app_service_deployments`](../fetchers/azure/app_service_deployments) | CMT-RMV |
| [`azure_app_service_plans`](../fetchers/azure/app_service_plans) | CNA-OFA |
| [`azure_asset_inventory`](../fetchers/azure/asset_inventory) | PIY-GIV |
| [`azure_attack_simulation_training`](../fetchers/azure/attack_simulation_training) | CED-RAT |
| [`azure_backup_recovery_status`](../fetchers/azure/backup_recovery_status) | RPL-ABO, RPL-RRO, RPL-TRC |
| [`azure_backup_vault_protection`](../fetchers/azure/backup_vault_protection) | CNA-OFA, RPL-ABO |
| [`azure_bastion_configuration`](../fetchers/azure/bastion_configuration) | CNA-MAT, CNA-RNT, MLA-LET |
| [`azure_change_provenance`](../fetchers/azure/change_provenance) | CMT-RMV |
| [`azure_change_work_items`](../comparators/azure/change_work_items) | CMT-LMC, CMT-RMV, SVC-ACM |
| [`azure_container_registry_configuration`](../fetchers/azure/container_registry_configuration) | CNA-MAT, IAM-ELP, SVC-SIN, SVC-VRI |
| [`azure_container_workloads_configuration`](../fetchers/azure/container_workloads_configuration) | CMT-RMV, CNA-MAT, CNA-ULN, MLA-LET, SVC-ASM, SVC-SIN, SVC-VRI |
| [`azure_cosmosdb_configuration`](../fetchers/azure/cosmosdb_configuration) | CNA-OFA, CNA-RNT, IAM-SNU, RPL-ABO, SVC-SIN |
| [`azure_data_services_configuration`](../fetchers/azure/data_services_configuration) | CNA-MAT, CNA-OFA, IAM-ELP, IAM-SNU, MLA-LET, SVC-SIN |
| [`azure_databricks_workspace_configuration`](../fetchers/azure/databricks_workspace_configuration) | CNA-MAT, CNA-ULN, SVC-ASM, SVC-SIN |
| [`azure_ddos_protection`](../fetchers/azure/ddos_protection) | CNA-RVP |
| [`azure_defender_assessments`](../fetchers/azure/defender_assessments) | CNA-EIS, SVC-EIS |
| [`azure_defender_plans`](../fetchers/azure/defender_plans) | CNA-EIS, MLA-RVL, SVC-EIS |
| [`azure_defender_regulatory_compliance`](../fetchers/azure/defender_regulatory_compliance) | CNA-IBP |
| [`azure_defender_vulnerability_findings`](../fetchers/azure/defender_vulnerability_findings) | SCR-MON, SVC-EIS |
| [`azure_devops_audit_streams`](../fetchers/azure/devops_audit_streams) | MLA-LET |
| [`azure_devops_identities`](../fetchers/azure/devops_identities) | IAM-AAM, IAM-JIT |
| [`azure_devops_permissions`](../fetchers/azure/devops_permissions) | IAM-ELP |
| [`azure_devops_pipelines`](../fetchers/azure/devops_pipelines) | CMT-RMV, CMT-VTD, SVC-VRI |
| [`azure_devops_service_connections`](../fetchers/azure/devops_service_connections) | SVC-ASM |
| [`azure_devops_work_items`](../fetchers/azure/devops_work_items) | CMT-LMC, CMT-RVP, PIY-RES, PIY-RSD |
| [`azure_diagnostic_settings`](../fetchers/azure/diagnostic_settings) | CMT-LMC, MLA-LET, MLA-OSM |
| [`azure_disk_encryption_status`](../fetchers/azure/disk_encryption_status) | SVC-SIN |
| [`azure_dns_configuration`](../fetchers/azure/dns_configuration) | CNA-MAT, RPL-ABO, RPL-TRC, SVC-SIN |
| [`azure_dns_resolver_policy`](../fetchers/azure/dns_resolver_policy) | CNA-RNT, MLA-LET |
| [`azure_endpoint_availability`](../fetchers/azure/endpoint_availability) | CNA-OFA |
| [`azure_entra_access_reviews`](../fetchers/azure/entra_access_reviews) | IAM-AAM, IAM-ELP |
| [`azure_entra_app_registrations`](../fetchers/azure/entra_app_registrations) | IAM-SNU, SVC-ASM |
| [`azure_entra_authentication_policy`](../fetchers/azure/entra_authentication_policy) | IAM-APM |
| [`azure_entra_conditional_access_policies`](../fetchers/azure/entra_conditional_access_policies) | IAM-APM, IAM-ELP, IAM-JIT, IAM-SUS |
| [`azure_entra_diagnostic_settings`](../fetchers/azure/entra_diagnostic_settings) | MLA-LET, MLA-OSM |
| [`azure_entra_dormant_identities`](../fetchers/azure/entra_dormant_identities) | IAM-AAM, IAM-ELP |
| [`azure_entra_emergency_accounts`](../fetchers/azure/entra_emergency_accounts) | IAM-APM |
| [`azure_entra_groups`](../fetchers/azure/entra_groups) | IAM-AAM |
| [`azure_entra_mfa_status`](../fetchers/azure/entra_mfa_status) | IAM-APM |
| [`azure_entra_pim_assignments`](../fetchers/azure/entra_pim_assignments) | IAM-ELP, IAM-JIT |
| [`azure_entra_privileged_roles`](../fetchers/azure/entra_privileged_roles) | IAM-ELP |
| [`azure_entra_risky_users`](../fetchers/azure/entra_risky_users) | IAM-SUS |
| [`azure_entra_service_principals`](../fetchers/azure/entra_service_principals) | IAM-ELP, IAM-SNU, PIY-GIV |
| [`azure_entra_sign_in_logs`](../fetchers/azure/entra_sign_in_logs) | IAM-APM, IAM-SNU, MLA-LET, SVC-SIN |
| [`azure_entra_sign_ins`](../fetchers/azure/entra_sign_ins) | IAM-APM, IAM-SUS |
| [`azure_firewall_configuration`](../fetchers/azure/firewall_configuration) | CNA-MAT, CNA-RNT, CNA-ULN, MLA-LET |
| [`azure_flexible_server_backups`](../fetchers/azure/flexible_server_backups) | RPL-ABO, RPL-ARP, RPL-TRC, SVC-RUD |
| [`azure_front_door_origins`](../fetchers/azure/front_door_origins) | CNA-OFA, CNA-RNT, RPL-TRC, SVC-VCM |
| [`azure_front_door_tls`](../fetchers/azure/front_door_tls) | CNA-MAT, SVC-SIN |
| [`azure_front_door_waf_coverage`](../fetchers/azure/front_door_waf_coverage) | CNA-MAT, CNA-RNT, CNA-RVP, MLA-LET |
| [`azure_front_door_waf_policies`](../fetchers/azure/front_door_waf_policies) | CNA-MAT, CNA-RNT, CNA-RVP |
| [`azure_function_app_configuration`](../fetchers/azure/function_app_configuration) | CNA-MAT, SVC-SIN |
| [`azure_key_vault_configuration`](../fetchers/azure/key_vault_configuration) | CNA-MAT, CNA-RNT, IAM-ELP, MLA-LET, SVC-SIN |
| [`azure_key_vault_key_rotation`](../fetchers/azure/key_vault_key_rotation) | SVC-ASM, SVC-SIN |
| [`azure_log_analytics_deletion_rights`](../fetchers/azure/log_analytics_deletion_rights) | MLA-OSM |
| [`azure_log_analytics_query_audit`](../fetchers/azure/log_analytics_query_audit) | MLA-RVL |
| [`azure_log_analytics_workspaces`](../fetchers/azure/log_analytics_workspaces) | MLA-ALA, MLA-OSM |
| [`azure_log_storage_immutability`](../fetchers/azure/log_storage_immutability) | MLA-OSM |
| [`azure_managed_identity_configuration`](../fetchers/azure/managed_identity_configuration) | IAM-ELP, IAM-SNU |
| [`azure_managed_redis_configuration`](../fetchers/azure/managed_redis_configuration) | CNA-OFA, CNA-RNT, IAM-SNU, SVC-SIN |
| [`azure_monitor_fired_alerts`](../fetchers/azure/monitor_fired_alerts) | MLA-RVL |
| [`azure_mysql_configuration`](../fetchers/azure/mysql_configuration) | CNA-MAT, CNA-OFA, MLA-LET, RPL-ABO, SVC-SIN |
| [`azure_network_flow_logs`](../fetchers/azure/network_flow_logs) | MLA-LET, MLA-OSM |
| [`azure_network_security_groups`](../fetchers/azure/network_security_groups) | CNA-DFP, CNA-MAT, CNA-RNT, CNA-ULN |
| [`azure_network_traffic_activity`](../fetchers/azure/network_traffic_activity) | CNA-ULN |
| [`azure_pim_activations`](../fetchers/azure/pim_activations) | CMT-LMC, IAM-JIT |
| [`azure_policy_assignments`](../fetchers/azure/policy_assignments) | CNA-EIS, CNA-IBP, MLA-EVC, SVC-ACM |
| [`azure_policy_compliance`](../fetchers/azure/policy_compliance) | CNA-EIS, MLA-EVC, SVC-ACM, SVC-EIS |
| [`azure_postgresql_configuration`](../fetchers/azure/postgresql_configuration) | CNA-OFA, CNA-RNT, IAM-APM, MLA-LET, RPL-ABO, SVC-SIN |
| [`azure_private_dns_zone_configuration`](../fetchers/azure/private_dns_zone_configuration) | CNA-RNT, CNA-ULN |
| [`azure_private_endpoint_configuration`](../fetchers/azure/private_endpoint_configuration) | CNA-MAT, CNA-RNT, CNA-ULN |
| [`azure_rbac_custom_roles`](../fetchers/azure/rbac_custom_roles) | CNA-DFP, IAM-ELP |
| [`azure_rbac_role_assignments`](../fetchers/azure/rbac_role_assignments) | CNA-DFP, IAM-ELP, IAM-JIT, MLA-ALA |
| [`azure_redis_cache_configuration`](../fetchers/azure/redis_cache_configuration) | CNA-OFA, CNA-RNT, IAM-SNU, MLA-LET, SVC-SIN |
| [`azure_residual_resources`](../fetchers/azure/residual_resources) | SVC-PRR |
| [`azure_resource_diagnostic_settings`](../fetchers/azure/resource_diagnostic_settings) | MLA-LET, MLA-OSM |
| [`azure_resource_inventory`](../fetchers/azure/resource_inventory) | CNA-EIS, MLA-EVC, PIY-GIV, SVC-EIS |
| [`azure_resource_locks`](../fetchers/azure/resource_locks) | CNA-DFP, MLA-ALA, RPL-ABO |
| [`azure_security_spend`](../fetchers/azure/security_spend) | PIY-RIS |
| [`azure_sentinel_analytics_rules`](../fetchers/azure/sentinel_analytics_rules) | MLA-OSM, MLA-RVL |
| [`azure_sentinel_automation_rules`](../fetchers/azure/sentinel_automation_rules) | IAM-SUS, MLA-RVL |
| [`azure_sentinel_data_sources`](../fetchers/azure/sentinel_data_sources) | MLA-LET, MLA-OSM |
| [`azure_sentinel_incidents`](../fetchers/azure/sentinel_incidents) | CNA-ULN, IAM-SUS, INR-AAR, INR-RPI, MLA-RVL |
| [`azure_sentinel_playbooks`](../fetchers/azure/sentinel_playbooks) | IAM-SUS, INR-RIR, MLA-RVL |
| [`azure_service_availability`](../fetchers/azure/service_availability) | RPL-RRO, RPL-TRC |
| [`azure_service_health_advisories`](../fetchers/azure/service_health_advisories) | CNA-IBP, SCR-MON, SVC-PRR |
| [`azure_service_log_records`](../fetchers/azure/service_log_records) | IAM-SNU, MLA-LET, MLA-OSM |
| [`azure_sql_encryption_status`](../fetchers/azure/sql_encryption_status) | SVC-SIN |
| [`azure_sql_managed_instance_backups`](../fetchers/azure/sql_managed_instance_backups) | CNA-OFA, RPL-ABO, RPL-RRO, RPL-TRC |
| [`azure_sql_managed_instance_configuration`](../fetchers/azure/sql_managed_instance_configuration) | CNA-DFP, CNA-MAT, CNA-RNT, IAM-APM, MLA-LET, PIY-GIV, SVC-PRR, SVC-SIN |
| [`azure_sql_managed_instance_encryption`](../fetchers/azure/sql_managed_instance_encryption) | SVC-SIN |
| [`azure_sql_server_configuration`](../fetchers/azure/sql_server_configuration) | CNA-MAT, CNA-RNT, IAM-APM, MLA-LET, SVC-EIS, SVC-SIN |
| [`azure_storage_encryption_status`](../fetchers/azure/storage_encryption_status) | CNA-OFA, CNA-RNT, PIY-GIV, RPL-ABO, SVC-ASM, SVC-SIN |
| [`azure_velero_backups`](../fetchers/azure/velero_backups) | RPL-ABO, RPL-ARP, RPL-TRC, SVC-RUD, SVC-SIN |
| [`azure_virtual_wan_configuration`](../fetchers/azure/virtual_wan_configuration) | CNA-RNT, CNA-ULN, SVC-SIN |
| [`azure_vm_hardening_status`](../fetchers/azure/vm_hardening_status) | CNA-MAT, IAM-APM, SVC-SIN, SVC-VRI |
| [`azure_vnet_egress_routing`](../fetchers/azure/vnet_egress_routing) | CNA-DFP, CNA-RNT, CNA-ULN |
| [`azure_vpn_gateway_configuration`](../fetchers/azure/vpn_gateway_configuration) | CNA-OFA, CNA-RNT, SVC-SIN |
| [`azure_waf_ddos_activity`](../fetchers/azure/waf_ddos_activity) | CNA-RVP |
| [`azure_zone_redundancy`](../fetchers/azure/zone_redundancy) | CNA-OFA |

</details>

<details><summary><b>Better Stack</b>: 1 fetcher</summary>

| Fetcher | KSIs |
|---|---|
| [`betterstack_public_status_page`](../fetchers/betterstack/public_status_page) | CNA-OFA |

</details>

<details><summary><b>Checkov</b>: 3 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`checkov_bicep`](../fetchers/checkov/bicep) | MLA-EVC |
| [`checkov_kubernetes`](../fetchers/checkov/kubernetes) | MLA-EVC |
| [`checkov_terraform`](../fetchers/checkov/terraform) | MLA-EVC |

</details>

<details><summary><b>Cornerstone</b>: 4 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`cornerstone_incident_response_training`](../fetchers/cornerstone/incident_response_training) | CED-RAT |
| [`cornerstone_role_based_training`](../fetchers/cornerstone/role_based_training) | CED-RAT |
| [`cornerstone_secure_development_training`](../fetchers/cornerstone/secure_development_training) | CED-RAT |
| [`cornerstone_security_awareness_training`](../fetchers/cornerstone/security_awareness_training) | CED-RAT |

</details>

<details><summary><b>CrowdStrike</b>: 8 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`crowdstrike_detections`](../fetchers/crowdstrike/detections) | MLA-RVL |
| [`crowdstrike_filevantage`](../fetchers/crowdstrike/filevantage) | CMT-LMC |
| [`crowdstrike_firewall_policies`](../fetchers/crowdstrike/firewall_policies) | CNA-MAT, CNA-RNT |
| [`crowdstrike_host_inventory`](../fetchers/crowdstrike/host_inventory) | PIY-GIV |
| [`crowdstrike_hosts`](../fetchers/crowdstrike/hosts) | PIY-GIV |
| [`crowdstrike_prevention_policies`](../fetchers/crowdstrike/prevention_policies) | CNA-EIS |
| [`crowdstrike_spotlight_vulnerabilities`](../fetchers/crowdstrike/spotlight_vulnerabilities) | SVC-EIS |
| [`crowdstrike_zero_trust_assessment`](../fetchers/crowdstrike/zero_trust_assessment) | CNA-IBP |

</details>

<details><summary><b>Datadog</b>: 19 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`datadog_agent_hosts`](../fetchers/datadog/agent_hosts) | PIY-GIV |
| [`datadog_api_app_keys`](../fetchers/datadog/api_app_keys) | IAM-ELP, IAM-SNU, SVC-ASM |
| [`datadog_apm_services`](../fetchers/datadog/apm_services) | PIY-GIV |
| [`datadog_audit_trail`](../fetchers/datadog/audit_trail) | MLA-LET, MLA-OSM |
| [`datadog_containers`](../fetchers/datadog/containers) | PIY-GIV |
| [`datadog_incident_timelines`](../fetchers/datadog/incident_timelines) | INR-AAR |
| [`datadog_incidents_list`](../fetchers/datadog/incidents_list) | INR-RPI |
| [`datadog_infra_agent_checks`](../fetchers/datadog/infra_agent_checks) | MLA-EVC |
| [`datadog_log_archives`](../fetchers/datadog/log_archives) | MLA-OSM, SVC-SIN |
| [`datadog_log_indexes`](../fetchers/datadog/log_indexes) | MLA-LET, MLA-OSM |
| [`datadog_log_pipelines`](../fetchers/datadog/log_pipelines) | MLA-LET, SVC-SIN |
| [`datadog_log_sources`](../fetchers/datadog/log_sources) | MLA-LET, MLA-OSM |
| [`datadog_monitors_list`](../fetchers/datadog/monitors_list) | MLA-RVL |
| [`datadog_org_security_settings`](../fetchers/datadog/org_security_settings) | CNA-IBP, MLA-LET, SVC-ACM, SVC-SIN |
| [`datadog_sensitive_data_scanner`](../fetchers/datadog/sensitive_data_scanner) | SVC-SIN |
| [`datadog_siem_configuration`](../fetchers/datadog/siem_configuration) | MLA-OSM |
| [`datadog_siem_detection_rules`](../fetchers/datadog/siem_detection_rules) | MLA-OSM, MLA-RVL |
| [`datadog_siem_signals`](../fetchers/datadog/siem_signals) | MLA-RVL |
| [`datadog_users_roles`](../fetchers/datadog/users_roles) | IAM-ELP |

</details>

<details><summary><b>Elastic</b>: 4 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`elastic_detection_rules`](../fetchers/elastic/detection_rules) | MLA-OSM, MLA-RVL |
| [`elastic_index_retention`](../fetchers/elastic/index_retention) | MLA-OSM |
| [`elastic_log_source_freshness`](../fetchers/elastic/log_source_freshness) | MLA-LET, MLA-OSM |
| [`elastic_role_index_access`](../fetchers/elastic/role_index_access) | MLA-ALA |

</details>

<details><summary><b>FedRAMP Marketplace</b>: 3 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`fedramp_marketplace_service_filter`](../fetchers/fedramp_marketplace/service_filter) | SCR-MIT, SCR-MON |
| [`fedramp_marketplace_vendor_certification_status`](../fetchers/fedramp_marketplace/vendor_certification_status) | SCR-MIT, SCR-MON |
| [`fedramp_marketplace_workspace_vendor_certification_status`](../fetchers/fedramp_marketplace/workspace_vendor_certification_status) | SCR-MIT, SCR-MON |

</details>

<details><summary><b>GCP</b>: 19 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`gcp_api_keys_inventory`](../fetchers/gcp/api_keys_inventory) | IAM-ELP, IAM-SNU, SVC-ASM |
| [`gcp_bigquery_dataset_configuration`](../fetchers/gcp/bigquery_dataset_configuration) | IAM-ELP, SVC-SIN |
| [`gcp_cloud_logging_configuration`](../fetchers/gcp/cloud_logging_configuration) | CMT-LMC, MLA-OSM |
| [`gcp_cloud_sql_backup_configuration`](../fetchers/gcp/cloud_sql_backup_configuration) | RPL-ABO |
| [`gcp_cloud_sql_encryption_status`](../fetchers/gcp/cloud_sql_encryption_status) | RPL-ABO, SVC-SIN |
| [`gcp_cloud_sql_network_configuration`](../fetchers/gcp/cloud_sql_network_configuration) | CNA-MAT, CNA-RNT |
| [`gcp_cloud_storage_encryption_status`](../fetchers/gcp/cloud_storage_encryption_status) | RPL-ABO, SVC-SIN |
| [`gcp_compute_instance_configuration`](../fetchers/gcp/compute_instance_configuration) | CNA-MAT, IAM-APM, SVC-VRI |
| [`gcp_dns_configuration`](../fetchers/gcp/dns_configuration) | SVC-SIN |
| [`gcp_firewall_rules`](../fetchers/gcp/firewall_rules) | CNA-MAT, CNA-RNT |
| [`gcp_gke_cluster_configuration`](../fetchers/gcp/gke_cluster_configuration) | CNA-IBP, CNA-MAT, CNA-ULN, IAM-ELP, IAM-SNU, SVC-EIS, SVC-VRI |
| [`gcp_iam_custom_roles`](../fetchers/gcp/iam_custom_roles) | IAM-ELP |
| [`gcp_iam_policy_bindings`](../fetchers/gcp/iam_policy_bindings) | IAM-ELP |
| [`gcp_iam_service_accounts`](../fetchers/gcp/iam_service_accounts) | IAM-ELP, IAM-SNU, SVC-ASM |
| [`gcp_kms_key_configuration`](../fetchers/gcp/kms_key_configuration) | SVC-ASM |
| [`gcp_load_balancer_tls_configuration`](../fetchers/gcp/load_balancer_tls_configuration) | SVC-SIN |
| [`gcp_persistent_disk_encryption_status`](../fetchers/gcp/persistent_disk_encryption_status) | SVC-SIN |
| [`gcp_secret_manager_configuration`](../fetchers/gcp/secret_manager_configuration) | SVC-ASM |
| [`gcp_vpc_network_configuration`](../fetchers/gcp/vpc_network_configuration) | CNA-ULN |

</details>

<details><summary><b>GitHub</b>: 17 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`github_access_review`](../fetchers/github/access_review) | IAM-AAM, IAM-ELP |
| [`github_actions_security`](../fetchers/github/actions_security) | CMT-VTD, CNA-MAT, IAM-SNU, SCR-MIT |
| [`github_audit_log`](../fetchers/github/audit_log) | IAM-SUS, MLA-LET, MLA-OSM |
| [`github_branch_protection`](../fetchers/github/branch_protection) | CMT-LMC, CMT-VTD, SVC-VRI |
| [`github_code_scanning_alerts`](../fetchers/github/code_scanning_alerts) | MLA-EVC, SVC-EIS |
| [`github_dependabot_alerts`](../fetchers/github/dependabot_alerts) | SCR-MON, SVC-EIS |
| [`github_deployment_controls`](../fetchers/github/deployment_controls) | CMT-LMC, CMT-RMV, CMT-VTD |
| [`github_image_signing`](../fetchers/github/image_signing) | SVC-VRI |
| [`github_non_user_credentials`](../fetchers/github/non_user_credentials) | IAM-SNU, SVC-ASM |
| [`github_org_security_settings`](../fetchers/github/org_security_settings) | CNA-EIS, IAM-APM, IAM-ELP |
| [`github_pull_request_checks`](../fetchers/github/pull_request_checks) | CMT-LMC, CMT-VTD |
| [`github_release_integrity`](../fetchers/github/release_integrity) | SCR-MIT, SVC-VRI |
| [`github_repository_inventory`](../fetchers/github/repository_inventory) | PIY-GIV |
| [`github_secret_scanning`](../fetchers/github/secret_scanning) | SVC-ASM |
| [`github_significant_change_notifications`](../fetchers/github/significant_change_notifications) | CMT-LMC |
| [`github_vulnerability_disclosure`](../fetchers/github/vulnerability_disclosure) | PIY-RVD |
| [`github_workflow_runs`](../fetchers/github/workflow_runs) | CMT-RMV, CMT-VTD |

</details>

<details><summary><b>GitLab</b>: 9 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`gitlab_access_tickets`](../fetchers/gitlab/access_tickets) | IAM-AAM, IAM-APM, IAM-ELP, IAM-JIT |
| [`gitlab_build_provenance`](../fetchers/gitlab/build_provenance) | CMT-LMC, CMT-RMV, CMT-VTD, CNA-EIS, SCR-MIT, SVC-EIS, SVC-VRI |
| [`gitlab_ci_cd_pipeline_config`](../fetchers/gitlab/ci_cd_pipeline_config) | CMT-RMV, CMT-VTD |
| [`gitlab_incidents`](../fetchers/gitlab/incidents) | INR-AAR, INR-RIR, INR-RPI |
| [`gitlab_merge_request_sast_results`](../fetchers/gitlab/merge_request_sast_results) | CMT-LMC, CMT-VTD |
| [`gitlab_merge_request_summary`](../fetchers/gitlab/merge_request_summary) | CMT-LMC |
| [`gitlab_project_settings`](../fetchers/gitlab/project_settings) | CMT-LMC, CMT-VTD, IAM-JIT, IAM-SNU, PIY-RSD, SVC-ASM |
| [`gitlab_project_summary`](../fetchers/gitlab/project_summary) | PIY-GIV |
| [`gitlab_significant_change_notifications`](../fetchers/gitlab/significant_change_notifications) | CMT-LMC |

</details>

<details><summary><b>Harbor</b>: 4 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`harbor_access_control`](../fetchers/harbor/access_control) | IAM-ELP |
| [`harbor_project_policy`](../fetchers/harbor/project_policy) | SCR-MIT |
| [`harbor_robot_accounts`](../fetchers/harbor/robot_accounts) | IAM-SNU |
| [`harbor_scan_coverage`](../fetchers/harbor/scan_coverage) | SCR-MON |

</details>

<details><summary><b>HashiCorp Vault</b>: 4 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`vault_audit_devices`](../fetchers/vault/audit_devices) | MLA-LET |
| [`vault_auth_configuration`](../fetchers/vault/auth_configuration) | IAM-SNU |
| [`vault_key_rotation`](../fetchers/vault/key_rotation) | SVC-ASM |
| [`vault_policies`](../fetchers/vault/policies) | IAM-ELP |

</details>

<details><summary><b>Istio</b>: 2 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`istio_encryption_coverage`](../fetchers/istio/encryption_coverage) | SVC-SIN |
| [`istio_mesh_security`](../fetchers/istio/mesh_security) | CNA-MAT, CNA-ULN, IAM-ELP, SVC-SIN, SVC-VCM |

</details>

<details><summary><b>Jira</b>: 6 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`jira_access_roles`](../fetchers/jira/access_roles) | IAM-ELP |
| [`jira_audit_records`](../fetchers/jira/audit_records) | CMT-LMC |
| [`jira_change_requests`](../fetchers/jira/change_requests) | CMT-LMC |
| [`jira_incident_postmortems`](../fetchers/jira/incident_postmortems) | INR-AAR, INR-RPI |
| [`jira_remediation_items`](../fetchers/jira/remediation_items) | RPL-TRC |
| [`jira_site_inventory`](../fetchers/jira/site_inventory) | CMT-LMC, INR-RPI |

</details>

<details><summary><b>Keycloak</b>: 2 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`keycloak_admin_events`](../fetchers/keycloak/admin_events) | IAM-AAM, IAM-SUS, MLA-LET |
| [`keycloak_realm_security`](../fetchers/keycloak/realm_security) | IAM-APM, IAM-ELP, IAM-SUS, MLA-LET |

</details>

<details><summary><b>KnowBe4</b>: 4 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`knowbe4_developer_specific_training`](../fetchers/knowbe4/developer_specific_training) | CED-RAT |
| [`knowbe4_high_risk_training`](../fetchers/knowbe4/high_risk_training) | CED-RAT |
| [`knowbe4_module_based_summary`](../fetchers/knowbe4/module_based_summary) | CED-RAT |
| [`knowbe4_security_awareness_training`](../fetchers/knowbe4/security_awareness_training) | CED-RAT |

</details>

<details><summary><b>Kubernetes</b>: 4 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`k8s_admission_policies`](../fetchers/k8s/admission_policies) | CNA-DFP, SCR-MIT |
| [`k8s_eks_microservice_segmentation`](../fetchers/k8s/eks_microservice_segmentation) | CNA-MAT, CNA-ULN |
| [`k8s_eks_pod_inventory`](../fetchers/k8s/eks_pod_inventory) | PIY-GIV |
| [`k8s_kubectl_security`](../fetchers/k8s/kubectl_security) | CNA-DFP, CNA-MAT, CNA-ULN |

</details>

<details><summary><b>Kubernetes (any cluster)</b>: 2 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`kubernetes_keycloak_bootstrap`](../fetchers/kubernetes/keycloak_bootstrap) | IAM-AAM |
| [`kubernetes_workload_resilience`](../fetchers/kubernetes/workload_resilience) | CNA-OFA |

</details>

<details><summary><b>NIST CMVP</b>: 1 fetcher</summary>

| Fetcher | KSIs |
|---|---|
| [`nist_cmvp_module_validation_status`](../fetchers/nist_cmvp/module_validation_status) | SVC-SIN, SVC-VRI |

</details>

<details><summary><b>Okta</b>: 8 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`okta_authenticators`](../fetchers/okta/authenticators) | IAM-APM |
| [`okta_automated_account_management`](../fetchers/okta/automated_account_management) | IAM-AAM |
| [`okta_just_in_time_authorization`](../fetchers/okta/just_in_time_authorization) | IAM-JIT |
| [`okta_least_privilege`](../fetchers/okta/least_privilege) | IAM-ELP |
| [`okta_non_user_accounts_authentication`](../fetchers/okta/non_user_accounts_authentication) | IAM-SNU |
| [`okta_passwordless_authentication`](../fetchers/okta/passwordless_authentication) | IAM-APM |
| [`okta_phishing_resistant_mfa`](../fetchers/okta/phishing_resistant_mfa) | IAM-APM |
| [`okta_suspicious_activity_management`](../fetchers/okta/suspicious_activity_management) | IAM-SUS |

</details>

<details><summary><b>Oracle Cloud</b>: 15 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`oci_audit_logging_events`](../fetchers/oci/audit_logging_events) | MLA-LET, MLA-OSM |
| [`oci_bastion_sessions`](../fetchers/oci/bastion_sessions) | IAM-ELP, IAM-JIT |
| [`oci_block_volume_encryption`](../fetchers/oci/block_volume_encryption) | SVC-SIN |
| [`oci_certificates`](../fetchers/oci/certificates) | SVC-SIN, SVC-VCM |
| [`oci_cloud_guard_posture`](../fetchers/oci/cloud_guard_posture) | CNA-EIS, MLA-EVC |
| [`oci_compute_instances`](../fetchers/oci/compute_instances) | CNA-MAT, SVC-SIN, SVC-VRI |
| [`oci_data_service_exposure`](../fetchers/oci/data_service_exposure) | CNA-MAT, CNA-RNT, SVC-SIN |
| [`oci_dependency_vulnerabilities`](../fetchers/oci/dependency_vulnerabilities) | SCR-MIT, SCR-MON |
| [`oci_iam_password_policy`](../fetchers/oci/iam_password_policy) | IAM-APM |
| [`oci_iam_policies`](../fetchers/oci/iam_policies) | IAM-ELP, IAM-SNU |
| [`oci_iam_users_credentials`](../fetchers/oci/iam_users_credentials) | IAM-APM, IAM-ELP, IAM-SNU |
| [`oci_network_exposure`](../fetchers/oci/network_exposure) | CNA-MAT, CNA-RNT, MLA-LET |
| [`oci_object_storage_buckets`](../fetchers/oci/object_storage_buckets) | IAM-ELP, MLA-LET, SVC-SIN |
| [`oci_vault_keys`](../fetchers/oci/vault_keys) | SVC-ASM, SVC-SIN |
| [`oci_zpr_policies`](../fetchers/oci/zpr_policies) | CNA-RNT, CNA-ULN |

</details>

<details><summary><b>Paramify</b>: 6 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`paramify_accepted_vulnerabilities`](../fetchers/paramify/accepted_vulnerabilities) | SVC-EIS |
| [`paramify_authentication_activity`](../fetchers/paramify/authentication_activity) | MLA-LET |
| [`paramify_historical_ver_activity`](../fetchers/paramify/historical_ver_activity) | SVC-EIS |
| [`paramify_issues_past_sla`](../fetchers/paramify/issues_past_sla) | SVC-EIS |
| [`paramify_validator_results`](../fetchers/paramify/validator_results) | PIY-RIS |
| [`paramify_vulnerability_detail_report`](../fetchers/paramify/vulnerability_detail_report) | SVC-EIS |

</details>

<details><summary><b>Qualys</b>: 5 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`qualys_host_inventory`](../fetchers/qualys/host_inventory) | PIY-GIV |
| [`qualys_scan_coverage`](../fetchers/qualys/scan_coverage) | CNA-EIS, SVC-EIS |
| [`qualys_scan_schedules`](../fetchers/qualys/scan_schedules) | CNA-EIS |
| [`qualys_vulnerability_findings`](../fetchers/qualys/vulnerability_findings) | SCR-MON, SVC-EIS |
| [`qualys_vulnerability_remediation`](../fetchers/qualys/vulnerability_remediation) | SVC-EIS |

</details>

<details><summary><b>Rippling</b>: 5 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`rippling_all_employees`](../fetchers/rippling/all_employees) | IAM-AAM |
| [`rippling_current_employees`](../fetchers/rippling/current_employees) | IAM-AAM |
| [`rippling_devices`](../fetchers/rippling/devices) | PIY-GIV |
| [`rippling_vs_knowbe4_training`](../comparators/rippling/vs_knowbe4_training) | CED-RAT |
| [`rippling_vs_okta_users`](../comparators/rippling/vs_okta_users) | IAM-AAM, IAM-ELP |

</details>

<details><summary><b>SentinelOne</b>: 6 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`sentinelone_activities`](../fetchers/sentinelone/activities) | MLA-RVL |
| [`sentinelone_agents`](../fetchers/sentinelone/agents) | CNA-EIS, PIY-GIV |
| [`sentinelone_cloud_detection_rules`](../fetchers/sentinelone/cloud_detection_rules) | MLA-RVL |
| [`sentinelone_policies`](../fetchers/sentinelone/policies) | CNA-EIS |
| [`sentinelone_user_config`](../fetchers/sentinelone/user_config) | IAM-APM, IAM-ELP |
| [`sentinelone_xdr_assets`](../fetchers/sentinelone/xdr_assets) | PIY-GIV |

</details>

<details><summary><b>ServiceNow</b>: 4 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`servicenow_advisory_tasks`](../fetchers/servicenow/advisory_tasks) | SCR-MIT, SCR-MON |
| [`servicenow_after_action_reports`](../fetchers/servicenow/after_action_reports) | INR-AAR |
| [`servicenow_cmdb_summary`](../fetchers/servicenow/cmdb_summary) | PIY-GIV |
| [`servicenow_rro`](../fetchers/servicenow/rro) | RPL-RRO, RPL-TRC |

</details>

<details><summary><b>Slack</b>: 1 fetcher</summary>

| Fetcher | KSIs |
|---|---|
| [`slack_channel_alerts`](../fetchers/slack/channel_alerts) | MLA-OSM |

</details>

<details><summary><b>SonarQube</b>: 4 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`sonarqube_access_control`](../fetchers/sonarqube/access_control) | IAM-ELP |
| [`sonarqube_quality_gates`](../fetchers/sonarqube/quality_gates) | CMT-VTD |
| [`sonarqube_scan_coverage`](../fetchers/sonarqube/scan_coverage) | CMT-VTD, SVC-EIS |
| [`sonarqube_security_findings`](../fetchers/sonarqube/security_findings) | SVC-EIS |

</details>

<details><summary><b>Sophos Central</b>: 4 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`sophos_agent_updates`](../fetchers/sophos/agent_updates) | CNA-IBP |
| [`sophos_endpoint_inventory`](../fetchers/sophos/endpoint_inventory) | PIY-GIV |
| [`sophos_endpoint_protection`](../fetchers/sophos/endpoint_protection) | CNA-RVP, SVC-EIS |
| [`sophos_threat_protection_policies`](../fetchers/sophos/threat_protection_policies) | CNA-RVP, SVC-EIS |

</details>

<details><summary><b>Splunk</b>: 8 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`splunk_alert_delivery`](../fetchers/splunk/alert_delivery) | MLA-RVL |
| [`splunk_alert_rules`](../fetchers/splunk/alert_rules) | MLA-OSM, MLA-RVL |
| [`splunk_data_inputs`](../fetchers/splunk/data_inputs) | MLA-LET |
| [`splunk_index_activity`](../fetchers/splunk/index_activity) | MLA-OSM |
| [`splunk_index_retention`](../fetchers/splunk/index_retention) | MLA-OSM |
| [`splunk_inventory`](../fetchers/splunk/inventory) | PIY-GIV |
| [`splunk_log_source_freshness`](../fetchers/splunk/log_source_freshness) | MLA-LET, MLA-OSM |
| [`splunk_role_index_access`](../fetchers/splunk/role_index_access) | MLA-ALA |

</details>

<details><summary><b>Trivy</b>: 2 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`trivy_cluster_compliance`](../fetchers/trivy/cluster_compliance) | MLA-EVC |
| [`trivy_scan_coverage`](../fetchers/trivy/scan_coverage) | MLA-EVC, SCR-MON |

</details>

<details><summary><b>Velero</b>: 3 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`velero_backup_coverage`](../fetchers/velero/backup_coverage) | RPL-ABO |
| [`velero_backup_results`](../fetchers/velero/backup_results) | RPL-ABO |
| [`velero_restore_tests`](../fetchers/velero/restore_tests) | RPL-TRC |

</details>

<details><summary><b>Wazuh</b>: 4 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`wazuh_agent_coverage`](../fetchers/wazuh/agent_coverage) | MLA-OSM |
| [`wazuh_api_access`](../fetchers/wazuh/api_access) | IAM-ELP |
| [`wazuh_detection_settings`](../fetchers/wazuh/detection_settings) | MLA-OSM |
| [`wazuh_endpoint_checks`](../fetchers/wazuh/endpoint_checks) | MLA-EVC, SVC-VRI |

</details>

<details><summary><b>Web</b>: 1 fetcher</summary>

| Fetcher | KSIs |
|---|---|
| [`web_tls_scan`](../fetchers/web/tls_scan) | SVC-SIN |

</details>

<details><summary><b>Wiz</b>: 12 fetchers</summary>

| Fetcher | KSIs |
|---|---|
| [`wiz_attack_surface_findings`](../fetchers/wiz/attack_surface_findings) | CNA-MAT, SVC-EIS |
| [`wiz_cloud_configuration_posture`](../fetchers/wiz/cloud_configuration_posture) | CNA-EIS, MLA-EVC |
| [`wiz_code_findings`](../fetchers/wiz/code_findings) | CMT-VTD, PIY-RSD |
| [`wiz_container_vulnerabilities`](../fetchers/wiz/container_vulnerabilities) | SVC-EIS |
| [`wiz_file_integrity_monitoring`](../fetchers/wiz/file_integrity_monitoring) | MLA-OSM, SVC-VRI |
| [`wiz_host_configuration_posture`](../fetchers/wiz/host_configuration_posture) | MLA-EVC, SVC-ACM |
| [`wiz_infrastructure_vulnerabilities`](../fetchers/wiz/infrastructure_vulnerabilities) | SVC-EIS |
| [`wiz_inventory`](../fetchers/wiz/inventory) | PIY-GIV |
| [`wiz_posture_issues`](../fetchers/wiz/posture_issues) | CNA-EIS, SVC-EIS |
| [`wiz_scan_coverage`](../fetchers/wiz/scan_coverage) | CNA-EIS, PIY-GIV |
| [`wiz_tenant_security_settings`](../fetchers/wiz/tenant_security_settings) | CNA-RNT, IAM-SNU |
| [`wiz_threat_detections`](../fetchers/wiz/threat_detections) | IAM-SUS, INR-RPI, MLA-OSM |

</details>

<details><summary><b>Zendesk</b>: 1 fetcher</summary>

| Fetcher | KSIs |
|---|---|
| [`zendesk_help_center_category`](../fetchers/zendesk/help_center_category) | CMT-LMC |

</details>

### Unmapped

These fetchers have no mapping on purpose:

<details><summary><b>45 fetchers</b></summary>

[`aws_codecommit_repositories`](../fetchers/aws/codecommit_repositories), [`aws_discovery_beta`](../fetchers/aws/discovery_beta), [`aws_inspector_ecr_report`](../fetchers/aws/inspector_ecr_report), [`aws_inspector_findings_report`](../fetchers/aws/inspector_findings_report), [`aws_s3_export`](../fetchers/aws/s3_export), [`aws_s3_inventory`](../fetchers/aws/s3_inventory), [`aws_s3_nessus_report`](../fetchers/aws/s3_nessus_report), [`aws_s3_vulnerability_report`](../fetchers/aws/s3_vulnerability_report), [`azure_defender_sql_vulnerability_report`](../fetchers/azure/defender_sql_vulnerability_report), [`azure_defender_vulnerability_report`](../fetchers/azure/defender_vulnerability_report), [`crowdstrike_spotlight_vulnerability_report`](../fetchers/crowdstrike/spotlight_vulnerability_report), [`demo_hello`](../fetchers/demo/hello), [`demo_policy_check`](../comparators/demo/policy_check), [`github_code_scanning_report`](../fetchers/github/code_scanning_report), [`github_dependabot_report`](../fetchers/github/dependabot_report), [`github_secret_scanning_report`](../fetchers/github/secret_scanning_report), [`keycloak_service_accounts`](../fetchers/keycloak/service_accounts), [`keycloak_users_and_roles`](../fetchers/keycloak/users_and_roles), [`knowbe4_discovery_beta`](../fetchers/knowbe4/discovery_beta), [`kubernetes_workload_images`](../fetchers/kubernetes/workload_images), [`loki_log_ingestion`](../fetchers/loki/log_ingestion), [`openscap_benchmark_results`](../fetchers/openscap/benchmark_results), [`paramify_trust_center_deliverables`](../fetchers/paramify/trust_center_deliverables), [`qualys_stig_compliance_report`](../fetchers/qualys/stig_compliance_report), [`qualys_vmdr_vulnerability_findings`](../fetchers/qualys/vmdr_vulnerability_findings), [`qualys_was_findings`](../fetchers/qualys/was_findings), [`qualys_was_findings_csv`](../fetchers/qualys/was_findings_csv), [`sentinelone_sites`](../fetchers/sentinelone/sites), [`servicenow_cases`](../fetchers/servicenow/cases), [`servicenow_change_attachments`](../fetchers/servicenow/change_attachments), [`servicenow_changes`](../fetchers/servicenow/changes), [`servicenow_scripted_rest`](../fetchers/servicenow/scripted_rest), [`sophos_endpoint_check_in`](../fetchers/sophos/endpoint_check_in), [`splunk_search`](../fetchers/splunk/search), [`splunk_vulnerability_report`](../fetchers/splunk/vulnerability_report), [`tenable_vuln_export`](../fetchers/tenable/vuln_export), [`tenable_vuln_scan`](../fetchers/tenable/vuln_scan), [`tenable_vuln_scan_csv`](../fetchers/tenable/vuln_scan_csv), [`trivy_vulnerability_report`](../fetchers/trivy/vulnerability_report), [`web_page_text`](../fetchers/web/page_text), [`web_vulnerability_disclosure`](../fetchers/web/vulnerability_disclosure), [`wiz_issues_report`](../fetchers/wiz/issues_report), [`wiz_stig_compliance_report`](../fetchers/wiz/stig_compliance_report), [`wiz_vulnerability_findings`](../fetchers/wiz/vulnerability_findings), [`zendesk_help_center_section`](../fetchers/zendesk/help_center_section)

</details>

## What a mapping claims

A mapping says that the evidence speaks to the KSI. It does not say that the fetcher alone satisfies the KSI. Use it to start the conversation with your assessor. Where a mapping would need a generous reading of the statement, the KSI has no fetcher here on purpose.

## Update this page

A script makes this page, so do not edit it by hand. Change the `ksis` of a fetcher, then run:

```bash
python tools/gen_ksi_mapping.py
```

The KSI statements are word for word from [FedRAMP](https://github.com/FedRAMP/rules/blob/main/fedramp-consolidated-rules.json): FedRAMP Consolidated Rules for 2026, KSI release 2026.07.14.01.

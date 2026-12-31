# Documentation

New to the fetchers? Follow [Get started](getting_started.md). It goes from install to your first evidence in Paramify. You do not need to know Python.

| You want to | Go to |
|---|---|
| Collect evidence from your tools | [Set up and run](#set-up-and-run) |
| Get the evidence into Paramify, and test it there | [Send to Paramify](#send-to-paramify) |
| Run the fetchers on a schedule, and keep them up to date | [Automate](#automate) |
| Write or change a fetcher | [Contribute](#contribute) |
| Learn how the fetchers work, and why | [Design](#design) |

## Set up and run

For the person who collects the evidence.

- [Get started](getting_started.md): all the steps, from install to upload
- [Install](install_guide.md): the options, the requirements and troubleshooting
- [The terminal UI](tui_guide.md): each tab of `paramify tui` and its keys
- [The `paramify` CLI](cli_guide.md): the same work with commands

### Choose what to collect

- [Find the fetchers for a KSI](ksi_mapping_guide.md): start from a FedRAMP Key Security Indicator
- [Fetcher to KSI mapping](ksi_mapping.md): the full list, and the KSIs that no fetcher covers
- [Evidence samples](evidence_samples.md): see what a fetcher collects before you run it
- [Discovery fetchers](discovery.md): see what your credentials can read in a platform

### Set up a platform

Each page tells you what you get, what to ask your administrator for, and how to test it.

| Type | Platforms |
|---|---|
| Cloud | [AWS](../fetchers/aws/README.md) · [Azure](../fetchers/azure/README.md) · [Google Cloud](../fetchers/gcp/README.md) · [Oracle Cloud](../fetchers/oci/README.md) |
| Sign-in and access | [HashiCorp Vault](../fetchers/vault/README.md) · [Keycloak](../fetchers/keycloak/README.md) · [Okta](../fetchers/okta/README.md) |
| Security and scanning | [Checkov](../fetchers/checkov/README.md) · [CrowdStrike](../fetchers/crowdstrike/README.md) · [Harbor](../fetchers/harbor/README.md) · [OpenSCAP](../fetchers/openscap/README.md) · [Qualys](../fetchers/qualys/README.md) · [SentinelOne](../fetchers/sentinelone/README.md) · [SonarQube](../fetchers/sonarqube/README.md) · [Sophos](../fetchers/sophos/README.md) · [Tenable](../fetchers/tenable/README.md) · [Trivy](../fetchers/trivy/README.md) · [Wazuh](../fetchers/wazuh/README.md) · [Wiz](../fetchers/wiz/README.md) |
| Code and changes | [Argo CD](../fetchers/argocd/README.md) · [Azure DevOps](../fetchers/azure/AZURE_DEVOPS.md) · [GitHub](../fetchers/github/README.md) · [GitLab](../fetchers/gitlab/README.md) · [Jira](../fetchers/jira/README.md) |
| Kubernetes | [Any cluster](../fetchers/kubernetes/README.md) · [EKS clusters](../fetchers/k8s/README.md) · [Istio](../fetchers/istio/README.md) · [Velero](../fetchers/velero/README.md) |
| Logs and monitoring | [Alertmanager](../fetchers/alertmanager/README.md) · [Better Stack](../fetchers/betterstack/README.md) · [Datadog](../fetchers/datadog/README.md) · [Elastic](../fetchers/elastic/README.md) · [Loki](../fetchers/loki/README.md) · [Slack](../fetchers/slack/README.md) · [Splunk](../fetchers/splunk/README.md) |
| People and training | [Cornerstone](../fetchers/cornerstone/README.md) · [KnowBe4](../fetchers/knowbe4/README.md) · [Rippling](../fetchers/rippling/README.md) |
| Service desk | [ServiceNow](../fetchers/servicenow/README.md) · [Zendesk](../fetchers/zendesk/README.md) |
| Public data and websites | [FedRAMP Marketplace](../fetchers/fedramp_marketplace/README.md) · [NIST CMVP](../fetchers/nist_cmvp/README.md) · [Web](../fetchers/web/README.md) |
| Paramify | [Paramify](../fetchers/paramify/README.md) |

For Azure, you can also [read only one subscription](azure_read_scope.md).

### Settings and results

- [Build a run manifest](run_manifest_guide.md): the file that lists what to run
- [Give a fetcher its settings and secrets](config_injection_guide.md)
- [Read an evidence file](envelope_guide.md): what each part means, and how to see a failure

## Send to Paramify

For the person who works with the evidence in Paramify.

- [Upload evidence](uploader_guide.md): evidence sets, stacks, approval and troubleshooting
- [Send scan reports to an assessment](pipelines_guide.md): vulnerability and configuration scans become issues
  - [Wiz scan reports](wiz_pipeline_guide.md)
  - [Qualys assessment reports](../fetchers/qualys/REPORTS.md)
- [Send an inventory](inventory_fetchers_guide.md): assets become inventory items
- [Send data that Splunk holds](splunk_data_guide.md): assets, vulnerabilities or searches
- [Send exports that a tool writes to S3](s3_exports_guide.md): evidence, inventory and scan reports

**Test each upload.** A validator is a rule that Paramify runs on new evidence.

- [Write validators with an AI agent](suggest_validator_guide.md)
- [Write a validator by hand](validators_guide.md)

**Reference for the uploaders:** [API key and options](../uploaders/paramify_evidence/README.md) · [scan reports](../uploaders/paramify_issues/README.md) · [fetcher scripts](../uploaders/paramify_scripts/README.md) · [validators](../uploaders/paramify_validators/README.md)

## Automate

For the person who operates the servers.

- [Run on a schedule in a container](../deploy/README.md)
- [Update safely](versioning_guide.md): follow main, or stay on one release
- [Work in a private copy of this repo](private_mirror_guide.md): keep your own fetchers and still get ours

For scripts and AI agents, commands in the [CLI guide](cli_guide.md) can print JSON with `--json`.

## Contribute

For the person who writes code. Start with [CONTRIBUTING](../CONTRIBUTING.md), which has the setup and the checks.

**Learn the code**

- [Onboarding tutorial](onboarding/README.md): follow one fetcher, then write one
- [Fetcher walkthroughs](diagrams/README.md): the same ideas as animated diagrams

**Write a fetcher**

- [Write an evidence fetcher](authoring_fetcher_guide.md)
- [Bring an existing script into the repo](porting_guide.md)
- [Check a fetcher against the contract](fetcher_contract_guide.md)
- [Add a new platform](platform_onboarding_guide.md), and [write its page](platform_page_guide.md)

**Write a special type of fetcher**

- [Issue-report fetcher](issue_report_fetchers_guide.md): files from a scanner
- [Pipeline fetcher](pipeline_fetchers_guide.md): inventory and scan data
- [Splunk fetcher](splunk_fetchers_guide.md): evidence about Splunk itself
- [Comparator](comparators_guide.md): matches the records of two fetchers. See also the [reference](comparators.md).

**Maintain the repo**

- [Validators registry](../validators/README.md)
- [Cut a release](releasing_guide.md), and write its [highlights](../releases/README.md)

## Design

- [How it runs](architecture.md): the parts, the evidence file and the repo layout
- [Follow one run](architecture_guide.md): from the manifest to the upload
- [Pipeline fetchers design](pipeline_fetchers_design.md)
- [Comparators design](comparators_design.md)
- [Admitted Pod security evidence](admitted_pod_security_evidence.md): the report from a signed collector launcher
- [Specs and plans](superpowers/): internal documents from when a feature was built. They can be out of date.

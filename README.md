
# Paramify Fetchers

[![CI](https://img.shields.io/github/actions/workflow/status/paramify/paramify-fetchers/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/paramify/paramify-fetchers/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/paramify/paramify-fetchers?include_prereleases&style=flat-square&label=release&color=2270ff)](https://github.com/paramify/paramify-fetchers/releases)
[![Python](https://img.shields.io/python/required-version-toml?tomlFilePath=https%3A%2F%2Fraw.githubusercontent.com%2Fparamify%2Fparamify-fetchers%2Fmain%2Fpyproject.toml&style=flat-square&color=2270ff)](pyproject.toml)
[![License](https://img.shields.io/badge/license-GPL--3.0-2270ff?style=flat-square)](LICENSE)

Paramify Fetchers is an open-source tool that automates compliance evidence collection for FedRAMP 20x and NIST 800-53. The fetchers read the configuration and activity of the tools that you already run, such as AWS, Azure, GCP, Okta and Wiz. They turn that data into evidence for [FedRAMP 20x Key Security Indicators](docs/ksi_mapping.md) and NIST 800-53 controls. You can then upload the evidence to Paramify.

Each fetcher is a small script that reads data with read-only access and writes JSON to disk. A separate uploader sends the evidence to Paramify. No data leaves your environment until you upload it. This repo contains the fetchers, the runner that executes them, and the uploader.

<a href="https://deepwiki.com/paramify/paramify-fetchers"><img src="docs/img/readme/ask-deepwiki.svg" alt="Ask DeepWiki about this repo" height="48"></a>

If you have a question about this repo, ask DeepWiki. It answers in plain English and links to the code that it read.

<div align="center">

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/img/readme/how-it-works-dark.svg"><img src="docs/img/readme/how-it-works.svg" alt="How it runs: a container in your environment runs on a schedule. Inside it, the fetchers read your tools read-only and write JSON evidence files to disk, then the uploader sends those files to Paramify. Fetchers never contact Paramify. Only the uploader sends data out." width="880"></picture>

</div>

---

## Get started

**New here? Follow [Get started](docs/getting_started.md).** It takes you from install to your first evidence in Paramify, one step at a time. You do not need to know Python.

To try it now, run the demo. It makes sample evidence and needs no credentials:

```bash
curl -fsSL https://raw.githubusercontent.com/paramify/paramify-fetchers/main/install.sh | bash
cd ~/paramify-fetchers
paramify run examples/demo.yaml                    # if paramify is not found, open a new terminal first
paramify evidence evidence/run-*/demo_hello.json   # read what it wrote
```

![The zero-credential demo: one run, then the evidence file it wrote](docs/demo/try-it.gif)

### Install

The first command above is the full install. You need git and Python 3.11 or later. The [install guide](docs/install_guide.md) has the script's options, the manual install, the requirements of each platform, and troubleshooting.

To update later, run `paramify update`. See the [versioning guide](docs/versioning_guide.md).

---

## Supported services

<div align="center">

<table>
  <tr>
    <td align="center" width="128"><a href="fetchers/aws/"><picture><source media="(prefers-color-scheme: dark)" srcset="fetchers/logos/aws-dark.svg"><img src="fetchers/logos/aws.svg" alt="AWS" width="48" height="48"></picture></a><br><sub>AWS</sub></td>
    <td align="center" width="128"><a href="fetchers/azure/"><img src="fetchers/logos/azure.svg" alt="Azure" width="48" height="48"></a><br><sub>Azure</sub></td>
    <td align="center" width="128"><a href="fetchers/gcp/"><img src="fetchers/logos/gcp.svg" alt="Google Cloud" width="48" height="48"></a><br><sub>Google Cloud</sub></td>
    <td align="center" width="128"><a href="fetchers/wiz/"><img src="fetchers/logos/wiz.jpeg" alt="Wiz" width="48" height="48"></a><br><sub>Wiz</sub></td>
    <td align="center" width="128"><a href="fetchers/datadog/"><img src="fetchers/logos/datadog.svg" alt="Datadog" width="48" height="48"></a><br><sub>Datadog</sub></td>
    <td align="center" width="128"><a href="fetchers/okta/"><picture><source media="(prefers-color-scheme: dark)" srcset="fetchers/logos/okta-dark.svg"><img src="fetchers/logos/okta.svg" alt="Okta" width="48" height="48"></picture></a><br><sub>Okta</sub></td>
  </tr>
  <tr>
    <td align="center" width="128"><a href="fetchers/crowdstrike/"><img src="fetchers/logos/crowdstrike.svg" alt="CrowdStrike" width="48" height="48"></a><br><sub>CrowdStrike</sub></td>
    <td align="center" width="128"><a href="fetchers/splunk/"><img src="fetchers/logos/splunk.svg" alt="Splunk" width="48" height="48"></a><br><sub>Splunk</sub></td>
    <td align="center" width="128"><a href="fetchers/sentinelone/"><img src="fetchers/logos/sentinelone.svg" alt="SentinelOne" width="48" height="48"></a><br><sub>SentinelOne</sub></td>
    <td align="center" width="128"><a href="fetchers/knowbe4/"><img src="fetchers/logos/knowbe4.svg" alt="KnowBe4" width="48" height="48"></a><br><sub>KnowBe4</sub></td>
    <td align="center" width="128"><a href="fetchers/gitlab/"><img src="fetchers/logos/gitlab.svg" alt="GitLab" width="48" height="48"></a><br><sub>GitLab</sub></td>
    <td align="center" width="128"><a href="fetchers/k8s/"><img src="fetchers/logos/kubernetes.svg" alt="Kubernetes (EKS)" width="48" height="48"></a><br><sub>Kubernetes (EKS)</sub></td>
  </tr>
  <tr>
    <td align="center" width="128"><a href="fetchers/rippling/"><picture><source media="(prefers-color-scheme: dark)" srcset="fetchers/logos/rippling-dark.svg"><img src="fetchers/logos/rippling.svg" alt="Rippling" width="48" height="48"></picture></a><br><sub>Rippling</sub></td>
    <td align="center" width="128"><a href="fetchers/paramify/"><img src="fetchers/logos/paramify.svg" alt="Paramify" width="48" height="48"></a><br><sub>Paramify</sub></td>
    <td align="center" width="128"><a href="fetchers/checkov/"><img src="fetchers/logos/checkov.png" alt="Checkov" width="48" height="48"></a><br><sub>Checkov</sub></td>
    <td align="center" width="128"><a href="fetchers/servicenow/"><img src="fetchers/logos/servicenow.png" alt="ServiceNow" width="48" height="48"></a><br><sub>ServiceNow</sub></td>
    <td align="center" width="128"><a href="fetchers/betterstack/"><picture><source media="(prefers-color-scheme: dark)" srcset="fetchers/logos/betterstack-dark.svg"><img src="fetchers/logos/betterstack.svg" alt="Better Stack" width="48" height="48"></picture></a><br><sub>Better Stack</sub></td>
    <td align="center" width="128"><a href="fetchers/jira/"><img src="fetchers/logos/jira.svg" alt="Jira" width="48" height="48"></a><br><sub>Jira</sub></td>
  </tr>
  <tr>
    <td align="center" width="128"><a href="fetchers/web/"><picture><source media="(prefers-color-scheme: dark)" srcset="fetchers/logos/web-dark.svg"><img src="fetchers/logos/web.svg" alt="Web" width="48" height="48"></picture></a><br><sub>Web</sub></td>
    <td align="center" width="128"><a href="fetchers/zendesk/"><picture><source media="(prefers-color-scheme: dark)" srcset="fetchers/logos/zendesk-dark.svg"><img src="fetchers/logos/zendesk.svg" alt="Zendesk" width="48" height="48"></picture></a><br><sub>Zendesk</sub></td>
    <td align="center" width="128"><a href="fetchers/oci/"><img src="fetchers/logos/oracle.svg" alt="Oracle Cloud" width="48" height="48"></a><br><sub>Oracle Cloud</sub></td>
    <td align="center" width="128"><a href="fetchers/github/"><picture><source media="(prefers-color-scheme: dark)" srcset="fetchers/logos/github-dark.svg"><img src="fetchers/logos/github.svg" alt="GitHub" width="48" height="48"></picture></a><br><sub>GitHub</sub></td>
    <td align="center" width="128"><a href="fetchers/fedramp_marketplace/"><img src="fetchers/logos/fedramp.png" alt="FedRAMP Marketplace" width="48" height="48"></a><br><sub>FedRAMP Marketplace</sub></td>
    <td align="center" width="128"><a href="fetchers/qualys/"><img src="fetchers/logos/qualys.svg" alt="Qualys" width="48" height="48"></a><br><sub>Qualys</sub></td>
  </tr>
  <tr>
    <td align="center" width="128"><a href="fetchers/sophos/"><img src="fetchers/logos/sophos.png" alt="Sophos" width="48" height="48"></a><br><sub>Sophos</sub></td>
    <td align="center" width="128"><a href="fetchers/cornerstone/"><img src="fetchers/logos/cornerstone.png" alt="Cornerstone" width="48" height="48"></a><br><sub>Cornerstone</sub></td>
    <td align="center" width="128"><a href="fetchers/nist_cmvp/"><picture><source media="(prefers-color-scheme: dark)" srcset="fetchers/logos/nist_cmvp-dark.svg"><img src="fetchers/logos/nist_cmvp.svg" alt="NIST CMVP" width="48" height="48"></picture></a><br><sub>NIST CMVP</sub></td>
    <td align="center" width="128"><a href="fetchers/tenable/"><picture><source media="(prefers-color-scheme: dark)" srcset="fetchers/logos/tenable-dark.svg"><img src="fetchers/logos/tenable.svg" alt="Tenable" width="48" height="48"></picture></a><br><sub>Tenable</sub></td>
    <td align="center" width="128"><a href="fetchers/alertmanager/"><img src="fetchers/logos/alertmanager.svg" alt="Alertmanager" width="48" height="48"></a><br><sub>Alertmanager</sub></td>
    <td align="center" width="128"><a href="fetchers/istio/"><img src="fetchers/logos/istio.svg" alt="Istio" width="48" height="48"></a><br><sub>Istio</sub></td>
  </tr>
  <tr>
    <td align="center" width="128"><a href="fetchers/keycloak/"><img src="fetchers/logos/keycloak.svg" alt="Keycloak" width="48" height="48"></a><br><sub>Keycloak</sub></td>
    <td align="center" width="128"><a href="fetchers/loki/"><img src="fetchers/logos/loki.svg" alt="Loki" width="48" height="48"></a><br><sub>Loki</sub></td>
    <td align="center" width="128"><a href="fetchers/openscap/"><picture><source media="(prefers-color-scheme: dark)" srcset="fetchers/logos/openscap-dark.svg"><img src="fetchers/logos/openscap.svg" alt="OpenSCAP" width="48" height="48"></picture></a><br><sub>OpenSCAP</sub></td>
    <td align="center" width="128"><a href="fetchers/kubernetes/"><img src="fetchers/logos/kubernetes.svg" alt="Kubernetes" width="48" height="48"></a><br><sub>Kubernetes</sub></td>
    <td align="center" width="128"><a href="fetchers/argocd/"><img src="fetchers/logos/argocd.svg" alt="Argo CD" width="48" height="48"></a><br><sub>Argo CD</sub></td>
    <td align="center" width="128"><a href="fetchers/elastic/"><img src="fetchers/logos/elastic.svg" alt="Elastic" width="48" height="48"></a><br><sub>Elastic</sub></td>
  </tr>
  <tr>
    <td align="center" width="128"><a href="fetchers/sonarqube/"><img src="fetchers/logos/sonarqube.svg" alt="SonarQube" width="48" height="48"></a><br><sub>SonarQube</sub></td>
    <td align="center" width="128"><a href="fetchers/trivy/"><picture><source media="(prefers-color-scheme: dark)" srcset="fetchers/logos/trivy-dark.svg"><img src="fetchers/logos/trivy.svg" alt="Trivy" width="48" height="48"></picture></a><br><sub>Trivy</sub></td>
    <td align="center" width="128"><a href="fetchers/vault/"><img src="fetchers/logos/vault.svg" alt="HashiCorp Vault" width="48" height="48"></a><br><sub>HashiCorp Vault</sub></td>
    <td align="center" width="128"><a href="fetchers/slack/"><img src="fetchers/logos/slack.svg" alt="Slack" width="48" height="48"></a><br><sub>Slack</sub></td>
    <td align="center" width="128"><a href="fetchers/wazuh/"><picture><source media="(prefers-color-scheme: dark)" srcset="fetchers/logos/wazuh-dark.svg"><img src="fetchers/logos/wazuh.svg" alt="Wazuh" width="48" height="48"></picture></a><br><sub>Wazuh</sub></td>
    <td align="center" width="128"><a href="fetchers/velero/"><img src="fetchers/logos/velero.svg" alt="Velero" width="48" height="48"></a><br><sub>Velero</sub></td>
  </tr>
  <tr>
    <td align="center" width="128"><a href="fetchers/harbor/"><img src="fetchers/logos/harbor.svg" alt="Harbor" width="48" height="48"></a><br><sub>Harbor</sub></td>
  </tr>
</table>

</div>

<div align="center">

<picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/paramify/paramify-fetchers/charts/coverage-over-time-dark.svg"><img src="https://raw.githubusercontent.com/paramify/paramify-fetchers/charts/coverage-over-time.svg" alt="Coverage over time: fetcher and service counts, generated from this repo's git history" width="880"></picture>

<picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/paramify/paramify-fetchers/charts/validators-over-time-dark.svg"><img src="https://raw.githubusercontent.com/paramify/paramify-fetchers/charts/validators-over-time.svg" alt="Validator coverage over time: the validator count, generated from this repo's git history" width="880"></picture>

</div>

### Coming soon

More integrations are in progress. To ask for a new platform or fetcher, post in [Fetcher requests](https://github.com/paramify/paramify-fetchers/discussions/categories/fetcher-requests) in Discussions. Upvote the requests that you want built next.

---

## Use it

You can use the fetchers in three ways. All three go through one facade (`framework.api`), so they behave the same.

### The TUI

`paramify tui` browses the catalog, builds and validates a manifest, runs it, and shows the evidence. You do all of this from the keyboard. The [TUI guide](docs/tui_guide.md) explains each tab and its keys.

![The paramify TUI: search the catalog, read a fetcher's contract, run a manifest, and open the evidence](docs/demo/tui.gif)

### Drive it with an AI agent

Every command takes `--json`, and each `paramify manifest` edit returns a stable `{ok, path, errors}` object. As a result, an agent can build a runnable manifest and does not have to read the screen output. The repo also ships Claude Code skills in [`.claude/skills/`](.claude/skills/). They scaffold a fetcher, onboard a new platform, wire a fetcher into a manifest, and propose validators.

### Using the CLI

The CLI does the same operations by hand:

```bash
paramify catalog                 # browse the fetchers
paramify describe <fetcher>      # see what one fetcher needs
paramify manifest init           # start a manifest, then add fetchers and secrets
paramify run manifest.yaml       # collect evidence
paramify upload                  # send the latest run to Paramify
```

[`docs/cli_guide.md`](docs/cli_guide.md) is the full CLI reference and has a complete walk-through. [`examples/`](examples/) has sample manifests, and [`deploy/README.md`](deploy/README.md) shows how to run on a schedule in a container.

---

## Contributing

To ask for a new platform or fetcher, post in [Fetcher requests](https://github.com/paramify/paramify-fetchers/discussions/categories/fetcher-requests). To add a fetcher yourself, start with [`CONTRIBUTING.md`](CONTRIBUTING.md). It gives the dev setup, the checks that CI runs, the ground rules, and the guides for each kind of fetcher.

---

## Where to read next

- **Start from zero:** [`docs/getting_started.md`](docs/getting_started.md) goes
  from install to evidence in Paramify.
- **Set up a platform:** each platform has a page with the access that it needs.
  Select a logo under [Supported services](#supported-services), or use the
  [list by type](docs/README.md#set-up-a-platform).
- **Run fetchers:** [`docs/cli_guide.md`](docs/cli_guide.md) is the full CLI
  reference. [`docs/run_manifest_guide.md`](docs/run_manifest_guide.md) builds a
  manifest step by step.
- **Send results to Paramify:** use [`docs/uploader_guide.md`](docs/uploader_guide.md)
  for evidence and [`docs/pipelines_guide.md`](docs/pipelines_guide.md) for scan
  reports.
- **Write a fetcher:** read [`docs/authoring_fetcher_guide.md`](docs/authoring_fetcher_guide.md).
- **Match records across fetchers:** [`docs/comparators_guide.md`](docs/comparators_guide.md) writes a comparator.
- **How it works:** [`docs/architecture.md`](docs/architecture.md) explains the four parts, the evidence envelope and the repo layout.
- **FedRAMP KSI coverage:** read [`docs/ksi_mapping.md`](docs/ksi_mapping.md).

The [documentation index](docs/README.md) lists every guide, sorted by what you
want to do.

## License

This project uses the GNU General Public License v3.0. See [`LICENSE`](LICENSE).

The container image also contains software from other people. For its licenses, and to
ask for its source code, see [Third-party notices](THIRD_PARTY_NOTICES.md).

## Third-party services

The fetchers connect to services that other companies operate, such as the ones
under [Supported services](#supported-services). The [license](LICENSE) of this
project covers only the code in this repository. It does not give you the right
to use those services.

Your use of each service, and of its API, is subject to your agreement with its
provider. This applies if you use the TUI, the CLI or an automated run. You are
responsible for these items:

- Read and obey the terms of service, the API terms and the usage limits of each
  service that you connect to.
- Make sure that you have permission to access the accounts and systems, and to
  collect the data and send it to Paramify.
- Keep your credentials safe.

**If you run the fetchers for others:** some services limit commercial use, or
use on behalf of another organization. Before you run the fetchers for a client
or as part of a paid service, make sure that the terms of each service permit it.

Some fetchers have more conditions. Read the page of each platform before you
use it.

This project is not affiliated with, endorsed by or supported by these services,
unless we say so. Product names, logos and trademarks belong to their owners.

This notice is for information. It does not change the license of this project,
which includes a disclaimer of warranty and a limitation of liability.

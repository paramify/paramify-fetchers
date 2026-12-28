
# Paramify Fetchers

[![CI](https://img.shields.io/github/actions/workflow/status/paramify/paramify-fetchers/ci.yml?branch=main&style=flat-square&label=CI)](https://github.com/paramify/paramify-fetchers/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/paramify/paramify-fetchers?include_prereleases&style=flat-square&label=release&color=2270ff)](https://github.com/paramify/paramify-fetchers/releases)
[![Python](https://img.shields.io/python/required-version-toml?tomlFilePath=https%3A%2F%2Fraw.githubusercontent.com%2Fparamify%2Fparamify-fetchers%2Fmain%2Fpyproject.toml&style=flat-square&color=2270ff)](pyproject.toml)
[![License](https://img.shields.io/badge/license-GPL--3.0-2270ff?style=flat-square)](LICENSE)

Paramify Fetchers collect evidence for your compliance program. They read the configuration and activity of the tools that you already run, such as AWS, Azure, GCP, Okta and Wiz. They turn that data into evidence for [FedRAMP 20x Key Security Indicators](docs/ksi_mapping.md) and NIST 800-53 controls. You can then upload the evidence to Paramify.

Each fetcher is a small script that reads data with read-only access and writes JSON to disk. A separate uploader sends the evidence to Paramify. No data leaves your environment until you upload it. This repo contains the fetchers, the runner that executes them, and the uploader.

<a href="https://deepwiki.com/paramify/paramify-fetchers"><img src="docs/img/readme/ask-deepwiki.svg" alt="Ask DeepWiki about this repo" height="48"></a>

If you have a question about this repo, ask DeepWiki. It answers in plain English and links to the code that it read.

<div align="center">

<picture><source media="(prefers-color-scheme: dark)" srcset="docs/img/readme/how-it-works-dark.svg"><img src="docs/img/readme/how-it-works.svg" alt="How it runs: a container in your environment runs on a schedule. Inside it, the fetchers read your tools read-only and write JSON evidence files to disk, then the uploader sends those files to Paramify. Fetchers never contact Paramify. Only the uploader sends data out." width="880"></picture>

</div>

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

## Try it in a minute

You do not need credentials. The bundled `demo_hello` fetcher writes synthetic evidence, so you can watch a full run before you connect a real service.

```bash
curl -fsSL https://raw.githubusercontent.com/paramify/paramify-fetchers/main/install.sh | bash
cd ~/paramify-fetchers
paramify run examples/demo.yaml                    # synthetic evidence, no credentials
paramify evidence evidence/run-*/demo_hello.json   # read what it wrote
```

![The zero-credential demo: one run, then the evidence file it wrote](docs/demo/try-it.gif)

---

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/paramify/paramify-fetchers/main/install.sh | bash
```

You need git and Python 3.11 or later. If you have [uv](https://docs.astral.sh/uv/) but no Python, the [install script](install.sh) uses uv to get one. The script:

1. Clones the newest weekly release of the repo to `~/paramify-fetchers`. If the repo has no release yet, it clones `main`.
2. Installs the CLI and the TUI into a virtualenv at `.venv` inside the clone, with uv if you have it.
3. Links `paramify` into `~/.local/bin`, and asks before adding that folder to your shell profile.
4. Offers to open the TUI.

To follow `main` instead, run `paramify update --to main` in the clone. Or install with `PARAMIFY_REF=main`.

Running it again reinstalls into the same clone without changing its code. Without a terminal (CI or another script), it asks nothing and only prints what to do.

> [!TIP]
> Run `paramify` commands from inside the clone: `cd ~/paramify-fetchers` first.

<details>
<summary><b>Options:</b> another directory, a release tag, or the Azure, GCP and OCI SDKs</summary>

<br>

Set these environment variables for `bash`:

| Variable | Default | Sets |
|---|---|---|
| `PARAMIFY_DIR` | `~/paramify-fetchers` | Where to clone |
| `PARAMIFY_REF` | the newest release | The branch or release tag to clone. Use `main` to follow `main`. |
| `PARAMIFY_EXTRAS` | `all` | The pip extras, such as `all,azure`. Leave it empty for the headless CLI only. |
| `PARAMIFY_REPO_URL` | this repo | The repo to clone, such as your fork |

For example, this clones a release tag to another directory and adds the Azure SDKs:

```bash
curl -fsSL https://raw.githubusercontent.com/paramify/paramify-fetchers/main/install.sh \
  | PARAMIFY_DIR=~/src/paramify-fetchers PARAMIFY_REF=v0.6.0-beta PARAMIFY_EXTRAS=all,azure bash
```

</details>

<details>
<summary><b>Install without the script</b></summary>

<br>

You need **Python 3.11 or later**. Most install problems come from building the virtualenv with an older Python. On macOS, `python3` is often the system's 3.9, even when a newer Python is installed as `python3.12`.

**With [uv](https://docs.astral.sh/uv/) (recommended).** uv downloads Python 3.12 if your machine doesn't have it, so the Python you already have doesn't matter:

```bash
git clone https://github.com/paramify/paramify-fetchers.git
cd paramify-fetchers
uv venv --seed --python 3.12     # .venv on Python 3.12, downloaded if needed
uv pip install -e '.[all]'       # '[all]' bundles the TUI; use -e . for the headless CLI only
source .venv/bin/activate
```

**With pip.** Check your Python first with `python3 --version`. If it's older than 3.11, install a newer one (`brew install python@3.12` on macOS, or `sudo apt install python3.12 python3.12-venv` on Debian or Ubuntu). Then use that versioned command, such as `python3.12`, instead of `python3`:

```bash
git clone https://github.com/paramify/paramify-fetchers.git
cd paramify-fetchers
python3 -m venv .venv            # or python3.12 -m venv .venv
source .venv/bin/activate
python --version                 # must say 3.11 or later
pip install -e '.[all]'          # '[all]' bundles the TUI; use -e . for the headless CLI only
```

</details>

<details>
<summary><b>Troubleshooting</b></summary>

<br>

- **`File "setup.py" or "setup.cfg" not found. Directory cannot be installed in editable mode`**, or **`requires a different Python: 3.9.6 not in '>=3.11'`**
  The `.venv` was built with an older Python. The first message comes from the old pip that Python 3.9 ships with. Remove the virtualenv with `rm -rf .venv`, then create it again with a newer Python. The install script does this for you.
- **`ensurepip is not available`** or **`No module named venv`**
  On Debian or Ubuntu, install the venv package for your Python, such as `sudo apt install python3.12-venv`.
- **`command not found: paramify`**
  `~/.local/bin` isn't on your `PATH` (open a new terminal if the script just added it), or, after a manual install, the virtualenv isn't active. Run `source .venv/bin/activate` in the clone, or run `.venv/bin/paramify` directly.

</details>

### Platform requirements

Each platform has its own requirements:

- Most fetchers call a CLI, such as `aws`, `jq`, `curl` or `kubectl`. Install only the CLIs for the platforms that you use.
- The checkov fetchers call the `checkov` CLI. Install it in its own environment with `pipx install checkov`, not with pip in this one: it pins exact versions of libraries other fetchers use. See [`fetchers/checkov/README.md`](fetchers/checkov/README.md).
- Azure, GCP and Oracle Cloud use the official SDKs, not a CLI. Add them with the install script's `PARAMIFY_EXTRAS` variable (`PARAMIFY_EXTRAS=all,azure`, `all,gcp` or `all,oci`), or with `.venv/bin/pip install -e '.[azure]'` (or `[gcp]`, `[oci]`) inside the clone. These extras are only needed for those platforms, so `[all]` does not include them. Azure signs in with `DefaultAzureCredential` and GCP with Application Default Credentials, so neither one needs a key file. For a collector limited to one explicit Azure subscription, see the [Azure read scope guide](docs/azure_read_scope.md). OCI uses an API signing key that the runner injects as a secret, or an instance or resource principal where it is deployed; see [`fetchers/oci/README.md`](fetchers/oci/README.md).
- Most platforms have a credential setup guide at `fetchers/<category>/README.md`. Select a logo under [Supported services](#supported-services) to open its folder.

To update later, run `paramify update`. It brings your clone up to date with `main`, or with the newest release if you pinned one, after checking your manifests against the new code and telling you which of your fetchers change. See the [versioning guide](docs/versioning_guide.md).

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

- **Set up a platform:** most platforms have a guide for their credentials and
  permissions. Select a logo under [Supported services](#supported-services) to
  open its folder.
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

The [documentation index](docs/README.md) lists every other guide and
reference page.

## License

This project uses the GNU General Public License v3.0. See [`LICENSE`](LICENSE).

## Third-party terms of service

The fetchers connect to services that other companies operate, such as the ones
under [Supported services](#supported-services). Your use of each service, and of
its API, is subject to the terms of that service. This applies if you use the
TUI, the CLI or an automated run.

You are responsible for these items:

- Read and obey the terms of service, the API terms and the usage limits of each
  service that you connect to.
- Make sure that you have permission to access the accounts and to collect the
  data.

Paramify does not check this for you. This notice does not change the
[license](LICENSE) of this project.

# Collect compliance evidence from GitHub

These fetchers read your GitHub organization: branch protection, reviews, access, security alerts, GitHub Actions and deployments. They only read.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to GitHub.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the token](#test-the-token) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the token](#change-the-token)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Which rules protect each default branch? | `github_branch_protection` | `EVD-GITHUB-BRANCH-PROTECTION` | CMT-VTD, CMT-LMC, SVC-VRI |
| Were merged changes reviewed, and did their checks pass? | `github_pull_request_checks` | `EVD-GITHUB-PR-CHECKS` | CMT-LMC, CMT-VTD |
| Who are the owners, members and outside collaborators? | `github_access_review` | `EVD-GITHUB-ACCESS-REVIEW` | IAM-ELP, IAM-AAM |
| Is two-factor sign-in required for the organization? | `github_org_security_settings` | `EVD-GITHUB-ORG-SECURITY` | IAM-APM, IAM-ELP, CNA-EIS |
| Which keys, apps, secrets and webhooks exist? | `github_non_user_credentials` | `EVD-GITHUB-NON-USER-CREDENTIALS` | IAM-SNU, SVC-ASM |
| Which dependencies have known vulnerabilities, and how fast are they fixed? | `github_dependabot_alerts` | `EVD-GITHUB-DEPENDABOT-ALERTS` | SCR-MON, SVC-EIS |
| Is each repository scanned for code flaws? | `github_code_scanning_alerts` | `EVD-GITHUB-CODE-SCANNING` | SVC-EIS, MLA-EVC |
| Is each repository scanned for leaked secrets? | `github_secret_scanning` | `EVD-GITHUB-SECRET-SCANNING` | SVC-ASM |
| Is GitHub Actions locked down? | `github_actions_security` | `EVD-GITHUB-ACTIONS-SECURITY` | SCR-MIT, CMT-VTD, IAM-SNU, CNA-MAT |
| Which workflows ran, and with what result? | `github_workflow_runs` | `EVD-GITHUB-WORKFLOW-RUNS` | CMT-VTD, CMT-RMV |
| Who approved each production deployment? | `github_deployment_controls` | `EVD-GITHUB-DEPLOYMENT-CONTROLS` | CMT-RMV, CMT-VTD, CMT-LMC |
| Can someone verify where a release came from? | `github_release_integrity` | `EVD-GITHUB-RELEASE-INTEGRITY` | SVC-VRI, SCR-MIT |
| Do workflows sign container images? | `github_image_signing` | `EVD-GITHUB-IMAGE-SIGNING` | SVC-VRI |
| Can outsiders report a vulnerability in private? | `github_vulnerability_disclosure` | `EVD-GITHUB-VULNERABILITY-DISCLOSURE` | PIY-RVD |
| Which pull requests are FedRAMP significant changes? | `github_significant_change_notifications` | `EVD-GITHUB-SCN` | CMT-LMC |
| Who changed access and protection settings? | `github_audit_log` | `EVD-GITHUB-AUDIT-LOG` | MLA-LET, MLA-OSM, IAM-SUS |

`github_audit_log` works only with GitHub Enterprise Cloud.

Four more fetchers make files for other parts of Paramify, not evidence. `github_repository_inventory` lists every repository for your inventory. `github_dependabot_report`, `github_code_scanning_report` and `github_secret_scanning_report` list the open alerts for a vulnerability assessment. Before you use a report, read [Alert reports](DETAILS.md#alert-reports).

For every fetcher and setting, see the [full list](REFERENCE.md).

## Before you start

- **An owner of the GitHub organization** to create the token. The next section is written for that person.
- **The name of the organization**, as in `github.com/your-org`.
- **Network access** from the computer that runs the fetchers to `api.github.com` on port 443. `github_dependabot_alerts` also downloads a list from `cisa.gov`.

## Create access

> **For the GitHub organization owner.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need a fine-grained token that can only read. The fetchers do not change anything in GitHub. They never record the value of a secret.

An owner must create the token, because GitHub shows some settings only to an owner. For example, it shows who has no two-factor sign-in. Do not use a classic token: its `repo` scope can also write.

### 1. Create the token

1. In your personal **Settings → Developer settings → Personal access tokens → Fine-grained tokens**, select **Generate new token**.
2. Name it `paramify-evidence` and choose an expiration date. By default, an organization permits at most 366 days.
3. In **Resource owner**, select the organization, not your own account. If it is not in the list, the organization blocks fine-grained tokens.
4. In **Repository access**, select **All repositories**.
5. Add the permissions from the next step. Then select **Generate token** and copy it. You see it only once.

GitHub docs: [Create a fine-grained token](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens#creating-a-fine-grained-personal-access-token)

### 2. Select the permissions

Set each one to **Read-only**. This list covers all the fetchers. If you use only some, give only the rows that name them. Each name has `github_` before it.

**Repository permissions**

| Permission | Necessary for |
|---|---|
| Metadata | All the fetchers. GitHub adds it automatically. |
| Administration | `access_review`, `actions_security`, `branch_protection`, `code_scanning_alerts`, `dependabot_alerts`, `non_user_credentials`, `pull_request_checks`, `release_integrity`, `secret_scanning` |
| Contents | `actions_security`, `branch_protection`, `dependabot_alerts`, `deployment_controls`, `image_signing`, `pull_request_checks`, `release_integrity` |
| Actions | `actions_security`, `deployment_controls`, `image_signing`, `workflow_runs` |
| Pull requests | `pull_request_checks`, `significant_change_notifications` |
| Commit statuses | `pull_request_checks` |
| Deployments | `deployment_controls` |
| Attestations | `release_integrity` |
| Dependabot alerts | `dependabot_alerts`, `dependabot_report` |
| Code scanning alerts | `code_scanning_alerts`, `code_scanning_report` |
| Secret scanning alerts | `secret_scanning`, `secret_scanning_report` |
| Repository security advisories | `vulnerability_disclosure` |
| Webhooks | `non_user_credentials` |
| Secrets | Optional, for `non_user_credentials`. It gives the names and ages of secrets, never the values. |
| Issues | Optional, for `pull_request_checks` with **include_linked_issues** or **include_change_records** |

**Organization permissions**

| Permission | Necessary for |
|---|---|
| Members | `access_review`, `org_security_settings` |
| Administration | `actions_security`, `audit_log`, `non_user_credentials`, `org_security_settings`, `release_integrity` |
| Custom organization roles | `access_review` |
| Self-hosted runners | `actions_security` |
| Webhooks | `non_user_credentials` |
| Custom properties | `repository_inventory` |
| Secrets | Optional, for `non_user_credentials` |

> **Caution:** Without **Repository security advisories**, GitHub gives no error. The run passes, but the evidence shows only published advisories.

A GitHub App with the same read-only permissions also works. See [GitHub Apps](DETAILS.md#github-apps).

### 3. Send back two things

- **The token** and its expiration date. Share the token through your password manager, not by email or chat.
- **The name of the organization.**

If the organization requires approval for the token, an owner approves it in the organization's **Settings → Personal access tokens → Pending requests**.

## Test the token

Save the token in your terminal. Run this line by itself, paste the token and press `enter`. The token does not show on the screen.

```bash
read -rs GITHUB_TOKEN
```

Then ask for one private repository. Use your own organization.

```bash
curl -sS -H "Authorization: Bearer $GITHUB_TOKEN" \
  "https://api.github.com/orgs/your-org/repos?type=private&per_page=1" | head -5
```

| Result | Cause and fix |
|---|---|
| The start of a repository, with its name | The token works. |
| An empty list, `[` and `]` | The token can see no private repository. The resource owner is wrong, **All repositories** is not selected, or an owner did not approve the token. This is also the result if the organization has no private repositories. |
| `Bad credentials` | The token is wrong or expired. |
| `Not Found` | The name of the organization is wrong. |

In a run, a missing permission shows as `Resource not accessible by personal access token`, and the message names it, for example `(needs: administration=read)`. Add that permission to the token.

## Add it and run it

Save the token as `GITHUB_TOKEN` in `.env`. See [Enter the credentials](../../docs/getting_started.md#5-enter-the-credentials).

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `github`, press `enter`, and select a fetcher. Press `a` to add it.
3. Press `tab` until the manifest list is active, and select the fetcher.
4. Press `t` for its targets, then `a` to add one. In **org**, enter the name of the organization. Leave **token** as `GITHUB_TOKEN`: it is the name of the variable, not the token itself. Select **Save**.
5. Add one target for each organization. Then press `esc`.
6. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest new github     # skip this if you have the manifest
paramify manifest add github_branch_protection -f github
paramify manifest add-target github_branch_protection org=your-org --secret token=GITHUB_TOKEN -f github
paramify run manifests/github.yaml
```

To add most of the fetchers at one time, copy [this example](../../examples/github_run.yaml) to the `manifests` folder. Change `your-org`, and remove the fetchers that you do not need.

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

- **repositories** and **exclude_repositories** (target): read only some repositories, or leave some out. Use one of them, not both. Separate the names with commas.
- **include_archived** (target): archived repositories are left out by default.
- **api_url** (target): change this only if you do not use github.com. For GitHub Enterprise Server, use `https://your-server/api/v3`. The fetchers were not tested with Enterprise Server.
- **production_environments** (`github_deployment_controls`): the names of your production environments. The default finds names that start with `prod` or `prd`, and `live`. If yours are different, the evidence has no production deployments.
- **days_back**: how far back a fetcher looks. The default is different for each fetcher.
- **cert_package_uri** (`github_significant_change_notifications`): the address of your Certification Package Overview. This fetcher fails without it. It also needs a section in your pull request template. See [Significant change notifications](DETAILS.md#significant-change-notifications).
- **Managed user accounts.** If your members sign in through your identity provider, GitHub does not know about their two-factor sign-in. The evidence then has no value for it. Collect it from the identity provider.
- **Reviews outside GitHub.** If a bot or another tool controls merges, the evidence can show changes as not reviewed.

For what the evidence can and cannot show, run time, and narrower access, see [the details](DETAILS.md).

## Change the token

1. Create a new token with the same permissions. Do not delete the old one yet.
2. [Test the new token](#test-the-token).
3. Change the value of `GITHUB_TOKEN` and run one fetcher.
4. Delete the old token in GitHub.

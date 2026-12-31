# Collect compliance evidence from SonarQube

These fetchers read the quality gates, project analyses, security issues and access settings of one SonarQube server, through the SonarQube web API. They only read.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to SonarQube.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the token](#test-the-token) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the token](#change-the-token)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Does a quality gate check each project for security, and what was the last result? | `sonarqube_quality_gates` | `EVD-SONARQUBE-QUALITY-GATES` | CMT-VTD |
| Which projects are analysed, how recently, and which never were? | `sonarqube_scan_coverage` | `EVD-SONARQUBE-SCAN-COVERAGE` | CMT-VTD, SVC-EIS |
| How many security issues are open, and for how long? | `sonarqube_security_findings` | `EVD-SONARQUBE-SECURITY-FINDINGS` | SVC-EIS |
| Who can administer SonarQube, and which tokens never expire? | `sonarqube_access_control` | `EVD-SONARQUBE-ACCESS-CONTROL` | IAM-ELP |

The first three need only a plain account. `sonarqube_access_control` needs an administrator's token, so you can leave it out and still use the others.

The access evidence contains logins. It does not contain names, email addresses or token names. If you use email addresses as logins, it contains those. For every fetcher and setting, see the [full list](REFERENCE.md).

## Before you start

- **A SonarQube administrator.** This is often not you, so the next section is written for that person.
- **The address of SonarQube**, for example `https://sonarqube.example.com`. If your address has a path after the host name, include it.
- **Network access** from the computer that runs the fetchers to that address.
- **SonarQube Server or SonarQube Community Build.** SonarQube Cloud is not supported.

## Create access

> **For the SonarQube administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need a token of a SonarQube account that can only view projects. The fetchers do not change anything in SonarQube.

### 1. Create the account

1. Go to **Administration** > **Security** > **Users** and create a user, for example `paramify-evidence`.
2. Do not add the user to a group.

### 2. Let the account see the projects

Every account can view public projects. For each private project that must be in the evidence, open the project, go to its permissions, and give the account **Browse**. A private project without it is missing from the evidence. With this token, the evidence says that projects can be missing, but not how many.

### 3. Check what every account can do

When SonarQube is installed, the group `sonar-users` has the global permissions **Execute Analysis** and **Create Projects**. Every account is in this group, so the new account can also create projects. To make the account read-only, go to **Administration** > **Security** > **Global Permissions** and remove both permissions from `sonar-users`. First make sure that your pipelines get **Execute Analysis** in a different way.

If you do not change this, the fetchers still work. The evidence shows the permissions of the token in `metadata.token_global_permissions`.

### 4. Create the token

1. Sign in as the new account.
2. Go to **My Account** > **Security**.
3. Generate a token of the type **User Token**, with an expiry date.

### 5. Only for the access fetcher: a second token

`sonarqube_access_control` needs an account with the global permission **Administer System**. SonarQube has no read-only form of this permission, so this token can change the server. Use a different account, give the token a short life, and keep it apart from the first one. If you do not want to give this token, leave this fetcher out.

### 6. Send back two things

- the address of SonarQube
- the token, through your password manager, not in email or chat

SonarQube docs: [Generating and using tokens](https://docs.sonarsource.com/sonarqube-community-build/user-guide/managing-tokens/).

## Test the token

First run this line by itself. Paste the token and press `enter`. The screen shows nothing:

```bash
read -rs SONARQUBE_TOKEN
```

Then run this, with your address:

```bash
printf 'header = "Authorization: Bearer %s"' "$SONARQUBE_TOKEN" | curl -s -K - \
  https://sonarqube.example.com/api/authentication/validate
```

`{"valid":true}` means that the token is correct. The command answers `{"valid":false}` for a wrong token.

A run shows a short message:

| Message | Cause and fix |
|---|---|
| `HTTP 401` | The token is wrong, expired or revoked. |
| `needs Administer System` | `sonarqube_access_control` ran with a plain token. Do step 5, or leave this fetcher out. |
| `needs Browse on the project` | The account lost access to a project during the run. Do step 2. |
| `not UP` | SonarQube is starting or needs an upgrade. Wait, and run again. |
| `no answer from SonarQube` | The address is wrong, the network blocks it, or the certificate is private. For a private certificate, use `ca_bundle`. |
| `answered with a redirect` | Use the address that the browser shows after the sign-in page opens. |

## Add it and run it

The address goes in the manifest. The TUI has no screen for this setting, so start with these commands:

```bash
paramify manifest new sonarqube     # skip this if you have the manifest
paramify manifest set-platform-config sonarqube base_url=https://sonarqube.example.com -f sonarqube
```

Put the token in `.env`. See [Enter the credentials](../../docs/getting_started.md#5-enter-the-credentials).

```text
SONARQUBE_TOKEN=
SONARQUBE_ADMIN_TOKEN=
```

**In the TUI**

1. Open `paramify tui` and open the manifest `sonarqube`.
2. Press `/`, type `sonarqube_`, press `enter`, and select a fetcher. Press `a` to add it.
3. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest add sonarqube_quality_gates -f sonarqube
paramify manifest set-secret sonarqube_quality_gates token SONARQUBE_TOKEN -f sonarqube
paramify run manifests/sonarqube.yaml
```

For `sonarqube_scan_coverage` and `sonarqube_security_findings`, repeat the `add` line and the `set-secret` line with the name. For `sonarqube_access_control`, use `SONARQUBE_ADMIN_TOKEN` in the `set-secret` line.

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

These settings are optional. In the TUI, select the fetcher in the manifest list and press `e`.

| Fetcher | Setting | What it does |
|---|---|---|
| `sonarqube_scan_coverage` | `max_scan_age_days` | Your maximum days since the last analysis. Without it, the evidence shows the age but does not judge it. |
| `sonarqube_security_findings` | `max_open_days` | Your maximum days for a security issue to stay open. Without it, the evidence shows the age but does not judge it. |
| `sonarqube_access_control` | `user_inactive_days` | Days without a connection that make an account inactive. Without it, the evidence shows the date but does not judge it. |

- **A gate result does not prove that a merge is blocked.** SonarQube gives a result. The pipeline or the code host decides what happens after a failed gate.
- **`NONE` is not a pass.** A project that was never analysed has the status `NONE`.
- **An `OK` can mean that nothing was checked.** The default gate, Sonar way, checks only new code. After the first analysis of a project there is no new code, so the result is `OK`, even if the code has security issues. `projects_ok_with_no_condition_checked` counts these projects.
- **Hidden projects.** Only an administrator can see the full list of projects. With a plain token, `project_list_complete` is null. So the evidence, and the checks on it, cover only the projects that the token can browse. With an administrator's token, `projects_hidden_from_token` counts the missing projects, and `sonarqube_scan_coverage` names them. An administrator also needs **Browse** on private projects.
- **Sandboxed issues are not open.** SonarQube Server 2025.5 and later, from Developer Edition, can put issues that an update raises in a sandbox. They do not affect the quality gate until a person decides. `sandboxed_security_issues` counts them.
- **No open issues does not prove that the code was checked for security.** The fetchers do not read the rules in the quality profiles. Look also at the date of the last analysis, in `sonarqube_scan_coverage`.
- **Hotspot conditions.** A gate condition on the review of security hotspots does not count as a security condition, because newer versions have no hotspot rules.
- **Dates in the future.** The date of an analysis comes from the machine that ran the scanner, so a wrong clock can give a future date. If one project has a future date, the ages are null, so the project cannot look recent.
- **Main branch only.** Commercial editions can also analyse other branches and pull requests. The evidence does not contain them.
- **At most 10,000 projects.** SonarQube does not list more. A larger server fails the run.
- **Tested version.** The fetchers were tested on SonarQube Community Build 26.12. `sonarqube_security_findings` refuses a version before 10.7, and `sonarqube_access_control` uses calls that replaced older ones in version 10.4. Sandboxed issues and the group `Anyone` were tested only with made-up answers.

## Change the token

1. Sign in as the account, go to **My Account** > **Security**, and generate a new token.
2. Put the new token in `.env`, and run one fetcher.
3. Revoke the old token on the same page.

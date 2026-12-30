# Collect compliance evidence from GitLab

These fetchers read your GitLab projects: pipelines, merge requests, project settings, builds, access tickets, incidents and other tracked issues. They only read. They work with GitLab.com and with your own GitLab server.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to GitLab.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the token](#test-the-token) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the token](#change-the-token)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Do the pipelines test and scan code before it is deployed? | `gitlab_ci_cd_pipeline_config` | `EVD-GITLAB-CICD-CONFIG` | CMT-VTD, CMT-RMV |
| Were merge requests reviewed and approved? | `gitlab_merge_request_summary` | `EVD-GITLAB-MR-SUMMARY` | CMT-LMC |
| Which rules protect the main branch and the deployments? | `gitlab_project_settings` | `EVD-GITLAB-PROJECT-SETTINGS` | CMT-VTD, CMT-LMC, IAM-JIT, PIY-RSD, IAM-SNU, SVC-ASM |
| What was built and deployed, and was it scanned? | `gitlab_build_provenance` | `EVD-GITLAB-BUILD-PROVENANCE` | CMT-VTD, SCR-MIT, CMT-LMC, SVC-VRI, SVC-EIS, CMT-RMV, CNA-EIS |
| Which configuration files does a project have, and are its build inputs pinned? | `gitlab_project_summary` | `EVD-GITLAB-PROJECT-SUMMARY` | PIY-GIV |
| Were access requests approved? | `gitlab_access_tickets` | `EVD-GITLAB-ACCESS-TICKETS` | IAM-ELP, IAM-JIT, IAM-AAM, IAM-APM |
| Did each incident get a review, and were its actions closed? | `gitlab_incidents` | `EVD-GITLAB-INCIDENTS` | INR-RIR, INR-AAR, INR-RPI |
| Were security defects, required actions and maintenance issues closed in time? (beta) | `gitlab_issue_records` | `EVD-GITLAB-ISSUE-RECORDS` | SVC-EIS, CMT-LMC |
| Which merge requests are FedRAMP significant changes? | `gitlab_significant_change_notifications` | `EVD-GITLAB-SCN` | CMT-LMC |

For every fetcher and setting, see the [full list](REFERENCE.md).

## Before you start

- **A Maintainer or Owner of each GitLab project** to create a token. This is often not you, so the next section is written for that person.
- **The path of each project** that is in scope, for example `group/project`. It is the part of the web address after the server name.
- **Network access** from the computer that runs the fetchers to your GitLab server, usually on port 443.

## Create access

> **For the GitLab project maintainer.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need an access token for each project in scope. The token can only read. The fetchers do not change anything in GitLab.

### Required permissions

- **Scope:** `read_api`. It also covers the files in the repository.
- **Role:** **Reporter** for all the fetchers except `gitlab_project_settings`. That one needs **Maintainer**, because GitLab shows CI/CD variables and protected environments only to a Maintainer. The fetcher records the names of variables, never their values.

With the scope `read_api`, a token with the Maintainer role still cannot change anything. But it can read the values of CI/CD variables. If you do not want that, give the Reporter role and do not use `gitlab_project_settings`.

### 1. Create a project access token

1. Open the project and go to **Settings → Access tokens**.
2. Select **Add new token** and name it `paramify-evidence`.
3. Set an expiration date. If you set none, the token stops after 365 days.
4. Select the role, then the scope `read_api`.
5. Select **Create project access token** and copy the token. You see it only once.

Do this for each project. For many projects in one group, an Owner of the group can create one [group access token](https://docs.gitlab.com/user/group/settings/group_access_tokens/) with the same role and scope.

**On the Free tier of GitLab.com**, you cannot create project or group access tokens. Create a [personal access token](https://docs.gitlab.com/user/profile/personal_access_tokens/) with the scope `read_api` instead. It can read everything that its owner can read, so use an account that is a member of only the projects in scope.

GitLab docs: [Project access tokens](https://docs.gitlab.com/user/project/settings/project_access_tokens/)

### 2. Send back three things

- **The token** and its expiration date. Share the token through your password manager, not by email or chat.
- **The path of the project** that the token is for.
- **The address of the GitLab server**, for example `https://gitlab.com`.

## Test the token

Save the token in your terminal. Run this line by itself, paste the token and press `enter`. The token does not show on the screen.

```bash
read -rs GITLAB_API_TOKEN
```

Then run this command. Use your own address and project path. In the path, write `%2F` for each `/`.

```bash
curl -sS -o /dev/null -w "%{http_code}\n" \
  -H "PRIVATE-TOKEN: $GITLAB_API_TOKEN" \
  "https://gitlab.com/api/v4/projects/group%2Fproject"
```

| Result | Cause and fix |
|---|---|
| `200` | The token works for this project. A public project also gives `200` to a token with no role in it. |
| `401` | The token is wrong or expired, or it was revoked. |
| `403` | The token does not have the scope `read_api`. |
| `404` | The path is wrong, or the token has no access to the project. GitLab gives the same answer for both. |

In a run, these numbers mean the same. If only `gitlab_project_settings` gets a `403`, the token has the Reporter role, not Maintainer.

## Add it and run it

Save the token as `GITLAB_API_TOKEN` in `.env`. See [Enter the credentials](../../docs/getting_started.md#5-enter-the-credentials).

If each project has its own token, give each token its own name, for example `GITLAB_TOKEN_WEBSITE` and `GITLAB_TOKEN_API`.

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `gitlab`, press `enter`, and select a fetcher. Press `a` to add it.
3. Press `tab` until the manifest list is active, and select the fetcher.
4. Press `t` for its targets, then `a` to add one. Enter the **project_id** (the path) and the **url** (the server address).
5. In **api_token**, enter the name of the variable that has the token for this project, not the token itself. Select **Save**.
6. Add one target for each project. Then press `esc`.
7. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest new gitlab     # skip this if you have the manifest
paramify manifest add gitlab_merge_request_summary -f gitlab
paramify manifest add-target gitlab_merge_request_summary \
  project_id=group/project url=https://gitlab.com --secret api_token=GITLAB_API_TOKEN -f gitlab
paramify run manifests/gitlab.yaml
```

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

Set these in the target.

- **branch** (`gitlab_ci_cd_pipeline_config`): the branch to read. The default is `main`. Change it if your main branch has a different name. If the evidence says `not_found`, the file `.gitlab-ci.yml` is not on that branch.
- **days_back**: how far back a fetcher looks. The default is different for each fetcher.
- **labels** (`gitlab_access_tickets`): necessary. These are the GitLab labels that mark an access ticket. See [Access tickets](access_tickets/README.md).
- **review_label** and **action_label** (`gitlab_incidents`): the labels of your reviews and corrective actions. Without them, the evidence cannot show these. See [Incidents](incidents/README.md).
- **labels** (`gitlab_issue_records`): necessary. These are the labels of the issues to track, for example `security-defect,maintenance`. To check due dates by severity, also set **severity_label_prefix** and **days_allowed_by_severity**. See [Issue records](issue_records/README.md).
- **certification_package_overview_uri** (`gitlab_significant_change_notifications`): the address of your Certification Package Overview. This fetcher fails without it. It also needs a section in your merge request template. See [Significant change notifications](significant_change_notifications/README.md).

Some GitLab features need the Premium or Ultimate tier, for example approval rules and protected environments. On the Free tier, `gitlab_project_settings` records them as `not_available_on_tier` and passes.

If a pipeline includes a file from a different private project, the token must also have access to that project. If not, `gitlab_ci_cd_pipeline_config` fails and names the file. Use a group access token, or set **collect_merged_config** to `false`.

For more about one fetcher, open its folder from the [full list](REFERENCE.md).

## Change the token

1. Create a new token with the same role and scope. Do not revoke the old one yet.
2. [Test the new token](#test-the-token).
3. Change the value of `GITLAB_API_TOKEN` and run one fetcher.
4. Revoke the old token in GitLab.

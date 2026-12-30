# Collect compliance evidence from Checkov

These fetchers copy a code repository to a temporary folder and scan it with [Checkov](https://www.checkov.io/), a free security scanner. They show if the code that builds your infrastructure follows security rules. They only read the repository, and they delete the copy after the scan.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to Checkov.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the token](#test-the-token) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the token](#change-the-token)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Does our Terraform code follow security rules? | `checkov_terraform` | `EVD-CHECKOV-TERRAFORM` | MLA-EVC |
| Do our Kubernetes files follow security rules? | `checkov_kubernetes` | `EVD-CHECKOV-KUBERNETES` | MLA-EVC |
| Do our Azure Bicep files and ARM templates follow security rules? | `checkov_bicep` | `EVD-CHECKOV-BICEP` | MLA-EVC |

The evidence gives the number of passed, failed and skipped checks, each failed check, and the exact version of the code. For every setting, see the [full list](REFERENCE.md).

## Before you start

- **The addresses of the repositories**, and which type of code each one has. Ask your engineers.
- **A repository administrator**, if a repository is private. The next section is written for that person.
- **Checkov, git and jq** on the computer that runs the fetchers. Install Checkov with [pipx](https://pipx.pypa.io/), which keeps it apart from the fetchers:

  ```bash
  pipx install checkov
  checkov --version
  ```

  The [Docker image](../../deploy/README.md) includes all three.
- **Network access** from that computer to your git host, port 443. Checkov can also download public Terraform modules that your code uses.

## Create access

For a public repository, you do not need a token. Go to [Add it and run it](#add-it-and-run-it).

> **For the repository administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need a token that can only read the code. The fetchers do not change anything in the repository.

### 1. Make a token that can only read

| Git host | Token | Permission |
|---|---|---|
| GitLab | A [project access token](https://docs.gitlab.com/user/project/settings/project_access_tokens/) with the role Reporter | `read_repository` |
| GitHub | A [fine-grained personal access token](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens) for only the necessary repositories | **Contents**: Read-only |
| Azure DevOps | A [personal access token](https://learn.microsoft.com/en-us/azure/devops/organizations/accounts/use-personal-access-tokens-to-authenticate) | **Code**: Read |
| Bitbucket Cloud | A [repository access token](https://support.atlassian.com/bitbucket-cloud/docs/repository-access-tokens/) | **Repositories**: Read |

On GitLab.com, a project access token needs a Premium or Ultimate subscription.

For Azure DevOps code in TFVC, not in git, see [the Bicep page](bicep/README.md#tfvc-source).

### 2. Send back three things

- **The address** that you use to clone each repository with HTTPS. It must not contain a user name or a token.
- **The branch** to scan.
- **The token**, and its end date. Share it through your password manager, not by email or chat.

The person who collects puts the token in `.env` as `GIT_CLONE_TOKEN`. See [Enter the credentials](../../docs/getting_started.md#5-enter-the-credentials). If repositories need different tokens, give each one its own name, such as `INFRA_CLONE_TOKEN`.

## Test the token

Run this with your own address. Keep `oauth2@` before the host name. For Bitbucket, use `x-token-auth@`.

```bash
git -c credential.helper= ls-remote https://oauth2@gitlab.example.com/group/project.git HEAD
```

When git asks for the password, paste the token. You do not see it as you paste. If the result is a long number and the word `HEAD`, the token works.

| Message | Cause and fix |
|---|---|
| `Authentication failed`, `Access denied` or `not found` | The token or the address is wrong, or the token does not have the permission in step 1. |
| `Could not resolve host` | The address is wrong, or this computer cannot get to the git host. |
| `git clone of … failed` (in a run) | One of the causes above. The run does not say which one, so do this test. |
| `required tool missing from PATH` (in a run) | Checkov, git or jq is not installed. If you installed Checkov, run `pipx ensurepath` and open a new terminal. |

## Add it and run it

Each repository is one target.

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `checkov`, press `enter`, and select a fetcher. Press `a` to add it.
3. Press `tab` until the manifest list is active, and select the fetcher.
4. Press `t` for its targets, then `a` to add one. Enter:
   - **repo_url**: the address of the repository.
   - **branch**: the branch to scan. The default is `main`.
   - **clone_token**: the name of the variable that has the token, not the token. Make it empty for a public repository.
5. Select **Save**, then press `esc`.
6. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest new code     # skip this if you have the manifest
paramify manifest add checkov_terraform -f code
paramify manifest add-target checkov_terraform repo_url=https://gitlab.example.com/group/project.git branch=main --secret clone_token=GIT_CLONE_TOKEN -f code
paramify run manifests/code.yaml
```

For a public repository, do not use `--secret`.

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

- **A failed check does not fail the run.** The failed checks are the evidence. The setting `soft_fail` does not change this.
- **Kubernetes skips 17 checks.** The [default list](_shared/skip-checks-k8s.default.txt) includes some that an auditor can ask about, such as privilege escalation and root containers. To run them all, set `use_default_skip_checks` to `false`. The evidence lists the skipped checks in `metadata.skip_checks`. They are not in the pass percentage.
- **Your own exceptions.** To skip a check that does not apply to you, put its ID in `skip_checks`.
- **A Checkov file in the repository has no effect.** The fetchers ignore a `.checkov.yaml` or `.checkov.yml` in the scanned repository, so the repository cannot change which checks run. The run log shows a warning. Use `skip_checks`, `skip_paths` or `external_checks_dir` in the manifest. A Checkov file in the home folder of the person who runs the fetchers still has an effect.
- **Read the branch in the evidence.** If the branch that you set does not exist, the fetcher scans the default branch, and `metadata.branch_fallback` is `true`.
- **An empty result.** If a repository has no Terraform or Kubernetes files, the run is successful with `status: no_files` and zero checks. It does not show that the code is safe. `checkov_bicep` fails in this case.
- **Bitbucket.** Set `git_username` to `x-token-auth`.
- **Time.** A scan stops after 30 minutes.
- The scan reads code. It does not show how the live systems are configured.

For the details of each fetcher, see [Terraform](terraform/README.md), [Kubernetes](kubernetes/README.md), and [Bicep and ARM](bicep/README.md).

## Change the token

Make a new token with the same permission, change it in `.env`, and do the [test](#test-the-token). Then delete the old token.

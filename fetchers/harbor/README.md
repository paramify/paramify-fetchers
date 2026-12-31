# Collect compliance evidence from Harbor

These fetchers read the project rules, image scans, robot accounts and access settings of one Harbor container registry, through the Harbor API. They only read.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to Harbor.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the account](#test-the-account) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the secret](#change-the-secret)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Can someone pull a vulnerable, unsigned or replaced image? | `harbor_project_policy` | `EVD-HARBOR-PROJECT-POLICY` | SCR-MIT |
| Which images were scanned, when, and which never were? | `harbor_scan_coverage` | `EVD-HARBOR-SCAN-COVERAGE` | SCR-MON |
| Which robot accounts never expire, and what can they do? | `harbor_robot_accounts` | `EVD-HARBOR-ROBOT-ACCOUNTS` | IAM-SNU |
| How do people sign in, and who has which role? | `harbor_access_control` | `EVD-HARBOR-ACCESS-CONTROL` | IAM-ELP |

The access evidence contains user names. It does not contain names or email addresses. If you use email addresses as user names, it contains those. For every fetcher and setting, see the [full list](REFERENCE.md).

## Before you start

- **A Harbor system administrator.** This is often not you, so the next section is written for that person.
- **The address of Harbor**, for example `https://harbor.example.com`.
- **Network access** from the computer that runs the fetchers to that address.

## Create access

> **For the Harbor system administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need a system robot account that can only read. The fetchers do not change anything in Harbor.

### 1. Check who can create projects

As installed, Harbor lets every account create projects, also a robot account with only read permissions. To make the new account read-only, go to **Administration** > **Configuration** > **System Settings** and set **Project Creation** to **Admin Only**. First make sure that your teams do not depend on it. If you do not change this, the fetchers still work, and the evidence shows it in `who_can_create_projects`.

### 2. Create a system robot account

1. Go to **Administration** > **Robot Accounts** and create a robot account, for example `paramify-evidence`.
2. Set an expiry date.
3. Select these **system permissions**:

   | Permission | Why |
   |---|---|
   | Project: List | to find every project |
   | Quota: List | to find projects that the account cannot see |
   | Scanner: List and Read | for the scanner version and the date of its database |
   | Scan All: Read | to see if images are scanned again on a schedule |
   | Robot Account: List | for the robot accounts of the system |
   | User: List and Read | for the administrators |

4. Select **Cover all projects**, and these **project permissions**:

   | Permission | Why |
   |---|---|
   | Artifact: List | for the images and their scans |
   | Tag Immutability: List | for the tags that cannot be replaced |
   | Tag Retention: Read | for the schedule that removes old tags |
   | Robot Account: List | for the robot accounts of each project |
   | Project Member: List | for the roles in each project |

Each fetcher needs only a part of these. The [full list](REFERENCE.md) shows which.

### 3. Send back three things

- the address of Harbor
- the full name of the account, with its prefix, for example `robot$paramify-evidence`
- the secret, through your password manager, not in email or chat. Harbor shows it only once.

Harbor docs: [Create system robot accounts](https://goharbor.io/docs/latest/administration/robot-accounts/).

## Test the account

First run this line by itself. Paste the secret and press `enter`. The screen shows nothing:

```bash
read -rs HARBOR_SECRET
```

Then run this, with your address and account name. Keep the single quotes, because the name contains a `$`:

```bash
printf 'user = "%s:%s"' 'robot$paramify-evidence' "$HARBOR_SECRET" | curl -s -o /dev/null -w '%{http_code}\n' -K - \
  https://harbor.example.com/api/v2.0/statistics
```

`200` means that the account works. `401` means that the name or the secret is wrong. Do not test with the list of projects: Harbor answers that with `200` and the public projects, also when the secret is wrong.

A run shows a short message:

| Message | Cause and fix |
|---|---|
| `HTTP 401` | The name or secret is wrong, or the account is expired or disabled. Use the full name, with `robot$`. |
| `needs the permission …` | The robot account does not have this permission. Do step 2 of [Create access](#create-access) again. |
| `no answer from Harbor` | The address is wrong, the network blocks it, or the certificate is private. For a private certificate, use `ca_bundle`. |
| `answered with a redirect` | Use the address that the browser shows, with `https`. |

## Add it and run it

The address and the account name go in the manifest. The TUI has no screen for these settings, so start with these commands. Keep the single quotes:

```bash
paramify manifest new harbor     # skip this if you have the manifest
paramify manifest set-platform-config harbor base_url=https://harbor.example.com -f harbor
paramify manifest set-platform-config harbor 'username=robot$paramify-evidence' -f harbor
```

Put the secret in `.env`. See [Enter the credentials](../../docs/getting_started.md#5-enter-the-credentials).

```text
HARBOR_SECRET=
```

**In the TUI**

1. Open `paramify tui` and open the manifest `harbor`.
2. Press `/`, type `harbor_`, press `enter`, and select a fetcher. Press `a` to add it.
3. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest add harbor_project_policy -f harbor
paramify manifest set-secret harbor_project_policy secret HARBOR_SECRET -f harbor
paramify run manifests/harbor.yaml
```

For the other fetchers, repeat the `add` line and the `set-secret` line with the name.

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

These settings are optional. In the TUI, select the fetcher in the manifest list and press `e`.

| Fetcher | Setting | What it does |
|---|---|---|
| `harbor_scan_coverage` | `max_scan_age_days` | Your maximum days since the last scan. Without it, the evidence shows the age but does not judge it. |
| `harbor_robot_accounts` | `max_robot_lifetime_days` | Your maximum life of a robot account. Without it, the evidence shows the life but does not judge it. |

- **Hidden projects.** Harbor leaves projects out of its list without saying so. The fetchers compare the list with the storage quotas, because each quota names its project. If `project_list_complete` is false, the account does not cover all projects. A project that was made while quotas were off has no quota. If the account sees such a project, `project_list_complete` is null. If the account does not see it, the fetchers cannot find it.
- **A signature is not checked.** Harbor can refuse an image with no signature. It does not check who made the signature, and it has no key to check it with. To prove who signed, check the signature where the image is deployed.
- **Rules apply to a pull.** They do not stop an image that already runs, or one that a server already has.
- **A multi-platform image can hide a failed scan.** Harbor says that the scan succeeded when one platform was scanned. The evidence counts such an image in `images_scan_incomplete`. The age of a scan is the age of the oldest platform.
- **No findings is not proof.** A scanner that does not know the software in an image also reports no findings.
- **A paused scheduler.** An administrator can pause Harbor's scheduler. Its schedules then stay in place, but nothing starts. `scheduled_rescan` is false during this time.
- **An immutable tag rule can protect nothing.** A rule can name tags or repositories that do not exist. The evidence shows that a project has a rule, not that the rule covers its tags.
- **Images in use.** Harbor's last pull date also changes when an image is scanned, so the evidence does not show which images are in use.
- **Administrators from a group.** With LDAP or OIDC, a group can give administrator rights that Harbor does not show in the user list. `administrator_list_complete` is then null.
- **Custom roles.** The evidence shows the name of each role. It does not show what a role that you made can do, so `users_who_administer_a_project` counts only Harbor's own role `projectAdmin`.
- **Audit log forwarding is not collected.** Harbor shows that setting only to a system administrator, not to a robot account.
- **Tested version.** The fetchers were tested on Harbor 2.16.0 with the Trivy scanner and accounts that Harbor keeps. LDAP, OIDC and other scanners were not tested. These were tested only with made-up answers: a paused scheduler, a project with no quota, and a robot account from an old Harbor version.

## Change the secret

1. Go to **Administration** > **Robot Accounts**, select the account, and refresh its secret.
2. Put the new secret in `.env`, and run one fetcher.

The old secret stops when you refresh it. A new secret does not change the expiry date.

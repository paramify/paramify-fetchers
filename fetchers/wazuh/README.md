# Collect compliance evidence from Wazuh

These fetchers read which hosts report to Wazuh, if file integrity monitoring and configuration assessment run on them, where alerts go, and who can use the Wazuh server API. They only read.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to Wazuh.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the user](#test-the-user) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the password](#change-the-password)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Which hosts report to Wazuh, and which stopped or never started? | `wazuh_agent_coverage` | `EVD-WAZUH-AGENT-COVERAGE` | MLA-OSM |
| Do file integrity monitoring and configuration assessment run on each host, and what does the assessment find? | `wazuh_endpoint_checks` | `EVD-WAZUH-ENDPOINT-CHECKS` | SVC-VRI, MLA-EVC |
| Does Wazuh analyse events and write alerts, where do alerts go, and which rules are on? | `wazuh_detection_settings` | `EVD-WAZUH-DETECTION-SETTINGS` | MLA-OSM |
| Who can use the Wazuh server API, and who can change something? | `wazuh_api_access` | `EVD-WAZUH-API-ACCESS` | IAM-ELP |

The evidence contains host names, monitored paths, and the names of API users. It does not contain alerts, log content, IP addresses of agents, email addresses, or keys and webhook addresses of integrations. For every fetcher and setting, see the [full list](REFERENCE.md).

| Your version | What works |
|---|---|
| Wazuh 4.14.12 | All four fetchers. |
| Other 4.x versions | All four fetchers start, but they were not tested. |
| Wazuh 5.0.0 | `wazuh_agent_coverage` and `wazuh_api_access`. The other two stop with a message that gives the version, because Wazuh 5 does not have this data in its server API. |

## Before you start

- **A Wazuh administrator** with an account that can change **Server management** > **Security** in the dashboard. This is often not you, so the next section is written for that person.
- **The address of the Wazuh server API**, for example `https://wazuh.example.com:55000`. This is not the address of the dashboard. In a cluster, use the master node.
- **Network access** from the computer that runs the fetchers to that address and port.
- **The certificate of the API**, if your organization did not replace the one that Wazuh made. See [step 4](#4-copy-the-certificate).

## Create access

> **For the Wazuh administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need a user of the Wazuh server API that can only read. The fetchers do not change anything in Wazuh.

### 1. Create two policies

Only `wazuh_api_access` needs these. If you do not want that evidence, go to step 2. Wazuh 5 has them already, with the names `security_read_security` and `security_read_resourceless`.

In the dashboard, go to **Server management** > **Security** > **Policies** and create:

| Policy | Action | Resources | Effect |
|---|---|---|---|
| `evidence-security-read` | `security:read` | `user:id:*`, `role:id:*`, `policy:id:*`, `rule:id:*` | allow |
| `evidence-security-config` | `security:read_config` | `*:*:*` | allow |

### 2. Create the role

Go to **Roles** and create the role `paramify-evidence` with these policies:

| Policy | Why |
|---|---|
| `agents_read_agents` | the list of agents, and the settings that each agent runs |
| `cluster_read_resourceless`, `cluster_read_nodes` | the settings and processes of the server |
| `syscheck_read_syscheck` (4.x only) | the dates of file integrity scans |
| `sca_read_sca` (4.x only) | the results of configuration assessment |
| `rules_read_rules` (4.x only) | the detection rules |
| the two policies from step 1 | the users, roles and policies of the API |

Give the role all agents, not some groups. When a user can read only some agents, Wazuh leaves the others out and gives no error. The fetchers find this and stop.

The `cluster_read` policies also let the user read the server's configuration file. Wazuh 4.14.12 hides the keys in it; an older version may show them. The fetchers do not read this file.

### 3. Create the user

Go to **Users** and create the user `paramify-evidence` with a long password and the role `paramify-evidence`. Do not allow **run as**.

### 4. Copy the certificate

The fetchers always check the certificate of the API. When Wazuh 4.x is installed, it makes a certificate for the name `localhost`. If you did not replace it, copy the file `/var/ossec/api/configuration/ssl/server.crt` from the server. This file is not secret. Do not copy `server.key`.

If the certificate comes from your own certificate authority, copy the certificate of that authority.

### 5. Send back four things

- the address of the API, with the port
- the certificate file from step 4
- the user name
- the password, through your password manager, not in email or chat

Wazuh docs: [Role-based access control](https://documentation.wazuh.com/current/user-manual/api/rbac/index.html).

## Test the user

Run this with your address, user name and certificate file. It asks for the password:

```bash
curl --cacert server.crt -u paramify-evidence -X POST -o /dev/null -w '%{http_code}\n' \
  https://wazuh.example.com:55000/security/user/authenticate
```

`200` means that the user is correct. `401` means that the name or the password is wrong. If the certificate is the one that Wazuh made, `curl` says that the name does not match. Then add `--connect-to localhost:55000:wazuh.example.com:55000` and use `https://localhost:55000/security/user/authenticate`.

A run shows a short message:

| Message | Cause and fix |
|---|---|
| `refused the user name or password` | The name or the password is wrong. |
| `the certificate of the Wazuh API was not accepted` | Set `ca_bundle` to the file from step 4. For the certificate that Wazuh made, also set `tls_server_name` to `localhost`. |
| `the API user needs … with no deny` | The role does not have this policy, has it only for some agents or users, or has a policy that denies. Do step 2. |
| `Permission denied` | The role does not have a policy that the call needs. Do step 2. |
| `this fetcher supports 4.x only` | The server runs a version that does not have this data. Leave this fetcher out. |
| `the limit of requests a minute stayed reached` | Wazuh allows 300 requests a minute for all users together. Run again when other programs use the API less. |
| `Some Wazuh daemons are not ready yet` | A process of the Wazuh server does not run, and the message names it. Wazuh then refuses all calls. Tell the Wazuh administrator. |
| `no answer from the Wazuh API` | The address or the port is wrong, or the network blocks it. |

## Add it and run it

The address goes in the manifest. The TUI has no screen for this setting, so start with these commands. Leave out `tls_server_name` when the certificate has the name in your address:

```bash
paramify manifest new wazuh     # skip this if you have the manifest
paramify manifest set-platform-config wazuh api_url=https://wazuh.example.com:55000 -f wazuh
paramify manifest set-platform-config wazuh ca_bundle=/path/to/server.crt -f wazuh
paramify manifest set-platform-config wazuh tls_server_name=localhost -f wazuh
```

Put the user name and the password in `.env`. See [Enter the credentials](../../docs/getting_started.md#5-enter-the-credentials).

```text
WAZUH_API_USER=
WAZUH_API_PASSWORD=
```

**In the TUI**

1. Open `paramify tui` and open the manifest `wazuh`.
2. Press `/`, type `wazuh_`, press `enter`, and select a fetcher. Press `a` to add it.
3. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest add wazuh_agent_coverage -f wazuh
paramify manifest set-secret wazuh_agent_coverage api_user WAZUH_API_USER -f wazuh
paramify manifest set-secret wazuh_agent_coverage api_password WAZUH_API_PASSWORD -f wazuh
paramify run manifests/wazuh.yaml
```

For the other fetchers, repeat the first three lines with the name.

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

These settings are optional. In the TUI, select the fetcher in the manifest list and press `e`.

| Fetcher | Setting | What it does |
|---|---|---|
| `wazuh_agent_coverage` | `expected_hosts` | Names of the hosts that must have an agent. Without it, a host that was never enrolled does not show, because Wazuh does not know it. |
| `wazuh_agent_coverage` | `max_silent_hours` | Your maximum hours without a sign of life. Without it, the evidence shows the time but does not judge it. |
| `wazuh_endpoint_checks` | `min_sca_score` | Your lowest score for configuration assessment, from 1 to 100. Without it, the evidence shows the score but does not judge it. |
| `wazuh_endpoint_checks` | `max_scan_age_hours` | Your maximum age of a scan. Without it, the evidence shows the date but does not judge it. A host with no scan, or with a date in the future, is not in time. |

- **Only active agents have settings.** Wazuh asks the agent itself. For an agent that stopped, `wazuh_endpoint_checks` shows only the status, and `agents_not_active` counts it.
- **Old results.** Wazuh keeps the last results after somebody switches a check off. The fetcher reads if the check is on now, and does not count old results.
- **Time.** `wazuh_endpoint_checks` makes four requests for each active agent and stays below Wazuh's limit. It needs about 20 minutes for 1,000 agents, and stops after two hours.
- **The Wazuh indexer is not read.** The retention of alerts, vulnerabilities, dashboard users and dashboard notifications are there.
- **Dashboard sign-in user.** A user with **run as** says itself for whom it signs in. It can get the role of every custom sign-in rule, so `wazuh_api_access` counts those rights as its own.
- **Cluster.** Wazuh lists only the nodes that are connected. A node that is down does not show in the evidence.
- **Alert level and rules.** The evidence shows the level from which Wazuh makes alerts, but does not judge it. A custom rule with level 0 that depends on a built-in rule can also stop alerts, and is not counted.
- **Custom integrations.** Wazuh does not say what a custom integration does. The evidence gives its name, and does not count it as sending alerts.
- **Passwords.** Wazuh does not show if a built-in account still has its first password. The evidence gives only the names of the built-in accounts.
- **Tested versions.** The fetchers were tested on Wazuh 4.14.12 and 5.0.0, with one server node. A cluster with more nodes was tested only with made-up answers.

## Change the password

1. In the dashboard, go to **Server management** > **Security** > **Users** and give the user a new password.
2. Put the new password in `.env`, and run one fetcher. The old password stops at once.

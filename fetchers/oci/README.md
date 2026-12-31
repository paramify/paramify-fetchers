# Collect compliance evidence from Oracle Cloud (OCI)

These fetchers read the configuration of your Oracle Cloud tenancy: access, network, encryption, logging and vulnerabilities. They only read.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to Oracle Cloud.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the access](#test-the-access) · [Add it and run it](#add-it-and-run-it) · [Settings and limits](#settings-and-limits) · [Change the key](#change-the-key)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Do users have MFA, and how old are their keys and passwords? | `oci_iam_users_credentials` | `EVD-OCI-IAM-USERS-CREDENTIALS` | IAM-APM, IAM-SNU, IAM-ELP |
| Do the password rules meet the CIS limits? | `oci_iam_password_policy` | `EVD-OCI-IAM-PASSWORD-POLICY` | IAM-APM |
| Which policies give too much access? | `oci_iam_policies` | `EVD-OCI-IAM-POLICIES` | IAM-ELP, IAM-SNU |
| Is administrator access temporary? | `oci_bastion_sessions` | `EVD-OCI-BASTION-JIT` | IAM-JIT, IAM-ELP |
| What can the internet reach? | `oci_network_exposure` | `EVD-OCI-NETWORK-EXPOSURE` | CNA-RNT, CNA-MAT, MLA-LET |
| Do Zero Trust Packet Routing policies limit the network? | `oci_zpr_policies` | `EVD-OCI-ZPR` | CNA-ULN, CNA-RNT |
| Who can read the storage buckets, and whose key encrypts them? | `oci_object_storage_buckets` | `EVD-OCI-OBJECT-STORAGE-BUCKETS` | SVC-SIN, IAM-ELP, MLA-LET |
| Whose key encrypts the block volumes and their backups? | `oci_block_volume_encryption` | `EVD-OCI-BLOCK-VOLUME-ENCRYPTION` | SVC-SIN |
| Who can reach the databases and file systems, and whose key encrypts them? | `oci_data_service_exposure` | `EVD-OCI-DATA-SERVICE-EXPOSURE` | SVC-SIN, CNA-MAT, CNA-RNT |
| Are encryption keys rotated? | `oci_vault_keys` | `EVD-OCI-VAULT-KEYS` | SVC-ASM, SVC-SIN |
| Are certificates valid, and do they renew automatically? | `oci_certificates` | `EVD-OCI-CERTIFICATES` | SVC-VCM, SVC-SIN |
| How are the compute instances hardened? | `oci_compute_instances` | `EVD-OCI-COMPUTE-INSTANCES` | CNA-MAT, SVC-VRI, SVC-SIN |
| Is Cloud Guard on, and does it act on problems? | `oci_cloud_guard_posture` | `EVD-OCI-CLOUD-GUARD` | CNA-EIS, MLA-EVC |
| Which vulnerabilities do code dependencies have, and were they fixed? | `oci_dependency_vulnerabilities` | `EVD-OCI-DEP-VULNS` | SCR-MIT, SCR-MON |
| How long are audit logs kept, and which changes notify a person? | `oci_audit_logging_events` | `EVD-OCI-AUDIT-LOGGING-EVENTS` | MLA-LET, MLA-OSM |

For what each fetcher collects, see the [full list](REFERENCE.md).

## Before you start

- **A tenancy administrator** to create the access. This is often not you, so the next section is written for that person.
- **The regions** that are in scope, for example `us-ashburn-1`.
- **The Oracle package.** The usual install does not include it. Add it one time:

  ```bash
  cd ~/paramify-fetchers
  .venv/bin/pip install -e '.[all,oci]'
  ```

## Create access

> **For the Oracle Cloud administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need an API key for a separate user that can only read. The fetchers do not change anything. Do not use the key of an administrator: an administrator with an API key is itself a finding in the evidence.

### 1. Create the user and the group

In **Identity & Security → Domains**, open the domain. Create a group named `EvidenceCollectors`, then a user for the fetchers in that group.

Oracle docs: [Create a group](https://docs.oracle.com/en-us/iaas/Content/Identity/groups/create-groups.htm)

### 2. Create the policy

In **Identity & Security → Policies**, open the root compartment and select **Create Policy**. Select **Show manual editor** and enter these statements:

```
Allow group EvidenceCollectors to inspect all-resources in tenancy
Allow group EvidenceCollectors to read all-resources in tenancy where all {request.permission != 'OBJECT_READ', request.permission != 'SECRET_BUNDLE_READ'}
```

If the group is not in the default domain, write the name of the domain first: `Allow group MyDomain/EvidenceCollectors to …`.

Keep the `where` part. Without it, the user can download stored files and read the values of secrets. No fetcher needs this. We tested these statements on a live tenancy.

Oracle docs: [Create a policy](https://docs.oracle.com/en-us/iaas/Content/Identity/policymgmt/managingpolicies_topic-To_create_a_policy.htm), [Policy syntax](https://docs.oracle.com/en-us/iaas/Content/Identity/policysyntax/policy-syntax.htm)

### 3. Decide about the audit retention period

`oci_audit_logging_events` can also report how long Oracle keeps the audit log. Oracle has no read-only permission for this. The only permission that can read the period can also change it.

- **Recommended: do not give it.** The person who collects sets `skip_audit_retention` to `true` on that fetcher. The evidence then says that the period was not read.
- If you accept the risk, add this statement: `Allow group EvidenceCollectors to {AUDIT_CONFIGURATION} in tenancy`

### 4. Create the API key

1. Open the new user. Under **Resources**, select **API keys**, then **Add API key**.
2. Select **Generate API key pair**, then **Download private key**. You cannot download it again.
3. Select **Add**. Copy the **Configuration file preview**.

Oracle docs: [Add an API signing key](https://docs.oracle.com/en-us/iaas/Content/Identity/access/to_upload_an_API_signing_key.htm)

### 5. Send back two things

- **The private key file.** Share it through your password manager, not by email or chat.
- **The configuration file preview.** It has no secret in it.

### 6. Put the key on the computer

**On a person's computer.** This is the easy way:

1. Make the folder `~/.oci`, and put the private key file in it.
2. Make the file `~/.oci/config`. Paste the configuration file preview into it.
3. In that file, change `key_file` to the full path of the private key, for example `/Users/ada/.oci/paramify.pem`.
4. Let only your account read the files:

   ```bash
   chmod 700 ~/.oci && chmod 600 ~/.oci/*
   ```

There is nothing to put in `.env`. A run then shows a note that optional secrets are not set. This is correct.

**On a server, with a secret manager.** Set these five variables instead. If you set some and not all, the run fails and names what is missing.

| Variable | Value |
|---|---|
| `OCI_TENANCY_OCID` | `tenancy` from the preview |
| `OCI_USER_OCID` | `user` from the preview |
| `OCI_FINGERPRINT` | `fingerprint` from the preview |
| `OCI_REGION` | `region` from the preview |
| `OCI_PRIVATE_KEY` | The text of the key file, not its path |

If you put `OCI_PRIVATE_KEY` in `.env`, write quotation marks around it, because the key has more than one line:

```text
OCI_PRIVATE_KEY="-----BEGIN PRIVATE KEY-----
…
-----END PRIVATE KEY-----"
```

**In Oracle Cloud, without a key.** A compute instance can use its own identity: set `OCI_CLI_AUTH=instance_principal`. Functions and OKE workloads use theirs automatically. The policy must then name a dynamic group. See [How the fetchers sign in](DETAILS.md#authentication--four-paths).

## Test the access

The fastest test is to run one small fetcher, `oci_vault_keys`. Add it as the next section shows, and run it.

| Message | Cause and fix |
|---|---|
| `[OK]` | The access works. |
| `Could not find config file` | The file `~/.oci/config` is not there, and the variables are not set. |
| `API signing key is partly configured` | Some of the five variables are missing. The message names them. |
| `The provided key is not a private key` | `OCI_PRIVATE_KEY` has no quotation marks in `.env`, or it has the wrong text. |
| `401` with `NotAuthenticated` | The user, tenancy, fingerprint and key do not match, or the key was deleted. This also occurs for a region that the tenancy does not use. |
| `404` | Usually, a policy statement is missing. Oracle answers `404`, not `403`, when there is no permission. |
| `No module named 'oci'` | The Oracle package is not installed. See [Before you start](#before-you-start). |

## Add it and run it

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `oci_`, press `enter`, and select a fetcher. Press `a` to add it.
3. Press `tab` until the manifest list is active, and select the fetcher.
4. For each region in scope, press `t`, then `a`, and enter the **region**. Select **Save**, then press `esc`. The three `oci_iam_` fetchers read the whole tenancy, so they need no region.
5. For `oci_audit_logging_events`, also set **skip_audit_retention** to `true` in the target, unless the administrator gave the permission in step 3.
6. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest new oci     # skip this if you have the manifest
paramify manifest add oci_vault_keys -f oci
paramify manifest add-target oci_vault_keys region=us-ashburn-1 -f oci
paramify manifest add oci_audit_logging_events -f oci
paramify manifest add-target oci_audit_logging_events region=us-ashburn-1 skip_audit_retention=true -f oci
paramify run manifests/oci.yaml
```

If you use the five variables, also connect each fetcher to the four that are credentials. The runner passes `OCI_REGION` by itself:

```bash
paramify manifest set-secret oci_vault_keys private_key OCI_PRIVATE_KEY -f oci
paramify manifest set-secret oci_vault_keys user_ocid OCI_USER_OCID -f oci
paramify manifest set-secret oci_vault_keys tenancy_ocid OCI_TENANCY_OCID -f oci
paramify manifest set-secret oci_vault_keys fingerprint OCI_FINGERPRINT -f oci
```

To add many fetchers at one time, copy an example to the `manifests` folder: [encryption](../../examples/oci_data_at_rest.yaml), [identity](../../examples/oci_identity_and_access.yaml), or [platform](../../examples/oci_platform_posture.yaml).

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings and limits

- **One region for each target.** Except for the three `oci_iam_` fetchers, a fetcher reads one region. The evidence lists the regions that it did not read in `regions_not_collected`. An empty result means "none in this region".
- **Compartments.** A fetcher reads the whole tenancy by default. To read one compartment and those below it, set **compartment_id** in the target. For `oci_network_exposure` and `oci_object_storage_buckets`, choose a compartment that also contains the log groups. If not, the evidence can say that a log is off when it is on.
- **New compartments.** A compartment that is less than about a minute old can cause a `404`. Run again.

For more unusual cases, and how the fetchers were tested, see [the details](DETAILS.md).

## Change the key

1. Add a second API key to the same user, as in [step 4](#4-create-the-api-key). Do not delete the old key yet.
2. Replace the key file and the `fingerprint` in `~/.oci/config`, or change `OCI_PRIVATE_KEY` and `OCI_FINGERPRINT`.
3. Run one fetcher to [test the access](#test-the-access).
4. Delete the old key in Oracle Cloud.

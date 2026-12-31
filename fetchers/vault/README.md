# Collect compliance evidence from HashiCorp Vault

These fetchers read the settings of one Vault server or cluster, through the Vault HTTP API. They show if requests are recorded, if encryption keys rotate, how machines sign in, and what each policy allows. They never read a stored secret.

New to the fetchers? Start with [Get started](../../docs/getting_started.md). This page covers only what is specific to Vault.

**On this page:** [What you get](#what-you-get) · [Before you start](#before-you-start) · [Create access](#create-access) · [Test the AppRole](#test-the-approle) · [Add it and run it](#add-it-and-run-it) · [Settings](#settings) · [Change the secret ID](#change-the-secret-id) · [Limits](#limits)

## What you get

| Question | Fetcher | Evidence set | KSI |
|---|---|---|---|
| Is every request recorded, without secrets in clear, and how is Vault sealed? | `vault_audit_devices` | `EVD-VAULT-AUDIT-DEVICES` | MLA-LET |
| Do the encryption keys rotate, and can a key leave Vault? | `vault_key_rotation` | `EVD-VAULT-KEY-ROTATION` | SVC-ASM |
| How do machines sign in, and are their credentials limited? | `vault_auth_configuration` | `EVD-VAULT-AUTH-CONFIGURATION` | IAM-SNU |
| What does each policy allow, and which ones are too broad? | `vault_policies` | `EVD-VAULT-POLICIES` | IAM-ELP |

For every fetcher and setting, see the [full list](REFERENCE.md).

## Before you start

- **A Vault administrator** to create the access. This is often not you, so the next section is written for that person.
- **The address of Vault**, for example `https://vault.example.com:8200`.
- **Network access** from the computer that runs the fetchers to that address.

## Create access

> **For the Vault administrator.** Someone in your organization wants to collect compliance evidence with [Paramify Fetchers](../../README.md). They need an AppRole with a policy that can only read settings. The fetchers do not change anything in Vault. They send two calls that are not reads: the AppRole login, and the call that ends the token from that login.

Run these commands with the `vault` CLI and an administrator token.

### 1. Find the paths to include

The policy names each place that holds keys or roles. List them:

```bash
vault secrets list     # note each path with the type transit
vault auth list        # note each path with the type approle, kubernetes, jwt or oidc
```

### 2. Create the policy

Save this as `paramify-evidence.hcl`. Repeat the last two pairs of lines for each path from step 1, and remove the ones that you do not have.

```hcl
path "sys/audit"          { capabilities = ["read", "sudo"] }
path "sys/mounts"         { capabilities = ["read"] }
path "sys/auth"           { capabilities = ["read"] }
path "sys/policies/acl"   { capabilities = ["list"] }
path "sys/policies/acl/*" { capabilities = ["read"] }
path "auth/token/revoke-self" { capabilities = ["update"] }

# For each transit path
path "transit/keys"       { capabilities = ["list"] }
path "transit/keys/+"     { capabilities = ["read"] }

# For each auth path
path "auth/approle/role"   { capabilities = ["list"] }
path "auth/approle/role/+" { capabilities = ["read"] }
```

```bash
vault policy write paramify-evidence paramify-evidence.hcl
```

| Path | Necessary for | Why |
|---|---|---|
| `sys/audit` | `vault_audit_devices` | Vault asks for `sudo` to list audit devices. Without `update`, the policy cannot change them. |
| `sys/mounts` | `vault_key_rotation` | Finds the transit paths |
| `<transit path>/keys` | `vault_key_rotation` | Reads the settings of each key. This does not show or use the key. |
| `sys/auth`, `auth/<path>/role` | `vault_auth_configuration`, `vault_policies` | Reads the settings of each role. Keep the `+` at the end. With `*`, the policy also shows role IDs, and a role ID alone can sign in to a role that needs no secret ID. |
| `sys/policies/acl` | `vault_policies` | Reads the text of each policy |
| `auth/token/revoke-self` | All four | Ends the token from the login after each run. This works only on that token. |

If the policy does not include a transit or auth path, the run fails and names the path. It does not report the path as empty.

### 3. Create the AppRole

If `vault auth list` does not show the type `approle`, first run `vault auth enable approle`.

```bash
vault write auth/approle/role/paramify-evidence \
  token_policies=paramify-evidence token_no_default_policy=true \
  token_ttl=30m token_max_ttl=1h secret_id_ttl=2160h
```

`token_no_default_policy=true` leaves out Vault's `default` policy, which an administrator can change. The AppRole then has only the access from step 2.

`secret_id_ttl=2160h` makes the secret ID expire after 90 days. If you also limit `secret_id_num_uses`, allow one use for each fetcher in each run. If you know the address of the computer that runs the fetchers, add `secret_id_bound_cidrs`.

HashiCorp docs: [AppRole auth method](https://developer.hashicorp.com/vault/docs/auth/approle).

### 4. Send back three things

```bash
vault read -field=role_id auth/approle/role/paramify-evidence/role-id
vault write -f -field=secret_id auth/approle/role/paramify-evidence/secret-id
```

- **The address** of Vault. For Vault Enterprise or HCP Vault, also send the namespace.
- **The role ID.**
- **The secret ID**, through your password manager, not by email or chat. Also send the date when it expires.

## Test the AppRole

First run this line by itself. Paste the secret ID and press `enter`. The screen shows nothing:

```bash
read -rs VAULT_SECRET_ID
```

Then run this, with your address and role ID:

```bash
printf '{"role_id":"%s","secret_id":"%s"}' "ROLE_ID" "$VAULT_SECRET_ID" | curl -s -o /dev/null -w '%{http_code}\n' \
  -X POST -d @- https://vault.example.com:8200/v1/auth/approle/login
```

`200` means that the role ID and the secret ID are correct. To test the policy, run the fetchers. A failed run shows the cause:

| Message | Cause and fix |
|---|---|
| `Vault refused the AppRole role ID or secret ID` | One of them is wrong, or the secret ID expired or has no uses left. [Change the secret ID](#change-the-secret-id). If the AppRole has bound CIDRs, make sure that they include this computer. |
| `Vault has no AppRole login at …` | Set `approle_mount` to the path of the AppRole method. |
| `Vault refused the token` | The token is wrong, expired or revoked. |
| `permission denied; the policy must allow …` | The text names the missing path. Do step 2 again. If every call is refused, the token can also be wrong. |
| `this Vault is sealed` | The administrator must unseal Vault. |
| `Vault's certificate is not trusted` | Set `ca_bundle` to the file of your private CA. |
| `Vault redirected the call` | The address is a standby node. Use the address of the cluster. |
| `could not reach Vault` | The address is wrong, or a firewall blocks it. |

## Add it and run it

Each fetcher needs a target: the Vault cluster that it reads.

**In the TUI**

1. Open `paramify tui` and open your manifest.
2. Press `/`, type `vault_`, press `enter`, and select a fetcher. Press `a` to add it.
3. Press `tab` until the manifest list is active, and select the fetcher.
4. Press `t` for its targets, then `a` to add one. Enter a **name**, for example `prod`, and the **base_url**. Keep the names `VAULT_ROLE_ID` and `VAULT_SECRET_ID`, and leave **token** empty.
5. Select **Save**, then press `esc`.
6. Put the two values in `.env`. See [Enter the credentials](../../docs/getting_started.md#5-enter-the-credentials).
7. Press `2`, then `ctrl+r` to run.

**With commands**

```bash
paramify manifest new vault     # skip this if you have the manifest
paramify manifest add vault_audit_devices -f vault
paramify manifest add-target vault_audit_devices name=prod base_url=https://vault.example.com:8200 \
  --secret role_id=VAULT_ROLE_ID --secret secret_id=VAULT_SECRET_ID -f vault
paramify env -m manifests/vault.yaml --write     # then enter the values in .env
paramify run manifests/vault.yaml
```

For each other fetcher, repeat the `add` and `add-target` lines with its name.

To upload the result, see [Upload to Paramify](../../docs/getting_started.md#7-upload-to-paramify).

## Settings

| Setting | Where | What it does |
|---|---|---|
| `ca_bundle` | target | The file of your private CA, if Vault's certificate comes from one |
| `namespace` | target | The Vault Enterprise or HCP Vault namespace to read |
| `approle_mount` | target | The path of the AppRole method, if it is not `approle` |
| `max_key_age_days` | `vault_key_rotation` | Your maximum age for a key. Without it, the fetcher shows the age but does not judge it. |

To sign in with a Vault token and not an AppRole, use `--secret token=VAULT_TOKEN` in place of the two others. The fetchers do not renew or end that token.

## Change the secret ID

1. The administrator makes a new one with the second command of [step 4](#4-send-back-three-things).
2. Put the new value in `.env`, and run one fetcher.
3. The administrator removes the old one with `vault write auth/approle/role/paramify-evidence/secret-id/destroy secret_id=<old value>`.

## Limits

- **Tested on Vault 2.2.3 Community** only, also through a standby node. Vault Enterprise and HCP Vault are not tested.
- **Namespaces are not tested**, because Vault Community has none. The setting is sent as `X-Vault-Namespace`, and the evidence shows it. Child namespaces are not read, so give each one its own target. On Vault Enterprise, `one_namespace_only` is true in the evidence to show this. HCP Vault may refuse to list audit devices, because HashiCorp manages them there.
- **Keys:** only transit keys. Vault does not show when an `hmac` or `cmac` key was made, so `keys_age_unknown` counts it and the oldest age is empty. PKI certificates and stored secrets are not read.
- **Roles:** AppRole, Kubernetes, JWT and OIDC. For other methods, such as `userpass`, LDAP and tokens, the evidence shows that the method is on, and says that its roles or users were not read.
- **Policies:** the evidence shows the paths and capabilities. It does not show who holds a policy through a person, a token or an identity group. If the fetcher cannot parse a policy, it counts it as unparsed, and the counts of broad policies are empty.
- **Audit devices:** the evidence shows that they are on, and how many destinations get every entry. A device with a filter is not one of them. The evidence does not show the fields that a secrets engine or auth method is set to log in clear. It does not show that the entries arrive in your log platform.

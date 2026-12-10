# Okta

Okta fetchers pull IAM evidence — phishing-resistant MFA, passwordless authentication, least privilege, just-in-time authorization, account management, authenticator configuration, and more — from the Okta Management API.

## Environment variables

| Variable | Required | Description |
|---|---|---|
| `OKTA_API_TOKEN` | Yes | Okta SSWS API token |
| `OKTA_ORG_URL` | Yes | Okta org base URL, no trailing slash (e.g. `https://your-org.okta.com`) |
| `OKTA_KNOWN_SERVICE_ACCOUNTS` | No | Comma-separated logins/emails to treat as service accounts, on top of the detected ones (`non_user_accounts_authentication`) |
| `OKTA_KNOWN_SUPER_ADMINS` | No | Comma-separated logins/emails to treat as Super Admins, on top of the detected ones (`least_privilege`) |

### Account allowlists

Both allowlists are empty by default, and both are optional — the collectors detect
service accounts and admins from the tenant itself (userType, API token ownership,
OAuth client assignment, group membership, assigned admin roles). Set one only when
your tenant grants something the API does not make discoverable, e.g. a Super Admin
role assigned directly to a person rather than through a group:

```bash
export OKTA_KNOWN_SUPER_ADMINS="ada@example.com,grace@example.com"
export OKTA_KNOWN_SERVICE_ACCOUNTS="ci-bot@example.com"
```

That export is for running a fetcher script on its own. `paramify run` does not
pass the shell's environment through. Set the list on the manifest entry, as a
literal or as `${env:OKTA_KNOWN_SUPER_ADMINS}`:

```yaml
- use: okta_least_privilege
  config:
    known_super_admins: ${env:OKTA_KNOWN_SUPER_ADMINS}
```

They are tenant-specific, so keep them in your manifest or environment rather than
committing them. For service accounts, setting `userType=Service` on the user in Okta
is the better fix — it is name-independent and needs no configuration here.

## Creating an API token

1. Log in to Okta as an admin.
2. Navigate to **Security → API → Tokens**.
3. Click **Create Token** and name it `paramify-evidence-fetchers`.
4. Assign a read-only admin role — the fetchers read users, groups, apps, policies, authenticators, and system logs.
5. Copy the token immediately — it is not shown again.
6. Store it in your secrets manager as `OKTA_API_TOKEN`.

## Required permissions

The token's admin role needs read access to:

- Users and groups (including user factors and assigned roles)
- Applications and app assignments
- Policies (sign-on, MFA enrollment, password) and policy rules
- Authenticators and authenticator methods
- System logs
- API token list

A read-only super admin role covers all of these. A custom admin role scoped to the above resource types is more appropriate for least privilege.

> Some endpoints (authenticators, certain policy types) may require specific Okta SKUs or the OIE platform. If a fetcher returns a 403 or 404 on an endpoint, verify your tenant's features and the token's admin role scope.

## Wiring into a manifest

All Okta fetchers share the same two secrets. Wire them in once per fetcher you add:

```bash
paramify manifest add okta_phishing_resistant_mfa
paramify manifest set-secret okta_phishing_resistant_mfa api_token OKTA_API_TOKEN
paramify manifest set-secret okta_phishing_resistant_mfa org_url OKTA_ORG_URL

paramify manifest add okta_least_privilege
paramify manifest set-secret okta_least_privilege api_token OKTA_API_TOKEN
paramify manifest set-secret okta_least_privilege org_url OKTA_ORG_URL
```

Use `paramify catalog` to see all available Okta fetchers.

## Smoke test

```bash
curl -s -H "Authorization: SSWS $OKTA_API_TOKEN" \
  "$OKTA_ORG_URL/api/v1/users?limit=1" | python3 -m json.tool | head -20
```

## Rotating the token

1. Create a second token in the Okta admin console — do not revoke the old one yet.
2. Update `OKTA_API_TOKEN` in your secrets store.
3. Run the smoke test to confirm the new token works.
4. Revoke the old token.

# Okta

Okta fetchers pull IAM evidence — phishing-resistant MFA, passwordless authentication, least privilege, just-in-time authorization, account management, authenticator configuration, and more — from the Okta Management API.

## Environment variables

| Variable | Required | Description |
|---|---|---|
| `OKTA_API_TOKEN` | Yes | Okta SSWS API token |
| `OKTA_ORG_URL` | Yes | Okta org base URL, no trailing slash (e.g. `https://your-org.okta.com`) |
| `OKTA_KNOWN_SERVICE_ACCOUNTS` | No | Comma-separated logins/emails to treat as service accounts, on top of the detected ones (`non_user_accounts_authentication`) |
| `OKTA_KNOWN_SUPER_ADMINS` | No | Comma-separated logins/emails to treat as Super Admins, on top of the detected ones (`least_privilege`) |
| `OKTA_MAX_PAGES` | No | Pages read from any one list, the System Log included (default 100). Under `paramify run`, set `max_pages` under `platforms.okta.config` in the manifest instead: the runner writes this variable from it. A list with pages left at the cap fails the run with `partial_failure` and names the setting |
| `OKTA_FACTOR_READ_BUDGET_SECONDS` | No | Seconds from the start of a `passwordless_authentication` run after which it stops reading active users' factors (default 3000, below its 3600-second timeout). Under `paramify run`, set `factor_read_budget_seconds` in the fetcher's config. When it runs out, the evidence keeps the users read so far, the counts that needed every user are null, and the run fails with `partial_failure` and a `TimeBudgetExceeded` entry that gives users read and users total. A read already started whose turn at the rate limiter comes after the budget is skipped, not sent |
| `OKTA_FACTOR_READ_WORKERS` | No | Active users' factors that a `passwordless_authentication` run reads at once, 1 to 16 (default 4). Under `paramify run`, set `factor_read_workers` in the fetcher's config. The reads share one rate limiter: after a 429 all reads wait out that answer's `Retry-After` or `X-Rate-Limit-Reset` and the reads resume one at a time, and when `X-Rate-Limit-Remaining` runs low the calls left are spread until the window resets. The evidence is the same at any value. Okta caps one API token at half of a bucket's rate limit by default, so check the org's Rate Limit Dashboard before raising it |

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

They are tenant-specific, so keep them in your manifest or environment rather than
committing them. For service accounts, setting `userType=Service` on the user in Okta
is the better fix — it is name-independent and needs no configuration here.

## Creating an API token

1. Log in to Okta as an admin.
2. Navigate to **Security → API → Tokens**.
3. Click **Create Token** and name it `paramify-evidence-fetchers`.
4. Create it as an admin whose role covers the reads under [Required permissions](#required-permissions) — the fetchers read users, groups, apps, policies, authenticators, system logs, admin role assignments, and API tokens.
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

Okta's Read-only Administrator role doesn't cover two of them (table below). Two options do:

1. **Recommended, least privilege:** a custom admin role that can view administrators and API tokens, with read access to the rest of the list above.
2. **Super Admin.** It covers every read, but it gives write access: a token acts with the permissions of the admin who creates it, so a Super Admin token can change anything in the org.

| Read | Fetchers | What Okta documents |
|---|---|---|
| Each user's admin role assignments (`GET /api/v1/users/{id}/roles`) | `okta_non_user_accounts_authentication` | OAuth scope `okta.roles.read`. Okta's admin role comparison lists viewing administrators under Super Admin only. The custom-role permission `okta.iam.read` lets an admin "view roles, resources, and admin assignments"; that it covers this endpoint is inferred, since Okta doesn't map it. |
| The API token list (`GET /api/v1/api-tokens`) | `okta_non_user_accounts_authentication`, `okta_least_privilege`, `okta_automated_account_management` | OAuth scope `okta.apiTokens.read`. Okta names no admin role for this endpoint. Inferred: in the admin role comparison a Read-only Administrator can view only its own tokens, and the closest custom-role permission is `okta.users.apitokens.read` ("view API tokens"). |

With a Read-only Administrator token (inferred from the role comparison, not checked on a live tenant):

- admin role assignments are expected to answer 403, and the run fails with `partial_failure`;
- the API token list may answer 403, which fails the run, or list only the token owner's own tokens. The run can't tell that short list from a complete one.

> Some endpoints (authenticators, certain policy types) may require specific Okta SKUs or the OIE platform. When Okta answers that a feature isn't enabled (`E0000015`), the fetcher lists the endpoint under `features_absent` in its evidence and carries on. A 403 fails the run with `partial_failure`: give the token's admin role read access to the endpoint it names. The evidence file is still written, and its `metadata` has `partial_failure: true` and an `api_failures[]` entry (`operation`, `type`, `message`, `status_code`) for each failed call. A count that comes from a failed read (a 403, a second 429, the page cap) is `null`, not 0. An error that isn't a failed request, such as an answer of the wrong shape, is recorded the same way. A 404 for a user listed moments earlier means the user is gone, and they are left out without failing the run. A setting the fetcher can't use (`max_pages`, or `factor_read_workers` or `factor_read_budget_seconds` for `passwordless_authentication`) stops the run before any call, with code `bad_config` and a message naming the setting. In `suspicious_activity_management`, a list or settings in `data` from a failed read are `null`, and read but empty are `[]` or `{}`; and when ThreatInsight, Behavior Detection or the `security.` System Log couldn't be read, `mechanisms` is `null` and the `description` says which couldn't be read. In `passwordless_authentication`, a user whose factor read failed has `factors_read: false`, with `has_security_key` and `enrolled_factors` `null`; a security key counts only when its factor's status is `ACTIVE`; and when no policy requires a key and enforcement can't be settled (not every active user was read, or a policy read failed), `security_key_enforced_for_application_sign_on` and `enforced_authentication_method_for_sign_on` are `null`. In `phishing_resistant_mfa`, a sampled user whose factor read failed has `factors_read: false`, with `factors`, `factor_types` and `has_phishing_resistant` `null`, and `summary.users_read` counts the users whose factors were read; only an `ACTIVE` `webauthn` or `u2f` factor is phishing-resistant (one-time passcodes, `token:hotp` included, are not). A 404 is still read as an empty list.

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

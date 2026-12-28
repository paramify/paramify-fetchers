# GitHub

GitHub fetchers collect change-management, supply-chain and code-security
evidence from the GitHub API: what protects each default branch, how changes
actually merged, how GitHub Actions is locked down, whether releases can be
verified, what was deployed to production and under which controls, the three
alert streams (Dependabot, code scanning, secret scanning), vulnerability
disclosure, organization security settings, who has access, credentials that are
not a person, the audit log, FedRAMP significant change notifications, and an
inventory of every repository for Paramify's Inventory.
Every fetcher runs once per **organization**; add a target per
organization, each with its own token and API host.

| Fetcher | Evidence | KSIs |
|---|---|---|
| `github_branch_protection` | Rules GitHub enforces on each default branch (rulesets + classic protection), rulesets that exist but enforce nothing, bypass lists | CMT-VTD, CMT-LMC, SVC-VRI |
| `github_pull_request_checks` | Merged PRs in a window with approvals (bots marked) and check outcomes (required vs optional), and direct pushes | CMT-LMC, CMT-VTD |
| `github_dependabot_alerts` | Every Dependabot alert with age, time to fix, CISA KEV membership, and whether the repository is really being scanned | SCR-MON, SVC-EIS |
| `github_code_scanning_alerts` | Whether each default branch is analysed, by which tools, how recently; every alert | SVC-EIS, MLA-EVC |
| `github_secret_scanning` | Scanning and push protection per repository, every alert (never the secret), push-protection bypasses | SVC-ASM |
| `github_org_security_settings` | Two-factor requirement and members without it, outside collaborators without it, member defaults, Actions token rights, security configuration coverage | IAM-APM, IAM-ELP, CNA-EIS |
| `github_access_review` | Owners, members, outside collaborators, invitations, teams and their repository grants, repository admins | IAM-ELP, IAM-AAM |
| `github_non_user_credentials` | Deploy keys, installed apps, fine-grained tokens, Actions secret names and ages when the token can list them, webhook TLS and signing | IAM-SNU, SVC-ASM |
| `github_repository_inventory` | **Inventory** (`kind: inventory`): one record per repository with visibility, state, security features and custom property values; all or nothing | PIY-GIV |
| `github_dependabot_report` | **Issue report** (`kind: issue_report`): every open or dismissed Dependabot alert as one CSV row, linked to the inventory by `Asset ID`; all or nothing ([alert reports](#alert-reports)) | none |
| `github_code_scanning_report` | **Issue report**: every open or dismissed code scanning alert on each default branch as one CSV row, linked to the inventory by `Asset ID`; all or nothing ([alert reports](#alert-reports)) | none |
| `github_secret_scanning_report` | **Issue report**: every open secret scanning alert, and each one resolved without a revocation, as one CSV row (metadata only, never the secret), linked to the inventory by `Asset ID`; all or nothing ([alert reports](#alert-reports)) | none |
| `github_actions_security` | Allowed actions and SHA pinning policy, the workflow token's default, fork PR approval, self-hosted runners and runner groups, OIDC subject claims, and what each workflow file does (unpinned actions, permissions blocks, privileged triggers checking out PR code, untrusted input in scripts, OIDC) | SCR-MIT, CMT-VTD, IAM-SNU, CNA-MAT |
| `github_release_integrity` | Build provenance on each release asset (by digest), immutable releases, release tags locked by tag rulesets | SVC-VRI, SCR-MIT |
| `github_deployment_controls` | Environments' reviewers, self-review, wait timers, branch policies and admin bypass; production deployments in a window with commit, creator, whether Actions made them and who approved them | CMT-RMV, CMT-VTD, CMT-LMC |
| `github_workflow_runs` | Every workflow run in a window with its trigger, branch, commit, actor (none on scheduled runs) and result, and the artifacts each run kept (metadata only) | CMT-VTD, CMT-RMV |
| `github_image_signing` | The cosign sign and verify steps in each workflow file: the kind of signing key, whether the image is named by digest, whether the step can be skipped; and how each signing workflow ran in a window | SVC-VRI |
| `github_vulnerability_disclosure` | Private vulnerability reporting, security policy, repository security advisories with state and age | PIY-RVD |
| `github_significant_change_notifications` | FedRAMP SCN objects from pull requests flagged as significant changes, schema-validated and checked against SCN-CSO-INF | CMT-LMC |
| `github_audit_log` | Audit log event counts and every access, protection and control change in a window (**Enterprise Cloud only**) | MLA-LET, MLA-OSM, IAM-SUS |

## Target

| Field | Env | Required | Notes |
|---|---|---|---|
| `org` | `GITHUB_ORG` | yes | Organization login, as in `github.com/<org>` |
| `api_url` | `GITHUB_API_URL` | no | `https://api.github.com` (default), `https://api.<sub>.ghe.com` (GHE.com), `https://<host>/api/v3` (GitHub Enterprise Server) |
| `repositories` | `GITHUB_REPOSITORIES` | no | Comma-separated names; unset collects every repository the token can see. The inventory ignores it |
| `exclude_repositories` | `GITHUB_EXCLUDE_REPOSITORIES` | no | Comma-separated names to leave out, matched without regard to case; cannot be combined with `repositories`. The evidence lists `repositories_excluded` and `exclude_repositories_unmatched` (names that matched nothing, such as a typo). The inventory ignores it; the audit log leaves out the events that name an excluded repository (and, with `repositories`, the events of every repository not listed), counts them in `events_outside_repository_filter`, and keeps organization-wide events |
| `include_archived` | `GITHUB_INCLUDE_ARCHIVED` | no | Default `false`. The inventory ignores it and always includes archived repositories, because they are still assets |
| secret `token` | `GITHUB_TOKEN` | yes | Per target |

The inventory names each filter that it ignored in `metadata.filters_ignored`.
It does not fail on them, so all fetchers can share one target.

## Creating the token

Use a **fine-grained personal access token** (or a GitHub App installation
token) whose **resource owner is the organization**, with read-only
permissions. GitHub names the permission an endpoint needs in its
`X-Accepted-GitHub-Permissions` header; every collection failure quotes it, so
a missing grant is reported as e.g. `(needs: administration=read)`.

1. Settings → Developer settings → Personal access tokens → **Fine-grained tokens** → Generate new token.
2. **Resource owner:** the organization. **Repository access:** All repositories.
3. Grant **Read-only** for the permissions below, then approve the token under
   the organization's *Personal access tokens → Pending requests* if the
   organization requires approval.

| Permission (token page) | API name, as quoted in failures | Needed by |
|---|---|---|
| Metadata (repository) | `metadata` | all |
| Administration (repository) | `administration` | branch_protection (also rule-suite bypasses), pull_request_checks (required checks), dependabot_alerts (security updates), code_scanning_alerts (default setup), secret_scanning (settings), non_user_credentials (deploy keys), actions_security (Actions policy, runners), release_integrity (immutable releases) |
| Contents (repository) | `contents` | pull_request_checks (commits; the pull request template with `include_change_records`), dependabot_alerts (dependency graph), actions_security (workflow files), branch_protection (CODEOWNERS errors), image_signing (workflow files) |
| Pull requests (repository) | `pull_requests` | pull_request_checks, significant_change_notifications |
| Actions (repository) | `actions` | deployment_controls (environments, run approvals), workflow_runs, actions_security (OIDC subject, only in repositories with a workflow that uses OIDC), image_signing (runs of the signing workflows; or set `include_runs: false`) |
| Deployments (repository) | `deployments` | deployment_controls |
| Attestations (repository) | `attestations` | release_integrity |
| Repository security advisories (repository) | `repository_advisories` | vulnerability_disclosure. **Without it GitHub lists published advisories only, with no error**: drafts and private reports disappear and nothing says so |
| Commit statuses (repository) | `statuses` | pull_request_checks |
| Issues (repository) | `issues` | optional. `pull_request_checks` with `include_linked_issues: true` or `include_change_records: true` only. Without it GitHub refuses the whole pull request query, so leave both off unless the token has it |
| Dependabot alerts (repository) | `vulnerability_alerts` | dependabot_alerts, dependabot_report |
| Code scanning alerts (repository) | `security_events` | code_scanning_alerts, code_scanning_report |
| Secret scanning alerts (repository) | `secret_scanning_alerts` | secret_scanning, secret_scanning_report |
| Secrets (repository) | `secrets` | optional. `non_user_credentials` lists Actions secret names and ages only with this grant. Without it the fetcher still runs: those lists are `null` and metadata says why. The API never returns secret values |
| Webhooks (repository) | `repository_hooks` | non_user_credentials |
| Administration (organization) | `organization_administration` | org_security_settings, non_user_credentials (installations), actions_security (Actions policy, OIDC subject template), release_integrity (immutable releases), audit_log |
| Members (organization) | `members` | access_review, org_security_settings |
| Secrets (organization) | `organization_secrets` | optional, same as repository Secrets |
| Webhooks (organization) | `organization_hooks` | non_user_credentials |
| Personal access tokens (organization) | `organization_personal_access_tokens` | non_user_credentials, **GitHub App tokens only**: the token page offers no such permission, and GitHub answers a personal token with 403 whatever it holds. Run with a personal token, `fine_grained_tokens` is `null` and the metadata says why |
| Custom properties (organization) | `organization_custom_properties` | repository_inventory (or set `include_custom_properties: false`) |
| Self-hosted runners (organization) | `organization_self_hosted_runners` | actions_security, runners and runner groups (or set `include_self_hosted_runners: false`) |
| Custom organization roles (organization) | `organization_custom_org_roles` | access_review (or set `include_organization_roles: false`) |

Measured: a token holding exactly these permissions, read-only, produced
the same evidence as one holding every permission, for the first fifteen
fetchers at version 0.1.0. That measurement does not include
`workflow_runs`, the run approvals in `deployment_controls` 0.2.0, or the
runner groups and OIDC subjects in `actions_security` 0.2.0. Their rows in
the table above are not yet measured with a minimal token. If one is wrong,
the failure names the permission that GitHub wants. `image_signing` 0.1.0 is
built against GitHub's API description and covered by unit tests; it has not
yet been run against a live organization.

Two settings are visible only to an **organization owner**: the two-factor
requirement and the list of members without two-factor. Collected by a
non-owner they are `null`, never `false`.

In an organization of **managed user accounts** (Enterprise Managed Users)
members sign in, and use two-factor, through the identity provider. GitHub
keeps no two-factor method for them, so it lists every member as lacking
two-factor and reports the requirement as off. `org_security_settings`
detects such an organization from its member list (every login carries the
enterprise's underscore suffix; a personal login cannot hold an underscore),
or takes `managed_user_accounts: true`, and then reports the two-factor
fields as `null` with `two_factor_note`. It does not read the identity
provider.

`access_review` reads members, teams and organization roles across the whole
organization; a `repositories` filter narrows only the per-repository
section. Set `scope_to_repositories: true` to keep only the teams and roles
that reach the collected repositories, and `include_members: false` to
leave the member list out (the count stays).

For a repository-scoped GitHub App, use `access_review` with
`config.repository_only: true` and an explicit `repositories` target.
With repository Metadata (read), it returns each repository's visibility
and the effective roles GitHub exposes in its collaborator list. Internal
visibility also grants enterprise members read access, so the collaborator
list alone cannot enumerate every reader. The API does not distinguish
which level granted each permission. A separate repository request with
`affiliation=outside` supplies the outside-collaborator Validator's input,
including Maintain as write access. Any incomplete repository read or
unclassified outside role leaves that Validator's input unknown.
Organization membership, owners, teams, invitations and organization roles
stay unknown, so the owner-only Validator still requires the fuller evidence.

`non_user_credentials` reads installed apps, fine-grained tokens and
organization Actions secrets across the whole organization; a `repositories`
filter narrows only the per-repository section (deploy keys, repository
secrets and webhooks). Set `scope_to_repositories: true` to keep only those
that can reach the collected repositories. An item is left out only when it
is shown not to reach any of them. One whose reach cannot be told stays in
with `reaches_collected_repositories: null` and is named in the summary's
`*_reach_unknown` lists:

- An organization secret says which repositories may use it (`all`,
  `private` or `selected`), and a `selected` secret's repositories are read.
  Whether `private` also covers internal repositories is not measured, so
  with only internal repositories collected such a secret stays as unknown.
- A fine-grained token says `all`, `subset` or `none`, and a `subset` token's
  repositories are read (GitHub App tokens only, like the token list itself).
- An app on `all` repositories reaches every one. For an app on `selected`
  repositories GitHub gives the list to that app alone
  (`GET /installation/repositories` with its own token), so its reach is
  unknown to this fetcher. An organization owner can see it under the app's
  *Configure* page. When the organization has confirmed an app's access, name
  its slug in `apps_confirmed_reaching` or `apps_confirmed_not_reaching`: the
  app is kept with `reach_source: organization_confirmation`, or left out and
  named in `metadata.apps_left_out_by_confirmation`, and
  `metadata.apps_confirmation_note` says this came from the settings, not from
  GitHub. A confirmation never overrides what GitHub shows (an app on `all`
  repositories stays, listed in `apps_confirmation_contradicted`), slugs that
  match no installed app are listed in `apps_confirmed_unmatched`, and naming
  one app in both settings fails the run.

Organization webhooks are not scoped. A token's `subset` repository list has
been read on a live organization; a `selected` secret's list is covered by
unit tests only.

A **GitHub App installation token** holding the same read-only permissions
produced the same evidence as a personal token for those fifteen, with two
differences, both measured: it can list the organization's fine-grained
tokens, and GitHub does not show it who may bypass a ruleset, so those
rulesets appear in `bypass_actors_unreadable` rather than as bypass-free.

## Alert reports

The alert reports are issue reports (`kind: issue_report`):
`github_dependabot_report`, `github_code_scanning_report` and
`github_secret_scanning_report`. Each one writes the open and dismissed alerts
of one kind to a CSV file for a Paramify vulnerability assessment, one row for
each alert. Each report reads the same target, the same repositories and the
same token as the evidence fetchers. It also uses the same client, so the
pagination, retry and feature-state rules below are the same. The README of
each report gives its columns.

- **Inventory link.** The `Asset ID` column holds the repository's REST URL by
  numeric id, for example `https://api.github.com/repositories/123456789`. It
  is equal to the `unique_asset_identifier` of `github_repository_inventory`,
  because one function (`repository_asset_id`) makes both values. In the
  vulnerability preset, choose `Asset ID` as the inventory mapping column.
- **Row identity.** The `ID` column is the Asset ID, the REST path of the alert
  kind, and the alert number, for example
  `https://api.github.com/repositories/123456789/dependabot/alerts/7`. It is
  unique for each host, alert kind, repository and alert, and a rename does
  not change it. Use it as the unique key for deduplication.
- **Open and dismissed alerts.** Paramify closes each issue that the latest
  report does not contain. Thus a fixed alert leaves the report, and Paramify
  closes its issue. A dismissed alert is not fixed, so it stays in the report.
  Its `State` column changes, and the `Dismissed Reason` and `Dismissed At`
  columns get GitHub's values. The row ID does not change, so Paramify sees
  the same issue change state. The intake preset decides what a dismissed row
  becomes. It can skip the row like a fixed alert (Ignored Records on
  `State`), or it can map the row as risk-accepted. The report never contains
  who dismissed an alert or the comment.
- **All or nothing.** The fetcher reads every page for every repository. If one
  read fails, or the token sees fewer repositories than the organization
  reports, the fetcher writes no file and exits non-zero. Thus a failed run
  cannot look like "all alerts resolved". The file is published by rename, so
  a partial file never appears in the output directory.
- **Feature off.** A repository where the feature is off, or not on the plan,
  adds no rows, and the run does not fail. The evidence fetchers record the
  same answer as "disabled", not as a failure. The fetcher logs these
  repositories as a warning. If someone turns a feature off, its alerts leave
  the report and Paramify closes their issues.
- **No alerts.** A run with no open or dismissed alerts fails with `bad_config`,
  because an empty report closes every open issue in the assessment. After you
  check the scope, set `allow_empty: true` to write a report with only the
  header.
- **Scope.** `repositories`, `exclude_repositories` and `include_archived`
  narrow a report in the same way as the evidence. An alert outside the scope
  leaves the report, and Paramify closes its issue. Use the same scope in each
  run that goes to one assessment.
- **Formula cells.** A text cell that starts with `=`, `+`, `-` or `@` gets a
  leading apostrophe, as in `aws_inspector_ecr_report`, so that a spreadsheet
  does not run it as a formula.

## Wiring into a manifest

See [`examples/github_run.yaml`](../../examples/github_run.yaml): one target
shared by every fetcher through a YAML anchor, with `token:
${env:GITHUB_TOKEN}`.

## Smoke test

```bash
curl -s -H "Authorization: Bearer $GITHUB_TOKEN" -H "X-GitHub-Api-Version: 2022-11-28" \
  "${GITHUB_API_URL:-https://api.github.com}/orgs/$GITHUB_ORG/repos?per_page=1" \
  | python3 -m json.tool | head -20
```

A `[]` means the token sees no repositories: check its resource owner and
repository access.

## Rotating the token

1. Create a second token with the same permissions — do not revoke the old one yet.
2. Update the env var in your secrets store.
3. Run the smoke test.
4. Revoke the old token.

## What the client guards against

Each of these was measured against a live organization or public
repositories; each returns well-formed, misleading data without an error.

- **Lists default to 30 items.** Every list asks for 100 and follows `Link:
  rel="next"`, for page-number and cursor endpoints alike, and fails on a
  repeated page or the page cap rather than stopping short.
- **"Off" and "forbidden" share status codes.** `404 Branch not protected`,
  `403 Dependabot alerts are disabled`, `404 Secret scanning is disabled`,
  `404 no analysis found` and `403 Upgrade to GitHub Team` describe the
  target. `404 Not Found` and `403 Resource not accessible` describe the
  token. The client tells them apart by message: the first set is evidence,
  the second a collection failure.
- **A token restricted to some repositories lists only those.** The listing is
  compared with the organization's own repository count.
- **An organization can have no invitation list.** One whose accounts an identity provider provisions (Enterprise
  Managed Users) answers a bare 404 for `orgs/{org}/invitations`, the same answer a caller that may not read it
  gets. `github_access_review` accepts the 404 as "none to give" only when the outside collaborator and team
  lists were both read (they need the same `members: read`) and the token is an App installation token, or its
  user is an organization owner. Then `pending_invitations` is `null` with `pending_invitations_available: false`
  and the run does not fail. Whether a non-owner's personal token gets this 404 on an ordinary organization is
  not measured, so for one the 404 stays a failure.
- **Unreadable is not absent.** Where a token cannot read something that
  could disprove a verdict, the verdict is `null`, never `false`.
- **GraphQL fails with a 200.** Errors arrive in an `errors` list beside
  partial `data`; any error fails the collection. A heavy page times out
  (502) rather than erroring, so the page size halves, down to 5, instead of
  retrying the same page. The client sends GraphQL queries only and refuses a
  `mutation` before it leaves the process; every other call is a GET. The
  token is sent only to the configured API host: a next-page link anywhere
  else fails the collection.

## What the fetchers guard against

- **A ruleset can exist and enforce nothing** (`disabled` or `evaluate`).
  Protection is read from the rules GitHub reports *enforced* on the branch
  (`rules/branches/{branch}`), and rulesets that are defined but not enforced
  are listed separately. Ruleset patterns are matched the way GitHub matches
  them, which is Ruby's `File.fnmatch` with `FNM_PATHNAME`: `*`, `?` and
  `[...]` stop at `/`, and `**/` crosses it only when `**` is a whole segment,
  so `refs/heads/**/*` matches `main` and `a/b/c` while `refs/heads/**` matches
  `main` but not `feature/x`. Measured on a live repository, then fuzzed
  against Ruby on 6 million patterns with no disagreement. A pattern the
  matcher cannot read leaves the ruleset's coverage unknown, never guessed.
- **A bot can satisfy a required review.** When the organization lets Actions
  approve pull requests, a `github-actions[bot]` approval meets a ruleset's
  `required_approving_review_count`. Approvals are reported with `bot`, and the
  organization flag in `org_security_settings`.
- **The same check runs twice** (on `push` and `pull_request`); outcomes are
  grouped by check name, latest run wins.
- **Dependabot can be on and blind.** The dependency graph parses manifests
  only on a push, so alerts can read as enabled while the graph holds nothing.
  `dependency_graph_packages` is reported beside `alerts_enabled`.
- **The organization alert lists omit repositories with the feature off**, so
  alerts are read per repository.
- **A push-protection bypass resolves its own alert.** Open secret alerts can be
  zero while a secret was pushed past protection; bypasses are listed apart.
- **A security configuration can be defined and attached to nothing.** Coverage
  is read from each configuration's attached repositories.
- **Required code-owner review can require nothing.** With no CODEOWNERS file, or
  lines GitHub cannot parse, no owner is asked. `branch_protection` reads
  GitHub's own parse (`codeowners/errors`) wherever the review is required.
- **A workflow setting is not what runs.** `actions_security` reads every
  workflow file on the default branch (GraphQL, ten repositories a query) and
  parses it: a reference is pinned only to a full 40-character commit SHA; a
  `pull_request_target` or `workflow_run` workflow that checks out the pull
  request's code, by the checkout action or `gh pr checkout`/`git fetch pull/`,
  runs an outsider's code with secrets; event fields an outsider writes
  (titles, bodies, branch names) inside a `run:` script are an injection.
  YAML 1.1 reads a bare `on:` key as `true`, which the parser allows for.
  Checked against an independent reading of 537 workflow files from 15 large
  public repositories with no disagreement.
- **An immutable release is attested by GitHub itself.** That release
  attestation says what was released, not how it was built, so
  `release_integrity` asks only for build provenance (`predicate_type=provenance`).
  Large Sigstore bundles are served from blob storage and are not fetched; an
  inline statement is checked to name the asset's digest. Signatures are not
  verified; `gh attestation verify` does that.
- **An environment's branch policy does not bind the API.** A deployment created
  through the REST API to a branch the environment refuses succeeds (measured);
  only workflow jobs are held to it. `deployment_controls` reports which
  production deployments GitHub Actions did not make, and whether each deployed
  commit is in the default branch's history, by commit rather than ref: a
  deployment may name a bare commit (Vercel does), and a squash-merged pull
  request's own commits never reach the default branch.
- **A date filter on workflow runs stops at 1,000 results, with no error.**
  With `created=`, the page after the thousandth run is empty and
  `total_count` is 0 (measured on cli/cli). That looks like a quiet window.
  `workflow_runs` does not filter. It reads the newest runs first and stops at
  the first run older than the window.
- **A scheduled run's actor is not who started it.** No person starts a
  scheduled run. GitHub reports as its `actor` the user who last changed the
  workflow's `cron` schedule, or the repository's default branch (GitHub's
  documentation of the `schedule` event), so one person appears to have
  started every scheduled run. `workflow_runs` leaves `actor` null on
  scheduled runs. `triggering_actor` is null on the first attempt and names
  who re-ran the run on a later one. `include_actors: false` leaves both
  fields out of every run.
- **A fork's branch can have the default branch's name.** A pull request from
  a fork's `trunk` runs with `head_branch: trunk` (measured on cli/cli). So
  `workflow_runs` counts a run as on the default branch only when its head
  repository is the repository itself.
- **A run's approvals do not say which deployment they released.** Each entry
  is one review. It releases or rejects all the jobs that wait on the
  environment at that time, and it names the environment once for each job
  (measured on cli/cli). An entry has no job and no time. One run can make
  many deployments, so `deployment_controls` reports approval only for a
  deployment that got past the gate (its status went from `waiting` to
  `queued`). A reviewer approves a job only once. So if one person, not the
  creator and not a bot, approved as many jobs as the run made deployments,
  each deployment had an independent approver. If no such person approved,
  none did. Other cases are listed as ambiguous. cli/cli has a person and a
  bot approve each release, and every deployment there reads as independent.
  A deployment that is still waiting, or that was
  rejected or cancelled at the gate, is listed as held: the gate did its job.
- **An approval can be unknown.** `deployment_controls` finds the run from the
  link in the oldest status, which Actions writes. If Actions did not make
  the deployment, the status has no link, or GitHub deleted the run, the
  result is `approvals: null` with a reason in
  `approvals_unknown`. It is not "approved by nobody". A bot can approve for
  a person (cli/cli uses one), so the summary lists bot approvals apart.
- **`use_default: true` ignores the organization's OIDC template.** For a
  repository, `true` gives GitHub's own subject (`repo`, `context`). `false`
  with no claim keys uses the organization's template, and `false` with keys
  uses the repository's own template.
- **GitHub's commit comparison calls a commit that does not exist identical.**
  Each comparison is paired with an object lookup; a missing commit is unknown.
- **Draft advisories vanish without the permission.** See the permission table;
  GitHub also hides an advisory's `created_at` from non-maintainers, so time to
  resolution is `null` there.

## Not visible to these fetchers

- **Image signing is read from workflow files, not from the registry.**
  `image_signing` finds `cosign sign` and `cosign verify` commands in the
  `run` scripts of the workflow files on each default branch. It does not
  read the registry, so it cannot say which images carry a signature today.
  cosign called from a script file, a make target, a composite action or a
  reusable workflow in another file is not seen: the file row lists the
  reusable workflows it calls, and the summary lists the workflows that
  mention cosign (an installer, a make target) without a cosign command in
  the file, and every workflow that calls a reusable workflow. A script that writes cosign commands into a file with a
  here-document reads as running them. Other signing tools are not
  recognized. Each cosign command is one entry: a step that runs two
  commands counts twice, and one command in a loop that signs many images
  counts once.
- **A signing workflow's run is not its signing step.** `image_signing`
  reads each run's result, not each step's. A signing step under an `if`, or
  with `continue-on-error`, can be skipped or fail in a run that succeeds,
  and so can a command the script follows with `|| true`, `|| :` or a
  message; the summary lists those steps so the run figures are read with
  that in mind, and lists verify steps of that kind as not enforced. Two
  other ways a script hides a failure are not detected: `set +e`, and a
  pipe from cosign in a step that does not set `shell: bash` (GitHub's
  default shell runs without `pipefail`). Runs on every branch are counted, while the steps are those of the
  default branch's file. Pull request runs (`pull_request`,
  `pull_request_target`) are counted apart and left out of every other run
  figure: a signing workflow often runs on pull requests with its sign step
  skipped, and such a run still succeeds.
- **A signing key is classified only from what the file says.** The key is
  a key management service only when the `--key` value, written out or set
  in the workflow's own `env`, starts with that service's scheme. A value
  from a secret, a variable or a shell expression reads as `other`, cosign's
  `env://` form reads as `environment_variable`, and no `--key` and no
  `--sk` reads as `keyless`.
- **Review or merge gates enforced outside GitHub** (a bot merge queue such as
  Prow, or comment-driven approval) do not appear as reviews or rules; such a
  repository reads as unreviewed and unprotected. `pull_request_checks`
  reports who merged each pull request (`merged_by`, `merged_by_bot`) and its
  labels, so a reviewer can tell kubernetes' Prow merges (a bot, after `lgtm`
  and `approved` labels) from a person merging their own change.
- **The audit log** is GitHub Enterprise Cloud only; `audit_log` fails with
  that reason on a Free or Team organization, before any call. It is built
  against GitHub's Enterprise Cloud API description and has not yet been run
  against a live audit log.
- **A private vulnerability report could not be staged**: GitHub refuses one
  from an administrator of the repository. Reports are covered by unit tests
  on the documented shape.
- **Required checks are as of collection time.** A pull request merged before a
  requirement changed is judged against today's requirement.
- **Direct pushes are found by commit date.** `history(since:)` filters on the
  commit date, not the push date. A commit made before the window and pushed
  in it is not in `direct_pushes`. Also, the walk along the first-parent line
  stops at the first commit with a commit date before the window, for example
  from a wrong clock or a set date. The commits older than that one on the
  line are not checked, even when they are in the window.
- **GitHub Enterprise Server has not been tested.** These fetchers ran against
  github.com only. Some endpoints are recent (for example
  `fork-pr-contributor-approval`, `artifact-and-log-retention` and
  `immutable-releases`). On a server version that does not have them, the call
  returns 404, and `actions_security` and `release_integrity` fail.

## Free text in the evidence

The evidence holds text that people write: commit subjects, pull request
titles, advisory summaries, change notification sections, deploy key
titles and workflow step names. `image_signing` copies no script text.
From a workflow's `env` it keeps one thing, a signing key's reference, and
only when that is a plain key management service address. A web application firewall can refuse an upload that contains text
such as `../`, `/bin/sh` or `<script`. If an upload fails with a bare 403, look
for this type of text in the file.

## Change records on merged pull requests

With `include_change_records: true`, `pull_request_checks` reports each merged
pull request's change record without keeping its description. Set
`change_record_sections` to the template headings a standalone record must
fill in. Each section reads `filled`, `empty`, `absent`, or `template` when
every line is still one of the template's own prompts. Text under a subheading
counts toward the section it sits in, unless the subheading is itself in
`change_record_sections`. The template is `pull_request_template.md` (or
`PULL_REQUEST_TEMPLATE.md`) in `.github/`, the root or `docs/` of the
repository's default branch. When the repository has none, the same paths are
read in the organization's `.github` repository, if it is public or internal:
GitHub does not apply defaults from a private one. `pull_request_template` and
`pull_request_template_repository` say which file was used. With no template in
either place, only empty and absent sections are caught. Work items are the issues the pull request closes, GitHub issue
links and `#numbers` in the description, and Linear issue links. Each GitHub
reference is looked up once per run: `verified` (an issue, open or closed),
`broken` (no such issue), or `unverified`, with a reason:
`repository_not_readable`, `lookup_denied` (for example another
organization's IP allow list; the run goes on), `lookup_failed` or
`lookup_limit_reached`. Reaching the limit (`max_work_item_lookups`, 2000 per
run) fails the run, because the links after it were not checked. Linear links are always `unverified` with
`linear_not_looked_up`. A Markdown or HTML link is read by its destination, not its
label, so `[#553](https://github.com/other/repo/pull/553)` is not read as
`#553` in this repository, and nothing in a code block or inline code is read
as a link. A pull request link, or a `#number` that turns out
to be a pull request, is listed under `pull_request_references`: it is not a
work item and not a broken link. So
`merged_with_broken_work_item_link` lists links to fix, and
`merged_with_unverified_work_item_link` lists links that need another way to
verify. A pull request is traceable when a work item is verified, or when
every section is filled. Bot-authored pull requests follow the same rule and
are counted separately.

## Cost and run time

Fetchers call the API one request at a time, as GitHub asks of integrations.
`pull_request_checks` reads pull requests (with reviews, labels and checks) and
commits over GraphQL: measured, about 2 points per 50 pull requests and 1 per
50 commits, from GraphQL's own hourly budget. REST would cost three calls per
pull request and one per commit, about 8,400 for 30 days of microsoft/vscode.
A pull request whose reviews (more than 50) or checks (more than 100) overflow
one page is read over REST. Measured: 30 days of microsoft/vscode (1,809
merged pull requests, about 2,500 commits) in 14 minutes; 3 days (247 pull
requests) in 4 REST calls and 14 GraphQL queries. The run fails as
truncated, never partial, beyond `max_pull_requests` or `max_commits`.
`dependabot_alerts` downloads CISA's KEV catalog once per run; set `check_kev:
false` where `cisa.gov` is unreachable.
`actions_security` reads workflow files ten repositories to a GraphQL query and
makes two to four REST calls per repository. `release_integrity` makes one call
per release asset, `deployment_controls` one per production deployment and
one per workflow run that made them, plus a GraphQL query per twenty deployed
commits, and
`audit_log` one per hundred events. `workflow_runs` makes one call per hundred
runs and one per hundred artifacts in each repository. It fails as truncated
beyond `max_runs` or `max_artifacts`. `actions_security` adds one call per
runner group, one more for a group limited to selected repositories, and one
per repository with an OIDC workflow.

## Significant change notifications

`github_significant_change_notifications` is the GitHub side of
`gitlab_significant_change_notifications`. Both use one parser and FedRAMP
schema validator (`fetchers/_lib/fedramp_scn.py`), so one template yields the
same notification on both platforms. Install its template,
[`significant_change.md`](../gitlab/significant_change_notifications/templates/significant_change.md),
as `.github/pull_request_template.md` (or under `.github/PULL_REQUEST_TEMPLATE/`).
A pull request is flagged by ticking `Significant Change — SCN required`, or by
`marker_label`. Set `cert_package_uri` (shared with the paramify VER fetchers) or
`fedramp_cert_package_uri`. Scan `state: open` for transformative changes, which
need notice before they ship. The GitLab fetcher's README describes the parsing.

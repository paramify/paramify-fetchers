# gitlab_project_settings

Records the settings of one GitLab project that control how a change gets to the default branch and to an
environment:

- The merge checks: pipeline must succeed, discussions must be resolved, merge method and squash option.
- The protected branches, and who can push, merge and unprotect.
- The approval settings and the approval rules, with the approvers and the branches of each rule.
- The protected environments, and who can deploy and approve.
- The CI/CD variables: the name and the flags of each. The fetcher never keeps a variable value.

The fetcher collects facts and counts. It does not give a pass or a fail. A validator does that.

## Fanout

The fetcher runs once for each project. Each target is one project, as for the other GitLab fetchers. See
[`../README.md`](../README.md#wiring-into-a-manifest).

```bash
paramify manifest add gitlab_project_settings
paramify manifest add-target gitlab_project_settings \
  project_id=group/example-project \
  url=https://gitlab.example.com \
  --secret api_token=GITLAB_TOKEN
```

## Required env vars

| Var | Source |
|-----|--------|
| `GITLAB_URL` | `target_schema.url` |
| `GITLAB_API_TOKEN` | per-target secret |
| `GITLAB_PROJECT_ID` | `target_schema.project_id` |
| `EVIDENCE_DIR` | runner-set |

## Token

Use a project access token with the `read_api` scope and the **Maintainer** role. The other GitLab fetchers need only
Reporter. This fetcher needs Maintainer, because GitLab gives these calls only to a Maintainer:

| Call | Role | Tier |
|---|---|---|
| `GET /projects/:id` | Reporter | Free |
| `GET /projects/:id/protected_branches` | Reporter | Free |
| `GET /projects/:id/approvals` | Developer (not confirmed) | Premium |
| `GET /projects/:id/approval_rules` | Developer | Premium |
| `GET /projects/:id/merge_request_approval_setting` | Maintainer | Premium |
| `GET /projects/:id/protected_environments` | Maintainer | Premium |
| `GET /projects/:id/variables` | Maintainer | Free |

All calls are read-only.

## Tier or permission?

On the Free tier, GitLab answers 403 or 404 for a Premium call. It gives the same answers to a token that lacks the
role. The status code alone does not tell them apart. The fetcher uses two more facts from `GET /projects/:id`:

- **The tier.** GitLab adds `approvals_before_merge` to the project only when the tier has merge request approvals,
  and `allow_pipeline_trigger_approve_deployment` only when the tier has protected environments. These are in
  `metadata.tier_signals`.
- **The token's role.** `permissions.project_access` and `permissions.group_access` give it. This is in
  `metadata.token_is_maintainer`.

| The tier has the feature | The token is Maintainer | A 403 or 404 reads |
|---|---|---|
| no | yes | `not_available_on_tier`. This is a normal result. |
| yes | no | `failed`: the token lacks permission. |
| yes | yes | `failed`: check the token's scope. A 404 on `merge_request_approval_setting` reads `not_in_this_gitlab_version`. |
| no | no, or not known | `failed`: the fetcher cannot tell which. The reason says so. |

A role from a group shared with the project, or an administrator token, does not show in `permissions`. Both fields
are then null, and `metadata.token_is_maintainer` is null. The fetcher cannot tell, and a refused Premium call fails
the run. Use a project access token to prevent this.

GitLab answers 403 for CI/CD variables and protected environments when CI/CD or the repository is off for the
project, whatever the role. If `builds_access_level` or `repository_access_level` is `disabled` and GitLab refuses
one of these calls, its section reads `ci_cd_disabled`. In the same way, if `repository_access_level` is `disabled`
and GitLab refuses the protected branches call, `protected_branches` reads `repository_disabled`. These are normal
results.

On GitLab.com, the approval rules call checks the instance license, not the project's tier. A Free project on
GitLab.com can therefore return approval rules. A project that moved from Premium to Free also keeps its old rules.
The Free tier does not enforce them. When `metadata.tier_signals.merge_request_approvers` is false, `approval_rules`
reads `not_available_on_tier` and its items are null, even if GitLab returned rules. The reason gives the number of
rules that GitLab returned.

## Output

`gitlab_project_settings_<project>.json` has these sections: `merge_settings`, `protected_branches`,
`approval_settings`, `approval_rules`, `merge_request_approval_setting`, `protected_environments` and `ci_variables`.
Each section has `read_status`, `reason`, and `items` (a list) or `settings` (an object).

- `read_status` is `read`, `failed`, `not_available_on_tier`, `not_in_this_gitlab_version`, `ci_cd_disabled` or
  `repository_disabled`.
- Only `read` has data. Each other status has `items` or `settings` null.
- An empty list is a normal result: the project has none.
- A `failed` section is also in `metadata.api_failures`, and the run exits 1. The fetcher still writes the sections
  that it could read.
- The fetcher starts no call and no rate limit wait after 480 seconds, because the runner stops a fetcher at 600
  seconds. Each call that it did not make reads `failed`. One `TimeBudgetExceeded` entry in `metadata.api_failures`
  covers all of them.

Example record from `approval_rules.items`:

```json
{
  "name": "Security",
  "rule_type": "regular",
  "report_type": null,
  "approvals_required": 2,
  "eligible_approvers": ["reviewer", "lead"],
  "users": ["reviewer"],
  "groups": ["group/release"],
  "contains_hidden_groups": false,
  "applies_to_all_protected_branches": false,
  "protected_branches": ["main"]
}
```

`summary` has counts for a validator, such as `protected_branches_allowing_force_push` and `ci_variables_protected`.
A count is null when its section is not `read`. The `fetcher.yaml` instructions list each field.

### Notes

- `merge_requests_author_approval: true` means that the author **can** approve their own merge request.
- `approvals_before_merge` and `require_password_to_approve` are deprecated by GitLab. The fetcher keeps them as
  GitLab returns them. `require_reauthentication_to_approve` is from GitLab 17.1.
- On the Free tier, a protected branch has no `user_id`, `group_id`, `inherited` or `unprotect_access_levels`. These
  read null.
- `hidden` is from GitLab 17.4. On an earlier version, it reads null.
- Of a CI/CD variable, the fetcher keeps only `key`, `variable_type`, `protected`, `masked`, `hidden`, `raw` and
  `environment_scope`. It does not keep `value` or `description`. When the variables call fails, the reason has only
  the status code, not GitLab's answer.
- Only the project's own CI/CD variables are read. Group and instance variables are not.
- Only the project's own protected environments are read. A group can also protect an environment tier, such as
  production. The project call does not return that rule, so `protected_environments` can be 0 when the group
  protects production.
- In a protected branch name, GitLab reads only `*` as a wildcard. `default_branch_protected` does the same: `?` and
  `[ ]` are plain characters.

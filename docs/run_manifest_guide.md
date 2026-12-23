# Building a run manifest with `paramify manifest`

A run manifest says which fetchers to run and wires up each one's secrets,
targets, and config. The `paramify manifest` commands write it for you and
re-check it after every edit, listing whatever still stops it running. Then
`paramify validate` and `paramify doctor` confirm it's ready. This guide builds
`manifests/daily.yaml` with three fetchers, each needing a different kind of
wiring.

![Flow: create the manifest and add fetchers, close each gap the builder reports, then validate, preflight with doctor, and set the variables](img/run_manifest/flow.svg)

**You need:** [the repo installed](../README.md#install). No credentials
until [step 6](#6-set-the-variables-and-check-again).

**Or ask your AI agent.** Its `wire-manifest` skill reads each fetcher's
contract, shows you these same commands, and runs them when you say so
([AI agent setup](../README.md#drive-it-with-an-ai-agent)).

---

## 1. Start a manifest

`manifest new` creates the file under `manifests/`, where `paramify manifests`
and the TUI find it. Keep one per kind of run, such as daily evidence or a
weekly scan. **Pass `-f daily` to every later command.**

![paramify manifest new daily creates manifests/daily.yaml, and manifest show prints its empty fetchers list](img/run_manifest/01-new.png)

<details><summary>Copy the commands</summary>

```bash
paramify manifest new daily
paramify manifest show -f daily
```
</details>

## 2. Add a fetcher and close what it reports

`manifest add` saves the entry and lists what stops it running. Okta needs two
secrets. `set-secret` takes the name of the environment variable that will
hold each one, never the value, and you pick the name. When nothing is
missing, the builder prints only `Wrote`.

![Adding okta_phishing_resistant_mfa reports two missing secrets; each set-secret clears one, and the last prints only Wrote](img/run_manifest/02-okta.png)

<details><summary>Copy the commands</summary>

```bash
paramify manifest add okta_phishing_resistant_mfa -f daily
paramify manifest set-secret okta_phishing_resistant_mfa api_token OKTA_API_TOKEN -f daily
paramify manifest set-secret okta_phishing_resistant_mfa org_url OKTA_ORG_URL -f daily
```
</details>

## 3. Fan out with targets

GitLab runs once per project, so it reports missing targets until you add
them. Each `add-target` takes one project's fields, plus its own token with
`--secret`. **The token belongs to the target, not the entry:**
`paramify describe` doesn't say so (its `--json` shows `per_target: true`),
and `set-secret` leaves every target still missing it.

![Adding gitlab_project_summary reports no targets; two add-target commands, each with its own token, clear it](img/run_manifest/03-targets.png)

<details><summary>Copy the commands</summary>

```bash
paramify manifest add gitlab_project_summary -f daily
paramify manifest add-target gitlab_project_summary project_id=<first group/project> url=https://<your GitLab host> --secret api_token=GITLAB_TOKEN_1 -f daily
paramify manifest add-target gitlab_project_summary project_id=<second group/project> url=https://<your GitLab host> --secret api_token=GITLAB_TOKEN_2 -f daily
```
</details>

A fetcher whose target fields are all optional, like every AWS fetcher, needs
no targets. It collects wherever it runs.

Targets run one after another. To run several at once, set `concurrency` on
the entry. Results, envelopes and `_run_metadata.json` keep target order, and a
file name two targets share still fails the later target. Live output lines
start with the target, such as `[profile=prod, region=us-east-1]`.

```yaml
run:
  fetchers:
  - use: aws_inspector_ecr_findings
    concurrency: 6          # 1 to 32; default 1
    targets:
    - {profile: prod, region: us-east-1}
    - {profile: prod, region: us-west-2}
```

Each concurrent target writes to its own staging directory, which is then moved
into the run directory. So a fetcher cannot read or delete another target's
files while it runs. A fetcher's "Evidence saved to …" line names its staging
directory, which is removed when the entry ends; look for the file in the run
directory instead.

Entries run one after another, even when they call different services. To run
the entries of different categories at the same time, set `concurrent_categories`
under `run` to how many categories may run at once:

```yaml
run:
  concurrent_categories: 2   # default 1
  fetchers:
  - use: aws_guard_duty
  - use: aws_config_monitoring
  - use: qualys_scan_coverage
```

Each category's entries still run one after another, in manifest order, since
they share one service's rate limits; here the Qualys entry runs alongside the
two AWS entries. With more categories than `concurrent_categories`, the rest
wait for a free slot and start in the order they first appear in the manifest.
Comparators run last, after every fetcher. The run comes out
as a serial run leaves it: output lines, events, envelopes and
`_run_metadata.json` keep manifest order, and a file name two entries share
still fails the later entry. A later entry's output is printed once every entry
before it is done. At most one entry per category runs at a time, plus its
targets when it sets `concurrency`. Like concurrent targets, each entry writes
to its own staging directory until its turn comes.

## 4. Set shared config once

Wiz needs its API endpoint, which all Wiz fetchers share. `set-platform-config`
writes it under `platforms.wiz`, so every Wiz fetcher in the manifest inherits
it. A `set-config` on one fetcher overrides it. Pattern lists, such as Azure's
resource exclusions, take `manifest exclude` instead; resource inclusions take
`set-platform-config`
([pattern lists](config_injection_guide.md#5-leave-resources-out-of-scope)).

![Adding wiz_cloud_configuration_posture reports a required config key and two secrets; set-platform-config and two set-secret commands clear them](img/run_manifest/04-platform-config.png)

<details><summary>Copy the commands</summary>

```bash
paramify manifest add wiz_cloud_configuration_posture -f daily
paramify manifest set-platform-config wiz api_endpoint_url=<your Wiz API endpoint URL> -f daily
paramify manifest set-secret wiz_cloud_configuration_posture client_id WIZ_CLIENT_ID -f daily
paramify manifest set-secret wiz_cloud_configuration_posture client_secret WIZ_CLIENT_SECRET -f daily
```
</details>

That was the last gap. The manifest now reads:

```yaml
run:
  output_dir: ./evidence
  fetchers:
  - use: okta_phishing_resistant_mfa
    secrets:
      api_token: ${env:OKTA_API_TOKEN}
      org_url: ${env:OKTA_ORG_URL}
  - use: gitlab_project_summary
    targets:
    - project_id: group/api
      url: https://gitlab.example.com
      secrets:
        api_token: ${env:GITLAB_TOKEN_1}
    - project_id: group/infra
      url: https://gitlab.example.com
      secrets:
        api_token: ${env:GITLAB_TOKEN_2}
  - use: wiz_cloud_configuration_posture
    secrets:
      client_id: ${env:WIZ_CLIENT_ID}
      client_secret: ${env:WIZ_CLIENT_SECRET}
  platforms:
    wiz:
      config:
        api_endpoint_url: https://api.us2.app.wiz.us/graphql
```

## 5. Validate, then preflight

`validate` checks the wiring against each fetcher's contract. `doctor` also
checks the CLIs each category needs and whether every variable the manifest
names holds a value ([doctor's checks](cli_guide.md#preflight-with-paramify-doctor)). None is
set yet:

![paramify validate says OK; paramify doctor finds curl and jq but lists all six variables as missing, and ends with Issues found](img/run_manifest/05-doctor-missing.png)

<details><summary>Copy the commands</summary>

```bash
paramify validate daily
paramify doctor daily
```
</details>

## 6. Set the variables and check again

Put the values in the environment that runs the fetchers: a shell for a local
run, or your secret manager or CI in a deployment
([deploying](../deploy/README.md)). Doctor checks that each value is set,
not that it works, so these example values pass.

![Three export lines with example values, then paramify doctor showing every fetcher's variables present and ending with All good](img/run_manifest/06-doctor-ok.png)

<details><summary>Copy the commands</summary>

```bash
export OKTA_API_TOKEN=<token> OKTA_ORG_URL=https://<your-org>.okta.com
export GITLAB_TOKEN_1=<token> GITLAB_TOKEN_2=<token>
export WIZ_CLIENT_ID=<client id> WIZ_CLIENT_SECRET=<client secret>
paramify doctor daily
```
</details>

The manifest is runnable. Next: [run it, then upload](cli_guide.md#collect-then-upload).

### Choose the validators each fetcher tracks

By default an entry tracks every Paramify-made validator for its evidence set
and none of the community-made ones. To change that, open the TUI's
**Validators** view of the **Results** tab (keys `3`, then `]`), pick a fetcher, and tick or untick validators
with `space`. `enter` shows a validator's regex and rules. The tab writes the
exact list to the entry:

```yaml
  - use: fedramp_marketplace_vendor_certification_status
    validators: [collection_succeeded, fedramp_feed_fresh, fedramp_vendor_certified]
```

Delete the `validators:` line (or press `a` in the view) to go back to the
defaults. The Paramify tab's counts and `paramify validators sync -m` only
cover tracked validators. Untracking doesn't remove anything from Paramify.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `no such manifest: …` | `-f` is missing (the default is `./manifest.yaml`) or misspelled. The error lists the manifests it found. |
| `Not created: …/daily.yaml` | It already exists. Keep editing it with `-f daily`. |
| `entry[0] uses unknown fetcher` | The typo was saved. `paramify manifest remove <typo> -f daily`, then add the name `paramify list` shows. |
| `reads <input>, which is not in the manifest` | A [comparator](comparators.md#inputs) reads that fetcher's evidence from the same run. `paramify manifest add <input> -f daily`. Adding a comparator adds its inputs, and the run takes every fetcher before any comparator. |
| `target[0] missing per_target secret` | `paramify manifest set-target <fetcher> 0 <every field> --secret api_token=<VAR> -f daily`. It replaces the whole target, so pass every field. |
| `does not support targets but manifest has targets[]` | That fetcher runs once. `paramify manifest remove-target <fetcher> 0 -f daily`. |
| `Not written: refusing to write schema-invalid manifest` | Usually a lowercase variable name. Use uppercase letters, digits, and `_`. |
| `no assessment_id set` or `no close_cycle set` | It's an issue-report fetcher. `paramify assessments select <fetcher> -f daily` picks the assessment by name, then asks the close policy ([choosing a close policy](pipelines_guide.md#2-point-it-at-an-assessment)). |
| A `paramify_*` fetcher reports missing targets | Its targets are Paramify programs. `paramify programs target -f daily` writes them by name. |
| Doctor says a CLI is `not found on PATH` | Install it ([install](../README.md#install)). |
| Doctor lists a variable as `missing` that's in `.env` | `run` and `doctor` read only the `.env` at the repo root. They skip a line with no value after `=`. Put the value on that line, or move the line to the repo-root `.env`. |
| `git add` says the manifest is ignored | `.gitignore` has `manifests/*`, despite its comment. Use `git add -f`. The file holds no secret values. |

**More detail:** [config, secrets and passthrough](config_injection_guide.md) ·
[example manifests](../examples/)

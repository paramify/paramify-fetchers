# Giving a fetcher its config and secrets

A fetcher doesn't inherit your shell's environment. The runner injects its
config and secrets from your manifest. This guide builds
[`examples/with_platform_config.yaml`](../examples/with_platform_config.yaml)
and runs it.

![Keys declared in the repo, values you set in the manifest, and paramify run merging them into the only env vars the fetcher sees](img/config_injection/flow.svg)

**You need:** [the repo installed](../README.md#install)

---

## 1. Look up the keys

`describe` lists a fetcher's config and secrets with their env vars. Platform
keys and defaults live in category files, like
[`rippling.yaml`](../fetchers/_categories/rippling.yaml).

![describe shows exclude_aws_managed_roles as boolean config and api_token as a required Rippling secret](img/config_injection/01-keys.png)

<details><summary>Copy the commands</summary>

```bash
paramify describe aws_iam_roles | grep -A2 config
paramify describe rippling_all_employees
```
</details>

## 2. Set the values

Platform config covers a category. An entry's `config` overrides it.
`set-secret` stores an env var name, never the value. AWS already passes both
passthrough variables, so `set-passthrough` here only shows the syntax.

![The manifest builder writing each value, flagging the missing api_token secret until set-secret runs](img/config_injection/02-manifest.png)

<details><summary>Copy the commands</summary>

```bash
paramify manifest init -f config.yaml
paramify manifest add aws_iam_roles -f config.yaml
paramify manifest add rippling_all_employees -f config.yaml
paramify manifest set-platform-config rippling page_size=250 -f config.yaml
paramify manifest set-config aws_iam_roles exclude_aws_managed_roles=true -f config.yaml
paramify manifest add-target aws_iam_roles profile=gov_readonly -f config.yaml
paramify manifest set-passthrough aws AWS_WEB_IDENTITY_TOKEN_FILE AWS_ROLE_ARN -f config.yaml
paramify manifest set-secret rippling_all_employees api_token RIPPLING_API_TOKEN -f config.yaml
```
</details>

**`validate` checks key names.** A key no fetcher takes fails it, with a
did-you-mean hint.

A string config field can also be `${env:VAR}`, read from the environment at
run time. If `VAR` is unset or empty, the next value down applies (platform
config, then the default), and the run prints a note. Integer and boolean
fields don't take `${env:VAR}`, and `manifest` and `validate` refuse one there.
String target fields and pattern lists take one too. An unset or empty target
fails; an unset, empty or `none` pattern list holds no patterns, with a note.
See [step 6](#6-keep-identifying-values-out-of-the-manifest).

The reference must be the whole value: `qa.* ${env:VAR}` is refused. So is a
reference to a variable whose name looks like a credential's (it contains
`SECRET`, `TOKEN`, `PASSWORD`, `PASSWD`, `CREDENTIAL`, `PRIVATE_KEY` or
`CONNECTION_STRING`, or has a `KEY`, `KEYS`, `APIKEY`, `PAT`, `PASS`, `PWD` or
`SAS` part, such as `DATADOG_API_KEY`), and, by `validate` and the run, a
reference to any variable that holds a secret: one a fetcher or category in the
catalog declares, or one a `secrets:` reference anywhere in the manifest reads.
The run masks the value it reads out of the fetcher's logs and the run metadata,
but a fetcher may still write it into its evidence. A
[pattern list](#5-leave-resources-out-of-scope) reaches a fetcher only from
the manifest or a reference there, never from a variable of the fetcher's own
in `.env` or the shell.

## 3. Check it

It matches the worked example.

![manifest show printing both entries and the platforms block, then validate reporting OK](img/config_injection/03-validate.png)

<details><summary>Copy the commands</summary>

```bash
paramify manifest show -f config.yaml
paramify validate config.yaml
```
</details>

## 4. Run it

Both entries fail with a fake token, but Rippling's evidence shows
`limit=250`, not the default 100.

![paramify run failing both entries, then the Rippling evidence's error URL carrying limit=250](img/config_injection/04-run.png)

<details><summary>Copy the commands</summary>

```bash
RIPPLING_API_TOKEN=fake-token paramify run config.yaml
paramify evidence evidence/run-<timestamp>/rippling_all_employees.json
```
</details>

## 5. Leave resources out of scope

Some fields are pattern lists, such as Azure's `resource_exclusions`.
`manifest exclude` adds a pattern, with a reason if you give one, to the list
whose prefixes take it. A category list reaches every entry that declares the
field, and `validate` names them. An entry's own list replaces it.

![manifest exclude adds two patterns with reasons to platforms.azure; validate notes the list applies to azure_key_vault_configuration and is not a setting of azure_defender_plans](img/config_injection/05-exclude.png)

<details><summary>Copy the commands</summary>

```bash
paramify manifest exclude azure location:regioneast --reason "Region outside the authorization boundary" -f scope.yaml
paramify manifest exclude azure "rg:rg-sandbox-*" --reason "Developer sandboxes" -f scope.yaml
paramify validate scope.yaml
```
</details>

To name what is in scope instead, set Azure's `resource_inclusions`, mainly by
tag: `tag:Boundary=FedRAMP`, or `tag:Boundary` for any value. Exclusions take
`tag:` too, and win. Only a resource's own tags count: a key vault key, a
storage container or a diagnostic setting goes with the resource it belongs to.
A grant, lock or policy on a resource group or the subscription stays while it
holds an in-scope resource, and one on a management group always stays. Under
`rg:` inclusions alone, one on the subscription always stays too, with no read.
A `location:` inclusion judges a record with no region, such as a Defender
finding, by the region of the resource it is about; a global resource, such as
a private DNS zone, matches only `location:global`.
Tag names and values compare without case, though Azure treats values as
case-sensitive: `tag:Env=prod` also matches `Prod`. Double-quote a tag name or
value that holds a space, comma, `=` or `:`. A value takes `*` globs; a name
doesn't, so `*` in a name matches only a `*`.
`manifest exclude` never adds to this list; set it with `set-platform-config`,
or with reasons in the TUI or the manifest. Tags come from one Resource Graph
read per subscription; if it fails, the run fails and writes no evidence. A
resource Resource Graph doesn't return (deleted, or newer than the read) stays
in scope and is counted in `scope_not_found_resources`. Resources left out are
listed with the reason `not_included`.

<details><summary>Copy the commands</summary>

```bash
paramify manifest set-platform-config azure 'resource_inclusions=tag:Boundary=FedRAMP,tag:"Cost Center"=Shared' -f scope.yaml
paramify manifest exclude azure tag:Scope=Out --reason "Tagged out by its owner" -f scope.yaml
paramify validate scope.yaml
```
</details>

Front Door and DNS `scope_exclusions` take different patterns, so set them on
each fetcher. `azure_devops_work_items` takes `changeset_inclusions` the other
way round: `path:$/ProjectA/Production` names a TFVC path whose linked
changesets are in scope, set with `manifest set-config`. The TUI edits an
entry's lists too (`e`), one `pattern  # reason` per line. Each evidence file
records the patterns and reasons its fetcher received in
[`metadata.config_patterns`](envelope_guide.md#2-read-its-envelope).
Full samples: [`azure_scope_exclusions.yaml`](../examples/azure_scope_exclusions.yaml),
[`azure_resource_inclusions.yaml`](../examples/azure_resource_inclusions.yaml).

## 6. Keep identifying values out of the manifest

A manifest can be safe to publish: it says which fetchers run and how, and the
values that identify an environment (subscription ids, resource group names,
tags) live in the private `.env` as `${env:VAR}` references.

- **A pattern list** can be one reference as its whole value. The variable
  holds the patterns comma-separated, in the same grammar, quoted tags included,
  with no reasons. A list mixing patterns and references is refused.
- **A string target field** can be one reference too, such as a subscription id.

```yaml
# manifest
run:
  platforms:
    azure:
      config:
        resource_exclusions: ${env:BOUNDARY_EXCLUSIONS}
  fetchers:
    - use: azure_resource_inventory
      targets:
        - subscription_id: ${env:AZURE_SUBSCRIPTION_PRODUCTION}
```

```bash
# .env
BOUNDARY_EXCLUSIONS=location:regioneast,rg:rg-sandbox-*,tag:"Cost Center"=Shared
AZURE_SUBSCRIPTION_PRODUCTION=00000000-0000-0000-0000-000000000001
```

Name your own variable, not the one the fetcher reads (`describe` lists that
as `env=`): the runner sets that one for the fetcher itself.

**A pattern list whose variable is unset, empty or `none` has no patterns,**
just like an empty list in the manifest. `validate` and the run each print a
note that says which, such as
`resource_exclusions: no patterns (${env:BOUNDARY_EXCLUSIONS} is unset)`.
That run goes ahead with no patterns, so a variable that never arrived, such
as a missing CI secret or an unset compose `${X}`, shows only there and in the
evidence: each file records the state in
[`metadata.config_patterns_unread`](envelope_guide.md#2-read-its-envelope),
such as `{"resource_exclusions": "unset"}`. Write `VAR=none` to say
"no patterns" on purpose; it's recorded as `none`. `paramify env --write`
writes a pattern list's line commented out, so it means no patterns until
you fill it in.

**A target's variable must be set.** If it's unset or empty, `validate` names
it and the run fails that target.

Neither kind may read a secret's variable, but only names that look like a
credential's and the secrets the catalog or the manifest's `secrets:` declare
are refused. A secret kept under a plain name, such as `DB_DSN`, isn't caught,
so don't point a reference at one.

**To check a manifest without its values,** such as one you were sent, run
`paramify validate --structure`. It reads no `.env` and no variable, so an
unset reference isn't an error. It still refuses a malformed or partial
reference, a list that mixes patterns and a reference, and a secret's or
credential-like variable. With `--online` as well, it still reads the API
token, and so `.env`. Without the flag, `validate` reads each reference as the
run does.

`validate`, `doctor`, the `manifest` commands, the manifest list, the update
check and the TUI read `.env` as the run does,
and check what a variable holds with the same rules as a list in the manifest.
A non-empty variable exported in the shell wins over the same name in `.env`;
an empty export doesn't, and `.env` fills it. A value you clear in `.env`
stops applying at the next check, even in a TUI session left open. `manifest exclude` and
`unexclude` refuse a referenced list, and the TUI shows it read-only: edit the
variable in `.env`. An entry's own list, written out or a reference, still
replaces the platform's, even when it has no patterns. In
`metadata.config_patterns`, a pattern read from a reference has the source
`env`.

The values stay out of the manifest file, but run logs and evidence metadata
still show them, so treat logs as private.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `Secret reference ${env:…} could not be resolved` | Export that variable in the shell that runs `paramify`. |
| `NOTE target selects AWS_PROFILE; ignored ambient credentials …` | Expected: a target's `profile:` overrides static AWS keys. Remove it to use them. |
| `has the unknown prefix …` or `needs one of the prefixes …` | That list doesn't take the pattern. `paramify describe <fetcher>` shows what each list takes. |
| `no patterns (${env:VAR} is unset)` or `is empty` when the list should have patterns | Set `VAR` in `.env` or the environment, comma-separated. |
| `reads ${env:VAR}, which is unset or empty` (a target) | Set `VAR` in `.env` or the environment. |
| `a pattern list is its patterns or one ${env:VAR} reference …, not both` | Move every pattern into the variable, or write them all in the manifest. |
| `reads ${env:VAR}, so its patterns are kept in .env` from `manifest exclude` | Edit `VAR` in `.env`; paramify doesn't edit it. |
| `resource inclusion pattern … matched nothing`, or `no … are in scope` | Check the tag's name and value on the resources; `resource_inclusion_patterns_unmatched` lists the patterns that matched nothing. |
| `resourcegraph.resources (tags in subscription …)` failed, no evidence written | The credential can't query Resource Graph there, or can't see the subscription (`returned no row for subscription`). A `tag:` pattern or an inclusion needs Reader on every subscription whose resources it judges. |
| `resource scope` failed: `… of unknown scope` | A record with no id, or one outside any subscription, couldn't be judged by `tag:`; `scope_unknown_<kind>s` counts them. |
| `a comparator ignores platforms.<category>.config` | A [comparator](comparators.md#how-the-runner-runs-one) gets none of its category's config, secrets or passthrough env. Set its own config on its entry with `paramify manifest set-config`. |

**More detail:** [shared platform config](run_manifest_guide.md#4-set-shared-config-once)

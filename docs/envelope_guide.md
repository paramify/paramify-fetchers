# Reading an evidence envelope

The runner wraps every evidence file in an envelope. `metadata` records which
fetcher ran, when, against what, and whether it worked. `payload` is the
fetcher's own output, untouched. Here you run a credential-free demo fetcher,
read its envelope, spot a failed one, and find the same file in Paramify.

![Flow: paramify run writes raw JSON and the runner wraps it; paramify runs and paramify evidence read the envelope's keys; paramify upload sends it, and the artifact's JSON in Paramify is the same envelope](img/envelope/flow.svg)

**You need:** [the repo installed](../README.md#install)

---

## 1. Run the demo fetcher

`demo_hello` writes synthetic evidence with no credentials or network access.

![paramify run examples/demo.yaml: demo_hello finishes OK and the run lands in evidence/run-<timestamp>/](img/envelope/01-run.png)

<details><summary>Copy the command</summary>

```bash
paramify run examples/demo.yaml
```
</details>

## 2. Read its envelope

`paramify evidence` prints the `metadata` the runner added, then the `payload`
(cut off here).

![paramify evidence on demo_hello.json: enveloped True, then metadata with run_id, target null, status success, exit_code 0, and evidence_set EVD-DEMO-HELLO](img/envelope/02-evidence.png)

<details><summary>Copy the command</summary>

```bash
paramify evidence evidence/run-*/demo_hello.json
```
</details>

The keys worth checking:

| Key | Tells you |
|---|---|
| `status`, `exit_code` | Whether collection worked |
| `run_id`, `collected_at` | Which run, and when |
| `target` | The project, account, or page a fan-out fetcher ran against; `null` otherwise |
| `evidence_set` | The Paramify evidence set it uploads to |
| `inputs` | On a [comparator](comparators_guide.md#6-read-the-verdicts) only: the files from this run it compared |
| `config_patterns` | Only when the fetcher received a [pattern list](config_injection_guide.md#5-leave-resources-out-of-scope): each pattern, its reason, and whether the entry, the platform, the field's default or an `${env:VAR}` reference (`env`) set it |
| `config_patterns_unread` | Only when a pattern list's [`${env:VAR}` reference](config_injection_guide.md#6-keep-identifying-values-out-of-the-manifest) held no patterns: per field, `unset`, `empty` or `none` (no patterns on purpose). The fetcher got an empty list |
| `code_commit`, `code_local_commits`, `code_dirty` | Which code ran: the newest commit under it that is on [github.com/paramify/paramify-fetchers](https://github.com/paramify/paramify-fetchers), how many local commits on top touch `fetchers/`, `comparators/` or `framework/`, and whether those folders held uncommitted changes or files not in git, ignored ones included. `code_tag` is added on an exact release. The artifact's note carries the same as `code=<commit>[+N][-dirty]`. When the code has changed since it was stamped, `code_commit` is `unknown` and `code_dirty` is `true` ([code stamp](#stamp-your-runs-with-the-code-that-ran)) |

## 3. Spot a failed collection

`paramify runs` flags a run with failures, but `paramify run` only prints
`FAIL`, so open the file. It's still enveloped, with `status: failed`, the
reason in `error`, and often an `error_code`. Here, a status-page fetcher's URL
lacks `https://`.

![paramify runs shows one run ok and an older one with failures; paramify evidence on the failed file shows its target, status failed, exit_code 1, error, and error_code bad_config](img/envelope/03-failed.png)

<details><summary>Copy the commands</summary>

```bash
paramify runs
paramify evidence evidence/run-<run_id>/<file>.json
```
</details>

## 4. Preview the upload

`--dry-run` names the evidence set each file goes to, without calling Paramify.
Drop the flag to upload ([upload details](cli_guide.md#collect-then-upload)).
The demo creates a *Demo — Synthetic MFA Policy* set in your workspace.

![paramify upload --dry-run: demo_hello.json would go to set EVD-DEMO-HELLO on production](img/envelope/04-upload-dry-run.png)

<details><summary>Copy the command</summary>

```bash
paramify upload --dry-run
```
</details>

## 5. Find it in Paramify

Go to **Implementation → Evidence Sets** and open *Demo — Synthetic MFA Policy*.
On the **Artifacts** tab, click the artifact's name. Its JSON is the whole
envelope from step 2, because that's what the uploader sends by default
([`artifact_payload`](../uploaders/paramify_evidence/README.md#config---config-optional)).

![The demo artifact opened from the Artifacts tab: its JSON shows schema_version, metadata with run_id, status success and evidence_set EVD-DEMO-HELLO, then the payload](img/envelope/app-01-artifact-json.png)

---

## Stamp your runs with the code that ran

`install.sh` and `paramify update` work out the `code_*` keys from git and store
them in `framework/_code_stamp.json`, which git ignores. A run never calls git. It
reads the stored stamp and checks a fingerprint of `fetchers/`, `comparators/` and
`framework/` against it:

| The code | `code_commit` | `code_local_commits` | `code_dirty` | Note |
|---|---|---|---|---|
| Same as when it was stamped | the commit | a count | `true` or `false` | `code=<commit>[+N][-dirty]` |
| Changed since, or run by another clone's `paramify` | `unknown` | `unknown` | `true` | `code=unknown-dirty` |
| Never stamped, or the stamp can't be read | `unknown` | `unknown` | `unknown` | `code=unknown` |

**After you change the code yourself** (a `git pull`, a commit, an edited
fetcher), stamp it again:

```bash
python3 framework/code_stamp.py --write
```

**In a pipeline that checks out a private copy**, run that command after the
checkout and before `paramify run`. Git needs our repo as `upstream`
([step 2 of the private copy guide](private_mirror_guide.md#2-point-it-at-paramifys-repo))
and the full history (in Azure Pipelines, `fetchDepth: 0`). Your own commits are
counted, never named.

**Where there is no git**, set `PARAMIFY_CODE_STAMP` to the line that
`python3 -I framework/code_stamp.py` prints in the clone the code came from. It
wins over the file, and it's checked against the code in the same way, so a value
left over from an older release reads as changed.

## Troubleshooting

| Symptom | Fix |
|---|---|
| A fetcher shows `FAIL` but wrote no file | It failed before writing, so there's no envelope. Read its `stderr_tail` in the run's `_run_metadata.json`. |
| A failed file was uploaded | That's the default, and the artifact's note records `status=failed`. To skip them, set `skip_failed: true` in the [upload config](../uploaders/paramify_evidence/README.md#config---config-optional). |
| Upload says `missing/incomplete evidence_set` | The fetcher's `fetcher.yaml` has no `evidence_set` block. Add one ([`fetcher.yaml` setup](authoring_fetcher_guide.md#2-fill-in-fetcheryaml)). |
| Upload says `not envelope-wrapped`, or the file shows `enveloped: False` | The file predates the envelope or wasn't written by the runner. Collect it again. |
| Runner logs `cannot read as JSON` or `cannot serialize as JSON` | Check the fetcher's output and manifest target values. `NaN`, `Infinity` and `-Infinity` are not JSON numbers. The runner preserves the original file and skips wrapping it; it does not replace the value with zero or null. Other files continue through the existing per-file handling. Fix the producer or target configuration and collect again. |
| `paramify run` prints `code stamp unknown: …`, and `code_commit` says `unknown` | The note says why. `the code has changed since it was stamped`, or no stamp yet: [stamp it again](#stamp-your-runs-with-the-code-that-ran). In a container, [rebuild the image](../deploy/README.md#2-build) with `PARAMIFY_CODE_STAMP`. If `python3 framework/code_stamp.py --write` warns that no remote is `github.com/paramify/paramify-fetchers`, add ours as `upstream` and fetch. |
| `Got unexpected extra argument(s)` on a `run-*` path | The glob matched more than one run. Name the run directory. |

**More detail:** [the schema](../framework/schemas/envelope_schema.json) ·
[how evidence maps to Paramify](../uploaders/paramify_evidence/README.md#how-evidence-maps-to-paramify)

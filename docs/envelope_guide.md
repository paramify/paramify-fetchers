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
| `code_commit`, `code_local_commits`, `code_dirty` | Which code ran: the newest commit under it that is on [github.com/paramify/paramify-fetchers](https://github.com/paramify/paramify-fetchers), how many local commits on top touch `fetchers/`, `comparators/` or `framework/`, and whether those folders held uncommitted or untracked files. `code_tag` is added when the run was exactly a release. The artifact's note carries the same as `code=<commit>[+N][-dirty]`. Each is `unknown` when the runner can't tell |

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

## Stamp runs from a private copy

The `code_*` keys name a commit in our public repo. Git can't find it in a
private copy with no remote pointing there, such as a pipeline checkout of your
own repo, so the keys say `unknown`. Fix it one of two ways.

**Fetch our repo as `upstream` (better).** Run the commands in
[step 2 of the private copy guide](private_mirror_guide.md#2-point-it-at-paramifys-repo)
in the checkout before `paramify run`. The checkout needs its full history: in
Azure Pipelines, set `fetchDepth: 0`. Git then works out the commit on every run
and counts your own commits on top.

**Or set `PARAMIFY_CODE_STAMP`.** Get the value from a fresh, full clone of our
public repo at the release your copy is built on, not from your copy. The
release has to include `framework/code_stamp.py`:

```bash
git clone --branch <release-tag> https://github.com/paramify/paramify-fetchers.git paramify-public
python3 -I paramify-public/framework/code_stamp.py
```

It prints one line of JSON. Set that line, unchanged, as `PARAMIFY_CODE_STAMP`
in the environment that runs `paramify run`:

```json
{"code_commit": "<40-character commit>", "code_local_commits": 0, "code_dirty": false, "code_tag": "<release-tag>"}
```

- **Update it with every upgrade.** Nothing checks it against your code. If you
  merge a new release and leave the old value, your evidence names the old commit.
  The same goes for a shallow clone of our public repo that isn't exactly at a
  release tag: git can't tell there, so an old value is used.
- **It doesn't count your own commits.** If you changed `fetchers/`,
  `comparators/` or `framework/`, use `upstream`; with the variable, the evidence
  says `code_local_commits: 0`.
- **Git still wins** when it can tell. When it can't, uncommitted changes it sees in
  those folders still set `code_dirty: true`. If it couldn't look (git isn't
  installed, timed out or refused the repo), `code_dirty` is `unknown`, unless the
  variable says `true`.

When the variable was used, `code` in the run's `_run_metadata.json` has
`"source": "PARAMIFY_CODE_STAMP"`. That file is never uploaded.

## Troubleshooting

| Symptom | Fix |
|---|---|
| A fetcher shows `FAIL` but wrote no file | It failed before writing, so there's no envelope. Read its `stderr_tail` in the run's `_run_metadata.json`. |
| A failed file was uploaded | That's the default, and the artifact's note records `status=failed`. To skip them, set `skip_failed: true` in the [upload config](../uploaders/paramify_evidence/README.md#config---config-optional). |
| Upload says `missing/incomplete evidence_set` | The fetcher's `fetcher.yaml` has no `evidence_set` block. Add one ([`fetcher.yaml` setup](authoring_fetcher_guide.md#2-fill-in-fetcheryaml)). |
| Upload says `not envelope-wrapped`, or the file shows `enveloped: False` | The file predates the envelope or wasn't written by the runner. Collect it again. |
| Runner logs `cannot read as JSON` or `cannot serialize as JSON` | Check the fetcher's output and manifest target values. `NaN`, `Infinity` and `-Infinity` are not JSON numbers. The runner preserves the original file and skips wrapping it; it does not replace the value with zero or null. Other files continue through the existing per-file handling. Fix the producer or target configuration and collect again. |
| `paramify run` prints `code stamp unknown: …`, and the `code_*` keys say `unknown` | The runner couldn't tell which code ran; the note says why. No `.git`: a container built without `PARAMIFY_CODE_STAMP`, or a copy of the code. No remote points at `github.com/paramify/paramify-fetchers`: add one and fetch, or set `PARAMIFY_CODE_STAMP` ([private copies](#stamp-runs-from-a-private-copy)). `PARAMIFY_CODE_STAMP is not a code stamp`: the variable is set but its value isn't the JSON shown there. |
| `Got unexpected extra argument(s)` on a `run-*` path | The glob matched more than one run. Name the run directory. |

**More detail:** [the schema](../framework/schemas/envelope_schema.json) ·
[how evidence maps to Paramify](../uploaders/paramify_evidence/README.md#how-evidence-maps-to-paramify)

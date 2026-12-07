# Publishing a run to Paramify with `paramify upload`

`paramify upload` sends a completed run's evidence to Paramify. It sends the
files of each fetcher entry as one batch on that fetcher's evidence set. The
upload creates the set the first time it sees it. You can then sync each
fetcher's script and validators to the same set, and check the evidence in the
app. When the workspace cannot use batches, the upload sends each file direct,
as it did before batches. See
[When a batch cannot be used](#when-a-batch-cannot-be-used).

![Flow: an API key and a completed run, then preview, upload, and the optional syncs, then check the evidence set and its JSON in Paramify](img/uploader/flow.svg)

**You need:** [the repo installed](../README.md#install) ·
[a completed run](cli_guide.md#collect-then-upload) · a Paramify account that
can create API keys. In the TUI, the **Paramify** tab shows what each fetcher in the
manifest has in Paramify, the same table as
[`paramify status`](cli_guide.md#check-the-setup-in-paramify). From there, `s`
syncs the scripts, `v` syncs the validators and `u` uploads the newest run. The
**Pipelines** tab sends scan reports
([TUI walkthrough](https://support.paramify.com/hc/en-us/articles/55867428958355-Setup-Fetchers)).

---

## 1. Set your API key

Create a key with the permissions in
[API key setup](../uploaders/paramify_evidence/README.md#paramify-api-key)
([help-center steps](https://support.paramify.com/hc/en-us/articles/43292803890451-Create-a-Paramify-API-Key)),
then export it or put it in the `.env` at the repo root. `paramify doctor`
confirms that it is set. Uploads and `paramify doctor` read that `.env` too, and an
exported value wins over it.

![export PARAMIFY_UPLOAD_API_TOKEN, then paramify doctor reporting the API token set from that variable](img/uploader/01-key.png)

<details><summary>Copy the commands</summary>

```bash
export PARAMIFY_UPLOAD_API_TOKEN='<your key>'
paramify doctor
```
</details>

## 2. Preview the upload

`--dry-run` reads the newest run and lists each file with the evidence set it
will land on. It makes no API calls and needs no key. It cannot read the
workspace, so the stack, channel and artifact request show as unknown. Check the
destination on the first line and each `set=`. To upload an older run, pass its
directory.

![paramify upload --dry-run: production destination, two SQS files from one run, both going to set EVD-SQS-ENC](img/uploader/02-dry-run.png)

<details><summary>Copy the command</summary>

```bash
paramify upload --dry-run
```
</details>

To see where each batch would go, run `paramify upload --plan`. It reads the
workspace (it makes no changes) and prints the full plan: for each fetcher entry,
the evidence set, stack, channel, artifact request, and whether the batch is
new, resumed or already done. It also lists the files it drops and any open
batches from earlier runs. It needs your key. The upload prints the same plan
before it applies it. [How the plan decides](#how-a-run-is-delivered) is below.

### Upload to current requests only

Use this mode when automation should deliver new evidence only through current
open artifact requests on existing Evidence Sets.

```bash
paramify upload /path/to/run --current-request-only --plan --json
paramify upload /path/to/run --current-request-only --json
```

Each batch must target the single current open request on the selected channel.
The command fails before delivery if batch access is unavailable or the plan
cannot use that route. It checks the request again before creating or resuming
a batch, before each file upload, and before submission. If the request closes,
run a new plan to see the available route. Files already delivered directly do not count as delivery
to a request.

This mode creates and submits request batches and uploads artifacts. Evidence Set
cadence, tags, validator attachments and other settings are preserved. New
batches inherit the existing set's approval policy unless the run selected one
explicitly. If the server cannot honor the selected policy, delivery fails.

Use the online `--plan` preview. The mode rejects `--dry-run` and
`--with-validators`. Python callers can pass `current_request_only=True` to
`framework.api.plan_upload` and `framework.api.upload_run`.

## 3. Use your own evidence set (optional)

If your program already tracks this evidence under its own reference ID, map
the fetcher to it in `upload.yaml` at the repo root
([all options](../examples/upload.yaml)). Script sync reads the same file, so
scripts follow the evidence. Re-run the [preview](#2-preview-the-upload) to check
the new `set=`.

```yaml
overrides:
  aws_sqs_encryption_status:
    reference_id: CUST-SQS-ENC-01
```

![paramify upload --dry-run reporting the upload.yaml it read and sending both files to CUST-SQS-ENC-01](img/uploader/03-override.png)

### Set the collection frequency

The collection frequency is how often Paramify expects a new artifact on a set.
It is not a count of your uploads. Say how often the manifest runs, and every
set it uploads to follows it:

```yaml
run:
  schedule:
    every: DAILY
    at: "02:00"   # optional, 24-hour
```

The values are `DAILY`, `THREE_DAY`, `WEEKLY`, `BIWEEKLY`, `MONTHLY`,
`QUARTERLY`, `BIANNUAL` and `ANNUAL`. In the TUI, press the button after
**frequency:** on the Fetchers tab.

A set can differ from the schedule. The first of these that is set wins:

1. The manifest entry's `paramify.frequency` (`e` on the entry in the TUI).
2. `overrides.<fetcher>.frequency` in `upload.yaml`.
3. `defaults.frequency` in `upload.yaml`, for every fetcher.
4. The manifest's `run.schedule.every`.
5. The fetcher's own default, `THREE_DAY` for most.

A `frequency` that you write down beats the schedule, which only implies one.
When two entries send to one set, a written frequency beats the schedule's, and
between two of the same kind the set gets the shorter one. In `upload.yaml`,
`daily` is read as `DAILY`. Any other value is refused in the plan, and that
frequency isn't sent.

- **Sets that exist change too.** The upload changes a set's frequency when one
  of the first four chose a different one. It does this after it sends the
  files. The confirm shows it as `~ EVD-X: frequency every 3 days → daily`. The fetcher's default never changes
  a set that exists, so a change that you made in the app stays until you choose
  a frequency here.
- **A key without Write Evidences** can't change a set. The upload still sends
  the files, leaves the frequency as it was, and says so. Any other failed
  change is an error of the upload, after the files are sent.
- **The run's schedule is used.** `paramify run` records the schedule and each
  entry's settings. Run the manifest again after you change them. The plan
  notes a frequency that the manifest now sets differently.
- **Scheduled uploads need `--config`.** `deploy/run-and-upload.sh` does not read
  `upload.yaml` by default ([troubleshooting](#troubleshooting)).

## 4. Upload

Run it without `--dry-run`. Each file shows `OK`, plus `channel=` when its set
has a channel. Then each batch shows its state. Paramify approves it, or it
waits for review, or a validator holds it.

![paramify upload: both SQS files OK on set EVD-SQS-ENC, then Done: uploaded=2 and the path to upload_log.json](img/uploader/04-upload.png)

<details><summary>Copy the command</summary>

```bash
paramify upload
```
</details>

**Uploading the same run again changes nothing.** The upload finds the batch it
made for that run and leaves it alone, and files already sent show `SKIP`
(`skipped_duplicate`). A new run makes a new batch. To collect and upload on a
schedule, [run it in a container](../deploy/README.md#4-run-it-on-a-schedule).
`deploy/run-and-upload.sh` uploads the run it just collected. Add a second
argument to name the stack.

## How a run is delivered

**One batch per fetcher entry per run.** A batch is a set of artifacts that
Paramify submits and approves as one unit. All the targets of one entry go in the
same batch. Two entries that use the same fetcher get two batches. The solution
capability reads the most recent approved batch whose validators pass.

**An upload of the same run again sends nothing twice.** This is also true for a
run that an earlier uploader sent before batches existed. Its files are already
on the set, so the upload does not send them again.

**Channels decide the route.** For each entry the upload counts the channels on
the evidence set:

| The set has | The upload does |
|---|---|
| No channel | Sends the batch to the evidence set. |
| One channel | Uses it. It refuses when a stack is set and the channel is on a different stack. |
| Several channels | Needs a stack. It uses the channel on that stack. It refuses when no stack is set, the stack is not in the workspace, no channel is on that stack, or two are. |

Channels exist only in the Paramify app. The upload never creates one.

**The artifact request.** On a channel, the batch goes to the current artifact
request. If there is none, it goes to the most recent past request and the plan
warns of a late submission. If the channel has no request at all, the upload
sends the entry direct. See
[When a batch cannot be used](#when-a-batch-cannot-be-used). To send a batch to
the evidence set instead, set `no_request: evidence` on the entry. Those
artifacts do not count toward the solution capability.

**A refusal stops one entry.** The other entries still upload. Each refusal says
what to change. The run exits 1, and `upload_log.json` shows the entry as
`refused`.

### Choose the stack in the manifest

Set the stack, and the other delivery options, under `run.paramify` in the run
manifest. An entry can override each one.

```yaml
run:
  paramify:
    stack: <stack id>          # an id, or a name
    stack_name: Production     # a label only
    approval: SUBMISSION_WITH_PASSING_VALIDATORS
  fetchers:
    - use: aws_iam_mfa
    - use: okta_phishing_resistant_mfa
      paramify:
        stack: GovCloud
        approval: MANUAL
        no_request: refuse
```

| Key | Values | Meaning |
|---|---|---|
| `stack` | stack id or name | The stack whose channel receives the batch. |
| `stack_name` | text | A label. The plan warns when it no longer matches the workspace. |
| `owner` | Paramify username | Whose channel receives the batch when the stack has one channel per owner. |
| `approval` | `SUBMISSION` (default), `SUBMISSION_WITH_PASSING_VALIDATORS`, `MANUAL` | How Paramify approves each batch this upload creates, and a set it creates. |
| `no_request` | `direct` (default), `evidence`, `refuse` | What to do when a channel has no artifact request. |
| `delivery` | `auto` (default), `direct` | `direct` sends the entry direct, with no batch. |

`paramify run` writes each entry's settings into the run's `_run_metadata.json`.
The upload reads them from there. A manifest that changes after the run does not
change the upload, and a scheduled container needs no manifest.
When the manifest now sets a different value, the plan gives a note for each
difference.

List the stacks with `paramify stacks`. Store one in a manifest with
`paramify manifest set-stack MANIFEST STACK`. Add `--fetcher NAME` to set it for
one entry. To override the stack for one upload, run
`paramify upload --stack STACK`.

#### Owner

Paramify makes one channel for each owner on each stack. So an evidence set can
have two channels on the same stack, one for each owner. The stack alone cannot
choose between them. The `owner` setting chooses the channel of that owner.

The upload reads the owner only in this case. When the stack has one channel,
the upload uses it, whoever owns it. So you can set one owner for the whole
manifest. Sets with one channel are not changed.

- When no channel on the stack has the owner, the upload refuses the entry. The
  message lists the owners on that stack.
- The owner does not choose a stack. A set with channels on several stacks
  still needs a stack.
- The match ignores case.

Store an owner with `paramify manifest set-owner MANIFEST USERNAME`. Add
`--fetcher NAME` to set it for one entry. With a token, the command checks the
name against the owners of the workspace's channels. To override the owner for
one upload, run `paramify upload --owner USERNAME`.

### When a batch cannot be used

Some entries cannot go in a batch. The upload then sends them direct. Direct is
the route the uploader used before batches. It sends each file to the evidence
set. It makes no batch, no submit and no approval. It keeps the channel and
stack routing, so each file carries the id of the channel. It also keeps the
run identity, so you can upload the same run again and nothing goes twice.

The upload sends an entry direct in these cases:

| Case | Plan reason |
|---|---|
| The workspace does not have batches, or the token cannot read them. `GET /batches` answers 404, or 403 for any reason (for example `Artifact requests are not enabled for this workspace.`). A 401 still stops the upload. | `batches are off for this workspace` |
| The channel has no artifact request, and `no_request` is `direct`. | `<channel> has no artifact request` |
| The entry sets `delivery: direct`. | `delivery: direct` |

When the workspace does not have batches, the plan starts with one note:
`batches are off for this workspace (<detail>); every entry is sent direct, as
before batches`. `<detail>` is the message of the API, or `the API has no batch
routes` for a 404. The upload reads no artifact request and no batch after the
check. An offline `--dry-run` makes no check and shows no note.

Each direct entry shows a line like this in the plan:
`deliver 2 files to EVD-12 direct (channel CH-1): batches are off for this workspace`.
A set with no channel shows `(no channel)`. A channel with no request also gives
the warning `<channel> has no artifact request; sent direct, as before batches`.

Set the behavior in the manifest, on `run.paramify` or on one entry:

```yaml
run:
  paramify:
    delivery: auto          # the default: use a batch when one is possible
    no_request: direct      # the default: send direct when the channel has no request
  fetchers:
    - use: aws_iam_mfa
      paramify:
        delivery: direct    # always send this entry direct
    - use: okta_phishing_resistant_mfa
      paramify:
        no_request: refuse  # refuse this entry instead
```

A [pipeline fetcher](pipeline_fetchers_guide.md)'s entry ignores a `direct` it
inherits from `run.paramify`: it uses `delivery: auto` and `no_request:
evidence`, and `paramify validate` notes it. Set on the entry itself, `direct`
is a validate error.

| `no_request` | Result when the channel has no artifact request |
|---|---|
| `direct` (default) | Sends the entry direct, with a warning. |
| `evidence` | Sends a batch to the evidence set. These artifacts do not count toward the solution capability. |
| `refuse` | Refuses the entry. |

The result and `upload_log.json` record each entry's `mode`: `batch`,
`direct`, or null. The mode is null when the upload did not route the entry:
a refused entry, an entry with no file to send, or an entry in a dry run. A
direct entry has no batch id. A temporary failure holds only that file, and the
next upload sends only that file. A direct artifact is not on a batch. Paramify
decides whether it counts toward the solution capability.

When a workspace gets batches later, the files that the upload sent direct read
as delivered. A new run goes in a batch.

### Approval mode

Each batch the upload creates gets the approval mode `SUBMISSION`. Paramify
approves the batch when the upload submits it, and no one reviews it. This is
so whatever mode the evidence set has. Set `approval` to change it:
`SUBMISSION_WITH_PASSING_VALIDATORS` holds a batch until its validators pass,
and `MANUAL` holds it for a person. A new evidence set gets the same mode. The
upload never changes an existing set: it only adds tags to it.

The plan says how each new batch is approved, for example
`new batch (approved on submit)`. A batch that an earlier upload made keeps its
mode. Paramify approves a batch a moment after the submit answers, so the
upload can report `SUBMITTED: approved on submission; not approved yet when
read back`. The batch needs nothing more, unless an earlier batch holds the
line. See [Batches wait in line](#batches-wait-in-line).

A workspace whose API cannot set a batch's mode yet refuses it. The upload then
creates the batch without it, so the batch takes the set's mode, and the entry
gives a warning.

When you set `approval` and an existing set uses a different mode, the plan
shows a note. When the upload must create a set, all the entries that send to
it must have the same `approval`. If they do not, the upload refuses that set.
Entries that send to an existing set can have different values.

### Batches wait in line

Paramify approves batches in order. A batch waits until Paramify approves every
earlier batch on the same channel. When the evidence set has no channel, the
line is the evidence set. While a batch waits, the API shows `SUBMITTED`, also
when the mode is `SUBMISSION`. The app shows **Submission Pending**.

An earlier batch holds the line when it is open, submitted or rejected. A
rejected batch holds the line too. To release the line, do one of these steps
in the app:

- Approve the earlier batch. Resubmit a rejected batch before you approve it.
- Delete the earlier batch. Its files stay on the evidence set, but not in a
  batch. A new upload of the same run counts these files as sent. Collect again
  to send new evidence.

The plan gives a warning for each batch ahead of the new batch, for example
`BCH-14 (SUBMITTED) is ahead of this batch on channel CHN-3: Paramify holds
this batch until BCH-14 is approved or deleted`. After the submit, the upload
reads the line again. This read also finds batches from earlier entries of the
same upload. An example is a `MANUAL` batch on the same evidence set. It also
finds batches that a person made after the plan. When the batch still waits,
the upload reports `SUBMITTED: waiting behind BCH-14`. The entry then gives the batches in
`waiting_behind`. A pipeline batch that waits is not approved. Its pipeline
runs when the line is clear.

A held batch stays open, so it holds the line too. Run the same upload again to
send the held files and submit the batch.

### Held and dropped files

| Problem | Result |
|---|---|
| A temporary failure (429, 5xx, network) | The batch stays `OPEN` and the entry is `held`. Run the same upload again. It sends only the missing files, then submits. |
| A permanent failure on one file (the production WAF, 413, another 4xx) | The upload drops that file, submits the rest, and names the dropped file. The entry is `delivered_with_drops`. |
| A later upload of the same run, when its batch is submitted or approved without a dropped file | The upload sends nothing. It names the file as dropped (`not in submitted batch …`), not as a duplicate. Fix the cause and collect again to send it. |
| The API refuses a write (400, 405, 415, 422) for one evidence set or batch | That set or entry fails, with the message from the API. The other entries still upload. Only a 401 or 403 stops the whole upload. |
| The API refuses a tag | The upload sends the evidence without the tag and shows a warning. |

A dropped file counts in `dropped`, not in `errors`. It does not change the
exit code. When the upload drops every file of an entry, the entry fails and
counts one error.

A file that cannot be read, is not an envelope, or has no complete evidence set
is an error. The upload names it and still sends the other files of the entry.
The entry shows `delivered_with_drops`, `errors` counts the file, and the run
exits 1. A file that `skip_failed` skips, or an incomplete inventory, is only
skipped: it does not change the exit code.

Run `paramify upload --plan` to see held batches and open batches from earlier
runs.

### Read the result

`paramify upload --json` and `upload_log.json` keep `uploaded`,
`skipped_duplicate`, `skipped_failed`, `errors` and `ok`, and add:

- `dropped`: the number of files the upload dropped. `errors` does not count
  them. `ok` is true only when `errors` is 0.
- `plan`: the actions the upload planned.
- `entries`: one record for each fetcher entry, with its `state`
  (`planned` for a dry run, then `delivered`, `delivered_with_drops`, `held`,
  `refused`, `failed` or `noop`), `mode` (`batch`, `direct` or null), batch id,
  status, stack, channel and artifact request.
- `outcomes`: what each action did.
- `batches`: whether the workspace has batches. In a dry run, it is null. It is
  also null when the check for batches failed and stopped the upload. Otherwise,
  it is `{"available": true or false, "reason": text or null}`.
- `validators`: the validator sync summary, when you pass `--with-validators`.
  With `--dry-run`, it names the sync that the upload would do.

The `results` list no longer holds `evidence_id`, `artifact_id` or `channel_id`
for each file. A dropped file has the outcome `dropped`. Read the batch and its
channel from `entries`. The exit code is 0 when every entry was delivered (with
or without dropped files) or needed no change, and 1 otherwise.

**A failed validator sync stops the upload.** With `--with-validators`, the
upload syncs the validators before it sends a batch. If the sync fails, the
upload sends no batch for any entry of the run, and the run exits 1. Correct the
sync problem, then run the same upload again.

## 5. Sync scripts and validators (optional)

**Scripts** show in Paramify how the evidence was collected. Run this when you
add a fetcher or bump its version, not after every collection. It covers the
fetchers in `manifest.yaml`; name another manifest, or pass `--all`
([what it does](../uploaders/paramify_scripts/README.md#what-it-does-per-fetcher)).

![paramify scripts sync: aws_sqs_encryption_status created and associated to set EVD-SQS-ENC](img/uploader/05-scripts.png)

<details><summary>Copy the command</summary>

```bash
paramify scripts sync
```
</details>

**Validators** from the registry check each new artifact. Sync them after the
upload, because a validator attaches only to a set that exists
([how sync works](../uploaders/paramify_validators/README.md#what-it-does-per-validator)).
`-m` limits it to your manifest's sets. To write your own, see
[authoring validators](suggest_validator_guide.md).

**Watch for `skipped_exists`.** The validator was already in the workspace, so
the sync didn't attach it again. Check the set's **Validators** tab.

![paramify validators sync -m manifest.yaml: all four SQS validators already exist, so each shows skipped_exists](img/uploader/06-validators.png)

<details><summary>Copy the command</summary>

```bash
paramify validators sync -m manifest.yaml
```
</details>

## 6. Verify in Paramify

Go to **Implementation → Evidence Sets** and open *SQS Queue Encryption*. **Key
Details** shows the ID from the `set=` line, and the **Artifacts** tab has one
artifact per uploaded file.

![The SQS Queue Encryption evidence set: ID EVD-SQS-ENC in Key Details, and the two new artifacts, titled by region, at the top of the Artifacts tab](img/uploader/app-01-evidence-set.png)

**Click an artifact's name** to see exactly what was uploaded: the file's
`metadata` (fetcher, run, target, status) above its `payload`. For validation
results, see [verify validators](suggest_validator_guide.md#5-verify-in-paramify).

![The artifact's JSON: metadata naming aws_sqs_encryption_status and example-us-east-1, then a payload whose first queue, example-orders, is encrypted](img/uploader/app-02-artifact-json.png)

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `[FAIL]` with `401` or `403` | Check the key's permissions ([step 1](#1-set-your-api-key)) and that `PARAMIFY_API_BASE_URL` points where the key was made. |
| `No run under ./evidence that collected evidence.` | Your manifest writes elsewhere. Add `-f <manifest>`, or pass the run directory. |
| `… has 3 channels and no stack is configured` | The upload does not guess a channel. Set the stack: `paramify manifest set-stack`, or `paramify upload --stack`. The message lists the stacks. |
| `… has no channel on stack …` | Create a channel for that stack on the evidence set in the app, or choose another stack. |
| `… has 2 channels on stack …, one per owner: …` | Paramify makes one channel for each owner on a stack, and no owner is set. Set one: `paramify manifest set-owner`, or `paramify upload --owner`. The message gives the owner of each channel. See [Owner](#owner). |
| `… has no channel on stack … owned by …` | The owner you set has no channel on this set's stack. Set one of the owners that the message lists, or set this entry's own owner with `--fetcher`. |
| `no current or past artifact request on channel …` | This appears only with `no_request: refuse`. Create an artifact request on the channel in the app, or remove `no_request: refuse` from this entry to send it direct. |
| `batches are off for this workspace (…); every entry is sent direct, as before batches` | This is a note, not an error. The workspace has no batches, so the upload sends every entry direct. |
| An entry shows `held` | A temporary failure stopped the batch. Run the same upload again. |
| `… was rejected in Paramify, and later batches … wait behind it` | A person rejected this run's batch in the app. The rejected batch holds the line for later batches. Resubmit and approve it in the app, or delete it. Then collect again. See [Batches wait in line](#batches-wait-in-line). |
| `SUBMITTED: waiting behind BCH-…` | An earlier batch on the same channel is not approved. Approve or delete that batch in the app. See [Batches wait in line](#batches-wait-in-line). |
| A file shows `blocked by the production WAF` | Paramify's WAF refused the file (HTTP 403 with no request id). The upload sent the rest. Send the time of the upload and the file name to Paramify support, so they can find the rule in the WAF logs. |
| Validators attach to `EVD-…`, not your remapped set | Validator sync uses the registry's reference IDs. Attach them on the set's **Validators** tab → **Manage Selection**. |
| `No fetchers in the manifest …` from `scripts sync` | It found none in `manifest.yaml` at the repo root. Name your manifest, or pass `--all`. |
| The run also collected scan reports | `paramify upload` sends evidence only. Send reports with the [issues uploader](../uploaders/paramify_issues/README.md). |

**More detail:** [upload options](../uploaders/paramify_evidence/README.md#config---config-optional)

**A pipeline file is the exception.** A file from a [pipeline
fetcher](pipeline_fetchers_guide.md), such as an inventory, never goes direct
while the workspace has batches: a direct upload is stored and builds nothing.
With no artifact request it goes in an evidence-level batch on the set. A
manifest entry with `delivery: direct` or `no_request: direct` on the entry itself
is refused; the same setting inherited from `run.paramify` is ignored. When
the workspace has no batches, the file is sent direct with the note `sent direct:
this workspace has no batches; the pipeline runs the pre-batch way`, and `--json`
shows `pipeline.approved: null`.

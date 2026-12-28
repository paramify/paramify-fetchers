# Writing a new evidence fetcher

This walks through one evidence fetcher from scratch:
`okta_password_policy`, which records each Okta password policy's length,
complexity, age, and lockout settings. You copy the template, fill in
`fetcher.yaml` and `fetcher.py`, prove the wiring with fake credentials, then
run it and read the evidence. Porting a script you already have? Use the
[porting guide](porting_guide.md) instead.

**Or hand it to your AI agent:** the `create-fetcher` skill runs this flow
from a short interview ([agent setup](../README.md#drive-it-with-an-ai-agent)).

![Flow: pick the kind and copy the template, then write fetcher.yaml and fetcher.py, check, smoke-test, run, and read the evidence, then preview the upload and check Paramify](img/authoring_fetcher/flow.svg)

**You need:** [the repo installed](../README.md#install) · a read-only
credential for the tool (here, an [Okta API token](../fetchers/okta/README.md)) ·
an existing category, or an empty `fetchers/_categories/<category>.yaml` to start one

---

## 1. Copy the template

This guide builds an evidence fetcher, which asserts a state. For scan results,
follow the [issue-report guide](issue_report_fetchers_guide.md) instead; for an
asset list, the [inventory guide](inventory_fetchers_guide.md). Discovery finds
the copy at once, under the template's placeholder name:

![cp -r of the template into fetchers/okta/password_policy, ls showing its five entries, and paramify list showing the <category>_<short_name> placeholder](img/authoring_fetcher/01-scaffold.png)

<details><summary>Copy the commands</summary>

```bash
cp -r fetchers/_template fetchers/<category>/<short_name>
ls fetchers/<category>/<short_name>
paramify list
```
</details>

## 2. Fill in `fetcher.yaml`

Replace every placeholder. Declare one `secrets` entry per environment
variable the fetcher reads: the runner drops any it doesn't know about
([contract check](fetcher_contract_guide.md#2-it-reads-only-what-it-declares)).
**Add an `evidence_set` block**, which the template leaves out
([upload guide](uploader_guide.md)). To run once per region or project, set
`supports_targets: true` and add a `target_schema`, as the
[GitLab pipeline fetcher](../fetchers/gitlab/ci_cd_pipeline_config/fetcher.yaml) does.
If you're writing it for your own workspace rather than for Paramify to ship,
add `source: community`. The TUI then labels it COMMUNITY wherever it's listed,
and its validators are opt-in
([choosing validators](run_manifest_guide.md#choose-the-validators-each-fetcher-tracks)).
If the fetcher has not run against a live system yet, or its output can still
change, add `status: beta`. The TUI and `paramify describe` then label it BETA.
Remove the line when the fetcher is proven. Absent means `stable`.

```yaml
name: okta_password_policy                # <category>_<short_name>, globally unique
version: 0.1.0
description: Shows each Okta password policy's length, complexity, age and lockout settings.
category: okta

supports_targets: false                   # true to run once per target (fanout)

runtime:
  type: python
  entry: fetcher.py

output:
  type: json
  path: okta_password_policy.json         # inside EVIDENCE_DIR

secrets:
  - name: api_token
    env: OKTA_API_TOKEN
    description: Okta API token with read access to policies.
  - name: org_url
    env: OKTA_ORG_URL
    description: Your Okta org URL, such as https://example.okta.com.

evidence_set:
  reference_id: EVD-OKTA-PASSWORD-POLICY
  name: Okta Password Policy
  instructions: |                         # plain text; layout below
    Script: https://github.com/paramify/paramify-fetchers/blob/main/fetchers/okta/password_policy/fetcher.py

    Shared code:
    - https://github.com/paramify/paramify-fetchers/blob/main/fetchers/_lib/fetcher_status.py — writes the failure reason and code for the runner

    Access: The Read-Only Administrator role in Okta.

    Commands Executed:
    - GET /api/v1/policies (type PASSWORD) — every password policy

    Output: okta_password_policy.json — each password policy with its length, complexity, age and lockout settings.
```

Check that it parses. `describe` shows the secrets the runner will ask for:

![paramify list finding okta_password_policy as a single-target okta fetcher, and paramify describe listing its two required secrets](img/authoring_fetcher/02-describe.png)

<details><summary>Copy the commands</summary>

```bash
paramify list | grep <category>_<short_name>
paramify describe <category>_<short_name>
```
</details>

### One evidence set for each target

Usually all the targets of a fetcher send their evidence to the one evidence
set. When each target collects a different thing, give each target its own set:
put a target field in `reference_id` as `{field}`.

```yaml
evidence_set:
  reference_id: EVD-SERVICENOW-{name}     # name is a required target field
  name: ServiceNow {title|name}           # title if the target has one, else name
```

For a target named `priority cases`, the set is `EVD-SERVICENOW-PRIORITY-CASES`.
In `reference_id`, the runner changes the value to upper case and changes each
run of other characters than letters and digits to one hyphen. In `name`, the
runner uses the value as written. `{a|b}` uses the first of the fields that has
a value.

Two targets that give the same set are refused by `paramify validate` and
`paramify run`. Write `output.path` with the target field too, as
`servicenow_scripted_rest_<name>.json`, and they also refuse two targets that
give the same file. The fetcher must build that name the same way: each character
other than A-Z, a-z, 0-9, `_` and `-` becomes `_`.

An inventory fetcher can do this too. Paramify archives assets separately in each
set, so one pipeline can be attached to the sets of all the targets. An
issue-report fetcher has no evidence set. There, a target can have its own
[assessment](pipelines_guide.md#one-assessment-for-each-target).

The loader refuses the fetcher if `supports_targets` is not `true`, if it is an
issue-report fetcher, if a placeholder is not a
`target_schema` field, or if a `reference_id` placeholder has no required field.
The runner refuses a target that cannot fill the set. A field in the set must
have its value written in the manifest, not read from `${env:VAR}`, so that every
tool that reads the manifest finds the same set.
The target's value is then the identity of the set: if a user changes it, the
evidence goes to a new set. Say this in the field's description. The
[ServiceNow Scripted REST fetcher](../fetchers/servicenow/scripted_rest/fetcher.yaml)
is an example.

### The `description` and `instructions` text

Paramify shows both as plain text. Line breaks come through, but markdown and
HTML don't render, so leave out backticks, bold and tags. `description` becomes
the evidence set's description, and `instructions` fills its Instructions tab.
An `evidence_set.description`, when set, replaces `description` in Paramify and
follows the same rule. The uploader sends both only when it creates the evidence
set.

- **`description`**: one sentence of at most 30 words on what the evidence
  shows, not how it's collected. Start with what it shows ("Shows whether…",
  "Lists…", "Labels each…"), and don't repeat the fetcher's name.
- **`instructions`**: a `|` block with these sections in order, a blank line
  between each:
  - **Script:** the entry's URL on GitHub —
    `https://github.com/paramify/paramify-fetchers/blob/main/<tree>/<category>/<short_name>/<entry>`,
    where `<tree>` is `fetchers` or `comparators` — alone on its line, so a
    reader of the evidence set in Paramify can open the code.
  - **Shared code:** (evidence fetchers only; an issue report has no evidence set) right after Script, when the entry reaches a file under
    `fetchers/_lib/` or a category's `_shared/` (by an import or a `source`
    line, directly or through another shared file). One `- ` line per file: its
    URL on GitHub, ` — `, and a few words on what it does for this fetcher.
    The files the entry calls into come first, then the ones it only imports
    (reached through other shared code, or imported with no call), so a reader
    sees the code that acts on this evidence first. Almost every fetcher reaches
    `fetchers/_lib/fetcher_status.py` through `report_failure`, so almost every
    fetcher has this section.
    `python tools/shared_code.py fetchers/<category>/<short_name>` prints the
    lines in that order and keeps any words already written; write the words
    after each new ` — `.
  - **Access:** the role or permission it needs, then any optional access and
    what reads as unknown without it ("Optional: …; without it, …"). Leave out
    how it signs in.
  - **Commands Executed:** one `- ` line per call: the actual call (SDK method,
    REST path, CLI command or queried table), ` — `, and a few words on why. Add
    "(per project)" when it repeats. No API versions, query strings or paging.
  - **Output:** the output file's name, with a placeholder like `<subscription>`
    for the part that varies, ` — `, then one sentence on what it holds.
  - **Summary fields:** every field the summary writes, once, in groups. Each
    group opens with the question it answers ("Is every web app backed up?"),
    ordered from what exists to how it's configured to whether it works. Each
    field line opens with its value type: "Number of …", "Number of … for each
    …", "Percentage of …", "True if …; false if …; null if …", "List of …",
    "Whether …: <its values>", or a unit ("Hours since …"), and never leans on
    another line ("of those"). Define the fetcher's own judgement words where
    they first appear. Give each percentage's formula using the summary's own
    field names, and what it reads when the denominator is 0.

A breakdown's field line ends in `:`, and each value sits under it, indented two
spaces, as `- <value> (<meaning>)`:

```text
    Summary fields:

    Which password policies are in force?
    - total_policies — Number of password policies
    - policies_by_status — Number of password policies for each status:
      - ACTIVE (applies to the groups it's assigned to)
      - INACTIVE (turned off, so it applies to nobody)
```

Keep each field line under about 400 characters where you can. The layout test
stops at 800, and every fetcher's `instructions` stop at 20,000.

The fetcher's tests keep the list in step with the code. Pass a summary that
holds every field, from a full run of the code, to the `assert_summary_documented`
fixture, with the fetcher's path written out:

```python
def test_main_writes_the_summary(monkeypatch, tmp_path, assert_summary_documented):
    ...
    assert_summary_documented("okta/password_policy", evidence["summary"])
```

It fails on:
- a field the instructions don't list;
- a listed field the summary doesn't have;
- for a breakdown with values listed under it, a key that isn't listed, or a
  listed value the summary doesn't hold.

[`azure/alert_rules`](../fetchers/azure/alert_rules/fetcher.yaml) is a full
example. `tests/test_contracts.py` checks:
- the layout, for every fetcher except those on `TEXT_FORMAT_PENDING` (older
  fetchers that still fail it; the list only shrinks, and a new fetcher is
  never added to it);
- that a test calls `assert_summary_documented` for every fetcher whose
  instructions list summary fields. Fetchers that listed them before the check
  existed wait in `SUMMARY_DOCS_PENDING`, which is meant only to shrink. Its
  count, `SUMMARY_DOCS_PENDING_MAX`, must match it, so adding a fetcher means
  raising the count, which shows in review. A new fetcher calls the fixture
  instead.

A fetcher on `TEXT_FORMAT_PENDING` only needs instructions that open with the
`Script:` URL, until its text is rewritten and it leaves the list.

`tests/test_shared_code_lines.py` checks every fetcher's `Shared code:` lines
against the files its entry really reaches, and fails on a missing, extra or
misspelled one, or on lines out of the command's order. Issue reports are skipped, since they carry no evidence set. Fetchers that reached shared code before the check wait in
`tests/shared_code_baseline.txt`, which only shrinks; a new fetcher is never
added to it.

## 3. Write `fetcher.py` and smoke-test it

Keep the template's shape. Read secrets from the environment, write a raw
dict to `EVIDENCE_DIR` (the runner adds the envelope), and log one
*Evidence saved* line. When a call fails, record it in the payload's
`metadata`, call `report_failure`, and return 1. Bash works too:
[Okta authenticators](../fetchers/okta/authenticators/fetcher.sh) is an example.

<details><summary>The example's <code>fetcher.py</code></summary>

```python
#!/usr/bin/env python3
"""Okta password policy settings: length, complexity, age, and lockout."""

import json
import logging
import os
import sys
from pathlib import Path

import requests
from dotenv import load_dotenv

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR.parents[1] / "_lib"))
from fetcher_status import report_failure  # noqa: E402

logger = logging.getLogger("okta_password_policy")
CODES = {401: "auth_failed", 403: "not_authorized", 429: "rate_limited"}
FLAGS = {"minLowerCase": "lowercase", "minUpperCase": "uppercase", "minNumber": "number", "minSymbol": "symbol"}


def summarize(policy: dict) -> dict:
    pw = policy.get("settings", {}).get("password", {})
    cx = pw.get("complexity", {})
    return {
        "name": policy.get("name"),
        "status": policy.get("status"),
        "min_length": cx.get("minLength"),
        "requires": [label for key, label in FLAGS.items() if cx.get(key)],
        "max_age_days": pw.get("age", {}).get("maxAgeDays"),
        "lockout_max_attempts": pw.get("lockout", {}).get("maxAttempts"),
    }


def main() -> int:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO"),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    load_dotenv()
    out_dir = Path(os.environ.get("EVIDENCE_DIR", "./evidence"))
    out_dir.mkdir(parents=True, exist_ok=True)

    url = os.environ["OKTA_ORG_URL"].rstrip("/") + "/api/v1/policies"
    headers = {"Authorization": f"SSWS {os.environ['OKTA_API_TOKEN']}", "Accept": "application/json"}
    params = {"type": "PASSWORD"}
    policies, failures, code = [], [], None

    try:
        while url:  # Okta pages with Link: rel="next"
            resp = requests.get(url, headers=headers, params=params, timeout=30)
            resp.raise_for_status()
            policies += [summarize(p) for p in resp.json()]
            url, params = resp.links.get("next", {}).get("url"), None
    except requests.RequestException as e:
        code = CODES.get(getattr(e.response, "status_code", None), "target_unreachable")
        failures.append({"operation": "list password policies", "type": type(e).__name__, "message": str(e)})

    evidence = {
        "policies": policies,
        "metadata": {"partial_failure": bool(failures), "api_failures": failures},
    }
    path = out_dir / "okta_password_policy.json"
    path.write_text(json.dumps(evidence, indent=2))
    logger.info("Evidence saved to %s", path)

    if failures:
        report_failure(f"Okta {failures[0]['operation']} failed: {failures[0]['type']}", code)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
```
</details>

Run it with fake credentials. It should save a file, fail at the network, and
exit 1:

![The fetcher run with fake credentials: Evidence saved, then an ERROR line naming a ConnectionError, then exit: 1](img/authoring_fetcher/03-smoke.png)

<details><summary>Copy the command</summary>

```bash
<URL_VAR>=https://example.invalid <TOKEN_VAR>=fake EVIDENCE_DIR=/tmp/smoke \
  python fetchers/<category>/<short_name>/fetcher.py; echo "exit: $?"
```
</details>

**Exit 0 here is a bug:** the fetcher is swallowing a failed call.

## 4. Run it through the runner

Export your real credentials, then add the fetcher to a manifest and run it.
After each edit, the builder lists the secrets still missing
([manifest commands](cli_guide.md#building-a-manifest)). Your agent's
`wire-manifest` skill can do this step.

![paramify manifest init, add, and two set-secret commands, validate reporting OK, and paramify run finishing okta_password_policy with OK and exit 0](img/authoring_fetcher/04-run.png)

<details><summary>Copy the commands</summary>

```bash
paramify manifest init
paramify manifest add <category>_<short_name>
paramify manifest set-secret <category>_<short_name> <secret name> <ENV_VAR>   # once per secret
paramify validate manifest.yaml
paramify run manifest.yaml
```
</details>

## 5. Read the evidence

The runner wrapped your dict. Its `metadata` holds the run status and your
`evidence_set`, and `payload` is exactly what `fetcher.py` wrote
([reading an envelope](envelope_guide.md#2-read-its-envelope)). Check the
payload holds real values, not empty lists.

![paramify evidence showing metadata with status success and the EVD-OKTA-PASSWORD-POLICY evidence set, then the payload's first policy](img/authoring_fetcher/05-evidence.png)

<details><summary>Copy the command</summary>

```bash
paramify evidence evidence/run-<timestamp>/<category>_<short_name>.json
```
</details>

## 6. Upload it and check Paramify

Preview first. `--dry-run` makes no API calls and shows the evidence set each
file goes to. Then [upload the run](cli_guide.md#collect-then-upload).

![paramify upload --dry-run: one file, okta_password_policy.json, bound for set EVD-OKTA-PASSWORD-POLICY](img/authoring_fetcher/06-upload-preview.png)

<details><summary>Copy the command</summary>

```bash
paramify upload --dry-run
```
</details>

In Paramify, go to **Implementation → Evidence Sets** and open *Okta Password
Policy*. On the **Artifacts** tab, click the artifact's name. Its JSON is the
file from step 5.

![The Okta Password Policy evidence set's artifact opened as JSON in Paramify, showing the policies payload](img/authoring_fetcher/app-01-artifact-json.png)

**Next:** [write validators for it](suggest_validator_guide.md) ·
[publish its script](cli_guide.md#show-how-evidence-is-generated-optional)

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `paramify list` fails with `schema validation failed` | Fix the field it names in `fetcher.yaml` ([schema check](fetcher_contract_guide.md#1-it-passes-the-schema)). |
| A direct run works, but `paramify run` shows `[FAIL]` and `_run_metadata.json` ends in `KeyError` | The fetcher reads a variable it doesn't declare. Add it under `secrets`. |
| `Secret reference ${env:…} could not be resolved` | Export that variable where you run. `paramify doctor manifest.yaml` lists every missing one. |
| The preview shows `[FAIL]` with `missing/incomplete evidence_set` | Add `evidence_set` with `reference_id` and `name` ([step 2](#2-fill-in-fetcheryaml)), then run again. |
| A new category's fetcher hits `ImportError` or `command not found`, though `paramify doctor` was clean | List its tools and packages under `requires:` in `fetchers/_categories/<category>.yaml`, and add new packages to `requirements.txt`. |

**More detail:** [contract checks](fetcher_contract_guide.md) ·
[the create-fetcher skill](../.claude/skills/create-fetcher/SKILL.md)

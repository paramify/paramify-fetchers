# Data from Splunk: one target for each dataset

Status: built and tested on stage, 2026-12-23

## Why

Some organizations use Splunk as the hub for their asset and vulnerability data. The seven Splunk fetchers on `main` collect evidence about Splunk itself. None of them pulls a dataset out of Splunk.

**Goal:** a new dataset is a new target in the manifest, not a new fetcher. Each target has its own destination in Paramify.

**Not in scope:** Splunk Cloud, writing to Splunk, incremental pulls, and pipeline presets created by the fetcher.

## The fetchers

Three thin fetchers use one search engine. They are separate because the framework gives each `kind` its own output format and upload path.

| Fetcher | Kind | Destination of each target |
|---|---|---|
| `splunk_search` | evidence | Its own evidence set, `EVD-SPLUNK-SEARCH-{name}` |
| `splunk_inventory` | inventory | Its own evidence set, `EVD-SPLUNK-INVENTORY-{name}`, with an inventory pipeline attached |
| `splunk_vulnerability_report` | issue_report | Its own assessment, with a vulnerability pipeline preset and a close policy |

`splunk_search` replaces the plan for one fetcher folder for each customer query.

## The manifest

```yaml
run:
  fetchers:
  - use: splunk_inventory
    targets:
    - name: servers                       # EVD-SPLUNK-INVENTORY-SERVERS
      base_url: https://splunk.example.com:8089
      search: '| inputlookup paramify_servers.csv'
      secrets: { token: "${env:SPLUNK_DATA_TOKEN}" }
    - name: network-devices               # EVD-SPLUNK-INVENTORY-NETWORK-DEVICES
      base_url: https://splunk.example.com:8089
      search: '| savedsearch "Paramify network devices"'
      secrets: { token: "${env:SPLUNK_DATA_TOKEN}" }

  - use: splunk_vulnerability_report
    targets:
    - name: system-a
      base_url: https://splunk.example.com:8089
      search: 'search index=vuln system="A" | stats latest(state) as state by asset_id plugin_id port'
      earliest: -30d
      assessment_id: 11111111-1111-1111-1111-111111111111
      assessment_name: System A vulnerabilities
      close_cycle: after_run
      secrets: { token: "${env:SPLUNK_DATA_TOKEN}" }
```

- `search` is one SPL query. An index, a lookup table and a saved search are all SPL, and SPL can join them. There is no setting for the source type.
- A saved search is the best choice for a large query. The Splunk team owns it, and the manifest stays short.
- `name` is permanent. A new name sends the data to a new evidence set.

## The search engine

It starts from the unmerged `search_fetcher.py`. It runs a search job, waits for it, and reads the results in pages.

A run fails and writes no records when:

- the rows collected do not match the job's `resultCount`
- Splunk finalized the job early, or the job failed or reported a WARN or ERROR
- any message says that a result was truncated. Splunk reports a cut subsearch as INFO, not as a warning.
- the token cannot search an index that the query names
- the search returns zero rows, unless the target sets `allow_empty: true`

Measured on 10.4.3: a job returned 600,000 of 600,000 rows in 3 seconds. The streaming export was as fast, but it gives no total to compare with. `search()` in the current client stops at 50,000 rows, so the engine does not use it.

**One gap the engine cannot close:** SPL can drop rows before the job counts them. For example, `sort` keeps 10,000 rows unless the query says `sort 0`. The engine refuses `sort` without a count of 0. An optional `count_search` gives an independent row count to compare with.

## The columns

The query must return a known set of columns. Then one pipeline preset works for every target.

- **Inventory:** the columns of the inventory field guide. `unique_asset_id` becomes `unique_asset_identifier`. `asset_type` is required, because the framework requires it on every record. A duplicate or empty ID fails the run.
- **Vulnerabilities:** a column guide to write, in the same style. At minimum: asset ID, finding ID, title, severity, state, and first and last seen dates. The fetcher writes a CSV and refuses a report without the required columns.
- Both use a new ID scheme, `splunk-asset-id`. Findings link to inventory only when both queries return the same asset ID.

## Framework changes

**1. Per-target evidence sets for inventory.** The loader refuses them today (`_check_per_target_set`: "a pipeline reads one set"). Stage tests showed that one pipeline can serve several sets, because it archives separately in each set. The change permits `kind: inventory` and makes batches, `paramify preset` and `--plan` work for each set.

**2. Per-target assessments for issue reports.** Today `assessment_id`, `assessment_name` and `close_cycle` are entry settings, so all targets share one assessment.

- A target can set the three values. If it does not, it uses the entry's values.
- The runner records the target's values on its report and its invocation.
- The uploader already groups by assessment and decides each close separately. A failed target blocks the close of its own assessment only.
- Two targets can share an assessment. It closes only when both succeed.
- `paramify validate` reports each target that has no assessment or close policy.
- `paramify assessments select` gets `--target <name>`.
- A fetcher-wide assessment override in the uploader config does not replace a value that a target set.

This helps every issue-report fetcher that has targets. It is different from the planned "one report, several assessments", which sends the same file to many places.

## What a person sets up in Paramify

| For each | Inventory | Vulnerabilities |
|---|---|---|
| First target | Create the pipeline preset | Create the pipeline preset |
| Every target | Attach the same pipeline to the target's evidence set | Create the assessment with that preset, then `paramify assessments select --target` |

## Risks

- **A partial pull can do damage.** A vulnerability cycle that closes on partial data closes issues that are still open. For this reason, incomplete data is never written, and the guide recommends `close_cycle: never` until the row counts are proven.
- **Split inventory can archive assets.** Tested on stage: it does not. An upload archives only assets that the same evidence set had before. If two sets hold the same asset, the last upload sets its values.
- **Disk quota.** Splunk limits the disk space that a role's search results can use. The role for data needs a tested value of `srchDiskQuota`.

## Access

A second role, `paramify_data`: the `search` capability and only the agreed indexes. It has no `admin_all_objects`. Lookups and saved searches also need read permission in their Splunk app.

## Order of work

1. Test on stage: two inventory pipelines on two evidence sets.
2. The engine and `splunk_search`. No framework change is necessary.
3. Framework change 1 and `splunk_inventory`.
4. Framework change 2.
5. The vulnerability column guide and `splunk_vulnerability_report`.

Each step is its own PR, with its section in the Splunk README and guide.

## Approaches considered

| Approach | Result |
|---|---|
| **One generic fetcher for each kind, one target for each dataset** | Chosen. It is the `servicenow_scripted_rest` pattern. |
| One fetcher folder for each dataset | Does not scale. Each customer query becomes repo code. |
| One manifest entry for each dataset | Not possible today. Two entries for one fetcher overwrite each other's output, and the run fails. |
| One fetcher for all three kinds | Not possible. `kind` is fixed for each fetcher. |

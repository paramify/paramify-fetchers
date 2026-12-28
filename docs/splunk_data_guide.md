# Pulling data from Splunk

Use this guide when Splunk holds data that you want in Paramify, such as an asset table or scan findings. To collect evidence about Splunk itself, see the [Splunk README](../fetchers/splunk/README.md).

You do not write a fetcher. You write a Splunk search and add a target to your manifest. **Each target is one dataset with its own destination:**

| Fetcher | Use it for | Destination of each target |
|---|---|---|
| `splunk_inventory` | Assets | Its own evidence set, `EVD-SPLUNK-INVENTORY-<NAME>`, with an inventory pipeline |
| `splunk_vulnerability_report` | Vulnerability findings | Its own vulnerability pipeline |
| `splunk_search` | Any other rows, as evidence | Its own evidence set, `EVD-SPLUNK-SEARCH-<NAME>` |

**You need:** [the repo installed](../README.md#install) · a Splunk Enterprise instance · a Paramify API token

---

## 1. Give the fetchers access

Do not use the `paramify_evidence` role. Its access is much too broad for this work. Create a second role that can only search the agreed data:

1. Open **Settings → Roles** and click **New Role**. Enter the name `paramify_data`.
2. On the **Inheritance** tab, select nothing.
3. On the **Capabilities** tab, select `search` only.
4. On the **Indexes** tab, select **Included** for only the indexes that you agreed. Select none if all the data is in lookup tables.
5. On the **Resources** tab, set the disk space limit for search jobs. We used 500 MB.
6. Create a user with only this role, and a token for that user. The steps are the same as in the [Splunk README](../fetchers/splunk/README.md#3-create-the-collection-user).

<img src="img/splunk/06-data-role-capabilities.png" width="640" alt="New Role, Capabilities tab, Native filter: the role paramify_data has one capability, search">

The role must also have read permission on each lookup table and saved search. In Splunk Web, open the object's **Permissions** and give **Read** to `paramify_data`. It does not need **Write**.

<img src="img/splunk/07-lookup-permissions.png" width="300" alt="Permissions of the lookup table paramify_servers.csv: paramify_data has Read and does not have Write">

Splunk docs: [Define roles with capabilities](https://help.splunk.com/en/splunk-enterprise/administer/manage-users-and-security/10.4/manage-splunk-platform-users-and-roles/define-roles-on-the-splunk-platform-with-capabilities)

## 2. Write the search

`search` is one SPL query. It can read each type of source:

| Source | Query |
|---|---|
| Lookup table | `\| inputlookup paramify_servers.csv` |
| Saved search | `\| savedsearch "Paramify network devices"` |
| Index | `search index=vulns \| stats latest(*) as * by finding_id` |

- **Return one row for each asset or finding.** An index holds many events for one finding. Use `stats latest(...) by` to keep the last one.
- **Rename your fields to the names in the [column guides](#the-columns).** For example: `| rename dest_ip as ip_address`.
- **Write `sort 0`, not `sort`.** Without the 0, Splunk keeps 10,000 rows and shows no message.
- **For a long query, use a saved search.** The Splunk team can then own it.
- **To join tables, use `stats` or `lookup`.** Splunk cuts a subsearch (`append`, `join`) at 50,000 rows, or at its time limit.
- **Only read.** The fetchers refuse a query that writes, such as `outputlookup`, `collect` or `delete`. They cannot see a write inside a saved search or a macro until it has run, so do not use one that writes.

If the fields of your JSON events are missing, add `| spath` before the first command that uses them.

## 3. Add the targets

```yaml
run:
  output_dir: ./evidence
  fetchers:
  - use: splunk_inventory
    targets:
    - name: servers                       # EVD-SPLUNK-INVENTORY-SERVERS
      base_url: https://splunk.example.com:8089
      search: '| inputlookup paramify_servers.csv'
      count_search: '| inputlookup paramify_servers.csv | stats count'
      secrets: { token: "${env:SPLUNK_DATA_TOKEN}" }
    - name: network-devices               # EVD-SPLUNK-INVENTORY-NETWORK-DEVICES
      base_url: https://splunk.example.com:8089
      search: '| savedsearch "Paramify network devices"'
      secrets: { token: "${env:SPLUNK_DATA_TOKEN}" }
```

**Do not change a `name` later.** A new name sends the data to a new evidence set.

**Give each target a name with different letters or digits.** `net-devices` and `net devices` give the same evidence set, so `paramify validate` refuses them.

| Target field | Required | Description |
|---|---|---|
| `name` | Yes | Names the dataset, its file and its evidence set. |
| `base_url` | Yes | Management URL, with port 8089. |
| `search` | Yes | The SPL query. |
| `earliest` | No | Start of the time range, such as `-30d`. Default: all time. |
| `count_search` | No | A second query that returns one `count`. The run fails if it does not match. |
| `allow_empty` | No | `true` if zero rows can be correct. Default: `false`. |
| `ca_bundle`, `verify_ssl` | No | As in the [Splunk README](../fetchers/splunk/README.md#targets-and-settings). |

To wait more than 15 minutes for a search, set `max_wait_minutes` in the entry's `config`.

Then run it:

```bash
paramify validate manifest.yaml
paramify run manifest.yaml
```

## 4. Set up an inventory in Paramify

1. Run `paramify preset splunk_inventory -f manifest.yaml`. It shows the values to enter, and the evidence set of each target.
2. Build one inventory pipeline with those values. See [Set up the pipeline](inventory_fetchers_guide.md#3-set-up-the-pipeline-once).
3. **Attach that pipeline to the evidence set of every target.** You do not need one pipeline for each target.
4. Run `paramify upload -f manifest.yaml`.

When an asset is no longer in a target's rows, Paramify archives it. This does not affect the assets of the other targets.

**Put each asset in one target only.** If two targets return the same `unique_asset_id`, the last upload sets its values, and Paramify can keep the asset active after one target stops returning it.

## 5. Set up vulnerabilities in Paramify

Each target needs its own pipeline. All the pipelines can use one preset.

1. Create the preset in **Resources → Pipeline Presets → Vulnerability & Configuration**. Use a CSV from the run's `issue-reports/` folder as the sample. The sample must contain every `severity` and `state` that your data uses, because the app offers only the values that it finds there.
2. On the **Set Base Properties** page, map the fields:

   | Paramify field | Column |
   |---|---|
   | Weakness Source Identifier | `weakness_id` |
   | Effective Date | `first_seen` |
   | Weakness Name | `title` |
   | Weakness Description | `description` |
   | Recommendation | `recommendation` |
   | CVE | `cve` |
   | Asset Identifier, and the inventory mapping | `asset_id` |

   <img src="img/splunk/08-preset-fields.png" width="640" alt="Key Fields and Aggregate Fields: each Paramify field is mapped to its column">

3. On the same page, set **Unique Record ID** to Weakness Name and Weakness Source Identifier. Paramify uses these fields to match a finding to its issue.
4. Under **Ignored Records**, select `state` and the value `fixed`. If you do not, these rows become open issues. Every other state, such as `risk accepted`, also becomes an open issue.

   <img src="img/splunk/09-preset-ids-and-ignored.png" width="640" alt="Unique Record ID has Weakness Name and Weakness Source Identifier. Ignored Records has the field state with the value fixed">

5. On the **Set Risk Properties** page, set **Mechanism Risk Rating** to `severity`. Then map each severity to a Paramify value.

   <img src="img/splunk/10-preset-severity.png" width="800" alt="Mechanism Risk Rating uses String Mappings on severity: each severity in the sample is mapped to a Paramify value">

6. For each target, create a pipeline in **Implementation → Pipelines → Vulnerability**, and apply the preset to it.

   <img src="img/splunk/11-one-pipeline-per-target.png" width="640" alt="The Vulnerability pipelines list has one pipeline for system-a and one for system-b">

7. Point each target at its pipeline:

   ```bash
   paramify assessments select splunk_vulnerability_report -f manifest.yaml \
     --target system-a --assessment "System A vulnerabilities" --close-cycle never
   ```

8. Run and send:

   ```bash
   paramify run manifest.yaml
   paramify issues upload -f manifest.yaml
   ```

**Start with `--close-cycle never`.** With `after_run`, Paramify closes each open issue that the cycle did not see. If the finding comes back later, Paramify opens a new issue. Change to `after_run` when you know that the row counts are correct. If one target fails, only its own pipeline stays open. The other targets still close.

A finding links to an asset only when its `asset_id` is the same as the asset's `unique_asset_id`.

---

## The columns

Empty values are permitted, except in the required columns. The fetchers also keep columns that are not in these lists. If a cell has more than one value, separate the values with `;`.

### Inventory

**Required:** `unique_asset_id` (different for each row, and always the same for one asset) and `asset_type` (such as `server`).

| Group | Columns |
|---|---|
| Identity | `host_name`, `serial_number`, `netbios_name`, `component`, `related_components`, `ato_system`, `tags` |
| Network | `ip_address`, `mac_address`, `url`, `subnet`, `internet_facing` |
| Software | `operating_system`, `os_version`, `patch_level`, `security_baseline` |
| Management | `system_admin`, `application_admin`, `location`, `asset_criticality`, `end_of_life_date`, `is_virtual`, `is_dynamic`, `authenticated_scan`, `last_seen` |

- `internet_facing`, `is_virtual`, `is_dynamic` and `authenticated_scan` are `true` or `false`.
- `asset_criticality` is `low`, `moderate`, `high` or `critical`.
- `end_of_life_date` has the format `2030-12-31`.

The file counts the values that it could not read in `summary.unrecognized_values`.

### Vulnerabilities

**Required:**

| Column | Content |
|---|---|
| `finding_id` | Different for each row, and always the same for one finding |
| `asset_id` | The `unique_asset_id` of the asset |
| `weakness_id` | The scanner's ID for the weakness, such as a plugin ID |
| `title` | The name of the weakness. Do not put changing values in it: a new title opens a new issue. |
| `severity` | Such as `critical`, `high`, `moderate`, `low`. Use the same words in every target. |
| `state` | Such as `open` or `fixed`. Use the same words in every target. |
| `first_seen`, `last_seen` | ISO dates, such as `2026-12-01T00:00:00Z` |

**Optional:** `cve`, `description`, `recommendation`, `due_date`, `resolved_at`, `cvss_score`, `cvss_vector`, `host_name`, `ip_address`, `port`, `protocol`, `operating_system`, `package_name`, `installed_version`, `fixed_version`, `exploit_available`, `known_exploited`, `scanner`, `ato_system`.

---

## When a run fails

Missing rows do damage: Paramify archives the missing assets and closes the missing issues. Splunk can drop rows and not report an error. Thus **a target delivers all its rows or none**. The other targets are not affected.

| Message | What to do |
|---|---|
| `` `sort host` keeps only some rows `` | Write `sort 0 host`. The `sort` can be inside a saved search or a macro. |
| `Subsearch produced ... truncating to maxout` | Replace `append` or `join` with `stats` or `lookup`. |
| `The search auto-finalized after it reached its time limit` | The same. |
| `` the query runs `outputlookup`, which writes data `` | Remove the command. It can be inside a saved search or a macro. |
| `has the same output file` or `has the same evidence set` | Two targets have names that are too similar. Change one of them. |
| `the token cannot search: vulns` | Add the index to the role, or correct its name. |
| `the search returned no rows` | Run the query in Splunk as the collection user. If zero rows is correct, set `allow_empty: true`. |
| `requires a .csv or KV store lookup definition` | The lookup does not exist, or the role cannot read it. |
| `Unable to find saved search` | The same, for a saved search. |
| `value(s) appear in more than one row` | Return one row for each asset or finding. |
| `is empty or missing in 12 of 12 rows` | A required column is missing. Rename your field, or fill it. |
| `an independent count says 12` | `search` and `count_search` do not agree. Look for a limit, such as `head`. |

**The fetchers cannot see every limit.** `head 100`, `top` and `dedup` remove rows because the query tells them to, and a role's search filter hides rows. Set `count_search` to count the source itself.

## Limits

- Tested on one Splunk Enterprise 10.4.3 instance. Splunk Cloud and distributed deployments are not tested.
- A search of 75,656 raw events in an index returned all of them.
- A search job returned 600,000 of 600,000 rows in a local test. Uploads of that size to Paramify are not tested.
- Each run reads the full dataset. There are no incremental pulls.

# tenable_vuln_scan_csv

Exports the newest completed run of a Tenable Vulnerability Management scan and flattens it into a CSV file with one row per finding. Use it for an assessment whose intake preset reads CSV columns. For Tenable's own `.nessus` file, use [`tenable_vuln_scan`](../vuln_scan/README.md).

This is an **issue-report** fetcher (`kind: issue_report`). Paramify's intake parser reads the report and creates issues. The report goes to an assessment, not to an evidence set. See the [issue-report fetchers guide](../../../docs/issue_report_fetchers_guide.md).

This CSV is **made by the fetcher**. It is not a Tenable export format. The assessment needs a CSV intake preset that maps the [columns](#columns) below.

## Report

| | |
|---|---|
| Tool | Tenable Vulnerability Management (Tenable.io), FedRAMP or commercial |
| Format | CSV, UTF-8, one header row, one row per finding |
| Assessment type | VULNERABILITY |
| Scope | One scan per target, identified by `scan_id` |

Tenable.sc (Security Center) has a different API. This fetcher does not support it.

## Columns

One row for each `ReportItem` in the `.nessus` file. The 25 columns in the table come first, always with these names and in this order. After them is a column for every other field in the file; see [Other fields](#other-fields). The fetcher does not remove rows. Informational findings (severity `Info`) and passed compliance checks are in the CSV. Use the intake preset to skip them if necessary.

A scan with an audit policy also gives compliance results. Each check is one `ReportItem`, and all the checks of one audit have the same plugin, port and protocol. The `compliance_*` columns hold the check's values; they are empty for a vulnerability finding.

| Column | Source in the `.nessus` file | Notes |
|---|---|---|
| `finding_id` | `host`, `plugin_id`, `port`, `protocol` and, for a compliance check, `compliance_check_id`, joined with `\|` | Stable identity of a finding from run to run. Use it as the unique key. Tenable sometimes reports one plugin twice on the same port with different output (for example a service detection plugin). Those rows have the same `finding_id`, because they are one finding. |
| `title` | `compliance_check_name`, or `plugin_name` when it is empty | Use it as the issue title. The plugin name of a compliance check is only the audit type, for example `Unix Compliance Checks`. |
| `host` | `ReportHost name` | The target as Tenable scanned it: an IP address or a host name. |
| `ip` | `host-ip` host property | Empty when Tenable does not give it. |
| `fqdn` | `host-fqdn` host property | Empty when Tenable does not give it. |
| `os` | `operating-system` host property | Empty when Tenable does not give it. |
| `port` | `ReportItem port` | `0` for findings that are not about a port. |
| `protocol` | `ReportItem protocol` | |
| `svc_name` | `ReportItem svc_name` | |
| `plugin_id` | `ReportItem pluginID` | |
| `plugin_name` | `ReportItem pluginName` | |
| `severity` | `ReportItem severity` | `Info`, `Low`, `Medium`, `High` or `Critical` (Tenable's 0 to 4). For a compliance check, Tenable sets it from the result: `FAILED` is `High`, `WARNING` and `ERROR` are `Medium`, `PASSED` is `Info`. |
| `risk_factor` | `risk_factor` | Tenable's value, for example `None` or `High`. |
| `cvss2_score` | `cvss_base_score` | |
| `cvss3_score` | `cvss3_base_score` | |
| `cve` | every `cve` element | All CVEs of the plugin, joined with `, `. |
| `synopsis` | `synopsis` | |
| `description` | `description` | Can have line breaks. The CSV quotes them. |
| `solution` | `solution`, or `cm:compliance-solution` when it is empty | |
| `plugin_output` | `plugin_output` | What the plugin found on this host. Can be long. |
| `compliance_check_id` | `cm:compliance-check-id` | |
| `compliance_check_name` | `cm:compliance-check-name` | |
| `compliance_result` | `cm:compliance-result` | `PASSED`, `FAILED`, `WARNING` or `ERROR`. |
| `compliance_actual_value` | `cm:compliance-actual-value` | The value the scan found. |
| `compliance_policy_value` | `cm:compliance-policy-value` | The value the audit expects. |

### Other fields

After the 25 columns, the CSV has a column for each other `ReportItem` attribute and child element, and for each `HostProperties` tag. Which fields a file has depends on the scan's plugins and policy, so the columns after the 25 can differ from scan to scan. A field that no item in the scan has gets no column.

- **Name:** a `ReportItem` field keeps its name in snake case: `pluginFamily` is `plugin_family`, and `exploit_available` stays as it is. A compliance element drops `cm:` as the columns above do: `cm:compliance-info` is `compliance_info`.
- **Host properties** get the prefix `host_`, so they cannot take a name such as `os` or `host`: `os` is `host_os`, `HOST_START` is `host_host_start` and `Credentialed_Scan` is `host_credentialed_scan`.
- **A name already taken** gets `_2`, `_3` and so on. The `<plugin_name>` element of some scans is `plugin_name_2`, because `plugin_name` is the `pluginName` attribute.
- **Order:** the `ReportItem` fields sorted by column name, then the host properties sorted by column name. The order does not depend on which host comes first.
- **No second column** for a field that one of the 25 already holds: `pluginID`, `pluginName`, `port`, `protocol`, `severity`, `svc_name`, `risk_factor`, `cvss_base_score`, `cvss3_base_score`, `cve`, `synopsis`, `description`, `solution`, `plugin_output`, the five `cm:compliance-*` elements in the table, `host-ip`, `host-fqdn` and `operating-system`. `cm:compliance-solution` gets `compliance_solution`, because `solution` holds it only when the item has no `solution` element.
- **Values:** an element that repeats in one item, such as `xref`, `see_also`, `cpe` or `bid`, gives one cell with its values joined with `, `, as `cve` does. A host property is on every row of its host. A field that an item does not have is empty. No value is cut short.

For example, a credentialed Windows scan adds `exploit_available`, `exploited_by_malware`, the `exploit_framework_*` flags, `vuln_publication_date`, `patch_publication_date`, `plugin_publication_date`, `plugin_modification_date`, `cvss_vector`, `cvss3_vector`, the temporal scores and vectors, `plugin_family`, `plugin_type`, `script_version`, `see_also`, `xref`, `unsupported_by_vendor`, and host properties such as `host_host_start`, `host_host_end`, `host_credentialed_scan`, `host_policy_used`, `host_hostname`, `host_netbios_name`, `host_mac_address` and `host_os`.

## Required env vars

| Var | Purpose |
|-----|---------|
| `TENABLE_ACCESS_KEY` | Tenable VM API access key of a user that can export the scans ([required permissions](../README.md#required-permissions)) |
| `TENABLE_SECRET_KEY` | The matching API secret key |
| `TENABLE_SCAN_ID` | Numeric ID of the scan to export. Set it per target in the manifest |
| `EVIDENCE_DIR` | Output directory. The runner sets it to `<run>/issue-reports/` |

### Optional

The same settings as [`tenable_vuln_scan`](../vuln_scan/README.md#optional): `api_base_url`, `time_zone`, `history_today_only`, `max_scan_age_days`, `export_wait_seconds`, `export_poll_seconds`, `ssl_verify` and `allow_empty`.

## How to run

```bash
# Once: select the Paramify assessment that this scan feeds
paramify assessments select tenable_vuln_scan_csv

# Each collection cycle
paramify run manifests/<your>.yaml
paramify issues upload
```

```yaml
run:
  output_dir: ./evidence
  fetchers:
    - use: tenable_vuln_scan_csv
      config:
        assessment_id: <uuid>          # set by `paramify assessments select`
        assessment_name: Prod Vuln Scan
        close_cycle: after_run         # or: never
      secrets:
        access_key: ${env:TENABLE_ACCESS_KEY}
        secret_key: ${env:TENABLE_SECRET_KEY}
      targets:
        - scan_id: "12345"
```

Do not send the same scan to one assessment with both `tenable_vuln_scan` and `tenable_vuln_scan_csv`. Each assessment has one intake preset, for one format.

## What it does

For each target:

1. Selects the run and downloads its `.nessus` export, the same as [`tenable_vuln_scan`](../vuln_scan/README.md#what-it-does) steps 1 to 5. The download goes to a temporary directory, not to `EVIDENCE_DIR`. The runner sends every file in `EVIDENCE_DIR` as a report.
2. Reads the `.nessus` file one host at a time, so a large report does not have to fit in memory. The parser refuses entity declarations and external references.
3. Reads it a second time, the same way. The first read collects only the names of the fields, which the header needs before the first row. The second writes the CSV to `<name>.part` and renames it when it is complete.
4. Deletes the temporary `.nessus` file.

## Output

Writes `tenable_vuln_scan_csv_{scan_id}.csv` into `EVIDENCE_DIR` for each target. The filename includes the target because all targets write into one `issue-reports/` directory.

The uploader does not accept a report larger than 512 MB. Each host property repeats on every row of its host, so the CSV can be several times the size of the `.nessus` file when hosts carry many properties, such as patch summaries or netstat entries. It is about two thirds of a 9 MB Windows scan, but 3 to 18 times the `.nessus` for scans with many properties per host. A scan whose CSV fits at 0.1.0 can be over 512 MB at 0.2.0. The fetcher stops as soon as the CSV passes 512 MB, writes no report and fails with `bad_config`, so the run fails before the upload does. Split such a scan in Tenable.

## Caveats

- **Empty is a failure:** A run with no hosts, or with hosts but no findings, gives a CSV with only the header row. If Paramify processes that report with a cycle close, it resolves every open issue on the assessment. So the fetcher writes no file and fails with `partial_failure`, unless `allow_empty` is `true`.
- **Bad XML is a failure:** If the `.nessus` file is not valid XML, the fetcher writes no file and fails with `partial_failure`.
- **Over 512 MB is a failure:** If the CSV passes the uploader's 512 MB limit, the fetcher stops writing, leaves no file and fails with `bad_config`. Split the scan in Tenable into smaller scans, one target each.
- **Freshness and scope:** The same as [`tenable_vuln_scan`](../vuln_scan/README.md#caveats).

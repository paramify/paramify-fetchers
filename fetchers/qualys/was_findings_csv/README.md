# qualys_was_findings_csv

The Qualys Web Application Scanning (WAS) findings in the API user's scope, as a CSV with the layout of the file you
download from the **Detections** list in Qualys. Use it when an assessment already has an intake preset for that
download: the preset reads this file with no change. For a new assessment, use
[`qualys_was_findings`](../was_findings/README.md), which writes the API's own JSON.

Both fetchers read the same findings with the same settings: open vulnerabilities by default, ignored ones included.
Send the file with `paramify issues upload` ([guide](../../../docs/pipelines_guide.md)).

**The file is for Paramify, not for a spreadsheet.** A finding name that starts with `=`, `+`, `-` or `@` stays as
Qualys gave it, because presets match on names. A spreadsheet can run such a cell as a formula.

## The file

`qualys_was_findings_csv.csv`: UTF-8 with no BOM, LF line ends. Lines 1 to 11 say what the file is, when it was made
and what was read. The header is on line 12, as in the download. One row is one finding, sorted by `ID`.

This is an API-built report, not a Qualys download, and line 2 of the file says so.

| Column | From the API |
| --- | --- |
| `ID` | `id`, the number that identifies the finding (not `uniqueId`) |
| `Name/Title`, `Web Application` | `name`, `webApp.name`, unchanged |
| `Group`, `Group Title` | The finding's group, see below |
| `Severity` | `severity`, 1 to 5 |
| `Original Severity` | `originalSeverity`, or `severity` when nobody edited it |
| `Criticality` | From `severity`: 1 and 2 `LOW`, 3 `MEDIUM`, 5 `HIGH`. Empty for 4, because no download seen so far has one; the log says how many |
| `Is Found` | From `status`: `true` for `NEW`, `ACTIVE` and `REOPENED`, `false` for `FIXED`. Empty for `PROTECTED`, for the same reason |
| `Is Ignored` | `isIgnored`: `true` or `false` |
| `Fixed Date` | `fixedDate`, only when `Status` is `FIXED` |
| `Status`, `QID`, `Finding Type`, `URL`, `QDS`, `Parameter`, `Times Detected`, `UUID` | `status`, `qid`, `findingType`, `url`, `detectionScore`, `param`, `timesDetected`, `uniqueId` |
| `First Detection Date`, `Last Detected`, `Last Tested Date`, `Ignored Date`, `Updated` | `firstDetectedDate`, `lastDetectedDate`, `lastTestedDate`, `ignoredDate`, `updatedDate` |
| `CWE IDs` | `cwe`, in number order: `CWE-79,CWE-88` |
| `OWASP Top Ten` | The `owasp` name without its number and year: `Injection`. Empty when a finding has more than one |
| `Ignored By`, `Ignored Reason`, `Ignored Comment` | `ignoredBy` as `First Last (username)`, `ignoredReason`, `ignoredComment` |
| `Type Detected` | `CONFIRMED_VULNERABILITY` or `POTENTIAL_VULNERABILITY` from `type` and `potential`, or `INFORMATION_GATHERED` |

Dates are in the download's form but always in UTC: `04 Jun 2025 01:18 PM GMT`. The download uses the time zone of the
person who made it, such as `GMT-4`.

**These 20 columns are always empty**, because the findings search does not return them in a form the download is known
to use: `Age`, `Time to remediate`, `Application Type`, `CISA Known Exploits`, `CISA KEV Due Date`,
`CISA KEV Added Date`, `Comment`, `Customer ID`, `CVE IDs`, `Ignored Reactivate Date`,
`OWASP API Top Ten`, `Parameter Type`, `Reference Number`, `Retest Status`, `Serial Number`, `Code`, `Update Reason`,
`History ID`, `Endpoint ID` and `Is Custom Vulnerability`. A preset that reads one of them gets nothing.

## Group

The findings search leaves the group out, but reading one finding returns it. In the downloads checked so far, every QID
had one group, so the fetcher reads one finding for each QID and uses its group for all findings with that QID. Findings
imported from other tools can share QID 0, so each of those is read.

| API code | `Group` | `Group Title` |
| --- | --- | --- |
| `INFO` | Information Disclosure | INFO |
| `PATH` | Path Disclosure | PATH |
| `XSS` | Cross-Site Scripting | XSS |
| `SQL` | SQL Injection | SQL |
| `IG_DIAG` | Scan Diagnostics | DIAG |
| `IG_WEAK` | Security Weaknesses | WEAK |

Any other code is written as it is in both columns, with a warning in the log, so an ignore rule cannot hide the
finding by mistake. A finding with no group has both columns empty, as in the download.

## Calls

| Call | Why |
| --- | --- |
| `POST /qps/rest/3.0/count/was/finding` | The number of findings the filters match, so a short read fails |
| `POST /qps/rest/3.0/search/was/finding` | The findings, up to 1,000 per page |
| `GET /qps/rest/3.0/get/was/finding/<id>` | The group, one call for each QID |

A run makes one call for each different QID on top of the search, one second apart by default. They count toward the
subscription's API limit. The API user needs the WAS module and the API Access permission.
Each imported finding also costs one call. When these calls would take longer than the run's timeout, the run stops
before the first one as `bad_config` and says which settings to change.

The platform's host limits (`host_ids`, `asset_group_ids`, `include_tags`, `exclude_tags`) do not apply to web
applications, and the run fails when one is set. Set each to `""` on this entry, as
[`examples/qualys_reports.yaml`](../../../examples/qualys_reports.yaml) does, and use `webapp_tag_ids` to select web
applications.

## Fixed findings

By default the file has open findings only. A fixed finding leaves the file, and with `close_cycle: after_run` the
cycle close resolves its issue. With `FIXED` in `statuses`, map the preset's closed date to `Fixed Date`. If Qualys
gives no date for a fixed finding, the run fails, because the finding would look open.

## When the run fails

No file is written when the read is not complete. These cases fail the run, in addition to
[those of `qualys_was_findings`](../was_findings/README.md#failure-behaviour):

- a group read that fails after the retries, or that returns a different finding;
- no group on any QID, when there is more than one;
- a finding with no name, web application name or `isIgnored`, a severity that is not 1 to 5, or a date that cannot
  be read.

Only synthetic fixtures belong in this repository.

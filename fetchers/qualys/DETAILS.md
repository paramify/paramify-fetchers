# Qualys fetchers: details

For a person who investigates a result or keeps the fetchers in operation. To set up Qualys, see the [Qualys page](README.md). For the assessment reports, see [Qualys assessment reports](REPORTS.md).

## How ages are counted

- The age of a vulnerability starts when Qualys first found it. If Qualys opened it again, the age starts at the last reopening.
- `qualys_vulnerability_remediation` counts the days to fix in the same way. It looks back 90 days. To change this, set `lookback_days` on that fetcher.
- The default of `remediation_days` reads severity 5 and 4 as high (30 days), 3 as moderate (90) and the others as low (180).

## Limits on what is read

`host_ids`, `asset_group_ids`, `include_tags` and `exclude_tags` limit every fetcher except the two for web applications. A server must pass each limit that is set. The evidence records the limits in `metadata.collection_scope`.

To leave out servers that are not in your boundary, `exclude_tags` is the safest. A new server without a tag stays in the evidence.

## Where the password goes

The fetchers send it only to a `qualysapi.` host on a Qualys domain. For a private cloud platform, set `private_cloud_host` to the host name, for example `qualysapi.qualys.example.com`, and use the same host in `api_url`.

## API limits

Qualys limits the calls for each subscription: by default 2 at a time and 300 an hour for the Standard API service ([Qualys API Limits](https://cdn2.qualys.com/docs/qualys-api-limits.pdf)). The fetchers make one call at a time.

| Fetchers | Longest wait that they accept |
|---|---|
| The five evidence fetchers | 5 minutes |
| The four assessment reports | 1 minute |

If Qualys asks for a longer wait, the run fails with `rate_limited`. Run it again later.

## API versions

Qualys gives an end date to old API versions. These dates are from the Qualys pages on December 28, 2026:

| API | Used by | End of support | End of life |
|---|---|---|---|
| [Host list](https://docs.qualys.com/en/vm/qweb-all-api/mergedProjects/qapi-assets/host_lists/host_list.htm) 5.0 | Host inventory, scan coverage, tag limits | February 2027 | August 2027 |
| [Host detection](https://docs.qualys.com/en/vm/qweb-all-api/mergedProjects/qapi-assets/host_lists/host_detection.htm) 5.0 | Vulnerability findings, remediation | February 2027 | August 2027 |
| [Web Application Scanning](https://notifications.qualys.com/api/2026/11/30/end-of-support-eos-noticeweb-application-scanning-apis-version-3-0) 3.0 | Both web application fetchers | May 31, 2027 | December 31, 2027 |

After the end of life, the calls stop. Update the fetchers before then.

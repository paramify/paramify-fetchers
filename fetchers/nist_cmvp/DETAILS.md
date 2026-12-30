# NIST CMVP fetcher: details

For a person who investigates a result or writes a validator. To set up the fetcher, see the [NIST CMVP page](README.md).

## What a record says

A certificate is validated only when all of these are true:

- The page is for that certificate number.
- Status is Active.
- Standard is FIPS 140-2 or FIPS 140-3.
- The sunset date is today or later (UTC).

Every other certificate gets a `reason`. The first five are verdicts: the
certificate is not validated (`validated: false`). The last two mean the run
could not check the certificate, so `validated` is `null`:

| Reason | Meaning |
|---|---|
| `historical` | Status is Historical. |
| `revoked` | Status is Revoked. |
| `sunset_passed` | Status is Active, but the sunset date is before today. |
| `status_unknown` | Status is missing or has another value, or the standard is not FIPS 140-2 or FIPS 140-3. |
| `not_found` | NIST has no page for the number (HTTP 404 or 410), or the page heading names a different number. |
| `parse_error` | The page could not be read, for example a missing sunset date. An HTTP 200 page with no `Certificate #` heading and no Details rows, such as a maintenance or block page, is also a `parse_error`, not `not_found`. |
| `fetch_error` | The page could not be fetched after retries. |

Each record also carries the module name, vendor, standard, status, historical
reason, sunset date, overall level, module type, embodiment, caveat, security
level exceptions and validation history.

A `parse_error` or `fetch_error` on any certificate makes the run exit 1, but
the other certificates are still checked and written. The run reports
`rate_limited` if a certificate was still answered with HTTP 429 after retries,
`target_unreachable` if every certificate was a `fetch_error`, and
`partial_failure` otherwise. The other reasons are verdicts, so the run still
exits 0.

When any certificate could not be checked, the summary's
`certificates_validated`, `certificates_not_validated` and verdict counts
(`historical`, `revoked`, `sunset_passed`, `status_unknown`, `not_found`) are
`null`. The `parse_error` and `fetch_error` counts are still written. A validator
that reads one of the null counts finds no number and fails, instead of passing
on a partial read.

## Requests

Requests go one at a time, with a 30-second timeout. A timeout, connection
error, HTTP 429 or HTTP 5xx is retried twice. On HTTP 429 the retry waits for a
numeric `Retry-After` header, up to 60 seconds.

To read from a mirror, set `base_url` (`NIST_CMVP_BASE_URL`). The default is `https://csrc.nist.gov`.

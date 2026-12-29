# Sophos fetchers: details

For a person who investigates a failure or changes a fetcher. To set up Sophos, see the [Sophos page](README.md).

## Where the credential goes

The fetchers get the address of the tenant's data region from Sophos (`whoami`), so you do not set a
region. The settings `auth_url` and `global_url` replace the Sophos addresses. They are only for a
test double.

The client sends the client secret and the token only to Sophos hosts.
`SOPHOS_AUTH_URL`, `SOPHOS_GLOBAL_URL` and the data-region host that `whoami`
returns must use `https`, and the host must be `sophos.com` or end with
`.sophos.com`. Plain `http` is accepted only for a loopback host, such as a
local test double. Any other value fails the run with `bad_config` before the
fetcher asks for a token.

## Paging, missing facts and retries

- Every list call reads every page, and the fetcher compares the count it
  collected with the total that Sophos reports. If they differ, the run fails.
- If Sophos leaves out a fact, the fetcher writes `null`, names the fact in
  the item's `unread_facts`, and exits non-zero. It never writes `false` for a
  value it did not read.
- On HTTP 429, 5xx or a network error, the client tries a call up to 6 times
  with exponential backoff. The token request uses the same retries. The waits
  add up to more than one minute, because Sophos limits each credential to
  100 calls a minute. Only HTTP 400 or 401 from the token service is
  `auth_failed`.
- If Sophos returns the same page key twice, or more than 10,000 pages, the
  run stops with `partial_failure`.
- No fetcher calls `GET /endpoints/{id}/tamper-protection`. That route
  returns tamper protection passwords.

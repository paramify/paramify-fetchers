# Public TLS scan

`web_tls_scan` scans public hostnames with the Qualys SSL Labs API v4 and records each host's TLS grade, certificate expiry, protocol support and known-vulnerability checks.

## Environment variables

| Variable | Required | Description |
|---|---|---|
| `WEB_TLS_SCAN_EMAIL` | Yes | Email address registered with the SSL Labs API v4. It is an identity, not a token |
| `WEB_TLS_SCAN_HOSTS` | Yes | Comma-separated public hostnames to scan |

Register the email once at `https://api.ssllabs.com/api/v4/register`. See the [SSL Labs API documentation](https://github.com/ssllabs/ssllabs-scan/blob/master/ssllabs-api-docs-v4.md).

## Qualys SSL Labs terms of use

Use of the API is subject to the [Qualys SSL Labs terms of use (PDF)](https://www.ssllabs.com/downloads/Qualys_SSL_Labs_Terms_of_Use.pdf). Read them before you run this fetcher.

- **Scan only with permission.** Put a host in `WEB_TLS_SCAN_HOSTS` only if its owner has given you permission to scan it.
- **Your information is shared with Qualys.** The fetcher works by sending assessment requests to remote SSL Labs servers, which run the scan. Qualys receives the host names, your registered email address and the results. The servers you scan are told the IP address of the machine that asked.
- **Service messages come first.** Each run shows these terms and every message from the SSL Labs `info` request before it submits a scan. If the messages can't be read, nothing is scanned and the run fails.
- **Non-commercial, open source use.** The terms allow the API in freely downloadable, non-commercial tools released under an OSI-approved open source license. This repository is free to download under the GPL-3.0, and you run the fetcher yourself against your own hosts. Charging for scans, or running them as a service for others, needs Qualys's express permission.

This project is not affiliated with or officially supported by SSL Labs.

## Wiring into a manifest

```bash
paramify manifest add web_tls_scan
paramify manifest set-secret web_tls_scan email WEB_TLS_SCAN_EMAIL
paramify manifest set-config web_tls_scan hosts "app.example.com,proxy.example.com"
```

## Notes

- Qualys runs the scan from the internet, so a host must be publicly reachable. Results are requested with `publish=off`.
- Each run starts a fresh scan. Hosts are scanned one at a time, and a scan is polled for up to about 20 minutes. The whole run stops scanning after about 28 minutes, just before the 30-minute timeout, and records every host it did not finish as a timeout. Split a long host list.
- If any host cannot be scanned, or SSL Labs cannot test one of its endpoints (an unreachable IPv6 address, for example), the run fails and the pass counts are `null`. The endpoint's `status_message` says why.
- `null` for a protocol or vulnerability means it was not established, never that it is absent. An inconclusive vulnerability test does not fail a host.

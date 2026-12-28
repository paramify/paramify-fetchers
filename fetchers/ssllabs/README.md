# SSL Labs

`ssllabs_tls_scan` scans public hostnames with the Qualys SSL Labs API v4 and records each host's TLS grade, certificate expiry, protocol support and known-vulnerability checks.

## Environment variables

| Variable | Required | Description |
|---|---|---|
| `SSLLABS_EMAIL` | Yes | Email address registered with the SSL Labs API v4. It is an identity, not a token |
| `SSLLABS_HOSTS` | Yes | Comma-separated public hostnames to scan |

Register the email once at `https://api.ssllabs.com/api/v4/register`. See the [SSL Labs API documentation](https://github.com/ssllabs/ssllabs-scan/blob/master/ssllabs-api-docs-v4.md).

## Qualys terms of use

The scan runs on Qualys's servers, not locally. The fetcher sends assessment requests to remote SSL Labs servers, so the host names you configure and the results are shared with Qualys, and the servers you scan are told the IP address of the machine that asked.

Use of the API is subject to the [SSL Labs terms of use](https://www.ssllabs.com/about/terms.html):

- They allow the API in freely downloadable, non-commercial tools released under an OSI-approved open source license. This repository is free to download under the GPL-3.0, and you run the fetcher yourself, with your own registered email, against your own hosts.
- They allow scans only of hosts whose owner has given you permission.
- They don't allow commercial use without Qualys's express permission. Charging for scans, or running them as a service for others, needs that permission.

Each run prints these terms and any message from the SSL Labs service before it submits a scan.

This fetcher is not affiliated with or officially supported by SSL Labs.

## Wiring into a manifest

```bash
paramify manifest add ssllabs_tls_scan
paramify manifest set-secret ssllabs_tls_scan email SSLLABS_EMAIL
paramify manifest set-config ssllabs_tls_scan hosts "app.example.com,proxy.example.com"
```

## Notes

- Qualys runs the scan from the internet, so a host must be publicly reachable. Results are requested with `publish=off`.
- Each run starts a fresh scan. Hosts are scanned one at a time, and a scan is polled for up to about 20 minutes. The whole run stops scanning after about 28 minutes, just before the 30-minute timeout, and records every host it did not finish as a timeout. Split a long host list.
- If any host cannot be scanned, or SSL Labs cannot test one of its endpoints (an unreachable IPv6 address, for example), the run fails and the pass counts are `null`. The endpoint's `status_message` says why.
- `null` for a protocol or vulnerability means it was not established, never that it is absent. An inconclusive vulnerability test does not fail a host.

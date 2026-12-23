# SSL Labs

`ssllabs_tls_scan` scans public hostnames with the Qualys SSL Labs API v4 and records each host's TLS grade, certificate expiry, protocol support and known-vulnerability checks.

## Environment variables

| Variable | Required | Description |
|---|---|---|
| `SSLLABS_EMAIL` | Yes | Email address registered with the SSL Labs API v4. It is an identity, not a token |
| `SSLLABS_HOSTS` | Yes | Comma-separated public hostnames to scan |

Register the email once at `https://api.ssllabs.com/api/v4/register`. See the [SSL Labs API documentation](https://github.com/ssllabs/ssllabs-scan/blob/master/ssllabs-api-docs-v4.md).

## Wiring into a manifest

```bash
paramify manifest add ssllabs_tls_scan
paramify manifest set-secret ssllabs_tls_scan email SSLLABS_EMAIL
paramify manifest set-config ssllabs_tls_scan hosts "app.example.com,proxy.example.com"
```

## Notes

- Qualys runs the scan from the internet, so a host must be publicly reachable. Results are requested with `publish=off`.
- Each run starts a fresh scan. Hosts are scanned one at a time, a scan is polled for up to about 20 minutes, and the fetcher times out after 30 minutes in total. Split a long host list.
- If any host cannot be scanned, the run fails and the pass counts are `null`.

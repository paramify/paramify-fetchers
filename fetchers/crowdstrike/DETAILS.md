# CrowdStrike fetchers: details

For a person who writes a host filter, investigates a failure, or changes a fetcher. To set up CrowdStrike, see the [CrowdStrike page](README.md).

## Limit the hosts

`crowdstrike_hosts` and `crowdstrike_host_inventory` collect every host in the
tenant by default. Set `host_filter` to collect only some. It takes any
[Falcon Query Language (FQL)](https://developer.crowdstrike.com/api-reference/falcon-query-language/#using-fql-in-a-filter)
expression and is sent to Falcon unchanged.

```yaml
config:
  cloud_region: us-2
  host_filter: "platform_name:'Windows'+product_type_desc:'Server'"
```

Write each condition as `property:[operator]value`. These forms were checked
against a live tenant when the setting was added (December 2026):

| To collect | `host_filter` |
|---|---|
| One platform | `platform_name:'Linux'` |
| Everything except a platform | `platform_name:!'Windows'` |
| Any of several values | `product_type_desc:['Server','Domain Controller']` |
| Hostnames with a prefix | `hostname:'web-*'` |
| Hostnames that contain text | `hostname:*'*sql*'` |
| One Active Directory domain | `machine_domain:['CORP.example.com','corp.example.com']` |
| Hosts with a kind of tag | `tags:*'FalconGroupingTags/*'` |
| One cloud provider | `service_provider:'AWS_EC2_V2'` |
| Seen since a date (UTC) | `last_seen:>='2026-12-01T00:00:00Z'` |
| Seen in the last 7 days | `last_seen:>'now-7d'` |
| Both conditions (and) | `platform_name:'Windows'+product_type_desc:'Server'` |
| Either condition (or) | `platform_name:'Linux',platform_name:'Mac'` |
| Grouped conditions | `(platform_name:'Windows'+product_type_desc:'Server'),(platform_name:'Linux')` |

- **Put the whole expression in double quotes in the manifest.** FQL uses single
  quotes around strings and dates. Booleans and integers take no quotes.
- **Match the case Falcon stores.** `platform_name:'windows'` matches nothing.
  Some properties, such as `hostname`, ignore case in a wildcard match, and others,
  such as `machine_domain`, do not. One domain can have several spellings, so list
  each one.
- **To find the values to use,** run `crowdstrike_hosts` once without a filter. Its
  records use Falcon's own property names. `crowdstrike_host_inventory` renames
  some, for example `platform_name` to `os_platform`.
- A host with no value for a property does not match a condition on that value.
- FQL allows 20 properties in one expression. Operators can act differently from
  one property to another, so check the record count on the first run.
- An invalid expression or an unknown property gets a `400` and the run fails. A
  valid expression that matches nothing succeeds with no records.
- The filter applies to these two fetchers only. The Spotlight fetchers still
  collect findings for every host.

Both write the expression to the evidence as `filter`.

## Which cloud the evidence came from

Every evidence file has a `cloud` block:

```json
"cloud": {
  "api_base_url": "https://api.laggar.gcw.crowdstrike.com",
  "cloud_region": "us-gov-1",
  "reported_cloud_region": "us-gov-1"
}
```

`cloud_region` is what the configuration resolved to. `reported_cloud_region` is
what the **tenant itself** said at authentication, from Falcon's `X-CS-Region`
response header — the only one of the two that is not simply a restatement of
the manifest. For a FedRAMP package the distinction matters: it is what lets an
assessor confirm the evidence came from GovCloud rather than the commercial
cloud. When the two disagree the run logs a warning and continues, because the
header is informational and should not fail a collection.

`cloud_region` accepts other spellings, such as `usgov1`, `US_GOV_1` and `gov1`. An unknown
region fails the run. `api_base_url` overrides the region. The runner gives a fetcher only the
settings in the manifest, so an exported `CROWDSTRIKE_CLOUD_REGION` or
`CROWDSTRIKE_API_BASE_URL` has no effect. The client also reads `.env` in the repository folder, so
a value there does have an effect. Use the manifest, so that the region is in one place.

## Requests

- The client renews its token one minute before it expires.
- On HTTP 429, 5xx or a network error, the client tries a call up to 5 times. It
  obeys `Retry-After`, up to 60 seconds.
- Entity lookups use batches of 100 IDs.
- Alerts have a **composite ID** (`<cid>:ind:<id>`), not the plain resource ID
  that Falcon uses for other things.
- `crowdstrike_firewall_policies` reads the policy list, and also the policy containers. Only a
  container has `enforce`, `test_mode`, `default_inbound` and `default_outbound`. CrowdStrike's API reference
  gives **Firewall management** as the scope of all these requests.

### The `next` and `after` cursor

The client always **sends** the cursor as `after`, but Falcon returns it under different names:

| Endpoint | Response model | Cursor field |
|---|---|---|
| Spotlight combined | `DomainAPIQueryPagingV1` | `after` |
| Zero Trust queries | `DomainSearchAfterPaging` | `next` |

The client reads the first text value in `after`, `next` and `offset`. It ignores a number in
`offset`, because other endpoints use that name for a position. The specification does not say
which field of `DomainSearchAfterPaging` is the cursor. If the Zero Trust host list ever has
exactly one page, check this first.

## Test without a Falcon tenant

`tools/crowdstrike_mock.py` is a local server that answers the requests of these fetchers:

```bash
python tools/crowdstrike_mock.py --port 8787
# in another terminal:
export CROWDSTRIKE_CLIENT_ID=mock-id CROWDSTRIKE_CLIENT_SECRET=mock-secret
paramify run examples/crowdstrike_mock_run.yaml
```

To see how a fetcher acts on a failure, start the mock with one of these variables:

| Variable | What the mock does |
|---|---|
| `CROWDSTRIKE_MOCK_RATE_LIMIT=n` | The first `n` calls to each path return 429. |
| `CROWDSTRIKE_MOCK_FORBID=/path` | That path returns 403, as for a module without a license. |
| `CROWDSTRIKE_MOCK_ENDLESS=1` | The cursor never ends. |
| `CROWDSTRIKE_MOCK_PARTIAL_ERRORS=1` | The response is 200, but has a list of `errors`. |

A 200 with `errors` fails the run, because the data is not complete. A cursor that repeats also
fails the run.

## The tests

| Test file | What it checks |
|---|---|
| `test_crowdstrike_fetchers.py` | Each evidence fetcher against the mock, and the field names against CrowdStrike's schema |
| `test_crowdstrike_requests.py` | The paths, parameters and page sizes that the fetchers send |
| `test_crowdstrike_resilience.py` | Retries, 403, cursors and token renewal |
| `test_crowdstrike_pagination.py` | That paging gets each record one time |
| `test_crowdstrike_real_responses.py` | The fetchers against real recorded responses. It skips if you did not download them. |

The schema comes from [gofalcon](https://github.com/CrowdStrike/gofalcon), CrowdStrike's own Go
SDK. When CrowdStrike changes its API, get the schema again and read the difference. A field that
is gone is important:

```bash
python tools/crowdstrike_schema_check.py --refresh   # field names
python tools/crowdstrike_schema.py --refresh         # types and permitted values
python tools/crowdstrike_schema.py --validate        # check the mock's data against them
```

To download the recorded responses, which stay under their own licenses and out of git:

```bash
python tools/crowdstrike_corpus.py --list    # the sources and their licenses
python tools/crowdstrike_corpus.py
pytest tests/test_crowdstrike_real_responses.py
```

- **Required fields.** The schema marks fields as required that real responses do not always have.
  The tests do not enforce them.
- **Page size.** The maximum is different for each endpoint. If you change a default in the shared
  client, run `test_crowdstrike_requests.py`.

## What is not proved

- **Policies, firewall, FileVantage and Zero Trust.** There are no recorded responses for these.
  They run on sample data that agrees with CrowdStrike's schema.
- **Paging.** The recorded responses are single records, without the API envelope. Paging is
  tested only against the mock.
- **An incorrect total.** Some endpoints page by position, and the client trusts the `total` that
  Falcon gives. If the total is too low, records are missing and the run passes.
- **Filters.** The tests check field names for the Spotlight filter only.

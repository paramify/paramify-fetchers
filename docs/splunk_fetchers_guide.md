# Writing a Splunk fetcher

This guide is for a fetcher that collects **evidence about Splunk**: its configuration, its access and its activity. To run the fetchers that exist, or to set up access, see the [Splunk README](../fetchers/splunk/README.md).

To pull **data from Splunk**, such as an asset table or vulnerability findings, do not write a fetcher. Add a target to one of the three that exist: [Pulling data from Splunk](splunk_data_guide.md). They share [`_shared/search_job.py`](../fetchers/splunk/_shared/search_job.py), which reads more than 50,000 rows and refuses a partial result.

**You need:** [the repo installed](../README.md#install) · [the fetcher contract](fetcher_contract_guide.md) · a Splunk Enterprise instance and [a token](../fetchers/splunk/README.md#setting-up-access-for-the-evidence-fetchers) for the real run

---

## How a fetcher is built

Every fetcher has the same shape. [`index_retention/fetcher.py`](../fetchers/splunk/index_retention/fetcher.py)
is the whole pattern in 63 lines:

```python
NAME = "splunk_index_retention"
CAPABILITIES = ["search", "rest_properties_get"]

def index_row(entry):                 # one Splunk entry -> one evidence row, field by field
    ...

def collect(client, config):
    entries = client.list_indexes()
    if entries is None:               # the call failed; the client already recorded why
        return None
    rows = [index_row(e) for e in sorted(entries, key=lambda e: e["name"])]
    return {"summary": summarize(rows), "indexes": rows}

if __name__ == "__main__":
    sys.exit(run(NAME, collect, CAPABILITIES))
```

`run()` in [`_shared/splunk_client.py`](../fetchers/splunk/_shared/splunk_client.py) does everything else. It reads the
target, checks capabilities, calls `collect`, writes the evidence file with a
standard `metadata` block, and reports failures to the runner. It also
catches an unexpected response, so a bad day still leaves evidence and a
reason.

The rules:

1. **One question, one fetcher, one evidence set.** If you're describing it
   with "and also", it's two fetchers.
2. **Go through the client.** `get`, `list`, `search` and `list_indexes`
   handle paging, namespaces, retries and Splunk's silent partial answers.
   Never call `requests` yourself.
3. **Prefer configuration endpoints to log searches.** Search `_internal` or
   `_audit` only when the answer exists nowhere else, and keep it to one
   readable query per question.
4. **Return None when a call you need failed.** The evidence then carries no
   records, so nothing can pass on half an answer. A completeness check that
   fails (`client.expect`, the index cross-checks) keeps the records and marks
   the evidence partial.
5. **Build every row field by field.** Never copy Splunk's `content` block. It
   carries password hashes and UI preferences.
6. **Report state, not verdicts.** Fields like `silent`, `stale` and `dormant`
   state facts against a recorded threshold. Pass or fail is the job of
   validators.
7. **Keep instructions to one paragraph, 80 words or fewer.** Put the detailed
   rules in the [Splunk README](../fetchers/splunk/README.md).

### Adding a fetcher

1. Copy `index_retention/` to `fetchers/splunk/<name>/`. Name it
   `splunk_<name>`, with evidence set `EVD-SPLUNK-<NAME>`.
2. Set `CAPABILITIES` to exactly what your endpoints need, and add a row to
   [the role table](../fetchers/splunk/README.md#the-collection-role) in the README.
3. Write `index_row`-style row builders, `collect` and a summary.
4. In `fetcher.yaml`, keep the `target_schema` block as it is and add a
   `config_schema` entry for each `CONFIG` setting.
5. In `tests/test_splunk_fetchers.py`, add the fetcher to `FETCHERS` and its
   endpoints to `FakeSplunk`. The shape, complete-run and partial-data tests
   then cover it; add one test for its verdicts.
6. Run `pytest tests/test_splunk_fetchers.py`, `ruff check fetchers/splunk`,
   and `paramify list`, then a real run against a Splunk instance.

---

## What the client guards against

Splunk returns partial data without an error in several ways. Its [REST API basics](https://help.splunk.com/en/splunk-enterprise/leverage-rest-apis/rest-api-user-manual/10.4/rest-api-user-manual/basic-concepts-about-the-splunk-platform-rest-api)
page describes the paging and namespace rules.

- **`count` defaults to 30.** `list()` reads with `count=0` and must match
  `paging.total`.
- **Knowledge objects are namespaced.** `services/saved/searches` returns
  only the caller's app; read `servicesNS/-/-/`.
- **`data/indexes` omits metric indexes** unless `datatype=all`.
  `list_indexes()` also requires the list to match `indexes.conf` and every
  index the search peers can search.
- **A denied search is empty results plus a WARN.** `search()` fails on any
  WARN or ERROR message.
- **Values mix renderings.** Under `output_mode=json` some fields are native
  booleans and numbers and others strings (`currentDBSizeMB` arrives as
  `"0"`, which is truthy). Read them with `as_bool` and `as_int`.
- **A search returns 50,000 rows at most.** `search()` does not detect this limit.
  Aggregate with `stats` or `tstats`, and compare the row count with a second
  search and `client.expect` when the result can be large.

Transient failures (429, 5xx, a connection that failed or dropped) are retried
up to four times with backoff. TLS failures are not. A connection gets 30
seconds to open, TLS handshake included, and 120 seconds to answer. When every
attempt of one call failed to open a connection (it timed out, was refused, or
the host name did not resolve), the client stops trying that host: each later
call fails at once as `target_unreachable`, so an unreachable deployment costs
under three minutes, not minutes per call. A connection that opened and then
dropped does not stop the client, because the host is up.

## Advanced fetchers

`splunk_alert_delivery` and `splunk_data_inputs` do more than one thing each.
`alert_delivery` reads delivery outcomes from the wording of Splunk's
`sendemail` and `sendmodalert` log lines. `data_inputs` matches REST entries
to `inputs.conf` stanzas through Splunk's URL encoding. Both are proven only
on Splunk Enterprise 10.4.3, so don't copy them as a pattern. Simplify them
against a live instance first.

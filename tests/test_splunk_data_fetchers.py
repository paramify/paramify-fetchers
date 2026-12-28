"""The fetchers that pull data out of Splunk: splunk_search, splunk_inventory, splunk_vulnerability_report.

One rule matters most: a search that may have lost rows writes nothing, because
Paramify archives the assets, and closes the issues, that a file leaves out. The
messages FakeJobs returns are the ones Splunk Enterprise 10.4.3 returned.
"""

from __future__ import annotations

import csv
import importlib.util
import json
import sys
from pathlib import Path

import pytest
import yaml

from framework.config_loader import discover_fetchers

REPO_ROOT = Path(__file__).resolve().parent.parent
SPLUNK = REPO_ROOT / "fetchers" / "splunk"
NAMES = ["search", "inventory", "vulnerability_report"]
BASE = "https://splunk.test:8089"


def _load(name):
    spec = importlib.util.spec_from_file_location(f"splunk_data_{name}_under_test", SPLUNK / name / "fetcher.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODS = {name: _load(name) for name in NAMES}
SPECS = {name: yaml.safe_load((SPLUNK / name / "fetcher.yaml").read_text()) for name in NAMES}
sj = sys.modules["search_job"]
sc = sys.modules["splunk_client"]
GUIDE = (REPO_ROOT / "docs" / "splunk_data_guide.md").read_text()

ASSETS = [{"unique_asset_id": f"SRV-{i}", "asset_type": "server", "host_name": f"web{i}"} for i in range(3)]
FINDINGS = [{"finding_id": f"F-{i}", "asset_id": "SRV-0", "weakness_id": "PLG-1", "title": "Old OpenSSL",
             "severity": "high", "state": "open", "first_seen": "2026-12-01", "last_seen": "2026-12-22"}
            for i in range(3)]
ROWS = {"search": ASSETS, "inventory": ASSETS, "vulnerability_report": FINDINGS}


class _Resp:
    def __init__(self, status, body):
        self.status_code, self.body, self.headers = status, body, {}
        self.text = json.dumps(body)

    def json(self):
        return self.body


class FakeJobs:
    """A requests.Session stand-in for the search job API. `answers` maps a query to its rows;
    `job` overrides fields of every job, and `lost` drops rows from what the results call returns."""

    def __init__(self, answers, job=None, lost=0, searchable=("vulns",), page=None, queued=0):
        self.answers, self.job, self.lost, self.searchable = answers, job or {}, lost, searchable
        self.page, self.queued = page or {}, queued  # extra keys of a results page; status calls that answer 204
        self.headers, self.verify, self.jobs, self.deleted, self.pages = {}, True, [], [], []

    def request(self, method, url, timeout=None, params=None, data=None):
        path = url[len(BASE) + 1:]
        if path == "services/server/info":
            return _Resp(200, {"entry": [{"content": {"version": "10.4.3", "host": "sh1", "server_roles": []}}]})
        if path == "services/authentication/current-context":
            return _Resp(200, {"entry": [{"content": {"username": "svc", "capabilities": ["search"]}}]})
        if method == "POST" and path == "services/search/jobs":  # the client's own small searches (eventcount)
            return _Resp(200, {"results": [{"index": i} for i in self.searchable], "messages": []})
        if method == "POST" and path == sj.JOBS:
            if data["search"] not in self.answers:
                return _Resp(400, {"messages": [{"type": "FATAL", "text": "Unable to find saved search named 'x'."}]})
            self.jobs.append(data)
            return _Resp(201, {"sid": str(len(self.jobs) - 1)})
        sid, _, rest = path[len(sj.JOBS) + 1:].partition("/")
        if method == "DELETE":
            self.deleted.append(sid)
            return _Resp(200, {})
        query = self.jobs[int(sid)]["search"]
        rows = self.answers[query]
        if rest == "results":
            self.pages.append(params["offset"])
            kept = rows[:len(rows) - self.lost]
            return _Resp(200, {"results": kept[params["offset"]:params["offset"] + params["count"]],
                               **self.page})
        if self.queued:
            self.queued -= 1
            return _Resp(204, None)
        return _Resp(200, {"entry": [{"content": {"isDone": True, "isFailed": False, "isFinalized": False,
                                                  "resultCount": len(rows), "optimizedSearch": query,
                                                  "messages": [], **self.job}}]})


def _run(name, monkeypatch, tmp_path, fake, query="| inputlookup a.csv", **env):
    monkeypatch.setattr(sc.requests, "Session", lambda: fake)
    monkeypatch.setattr(sc.time, "sleep", lambda _s: None)
    monkeypatch.setattr(sc, "load_dotenv", lambda *a, **k: None)
    for key in [k for k in sc.os.environ if k.startswith("SPLUNK_")]:
        monkeypatch.delenv(key)
    status = tmp_path / "status.json"
    for key, value in {"EVIDENCE_DIR": str(tmp_path / "out"), "FETCHER_STATUS_FILE": str(status),
                       "SPLUNK_BASE_URL": BASE, "SPLUNK_TOKEN": "t0k3n", "SPLUNK_TARGET_NAME": "servers",
                       "SPLUNK_SEARCH": query, **env}.items():
        monkeypatch.setenv(key, value)
    m = MODS[name]
    kwargs = {"write": m.write_csv} if name == "vulnerability_report" else {}
    code = sc.run(m.NAME, m.collect, m.CAPABILITIES, m.CONFIG, **kwargs)
    files = sorted((tmp_path / "out").glob("*")) if (tmp_path / "out").exists() else []
    error = status.read_text() if status.exists() else ""
    return code, files, error


def _records(files):
    """The rows a run delivered, whatever the fetcher's format."""
    if not files:
        return []
    if files[0].suffix == ".csv":
        return list(csv.DictReader(files[0].open()))
    payload = json.loads(files[0].read_text())
    return payload.get("data") or payload.get("results") or []


# ---------- the shape ----------

@pytest.mark.parametrize("name", NAMES)
def test_every_data_fetcher_follows_the_shape(name):
    m, spec = MODS[name], SPECS[name]
    assert m.NAME == spec["name"] == f"splunk_{name}"
    assert m.CAPABILITIES == ["search"]  # never the broad role the evidence fetchers need
    assert {env for env, _ in m.CONFIG.values()} == {f["env"] for f in spec["config_schema"].values()}
    assert m.NAME in GUIDE


def test_the_guide_lists_every_column():
    for name in [MODS["inventory"].SOURCE_ID, *MODS["inventory"].COLUMNS, *MODS["vulnerability_report"].COLUMNS]:
        assert f"`{name}`" in GUIDE, name


# ---------- a complete search ----------

@pytest.mark.parametrize("name", NAMES)
def test_a_complete_search_delivers_every_row_and_deletes_its_job(name, monkeypatch, tmp_path):
    fake = FakeJobs({"| inputlookup a.csv": ROWS[name]})
    code, files, error = _run(name, monkeypatch, tmp_path, fake)
    assert (code, error) == (0, "")
    assert len(_records(files)) == 3
    assert fake.deleted == ["0"]
    assert fake.jobs[0]["earliest_time"] == "0"


def test_results_are_read_in_pages_past_the_50000_row_limit(monkeypatch, tmp_path):
    monkeypatch.setattr(sj, "PAGE_SIZE", 2)
    fake = FakeJobs({"| inputlookup a.csv": ASSETS})
    code, files, _ = _run("inventory", monkeypatch, tmp_path, fake)
    assert code == 0 and len(_records(files)) == 3 and fake.pages == [0, 2]


# ---------- a search that lost rows ----------

LOSSES = {
    "rows missing from the results": dict(lost=1),
    "failed job": dict(job={"isFailed": True}),
    "finalized early": dict(job={"isFinalized": True}),
    "warning": dict(job={"messages": [{"type": "WARN", "text": "Search filters restricted results"}]}),
    "subsearch cut, reported as INFO": dict(job={"messages": [
        {"type": "INFO", "text": "[subsearch]: Subsearch produced 60000 results, truncating to maxout 50000."}]}),
    "subsearch out of time, reported as INFO": dict(job={"messages": [
        {"type": "INFO", "text": "[subsearch]: The search auto-finalized after it reached its time limit: 2 seconds."}]}),
    "an error on a results page": dict(page={"messages": [{"type": "ERROR", "text": "Results file is damaged"}]}),
    "a write inside a saved search": dict(job={"optimizedSearch": "| inputlookup a.csv | outputlookup b.csv"}),
    "messages as a dict": dict(job={"messages": {"error": ["The lookup table 'a.csv' does not exist."]}}),
    "sort inside a saved search": dict(job={"optimizedSearch": "| inputlookup a.csv | sort host"}),
    "an index the token cannot search": dict(job={"optimizedSearch": "| search index=private"}),
    "no resultCount": dict(job={"resultCount": None}),
}


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize("loss", LOSSES)
def test_a_search_that_lost_rows_delivers_none(name, loss, monkeypatch, tmp_path):
    fake = FakeJobs({"| inputlookup a.csv": ROWS[name]}, **LOSSES[loss])
    code, files, error = _run(name, monkeypatch, tmp_path, fake)
    assert code != 0 and error
    assert _records(files) == []
    assert fake.deleted == ["0"]  # a job that stays counts against the role's disk quota
    if name == "vulnerability_report":
        assert files == []  # an empty report could close every issue
    if name == "inventory":
        assert json.loads(files[0].read_text())["records_included"] is False


@pytest.mark.parametrize("name", NAMES)
def test_an_empty_result_fails_unless_the_target_allows_it(name, monkeypatch, tmp_path):
    fake = FakeJobs({"| inputlookup a.csv": []})
    code, _, error = _run(name, monkeypatch, tmp_path, fake)
    assert code != 0 and "allow_empty" in error
    code, files, _ = _run(name, monkeypatch, tmp_path / "2", fake, SPLUNK_SEARCH_ALLOW_EMPTY="true")
    assert code == 0 and len(files) == 1


def test_a_queued_job_that_answers_204_is_read_again(monkeypatch, tmp_path):
    fake = FakeJobs({"| inputlookup a.csv": ASSETS}, queued=2)
    code, files, _ = _run("inventory", monkeypatch, tmp_path, fake)
    assert code == 0 and len(_records(files)) == 3 and fake.queued == 0


def test_a_job_that_stays_queued_times_out(monkeypatch, tmp_path):
    fake = FakeJobs({"| inputlookup a.csv": ASSETS}, queued=10**6)
    code, files, error = _run("inventory", monkeypatch, tmp_path, fake, SPLUNK_SEARCH_MAX_WAIT_MINUTES="0")
    assert code != 0 and "still running" in error and _records(files) == [] and fake.deleted == ["0"]


@pytest.mark.parametrize("spl, writes", [
    ("| inputlookup a.csv | outputlookup b.csv", ["outputlookup"]),
    ("search index=a |COLLECT index=b", ["collect"]),
    ("search index=a | delete", ["delete"]),
    ("search index=a [| inputlookup b.csv | outputcsv c]", ["outputcsv"]),
    ('| inputlookup a.csv | map search="search index=$i$ | collect index=b"', ["collect"]),
    ('| inputlookup a.csv | rex field=x "(?<y>add|delete)"', []),
    ("| inputlookup collect | rename delete as run | search run=script", []),
])
def test_the_writes_in_a_query(spl, writes):
    assert sj.writing_commands(spl) == writes


@pytest.mark.parametrize("env", [{"query": "| inputlookup a.csv | outputlookup b.csv"},
                                 {"SPLUNK_SEARCH_COUNT_SEARCH": "search index=vulns | delete"}])
def test_a_query_that_writes_is_never_sent(env, monkeypatch, tmp_path):
    fake = FakeJobs({"| inputlookup a.csv": ASSETS})
    code, files, error = _run("inventory", monkeypatch, tmp_path, fake, **env)
    assert code != 0 and "writes data" in error and _records(files) == []
    assert not any("outputlookup" in j["search"] or "delete" in j["search"] for j in fake.jobs)


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize("target", ["prod.eu", "Priority Cases / é", "a_b-C"])
def test_the_file_is_the_one_output_path_declares(name, target, monkeypatch, tmp_path):
    """`paramify validate` compares targets by this name, so the two must agree."""
    fetcher = discover_fetchers(REPO_ROOT)[f"splunk_{name}"]
    fake = FakeJobs({"| inputlookup a.csv": ROWS[name]})
    _, [path], _ = _run(name, monkeypatch, tmp_path, fake, SPLUNK_TARGET_NAME=target)
    assert path.name == fetcher.output_file_for({"name": target})


def test_a_search_splunk_refuses_reports_the_reason(monkeypatch, tmp_path):
    code, _, error = _run("inventory", monkeypatch, tmp_path, FakeJobs({}), '| savedsearch "x"')
    assert code != 0 and "Unable to find saved search" in error


@pytest.mark.parametrize("rows, ok", [([{"count": "3"}], True), ([{"count": "4"}], False),
                                      ([{"total": "3"}], False), ([{"count": "1"}, {"count": "2"}], False)])
def test_count_search_must_agree(rows, ok, monkeypatch, tmp_path):
    fake = FakeJobs({"| inputlookup a.csv": ASSETS, "| count": rows})
    code, files, _ = _run("inventory", monkeypatch, tmp_path, fake, SPLUNK_SEARCH_COUNT_SEARCH="| count")
    assert (code == 0) is ok and bool(_records(files)) is ok


# ---------- reading the query ----------

@pytest.mark.parametrize("spl, sorts", [
    ("search x | sort host", ["sort host"]),
    ("search x | sort 500 host", ["sort 500 host"]),
    ("search x | sort 0 host", []),
    ("search x | sort limit=0 host", []),
    ("search x | sort 0.5", ["sort 0.5"]),
    ("| append [ | inputlookup b | sort - time ]", ["sort - time"]),
    ('search "| sort host"', []),
    ("search x | table sort_key", []),
])
def test_a_sort_without_a_zero_count_is_found(spl, sorts):
    assert sj.limited_sorts(spl) == sorts


@pytest.mark.parametrize("spl, names", [
    ('search index=vulns OR index="assets"', ["assets", "vulns"]),
    ("| tstats count where index IN (a, b) by host", ["a", "b"]),
    ("search index=vuln* | stats count by my_index", []),
    ("| inputlookup a.csv | where source_index=9", []),
])
def test_the_indexes_a_query_names(spl, names):
    assert sj.named_indexes(spl) == names


@pytest.mark.parametrize("spl, sent", [("index=a", "search index=a"), ("  search index=a", "search index=a"),
                                       ("| inputlookup a", "| inputlookup a")])
def test_a_query_is_sent_as_the_api_needs_it(spl, sent):
    assert sj.as_command(spl) == sent


# ---------- the column guides ----------

def test_an_asset_becomes_one_record_with_every_column(monkeypatch, tmp_path, assert_summary_documented):
    row = {"unique_asset_id": " SRV-1 ", "asset_type": "server", "internet_facing": "Yes", "is_virtual": "maybe",
           "asset_criticality": "HIGH", "end_of_life_date": "31/12/2030", "tags": ["a", "b; c"],
           "cost_center": "42", "_time": "2026-12-23"}
    code, files, _ = _run("inventory", monkeypatch, tmp_path, FakeJobs({"| inputlookup a.csv": [row]}))
    payload = json.loads(files[0].read_text())
    [record] = payload["data"]
    assert code == 0
    assert {"unique_asset_identifier", "cost_center", *MODS["inventory"].COLUMNS} == set(record)
    assert record["unique_asset_identifier"] == "SRV-1"
    assert (record["internet_facing"], record["is_virtual"]) == (True, None)
    assert (record["asset_criticality"], record["tags"]) == ("high", ["a", "b", "c"])
    assert payload["summary"]["unrecognized_values"] == {"is_virtual": 1, "end_of_life_date": 1}
    assert_summary_documented("splunk/inventory", payload["summary"])


def test_search_evidence_keeps_the_rows_and_the_query(monkeypatch, tmp_path, assert_summary_documented):
    code, files, _ = _run("search", monkeypatch, tmp_path, FakeJobs({"| inputlookup a.csv": ASSETS}))
    payload = json.loads(files[0].read_text())
    assert code == 0 and payload["results"] == ASSETS
    assert payload["metadata"]["search"]["spl"] == "| inputlookup a.csv"
    assert payload["summary"] == {"rows": 3, "columns": ["asset_type", "host_name", "unique_asset_id"]}
    assert_summary_documented("splunk/search", payload["summary"])


@pytest.mark.parametrize("rows, reason", [
    (ASSETS + ASSETS[:1], "more than one row"),
    (ASSETS + [{"unique_asset_id": "X"}], "asset_type is empty or missing in 1 of 4"),
    (ASSETS + [{"asset_type": "server"}], "unique_asset_id is empty or missing"),
])
def test_assets_that_break_the_guide_are_not_delivered(rows, reason, monkeypatch, tmp_path):
    code, files, error = _run("inventory", monkeypatch, tmp_path, FakeJobs({"| inputlookup a.csv": rows}))
    assert code != 0 and reason in error and _records(files) == []


def test_a_report_has_every_column_then_the_extra_ones(monkeypatch, tmp_path):
    rows = [{**FINDINGS[0], "cve": ["CVE-1", "CVE-2"], "zone": "dmz", "_raw": "x"}]
    code, files, _ = _run("vulnerability_report", monkeypatch, tmp_path, FakeJobs({"| inputlookup a.csv": rows}))
    header = files[0].read_text().splitlines()[0].split(",")
    assert code == 0 and header == MODS["vulnerability_report"].COLUMNS + ["zone"]
    assert _records(files)[0]["cve"] == "CVE-1;CVE-2"


@pytest.mark.parametrize("column", MODS["vulnerability_report"].REQUIRED)
def test_a_report_without_a_required_column_is_not_written(column, monkeypatch, tmp_path):
    rows = [{k: v for k, v in r.items() if k != column} for r in FINDINGS]
    code, files, error = _run("vulnerability_report", monkeypatch, tmp_path, FakeJobs({"| inputlookup a.csv": rows}))
    assert code != 0 and column in error and files == []

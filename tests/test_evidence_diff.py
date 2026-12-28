"""tools/evidence_diff.py, the golden check: what it counts as a change, and its exit code.

One test runs the tool end to end on `datadog/monitors_list`; the others pin the comparison,
the fake's scenarios and the NOT COUNTED rule, most of them with a stand-in for the runs.
"""

from __future__ import annotations

import datetime as dt
import importlib.util
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

TOOLS = Path(__file__).resolve().parent.parent / "tools"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, TOOLS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fake = _load("evidence_diff_datadog")
evidence_diff = _load("evidence_diff")


def test_mask_hides_retrieved_at_at_any_depth():
    masked = evidence_diff.mask({"retrieved_at": "t1", "metadata": {"retrieved_at": "t2", "n": 1},
                                 "rows": [{"retrieved_at": "t3"}]})
    assert masked == {"retrieved_at": "<time>", "metadata": {"retrieved_at": "<time>", "n": 1},
                      "rows": [{"retrieved_at": "<time>"}]}


def test_diff_counts_every_differing_element():
    a = [{"id": i, "up": True} for i in range(5)]
    b = [{"id": i, "up": False} for i in range(5)]
    assert len(evidence_diff.diff(a, b)) == 5


def test_diff_counts_a_length_change_once_and_names_both_sides():
    assert evidence_diff.diff({"rows": [1, 2, 3]}, {"rows": [1]}) == ["/rows: 3 items  ->  1 items"]


def test_diff_matches_items_by_id_when_a_list_changes_length():
    """One record removed and another changed: both show, not just the counts."""
    a = {"rows": [{"id": "h1", "up": True}, {"id": "h2", "up": True}, {"id": "h3", "up": True}]}
    b = {"rows": [{"id": "h1", "up": False}, {"id": "h3", "up": True}]}
    assert evidence_diff.diff(a, b) == ["/rows: 3 items  ->  2 items", '/rows: 1 removed by id ("h2")',
                                        '/rows[id="h1"]/up: true  ->  false']


def test_diff_names_only_the_first_ids_added_so_other_changes_still_show():
    a, b = {"rows": [{"id": 0}]}, {"rows": [{"id": i} for i in range(8)]}
    assert evidence_diff.diff(a, b) == ["/rows: 1 items  ->  8 items", "/rows: 7 added by id (1, 2, 3, 4, 5, ...)"]


@pytest.mark.parametrize("rows", [[{"id": 1}, {"id": 1}], [{"id": 1}, {"name": "x"}], [{"id": [1]}, {"id": 2}]])
def test_diff_counts_only_the_length_without_a_unique_id_on_every_item(rows):
    assert evidence_diff.diff({"rows": rows}, {"rows": rows[:1]}) == ["/rows: 2 items  ->  1 items"]


def test_diff_reports_added_removed_and_changed_keys():
    changes = evidence_diff.diff({"a": 1, "b": 2, "c": None}, {"a": 1, "c": 0, "d": True})
    assert changes == ["/b: removed (was 2)", "/c: null  ->  0", "/d: added true"]


def test_diff_of_equal_values_is_empty():
    value = {"summary": {"total": 3}, "rows": [{"id": 1}, {"id": 2}]}
    assert evidence_diff.diff(value, value) == []


def test_compare_ignores_request_counts_and_waits():
    base = ("EXIT 0 REQUESTS 4 WAITED 0s UNMODELED 0", {"n": 1}, None)
    head = ("EXIT 0 REQUESTS 3 WAITED 2s UNMODELED 0", {"n": 1}, None)
    assert evidence_diff.compare(base, head) == []


def test_compare_reports_exit_code_and_status_file():
    base = ("EXIT 0 REQUESTS 1 WAITED 0s UNMODELED 0", {"n": 1}, None)
    head = ("EXIT 1 REQUESTS 1 WAITED 0s UNMODELED 0", {"n": 1}, {"error": "boom", "code": "target_unreachable"})
    changes = evidence_diff.compare(base, head)
    assert changes[0] == "run: EXIT 0  ->  EXIT 1"
    assert changes[1].startswith("status file: None  ->  ")


def test_compare_reads_the_exit_up_to_the_counters_at_the_end():
    base = ("EXIT 'a REQUESTS b' REQUESTS 1 WAITED 0s UNMODELED 0", {"n": 1}, None)
    head = ("EXIT 'a REQUESTS c' REQUESTS 2 WAITED 0s UNMODELED 0", {"n": 1}, None)
    assert evidence_diff.compare(base, head) == ["run: EXIT 'a REQUESTS b'  ->  EXIT 'a REQUESTS c'"]


def test_compare_reports_a_fetcher_new_at_head():
    head = ("EXIT 0 REQUESTS 1 WAITED 0s UNMODELED 0", {"n": 1}, None)
    assert evidence_diff.compare((evidence_diff.ABSENT, None, None), head) == [
        f"fetcher: {evidence_diff.ABSENT}  ->  EXIT 0 REQUESTS 1 WAITED 0s UNMODELED 0"]


@pytest.mark.parametrize("head_evidence, exit_code", [({"n": 1}, 0), ({"n": 2}, 1)])
def test_main_exits_1_when_any_run_changed(monkeypatch, tmp_path, capsys, head_evidence, exit_code):
    monkeypatch.setattr(evidence_diff, "checkout", lambda ref, into: tmp_path)
    monkeypatch.setattr(evidence_diff, "run", lambda tree, fetcher, scenario: (
        "EXIT 0 REQUESTS 1 WAITED 0s UNMODELED 0", {"n": 1} if tree == tmp_path else head_evidence, None))
    assert evidence_diff.main(["--base", "HEAD", "datadog/monitors_list"]) == exit_code
    runs = len(fake.SCENARIOS)
    unchanged = runs if exit_code == 0 else 0
    assert f"{unchanged} of {runs} runs unchanged" in capsys.readouterr().out


def test_unknown_category_is_refused(capsys):
    with pytest.raises(SystemExit):
        evidence_diff.main(["--base", "HEAD", "nosuch/fetcher"])
    assert "no fake for" in capsys.readouterr().err


def test_fake_later_page_429_then_ok_limits_once_with_a_reset_header():
    calls: dict = {"n": 0}
    call = fake.fake_datadog("later_page_429_then_ok", calls)
    first = call("GET", "https://api.example.invalid/api/v1/monitor", params={"page": 1, "page_size": 100})
    again = call("GET", "https://api.example.invalid/api/v1/monitor", params={"page": 1, "page_size": 100})
    assert (first.status_code, first.headers) == (429, {"X-RateLimit-Reset": "2"})
    assert again.status_code == 200


def test_fake_first_page_429_and_later_page_429():
    first = fake.fake_datadog("first_page_429", {"n": 0})
    later = fake.fake_datadog("later_page_429", {"n": 0})
    url = "https://api.example.invalid/api/v1/hosts"
    assert first("GET", url, params={"start": 0, "count": 1000}).status_code == 429
    assert later("GET", url, params={"start": 0, "count": 1000}).status_code == 200
    assert later("GET", url, params={"start": 1000, "count": 1000}).status_code == 429


def test_fake_later_page_short_serves_half_a_hosts_page_with_the_full_count():
    call = fake.fake_datadog("later_page_short", {"n": 0})
    url = "https://api.example.invalid/api/v1/hosts"
    first = call("GET", url, params={"start": 0, "count": 1000}).json()
    short = call("GET", url, params={"start": 1000, "count": 1000})
    assert len(first["host_list"]) == 1000
    assert (short.status_code, len(short.json()["host_list"])) == (200, 500)
    assert short.json()["total_matching"] == len(fake.HOSTS)


@pytest.mark.parametrize("scenario, counted", [("later_page_repeats_a_host", 0),
                                               ("later_page_repeats_and_skips_a_host", 1)])
def test_fake_moved_hosts_repeat_the_last_host_of_the_page_before(scenario, counted):
    call = fake.fake_datadog(scenario, {"n": 0})
    url = "https://api.example.invalid/api/v1/hosts"
    first, second = (call("GET", url, params={"start": s, "count": 1000}).json() for s in (0, 1000))
    assert second["host_list"][0] == first["host_list"][-1]
    assert (first["total_matching"], second["total_matching"]) == (len(fake.HOSTS), len(fake.HOSTS) + counted)


@pytest.mark.parametrize("scenario, page", [("first_page_no_records", 0), ("later_page_no_records", 1)])
def test_fake_no_records_drops_the_record_list_on_one_page(scenario, page):
    call = fake.fake_datadog(scenario, {"n": 0})
    base = "https://api.example.invalid"
    hosts = [call("GET", f"{base}/api/v1/hosts", params={"start": i * 1000, "count": 1000}).json() for i in (0, 1)]
    monitors = [call("GET", f"{base}/api/v1/monitor", params={"page": i, "page_size": 100}).json() for i in (0, 1)]
    assert "host_list" not in hosts[page] and hosts[page]["total_matching"] == len(fake.HOSTS)
    assert len(hosts[1 - page]["host_list"]) == 1000
    assert monitors[page] is None and len(monitors[1 - page]) == 100


# A log configuration read is one request: page 0 of the no-records scenarios.
@pytest.mark.parametrize("path, key, rows", [
    ("/api/v2/logs/config/archives", "data", "ARCHIVES"),
    ("/api/v1/logs/config/indexes", "indexes", "LOG_INDEXES"),
    ("/api/v1/logs/config/pipelines", None, "PIPELINES"),
])
def test_fake_serves_the_log_configuration_reads(path, key, rows):
    def read(scenario):
        return fake.fake_datadog(scenario, {"n": 0, "unmodeled": 0})("GET", f"https://api.example.invalid{path}")

    happy, empty, no_list = (read(s).json() for s in ("happy", "empty", "first_page_no_records"))
    assert (happy if key is None else happy[key]) == getattr(fake, rows)
    assert (empty if key is None else empty[key]) == []
    assert no_list is None if key is None else no_list == {}
    assert read("later_page_no_records").json() == happy
    assert read("first_page_403").status_code == 403

azure = _load("evidence_diff_azure")
SERVERS = f"/subscriptions/{azure.SUB}/providers/Microsoft.Sql/servers"


def test_mask_hides_a_fakes_volatile_keys_too():
    volatile = evidence_diff.FAKES["azure"].volatile
    assert evidence_diff.mask({"metadata": {"datetime": "t", "n": 1}}, volatile) == {"metadata": {"datetime": "<time>", "n": 1}}
    assert evidence_diff.mask({"datetime": "t"}) == {"datetime": "t"}  # Datadog's mask is unchanged


def _windowed(clock, start_days, end="now", lag=0, took=0):
    """Azure-shaped evidence whose window, set `lag` seconds after `clock`, started `start_days` before; the payload
    is stamped `took` seconds later, as collection takes time."""
    now = clock + dt.timedelta(seconds=lag)
    end = now if end == "now" else end
    return {"metadata": {"datetime": f"{now + dt.timedelta(seconds=took):%Y-%m-%dT%H:%M:%SZ}"},
            "results": {"evaluated_at": now.isoformat(), "window_start": (now - dt.timedelta(days=start_days)).isoformat(),
                        "settings": {"window_end": end if isinstance(end, str) else end.isoformat(), "lookback_days": 7}},
            "summary": {"collected_at": f"{now:%Y-%m-%dT%H:%M:%SZ}", "window_start": "2026-11-01", "n": 1}}


CLOCK = dt.datetime(2026, 12, 15, 23, 59, 58, 400000, tzinfo=dt.timezone.utc)


def test_azure_mask_reads_a_window_as_its_offset_from_the_run_clock():
    masked = evidence_diff.mask_evidence(_windowed(CLOCK, 7), evidence_diff.FAKES["azure"])
    assert masked["results"] == {"evaluated_at": "<time>", "window_start": "<clock -7d 00h>",
                                 "settings": {"window_end": "<clock +0d 00h>", "lookback_days": 7}}
    assert masked["summary"] == {"collected_at": "<time>", "window_start": "2026-11-01", "n": 1}  # a date is kept
    assert masked["metadata"] == {"datetime": "<time>"}


def test_azure_mask_reads_runs_seconds_apart_the_same():
    fake = evidence_diff.FAKES["azure"]
    base, head = (evidence_diff.mask_evidence(_windowed(CLOCK, 7, lag=lag, took=took), fake)
                  for lag, took in ((0, 1), (5, 40)))
    assert evidence_diff.diff(base, head) == []


@pytest.mark.parametrize("start_days, end", [(10, "now"), (7, CLOCK - dt.timedelta(days=1))],
                         ids=["start-3-days-early", "end-a-day-early"])
def test_azure_mask_still_shows_a_window_that_moved(start_days, end):
    fake = evidence_diff.FAKES["azure"]
    base = evidence_diff.mask_evidence(_windowed(CLOCK, 7), fake)
    head = evidence_diff.mask_evidence(_windowed(CLOCK, start_days, end=end, lag=5), fake)
    assert len(evidence_diff.diff(base, head)) == 1


def test_azure_mask_keeps_a_window_it_cannot_place():
    evidence = _windowed(CLOCK, 7)
    del evidence["metadata"]["datetime"]
    evidence["results"]["settings"]["window_end"] = "not a time"
    masked = evidence_diff.mask_evidence(evidence, evidence_diff.FAKES["azure"])
    assert masked["results"]["window_start"] == evidence["results"]["window_start"]
    assert masked["results"]["settings"]["window_end"] == "not a time"


def test_a_planted_window_three_days_early_shows_as_a_change(monkeypatch, tmp_path):
    """A fetcher that computes its window 3 days early with the same lookback, run through the fake at both refs."""
    real = evidence_diff.FAKES["azure"]
    runs = []
    for ref, extra in (("base", 0), ("head", 3)):
        fake = _stub_azure_tree(tmp_path / ref)
        (tmp_path / ref / "fetchers" / "azure" / "stub" / "fetcher.py").write_text(
            "import datetime, json, os, pathlib\n"
            "now = datetime.datetime.now(datetime.timezone.utc)\n"
            f"start = now - datetime.timedelta(days=7 + {extra})\n"
            "pathlib.Path(os.environ['EVIDENCE_DIR'], 'azure_stub.json').write_text(json.dumps({\n"
            "    'metadata': {'datetime': now.strftime('%Y-%m-%dT%H:%M:%SZ')},\n"
            "    'results': {'window_start': start.isoformat(), 'lookback_days': 7}}))\n"
            "raise SystemExit(1)\n")
        fake.volatile, fake.shifts, fake.clock = real.volatile, real.shifts, real.clock
        monkeypatch.setitem(evidence_diff.FAKES, "azure", fake)
        runs.append(evidence_diff.run(tmp_path / ref, "azure/stub", "token_fails"))
    assert [c.split(":")[0] for c in evidence_diff.compare(*runs)] == ["/results/window_start"]
    assert runs[0][1]["results"]["window_start"] == "<clock -7d 00h>"


def test_evidence_files_finds_every_per_target_file(tmp_path):
    (tmp_path / "azure_x_sub-1.json").write_text("{}")
    assert [p.name for p in evidence_diff.evidence_files(tmp_path, "azure_x.json")] == ["azure_x_sub-1.json"]
    (tmp_path / "azure_x_sub-2.json").write_text("{}")
    assert len(evidence_diff.evidence_files(tmp_path, "azure_x.json")) == 2


@pytest.mark.parametrize("tail, reason", [
    ("EXIT 0 REQUESTS 3 WAITED 0s UNMODELED 0", None),
    ("EXIT 0 REQUESTS 3 WAITED 0s", "ended without the fake's counters"),  # never "0 unserved"
    ("EXIT 0", "ended without the fake's counters"),
    ("EXIT 0 REQUESTS 1 WAITED 0s UNMODELED 2 trailing", "ended without the fake's counters"),
    ("EXIT 0 REQUESTS 1 WAITED 0s UNMODELED 2  ", "ended without the fake's counters"),
    ("EXIT 0 REQUESTS 1 WAITED 0s UNMODELED 0\n", "ended without the fake's counters"),
    ("EXIT 1 (traceback: ValueError) REQUESTS 1 WAITED 0s UNMODELED 0", None),
    (evidence_diff.ABSENT, None),
    ("REFUSED sandbox needs AZURE_CONFIG_DIR", "refused"),
    ("EXIT 0 REQUESTS 3 WAITED 0s UNMODELED 2", "2 request(s) the fake doesn't serve"),
    ("EXIT 0 REQUESTS 3 WAITED 0s UNMODELED 0 FILES 2", "2 evidence files, and the check compares one"),
    ("CRASHED (ModuleNotFoundError: No module named 'azure')", "crashed"),
    ("TIMED OUT (over 120s)", "timed out"),
    ("EXIT 'bad\\nconfig' REQUESTS 0 WAITED 0s UNMODELED 0", None),
    ("EXIT 'note UNMODELED 0' REQUESTS 1 WAITED 0s UNMODELED 1", "1 request(s) the fake doesn't serve"),
    ("EXIT 'EXIT 0 REQUESTS 1 WAITED 0s UNMODELED 0' REQUESTS 1 WAITED 0s UNMODELED 1",
     "1 request(s) the fake doesn't serve"),
    ("EXIT 'no NOT_REACHED, FILES 2' REQUESTS 1 WAITED 0s UNMODELED 0", None),
    ("EXIT 0 REQUESTS 0 WAITED 0s UNMODELED 0 NOT_REACHED FILES 2", "no request reached the fake"),
    ("installing fake", "ended without an EXIT line"),
    ("EXITED 0", "ended without an EXIT line"),
])
def test_not_run_names_why_a_run_does_not_count(tail, reason):
    assert evidence_diff.not_run(tail) == reason


@pytest.mark.parametrize("tail", ["REFUSED sandbox needs AZURE_CONFIG_DIR",
                                  "EXIT 0 REQUESTS 1 WAITED 0s UNMODELED 1",
                                  "EXIT 0 REQUESTS 1 WAITED 0s UNMODELED 0 FILES 2"])
def test_main_fails_identical_runs_that_did_not_really_run(monkeypatch, tmp_path, capsys, tail):
    monkeypatch.setattr(evidence_diff, "checkout", lambda ref, into: tmp_path)
    monkeypatch.setattr(evidence_diff, "run", lambda tree, fetcher, scenario: (tail, None, None))
    assert evidence_diff.main(["--base", "HEAD", "--scenario", "happy", "azure/disk_encryption_status"]) == 1
    out = capsys.readouterr().out
    assert "NOT COUNTED (base " in out and "0 of 1 runs unchanged" in out and "1 not counted" in out


def test_opt_in_scenario_without_its_env_is_refused_before_any_run(monkeypatch, tmp_path, capsys):
    ran = []
    monkeypatch.setattr(evidence_diff, "checkout", lambda ref, into: tmp_path)
    monkeypatch.setattr(evidence_diff, "run", lambda tree, fetcher, scenario: ran.append(scenario))
    monkeypatch.delenv("AZURE_CONFIG_DIR", raising=False)
    monkeypatch.setenv("AZURE_SUBSCRIPTION_ID", azure.SUB)
    with pytest.raises(SystemExit):
        evidence_diff.main(["--base", "HEAD", "--scenario", "sandbox", "azure/disk_encryption_status"])
    assert ran == [] and "['sandbox'] needs AZURE_CONFIG_DIR set" in capsys.readouterr().err


def test_opt_in_scenario_runs_only_when_named(monkeypatch, tmp_path, capsys):
    ran = []
    monkeypatch.setenv("AZURE_CONFIG_DIR", str(tmp_path))
    monkeypatch.setenv("AZURE_SUBSCRIPTION_ID", azure.SUB)
    monkeypatch.setattr(evidence_diff, "checkout", lambda ref, into: tmp_path)
    monkeypatch.setattr(evidence_diff, "run", lambda tree, fetcher, scenario: ran.append(scenario) or ("EXIT 0", {}, None))
    evidence_diff.main(["--base", "HEAD", "azure/disk_encryption_status"])
    assert "sandbox" not in ran and len(ran) == 2 * len(azure.SCENARIOS)
    ran.clear()
    evidence_diff.main(["--base", "HEAD", "--scenario", "sandbox", "azure/disk_encryption_status"])
    assert ran == ["sandbox", "sandbox"]
    with pytest.raises(SystemExit):
        evidence_diff.main(["--base", "HEAD", "--scenario", "nosuch", "azure/disk_encryption_status"])
    assert "no scenario ['nosuch']" in capsys.readouterr().err


def test_azure_fake_pages_with_next_link_and_fails_only_the_later_page():
    url = f"https://management.azure.com{SERVERS}?api-version=2023-08-01"
    status, first = azure.route("happy", SERVERS, {}, url)
    assert status == 200 and len(first["value"]) == azure.PAGE and first["nextLink"].endswith("$skiptoken=2")
    assert azure.route("happy", SERVERS, {"$skiptoken": "2"}, first["nextLink"])[1].get("nextLink") is None
    assert azure.route("later_page_500", SERVERS, {}, url)[0] == 200
    assert azure.route("later_page_500", SERVERS, {"$skiptoken": "2"}, first["nextLink"])[0] == 500


@pytest.mark.parametrize("scenario, child, status", [
    ("happy", "sql-c/vulnerabilityAssessments/default", 200),  # never configured: a default object, as live ARM answers
    ("optional_404", "sql-c/securityAlertPolicies/Default", 404),
    ("optional_404", "sql-a/encryptionProtector/current", 404),
    ("sub_read_403", "sql-a/firewallRules", 403),
    ("sub_read_403", "sql-a/auditingSettings", 200),
])
def test_azure_fake_child_reads(scenario, child, status):
    path = f"/subscriptions/{azure.SUB}/resourceGroups/rg-golden/providers/Microsoft.Sql/servers/{child}"
    got, body = azure.route(scenario, path, {}, path)
    assert got == status
    assert ("error" in body) == (status >= 400)


def test_azure_fake_does_not_model_other_paths():
    assert azure.route("happy", f"/subscriptions/{azure.SUB}/providers/Microsoft.Web/sites", {}, "") == (None, None)


def test_azure_sandbox_refuses_without_a_private_profile_and_subscription(monkeypatch, capsys):
    monkeypatch.delenv("AZURE_CONFIG_DIR", raising=False)
    monkeypatch.setenv("AZURE_SUBSCRIPTION_ID", azure.SUB)
    assert azure.main("never-run.py", "sandbox") == 0
    assert capsys.readouterr().out.startswith("REFUSED sandbox needs AZURE_CONFIG_DIR")


def _blocking_fake(tmp_path, prefix):
    """The real Azure fake, run with every import under `prefix` blocked in its process."""
    wrapper = tmp_path / "azure_fake_blocked.py"
    wrapper.write_text(
        f"SCENARIOS = {azure.SCENARIOS!r}\n"
        "if __name__ == '__main__':\n"
        "    import importlib.abc, runpy, sys\n\n"
        "    class Block(importlib.abc.MetaPathFinder):\n"
        "        def find_spec(self, name, path, target=None):\n"
        f"            if name == {prefix!r} or name.startswith({prefix + '.'!r}):\n"
        "                raise ModuleNotFoundError(f'No module named {name!r}', name=name)\n\n"
        "    sys.meta_path.insert(0, Block())\n"
        f"    runpy.run_path({str(TOOLS / 'evidence_diff_azure.py')!r}, run_name='__main__')\n")
    return evidence_diff.Fake(wrapper)


@pytest.mark.parametrize("prefix, missing", [
    ("azure", "azure.identity, azure.mgmt.resource"),  # no SDK at all, as in CI's `test` job
    ("azure.mgmt", "azure.mgmt.sql"),  # azure-identity alone, which other extras pull in
])
def test_azure_runs_without_the_sdk_are_not_counted(monkeypatch, capsys, tmp_path, prefix, missing):
    monkeypatch.setitem(evidence_diff.FAKES, "azure", _blocking_fake(tmp_path, prefix))
    monkeypatch.setattr(evidence_diff, "checkout", lambda ref, into: evidence_diff.REPO)
    assert evidence_diff.main(["--base", "HEAD", "--scenario", "happy", "azure/disk_encryption_status"]) == 1
    out = capsys.readouterr().out
    assert "NOT COUNTED (base refused; head refused)" in out and "[base REFUSED azure extra not installed " in out
    assert missing in out and "0 of 1 runs unchanged" in out and "1 not counted" in out


def _stub_azure_tree(tmp_path, files=("",)):
    """A fetcher that writes evidence and fails without a request (as one does when its own SDK import fails),
    and a wrapper that runs the real fake's main() with the SDK check and install() stubbed out."""
    folder = tmp_path / "fetchers" / "azure" / "stub"
    folder.mkdir(parents=True)
    (folder / "fetcher.yaml").write_text("runtime: {entry: fetcher.py}\noutput: {path: azure_stub.json}\n")
    names = [f"azure_stub{'_' + f if f else ''}.json" for f in files]
    (folder / "fetcher.py").write_text(
        f"import os, pathlib\nfor name in {names!r}:\n"
        "    pathlib.Path(os.environ['EVIDENCE_DIR'], name).write_text('{}')\n"
        "raise SystemExit(1)\n")
    return _stubbed_azure_fake(tmp_path)


def _stubbed_azure_fake(tmp_path):
    wrapper = tmp_path / "azure_fake_stubbed.py"
    wrapper.write_text(
        f"SCENARIOS = {azure.SCENARIOS!r}\n"
        "if __name__ == '__main__':\n"
        "    import importlib.util, sys\n"
        f"    spec = importlib.util.spec_from_file_location('fake', {str(TOOLS / 'evidence_diff_azure.py')!r})\n"
        "    fake = importlib.util.module_from_spec(spec)\n"
        "    spec.loader.exec_module(fake)\n"
        "    fake.missing_sdk = lambda: []\n"
        "    fake.install = lambda scenario, calls, patch=None: None\n"
        "    sys.exit(fake.main(sys.argv[1], sys.argv[2]))\n")
    return evidence_diff.Fake(wrapper)


def test_run_marks_several_evidence_files(monkeypatch, tmp_path):
    monkeypatch.setitem(evidence_diff.FAKES, "azure", _stub_azure_tree(tmp_path, files=("a", "b")))
    tail, evidence, _ = evidence_diff.run(tmp_path, "azure/stub", "token_fails")
    assert tail.endswith("UNMODELED 0 FILES 2") and evidence is None


@pytest.mark.parametrize("scenario, reason", [("happy", "no request reached the fake"), ("token_fails", None)])
def test_a_run_that_reaches_no_request_is_not_counted(monkeypatch, tmp_path, scenario, reason):
    monkeypatch.setitem(evidence_diff.FAKES, "azure", _stub_azure_tree(tmp_path))
    tail, evidence, _ = evidence_diff.run(tmp_path, "azure/stub", scenario)
    assert tail.startswith("EXIT 1 REQUESTS 0") and evidence == {}
    assert evidence_diff.not_run(tail) == reason


def _request(method, url):
    import requests

    return requests.Request(method, url, json={} if method != "GET" else None).prepare()


def test_azure_fake_throttles_the_first_list_read_once():
    send = azure.transport("throttled", {"n": 0, "unmodeled": 0})
    url = f"https://management.azure.com{SERVERS}?api-version=2023-08-01"
    first, again = send(None, _request("GET", url)), send(None, _request("GET", url))
    assert (first.status_code, first.headers["Retry-After"]) == (429, "2")
    assert again.status_code == 200 and again.json()["value"]


@pytest.mark.parametrize("method, url, passed", [
    ("GET", f"https://management.azure.com{SERVERS}", True),
    ("POST", "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01", True),
    ("POST", f"https://management.azure.com/subscriptions/{azure.SUB}/providers/Microsoft.PolicyInsights/policyStates/"
             "latest/queryResults", True),
    ("PUT", f"https://management.azure.com{SERVERS}/sql-a", False),
    ("DELETE", f"https://management.azure.com{SERVERS}/sql-a", False),
    ("POST", f"https://management.azure.com/subscriptions/{azure.SUB}/resourceGroups/rg/providers/"
             "Microsoft.Storage/storageAccounts/st/listKeys", False),
    ("PUT", f"https://management.usgovcloudapi.net{SERVERS}/sql-a", False),
    ("DELETE", f"https://management.usgovcloudapi.net{SERVERS}/sql-a", False),
    ("POST", f"https://management.usgovcloudapi.net/subscriptions/{azure.SUB}/resourceGroups/rg/providers/"
             "Microsoft.Storage/storageAccounts/st/listKeys", False),
    ("PUT", f"https://MANAGEMENT.AZURE.COM.{SERVERS}/sql-a", False),
    ("POST", "https://login.microsoftonline.com/tenant/oauth2/v2.0/token", True),  # not Resource Manager
])
def test_sandbox_refuses_anything_but_a_read_to_resource_manager(monkeypatch, method, url, passed):
    import requests

    sent = []
    monkeypatch.setattr(requests.Session, "send", lambda session, request, **kw: sent.append(request) or "real")
    calls = {"n": 0, "unmodeled": 0}
    azure.guard_writes(calls, patch=monkeypatch.setattr)
    got = requests.Session.send(requests.Session(), _request(method, url))
    assert (got == "real") is passed and len(sent) == int(passed)
    assert calls == {"n": 1, "unmodeled": 0 if passed else 1}
    if not passed:
        assert got.status_code == 403 and got.json()["error"]["code"] == "WriteRefusedBySandbox"


def test_azure_fake_answers_an_unknown_server_as_unmodeled():
    path = f"/subscriptions/{azure.SUB}/resourceGroups/rg-golden/providers/Microsoft.Sql/servers/sql-z/firewallRules"
    assert azure.route("happy", path, {}, path) == (None, None)


def test_main_fails_identical_datadog_runs_with_an_unmodeled_request(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(evidence_diff, "checkout", lambda ref, into: tmp_path)
    monkeypatch.setattr(evidence_diff, "run", lambda tree, fetcher, scenario: (
        "EXIT 1 REQUESTS 1 WAITED 0s UNMODELED 1", None, None))
    assert evidence_diff.main(["--base", "HEAD", "datadog/monitors_list"]) == 1
    out = capsys.readouterr().out
    runs = len(fake.SCENARIOS)
    assert "NOT COUNTED (base 1 request(s) the fake doesn't serve; head 1 request(s)" in out
    assert f"0 of {runs} runs unchanged" in out and f"{runs} not counted" in out


def test_fake_counts_a_path_it_does_not_serve():
    calls: dict = {"n": 0, "unmodeled": 0}
    with pytest.raises(AssertionError, match="doesn't serve GET"):
        fake.fake_datadog("happy", calls)("GET", "https://api.example.invalid/api/v1/nosuch")
    assert calls["unmodeled"] == 1


@pytest.mark.parametrize("body", ["try:\n    get()\nexcept Exception:\n    pass\n", "get()\n"],
                         ids=["swallowed", "uncaught"])
def test_run_reports_unmodeled_whether_or_not_the_fetcher_catches_it(tmp_path, body):
    folder = tmp_path / "fetchers" / "datadog" / "probe"
    folder.mkdir(parents=True)
    (folder / "fetcher.yaml").write_text("runtime: {entry: fetcher.py}\noutput: {path: datadog_probe.json}\n")
    (folder / "fetcher.py").write_text(
        "import requests\n\n\ndef get():\n    requests.get('https://api.example.invalid/api/v1/nosuch')\n\n\n" + body)
    tail, evidence, _ = evidence_diff.run(tmp_path, "datadog/probe", "happy")
    assert tail.endswith("UNMODELED 1") and evidence is None
    assert evidence_diff.not_run(tail) == "1 request(s) the fake doesn't serve"


@pytest.mark.parametrize("base, head, moved", [
    ("EXIT 0 REQUESTS 4 WAITED 0s UNMODELED 0", "EXIT 0 REQUESTS 3 WAITED 2s UNMODELED 0",
     "requests 4 -> 3, waited 0s -> 2s"),
    ("EXIT 0 REQUESTS 4 WAITED 0s UNMODELED 0", "EXIT 1 REQUESTS 4 WAITED 6s UNMODELED 0", "waited 0s -> 6s"),
    ("EXIT 0 REQUESTS 4 WAITED 0s UNMODELED 0", "EXIT 0 REQUESTS 4 WAITED 0s UNMODELED 0", None),
    (evidence_diff.ABSENT, "EXIT 0 REQUESTS 4 WAITED 0s UNMODELED 0", None),
    ("EXIT 'REQUESTS 9' REQUESTS 4 WAITED 0s UNMODELED 0", "EXIT 'REQUESTS 9' REQUESTS 3 WAITED 0s UNMODELED 0",
     "requests 4 -> 3"),
])
def test_cost_names_the_requests_and_waits_that_moved(base, head, moved):
    assert evidence_diff.cost(base, head) == moved


def test_main_prints_an_info_line_that_does_not_change_the_verdict(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(evidence_diff, "checkout", lambda ref, into: tmp_path)
    monkeypatch.setattr(evidence_diff, "run", lambda tree, fetcher, scenario: (
        f"EXIT 0 REQUESTS {4 if tree == tmp_path else 3} WAITED {0 if tree == tmp_path else 2}s UNMODELED 0",
        {"n": 1}, None))
    assert evidence_diff.main(["--base", "HEAD", "datadog/monitors_list"]) == 0
    out = capsys.readouterr().out
    runs = len(fake.SCENARIOS)
    assert out.count("    (info) requests 4 -> 3, waited 0s -> 2s; not compared") == runs
    assert f"{runs} of {runs} runs unchanged" in out and "not counted" not in out


@pytest.mark.parametrize("prints, verdict, shown", [
    ("", "base crashed; head crashed", "[base CRASHED (ModuleNotFoundError"),
    ('print("installing fake")\n    ', "base ended without an EXIT line; head ended without an EXIT line",
     "[base installing fake; head installing fake]"),
], ids=["silent", "prints_first"])
def test_a_fake_that_cannot_start_is_not_counted(monkeypatch, tmp_path, capsys, prints, verdict, shown):
    """As a fake does without its SDK (the Azure fake without `azure.identity`): it dies before it
    prints its EXIT line, at base and head alike, and that must not read as unchanged, even when it
    printed something else first."""
    folder = tmp_path / "fetchers" / "datadog" / "probe"
    folder.mkdir(parents=True)
    (folder / "fetcher.yaml").write_text("runtime: {entry: fetcher.py}\noutput: {path: datadog_probe.json}\n")
    (folder / "fetcher.py").write_text("")
    broken = tmp_path / "fake_without_its_sdk.py"
    broken.write_text('SCENARIOS = ["happy"]\n'  # loads as a fake; dies only when it runs a fetcher
                      f'if __name__ == "__main__":\n    {prints}raise ModuleNotFoundError("No module named \'azure\'")\n')
    monkeypatch.setitem(evidence_diff.FAKES, "datadog", evidence_diff.Fake(broken))
    monkeypatch.setattr(evidence_diff, "checkout", lambda ref, into: tmp_path)
    monkeypatch.setattr(evidence_diff, "REPO", tmp_path)
    assert evidence_diff.main(["--base", "HEAD", "datadog/probe"]) == 1
    out = capsys.readouterr().out
    assert f"NOT COUNTED ({verdict})" in out and shown in out
    assert "0 of 1 runs unchanged" in out and "1 not counted" in out


def _probe(tmp_path, category="datadog", body=""):
    """`<category>/probe` under tmp_path: a fetcher that runs `body`."""
    folder = tmp_path / "fetchers" / category / "probe"
    folder.mkdir(parents=True)
    (folder / "fetcher.yaml").write_text(f"runtime: {{entry: fetcher.py}}\noutput: {{path: {category}_probe.json}}\n")
    (folder / "fetcher.py").write_text(body)


def test_a_run_past_the_timeout_is_not_counted_and_the_others_still_run(monkeypatch, tmp_path, capsys):
    _probe(tmp_path)
    hangs = tmp_path / "fake_that_hangs.py"
    hangs.write_text('SCENARIOS = ["hangs", "happy"]\n'
                     'if __name__ == "__main__":\n    import sys, time\n'
                     '    if sys.argv[2] == "hangs":\n        time.sleep(60)\n'
                     '    print("EXIT 0 REQUESTS 1 WAITED 0s UNMODELED 0")\n')
    monkeypatch.setitem(evidence_diff.FAKES, "datadog", evidence_diff.Fake(hangs))
    monkeypatch.setattr(evidence_diff, "checkout", lambda ref, into: tmp_path)
    monkeypatch.setattr(evidence_diff, "REPO", tmp_path)
    monkeypatch.setattr(evidence_diff, "TIMEOUT", 60)
    real_run = evidence_diff.run

    def run(tree, fetcher, scenario):  # a short limit only where the run hangs anyway, so a slow machine can't flake it
        monkeypatch.setattr(evidence_diff, "TIMEOUT", 1 if scenario == "hangs" else 60)
        return real_run(tree, fetcher, scenario)

    monkeypatch.setattr(evidence_diff, "run", run)
    assert evidence_diff.main(["--base", "HEAD", "datadog/probe"]) == 1
    out = capsys.readouterr().out
    assert ("## datadog/probe / hangs: NOT COUNTED (base timed out; head timed out)"
            "   [base TIMED OUT (over 1s); head TIMED OUT (over 1s)]") in out
    assert "## datadog/probe / happy: same evidence, same exit" in out
    assert "1 of 2 runs unchanged" in out and "1 not counted" in out


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    stat = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout.strip()
    return bool(stat) and not stat.startswith("Z")  # a zombie waiting to be reaped is dead


def test_a_run_past_the_timeout_stops_the_processes_it_started(monkeypatch, tmp_path):
    """The whole process group is killed, not only the fake: a process the fetcher started can't outlive the run."""
    _probe(tmp_path)
    pid_file = tmp_path / "child.pid"
    child = tmp_path / "child.py"
    child.write_text("import os, pathlib, sys, time\npathlib.Path(sys.argv[1]).write_text(str(os.getpid()))\n"
                     "time.sleep(60)\n")
    parent = tmp_path / "fake_that_starts_a_process.py"
    parent.write_text('SCENARIOS = ["hangs"]\nif __name__ == "__main__":\n    import os, subprocess, sys, time\n'
                      f'    subprocess.Popen([sys.executable, "-I", {str(child)!r}, {str(pid_file)!r}])\n'
                      f'    while not os.path.exists({str(pid_file)!r}):\n        time.sleep(0.05)\n'
                      '    time.sleep(60)\n')
    monkeypatch.setitem(evidence_diff.FAKES, "datadog", evidence_diff.Fake(parent))
    monkeypatch.setattr(evidence_diff, "TIMEOUT", 5)  # room for two Python starts on a busy machine
    assert evidence_diff.run(tmp_path, "datadog/probe", "hangs") == ("TIMED OUT (over 5s)", None, None)
    assert pid_file.exists(), "the child never started inside the limit"
    pid = int(pid_file.read_text())
    try:
        deadline = time.monotonic() + 10
        while _alive(pid) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert not _alive(pid)
    finally:
        if _alive(pid):
            os.kill(pid, signal.SIGKILL)


def test_an_exit_message_cannot_hide_a_request_the_fake_does_not_serve(tmp_path):
    _probe(tmp_path, body="import requests, sys\ntry:\n    requests.get('https://api.example.invalid/api/v1/nosuch')\n"
                          "except Exception:\n    pass\nsys.exit('note UNMODELED 0')\n")
    tail, _, _ = evidence_diff.run(tmp_path, "datadog/probe", "happy")
    assert tail == "EXIT 'note UNMODELED 0' REQUESTS 1 WAITED 0s UNMODELED 1"
    assert evidence_diff.not_run(tail) == "1 request(s) the fake doesn't serve"


def test_a_fetchers_own_exit_line_without_the_counters_is_not_counted(tmp_path):
    _probe(tmp_path, body="import os\nprint('EXIT 0', flush=True)\nos._exit(0)\n")
    tail, _, _ = evidence_diff.run(tmp_path, "datadog/probe", "happy")
    assert tail == "EXIT 0" and evidence_diff.not_run(tail) == "ended without the fake's counters"


@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP], ids=["ctrl_c", "sigterm", "sighup"])
def test_stopping_the_check_stops_the_run_and_what_it_started(tmp_path, sig):
    """The run's own session doesn't get the terminal's Ctrl-C, so run() kills it on the way out, as on a timeout."""
    _probe(tmp_path)
    fake_pid, child_pid = tmp_path / "fake.pid", tmp_path / "child.pid"
    child = tmp_path / "child.py"
    child.write_text("import os, pathlib, sys, time\npathlib.Path(sys.argv[1]).write_text(str(os.getpid()))\n"
                     "time.sleep(60)\n")
    parent = tmp_path / "fake_that_starts_a_process.py"
    parent.write_text('SCENARIOS = ["hangs"]\nif __name__ == "__main__":\n    import os, pathlib, subprocess, sys, time\n'
                      f'    pathlib.Path({str(fake_pid)!r}).write_text(str(os.getpid()))\n'
                      f'    subprocess.Popen([sys.executable, "-I", {str(child)!r}, {str(child_pid)!r}])\n'
                      '    time.sleep(60)\n')
    check = tmp_path / "check.py"  # the golden check, as its __main__ sets it up, running one run
    check.write_text("import importlib.util, pathlib, sys\n"
                     f"spec = importlib.util.spec_from_file_location('evidence_diff', {str(TOOLS / 'evidence_diff.py')!r})\n"
                     "ed = importlib.util.module_from_spec(spec)\nspec.loader.exec_module(ed)\n"
                     # as from a terminal, whatever this test inherited (a shell `&` job ignores SIGINT, nohup SIGHUP)
                     "import signal\nsignal.signal(signal.SIGINT, signal.default_int_handler)\n"
                     "signal.signal(signal.SIGTERM, signal.SIG_DFL)\nsignal.signal(signal.SIGHUP, signal.SIG_DFL)\n"
                     "ed.exit_on_signals()\n"
                     f"ed.FAKES['datadog'] = ed.Fake(pathlib.Path({str(parent)!r}))\n"
                     f"ed.run(pathlib.Path({str(tmp_path)!r}), 'datadog/probe', 'hangs')\n")
    harness = subprocess.Popen([sys.executable, "-I", str(check)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    pids: list = []
    try:
        deadline = time.monotonic() + 30
        while not (fake_pid.exists() and child_pid.exists()) and time.monotonic() < deadline:
            time.sleep(0.05)
        pids = [int(fake_pid.read_text()), int(child_pid.read_text())]
        harness.send_signal(sig)
        assert harness.wait(timeout=30) != 0
        deadline = time.monotonic() + 10
        while any(_alive(pid) for pid in pids) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert not [pid for pid in pids if _alive(pid)], "the run outlived the check"
    finally:
        for pid in [harness.pid] + pids:
            if _alive(pid):
                os.kill(pid, signal.SIGKILL)
        harness.wait()


def test_a_signal_ignored_when_the_check_starts_stays_ignored():
    """As under nohup: the check outlives its terminal, and SIGTERM still stops it cleanly."""
    saved = {sig: signal.getsignal(sig) for sig in (signal.SIGHUP, signal.SIGTERM)}
    try:
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        evidence_diff.exit_on_signals()
        assert signal.getsignal(signal.SIGHUP) is signal.SIG_IGN
        assert callable(signal.getsignal(signal.SIGTERM))
    finally:
        for sig, handler in saved.items():
            signal.signal(sig, handler)


@pytest.mark.parametrize("category, scenario", [("datadog", "happy"), ("okta", "happy"), ("azure", "token_fails")])
@pytest.mark.parametrize("body, code", [
    ("import sys\nsys.stdout.write('progress')\n", "0"),
    ("import sys\nprint('progress')\nsys.exit('bad\\nconfig')\n", "'bad\\nconfig'"),
], ids=["no_trailing_newline", "multi_line_exit_message"])
def test_every_fake_keeps_its_exit_line_whole(monkeypatch, tmp_path, category, scenario, body, code):
    """A fetcher's last output without a newline, or an exit message with one, must not break the EXIT line."""
    _probe(tmp_path, category, body)
    if category == "azure":
        monkeypatch.setitem(evidence_diff.FAKES, "azure", _stubbed_azure_fake(tmp_path))
    tail, _, _ = evidence_diff.run(tmp_path, f"{category}/probe", scenario)
    assert tail.startswith(f"EXIT {code} REQUESTS 0 ") and evidence_diff.not_run(tail) is None


def test_a_fetcher_missing_at_both_refs_is_not_counted(monkeypatch, tmp_path, capsys):
    """A mistyped name is ABSENT at base and head alike."""
    monkeypatch.setattr(evidence_diff, "checkout", lambda ref, into: tmp_path)
    monkeypatch.setattr(evidence_diff, "REPO", tmp_path)
    assert evidence_diff.main(["--base", "HEAD", "datadog/agent_host"]) == 1
    out = capsys.readouterr().out
    runs = len(fake.SCENARIOS)
    assert out.count("NOT COUNTED (no fetcher.yaml at either ref)") == runs
    assert f"0 of {runs} runs unchanged" in out and f"{runs} not counted" in out


def test_a_fetcher_new_at_head_is_a_change_not_a_skip(monkeypatch, tmp_path, capsys):
    head = ("EXIT 0 REQUESTS 1 WAITED 0s UNMODELED 0", {"n": 1}, None)
    monkeypatch.setattr(evidence_diff, "checkout", lambda ref, into: tmp_path)
    monkeypatch.setattr(evidence_diff, "run", lambda tree, fetcher, scenario: (
        (evidence_diff.ABSENT, None, None) if tree == tmp_path else head))
    assert evidence_diff.main(["--base", "HEAD", "datadog/monitors_list"]) == 1
    out = capsys.readouterr().out
    assert "NOT COUNTED" not in out and "datadog/monitors_list / happy: 1 change(s)" in out


def test_main_stops_on_a_python_dotenv_that_ignores_the_switch(monkeypatch, capsys):
    """Before 1.2.0, python-dotenv ignores PYTHON_DOTENV_DISABLED, so a run could read the reviewer's .env."""
    monkeypatch.setattr(evidence_diff.importlib.metadata, "version", lambda name: "1.1.1")
    assert evidence_diff.main(["--base", "HEAD", "datadog/monitors_list"]) == 2
    assert "python-dotenv 1.1.1 ignores PYTHON_DOTENV_DISABLED" in capsys.readouterr().err


def test_a_real_run_of_an_unchanged_fetcher_is_unchanged(capsys):
    """End to end, with no stand-ins: git archive, the fake and the fetcher. Catches a break between the
    tool and the fetchers, such as a renamed `runtime.entry` or `output.path` key (about 5 seconds)."""
    dirty = subprocess.run(["git", "-C", str(evidence_diff.REPO), "status", "--porcelain", "--",
                            "fetchers/datadog", "fetchers/_lib"], capture_output=True, text=True)
    if dirty.returncode or dirty.stdout.strip():
        pytest.skip("needs a git checkout with no uncommitted change under fetchers/datadog or fetchers/_lib")
    assert evidence_diff.main(["--base", "HEAD", "datadog/monitors_list"]) == 0
    runs = len(fake.SCENARIOS)
    assert f"{runs} of {runs} runs unchanged" in capsys.readouterr().out


okta_fake = _load("evidence_diff_okta")
OKTA = "https://fake-org.okta.example.invalid/api/v1"


def test_okta_fake_pages_active_users_200_at_a_time():
    call = okta_fake.fake_okta("happy", {"n": 0, "unmodeled": 0})
    first = call("GET", f"{OKTA}/users", params={"filter": 'status eq "ACTIVE"', "limit": "200"})
    nxt = first.headers["Link"].split(";")[0].strip("<> ")
    second = call("GET", nxt)
    assert (len(first.json()), len(second.json())) == (200, 200)
    assert second.json()[0]["id"] == "00u00200"


def test_okta_fake_429_then_ok_limits_a_factor_read_once_with_a_reset_header():
    call = okta_fake.fake_okta("factors_429_then_ok", {"n": 0, "unmodeled": 0})
    first, again = (call("GET", f"{OKTA}/users/00u00017/factors") for _ in range(2))
    assert first.status_code == 429 and "Retry-After" not in first.headers
    assert first.headers["X-Rate-Limit-Remaining"] == "0" and "X-Rate-Limit-Reset" in first.headers
    assert again.status_code == 200


def test_okta_fake_sleep_moves_the_clock_by_the_wait():
    clock = okta_fake.Clock()
    before = clock.monotonic()
    clock.sleep(3)
    clock.sleep(1)
    assert clock.ahead == 4
    assert clock.monotonic() - before == pytest.approx(4, abs=0.5)


def test_okta_fake_counts_a_path_it_does_not_serve():
    calls: dict = {"n": 0, "unmodeled": 0}
    with pytest.raises(AssertionError, match="doesn't serve GET"):
        okta_fake.fake_okta("happy", calls)("GET", f"{OKTA}/zones")
    assert calls["unmodeled"] == 1


@pytest.mark.parametrize("path, params, named", [
    ("/policies", {"type": "PROFILE_ENROLLMENT"}, "policy type 'PROFILE_ENROLLMENT'"),
    ("/policies/polPROFILE_ENROLLMENT", None, "policy id 'PROFILE_ENROLLMENT'"),
    ("/policies/polPASSWORD/rules/rulOTHER", None, "rule 'rulOTHER' of policy 'polPASSWORD'"),
    ("/users/00u99999", None, "user '00u99999'"),
    ("/groups/00gNoSuch/users", None, "group '00gNoSuch'"),
    ("/apps/0oaNoSuch/users", None, "app '0oaNoSuch'"),
    ("/logs", {"filter": 'actor.id co "00u"'}, "System Log filter"),
])
def test_okta_fake_counts_what_it_does_not_model_as_unmodeled(path, params, named):
    calls: dict = {"n": 0, "unmodeled": 0}
    with pytest.raises(AssertionError, match=f"doesn't serve {re.escape(named)}"):
        okta_fake.fake_okta("happy", calls)("GET", f"{OKTA}{path}", params=params)
    assert calls["unmodeled"] == 1


def test_okta_fake_system_log_answers_a_filter_with_real_event_types_and_pages_like_polling():
    call = okta_fake.fake_okta("happy", {"n": 0, "unmodeled": 0})
    first = call("GET", f"{OKTA}/logs", params={"filter": 'eventType sw "user.lifecycle"', "limit": "500"})
    assert [e["eventType"] for e in first.json()] == ["user.lifecycle.create"] * 2 + ["user.lifecycle.deactivate"]
    last = call("GET", first.headers["Link"].split(";")[0].strip("<> "))
    assert last.json() == [] and 'rel="next"' in last.headers["Link"]
    failed = call("GET", f"{OKTA}/logs", params={"filter": 'outcome.result eq "FAILURE"'}).json()
    assert [e["eventType"] for e in failed] == ["user.session.start"]
    by_target = 'eventType eq "user.lifecycle.create" and target.id eq "00u00449"'
    assert [e["uuid"] for e in call("GET", f"{OKTA}/logs", params={"filter": by_target}).json()] == ["evt00005"]


def test_okta_scenarios_run_only_for_the_fetchers_they_change():
    okta = evidence_diff.FAKES["okta"]
    assert "factors_403" in okta.runs("okta/passwordless_authentication", None)
    assert "factors_403" not in okta.runs("okta/suspicious_activity_management", None)
    assert "threats_unexpected_error" not in okta.runs("okta/passwordless_authentication", None)
    assert okta.runs("okta/least_privilege", None) == ["happy", "empty", "users_403"]
    assert okta.runs("okta/least_privilege", ["happy", "factors_403"]) == ["happy"]


def test_every_fetcher_a_scenario_applies_to_exists():
    named = set().union(*okta_fake.APPLIES.values())
    assert named and all((evidence_diff.REPO / "fetchers" / "okta" / name / "fetcher.yaml").exists() for name in named)


def test_a_named_scenario_that_applies_to_none_of_a_fetcher_is_refused(monkeypatch, tmp_path, capsys):
    ran = []
    monkeypatch.setattr(evidence_diff, "checkout", lambda ref, into: tmp_path)
    monkeypatch.setattr(evidence_diff, "run", lambda tree, fetcher, scenario: ran.append(scenario))
    with pytest.raises(SystemExit):
        evidence_diff.main(["--base", "HEAD", "--scenario", "factors_403", "okta/least_privilege"])
    assert ran == [] and "none of ['factors_403'] applies to it" in capsys.readouterr().err


@pytest.mark.parametrize("scenario, path", [("threats_unexpected_error", "/threats/configuration"),
                                            ("behaviors_unexpected_error", "/behaviors")])
def test_okta_fake_unexpected_error_is_not_an_unmodeled_path(scenario, path):
    calls: dict = {"n": 0, "unmodeled": 0}
    with pytest.raises(RuntimeError, match="unexpected error"):
        okta_fake.fake_okta(scenario, calls)("GET", f"{OKTA}{path}")
    assert calls["unmodeled"] == 0
    assert okta_fake.fake_okta("happy", calls)("GET", f"{OKTA}{path}").status_code == 200

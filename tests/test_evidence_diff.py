"""tools/evidence_diff.py, the golden check: what it counts as a change, and its exit code.

One test runs the tool end to end on `datadog/monitors_list`; the others pin the comparison,
the fake's scenarios and the NOT COUNTED rule, most of them with a stand-in for the runs.
"""

from __future__ import annotations

import importlib.util
import subprocess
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
    base = ("EXIT 0 REQUESTS 4 WAITED 0s", {"n": 1}, None)
    head = ("EXIT 0 REQUESTS 3 WAITED 2s", {"n": 1}, None)
    assert evidence_diff.compare(base, head) == []


def test_compare_reports_exit_code_and_status_file():
    base = ("EXIT 0 REQUESTS 1 WAITED 0s", {"n": 1}, None)
    head = ("EXIT 1 REQUESTS 1 WAITED 0s", {"n": 1}, {"error": "boom", "code": "target_unreachable"})
    changes = evidence_diff.compare(base, head)
    assert changes[0] == "run: EXIT 0  ->  EXIT 1"
    assert changes[1].startswith("status file: None  ->  ")


def test_compare_reports_a_fetcher_new_at_head():
    head = ("EXIT 0 REQUESTS 1 WAITED 0s", {"n": 1}, None)
    assert evidence_diff.compare((evidence_diff.ABSENT, None, None), head) == [
        f"fetcher: {evidence_diff.ABSENT}  ->  EXIT 0 REQUESTS 1 WAITED 0s"]


@pytest.mark.parametrize("head_evidence, exit_code", [({"n": 1}, 0), ({"n": 2}, 1)])
def test_main_exits_1_when_any_run_changed(monkeypatch, tmp_path, capsys, head_evidence, exit_code):
    monkeypatch.setattr(evidence_diff, "checkout", lambda ref, into: tmp_path)
    monkeypatch.setattr(evidence_diff, "run", lambda tree, fetcher, scenario: (
        "EXIT 0 REQUESTS 1 WAITED 0s", {"n": 1} if tree == tmp_path else head_evidence, None))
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


@pytest.mark.parametrize("tail, reason", [
    ("EXIT 0 REQUESTS 3 WAITED 0s UNMODELED 0", None),
    ("EXIT 0 REQUESTS 3 WAITED 0s", None),
    ("EXIT 1 (traceback: ValueError) REQUESTS 1 WAITED 0s UNMODELED 0", None),
    (evidence_diff.ABSENT, None),
    ("EXIT 0 REQUESTS 3 WAITED 0s UNMODELED 2", "2 request(s) the fake doesn't serve"),
    ("CRASHED (ModuleNotFoundError: No module named 'azure')", "crashed"),
])
def test_not_run_names_why_a_run_does_not_count(tail, reason):
    assert evidence_diff.not_run(tail) == reason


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


def test_a_fake_that_cannot_start_is_not_counted(monkeypatch, tmp_path, capsys):
    """As a fake does without its SDK (the Azure fake without `azure.identity`): it dies before it
    prints its last line, at base and head alike, and that must not read as unchanged."""
    folder = tmp_path / "fetchers" / "datadog" / "probe"
    folder.mkdir(parents=True)
    (folder / "fetcher.yaml").write_text("runtime: {entry: fetcher.py}\noutput: {path: datadog_probe.json}\n")
    (folder / "fetcher.py").write_text("")
    broken = tmp_path / "fake_without_its_sdk.py"
    broken.write_text('SCENARIOS = ["happy"]\n'  # loads as a fake; dies only when it runs a fetcher
                      'if __name__ == "__main__":\n    raise ModuleNotFoundError("No module named \'azure\'")\n')
    monkeypatch.setitem(evidence_diff.FAKES, "datadog", (broken, ["happy"]))
    monkeypatch.setattr(evidence_diff, "checkout", lambda ref, into: tmp_path)
    monkeypatch.setattr(evidence_diff, "REPO", tmp_path)
    assert evidence_diff.main(["--base", "HEAD", "datadog/probe"]) == 1
    out = capsys.readouterr().out
    assert "NOT COUNTED (base crashed; head crashed)" in out and "[base CRASHED (ModuleNotFoundError" in out
    assert "0 of 1 runs unchanged" in out and "1 not counted" in out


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
        okta_fake.fake_okta("happy", calls)("GET", f"{OKTA}/groups")
    assert calls["unmodeled"] == 1

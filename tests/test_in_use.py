"""Which fetchers apply: the comparison, the call that runs discovery, and `paramify applies`."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from framework import api, cli
from framework.in_use import ALWAYS, IN_USE, NOTHING, UNKNOWN, suggested, verdicts

ROOT = Path(__file__).resolve().parents[1]


def _entry(type_, count, status="ok", region="us-east-1", **kw):
    return {"type": type_, "status": status, "count": count, "scope": {"region": region}, **kw}


def _f(name, *types, kind="evidence", config=()):
    return {"name": name, "kind": kind, "applies_to": list(types), "config": list(config), "target_schema": []}


def _verdict(entries, *types):
    return verdicts([{"resources": entries}], [_f("x", *types)])["x"]


def test_one_type_found_anywhere_is_in_use():
    v = _verdict([_entry("db", 0), _entry("db", 2, region="eu-west-1"), _entry("cluster", None, "denied")], "db", "cluster")
    assert (v.state, v.count, v.regions) == (IN_USE, 2, ["eu-west-1"])


@pytest.mark.parametrize("entries, state", [
    ([_entry("db", 0), _entry("db", 0, region="eu-west-1")], NOTHING),
    ([_entry("db", None, "not_enabled")], NOTHING),
    ([_entry("db", 0), _entry("db", None, "denied", "eu-west-1", reason="AccessDenied")], UNKNOWN),
    ([_entry("db", None, "error", reason="timed out")], UNKNOWN),
    ([], UNKNOWN),  # discovery said nothing about it
])
def test_unread_is_not_nothing(entries, state):
    assert _verdict(entries, "db").state == state


def test_used_in_either_account_is_used_and_no_type_always_applies():
    docs = [{"resources": [_entry("db", 0)]}, {"resources": [_entry("db", 1)]}]
    out = verdicts(docs, [_f("x", "db"), _f("iam"), _f("d", kind="discovery")])
    assert out["x"].state == IN_USE and out["iam"].state == ALWAYS and "d" not in out


def test_what_needs_an_answer_first_is_not_suggested():
    need = {"name": "bucket", "required": True, "default": None}
    fetchers = [_f("a", "db"), _f("b", "db", config=[need]), _f("c", "db", kind="issue_report"), _f("e", "gone"), _f("iam")]
    found = verdicts([{"resources": [_entry("db", 1), _entry("gone", 0)]}], fetchers)
    assert suggested(fetchers, found) == ["a", "iam"]
    asks = {**_f("role"), "target_schema": [need]}
    assert suggested([asks], verdicts([], [asks])) == [] and suggested([asks], verdicts([], [asks]), {"bucket"}) == ["role"]


@pytest.fixture
def fake_run(monkeypatch):
    """api.run, faked: records the manifest and writes one document per entry, or fails when `error` is set."""
    class Fake:
        seen, error = [], ""

    def run(m, root, on_event=None, **kw):
        Fake.seen.append(m)
        folder = Path(m["run"]["output_dir"]) / "run-1"
        (folder / "discovery").mkdir(parents=True)
        for i, _ in enumerate(m["run"]["fetchers"]):
            if Fake.error:
                on_event({"event": "fetcher_result", "exit_code": 1, "error": Fake.error})
                continue
            (folder / "discovery" / f"{i}.json").write_text(json.dumps(
                {"identity": f"arn:{i}", "resources": [_entry("s3_bucket", 3), _entry("eks_cluster", 0)]}))
        return {"run_dir": str(folder)}

    Fake.seen = []
    monkeypatch.setattr(api, "run", run)
    return Fake


def test_a_check_reads_each_account_once_and_leaves_nothing(fake_run):
    m = api.init_manifest()
    targets = [{"region": "us-east-1", "profile": "a"}, {"region": "us-west-2", "profile": "a"}, {"profile": "b"}]
    out = api.check_tool(m, "aws", ROOT, targets)
    assert out["account"] == "arn:0, arn:1"
    assert out["fetchers"]["aws_s3_encryption_status"].count == 6
    assert "aws_s3_encryption_status" in out["suggested"] and "aws_iam_roles" in out["suggested"]
    assert "aws_eks_high_availability" not in out["suggested"]
    [ran] = fake_run.seen
    first, second = ran["run"]["fetchers"]
    assert first["config"] == {"regions": "us-east-1,us-west-2"} and first["targets"] == [{"profile": "a", "region": "us-east-1"}]
    assert "config" not in second and second["targets"] == [{"profile": "b"}]
    assert m == api.init_manifest() and not Path(ran["run"]["output_dir"]).exists()


def test_an_account_that_cannot_be_read_says_why(fake_run):
    fake_run.error = "cannot establish the AWS identity: ExpiredToken"
    with pytest.raises(ValueError, match="ExpiredToken"):
        api.check_tool(api.init_manifest(), "aws", ROOT, [])
    with pytest.raises(ValueError, match="no way to tell"):
        api.check_tool(api.init_manifest(), "okta", ROOT, [])


def test_the_command_lists_what_applies(fake_run):
    out = CliRunner().invoke(cli.app, ["applies", "aws", "profile=a"])
    assert out.exit_code == 0, out.output
    assert "Read as arn:0" in out.output and "3 in use (us-east-1)" in out.output and "nothing here" in out.output
    data = json.loads(CliRunner().invoke(cli.app, ["applies", "aws", "--json"]).output)
    assert data["ok"] and data["fetchers"]["aws_eks_high_availability"]["state"] == "nothing"
    assert CliRunner().invoke(cli.app, ["applies", "okta"]).exit_code == 1


def test_every_type_a_fetcher_applies_to_is_one_its_discovery_lists():
    """A misspelled type would read as "couldn't check" for ever."""
    import importlib.util

    for c in api.catalog(ROOT)["categories"]:
        types = {t for f in c["fetchers"] for t in f.get("applies_to") or []}
        if not types:
            continue
        d = api.discovery_of(c)
        assert d, f"{c['name']} fetchers name types, but the category has no discovery fetcher"
        path = ROOT / "fetchers" / c["name"] / d["name"].removeprefix(f"{c['name']}_") / "fetcher.py"
        spec = importlib.util.spec_from_file_location(f"{d['name']}_types", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        listed = {r.type for r in [*module.REGIONAL, *module.GLOBAL, module.EVERYTHING]}
        assert types <= listed, sorted(types - listed)

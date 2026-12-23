"""paramify run --only: run selected manifest entries (and comparator deps)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from framework import api
from framework.contract import ManifestEntry
from framework.runner import dependency_graph, manifest_loader
from tests.conftest import REPO_ROOT


def stage(root: Path) -> Path:
    (root / "framework" / "schemas").mkdir(parents=True, exist_ok=True)
    for src in (REPO_ROOT / "framework" / "schemas").glob("*.json"):
        (root / "framework" / "schemas" / src.name).write_bytes(src.read_bytes())
    if not (root / "fetchers" / "_lib").exists():
        shutil.copytree(REPO_ROOT / "fetchers" / "_lib", root / "fetchers" / "_lib")
        shutil.copytree(REPO_ROOT / "comparators" / "_lib", root / "comparators" / "_lib")
    return root


def input_fetcher(root: Path, short: str, *, category="testcat") -> str:
    stage(root)
    d = root / "fetchers" / category / short
    d.mkdir(parents=True, exist_ok=True)
    name = f"{category}_{short}"
    (d / "fetcher.yaml").write_text(
        f"name: {name}\nversion: 0.1.0\ndescription: d\ncategory: {category}\n"
        "runtime:\n  type: python\n  entry: fetcher.py\n"
        f"output:\n  type: json\n  path: {short}.json\n"
        "secrets: []\n"
        f"evidence_set:\n  reference_id: EVD-{short.upper()}\n  name: {short}\n"
    )
    (d / "fetcher.py").write_text(
        "import os, pathlib\n"
        f"pathlib.Path(os.environ['EVIDENCE_DIR'], '{short}.json').write_text('{{}}')\n"
    )
    return name


def comparator(root: Path, short: str, depends_on, *, category="testcat") -> str:
    stage(root)
    d = root / "comparators" / category / short
    d.mkdir(parents=True, exist_ok=True)
    name = f"{category}_{short}"
    deps = "".join(f"  - {dep}\n" for dep in depends_on)
    (d / "fetcher.yaml").write_text(
        f"name: {name}\nversion: 0.1.0\ndescription: d\ncategory: {category}\n"
        f"depends_on:\n{deps}"
        "runtime:\n  type: python\n  entry: fetcher.py\n"
        f"output:\n  type: json\n  path: {short}.json\n"
        "secrets: []\n"
        f"evidence_set:\n  reference_id: EVD-{short.upper()}\n  name: {short}\n"
    )
    (d / "fetcher.py").write_text(
        "import os, pathlib\n"
        f"pathlib.Path(os.environ['EVIDENCE_DIR'], '{short}.json').write_text('{{}}')\n"
    )
    return name


def started(events) -> list:
    return [e["fetcher"] for e in events if e["event"] == "fetcher_start"]


# --------------------------------------------------------------------------- #
# select_only_entries (unit)
# --------------------------------------------------------------------------- #


def test_select_only_bare_name_picks_every_entry_of_that_use(build_fetcher_fn, tmp_path):
    fx = {
        "a": build_fetcher_fn(tmp_path, name="a"),
        "b": build_fetcher_fn(tmp_path, name="b"),
    }
    entries = [ManifestEntry(use="a"), ManifestEntry(use="b"), ManifestEntry(use="a")]
    selected = manifest_loader.select_only_entries(entries, ["a"], fx)
    assert [e.use for e in selected] == ["a", "a"]
    assert selected[0] is entries[0] and selected[1] is entries[2]


def test_select_only_hash_n_picks_one_duplicate(build_fetcher_fn, tmp_path):
    fx = {"a": build_fetcher_fn(tmp_path, name="a"), "b": build_fetcher_fn(tmp_path, name="b")}
    entries = [ManifestEntry(use="a"), ManifestEntry(use="b"), ManifestEntry(use="a")]
    selected = manifest_loader.select_only_entries(entries, ["a#1"], fx)
    assert selected == [entries[2]]


def test_select_only_unknown_name_lists_entry_keys(build_fetcher_fn, tmp_path):
    fx = {"a": build_fetcher_fn(tmp_path, name="a")}
    entries = [ManifestEntry(use="a"), ManifestEntry(use="a")]
    with pytest.raises(ValueError, match=r"not in the manifest: nope.*Entry keys: a, a#1"):
        manifest_loader.select_only_entries(entries, ["nope"], fx)


def test_select_only_empty_selection_fails(build_fetcher_fn, tmp_path):
    fx = {"a": build_fetcher_fn(tmp_path, name="a")}
    with pytest.raises(ValueError, match="selected no manifest entries"):
        manifest_loader.select_only_entries([ManifestEntry(use="a")], [], fx)


def test_select_only_pulls_comparator_deps_from_manifest(build_fetcher_fn, tmp_path):
    fx = {
        "a": build_fetcher_fn(tmp_path, name="a"),
        "b": build_fetcher_fn(tmp_path, name="b"),
        "c": build_fetcher_fn(tmp_path, name="c", depends_on=["a"]),
    }
    entries = [ManifestEntry(use=u) for u in ("a", "b", "c")]
    selected = manifest_loader.select_only_entries(entries, ["c"], fx)
    assert [e.use for e in selected] == ["a", "c"]


def test_select_only_missing_comparator_dep_errors(build_fetcher_fn, tmp_path):
    fx = {
        "b": build_fetcher_fn(tmp_path, name="b"),
        "c": build_fetcher_fn(tmp_path, name="c", depends_on=["a"]),
    }
    entries = [ManifestEntry(use="b"), ManifestEntry(use="c")]
    with pytest.raises(ValueError, match=r"c: depends_on a, which is not an entry"):
        manifest_loader.select_only_entries(entries, ["c"], fx)


def test_select_only_keeps_manifest_order_after_deps(build_fetcher_fn, tmp_path):
    fx = {
        "a": build_fetcher_fn(tmp_path, name="a"),
        "b": build_fetcher_fn(tmp_path, name="b"),
        "c": build_fetcher_fn(tmp_path, name="c", depends_on=["b", "a"]),
    }
    entries = [ManifestEntry(use=u) for u in ("c", "a", "b")]
    selected = manifest_loader.select_only_entries(entries, ["c"], fx)
    assert [e.use for e in selected] == ["c", "a", "b"]
    ordered = dependency_graph.order(selected, fx)
    assert [e.use for e in ordered] == ["a", "b", "c"]


# --------------------------------------------------------------------------- #
# api.run(only=…)
# --------------------------------------------------------------------------- #


def test_run_only_one_of_many(tmp_path):
    a = input_fetcher(tmp_path, "alpha")
    b = input_fetcher(tmp_path, "beta")
    c = input_fetcher(tmp_path, "gamma")
    m = {"run": {"output_dir": str(tmp_path / "out"),
                 "fetchers": [{"use": u} for u in (a, b, c)]}}
    events = []
    summary = api.run(m, tmp_path, on_event=events.append, only=[b])
    assert summary["ok"]
    assert started(events) == [b]
    meta = json.loads(Path(summary["run_dir"], "_run_metadata.json").read_text())
    assert meta["only"] == [b]
    assert set(meta["paramify"]) == {b}
    names = {p.name for p in Path(summary["run_dir"]).iterdir() if p.is_file()}
    assert "beta.json" in names
    assert "alpha.json" not in names and "gamma.json" not in names
    assert next(e for e in events if e["event"] == "run_start")["only"] == [b]


def test_run_only_hash_n_keeps_full_manifest_entry_key(tmp_path):
    a = input_fetcher(tmp_path, "dup")
    # Two entries of the same fetcher; second gets key a#1.
    m = {"run": {
        "output_dir": str(tmp_path / "out"),
        "fetchers": [
            {"use": a, "config": {}},
            {"use": a, "config": {}},
        ],
    }}
    # Without targets, two ambient entries of one fetcher write the same files —
    # only run the second so we assert the entry key, not the file clash.
    events = []
    summary = api.run(m, tmp_path, on_event=events.append, only=[f"{a}#1"])
    assert summary["ok"]
    meta = json.loads(Path(summary["run_dir"], "_run_metadata.json").read_text())
    assert list(meta["paramify"]) == [f"{a}#1"]
    assert meta["only"] == [f"{a}#1"]


def test_run_only_bare_name_runs_all_entries_of_use(tmp_path):
    a = input_fetcher(tmp_path, "one", category="onlya")
    b = input_fetcher(tmp_path, "two", category="onlyb")
    # Distinct categories avoid concurrent-categories coupling; two entries of `a`
    # need distinct output paths — use targets so aggregation differs, or just
    # two different fetchers for the bare-name multi case via select_only unit
    # test. Here: bare name with a single entry still works end-to-end.
    m = {"run": {"output_dir": str(tmp_path / "out"),
                 "fetchers": [{"use": a}, {"use": b}]}}
    summary = api.run(m, tmp_path, only=[a])
    assert summary["ok"]
    meta = json.loads(Path(summary["run_dir"], "_run_metadata.json").read_text())
    assert set(meta["paramify"]) == {a}


def test_run_only_unknown_fails_before_run_dir(tmp_path):
    a = input_fetcher(tmp_path, "solo")
    out = tmp_path / "out"
    m = {"run": {"output_dir": str(out), "fetchers": [{"use": a}]}}
    with pytest.raises(ValueError, match="not in the manifest: missing"):
        api.run(m, tmp_path, only=["missing"])
    assert not out.exists() or not any(out.iterdir())


def test_run_only_comparator_pulls_deps(tmp_path):
    left = input_fetcher(tmp_path, "left")
    right = input_fetcher(tmp_path, "right")
    cmp = comparator(tmp_path, "match", [left, right])
    m = {"run": {"output_dir": str(tmp_path / "out"),
                 "fetchers": [{"use": u} for u in (left, right, cmp)]}}
    events = []
    summary = api.run(m, tmp_path, on_event=events.append, only=[cmp])
    assert summary["ok"]
    assert started(events) == [left, right, cmp]
    meta = json.loads(Path(summary["run_dir"], "_run_metadata.json").read_text())
    assert meta["only"] == [cmp]
    assert set(meta["paramify"]) == {left, right, cmp}


def test_run_only_comparator_missing_dep_fails_before_run_dir(tmp_path):
    left = input_fetcher(tmp_path, "left")
    cmp = comparator(tmp_path, "match", [left, "testcat_absent"])
    out = tmp_path / "out"
    m = {"run": {"output_dir": str(out),
                 "fetchers": [{"use": left}, {"use": cmp}]}}
    with pytest.raises(ValueError, match=r"depends_on testcat_absent"):
        api.run(m, tmp_path, only=[cmp])
    assert not out.exists() or not any(out.iterdir())


def test_select_only_hash_0_picks_only_the_first(build_fetcher_fn, tmp_path):
    """`a` means both; a front end that shows entries needs a way to name just the first."""
    fx = {"a": build_fetcher_fn(tmp_path, name="a")}
    entries = [ManifestEntry(use="a"), ManifestEntry(use="a")]
    assert manifest_loader.select_only_entries(entries, ["a#0"], fx) == entries[:1]

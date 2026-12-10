"""Discovery keeps each config file's parsed, schema-valid data between calls.

fetcher.yaml, validator yaml and category files all go through one cache,
config_loader.load_valid_yaml. The TUI discovers several times per start and on
every reload, and parsing and checking every file each time was most of a TUI
test's start-up. The cache must never change what discovery returns: an edited
file, a changed schema, and an invalid file are all seen on the very next call,
and what one caller does to its result reaches no other caller.

Run: ``pytest tests/test_config_loader_cache.py``
"""

from __future__ import annotations

import json
import os
import shutil
import time
from pathlib import Path

import pytest

from framework import config_loader, yaml_io
from framework.config_loader import discover_fetchers, discover_platforms
from framework.validators import discover_validators

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def root(tmp_path) -> Path:
    """A repo root with the real fetcher schema and only the demo fetcher."""
    (tmp_path / "framework" / "schemas").mkdir(parents=True)
    shutil.copy(REPO_ROOT / "framework" / "schemas" / "fetcher_schema.json", tmp_path / "framework" / "schemas")
    shutil.copytree(REPO_ROOT / "fetchers" / "demo", tmp_path / "fetchers" / "demo")
    return tmp_path


@pytest.fixture
def settled(monkeypatch):
    """Trust every file's stamp at once, as if it was written long ago.

    Without this a file changed in the last _SETTLE_NS is read on every call,
    which is every file a test writes."""
    monkeypatch.setattr(config_loader, "_SETTLE_NS", -(10**18))


def _counting_reads(monkeypatch) -> list:
    reads = []
    real = yaml_io.load_path
    monkeypatch.setattr(yaml_io, "load_path", lambda p: reads.append(p) or real(p))
    return reads


def _yaml(root: Path) -> Path:
    return root / "fetchers" / "demo" / "hello" / "fetcher.yaml"


def _edit(path: Path, old: str, new: str) -> None:
    text = path.read_text()
    assert old in text
    path.write_text(text.replace(old, new))


def test_a_second_discovery_reads_no_yaml(root, settled, monkeypatch):
    discover_fetchers(root)
    reads = _counting_reads(monkeypatch)

    assert set(discover_fetchers(root)) == {"demo_hello"}
    assert reads == []


def test_a_file_changed_just_now_is_read_on_every_call(root, monkeypatch):
    """A coarse mtime tick can hide a same-size edit, so a fresh file's stamp is not trusted yet."""
    discover_fetchers(root)
    reads = _counting_reads(monkeypatch)
    discover_fetchers(root)
    discover_fetchers(root)

    assert len(reads) == 2


def test_an_edited_fetcher_yaml_is_seen_on_the_next_call(root, settled):
    assert discover_fetchers(root)["demo_hello"].version == "0.1.0"
    _edit(_yaml(root), "version: 0.1.0", "version: 0.2.0")

    assert discover_fetchers(root)["demo_hello"].version == "0.2.0"


def test_a_replaced_file_with_the_same_size_and_mtime_is_still_seen(root, settled):
    """Same length, and the mtime set back: a replaced file has a new inode."""
    path = _yaml(root)
    discover_fetchers(root)
    before = path.stat()
    replacement = path.with_suffix(".new")
    replacement.write_text(path.read_text().replace("version: 0.1.0", "version: 0.9.0"))
    os.utime(replacement, ns=(before.st_atime_ns, before.st_mtime_ns))
    replacement.replace(path)

    assert discover_fetchers(root)["demo_hello"].version == "0.9.0"


def test_an_in_place_edit_that_keeps_the_size_and_mtime_is_still_seen(root, settled):
    """Same inode, same length, mtime set back: the ctime still moves."""
    path = _yaml(root)
    discover_fetchers(root)
    before = path.stat()
    time.sleep(0.02)  # past one coarse filesystem tick, so the ctime can differ
    _edit(path, "version: 0.1.0", "version: 0.9.0")
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
    assert path.stat().st_ino == before.st_ino

    assert discover_fetchers(root)["demo_hello"].version == "0.9.0"


def test_an_invalid_fetcher_yaml_fails_on_every_call(root, settled):
    discover_fetchers(root)
    _edit(_yaml(root), "version: 0.1.0", "version: [not, a, string]")

    for _ in range(2):
        with pytest.raises(ValueError, match="schema validation failed"):
            discover_fetchers(root)


def test_a_schema_change_checks_every_file_again(root, settled):
    discover_fetchers(root)
    schema_path = root / "framework" / "schemas" / "fetcher_schema.json"
    schema = json.loads(schema_path.read_text())
    schema["required"] = [*schema["required"], "a_field_no_fetcher_has"]
    schema_path.write_text(json.dumps(schema))

    with pytest.raises(ValueError, match="a_field_no_fetcher_has"):
        discover_fetchers(root)


def test_changing_a_result_changes_nothing_for_the_next_caller(root, settled):
    first = discover_fetchers(root)["demo_hello"]
    first.ksis.append("KSI-CHANGED")
    first.secrets.clear()
    first.version = "changed"

    again = discover_fetchers(root)["demo_hello"]
    assert again is not first
    assert "KSI-CHANGED" not in again.ksis
    assert again.version == "0.1.0"


def test_the_cache_matches_a_fresh_discovery_of_the_real_tree(monkeypatch):
    cached = discover_fetchers(REPO_ROOT)
    monkeypatch.setattr(config_loader, "_valid_yaml", {})
    monkeypatch.setattr(config_loader, "_validators", {})

    assert discover_fetchers(REPO_ROOT) == cached


# discover_validators shares the same cache (config_loader.load_valid_yaml).


@pytest.fixture
def validator_root(tmp_path) -> Path:
    """A repo root with the real validator schema and one real validator."""
    (tmp_path / "framework" / "schemas").mkdir(parents=True)
    shutil.copy(REPO_ROOT / "framework" / "schemas" / "validator_schema.json", tmp_path / "framework" / "schemas")
    source = next(p for p in sorted((REPO_ROOT / "validators" / "aws").glob("*.yaml")) if not p.name.startswith("_"))
    (tmp_path / "validators" / "aws").mkdir(parents=True)
    shutil.copy(source, tmp_path / "validators" / "aws")
    return tmp_path


def _validator_yaml(root: Path) -> Path:
    return next((root / "validators" / "aws").glob("*.yaml"))


def test_a_second_validator_discovery_reads_no_yaml(validator_root, settled, monkeypatch):
    first = discover_validators(validator_root)
    reads = _counting_reads(monkeypatch)

    assert discover_validators(validator_root) == first
    assert reads == []


def test_an_edited_validator_yaml_is_seen_on_the_next_call(validator_root, settled):
    path = _validator_yaml(validator_root)
    (key,) = discover_validators(validator_root)
    _edit(path, "\nname: ", "\nname: Edited ")

    assert discover_validators(validator_root)[key].name.startswith("Edited")


def test_an_invalid_validator_yaml_fails_on_every_call(validator_root, settled):
    discover_validators(validator_root)
    path = _validator_yaml(validator_root)
    path.write_text(path.read_text() + "\nevidence_sets: not-a-list\n")

    for _ in range(2):
        with pytest.raises(ValueError, match="schema validation failed"):
            discover_validators(validator_root)


def test_changing_a_validator_changes_nothing_for_the_next_caller(validator_root, settled):
    (key, first), = discover_validators(validator_root).items()
    first.evidence_sets.append("EVD-CHANGED")
    if first.validation_rules and isinstance(first.validation_rules[0], dict):
        first.validation_rules[0]["changed"] = True

    again = discover_validators(validator_root)[key]
    assert "EVD-CHANGED" not in again.evidence_sets
    assert all("changed" not in r for r in again.validation_rules if isinstance(r, dict))


def test_the_validator_cache_matches_a_fresh_discovery_of_the_real_tree(monkeypatch):
    cached = discover_validators(REPO_ROOT)
    monkeypatch.setattr(config_loader, "_valid_yaml", {})
    monkeypatch.setattr(config_loader, "_validators", {})

    assert discover_validators(REPO_ROOT) == cached


# Category files (fetchers/_categories/*.yaml) share it too.


@pytest.fixture
def category_root(tmp_path) -> Path:
    (tmp_path / "framework" / "schemas").mkdir(parents=True)
    shutil.copy(REPO_ROOT / "framework" / "schemas" / "category_schema.json", tmp_path / "framework" / "schemas")
    (tmp_path / "fetchers" / "_categories").mkdir(parents=True)
    shutil.copy(REPO_ROOT / "fetchers" / "_categories" / "aws.yaml", tmp_path / "fetchers" / "_categories")
    (tmp_path / "fetchers" / "_categories" / "empty.yaml").write_text("")
    return tmp_path


def test_a_second_platform_discovery_reads_no_yaml(category_root, settled, monkeypatch):
    first = discover_platforms(category_root)
    reads = _counting_reads(monkeypatch)

    assert discover_platforms(category_root) == first
    assert reads == []


def test_an_empty_category_file_is_an_empty_spec(category_root, settled):
    for _ in range(2):
        empty = discover_platforms(category_root)["empty"]
        assert (empty.secrets, empty.config_schema, empty.description) == ([], {}, None)


def test_an_edited_category_file_is_seen_on_the_next_call(category_root, settled):
    path = category_root / "fetchers" / "_categories" / "empty.yaml"
    discover_platforms(category_root)
    path.write_text("description: Now described\n")

    assert discover_platforms(category_root)["empty"].description == "Now described"

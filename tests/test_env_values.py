"""Saving one credential to .env: it reads back exactly, and nothing else in the file moves."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from framework import api, envgen

REPO = Path(__file__).resolve().parents[1]
AWKWARD = ["plain-Token_123", "has#hash", "a b  c", "it's", 'say "hi"', "back\\slash", "$HOME", "ends=", " # x",
           "`cmd`", "ünï", "-----BEGIN KEY-----\nabc\n-----END KEY-----"]


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.setattr(api, "_FILLED_FROM_DOTENV", {})
    monkeypatch.delenv("DEMO_TOKEN", raising=False)
    monkeypatch.delenv("PYTHON_DOTENV_DISABLED", raising=False)
    yield
    os.environ.pop("DEMO_TOKEN", None)


@pytest.mark.parametrize("value", AWKWARD)
@pytest.mark.parametrize("before", ["", "DEMO_TOKEN=\n", "# DEMO_TOKEN=\n", "OTHER=1\n", "OTHER=1"])
def test_a_value_reads_back_exactly(before, value):
    text = envgen.with_value(before, "DEMO_TOKEN", value)
    got = envgen.assigned(text)
    assert got["DEMO_TOKEN"] == value.strip()
    assert got.get("OTHER") == ("1" if "OTHER" in before else None)


def test_it_fills_the_line_in_place_and_leaves_the_rest_byte_for_byte():
    before = "# mine\r\nA='x # y'\r\n\r\n# Token - required\r\nexport DEMO_TOKEN=  # from Okta\r\nB=2\r\n"
    assert envgen.with_value(before, "DEMO_TOKEN", "abc") == before.replace(
        "export DEMO_TOKEN=  # from", "export DEMO_TOKEN=abc  # from")


def test_a_commented_placeholder_is_uncommented_in_place():
    assert envgen.with_value("# note\n# DEMO_TOKEN=\nB=2\n", "DEMO_TOKEN", "abc") == "# note\nDEMO_TOKEN=abc\nB=2\n"


def test_a_name_inside_another_value_is_not_a_line():
    before = "KEY='one\nDEMO_TOKEN=\ntwo'\n"
    assert envgen.with_value(before, "DEMO_TOKEN", "abc") == before + "DEMO_TOKEN=abc\n"


def test_a_value_already_there_is_kept_unless_replacing():
    before = "DEMO_TOKEN=old\nB=2\n"
    with pytest.raises(envgen.ValueSet) as e:
        envgen.with_value(before, "DEMO_TOKEN", "new")
    assert "old" not in str(e.value) and "new" not in str(e.value)
    assert envgen.with_value(before, "DEMO_TOKEN", "old") == before
    assert envgen.with_value(before, "DEMO_TOKEN", "new", replace=True) == "DEMO_TOKEN=new\nB=2\n"


def test_the_last_of_two_lines_is_the_one_read_so_it_is_the_one_written():
    text = envgen.with_value("DEMO_TOKEN=a\nDEMO_TOKEN=b\n", "DEMO_TOKEN", "c", replace=True)
    assert text == "DEMO_TOKEN=a\nDEMO_TOKEN=c\n"


@pytest.mark.parametrize("value", ["", "  \n"])
def test_an_empty_value_is_refused(value):
    with pytest.raises(ValueError):
        envgen.with_value("", "DEMO_TOKEN", value)


def test_a_value_dotenv_would_expand_is_refused_without_repeating_it():
    with pytest.raises(ValueError) as e:
        envgen.with_value("", "DEMO_TOKEN", "sekrit${HOME}")
    assert "sekrit" not in str(e.value)


def test_save_secret_writes_a_private_file_and_the_run_can_read_it(tmp_path):
    out = api.save_secret(tmp_path, "DEMO_TOKEN", "abc\n")
    path = tmp_path / ".env"
    assert out == {"name": "DEMO_TOKEN", "path": str(path), "shell_wins": False}
    assert envgen.assigned(path.read_text()) == {"DEMO_TOKEN": "abc"}
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert os.environ["DEMO_TOKEN"] == "abc"
    assert api.save_secret(tmp_path, "DEMO_TOKEN", "def", replace=True)["shell_wins"] is False
    assert os.environ["DEMO_TOKEN"] == "def"


def test_save_secret_says_when_the_shell_has_another_value(tmp_path, monkeypatch):
    monkeypatch.setenv("DEMO_TOKEN", "exported")
    assert api.save_secret(tmp_path, "DEMO_TOKEN", "abc")["shell_wins"] is True
    assert os.environ["DEMO_TOKEN"] == "exported"


def test_save_secret_writes_through_a_symlink(tmp_path):
    real = tmp_path / "real.env"
    real.write_text("A=1\n")
    (tmp_path / ".env").symlink_to(real)
    api.save_secret(tmp_path, "DEMO_TOKEN", "abc")
    assert (tmp_path / ".env").is_symlink()
    assert envgen.assigned(real.read_text()) == {"A": "1", "DEMO_TOKEN": "abc"}


def test_adding_a_fetcher_adds_lines_and_changes_none(tmp_path, monkeypatch):
    root = tmp_path
    monkeypatch.setattr(api, "env_file", lambda _: root / ".env")
    monkeypatch.delenv("OKTA_API_TOKEN", raising=False)
    monkeypatch.setenv("OKTA_ORG_URL", "https://exported.example.com")
    (root / ".env").write_text("OKTA_API_TOKEN=mine\nZ=1\n")
    m = api.init_manifest()
    api.add_fetchers(m, ["okta_authenticators"], REPO)
    added = api.sync_env(REPO, m)
    text = (root / ".env").read_text()
    assert text.startswith("OKTA_API_TOKEN=mine\nZ=1\n")
    assert "OKTA_ORG_URL" not in text, "the shell already sets it"
    assert "PARAMIFY_UPLOAD_API_TOKEN" in added
    assert api.sync_env(REPO, m) == [] and (root / ".env").read_text() == text
    assert api.value_sources(REPO, ["OKTA_API_TOKEN", "OKTA_ORG_URL", "NOPE"]) == {
        "OKTA_API_TOKEN": ".env", "OKTA_ORG_URL": "shell"}


def test_env_set_reads_stdin_and_never_prints_the_value(tmp_path, monkeypatch):
    from typer.testing import CliRunner

    from framework.cli import app

    monkeypatch.setattr(api, "env_file", lambda root: tmp_path / ".env")
    monkeypatch.delenv("X_TOKEN", raising=False)
    run = CliRunner()
    first = run.invoke(app, ["env", "--set", "X_TOKEN"], input="s3cret\n")
    again = run.invoke(app, ["env", "--set", "X_TOKEN"], input="other\n")
    assert first.exit_code == 0 and again.exit_code != 0 and "--replace" in again.output
    assert envgen.assigned((tmp_path / ".env").read_text())["X_TOKEN"] == "s3cret"
    assert run.invoke(app, ["env", "--set", "X_TOKEN", "--replace"], input="other\n").exit_code == 0
    assert envgen.assigned((tmp_path / ".env").read_text())["X_TOKEN"] == "other"
    assert "s3cret" not in first.output and "other" not in again.output

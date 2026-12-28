"""azure_rest._start and devops_rest._start: which .env they load, and the log level they set."""

import logging
import os
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "fetchers/azure/_shared"))
import azure_rest  # noqa: E402
import devops_rest  # noqa: E402

VAR = "AZURE_REST_START_TEST_VAR"
STARTS = {"azure_rest": lambda: azure_rest._start(logging.getLogger("start-test")), "devops_rest": devops_rest._start}


@pytest.fixture(params=sorted(STARTS))
def start(request, monkeypatch, tmp_path):
    monkeypatch.delenv("PYTHON_DOTENV_DISABLED", raising=False)
    for var in ("LOG_LEVEL", VAR):  # set, then delete: the undo also clears what .env sets
        monkeypatch.setenv(var, "")
        monkeypatch.delenv(var)
    levels = []
    monkeypatch.setattr(logging, "basicConfig", lambda **kwargs: levels.append(kwargs["level"]))
    repo, cwd = tmp_path / "repo", tmp_path / "elsewhere"
    script = repo / "fetchers" / "azure" / "probe" / "fetcher.py"
    script.parent.mkdir(parents=True)
    cwd.mkdir()
    monkeypatch.setattr(sys.modules["__main__"], "__file__", str(script), raising=False)
    monkeypatch.chdir(cwd)

    def run():
        STARTS[request.param]()
        return levels

    return SimpleNamespace(run=run, repo=repo, cwd=cwd)


def test_the_nearest_dotenv_above_the_script_is_loaded_and_not_the_working_directorys(start):
    (start.repo / ".env").write_text(f"{VAR}=repo\n")
    (start.cwd / ".env").write_text(f"{VAR}=cwd\n")
    start.run()
    assert os.environ[VAR] == "repo"


def test_without_one_above_the_script_the_working_directorys_dotenv_is_loaded(start):
    (start.cwd / ".env").write_text(f"{VAR}=cwd\n")
    start.run()
    assert os.environ[VAR] == "cwd"


def test_the_real_environment_wins_over_dotenv(start, monkeypatch):
    monkeypatch.setenv(VAR, "real")
    (start.repo / ".env").write_text(f"{VAR}=repo\n")
    start.run()
    assert os.environ[VAR] == "real"


def test_a_log_level_set_only_in_dotenv_applies(start):
    (start.repo / ".env").write_text("LOG_LEVEL=debug\n")
    assert start.run() == ["DEBUG"]


@pytest.mark.parametrize("value", ["verbose", "", "  "])
def test_an_unknown_log_level_falls_back_to_info(start, monkeypatch, value):
    monkeypatch.setenv("LOG_LEVEL", value)
    assert start.run() == ["INFO"]

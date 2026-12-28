"""tools/ci_stamp_sources.py: a source's mtime follows its content, so cached bytecode stays usable.

ci.yml restores the __pycache__ directories of an earlier run on main. That is
only right if a cached .pyc is used for a file with the same content and never
for a changed one. Python and pytest both decide that by the source's mtime and
size, which these tests check through the header of a real .pyc.
"""
from __future__ import annotations

import importlib.util
import os
import py_compile
import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent

pytestmark = pytest.mark.skipif(not shutil.which("git"), reason="requires git")


def _tool():
    spec = importlib.util.spec_from_file_location("ci_stamp_sources", REPO_ROOT / "tools" / "ci_stamp_sources.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", *args],
        cwd=cwd, check=True, capture_output=True, text=True,
    ).stdout


def _repo(tmp_path: Path, files: dict) -> Path:
    repo = tmp_path / "origin"
    repo.mkdir()
    _git(repo, "init", "-q")
    for name, text in files.items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(text)
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", "files")
    return repo


def _clone(repo: Path, dest: Path) -> Path:
    _git(repo.parent, "clone", "-q", str(repo), str(dest))
    return dest


def _pyc_mtime(source: Path) -> int:
    """The source mtime recorded in the header of the .pyc compiled from `source`."""
    pyc = Path(py_compile.compile(str(source), doraise=True))
    return int.from_bytes(pyc.read_bytes()[8:12], "little")


def test_each_tracked_source_gets_the_time_of_its_blob(tmp_path):
    tool = _tool()
    repo = _repo(tmp_path, {"a.py": "A = 1\n", "pkg/b.py": "B = 2\n", "notes.txt": "not python\n"})
    (repo / "untracked.py").write_text("U = 3\n")
    before = os.stat(repo / "untracked.py").st_mtime
    assert tool.stamp(str(repo)) == 2
    for name in ("a.py", "pkg/b.py"):
        blob = _git(repo, "hash-object", name).strip()
        assert os.stat(repo / name).st_mtime == tool.mtime_for(blob)
    assert os.stat(repo / "untracked.py").st_mtime == before


def test_a_pyc_from_one_checkout_is_current_in_another_with_the_same_content(tmp_path):
    tool = _tool()
    repo = _repo(tmp_path, {"mod.py": "VALUE = 'same'\n"})
    first = _clone(repo, tmp_path / "first")
    tool.stamp(str(first))
    recorded = _pyc_mtime(first / "mod.py")
    second = _clone(repo, tmp_path / "second")
    os.utime(second / "mod.py", (2_000_000_000, 2_000_000_000))  # as a later checkout would leave it
    tool.stamp(str(second))
    assert int(os.stat(second / "mod.py").st_mtime) & 0xFFFFFFFF == recorded


def test_a_changed_source_of_the_same_size_does_not_match_the_old_pyc(tmp_path):
    tool = _tool()
    repo = _repo(tmp_path, {"mod.py": "VALUE = 'one'\n"})
    first = _clone(repo, tmp_path / "first")
    tool.stamp(str(first))
    recorded = _pyc_mtime(first / "mod.py")
    (repo / "mod.py").write_text("VALUE = 'two'\n")
    _git(repo, "commit", "-q", "-am", "same size, new content")
    second = _clone(repo, tmp_path / "second")
    tool.stamp(str(second))
    assert os.stat(second / "mod.py").st_size == os.stat(first / "mod.py").st_size
    assert int(os.stat(second / "mod.py").st_mtime) & 0xFFFFFFFF != recorded


def test_the_times_are_in_the_past_and_fit_a_pyc():
    tool = _tool()
    for blob in ("0" * 40, "f" * 40, "1234abcd" * 5):
        when = tool.mtime_for(blob)
        assert tool.EARLIEST <= when < tool.EARLIEST + tool.SPAN < 2**32
        assert when < 1_600_000_000  # 2020: before any checkout this runs on


def test_the_repo_itself_can_be_listed():
    """The tool runs from the root of a checkout of this repo, and finds its own source there."""
    sources = dict(_tool().tracked_sources(str(REPO_ROOT)))
    assert "tools/ci_plan.py" in sources
    assert all(len(blob) >= 40 for blob in sources.values())

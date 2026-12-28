"""install.sh: which release the installer picks, and the code stamp it writes."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

INSTALL = Path(__file__).resolve().parent.parent / "install.sh"


@pytest.fixture
def git_env(tmp_path, monkeypatch):
    """Isolate git from the user's config, so the scratch repos behave the same everywhere."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_SYSTEM", os.devnull)
    for key, value in {
        "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
        "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com",
    }.items():
        monkeypatch.setenv(key, value)


def make_repo(path: Path, tags: list[str]) -> Path:
    path.mkdir()
    run = lambda *a: subprocess.run(["git", *a], cwd=path, check=True, capture_output=True)  # noqa: E731
    run("init", "-q")
    run("commit", "-q", "--allow-empty", "-m", "c")
    for tag in tags:
        run("tag", tag)
    return path


def newest_release(repo: Path | str) -> str:
    out = subprocess.run(
        ["bash", "-c", 'PARAMIFY_INSTALL_SOURCE_ONLY=1 source "$1"; newest_release "$2"', "_", str(INSTALL), str(repo)],
        capture_output=True, text=True, check=True,
    )
    return out.stdout.strip()


@pytest.mark.parametrize(
    ("tags", "expected"),
    [
        (["v0.6.0-beta", "archive/x"], ""),
        (["v0.6.0-beta", "v0.7.0-beta"], "v0.7.0-beta"),
        (["v0.7.0-beta", "v0.7.0"], "v0.7.0"),
        (["v0.9.0-beta", "v0.10.0-beta"], "v0.10.0-beta"),
        (["v0.7.0-beta", "v0.6.9"], "v0.7.0-beta"),
        (["v0.7.0-alpha", "v0.6.9"], ""),
        (["v0.7.0-beta", "v0.8.0-rc", "vnext", "v1.0"], "v0.8.0-rc"),
    ],
)
def test_newest_release(git_env, tmp_path, tags, expected):
    assert newest_release(make_repo(tmp_path / "repo", tags)) == expected


def test_no_tags_or_unreachable_repo_prints_nothing(git_env, tmp_path):
    assert newest_release(make_repo(tmp_path / "repo", [])) == ""
    assert newest_release(tmp_path / "missing") == ""


@pytest.mark.parametrize("has_script", [True, False])
def test_an_install_stamps_the_code(git_env, tmp_path, has_script):
    clone = make_repo(tmp_path / "clone", [])
    run = lambda *a: subprocess.run(["git", *a], cwd=clone, check=True, capture_output=True, text=True).stdout.strip()  # noqa: E731
    (clone / "framework").mkdir()
    (clone / "framework" / "api.py").write_text("x")
    if has_script:
        shutil.copy(INSTALL.parent / "framework" / "code_stamp.py", clone / "framework")
    run("add", "-A")
    run("commit", "-qm", "code")
    run("remote", "add", "origin", "https://github.com/paramify/paramify-fetchers.git")
    run("update-ref", "refs/remotes/origin/main", "HEAD")
    # A venv that is already there, and a uv that installs nothing, so no network.
    for path, body in ((clone / ".venv/bin/python", f'exec "{sys.executable}" "$@"'), (tmp_path / "bin/uv", "exit 0")):
        path.parent.mkdir(parents=True)
        path.write_text(f"#!/bin/sh\n{body}\n")
        path.chmod(0o755)
    env = {**os.environ, "PARAMIFY_DIR": str(clone), "PARAMIFY_EXTRAS": "", "CI": "1",
           "PATH": f"{tmp_path / 'bin'}{os.pathsep}{os.environ['PATH']}"}
    out = subprocess.run(["bash", str(INSTALL)], env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL)
    assert out.returncode == 0, out.stderr
    stamp = clone / "framework" / "_code_stamp.json"
    assert stamp.exists() == has_script
    if has_script:
        assert json.loads(stamp.read_text())["code_commit"] == run("rev-parse", "HEAD")

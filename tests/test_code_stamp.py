"""The code stamp's values, from real temp git repos: framework/code_stamp.py.

compute() reads git. No fetch: a remote is its URL plus refs/remotes/<name>/* set by hand, which is all it reads.
stamp() is what a run calls: it reads what was stored and never git.
"""

from __future__ import annotations

import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from framework import code_stamp
from framework.code_stamp import (
    ENV_VAR,
    STAMP_FILE,
    UNKNOWN,
    CodeStamp,
    compute,
    fingerprint,
    note_token,
    stamp,
    write,
)
from framework.config_loader import _fetcher_dirs

REPO_ROOT = Path(__file__).resolve().parent.parent
PUBLIC = "https://github.com/paramify/paramify-fetchers.git"
PRIVATE = "git@github.com:someorg/fetchers-mirror.git"
# Isolated from the developer's git config (signing, hooks, default branch).
GIT_ENV = {
    **{k: v for k, v in os.environ.items() if not k.startswith("GIT_")},
    "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
    "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com",
}


@pytest.fixture(autouse=True)
def _no_stamp_variable(monkeypatch):
    monkeypatch.delenv(ENV_VAR, raising=False)


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], env=GIT_ENV, check=True,
                          capture_output=True, text=True).stdout.strip()


def commit(repo: Path, path: str, text: str = "x") -> str:
    f = repo / path
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(f.read_text() + text if f.exists() else text)
    git(repo, "add", path)
    git(repo, "commit", "-qm", f"change {path}")
    return git(repo, "rev-parse", "HEAD")


@pytest.fixture(scope="module")
def _template(tmp_path_factory) -> Path:
    r = tmp_path_factory.mktemp("template") / "repo"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    for path in ("fetchers/cat/f/fetcher.py", "framework/api.py", "comparators/c/fetcher.py", "manifest.yaml"):
        commit(r, path)
    git(r, "remote", "add", "origin", PUBLIC)
    publish(r, "origin", "main")
    git(r, "branch", "-q", "--set-upstream-to=origin/main")
    return r


@pytest.fixture
def repo(_template, tmp_path, monkeypatch) -> Path:
    """A clone on main whose origin is the public repo, level with origin/main."""
    r = tmp_path / "repo"
    shutil.copytree(_template, r, symlinks=True)
    # As if this clone's own `paramify` runs; test_code_stamp_contract.py runs the real one.
    monkeypatch.setattr(code_stamp, "_RUNNING", r.resolve())
    monkeypatch.setattr(code_stamp, "_loaded", None)
    return r


def publish(repo: Path, remote: str, branch: str, rev: str = "HEAD") -> None:
    git(repo, "update-ref", f"refs/remotes/{remote}/{branch}", rev)


def fields(repo: Path) -> dict:
    s = compute(repo)
    assert s.reason is None, s.reason
    return s.fields()


# --------------------------------------------------------------------------- #
# Making the stamp, from git
# --------------------------------------------------------------------------- #

def test_a_clean_clone_stamps_head(repo):
    assert fields(repo) == {"code_commit": git(repo, "rev-parse", "HEAD"), "code_local_commits": 0, "code_dirty": False}


def test_an_edited_tracked_file_is_dirty(repo):
    (repo / "framework" / "api.py").write_text("edited")
    assert fields(repo)["code_dirty"] is True


def test_a_staged_change_is_dirty(repo):
    (repo / "fetchers" / "cat" / "f" / "fetcher.py").write_text("staged")
    git(repo, "add", "-A")
    assert fields(repo)["code_dirty"] is True


@pytest.mark.parametrize("path", ["fetchers/cat/new/fetcher.py", "fetchers/_shared/helper.py",
                                  "comparators/new/fetcher.py", "framework/new.py"])
def test_an_untracked_file_under_the_code_paths_is_dirty(repo, path):
    (repo / path).parent.mkdir(parents=True, exist_ok=True)
    (repo / path).write_text("new")
    assert fields(repo)["code_dirty"] is True


def test_an_edited_comparator_is_dirty(repo):
    (repo / "comparators" / "c" / "fetcher.py").write_text("edited")
    assert fields(repo)["code_dirty"] is True


@pytest.mark.parametrize("where", [".gitignore", ".git/info/exclude"])
def test_an_ignored_fetcher_is_dirty(repo, where):
    (repo / where).write_text("fetchers/acme/\n.gitignore\n")
    assert fields(repo)["code_dirty"] is False
    (repo / "fetchers" / "acme" / "own").mkdir(parents=True)
    (repo / "fetchers" / "acme" / "own" / "fetcher.py").write_text("ignored")
    assert git(repo, "status", "--porcelain") == "" and fields(repo)["code_dirty"] is True


@pytest.mark.parametrize("path", ["fetchers/cat/mine", "fetchers/cat/f/lib.sh"])
def test_a_committed_symlink_to_code_outside_git_is_dirty(repo, tmp_path, path):
    target = tmp_path / "elsewhere"
    if path.endswith("mine"):
        target.mkdir()
        (target / "fetcher.py").write_text("1")
    else:
        target.write_text("1")
    (repo / path).symlink_to(target)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "link")
    publish(repo, "origin", "main")
    assert git(repo, "status", "--porcelain") == "" and fields(repo)["code_dirty"] is True


def test_a_clone_that_was_only_used_stamps_clean(repo):
    for name in (".gitignore", ".dockerignore"):
        shutil.copy(REPO_ROOT / name, repo)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "ignore files")
    publish(repo, "origin", "main")
    for path in (".venv/bin/python", "evidence/run-1/x.json", ".env", ".paramify/state.json", "manifests/mine.yaml",
                 "x.egg-info/PKG-INFO", ".pytest_cache/x", "framework/__pycache__/api.cpython-312.pyc",
                 "fetchers/cat/f/__pycache__/x.pyc", "fetchers/cat/f/.env", "fetchers/cat/f/.DS_Store",
                 "framework/.mypy_cache/x.json", "framework/_code_stamp.json.tmp"):
        (repo / path).parent.mkdir(parents=True, exist_ok=True)
        (repo / path).write_text("x")
    write(repo)
    assert write(repo).fields()["code_dirty"] is False
    assert git(repo, "status", "--porcelain") == "" and stamp(repo).known


@pytest.mark.parametrize("path", ["secrets.json", ".fetcher.py.swo", ".vscode/settings.json"])
def test_an_untracked_file_that_does_not_count_is_not_dirty(repo, path):
    (repo / "fetchers/cat/f" / path).parent.mkdir(exist_ok=True)
    (repo / "fetchers/cat/f" / path).write_text("x")
    assert git(repo, "status", "--porcelain") != "" and fields(repo)["code_dirty"] is False


def test_a_release_merged_without_its_code_is_not_clean(repo):
    base = git(repo, "rev-parse", "HEAD")
    git(repo, "checkout", "-q", "-b", "release")
    release = commit(repo, "framework/api.py")
    publish(repo, "origin", "main")
    git(repo, "checkout", "-q", "-b", "mine", base)
    commit(repo, "manifest.yaml")
    git(repo, "merge", "-q", "-s", "ours", "-m", "ours", release)
    assert fields(repo) == {"code_commit": release, "code_local_commits": 1, "code_dirty": False}


def test_changes_outside_the_code_paths_are_not_dirty(repo):
    (repo / "manifest.yaml").write_text("edited")
    (repo / "docs").mkdir()
    (repo / "docs" / "notes.md").write_text("new")
    (repo / ".env").write_text("X=1")
    assert fields(repo)["code_dirty"] is False


def test_local_commits_count_only_the_code_paths(repo):
    base = git(repo, "rev-parse", "HEAD")
    commit(repo, "fetchers/cat/f/fetcher.py")
    commit(repo, "manifest.yaml")
    commit(repo, "comparators/c/fetcher.py")
    commit(repo, "framework/api.py")
    assert fields(repo) == {"code_commit": base, "code_local_commits": 3, "code_dirty": False}


def test_local_commits_outside_the_code_paths_count_zero_but_keep_the_public_base(repo):
    base = git(repo, "rev-parse", "HEAD")
    commit(repo, "manifest.yaml")
    assert fields(repo) == {"code_commit": base, "code_local_commits": 0, "code_dirty": False}


def test_a_detached_head_with_no_upstream_uses_the_public_main(repo):
    base = git(repo, "rev-parse", "HEAD")
    commit(repo, "fetchers/cat/f/fetcher.py")
    git(repo, "checkout", "-q", "--detach")
    assert fields(repo) == {"code_commit": base, "code_local_commits": 1, "code_dirty": False}


def test_a_branch_without_upstream_uses_the_public_main(repo):
    base = git(repo, "rev-parse", "HEAD")
    git(repo, "checkout", "-q", "-b", "local-work")
    commit(repo, "framework/api.py")
    assert fields(repo)["code_commit"] == base


def test_a_tracked_branch_on_the_public_repo_is_the_base(repo):
    git(repo, "checkout", "-q", "-b", "feature")
    pushed = commit(repo, "fetchers/cat/f/fetcher.py")
    publish(repo, "origin", "feature")
    git(repo, "branch", "-q", "--set-upstream-to=origin/feature")
    commit(repo, "fetchers/cat/f/fetcher.py")
    assert fields(repo) == {"code_commit": pushed, "code_local_commits": 1, "code_dirty": False}


def test_a_private_mirror_stamps_the_public_base_and_counts_its_own_commits(repo):
    public_base = git(repo, "rev-parse", "HEAD")
    git(repo, "remote", "rename", "origin", "upstream")
    git(repo, "remote", "add", "origin", PRIVATE)
    private = [commit(repo, "fetchers/cat/f/fetcher.py"), commit(repo, "fetchers/client/x/fetcher.py")]
    publish(repo, "origin", "main")
    git(repo, "branch", "-q", "--set-upstream-to=origin/main")

    s = compute(repo)
    assert s.fields() == {"code_commit": public_base, "code_local_commits": 2, "code_dirty": False}
    written = json.dumps(s.fields())
    assert not any(sha in written for sha in private), "a private commit reached the stamp"
    assert "someorg" not in written and "main" not in written


def test_a_mirror_ahead_of_the_last_fetch_counts_unfetched_public_commits_as_local(repo):
    """Local refs as of the last fetch: erring safe means a newer public commit still counts."""
    base = git(repo, "rev-parse", "HEAD")
    commit(repo, "framework/api.py")
    assert fields(repo) == {"code_commit": base, "code_local_commits": 1, "code_dirty": False}


@pytest.mark.parametrize("url", [PRIVATE, "https://github.com/paramify/paramify-fetchers-private.git",
                                 "https://gitlab.com/paramify/paramify-fetchers.git"])
def test_no_public_remote_is_unknown(repo, url):
    git(repo, "remote", "set-url", "origin", url)
    s = compute(repo)
    assert s.fields() == {"code_commit": UNKNOWN, "code_local_commits": UNKNOWN, "code_dirty": UNKNOWN}
    assert s.note == "code stamp unknown: no remote is github.com/paramify/paramify-fetchers"


@pytest.mark.parametrize("url", [PUBLIC, "https://github.com/paramify/paramify-fetchers",
                                 "git@github.com:paramify/paramify-fetchers.git",
                                 "ssh://git@github.com/Paramify/Paramify-Fetchers.git"])
def test_public_remote_url_forms(repo, url):
    git(repo, "remote", "set-url", "origin", url)
    assert fields(repo)["code_commit"] == git(repo, "rev-parse", "HEAD")


def test_a_public_remote_never_fetched_is_unknown(repo):
    git(repo, "update-ref", "-d", "refs/remotes/origin/main")
    git(repo, "branch", "-q", "--unset-upstream")
    assert compute(repo).note == "code stamp unknown: HEAD shares no fetched history with the public repo"


def test_history_unrelated_to_the_public_main_is_unknown(repo):
    """What a shallow clone cut above the public main looks like: no merge-base."""
    git(repo, "checkout", "-q", "--orphan", "other")
    commit(repo, "framework/api.py", "other")
    assert not compute(repo).known


def test_a_release_tag_at_head_is_recorded(repo):
    git(repo, "tag", "v0.9.0-beta")
    assert fields(repo)["code_tag"] == "v0.9.0-beta"


def test_a_mirror_tag_drops_its_prefix_and_other_tags_are_ignored(repo):
    git(repo, "tag", "paramify/v0.10.0-beta")
    git(repo, "tag", "client-build-7")
    assert fields(repo)["code_tag"] == "v0.10.0-beta"


def test_the_newest_of_two_release_tags_wins(repo):
    git(repo, "tag", "v0.9.0")
    git(repo, "tag", "v0.10.0-beta")
    assert fields(repo)["code_tag"] == "v0.10.0-beta"


@pytest.mark.parametrize("tag", ["v1.2.3", "v0.10.0-beta", "v0.10.0-beta.2", "v1.0.0-alpha", "v1.0.0-rc.1"])
def test_paramify_release_forms_are_tags(repo, tag):
    git(repo, "tag", tag)
    assert fields(repo)["code_tag"] == tag


@pytest.mark.parametrize("tag", ["v0.10.0-acmecorp", "v0.10.0-beta-ourbuild", "v0.10.0-rc.1.acme", "v1.2", "1.2.3"])
def test_a_tag_a_user_made_never_reaches_the_stamp(repo, tag):
    git(repo, "tag", tag)
    assert "code_tag" not in fields(repo)


def _mirror_at_the_public_base(repo: Path) -> None:
    git(repo, "remote", "rename", "origin", "upstream")
    git(repo, "remote", "add", "origin", PRIVATE)
    publish(repo, "origin", "main")
    git(repo, "branch", "-q", "--set-upstream-to=origin/main")


def test_a_private_copy_takes_only_paramify_prefixed_tags(repo):
    _mirror_at_the_public_base(repo)
    git(repo, "tag", "v0.11.0")
    assert fields(repo) == {"code_commit": git(repo, "rev-parse", "HEAD"), "code_local_commits": 0, "code_dirty": False}
    git(repo, "tag", "paramify/v0.10.0-beta")
    assert fields(repo)["code_tag"] == "v0.10.0-beta"


def test_no_tag_once_there_are_local_commits(repo):
    git(repo, "tag", "v0.9.0-beta")
    commit(repo, "manifest.yaml")
    git(repo, "tag", "v9.9.9")
    assert "code_tag" not in fields(repo)


def test_a_worktree_whose_git_is_a_file(repo, tmp_path):
    wt = tmp_path / "wt"
    git(repo, "worktree", "add", "-q", "--detach", str(wt))
    assert (wt / ".git").is_file()
    assert fields(wt)["code_commit"] == git(repo, "rev-parse", "HEAD")


def test_a_git_dir_in_the_environment_is_ignored(repo, tmp_path, monkeypatch):
    other = tmp_path / "other"
    other.mkdir()
    git(other, "init", "-q")
    monkeypatch.setenv("GIT_DIR", str(other / ".git"))
    assert fields(repo)["code_commit"] == git(repo, "rev-parse", "HEAD")


def test_git_never_writes_the_index(repo):
    index = repo / ".git" / "index"
    before = index.stat().st_mtime_ns
    (repo / "framework" / "api.py").touch()
    compute(repo)
    assert index.stat().st_mtime_ns == before


def test_git_never_prompts_or_fetches(repo, monkeypatch):
    seen = []
    real = subprocess.run

    def spy(*args, **kwargs):
        seen.append(kwargs)
        return real(*args, **kwargs)
    monkeypatch.setattr(code_stamp.subprocess, "run", spy)
    assert compute(repo).known
    assert seen and all(k["stdin"] is subprocess.DEVNULL and k["env"]["GIT_TERMINAL_PROMPT"] == "0"
                        and k["env"]["GIT_NO_LAZY_FETCH"] == "1" for k in seen)


def test_a_copy_git_cannot_read_is_unknown_without_a_path(tmp_path, repo, monkeypatch):
    assert compute(tmp_path).reason == "no .git"
    (tmp_path / ".git").write_text("gitdir: /nowhere\n")
    assert compute(tmp_path).reason == "git status failed"
    monkeypatch.setenv("PATH", "")
    assert compute(repo).reason == "git could not be read (FileNotFoundError)"


# --------------------------------------------------------------------------- #
# What a run reads
# --------------------------------------------------------------------------- #

UNKNOWN_FIELDS = {"code_commit": UNKNOWN, "code_local_commits": UNKNOWN, "code_dirty": UNKNOWN}
CHANGED_FIELDS = {**UNKNOWN_FIELDS, "code_dirty": True}


@pytest.fixture
def stamped(repo, monkeypatch) -> Path:
    """A stamped clone, on a machine where git can't be run."""
    commit(repo, ".gitignore", STAMP_FILE + "\n")
    publish(repo, "origin", "main")
    assert write(repo).known

    def no_git(*args, **kwargs):
        raise AssertionError("a run called a program")
    monkeypatch.setattr(code_stamp.subprocess, "run", no_git)
    return repo


def test_a_run_reads_the_stored_stamp_without_git(stamped, monkeypatch):
    head = (stamped / ".git/refs/heads/main").read_text().strip()
    monkeypatch.setenv("PATH", "")
    s = stamp(stamped)
    assert s.fields() == {"code_commit": head, "code_local_commits": 0, "code_dirty": False} and s.note is None
    assert "fingerprint" not in s.record()


def test_writing_the_stamp_leaves_the_clone_clean_and_the_stamp_valid(repo):
    commit(repo, ".gitignore", STAMP_FILE + "\n")
    publish(repo, "origin", "main")
    write(repo)
    write(repo)
    assert git(repo, "status", "--porcelain") == ""
    assert stamp(repo).fields()["code_dirty"] is False


def _hidden_fetcher(r):
    (r / "fetchers/.mine/own").mkdir(parents=True)
    (r / "fetchers/.mine/own/fetcher.py").write_text("new")


def _dotfile(r): (r / "fetchers/cat/f/.helper.sh").write_text("new")
def _loose_pyc(r): (r / "fetchers/cat/f/json.pyc").write_text("new")
def _edit(r): (r / "fetchers/cat/f/fetcher.py").write_text("edited")
def _add(r): (r / "comparators/c/helper.py").write_text("new")
def _delete(r): (r / "framework/api.py").unlink()
def _rename(r): (r / "framework/api.py").rename(r / "framework/api2.py")


@pytest.mark.parametrize("change", [_edit, _add, _delete, _rename, _hidden_fetcher, _dotfile, _loose_pyc])
def test_changed_code_is_said_to_have_changed_and_never_names_the_old_commit(stamped, change):
    before = stamp(stamped).commit
    change(stamped)
    s = stamp(stamped)
    assert s.fields() == CHANGED_FIELDS
    assert "the code has changed since it was stamped" in s.note
    assert before not in json.dumps(s.record())


def test_a_pull_or_a_local_commit_after_the_stamp_is_a_change(repo):
    write(repo)
    commit(repo, "fetchers/cat/f/fetcher.py")
    assert stamp(repo).fields() == CHANGED_FIELDS
    write(repo)
    assert stamp(repo).fields()["code_local_commits"] == 1


@pytest.mark.parametrize("path", [
    "framework/__pycache__/api.cpython-312.pyc.140", "fetchers/cat/f/__pycache__/x.pyc", "framework/_code_stamp.json.tmp",
    "evidence/run-1/good.json", "manifest.yaml", "docs/notes.md", "fetchers/cat/f/.env", "framework/.DS_Store",
    "fetchers/cat/f/.env.local",
    "fetchers/cat/f/secrets.json", "framework/.mypy_cache/x.json", "fetchers/cat/f/.terraform/providers/x",
    "fetchers/cat/f/.fetcher.py.swp", "fetchers/cat/f/.fetcher.py.swo", "framework/.api.py.swx",
    "fetchers/cat/f/.vscode/settings.json", "fetchers/.idea/workspace.xml"])
def test_what_is_not_code_does_not_count(stamped, path):
    (stamped / path).parent.mkdir(parents=True, exist_ok=True)
    (stamped / path).write_text("written by a run or a tool")
    assert stamp(stamped).known


def test_the_fingerprint_is_the_same_in_another_folder_order_and_line_ending(tmp_path):
    files = {"fetchers/a/f.py": b"1\n2\n", "fetchers/a-b/f.py": b"3\n", "framework/x.py": b"4\n"}
    for folder, names, end in (("one", list(files), b"\n"), ("two", list(files)[::-1], b"\r\n")):
        for name in names:
            f = tmp_path / folder / name
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(files[name].replace(b"\n", end))
    # The value itself, so an OS that orders or names files another way fails here.
    assert fingerprint(tmp_path / "one") == fingerprint(tmp_path / "two") == (
        "589dbdb5bbd31ccf4eadbfd45e2fb95bea5e64b375294a6489865b7e8468c34d")


def test_a_linked_fetcher_folder_counts_and_a_loop_ends(stamped, tmp_path):
    mine = tmp_path / "mine"
    mine.mkdir()
    (mine / "fetcher.py").write_text("1")
    (mine / "loop").symlink_to(mine, target_is_directory=True)
    (stamped / "fetchers/cat/mine").symlink_to(mine, target_is_directory=True)
    before = fingerprint(stamped)
    (mine / "fetcher.py").write_text("2")
    assert fingerprint(stamped) != before


def test_a_linked_file_and_a_second_link_to_one_folder_count(stamped, tmp_path):
    (tmp_path / "lib.sh").write_text("1")
    (tmp_path / "mine").mkdir()
    (tmp_path / "mine/fetcher.py").write_text("1")
    seen = [fingerprint(stamped)]
    for step in (lambda: (stamped / "fetchers/cat/f/lib.sh").symlink_to(tmp_path / "lib.sh"),
                 lambda: (tmp_path / "lib.sh").write_text("2"),
                 lambda: (stamped / "fetchers/cat/a").symlink_to(tmp_path / "mine"),
                 lambda: (stamped / "fetchers/cat/b").symlink_to(tmp_path / "mine")):
        step()
        seen.append(fingerprint(stamped))
    assert len(set(seen)) == 5


def test_discovery_runs_nothing_the_fingerprint_skips(tmp_path):
    names = [".mine", "own", "_shared", *code_stamp._LITTER, ".env", ".env.d"]
    for name in names:
        for path in (f"fetchers/{name}/x/fetcher.yaml", f"fetchers/cat/{name}/fetcher.yaml"):
            (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / path).write_text("x")
    run = {(d / "fetcher.yaml").relative_to(tmp_path).as_posix() for d in _fetcher_dirs(tmp_path / "fetchers")}
    assert run == {f"fetchers/{a}/{b}/fetcher.yaml" for a, b in
                   ((".mine", "x"), ("own", "x"), ("cat", ".mine"), ("cat", "own"))}
    assert run <= {name for name, _ in code_stamp._code_files(tmp_path)}


def test_dockerignore_drops_only_files_that_do_not_count():
    lines = (REPO_ROOT / ".dockerignore").read_text().splitlines()
    patterns = [p.strip() for p in lines if p.strip() and not p.startswith("#")]
    anywhere = {p[3:] for p in patterns if p.startswith("**/")}
    assert anywhere == {"__pycache__", ".env*", "secrets.json"}
    assert all(code_stamp.is_litter(name.replace("*", ".local")) for name in anywhere)
    # Any other pattern matches at the root only.
    assert not [p for p in patterns if not p.startswith("**/") and ("**" in p or "!" in p
                or any(fnmatch.fnmatch(top, p.strip("/").split("/")[0]) for top in code_stamp.CODE_PATHS))]


def test_another_clones_paramify_reads_as_changed(stamped, tmp_path, monkeypatch):
    other = tmp_path / "other"
    shutil.copytree(stamped, other)
    monkeypatch.setattr(code_stamp, "_RUNNING", other.resolve())
    assert stamp(stamped).known, "the same code from another folder"
    (other / "framework/api.py").write_text("edited")
    s = stamp(stamped)
    assert s.fields() == CHANGED_FIELDS and "is not this clone's code" in s.note and str(tmp_path) not in s.note


def test_a_tui_open_since_before_an_update_reads_as_changed(repo):
    code_stamp.remember_loaded()
    write(repo)
    assert stamp(repo).known
    commit(repo, "framework/api.py")
    write(repo)
    assert stamp(repo).fields() == CHANGED_FIELDS
    code_stamp.remember_loaded()
    assert stamp(repo).known


def test_no_stamp_is_unknown(tmp_path):
    s = stamp(tmp_path)
    assert s.fields() == UNKNOWN_FIELDS and s.record()["reason"].startswith(f"no {ENV_VAR} and no {STAMP_FILE}")


def test_a_stamp_git_could_not_make_is_unknown(repo):
    git(repo, "remote", "remove", "origin")
    write(repo)
    s = stamp(repo)
    assert s.fields() == UNKNOWN_FIELDS and s.reason.startswith(f"{STAMP_FILE} says unknown")


@pytest.mark.parametrize("failure", [OSError, MemoryError])
def test_any_failure_is_unknown(stamped, monkeypatch, failure):
    def broken(*args):
        raise failure("/some/path")
    monkeypatch.setattr(code_stamp, "fingerprint", broken)
    s = stamp(stamped)
    assert s.fields() == UNKNOWN_FIELDS and s.reason == f"the stamp could not be read ({failure.__name__})"


GOOD = {"code_commit": "b" * 40, "code_local_commits": 0, "code_dirty": False, "fingerprint": "c" * 64}


@pytest.mark.parametrize("where", [ENV_VAR, STAMP_FILE])
@pytest.mark.parametrize("raw, why", [
    ("/home/someone/stamp.json", "not JSON at character 0"),
    (r'{"code_commit": "\q"}', "not JSON at character 17"),
    ("[]", "not a JSON object"),
    (json.dumps({**GOOD, "code_commit": "someorg"}), "code_commit is not a 40-hex commit"),
    # A trailing newline passes a `$` anchor; the stamp must refuse it.
    (json.dumps({**GOOD, "code_commit": "a" * 40 + "\n"}), "code_commit is not a 40-hex commit"),
    (json.dumps({**GOOD, "code_local_commits": -1}), "code_local_commits is not a count"),
    (json.dumps({**GOOD, "code_local_commits": True}), "code_local_commits is not a count"),
    (json.dumps({**GOOD, "code_dirty": "no"}), "code_dirty is not a boolean"),
    (json.dumps({**GOOD, "code_tag": "v0.10.0-acmecorp"}), "code_tag is not a release tag"),
    (json.dumps({**GOOD, "code_tag": "v1.2.3\n"}), "code_tag is not a release tag"),
    (json.dumps({**GOOD, "fingerprint": None}), "fingerprint is not a sha256"),
])
def test_a_damaged_stamp_is_unknown_and_never_quoted(stamped, monkeypatch, where, raw, why):
    if where == ENV_VAR:
        monkeypatch.setenv(ENV_VAR, raw)
    else:
        (stamped / STAMP_FILE).write_text(raw)
    assert stamp(stamped).record() == {**UNKNOWN_FIELDS, "reason": f"{where} is not a code stamp ({why})"}


def test_a_stamp_file_that_is_not_text_is_unknown(stamped):
    (stamped / STAMP_FILE).write_bytes(b"\xff\xfe")
    assert stamp(stamped).fields() == UNKNOWN_FIELDS


def test_a_deeply_nested_stamp_is_unknown(tmp_path, monkeypatch):
    # Older Pythons raise RecursionError decoding this; newer ones decode it. Either way it's unknown.
    monkeypatch.setenv(ENV_VAR, "[" * 100_000 + "]" * 100_000)
    assert not stamp(tmp_path).known


# --------------------------------------------------------------------------- #
# PARAMIFY_CODE_STAMP: a container image
# --------------------------------------------------------------------------- #

def test_the_variable_wins_over_the_file(stamped, monkeypatch):
    image = CodeStamp("b" * 40, 2, True, "v0.9.0", fingerprint=fingerprint(stamped))
    monkeypatch.setenv(ENV_VAR, image.stored())
    assert stamp(stamped).fields() == {"code_commit": "b" * 40, "code_local_commits": 2, "code_dirty": True,
                                       "code_tag": "v0.9.0"}


def test_a_variable_left_over_from_other_code_reads_as_changed(stamped, monkeypatch):
    monkeypatch.setenv(ENV_VAR, json.dumps(GOOD))
    assert stamp(stamped).fields() == CHANGED_FIELDS


def test_an_image_built_without_a_stamp_is_unknown(tmp_path, monkeypatch):
    monkeypatch.setenv(ENV_VAR, json.dumps(UNKNOWN_FIELDS))
    assert stamp(tmp_path).note == f"code stamp unknown: the image was built with an unknown {ENV_VAR}"


@pytest.mark.parametrize("dockerfile", ["Dockerfile", "Dockerfile.wolfi"])
def test_an_image_built_without_the_argument_reads_the_stamp_stored_in_the_clone(stamped, monkeypatch, dockerfile):
    text = (REPO_ROOT / "deploy" / dockerfile).read_text(encoding="utf-8")
    default, = re.findall(rf"^ARG {ENV_VAR}=(.*)$", text, re.MULTILINE)
    monkeypatch.setenv(ENV_VAR, default.strip("\"'"))
    assert stamp(stamped).known
    (stamped / STAMP_FILE).unlink()
    assert stamp(stamped).note.startswith("code stamp unknown: no ")


def test_the_script_prints_the_clones_stamp_for_an_image_that_then_reads_it(repo, tmp_path):
    shutil.copy(REPO_ROOT / "framework" / "code_stamp.py", repo / "framework")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "script")
    publish(repo, "origin", "main")

    def script(root, *args, **env):
        return subprocess.run([sys.executable, "-I", "-B", str(root / "framework/code_stamp.py"), *args],
                              env={**GIT_ENV, **env}, capture_output=True, text=True, check=True)
    printed = script(repo).stdout.strip()
    assert not (repo / STAMP_FILE).exists() and json.loads(printed)["code_commit"] == git(repo, "rev-parse", "HEAD")
    image = tmp_path / "image"
    shutil.copytree(repo, image, ignore=shutil.ignore_patterns(".git"))
    baked = script(image, **{ENV_VAR: printed})
    assert baked.stderr == "" and json.loads(baked.stdout) == json.loads(printed)
    assert "code stamp unknown: no PARAMIFY_CODE_STAMP" in script(image).stderr
    script(repo, "--write")
    assert (repo / STAMP_FILE).read_text().strip() == printed


@pytest.mark.parametrize("meta, token", [
    ({"code_commit": "a" * 40, "code_local_commits": 0, "code_dirty": False}, "code=" + "a" * 40),
    ({"code_commit": "a" * 40, "code_local_commits": 3, "code_dirty": False}, "code=" + "a" * 40 + "+3"),
    ({"code_commit": "a" * 40, "code_local_commits": 3, "code_dirty": True}, "code=" + "a" * 40 + "+3-dirty"),
    (UNKNOWN_FIELDS, "code=unknown"),
    (CHANGED_FIELDS, "code=unknown-dirty"),
    ({"fetcher_name": "from a run before the stamp"}, None),
])
def test_note_token(meta, token):
    assert note_token(meta) == token

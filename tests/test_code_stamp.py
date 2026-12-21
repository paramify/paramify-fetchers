"""The code stamp's values, from real temp git repos: framework/code_stamp.py.

No fetch: a remote is its URL plus refs/remotes/<name>/* set by hand, which is all the stamp reads.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from framework import code_stamp
from framework.code_stamp import ENV_VAR, UNKNOWN, CodeStamp, note_token, stamp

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
def repo(_template, tmp_path) -> Path:
    """A clone on main whose origin is the public repo, level with origin/main."""
    r = tmp_path / "repo"
    shutil.copytree(_template, r, symlinks=True)
    return r


def publish(repo: Path, remote: str, branch: str, rev: str = "HEAD") -> None:
    git(repo, "update-ref", f"refs/remotes/{remote}/{branch}", rev)


def fields(repo: Path) -> dict:
    s = stamp(repo)
    assert s.reason is None, s.reason
    return s.fields()


# --------------------------------------------------------------------------- #
# From git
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


def test_an_ignored_file_is_not_dirty(repo):
    commit(repo, ".gitignore", "fetchers/demo/*\n")
    publish(repo, "origin", "main")
    (repo / "fetchers" / "demo").mkdir()
    (repo / "fetchers" / "demo" / "local.py").write_text("ignored")
    assert fields(repo)["code_dirty"] is False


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

    s = stamp(repo)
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
    s = stamp(repo)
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
    assert stamp(repo).note == "code stamp unknown: HEAD shares no fetched history with the public repo"


def test_history_unrelated_to_the_public_main_is_unknown(repo):
    """What a shallow clone cut above the public main looks like: no merge-base."""
    git(repo, "checkout", "-q", "--orphan", "other")
    commit(repo, "framework/api.py", "other")
    assert not stamp(repo).known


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
    stamp(repo)
    assert index.stat().st_mtime_ns == before


# --------------------------------------------------------------------------- #
# Without git
# --------------------------------------------------------------------------- #

def test_no_git_and_no_stamp_variable_is_unknown(tmp_path, monkeypatch):
    monkeypatch.delenv(ENV_VAR, raising=False)
    s = stamp(tmp_path)
    assert s.fields() == {"code_commit": UNKNOWN, "code_local_commits": UNKNOWN, "code_dirty": UNKNOWN}
    assert s.note == f"code stamp unknown: no .git and no {ENV_VAR}"
    assert s.record()["reason"] == f"no .git and no {ENV_VAR}"


def test_no_git_binary_is_unknown(repo, monkeypatch):
    monkeypatch.setattr(code_stamp.shutil, "which", lambda name: None)
    assert stamp(repo).note == "code stamp unknown: git is not on PATH"


def _refusing_git(tmp_path, monkeypatch) -> None:
    real = shutil.which("git")
    wrapper = tmp_path / "bin" / "git"
    wrapper.parent.mkdir()
    # No system or global config: a CI runner's safe.directory there would let git through.
    wrapper.write_text('#!/bin/sh\nGIT_TEST_ASSUME_DIFFERENT_OWNER=1 GIT_CONFIG_NOSYSTEM=1 '
                       f'GIT_CONFIG_GLOBAL=/dev/null exec "{real}" "$@"\n')
    wrapper.chmod(0o755)
    monkeypatch.setattr(code_stamp.shutil, "which", lambda name: str(wrapper))


def test_git_refusing_the_repo_names_safe_directory_without_a_path(repo, tmp_path, monkeypatch):
    _refusing_git(tmp_path, monkeypatch)
    s = stamp(repo)
    assert s.note == "code stamp unknown: git refused the repo (safe.directory)"
    assert str(tmp_path) not in json.dumps(s.record())


def test_git_never_prompts_or_fetches(repo, monkeypatch):
    seen = []
    real = subprocess.run

    def spy(*args, **kwargs):
        seen.append(kwargs)
        return real(*args, **kwargs)
    monkeypatch.setattr(code_stamp.subprocess, "run", spy)
    assert stamp(repo).known
    assert seen and all(k["stdin"] is subprocess.DEVNULL and k["env"]["GIT_TERMINAL_PROMPT"] == "0"
                        and k["env"]["GIT_NO_LAZY_FETCH"] == "1" for k in seen)


def test_a_broken_git_dir_is_unknown_not_an_error(tmp_path):
    (tmp_path / ".git").write_text("gitdir: /nowhere\n")
    assert stamp(tmp_path).note == "code stamp unknown: git status failed"


def test_a_slow_git_is_unknown(repo, monkeypatch):
    def slow(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], 5)
    monkeypatch.setattr(code_stamp.subprocess, "run", slow)
    assert stamp(repo).note == "code stamp unknown: git took over 5s"


def test_any_other_failure_is_unknown(repo, monkeypatch):
    monkeypatch.setattr(code_stamp, "_from_git", lambda *args: 1 / 0)
    assert stamp(repo).note == "code stamp unknown: the stamp could not be read (ZeroDivisionError)"


@pytest.mark.parametrize("dirty", [True, False])
def test_the_image_stamp_is_read_without_a_git_dir(tmp_path, monkeypatch, dirty):
    baked = {"code_commit": "b" * 40, "code_local_commits": 2, "code_dirty": dirty, "code_tag": "v0.9.0"}
    monkeypatch.setenv(ENV_VAR, json.dumps(baked))
    assert stamp(tmp_path).fields() == baked


def test_the_stamp_variable_never_overrides_git(repo, monkeypatch):
    monkeypatch.setenv(ENV_VAR, json.dumps({"code_commit": "b" * 40, "code_local_commits": 0, "code_dirty": False}))
    assert fields(repo)["code_commit"] == git(repo, "rev-parse", "HEAD")


@pytest.mark.parametrize("raw, why", [
    ("not json", "not JSON at character 0"),
    ("[]", "not a JSON object"),
    ('{"code_commit": "abc"}', "code_commit is not a 40-hex commit"),
    ('{"code_commit": "' + "a" * 40 + '", "code_local_commits": -1, "code_dirty": false}', "not a count"),
    ('{"code_commit": "' + "a" * 40 + '", "code_local_commits": true, "code_dirty": false}', "not a count"),
    ('{"code_commit": "' + "a" * 40 + '", "code_local_commits": 0, "code_dirty": "no"}', "not a boolean"),
    ('{"code_commit": "' + "a" * 40 + '", "code_local_commits": 0, "code_dirty": false, "code_tag": "x"}',
     "not a release tag"),
    ('{"code_commit": "' + "a" * 40 + '", "code_local_commits": 0, "code_dirty": false, '
     '"code_tag": "v0.10.0-acmecorp"}', "not a release tag"),
    # A trailing newline passes a `$` anchor; the stamp must refuse it.
    (json.dumps({"code_commit": "a" * 40 + "\n", "code_local_commits": 0, "code_dirty": False}),
     "code_commit is not a 40-hex commit"),
    (json.dumps({"code_commit": "a" * 40, "code_local_commits": 0, "code_dirty": False, "code_tag": "v1.2.3\n"}),
     "not a release tag"),
])
def test_a_malformed_stamp_variable_is_unknown(tmp_path, monkeypatch, raw, why):
    monkeypatch.setenv(ENV_VAR, raw)
    s = stamp(tmp_path)
    assert not s.known and s.reason.startswith(f"{ENV_VAR} is not a code stamp") and why in s.reason


@pytest.mark.parametrize("raw", ["[" * 100_000 + "]" * 100_000, '{"a":' * 100_000 + "1" + "}" * 100_000])
def test_a_deeply_nested_stamp_variable_is_unknown(tmp_path, monkeypatch, raw):
    # Older Pythons raise RecursionError decoding this; newer ones decode it. Either way it's unknown.
    monkeypatch.setenv(ENV_VAR, raw)
    assert not stamp(tmp_path).known


def test_a_recursion_error_reading_the_stamp_variable_is_unknown(tmp_path, monkeypatch):
    def too_deep(*args, **kwargs):
        raise RecursionError("maximum recursion depth exceeded")
    monkeypatch.setenv(ENV_VAR, "[]")
    monkeypatch.setattr(code_stamp.json, "loads", too_deep)
    assert stamp(tmp_path).note == f"code stamp unknown: {ENV_VAR} is not a code stamp (nested too deeply)"


def test_an_image_built_without_a_known_stamp_is_unknown(tmp_path, monkeypatch):
    monkeypatch.setenv(ENV_VAR, json.dumps(CodeStamp().fields()))
    assert stamp(tmp_path).note == f"code stamp unknown: the image was built with an unknown {ENV_VAR}"


# --------------------------------------------------------------------------- #
# A .git, but git can't tell: the variable
# --------------------------------------------------------------------------- #

VARIABLE = {"code_commit": "b" * 40, "code_local_commits": 0, "code_dirty": False, "code_tag": "v0.9.0"}
NO_REMOTE = "no remote is github.com/paramify/paramify-fetchers"


@pytest.fixture
def private(repo) -> Path:
    """A checkout of a private copy: a .git, and no remote on the public repo."""
    git(repo, "remote", "set-url", "origin", PRIVATE)
    return repo


def _set(monkeypatch, **changes) -> None:
    monkeypatch.setenv(ENV_VAR, json.dumps({**VARIABLE, **changes}))


def test_a_private_copy_with_no_public_remote_takes_the_variable(private, monkeypatch):
    _set(monkeypatch)
    s = stamp(private)
    assert s.fields() == VARIABLE and s.note is None
    assert s.record() == {**VARIABLE, "source": ENV_VAR}


def test_a_stamp_from_git_names_no_source(repo, monkeypatch):
    _set(monkeypatch)
    s = stamp(repo)
    assert s.fields()["code_commit"] == git(repo, "rev-parse", "HEAD") and "source" not in s.record()


@pytest.mark.parametrize("value", [None, ""])
def test_a_private_copy_without_the_variable_keeps_gits_reason(private, monkeypatch, value):
    if value is not None:
        monkeypatch.setenv(ENV_VAR, value)
    assert stamp(private).record() == {**CodeStamp().fields(), "reason": NO_REMOTE}


@pytest.mark.parametrize("raw, why", [
    ("/home/someone/stamp.json", f"{ENV_VAR} is not a code stamp (not JSON at character 0)"),
    (r'{"code_commit": "\q"}', f"{ENV_VAR} is not a code stamp (not JSON at character 17)"),
    ('{"code_commit": "someorg"}', f"{ENV_VAR} is not a code stamp (code_commit is not a 40-hex commit)"),
    (json.dumps(CodeStamp().fields()), f"{ENV_VAR} says unknown"),
])
def test_an_unusable_variable_gives_both_reasons_and_never_its_value(private, monkeypatch, raw, why):
    monkeypatch.setenv(ENV_VAR, raw)
    s = stamp(private)
    assert s.record() == {**CodeStamp().fields(), "reason": f"{NO_REMOTE}; {why}"}


@pytest.mark.parametrize("said", [True, False])
def test_changes_git_sees_make_the_variables_stamp_dirty(private, monkeypatch, said):
    _set(monkeypatch, code_dirty=said)
    assert stamp(private).fields()["code_dirty"] is said
    (private / "fetchers" / "new.py").write_text("new")
    assert stamp(private).fields() == {**VARIABLE, "code_dirty": True}


def test_a_dirty_tree_stays_dirty_when_a_later_git_call_times_out(private, monkeypatch):
    _set(monkeypatch)
    (private / "framework" / "api.py").write_text("edited")
    real = subprocess.run

    def slow_after_status(args, **kwargs):
        if "status" not in args:
            raise subprocess.TimeoutExpired(args, 5)
        return real(args, **kwargs)
    monkeypatch.setattr(code_stamp.subprocess, "run", slow_after_status)
    assert stamp(private).fields() == {**VARIABLE, "code_dirty": True}


@pytest.mark.parametrize("said", [True, False])
@pytest.mark.parametrize("why", ["refused", "no git", "timeout"])
def test_a_checkout_git_never_checked_is_not_called_clean(repo, tmp_path, monkeypatch, why, said):
    def slow(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], 5)
    if why == "refused":
        _refusing_git(tmp_path, monkeypatch)
    elif why == "no git":
        monkeypatch.setattr(code_stamp.shutil, "which", lambda name: None)
    else:
        monkeypatch.setattr(code_stamp.subprocess, "run", slow)
    _set(monkeypatch, code_dirty=said)
    (repo / "framework" / "api.py").write_text("edited")
    assert stamp(repo).fields() == {**VARIABLE, "code_dirty": True if said else UNKNOWN}


def test_an_unknown_dirty_flag_survives_an_image_build_and_a_clean_checkout(private, tmp_path, monkeypatch):
    _set(monkeypatch, code_dirty=UNKNOWN)
    (tmp_path / "image").mkdir()
    assert stamp(tmp_path / "image").fields() == {**VARIABLE, "code_dirty": UNKNOWN}
    assert stamp(private).fields() == {**VARIABLE, "code_dirty": UNKNOWN}
    (private / "framework" / "api.py").write_text("edited")
    assert stamp(private).fields() == {**VARIABLE, "code_dirty": True}


def test_no_shared_history_takes_the_variable(repo, monkeypatch):
    git(repo, "checkout", "-q", "--orphan", "other")
    commit(repo, "framework/api.py", "other")
    _set(monkeypatch)
    assert stamp(repo).fields() == VARIABLE


@pytest.fixture
def shallow(repo, tmp_path) -> Path:
    """A --depth 1 clone of the public repo at a release tag."""
    git(repo, "tag", "v0.10.0-beta")
    s = tmp_path / "shallow"
    git(tmp_path, "clone", "-q", "--depth", "1", "--branch", "v0.10.0-beta", repo.as_uri(), str(s))
    git(s, "remote", "set-url", "origin", PUBLIC)
    return s


def test_a_shallow_public_clone_at_a_release_beats_a_stale_variable(shallow, monkeypatch):
    _set(monkeypatch)
    (shallow / "framework" / "api.py").write_text("edited")
    s = stamp(shallow)
    assert s.fields() == {"code_commit": git(shallow, "rev-parse", "HEAD"), "code_local_commits": 0,
                          "code_dirty": True, "code_tag": "v0.10.0-beta"}
    assert s.source is None


def test_a_local_commit_on_a_shallow_clone_is_never_stamped_even_with_a_release_tag(shallow, monkeypatch):
    commit(shallow, "framework/api.py")
    git(shallow, "tag", "v9.9.9")
    assert not stamp(shallow).known
    _set(monkeypatch)
    assert stamp(shallow).fields() == VARIABLE


def test_a_shallow_public_clone_off_a_release_takes_the_variable(shallow, monkeypatch):
    git(shallow, "tag", "-d", "v0.10.0-beta")
    assert not stamp(shallow).known
    _set(monkeypatch)
    assert stamp(shallow).fields() == VARIABLE


def test_a_shallow_clone_with_a_private_remote_too_takes_the_variable(shallow, monkeypatch):
    # The cut-off commit may have come from the private remote.
    git(shallow, "remote", "add", "mine", PRIVATE)
    assert not stamp(shallow).known
    _set(monkeypatch)
    assert stamp(shallow).fields() == VARIABLE


def test_a_failure_reading_the_variable_keeps_gits_reason(private, monkeypatch):
    def broken(raw):
        raise MemoryError
    monkeypatch.setattr(code_stamp, "parse", broken)
    _set(monkeypatch)
    assert stamp(private).reason == NO_REMOTE


# --------------------------------------------------------------------------- #
# The note token and the build command
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("meta, token", [
    ({"code_commit": "a" * 40, "code_local_commits": 0, "code_dirty": False}, "code=" + "a" * 40),
    ({"code_commit": "a" * 40, "code_local_commits": 3, "code_dirty": False}, "code=" + "a" * 40 + "+3"),
    ({"code_commit": "a" * 40, "code_local_commits": 3, "code_dirty": True}, "code=" + "a" * 40 + "+3-dirty"),
    ({"code_commit": "a" * 40, "code_local_commits": 0, "code_dirty": True}, "code=" + "a" * 40 + "-dirty"),
    ({"code_commit": UNKNOWN, "code_local_commits": UNKNOWN, "code_dirty": UNKNOWN}, "code=unknown"),
    ({"fetcher_name": "from a run before the stamp"}, None),
])
def test_note_token(meta, token):
    assert note_token(meta) == token


def test_the_build_command_prints_the_stamp_as_json():
    out = subprocess.run([sys.executable, "-I", str(REPO_ROOT / "framework" / "code_stamp.py")],
                         capture_output=True, text=True, check=True)
    printed = json.loads(out.stdout)
    assert set(printed) >= {"code_commit", "code_local_commits", "code_dirty"}
    assert ("warning: code stamp unknown" in out.stderr) == (printed["code_commit"] == UNKNOWN)

"""One rule for which files in a run directory are evidence."""

from __future__ import annotations

import json
import os

import pytest

from framework import api
from framework.run_files import is_evidence_file, write_text_atomic


def test_reserved_and_underscore_files_are_not_evidence(tmp_path):
    for name in ["_run_metadata.json", "upload_log.json", "_upload_state.json",
                 "_anything.json", "a.txt"]:
        (tmp_path / name).write_text("{}")
    (tmp_path / "aws_iam.json").write_text("{}")
    assert [p.name for p in sorted(tmp_path.iterdir()) if is_evidence_file(p)] == ["aws_iam.json"]


def test_uploader_and_api_readers_skip_state_file(tmp_path):
    envelope = {"metadata": {"evidence_set": {"reference_id": "EVD-X"}}, "data": {}}
    (tmp_path / "x.json").write_text(json.dumps(envelope))
    (tmp_path / "_upload_state.json").write_text(json.dumps(envelope))
    assert api.upload_preflight(tmp_path, tmp_path, None, dry_run=True)["file_count"] == 1
    assert api.reference_ids_from_run(tmp_path) == {"EVD-X"}
    (tmp_path / "_upload_state.json").write_text(
        json.dumps({"metadata": {"evidence_set": {"reference_id": "EVD-STATE"}}})
    )
    assert api.reference_ids_from_run(tmp_path) == {"EVD-X"}


def test_an_atomic_write_replaces_a_link_and_leaves_its_target(tmp_path):
    target = tmp_path / "elsewhere.txt"
    target.write_text("keep")
    log = tmp_path / "run" / "upload_log.json"
    log.parent.mkdir()
    for points_at in (target, tmp_path / "missing.txt"):
        log.unlink(missing_ok=True)
        log.symlink_to(points_at)
        write_text_atomic(log, "new")
        assert not log.is_symlink() and log.read_text() == "new"
    assert target.read_text() == "keep"
    assert not (tmp_path / "missing.txt").exists()
    assert [p.name for p in log.parent.iterdir()] == ["upload_log.json"]


def test_an_atomic_write_keeps_the_mode_a_plain_write_would_give(tmp_path):
    old = os.umask(0o022)
    try:
        path = tmp_path / "log.json"
        write_text_atomic(path, "1")
        assert path.stat().st_mode & 0o777 == 0o644
        path.chmod(0o600)
        write_text_atomic(path, "2")
        assert path.stat().st_mode & 0o777 == 0o600
        path.chmod(0o664)
        write_text_atomic(path, "3")
        assert path.stat().st_mode & 0o777 == 0o664
    finally:
        os.umask(old)


def test_a_failed_atomic_write_keeps_the_old_file_and_no_temp_file(tmp_path, monkeypatch):
    path = tmp_path / "log.json"
    path.write_text("old")

    def boom(*_a):
        raise OSError("disk full")

    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError, match="disk full"):
        write_text_atomic(path, "new")
    assert path.read_text() == "old"
    assert [p.name for p in tmp_path.iterdir()] == ["log.json"]

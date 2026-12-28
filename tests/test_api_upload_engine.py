"""api.upload_run / api.plan_upload on the sync engine, against the in-process fake API.

The facade keeps the legacy summary keys and events (`upload_start`,
`upload_file`, `upload_complete`) and adds `plan` and `entries`.
"""
from __future__ import annotations

import functools
import importlib.util
import json
import sys
from datetime import date, timedelta
from pathlib import Path
from typing import Any, Dict, List

import pytest
import requests

from framework import api
from framework.paramify import client as client_mod
from framework.paramify import connection as connection_mod
from framework.paramify.client import ApiError, Client, ErrorKind
from framework.paramify_auth import BASE_URL_ENV, READ_TOKEN_ENV, UPLOAD_TOKEN_ENV
from framework.sync import render
from framework.sync import upload as upload_mod
from framework.sync.model import Outcome
from framework.sync.state import RunState
from tests.test_sync_desired import build, env, inv

_spec = importlib.util.spec_from_file_location("paramify_fake", Path(__file__).with_name("paramify_fake.py"))
assert _spec and _spec.loader
_mod = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("paramify_fake", _mod)
_spec.loader.exec_module(_mod)
FakeParamify = _mod.FakeParamify

URL = "https://api.example.test"
LEGACY = {"uploaded", "skipped_duplicate", "skipped_failed", "errors", "ok"}


@pytest.fixture
def no_env(monkeypatch):
    monkeypatch.setenv("PYTHON_DOTENV_DISABLED", "1")
    monkeypatch.delenv(UPLOAD_TOKEN_ENV, raising=False)
    monkeypatch.delenv(READ_TOKEN_ENV, raising=False)
    monkeypatch.delenv("PARAMIFY_CUSTOM_TAGS", raising=False)
    monkeypatch.setenv(BASE_URL_ENV, URL)


@pytest.fixture
def fake(no_env, monkeypatch):
    f = FakeParamify()
    f.set_today(date.today())
    monkeypatch.setenv(UPLOAD_TOKEN_ENV, "tok")
    monkeypatch.setattr(connection_mod, "Client", functools.partial(
        Client, session=f.session, sleep=lambda _s: None, retry_budget_s=3))
    return f


@pytest.fixture
def root(tmp_path) -> Path:
    r = tmp_path / "root"
    r.mkdir()
    return r


def two_files(tmp_path: Path, paramify=None) -> Path:
    run = tmp_path / "run-1"
    run.mkdir()
    return build(run, {"a.json": env(fetcher="x"), "b.json": env(fetcher="x")},
                 [inv("x", ["a.json", "b.json"])], paramify or {"x": {"use": "x"}})


def file_events(events: List[Dict[str, Any]]) -> List[tuple]:
    return [(e["file"], e["outcome"]) for e in events if e["event"] == "upload_file"]


def submits(fake) -> List[str]:
    return [c[1] for c in fake.calls if c[0] == "POST" and c[1].endswith("/submit")]


# ---- dry run ------------------------------------------------------------------

def test_dry_run_makes_no_http_calls(no_env, root, tmp_path, monkeypatch):
    def refuse(self, *a, **k):
        raise AssertionError("a dry run made an HTTP request")

    monkeypatch.setattr(requests.sessions.Session, "request", refuse)
    run = tmp_path / "run-1"
    run.mkdir()
    build(run, {"a.json": env(fetcher="x"), "b.json": env(fetcher="x"),
                "c.json": env(fetcher="y", ref="EVD-Y", inventory={"complete": False})},
          [inv("x", ["a.json", "b.json"]), inv("y", ["c.json"], fetcher="y")])
    events: List[Dict[str, Any]] = []
    out = api.upload_run(run, root, dry_run=True, on_event=events.append)
    assert LEGACY <= set(out) and "plan" in out
    assert (out["uploaded"], out["skipped_duplicate"], out["skipped_failed"], out["errors"]) == (0, 0, 1, 0)
    assert out["ok"] is True and out["dry_run"] is True
    assert [e["event"] for e in events if e["event"].startswith("upload_")] == [
        "upload_start", "upload_file", "upload_file", "upload_file", "upload_complete"]
    assert file_events(events) == [("a.json", "would_upload"), ("b.json", "would_upload"),
                                   ("c.json", "skipped_failed")]
    first = next(e for e in events if e["event"] == "upload_file")
    assert first["reference_id"] == "EVD-X" and first["tags"] == ["Automated by Paramify Fetchers"]
    assert events[0]["files"] == 3 and events[0]["dry_run"] is True
    assert out["plan"]["notes"] == [] and out["batches"] is None
    assert not (run / "upload_log.json").exists()


def test_dry_run_counts_a_refusal_as_an_error(no_env, root, tmp_path):
    run = tmp_path / "run-1"
    run.mkdir()
    # A pipeline entry sent direct is refused: a direct upload builds nothing.
    body = env(fetcher="x", pipeline={"type": "inventory", "id_scheme": "x-id"}, inventory={"complete": True})
    build(run, {"a.json": body}, [inv("x", ["a.json"])], {"x": {"use": "x", "delivery": "direct"}})
    out = api.upload_run(run, root, dry_run=True)
    assert out["ok"] is False and out["errors"] == 1
    assert out["entries"]["x"]["state"] == "refused"


def test_plan_upload_offline_needs_no_token(no_env, root, tmp_path):
    plan = api.plan_upload(two_files(tmp_path), root, online=False)
    [d] = [a for a in plan.actions if a.provider == "delivery"]
    assert d.verb == "deliver" and "routing unknown offline" in d.summary


def test_plan_upload_online_reads_only(fake, root, tmp_path):
    plan = api.plan_upload(two_files(tmp_path), root, online=True)
    assert [a.id for a in plan.actions] == ["evidence_sets/EVD-X", "evidence_sets/tags/EVD-X", "delivery/x"]
    assert all(c[0] == "GET" for c in fake.calls)


# ---- online -------------------------------------------------------------------

def test_upload_summary_keeps_legacy_keys(fake, root, tmp_path):
    run = two_files(tmp_path)
    events: List[Dict[str, Any]] = []
    out = api.upload_run(run, root, on_event=events.append)
    assert LEGACY <= set(out) and {"plan", "entries", "run_dir", "base_url", "files", "tags", "log_path"} <= set(out)
    assert (out["uploaded"], out["skipped_duplicate"], out["skipped_failed"], out["errors"]) == (2, 0, 0, 0)
    assert out["ok"] is True
    entry = out["entries"]["x"]
    assert entry["state"] == "delivered" and entry["batch_id"] == "bt-1" and entry["status"] == "APPROVED"
    assert file_events(events) == [("a.json", "uploaded"), ("b.json", "uploaded")]
    up = next(e for e in events if e["event"] == "upload_file")
    assert up["action_id"] == "delivery/x" and up["reference_id"] == "EVD-X"
    kinds = [e["event"] for e in events]
    assert kinds[0] == "upload_start" and kinds[-1] == "upload_complete"
    assert "action_start" in kinds and "delivery_file" in kinds
    assert out["tags"]["applied"] == 1 and fake.tags
    json.dumps(out, default=str)


def test_second_upload_of_same_run_is_noop(fake, root, tmp_path):
    run = two_files(tmp_path)
    api.upload_run(run, root)
    events: List[Dict[str, Any]] = []
    out = api.upload_run(run, root, on_event=events.append)
    assert (out["uploaded"], out["skipped_duplicate"], out["errors"]) == (0, 2, 0)
    assert out["ok"] is True and out["entries"]["x"]["state"] == "noop"
    assert file_events(events) == [("a.json", "skipped_duplicate"), ("b.json", "skipped_duplicate")]
    assert len(fake._batches) == 1 and len(submits(fake)) == 1


def test_a_file_the_submitted_batch_dropped_is_not_counted_as_a_duplicate(fake, root, tmp_path):
    run = two_files(tmp_path)
    fake.fail_upload("b.json", 400, "bad file")
    api.upload_run(run, root)
    events: List[Dict[str, Any]] = []
    out = api.upload_run(run, root, on_event=events.append)
    assert (out["uploaded"], out["skipped_duplicate"], out["dropped"], out["errors"]) == (0, 1, 1, 0)
    assert sorted((r["file"], r["outcome"]) for r in out["results"]) == [
        ("a.json", "skipped_duplicate"), ("b.json", "dropped")]
    assert sorted(file_events(events)) == [("a.json", "skipped_duplicate"), ("b.json", "dropped")]
    assert out["entries"]["x"]["state"] == "noop" and out["ok"] is True
    assert len(fake._batches) == 1 and len(submits(fake)) == 1


def test_a_rejected_batch_of_the_run_refuses_the_reupload(fake, root, tmp_path):
    run = two_files(tmp_path)
    api.upload_run(run, root)
    fake._batches[0]["status"] = "REJECTED"  # a reviewer rejected it in the app
    fake.calls.clear()
    out = api.upload_run(run, root)
    entry = out["entries"]["x"]
    assert entry["state"] == "refused" and out["ok"] is False and out["errors"] == 1
    assert entry["message"] == (
        "BCH-1 was rejected in Paramify, and later batches on its channel or evidence set wait behind it: "
        "resubmit and approve it in Paramify, or delete it there (its files stay on the evidence set, "
        "outside any batch); then collect again to send new evidence")
    assert all(c[0] == "GET" for c in fake.calls)


def test_retry_resumes_and_submits_once(fake, root, tmp_path):
    run = two_files(tmp_path)
    fake.fail_upload("a.json", 502)
    events: List[Dict[str, Any]] = []
    first = api.upload_run(run, root, on_event=events.append)
    assert first["ok"] is False and first["entries"]["x"]["state"] == "held"
    assert (first["uploaded"], first["errors"]) == (1, 1)
    held = next(e for e in events if e["event"] == "upload_file" and e["file"] == "a.json")
    assert held["outcome"] == "error" and "502" in held["reason"]
    assert submits(fake) == []

    del fake._fail_all["a.json"]
    second = api.upload_run(run, root)
    assert second["ok"] is True and second["entries"]["x"]["state"] == "delivered"
    assert (second["uploaded"], second["skipped_duplicate"]) == (1, 1)
    assert len(fake._batches) == 1 and submits(fake) == ["/batches/bt-1/submit"]


def test_validators_run_before_delivery(fake, root, tmp_path, monkeypatch):
    calls: List[Dict[str, Any]] = []

    def sync(root_arg, **kw):
        calls.append({"root": root_arg, **kw})
        return {"ok": True, "created": 0}

    monkeypatch.setattr(api, "sync_validators", sync)
    events: List[Dict[str, Any]] = []
    out = api.upload_run(two_files(tmp_path), root, with_validators=True, on_event=events.append)
    assert out["ok"] is True
    starts = [e["action_id"] for e in events if e["event"] == "action_start"]
    assert starts.index("evidence_sets/EVD-X") < starts.index("validators/registry") < starts.index("delivery/x")
    [call] = calls
    assert call["root"] == root and call["reference_ids"] == ["EVD-X"]
    assert call["dry_run"] is False and call["custom_tags"] is True


def test_validators_are_a_noop_in_a_dry_run(no_env, root, tmp_path, monkeypatch):
    monkeypatch.setattr(api, "sync_validators", lambda *a, **k: pytest.fail("synced in a dry run"))
    out = api.upload_run(two_files(tmp_path), root, dry_run=True, with_validators=True)
    [v] = [a for a in out["plan"]["actions"] if a["provider"] == "validators"]
    assert v["verb"] == "noop" and v["summary"] == "sync validators for 1 evidence set"


def test_failed_validator_sync_stops_before_any_batch_is_submitted(fake, root, tmp_path, monkeypatch):
    monkeypatch.setattr(api, "sync_validators", lambda *a, **k: {"ok": False, "errors": 1})
    out = api.upload_run(two_files(tmp_path), root, with_validators=True)
    assert out["ok"] is False and out["uploaded"] == 0
    assert out["entries"]["x"]["state"] == "skipped"
    assert submits(fake) == [] and not fake._batches


def test_upload_log_records_batch_and_stack(fake, root, tmp_path):
    st = fake.add_stack("Prod")
    ev = fake.add_evidence("EVD-X", channels=[st.id])
    today = date.today()
    fake.add_request(ev.id, ev.channels[0].id, today - timedelta(days=5), today + timedelta(days=5))
    run = two_files(tmp_path, {"x": {"use": "x", "stack": st.id}})
    out = api.upload_run(run, root)
    log = json.loads((run / "upload_log.json").read_text())
    assert out["log_path"] == str(run / "upload_log.json")
    assert {"uploaded_at", "run_dir", "uploaded", "skipped_duplicate", "skipped_failed", "errors",
            "dropped", "tags", "results", "plan", "outcomes"} <= set(log)
    assert log["dropped"] == 0 and "validators" not in log
    assert [a["id"] for a in log["plan"]["actions"]] == [a["id"] for a in out["plan"]["actions"]]
    assert log["outcomes"] == json.loads(json.dumps(out["outcomes"], default=str))
    assert log["uploaded"] == 2 and [r["file"] for r in log["results"]] == ["a.json", "b.json"]
    entry = log["entries"]["x"]
    assert entry["state"] == "delivered" and entry["batch_id"] == "bt-1"
    assert entry["stack"] == {"id": st.id, "name": "Prod"}
    assert entry["channel"] == "CH-1"
    assert entry["artifact_request"]["reference_id"] == "AR-1"


def test_upload_log_is_written_when_planning_fails(fake, root, tmp_path, monkeypatch):
    run = two_files(tmp_path)

    def boom(self, refs):
        raise ApiError("GET /evidence failed (HTTP 401)", status=401, kind=ErrorKind.FATAL,
                       method="GET", path="/evidence")

    monkeypatch.setattr(upload_mod.Resources, "evidence_by_reference", boom)
    with pytest.raises(ApiError):
        api.upload_run(run, root)
    log = json.loads((run / "upload_log.json").read_text())
    assert "HTTP 401" in log["error"] and log["uploaded"] == 0


def test_upload_log_is_never_written_through_a_link(fake, root, tmp_path):
    run = two_files(tmp_path)
    outside = tmp_path / "outside.txt"
    outside.write_text("keep")
    (run / "upload_log.json").symlink_to(outside)
    latest = tmp_path / "latest"  # the run directory itself may be reached through a link
    latest.symlink_to(run, target_is_directory=True)
    out = api.upload_run(latest, root)
    assert out["ok"] is True and out["log_path"]
    assert outside.read_text() == "keep"
    assert not (run / "upload_log.json").is_symlink()
    assert json.loads((run / "upload_log.json").read_text())["uploaded"] == 2


def test_concurrent_upload_of_same_run_refused(fake, root, tmp_path):
    run = two_files(tmp_path)
    with RunState(run).lock():
        with pytest.raises(ValueError, match="another upload of this run is in progress"):
            api.upload_run(run, root)
    assert fake.calls == [] and not (run / "upload_log.json").exists()


def test_missing_token_is_a_setup_error(no_env, root, tmp_path):
    with pytest.raises(ValueError, match=UPLOAD_TOKEN_ENV):
        api.upload_run(two_files(tmp_path), root)


def _direct_without_batches(fake, root, tmp_path, reason: str) -> None:
    """Batches are off: every entry goes direct, the plan says why, and no batch route is read again."""
    st = fake.add_stack("Prod")
    ev = fake.add_evidence("EVD-X", channels=[st.id])
    run = two_files(tmp_path)
    out = api.upload_run(run, root)
    assert out["ok"] is True and out["errors"] == 0 and out["uploaded"] == 2
    entry = out["entries"]["x"]
    assert entry["mode"] == "direct" and entry["state"] == "delivered" and entry["batch_id"] is None
    assert entry["channel"] == "CH-1"
    assert out["plan"]["notes"] == [
        f"batches are off for this workspace ({reason}); every entry is sent direct, as before batches"]
    assert out["batches"] == {"available": False, "reason": reason}
    assert fake.calls[0][1] == "/batches"
    assert not [c for c in fake.calls[1:] if c[1].startswith(("/batches", "/artifact-requests"))]
    assert [a["_channelId"] for a in fake._artifacts] == [ev.channels[0].id] * 2
    log = json.loads((run / "upload_log.json").read_text())
    assert log["batches"] == out["batches"] and log["entries"]["x"]["mode"] == "direct"


def test_flag_off_workspace_uploads_direct_and_says_why(fake, root, tmp_path):
    fake.batches_flag_off()
    _direct_without_batches(fake, root, tmp_path, "Artifact requests are not enabled for this workspace.")


def test_old_api_without_batch_routes_uploads_direct(fake, root, tmp_path):
    fake.without_batches()
    _direct_without_batches(fake, root, tmp_path, "the API has no batch routes")


def test_batches_on_reports_batch_mode_and_no_note(fake, root, tmp_path):
    out = api.upload_run(two_files(tmp_path), root)
    assert out["entries"]["x"]["mode"] == "batch"
    assert out["plan"]["notes"] == [] and out["batches"] == {"available": True, "reason": None}


def test_second_direct_upload_of_same_run_is_noop(fake, root, tmp_path):
    fake.batches_flag_off()
    run = two_files(tmp_path)
    api.upload_run(run, root)
    fake.calls.clear()
    out = api.upload_run(run, root)
    assert out["ok"] is True and out["entries"]["x"]["state"] == "noop"
    assert out["entries"]["x"]["mode"] == "direct"
    assert (out["uploaded"], out["skipped_duplicate"], out["errors"]) == (0, 2, 0)
    assert not [c for c in fake.calls if c[1].endswith("/artifacts/upload")]
    assert len(fake._artifacts) == 2


def test_direct_then_batches_on_sends_nothing_twice(fake, root, tmp_path):
    fake.batches_flag_off()
    run = two_files(tmp_path)
    first = api.upload_run(run, root)
    assert first["entries"]["x"]["mode"] == "direct" and first["entries"]["x"]["state"] == "delivered"
    fake.batches_flag_off(False)
    fake.calls.clear()
    out = api.upload_run(run, root)
    assert out["ok"] is True and out["entries"]["x"]["state"] == "noop"
    assert out["batches"] == {"available": True, "reason": None} and out["plan"]["notes"] == []
    assert ("POST", "/batches", {}) not in fake.calls
    assert not [c for c in fake.calls if c[1].endswith("/artifacts/upload")]
    assert len(fake._artifacts) == 2 and fake._batches == []


def test_reupload_of_an_entry_sent_direct_for_lack_of_a_request_stays_direct(fake, root, tmp_path):
    st = fake.add_stack("Prod")
    fake.add_evidence("EVD-X", channels=[st.id])  # batches on, no artifact request: direct
    run = two_files(tmp_path)
    first = api.upload_run(run, root)["entries"]["x"]
    assert (first["state"], first["mode"], first["channel"]) == ("delivered", "direct", "CH-1")
    again = api.upload_run(run, root)["entries"]["x"]
    assert (again["state"], again["mode"], again["channel"]) == ("noop", "direct", "CH-1")
    assert again["message"] == "already delivered (2 files)"
    assert fake._batches == []


def test_refused_entry_has_no_mode_when_batches_are_off(fake, root, tmp_path):
    fake.batches_flag_off()
    st1, st2 = fake.add_stack("Prod"), fake.add_stack("Gov")
    fake.add_evidence("EVD-X", channels=[st1.id, st2.id])
    out = api.upload_run(two_files(tmp_path), root)  # two channels and no stack: refused
    assert out["entries"]["x"]["state"] == "refused" and out["entries"]["x"]["mode"] is None


def test_entry_with_nothing_to_send_has_no_mode(fake, root, tmp_path):
    run = tmp_path / "run-1"
    run.mkdir()
    build(run, {"a.json": env(fetcher="x", inventory={"complete": False})}, [inv("x", ["a.json"])])
    out = api.upload_run(run, root)
    entry = out["entries"]["x"]
    assert entry["state"] == "noop" and entry["mode"] is None


def test_dry_run_entry_has_no_mode(no_env, root, tmp_path):
    out = api.upload_run(two_files(tmp_path), root, dry_run=True)
    assert out["entries"]["x"]["state"] == "planned" and out["entries"]["x"]["mode"] is None


def test_refused_entry_is_an_error_and_not_ok(fake, root, tmp_path):
    st1, st2 = fake.add_stack("Prod"), fake.add_stack("Gov")
    fake.add_evidence("EVD-X", channels=[st1.id, st2.id])
    run = two_files(tmp_path)  # two channels and no stack: refused
    events: List[Dict[str, Any]] = []
    out = api.upload_run(run, root, on_event=events.append)
    assert out["ok"] is False and out["errors"] == 1 and out["uploaded"] == 0
    assert out["entries"]["x"]["state"] == "refused" and out["entries"]["x"]["message"]
    assert file_events(events) == [("a.json", "error"), ("b.json", "error")]


def test_engine_caught_failure_is_failed_with_its_message(fake, root, tmp_path, monkeypatch):
    def boom(self, *a, **k):
        raise RuntimeError("provider bug")

    monkeypatch.setattr(upload_mod.DeliveryProvider, "_deliver", boom)
    events: List[Dict[str, Any]] = []
    out = api.upload_run(two_files(tmp_path), root, on_event=events.append)
    assert out["entries"]["x"]["state"] == "failed" and out["entries"]["x"]["message"] == "provider bug"
    assert out["ok"] is False and out["errors"] == 2
    assert file_events(events) == [("a.json", "error"), ("b.json", "error")]


def test_stack_override_reaches_delivery(fake, root, tmp_path):
    st1, st2 = fake.add_stack("Prod"), fake.add_stack("Gov")
    ev = fake.add_evidence("EVD-X", channels=[st1.id, st2.id])
    today = date.today()
    fake.add_request(ev.id, ev.channels[1].id, today - timedelta(days=5), today + timedelta(days=5))
    out = api.upload_run(two_files(tmp_path), root, stack=st2.id, dry_run=False)
    assert out["entries"]["x"]["state"] == "delivered"
    assert out["entries"]["x"]["stack"] == {"id": st2.id, "name": "Gov"}
    assert out["entries"]["x"]["channel"] == "CH-2"


# ---- batch approval -------------------------------------------------------------

def test_a_batch_is_approved_on_submission_by_default_whatever_the_set_says(fake, root, tmp_path):
    fake.add_evidence("EVD-X", approval="MANUAL")
    out = api.upload_run(two_files(tmp_path), root)
    assert [b.get("whenToApprove") for b in fake.batch_bodies] == ["SUBMISSION"]
    assert out["entries"]["x"]["status"] == "APPROVED"


def test_the_manifest_approval_sets_the_batch(fake, root, tmp_path):
    fake.add_evidence("EVD-X", approval="SUBMISSION")
    out = api.upload_run(two_files(tmp_path, {"x": {"use": "x", "approval": "MANUAL"}}), root)
    assert [b.get("whenToApprove") for b in fake.batch_bodies] == ["MANUAL"]
    assert out["entries"]["x"]["status"] == "SUBMITTED"


def test_an_api_without_batch_settings_gets_the_old_request_and_a_warning(fake, root, tmp_path):
    fake.batch_settings = False
    fake.add_evidence("EVD-X", approval="MANUAL")
    out = api.upload_run(two_files(tmp_path), root)
    assert [b.get("whenToApprove") for b in fake.batch_bodies] == ["SUBMISSION", None]
    entry = out["entries"]["x"]
    assert entry["state"] == "delivered" and entry["status"] == "SUBMITTED"
    assert "cannot set a batch's approval" in out["entries"]["x"]["message"]


def fanout_run(tmp_path: Path, paramify=None) -> Path:
    """A run of one entry that fanned out over three targets, as the runner writes it:
    one invocation per target, each with its own file and the entry's key."""
    run = tmp_path / "run-fanout"
    run.mkdir()
    names = ["east", "west", "gov"]
    files = {f"x_{n}.json": env(fetcher="x", target={"name": n}) for n in names}
    invocations = [dict(inv("x", [f"x_{n}.json"]), target={"name": n}) for n in names]
    return build(run, files, invocations, paramify or {"x": {"use": "x"}})


def test_fanout_entry_is_one_batch_on_the_request_with_a_file_per_target(fake, root, tmp_path):
    st = fake.add_stack("Prod")
    ev = fake.add_evidence("EVD-X", channels=[st.id])
    today = date.today()
    ar = fake.add_request(ev.id, ev.channels[0].id, today - timedelta(days=5), today + timedelta(days=5))
    run = fanout_run(tmp_path, {"x": {"use": "x", "stack": st.id}})

    plan = api.plan_upload(run, root, online=True)
    [action] = [a for a in plan.actions if a.verb == "deliver"]
    assert action.summary == "deliver 3 files to AR-1 (stack Prod, channel CH-1): new batch (approved on submit)"

    out = api.upload_run(run, root)
    entry = out["entries"]["x"]
    assert out["ok"] is True and entry["state"] == "delivered" and entry["mode"] == "batch"
    assert out["uploaded"] == 3
    [batch] = fake._batches
    assert batch["artifactRequestId"] == ar.id and batch["artifactCount"] == 3
    assert submits(fake) == [f"/batches/{batch['id']}/submit"]
    notes = {a["originalFileName"]: a["note"] for a in fake._artifacts}
    assert set(notes) == {"x_east.json", "x_west.json", "x_gov.json"}
    assert all(a["batchId"] == batch["id"] for a in fake._artifacts)
    for n in ("east", "west", "gov"):
        assert f'target={{"name":"{n}"}}; entry=x' in notes[f"x_{n}.json"]

    fake.calls.clear()
    again = api.upload_run(run, root)
    assert again["entries"]["x"]["state"] == "noop"
    assert (again["uploaded"], again["skipped_duplicate"]) == (0, 3)
    assert len(fake._batches) == 1 and submits(fake) == []


def test_no_tags_turns_tags_off(fake, root, tmp_path):
    out = api.upload_run(two_files(tmp_path), root, custom_tags=False)
    assert out["tags"]["enabled"] is False and out["tags"]["reason"] == "--no-tags"
    assert fake.tags == {}


def test_skips_and_drops_are_counted_and_reported_per_file(fake, root, tmp_path):
    run = tmp_path / "run-1"
    run.mkdir()
    build(run, {"a.json": env(fetcher="x"), "b.json": env(fetcher="x"),
                "c.json": env(fetcher="x", inventory={"complete": False})},
          [inv("x", ["a.json", "b.json", "c.json"])])
    fake.fail_upload("b.json", 403, "<html>403 Forbidden</html>")  # the WAF: a bare 403, no requestId
    events: List[Dict[str, Any]] = []
    out = api.upload_run(run, root, on_event=events.append)
    # A drop is not an error: `dropped` counts it, and ok == (errors == 0).
    assert (out["uploaded"], out["skipped_failed"], out["errors"], out["dropped"]) == (1, 1, 0, 1)
    assert out["entries"]["x"]["state"] == "delivered_with_drops" and out["ok"] is True
    assert sorted(file_events(events)) == [("a.json", "uploaded"), ("b.json", "dropped"),
                                           ("c.json", "skipped_failed")]
    drop = next(e for e in events if e["event"] == "upload_file" and e["file"] == "b.json")
    assert drop["reason"].startswith("blocked by the production WAF")


def test_cve_text_with_waf_strings_is_uploaded(fake, root, tmp_path):
    run = tmp_path / "run-1"
    run.mkdir()
    cve = env(fetcher="x")
    cve["payload"] = {"cve": "fixed in ../lib; spawns /bin/bash; <script> in PoC"}
    build(run, {"a.json": env(fetcher="x"), "b.json": cve}, [inv("x", ["a.json", "b.json"])])
    events: List[Dict[str, Any]] = []
    out = api.upload_run(run, root, on_event=events.append)
    assert (out["uploaded"], out["dropped"], out["errors"]) == (2, 0, 0)
    assert sorted(file_events(events)) == [("a.json", "uploaded"), ("b.json", "uploaded")]
    assert out["plan"]["notes"] == []


def test_preflight_stays_offline_and_keeps_its_shape(no_env, root, tmp_path, monkeypatch):
    monkeypatch.setattr(client_mod.requests, "Session", lambda: pytest.fail("preflight built a session"))
    pf = api.upload_preflight(two_files(tmp_path), root, dry_run=True)
    assert set(pf) == {"ok", "run_dir", "base_url", "base_url_source", "base_url_label", "config_path",
                       "file_count", "token_present", "token_source", "dry_run", "errors"}
    assert pf["ok"] is True and pf["file_count"] == 2 and pf["token_present"] is False
    assert api.upload_preflight(tmp_path / "run-1", root)["errors"][0].startswith(UPLOAD_TOKEN_ENV)


# ---- render -------------------------------------------------------------------

def test_render_plan_groups_by_provider_and_totals(no_env, root, tmp_path):
    run = tmp_path / "run-1"
    run.mkdir()
    skipped = env(fetcher="y", ref="EVD-Y", inventory={"complete": False})
    build(run, {"a.json": env(fetcher="x"), "b.json": skipped},
          [inv("x", ["a.json"]), inv("y", ["b.json"], fetcher="y")])
    lines = render.render_plan(api.plan_upload(run, root, online=False))
    assert lines[0] == "evidence_sets"
    assert "  noop EVD-X: evidence set EVD-X: state unknown (offline)" in lines
    assert lines.index("delivery") > lines.index("evidence_sets")
    assert "  noop y: nothing to send: 1 file skipped" in lines
    assert lines[-1] == "1 deliver · 1 noop · 0 refuse"  # offline plans no tag actions
    assert not any("\x1b" in line for line in lines)


def test_render_plan_prints_notes_first():
    from framework.sync.model import Action, Plan

    plan = Plan([Action("delivery/x", "delivery", "x", "deliver", "deliver 1 file")], notes=["x"])
    lines = render.render_plan(plan)
    assert lines[0] == "! x" and lines[1] == "delivery"


def test_render_plan_shows_warnings():
    from framework.sync.model import Action, Plan

    plan = Plan([Action("delivery/x", "delivery", "x", "deliver", "deliver 1 file to AR-1",
                        warnings=["late submission to AR-1 (due 2026-10-28)"]),
                 Action("evidence_sets/EVD-X", "evidence_sets", "EVD-X", "create", "create evidence set EVD-X")])
    lines = render.render_plan(plan)
    assert lines == ["delivery", "  deliver x: deliver 1 file to AR-1",
                     "    ! late submission to AR-1 (due 2026-10-28)",
                     "evidence_sets", "  create EVD-X: create evidence set EVD-X",
                     "1 deliver · 0 noop · 0 refuse · 1 create"]


def test_render_outcomes_one_line_per_entry():
    outcomes = [
        Outcome("evidence_sets/EVD-X", "applied", {"id": "ev-1"}),
        Outcome("delivery/x", "applied", {"state": "delivered", "batch_reference": "BCH-1"}, "BCH-1 APPROVED"),
        Outcome("delivery/y", "refused", {}, "two channels"),
        Outcome("delivery/z", "failed", {}, "provider bug"),
        Outcome("validators/registry", "failed", {}, "validator sync had errors"),
    ]
    assert render.render_outcomes(outcomes) == [
        "delivered x BCH-1: BCH-1 APPROVED",
        "refused y: two channels",
        "failed z: provider bug",
        "failed validators/registry: validator sync had errors",
    ]


# ---- explicit config, token, base URL and deprecations (legacy wrapper) --------

def test_upload_cfg_replaces_reading_the_config_file(no_env, root, tmp_path):
    """An in-memory config wins over the file; the file is not read at all."""
    cfg_file = tmp_path / "bad.yaml"
    cfg_file.write_text("this: [is: not valid")
    out = api.upload_run(two_files(tmp_path), root, cfg_file, dry_run=True,
                         upload_cfg={"paramify": {"base_url": "https://cfg.example.test"}})
    assert out["base_url"] == "https://cfg.example.test"
    assert not list(tmp_path.glob("*.json")) and out["ok"] is True


def test_base_url_argument_beats_the_environment(no_env, root, tmp_path):
    out = api.upload_run(two_files(tmp_path), root, dry_run=True, base_url="https://arg.example.test")
    assert out["base_url"] == "https://arg.example.test"


def test_token_and_base_url_arguments_reach_the_client(fake, root, tmp_path, monkeypatch):
    seen = {}

    def spy(token, base_url, **kw):
        seen.update(token=token, base_url=base_url)
        return Client(token, base_url, session=fake.session, sleep=lambda _s: None, retry_budget_s=3)

    monkeypatch.setattr(connection_mod, "Client", spy)
    api.upload_run(two_files(tmp_path), root, token="explicit-tok", base_url="https://arg.example.test")
    assert seen == {"token": "explicit-tok", "base_url": "https://arg.example.test"}


def test_token_argument_stands_in_for_a_missing_environment_token(no_env, root, tmp_path, monkeypatch):
    seen = {}

    class Stop(Exception):
        pass

    def spy(token, base_url, **kw):
        seen["token"] = token
        raise Stop

    monkeypatch.setattr(connection_mod, "Client", spy)
    with pytest.raises(Stop):
        api.upload_run(two_files(tmp_path), root, token="only-arg")
    assert seen["token"] == "only-arg"


def test_deprecations_land_in_the_log(fake, root, tmp_path):
    run = two_files(tmp_path)
    api.upload_run(run, root, deprecations=["use 'paramify upload'"])
    assert json.loads((run / "upload_log.json").read_text())["deprecations"] == ["use 'paramify upload'"]


def test_no_deprecations_key_by_default(fake, root, tmp_path):
    run = two_files(tmp_path)
    api.upload_run(run, root)
    assert "deprecations" not in json.loads((run / "upload_log.json").read_text())


# ---- files that are errors, not decisions --------------------------------------

def _raw_plus_good(tmp_path: Path, raw: str, extra: Dict[str, Any]) -> Path:
    run = tmp_path / "run-1"
    run.mkdir()
    build(run, {"a.json": env(fetcher="x"), **extra}, [inv("x", ["a.json", "z.json"])])
    (run / "z.json").write_text(raw)
    return run


@pytest.mark.parametrize("raw, reason", [
    ('{"just": "data"}', "not envelope-wrapped"),
    ("{not json", "cannot read as JSON"),
])
def test_unreadable_or_non_envelope_file_is_an_error_and_the_rest_delivers(fake, root, tmp_path, raw, reason):
    run = _raw_plus_good(tmp_path, raw, {})
    events: List[Dict[str, Any]] = []
    out = api.upload_run(run, root, on_event=events.append)
    assert out["uploaded"] == 1 and out["errors"] == 1 and out["skipped_failed"] == 0
    assert out["ok"] is False
    assert out["entries"]["x"]["state"] == "delivered_with_drops"
    assert sorted(file_events(events)) == [("a.json", "uploaded"), ("z.json", "error")]
    bad = next(e for e in events if e["event"] == "upload_file" and e["file"] == "z.json")
    assert reason in bad["reason"]


def test_a_missing_evidence_set_is_an_error_and_the_rest_delivers(fake, root, tmp_path):
    no_set = env(fetcher="x")
    del no_set["metadata"]["evidence_set"]
    run = tmp_path / "run-1"
    run.mkdir()
    build(run, {"a.json": env(fetcher="x"), "z.json": no_set}, [inv("x", ["a.json", "z.json"])])
    out = api.upload_run(run, root)
    assert (out["uploaded"], out["errors"], out["skipped_failed"]) == (1, 1, 0)
    assert out["ok"] is False


def test_dry_run_reports_the_same_error_and_ok_false(no_env, root, tmp_path):
    out = api.upload_run(_raw_plus_good(tmp_path, "{not json", {}), root, dry_run=True)
    assert out["errors"] == 1 and out["ok"] is False


def test_a_decision_skip_still_leaves_ok_true(fake, root, tmp_path):
    run = tmp_path / "run-1"
    run.mkdir()
    build(run, {"a.json": env(fetcher="x"), "z.json": env(fetcher="x", inventory={"complete": False})},
          [inv("x", ["a.json", "z.json"])])
    out = api.upload_run(run, root)
    assert (out["skipped_failed"], out["errors"], out["ok"]) == (1, 0, True)


# ---- refused writes fail one action, not the run --------------------------------

def _two_sets(tmp_path: Path) -> Path:
    run = tmp_path / "run-1"
    run.mkdir()
    return build(run, {"a.json": env(fetcher="x", ref="EVD-X"), "b.json": env(fetcher="y", ref="EVD-Y")},
                 [inv("x", ["a.json"]), inv("y", ["b.json"], fetcher="y")],
                 {"x": {"use": "x"}, "y": {"use": "y"}})


def test_a_400_on_evidence_create_fails_only_that_set(fake, root, tmp_path):
    fake.fail_route("POST", "/evidence", 400, "bad frequency", when={"referenceId": "EVD-X"})
    out = api.upload_run(_two_sets(tmp_path), root)
    by_id = {o["action_id"]: o for o in out["outcomes"]}
    assert by_id["evidence_sets/EVD-X"]["status"] == "failed"
    assert "HTTP 400" in by_id["evidence_sets/EVD-X"]["message"]
    assert by_id["delivery/x"]["status"] == "skipped"
    assert out["entries"]["x"]["state"] == "skipped"
    assert out["entries"]["y"]["state"] == "delivered"
    assert out["ok"] is False and out["uploaded"] == 1
    assert len(submits(fake)) == 1


def test_a_422_on_tags_is_a_warning_and_delivery_goes_on(fake, root, tmp_path):
    fake.fail_route("POST", "/custom-tags/.*", 422, "bad tag name")
    out = api.upload_run(two_files(tmp_path), root)
    assert out["entries"]["x"]["state"] == "delivered" and out["ok"] is True
    assert out["uploaded"] == 2 and out["tags"]["failed"] == 1


# ---- runs the pre-batch uploader delivered -------------------------------------

LEGACY_NOTE = "fetcher=x; version=0.1.0; run_id=RID; status=success"


def test_a_run_delivered_before_batches_is_a_noop(fake, root, tmp_path):
    ev = fake.add_evidence("EVD-X")
    fake.add_legacy_artifact(ev.id, "a.json", LEGACY_NOTE)
    fake.add_legacy_artifact(ev.id, "b.json", LEGACY_NOTE)
    events: List[Dict[str, Any]] = []
    out = api.upload_run(two_files(tmp_path), root, on_event=events.append)
    assert out["entries"]["x"]["state"] == "noop" and out["ok"] is True
    assert "already delivered before batches" in out["entries"]["x"]["message"]
    assert (out["uploaded"], out["skipped_duplicate"], out["errors"]) == (0, 2, 0)
    assert file_events(events) == [("a.json", "skipped_duplicate"), ("b.json", "skipped_duplicate")]
    assert not fake._batches


def test_files_delivered_before_batches_are_left_out_of_the_batch(fake, root, tmp_path):
    ev = fake.add_evidence("EVD-X")
    fake.add_legacy_artifact(ev.id, "a.json", LEGACY_NOTE)
    fake.add_legacy_artifact(ev.id, "b.json", LEGACY_NOTE.replace("RID", "OTHER"))  # another run
    events: List[Dict[str, Any]] = []
    out = api.upload_run(two_files(tmp_path), root, on_event=events.append)
    entry = out["entries"]["x"]
    assert entry["state"] == "delivered" and entry["already_present"] == ["a.json"]
    assert entry["uploaded"] == ["b.json"]
    assert sorted(file_events(events)) == [("a.json", "skipped_duplicate"), ("b.json", "uploaded")]
    [batch] = fake._batches
    assert batch["artifactCount"] == 1


def test_second_upload_counts_files_sent_before_batches_next_to_the_done_batch(fake, root, tmp_path):
    ev = fake.add_evidence("EVD-X")
    fake.add_legacy_artifact(ev.id, "a.json", LEGACY_NOTE)
    run = two_files(tmp_path)
    assert api.upload_run(run, root)["entries"]["x"]["state"] == "delivered"
    events: List[Dict[str, Any]] = []
    out = api.upload_run(run, root, on_event=events.append)
    assert out["entries"]["x"]["state"] == "noop" and out["ok"] is True
    assert (out["uploaded"], out["skipped_duplicate"], out["dropped"], out["errors"]) == (0, 2, 0, 0)
    assert sorted(file_events(events)) == [("a.json", "skipped_duplicate"), ("b.json", "skipped_duplicate")]
    assert len(out["results"]) == 2


def test_a_legacy_artifact_of_another_entry_is_not_this_entrys(fake, root, tmp_path):
    ev = fake.add_evidence("EVD-X")
    fake.add_legacy_artifact(ev.id, "a.json", LEGACY_NOTE.replace("fetcher=x", "fetcher=z"))
    out = api.upload_run(two_files(tmp_path), root)
    assert out["entries"]["x"]["uploaded"] == ["a.json", "b.json"]


# ---- the artifacts read is bounded by the run's collect date -------------------

def _with_started_at(run: Path, started_at: str) -> Path:
    meta = json.loads((run / "_run_metadata.json").read_text())
    meta["started_at"] = started_at
    (run / "_run_metadata.json").write_text(json.dumps(meta))
    return run


def _artifact_reads(fake) -> List[Dict[str, Any]]:
    return [c[2] for c in fake.calls if c[0] == "GET" and c[1].endswith("/artifacts") and "originalFileName" in c[2]]


def test_a_fresh_run_reads_artifacts_from_the_day_before_it_ran_to_tomorrow(fake, root, tmp_path):
    fake.add_evidence("EVD-X")
    today = date.today()
    run = _with_started_at(two_files(tmp_path), f"{today.isoformat()}T02:00:00Z")
    out = api.upload_run(run, root)
    assert out["entries"]["x"]["state"] == "delivered"
    [read] = _artifact_reads(fake)
    assert read["createdAt"] == [(today + timedelta(days=d)).isoformat() for d in (-1, 0, 1)]
    assert read["originalFileName"] == ["a.json", "b.json"]
    # The second upload finds the batch through the same bounded read.
    assert api.upload_run(run, root)["entries"]["x"]["state"] == "noop"


def test_a_run_older_than_31_days_reads_artifacts_without_a_date_filter(fake, root, tmp_path):
    fake.add_evidence("EVD-X")
    old = date.today() - timedelta(days=40)
    api.upload_run(_with_started_at(two_files(tmp_path), f"{old.isoformat()}T02:00:00Z"), root)
    [read] = _artifact_reads(fake)
    assert "createdAt" not in read


# ---- dropped files are counted apart from errors ---------------------------------

def test_a_file_dropped_at_apply_is_dropped_not_an_error(fake, root, tmp_path):
    fake.fail_upload("a.json", 413, "too large")
    events: List[Dict[str, Any]] = []
    out = api.upload_run(two_files(tmp_path), root, on_event=events.append)
    assert out["entries"]["x"]["state"] == "delivered_with_drops"
    assert (out["uploaded"], out["errors"], out["dropped"], out["ok"]) == (1, 0, 1, True)
    assert ("a.json", "dropped") in file_events(events)
    log = json.loads((tmp_path / "run-1" / "upload_log.json").read_text())
    assert (log["errors"], log["dropped"], log["ok"]) == (0, 1, True)


def test_every_file_dropped_at_apply_fails_the_entry_and_counts_one_error(fake, root, tmp_path):
    fake.fail_upload("a.json", 413)
    fake.fail_upload("b.json", 413)
    out = api.upload_run(two_files(tmp_path), root)
    assert out["entries"]["x"]["state"] == "failed"
    assert (out["dropped"], out["errors"], out["ok"]) == (2, 1, False)


def test_dry_run_drops_nothing_for_waf_strings(no_env, root, tmp_path):
    run = tmp_path / "run-1"
    run.mkdir()
    cve = env(fetcher="x")
    cve["payload"] = {"cmd": "/bin/sh -c x"}
    build(run, {"a.json": env(fetcher="x"), "b.json": cve}, [inv("x", ["a.json", "b.json"])])
    out = api.upload_run(run, root, dry_run=True)
    assert (out["errors"], out["dropped"], out["ok"]) == (0, 0, True)


def test_ok_is_errors_equal_zero_across_outcomes(fake, root, tmp_path, monkeypatch):
    # held, delivered_with_drops, delivered: ok must track errors == 0.
    seen = []
    for i, setup in enumerate(("held", "drop", "clean")):
        f = FakeParamify()
        f.set_today(date.today())
        monkeypatch.setattr(connection_mod, "Client", functools.partial(
            Client, session=f.session, sleep=lambda _s: None, retry_budget_s=3))
        if setup == "held":
            f.fail_upload("a.json", 502)
        elif setup == "drop":
            f.fail_upload("a.json", 413)
        base = tmp_path / f"case{i}"
        base.mkdir()
        out = api.upload_run(two_files(base), root)
        seen.append((setup, out["ok"], out["errors"]))
        assert out["ok"] is (out["errors"] == 0), seen
    assert [s[1] for s in seen] == [False, True, True]


# ---- --dry-run --with-validators ---------------------------------------------------

def test_dry_run_with_validators_reports_the_planned_sync(no_env, root, tmp_path, monkeypatch):
    monkeypatch.setattr(api, "sync_validators", lambda *a, **k: pytest.fail("synced in a dry run"))
    out = api.upload_run(two_files(tmp_path), root, dry_run=True, with_validators=True)
    assert out["validators"] == {"dry_run": True, "planned": "sync validators for 1 evidence set",
                                 "reference_ids": ["EVD-X"]}


def test_upload_log_records_the_validator_sync(fake, root, tmp_path, monkeypatch):
    monkeypatch.setattr(api, "sync_validators", lambda *a, **k: {"ok": True, "created": 2})
    run = two_files(tmp_path)
    api.upload_run(run, root, with_validators=True)
    log = json.loads((run / "upload_log.json").read_text())
    assert log["validators"] == {"ok": True, "created": 2}


def test_a_file_unreadable_at_apply_is_an_error_not_a_drop(fake, root, tmp_path, monkeypatch):
    real = upload_mod.DeliveryProvider._content

    def content(self, path):
        if path.name == "b.json":
            raise OSError(2, "No such file or directory")
        return real(self, path)

    monkeypatch.setattr(upload_mod.DeliveryProvider, "_content", content)
    out = api.upload_run(two_files(tmp_path), root)
    assert (out["uploaded"], out["errors"], out["dropped"], out["ok"]) == (1, 1, 0, False)
    [b] = [r for r in out["results"] if r["file"] == "b.json"]
    assert b["outcome"] == "error" and b["reason"].startswith("cannot read b.json")


# ---- an interrupted apply -----------------------------------------------------------

def test_an_interrupted_apply_records_unapplied_entries_as_skipped(fake, root, tmp_path, monkeypatch):
    real = upload_mod.DeliveryProvider._deliver

    def deliver(self, action_id, p, resources, note):
        if action_id == "delivery/y":
            raise KeyboardInterrupt
        return real(self, action_id, p, resources, note)

    monkeypatch.setattr(upload_mod.DeliveryProvider, "_deliver", deliver)
    run = _two_sets(tmp_path)
    with pytest.raises(KeyboardInterrupt):
        api.upload_run(run, root)
    log = json.loads((run / "upload_log.json").read_text())
    assert log["ok"] is False and log["error"] == "KeyboardInterrupt"
    assert log["entries"]["x"]["state"] == "delivered"
    assert log["entries"]["y"]["state"] == "skipped"
    assert log["entries"]["y"]["message"] == "not applied: upload interrupted"
    assert "planned" not in {e["state"] for e in log["entries"].values()}
    by_id = {o["action_id"]: o for o in log["outcomes"]}
    assert by_id["delivery/y"] == {"action_id": "delivery/y", "status": "skipped", "result": {},
                                   "message": "not applied: upload interrupted"}
    assert log["errors"] >= 1


# ---- the real collect path, then the upload --------------------------------------

def test_a_collected_demo_run_uploads_with_its_entry_key_and_paramify_block(fake, repo_root, tmp_path):
    import yaml

    prod, gov = fake.add_stack("Prod"), fake.add_stack("Gov")
    ev = fake.add_evidence("EVD-DEMO-HELLO", channels=[prod.id, gov.id], approval="SUBMISSION")
    today = date.today()
    fake.add_request(ev.id, ev.channels[1].id, today - timedelta(days=5), today + timedelta(days=5))

    manifest = yaml.safe_load((repo_root / "examples" / "demo.yaml").read_text())
    manifest["run"]["output_dir"] = str(tmp_path / "out")
    manifest["run"]["paramify"] = {"stack": prod.id, "stack_name": "Prod", "approval": "MANUAL"}
    manifest["run"]["fetchers"][0]["paramify"] = {"stack": gov.id}  # the entry's own stack, no label
    collected = api.run(manifest, repo_root)
    run_dir = Path(collected["run_dir"])

    out = api.upload_run(run_dir, repo_root)
    entry = out["entries"]["demo_hello"]
    assert entry["state"] == "delivered" and out["ok"] is True
    assert entry["stack"] == {"id": gov.id, "name": "Gov"} and entry["channel"] == "CH-2"
    assert entry["artifact_request"]["reference_id"] == "AR-1"
    [noop] = [a for a in out["plan"]["actions"] if a["id"] == "evidence_sets/EVD-DEMO-HELLO"]
    # The run-level approval survived the collect; the entry stack took no run-level label.
    assert "approval is SUBMISSION here; this upload's batches get MANUAL" in noop["warnings"]
    [delivery] = [a for a in out["plan"]["actions"] if a["id"] == "delivery/demo_hello"]
    assert not any("now named" in w for w in delivery["warnings"])
    [art] = fake._artifacts
    tokens = art["note"].split("; ")
    assert f"run_id={collected['run_id']}" in tokens and "entry=demo_hello" in tokens
    assert api.upload_run(run_dir, repo_root)["entries"]["demo_hello"]["state"] == "noop"


# ---- found on stage, 2026-11-02 -------------------------------------------------

def test_refused_entry_does_not_tag_its_set(fake, root, tmp_path):
    st1, st2 = fake.add_stack("Prod"), fake.add_stack("Gov")
    fake.add_evidence("EVD-X", channels=[st1.id, st2.id])
    out = api.upload_run(two_files(tmp_path), root)  # two channels and no stack: refused
    assert out["entries"]["x"]["state"] == "refused"
    assert not [a for a in out["plan"]["actions"] if a["verb"] == "tag"]
    assert fake.tags == {}


def test_delivered_entry_still_tags_its_set(fake, root, tmp_path):
    out = api.upload_run(two_files(tmp_path), root)  # a new set: evidence-level batch
    assert out["entries"]["x"]["state"] == "delivered"
    assert [a["id"] for a in out["plan"]["actions"] if a["verb"] == "tag"] == ["evidence_sets/tags/EVD-X"]
    assert fake.tags


def test_no_request_fallback_reports_no_channel(fake, root, tmp_path):
    st = fake.add_stack("Prod")
    fake.add_evidence("EVD-X", channels=[st.id])  # a channel with no artifact request
    events: List[Dict[str, Any]] = []
    run = two_files(tmp_path, {"x": {"use": "x", "no_request": "evidence"}})
    out = api.upload_run(run, root, on_event=events.append)
    entry = out["entries"]["x"]
    assert entry["state"] == "delivered" and entry["artifact_request"] is None
    assert entry["channel"] is None and entry["stack"] is None
    assert all("channel" not in e for e in events if e["event"] == "upload_file")


def test_confirm_lines_keep_what_a_person_decides_on():
    """The TUI's upload confirm: deliveries, creations, refusals with their fix and
    warnings; no-op steps left out and tags only counted."""
    from framework.sync.model import Action, Plan

    plan = Plan(notes=["the manifest now sets stack st-2"], actions=[
        Action(id="evidence_sets/EVD-A", provider="evidence_sets", key="EVD-A", verb="create",
               summary="create evidence set EVD-A"),
        Action(id="evidence_sets/EVD-B", provider="evidence_sets", key="EVD-B", verb="noop",
               summary="evidence set EVD-B exists"),
        Action(id="tags/EVD-A", provider="tags", key="EVD-A", verb="tag", summary="tag EVD-A"),
        Action(id="tags/EVD-B", provider="tags", key="EVD-B", verb="tag", summary="tag EVD-B"),
        Action(id="delivery/a", provider="delivery", key="a", verb="deliver",
               summary="deliver 2 files to AR-1: new batch", warnings=["evidence-level batch"]),
        Action(id="delivery/b", provider="delivery", key="b", verb="noop", summary="already delivered"),
        Action(id="delivery/c", provider="delivery", key="c", verb="refuse", summary="no stack", fix="set one"),
    ])
    assert render.confirm_lines(plan) == [
        "! the manifest now sets stack st-2",
        "+ create evidence set EVD-A",
        "a: 2 files to AR-1: new batch",
        "    ! evidence-level batch",
        "✗ c: no stack",
        "    fix: set one",
        "Also tags 2 evidence sets.",
    ]

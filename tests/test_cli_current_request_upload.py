"""Current-request-only delivery through the real CLI and an in-process API."""
import json
from datetime import timedelta
from pathlib import Path

import pytest

from framework import api
from tests.test_api_upload_engine import fake as fake
from tests.test_api_upload_engine import no_env as no_env
from tests.test_api_upload_engine import submits, two_files
from tests.test_cli_upload_plan import cli


def writes(fake):
    return [(method, path) for method, path, _ in fake.calls if method != "GET"]


def destination(fake, *, current=True, closed=False, channel=True):
    stacks = [fake.add_stack("Example").id] if channel else []
    evidence = fake.add_evidence("EVD-X", channels=stacks, frequency="THREE_DAY",
                                 approval="MANUAL", validators=["Existing check"])
    if channel:
        end = fake.today + timedelta(days=1) if current else fake.today - timedelta(days=1)
        request = fake.add_request(evidence.id, evidence.channels[0].id, fake.today - timedelta(days=2), end)
        fake._requests[-1]["status"] = "CLOSED" if closed else "OPEN"
        return evidence, request
    return evidence, None


def strict(run, *args):
    result = cli("upload", str(run), "--current-request-only", "--json", *args)
    assert "No such option" not in result.output, result.output
    return result.exit_code, json.loads(result.output)


def test_current_request_upload_preserves_existing_settings(fake, tmp_path):
    evidence, request = destination(fake)
    run = two_files(tmp_path)
    config = tmp_path / "upload.yaml"
    config.write_text("overrides:\n  x:\n    frequency: NOT_SET\n")
    code, preview = strict(run, "--config", str(config), "--plan")
    assert code == 0 and not writes(fake)
    [action] = preview["plan"]["actions"]
    assert action["payload"]["artifact_request_id"] == request.id
    code, result = strict(run, "--config", str(config))
    assert code == 0 and result["uploaded"] == 2
    [batch] = fake._batches
    assert (batch["artifactRequestId"], batch["whenToApprove"]) == (request.id, "MANUAL")
    assert {a["batchId"] for a in fake._artifacts} == {batch["id"]}
    assert writes(fake) == [("POST", "/batches"), ("POST", "/batches/bt-1/artifacts/upload"),
                            ("POST", "/batches/bt-1/artifacts/upload"), ("POST", "/batches/bt-1/submit")]
    assert fake._evidence[0]["frequency"] == evidence.frequency
    assert fake._evidence[0]["validators"][0]["name"] == "Existing check"
    fake.calls.clear()
    code, result = strict(run, "--config", str(config))
    assert code == 0 and result["skipped_duplicate"] == 2 and not writes(fake)


@pytest.mark.parametrize("status", [403, 404])
def test_batch_discovery_errors_do_not_fall_back_to_direct(fake, tmp_path, status):
    destination(fake)
    fake.fail_route("GET", "/batches", status)
    run = two_files(tmp_path)
    for options in (("--plan",), ()):
        code, result = strict(run, *options)
        assert code == 1 and result["ok"] is False
        assert "requires batch access" in str(result) and not writes(fake)


@pytest.mark.parametrize("scenario", ["past", "closed", "no channel", "missing set", "explicit direct"])
def test_noncurrent_destinations_fail_before_any_write(fake, tmp_path, scenario):
    if scenario != "missing set":
        destination(fake, current=scenario != "past", closed=scenario == "closed",
                    channel=scenario != "no channel")
    settings = {"x": {"use": "x", "delivery": "direct"}} if scenario == "explicit direct" else None
    run = two_files(tmp_path, settings)
    code, result = strict(run)
    assert code == 1 and result["ok"] is False
    assert not writes(fake)


def test_request_rollover_after_planning_refuses_delivery(fake, tmp_path):
    destination(fake)
    run = two_files(tmp_path)

    def rollover(event):
        if event["event"] == "plan":
            fake.set_today(fake.today + timedelta(days=2))

    result = api.upload_run(run, Path.cwd(), current_request_only=True, on_event=rollover)
    assert result["ok"] is False and not writes(fake)


def test_local_approval_rejection_does_not_inherit_more_permissive_policy(fake, tmp_path):
    destination(fake)
    fake.batch_settings = False
    run = two_files(tmp_path, {"x": {"use": "x", "approval": "SUBMISSION_WITH_PASSING_VALIDATORS"}})
    code, result = strict(run)
    assert code == 1 and result["ok"] is False
    assert not fake._batches and not submits(fake)


def test_multiple_current_requests_are_refused(fake, tmp_path):
    evidence, _ = destination(fake)
    fake.add_request(evidence.id, evidence.channels[0].id, fake.today, fake.today + timedelta(days=2))
    fake._requests[-1]["status"] = "OPEN"
    code, summary = strict(two_files(tmp_path))
    assert code == 1 and not summary["ok"]
    assert "one current open artifact request" in str(summary)
    assert not writes(fake)


def test_existing_direct_artifacts_do_not_count_as_a_request_upload(fake, tmp_path):
    destination(fake)
    run = two_files(tmp_path, {"x": {"use": "x", "delivery": "direct"}})
    first = cli("upload", str(run), "--json")
    assert first.exit_code == 0
    metadata = run / "_run_metadata.json"
    run_data = json.loads(metadata.read_text())
    run_data["paramify"]["x"]["delivery"] = "auto"
    metadata.write_text(json.dumps(run_data))
    fake.calls.clear()
    code, result = strict(run)
    assert code == 1 and "already uploaded directly" in str(result)
    assert not writes(fake)


def test_open_batch_resume_rechecks_request_before_upload(fake, tmp_path):
    _, request = destination(fake)
    run = two_files(tmp_path)
    fake.fail_upload("b.json", 503)
    first = api.upload_run(run, Path.cwd(), current_request_only=True)
    assert not first["ok"] and fake._batches[0]["artifactRequestId"] == request.id
    assert fake._batches[0]["status"] == "OPEN"
    fake.calls.clear()

    def close(event):
        if event["event"] == "plan":
            fake._requests[-1]["status"] = "CLOSED"

    second = api.upload_run(run, Path.cwd(), current_request_only=True, on_event=close)
    assert not second["ok"] and not writes(fake)


@pytest.mark.parametrize("option", ["--dry-run", "--with-validators"])
def test_incompatible_options_fail_without_workspace_writes(fake, tmp_path, option):
    code, result = strict(two_files(tmp_path), option)
    assert code == 1 and option in str(result)
    assert not writes(fake)

@pytest.mark.parametrize(("closed_after", "uploaded"), [("a.json", 1), ("b.json", 2)])
def test_request_closes_during_upload_and_leaves_batch_unsubmitted(fake, tmp_path, closed_after, uploaded):
    destination(fake)
    run = two_files(tmp_path)

    def close(event):
        if event["event"] == "upload_file" and event["file"] == closed_after:
            fake._requests[-1]["status"] = "CLOSED"

    result = api.upload_run(run, Path.cwd(), current_request_only=True, on_event=close)
    assert not result["ok"] and not submits(fake)
    assert len(fake._artifacts) == uploaded
    assert fake._batches[0]["status"] == "OPEN"
    assert result["entries"]["x"]["state"] == "held"

"""Tests for the issue-report uploader (uploaders/paramify_issues/uploader.py).

Like the evidence uploader this pushes real customer data, so we mock ONLY the
HTTP boundary and let the uploader's own logic run. Four behaviors get the most
attention because they are the ones that cause damage rather than an error:

  - **the bytes.** The multipart body must carry the file exactly as it is on
    disk. A parse-and-rewrite would produce a file Paramify's intake can still
    open but reads differently, which is worse than a rejection.
  - **the dedup log.** Intake adds an artifact every time and there is no way to
    list what a cycle holds, so the local log is the only thing that makes a
    re-run safe. If it stops being honoured, every re-run doubles the issues.
  - **one process call per assessment, naming exactly this run's artifacts.**
    The bare form sweeps whatever else is unprocessed on the cycle.
  - **the close.** Closing auto-closes every open issue the cycle never saw, so
    a close after a partial run marks real issues resolved. PROCESS_CLOSE is sent
    only for `after_run` and a run in which every target succeeded and uploaded.

Mirrors tests/test_uploader.py, including loading the module by path (the CLI
loads it that way; it is not an importable package).
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from framework.paramify import pipelines as uploader_pipelines
from framework.paramify.client import Client
from framework.paramify.pipelines import Pipelines

REPO_ROOT = Path(__file__).resolve().parent.parent
_UPLOADER_PATH = REPO_ROOT / "uploaders" / "paramify_issues" / "uploader.py"
_spec = importlib.util.spec_from_file_location("issues_uploader_under_test", _UPLOADER_PATH)
uploader = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(uploader)

ASSESSMENT = "123e4567-e89b-12d3-a456-426614174000"
OTHER = "99999999-9999-4999-8999-999999999999"
# CRLF, a BOM and a trailing space: all survive a byte copy, none survive a
# parse-and-rewrite.
RAW_CSV = b"\xef\xbb\xbfPlugin ID,Severity\r\n19506,Info \r\n"
COUNTS = {"recordsProcessed": 1, "issuesCreated": 1, "issuesUpdated": 0,
          "issuesSeenClosed": 0, "issuesCreatedAndClosed": 0, "issuesExcuseClosed": 0}


# --------------------------------------------------------------------------- #
# A fake at the pipelines boundary (the HTTP shape is tested in
# tests/test_paramify_pipelines.py)
# --------------------------------------------------------------------------- #

class FakeClient:
    """Drop-in for framework.paramify.pipelines.Pipelines at the upload_run level,
    with a fake clock: each sleep advances it, none blocks.

    `job_statuses`: the statuses successive polls of each job report, last one
    repeated. Default: COMPLETED on the first poll.
    """

    def __init__(self, *, fail_files=(), raise_on=None, process_error=None,
                 job_statuses=None, job_extra=None, id_suffix="", cycles=None):
        self.id_suffix = id_suffix
        # None: the cycle lookup fails, as it does for a key that cannot read cycles.
        self.cycles = cycles
        self.fail_files = set(fail_files)
        self.raise_on = raise_on or {}
        self.process_error = process_error
        self.job_statuses = list(job_statuses or [uploader.JOB_COMPLETED])
        self.job_extra = job_extra or {}
        self.sent = []
        self.processed = []
        self.polls = 0
        self.clock = 0.0

    def now(self):
        return self.clock

    def sleep(self, seconds):
        self.clock += seconds

    def intake(self, assessment_id, filename, content, content_type, meta):
        if filename in self.raise_on:
            raise self.raise_on[filename]
        if filename in self.fail_files:
            raise uploader.PipelineError(f"HTTP 500 on {filename}")
        self.sent.append({
            "assessment_id": assessment_id, "file": filename, "content": content,
            "content_type": content_type, "meta": meta,
        })
        return {"id": f"art-{assessment_id[:4]}-{filename}{self.id_suffix}"}

    def process(self, assessment_id, artifact_ids, operation):
        if self.process_error:
            raise self.process_error
        self.processed.append({"assessment_id": assessment_id,
                               "artifact_ids": list(artifact_ids), "operation": operation})
        return {"id": f"job-{len(self.processed)}", "status": "QUEUED",
                "type": operation, "cycleId": "cyc-1"}

    def list_cycles(self, assessment_id):
        if self.cycles is None:
            raise uploader.AccessDenied("HTTP 403 on list cycles")
        return self.cycles

    def get_job(self, job_id):
        i = min(self.polls, len(self.job_statuses) - 1)
        self.polls += 1
        status = self.job_statuses[i]
        job = {"id": job_id, "status": status, "type": "PROCESS",
               "counts": COUNTS if status == uploader.JOB_COMPLETED else None,
               "error": None, "blockedByJobId": None}
        job.update(self.job_extra)
        return job


def make_run(tmp_path, reports, *, run_id="RID", invocations="derive", close_cycle="never", skipped=()) -> Path:
    """Build a run dir with an issue-reports/ subdir and a sidecar index.

    `reports` is a list of dicts: {name, body?, assessment_id?, status?, format?,
    close_cycle?, fetcher_name?}. `invocations`: "derive" builds one per report
    (the common case), None writes a 1.0 sidecar with no invocations, or a list
    of extra invocation dicts appended to the derived ones. `skipped`: the scans
    that did not run, or None for a 1.1 sidecar without that list.
    """
    run_dir = tmp_path / f"run-{run_id}"
    reports_dir = run_dir / "issue-reports"
    reports_dir.mkdir(parents=True)
    records, invs = [], []
    for spec in reports:
        name = spec["name"]
        body = spec.get("body", RAW_CSV)
        if spec.get("on_disk", True):
            (reports_dir / name).write_bytes(body)
        status = spec.get("status", "success")
        aid = spec.get("assessment_id", ASSESSMENT)
        policy = spec.get("close_cycle", close_cycle)
        records.append({
            "file": name,
            "fetcher_name": spec.get("fetcher_name", "t_scan"),
            "fetcher_version": "0.1.0",
            "run_id": run_id,
            "target": spec.get("target"),
            "collected_at": spec.get("collected_at", "2026-07-01T00:00:00Z"),
            "status": status,
            "exit_code": 0 if status == "success" else 1,
            "format": spec.get("format", "csv"),
            "title": spec.get("title", name),
            "assessment_id": aid,
            "assessment_name": "Monthly Scan",
            "close_cycle": policy,
            "assessment_type": "VULNERABILITY",
            "sha256": "deadbeef",
            "bytes": len(body),
        })
        invs.append({"fetcher_name": spec.get("fetcher_name", "t_scan"),
                     "target": spec.get("target"), "status": status,
                     "exit_code": 0 if status == "success" else 1, "files": [name],
                     "assessment_id": aid, "close_cycle": policy})
    index = {"schema_version": "1.1", "run_id": run_id, "reports": records}
    if invocations is None:
        # A real 1.0 sidecar predates close_cycle too.
        index["schema_version"] = "1.0"
        for record in records:
            del record["close_cycle"]
    else:
        index["invocations"] = invs + (invocations if isinstance(invocations, list) else [])
        if skipped is not None:
            index.update(schema_version="1.2", skipped=list(skipped))
    (reports_dir / "_issue_reports.json").write_text(json.dumps(index))
    return run_dir


def run_upload(run_dir, client=None, *, config=None, dry_run=False, force=False,
               wait=True, on_event=None, wait_timeout=None):
    """upload_run with the pipelines injected and a token/base_url that pass the guards."""
    return uploader.upload_run(
        run_dir, config=config, token="t", base_url="https://example.test/api/v0",
        dry_run=dry_run, force=force, wait=wait, on_event=on_event,
        wait_timeout=wait_timeout, pipelines=client,
    )


def read_log(run_dir):
    return json.loads((run_dir / "issue-reports" / "_intake_log.json").read_text())


# --------------------------------------------------------------------------- #
# The bytes on the wire
# --------------------------------------------------------------------------- #

def test_file_is_read_from_disk_unchanged(tmp_path):
    """The property the whole feature exists to preserve, asserted through
    upload_run so the read itself is under test.

    RAW_CSV carries CRLF and a BOM on purpose: reading it as text (universal
    newlines) and re-encoding silently rewrites the line endings, producing a file
    intake still accepts but reads differently. Asserting on bytes handed to the
    client would miss that — the read has to be in the path.
    """
    run_dir = make_run(tmp_path, [{"name": "scan.csv", "body": RAW_CSV}])
    client = FakeClient()
    run_upload(run_dir, client)
    assert client.sent[0]["content"] == RAW_CSV, "the report was altered before upload"


def test_effective_date_is_the_collection_time_not_now(tmp_path):
    """It no longer picks a cycle, but it is still the date the scan describes."""
    run_dir = make_run(tmp_path, [{"name": "scan.csv", "collected_at": "2026-02-15T00:00:00Z"}])
    client = FakeClient()
    run_upload(run_dir, client)
    assert client.sent[0]["meta"]["effectiveDate"] == "2026-02-15T00:00:00Z"


@pytest.mark.parametrize("fmt,expected", [
    ("csv", "text/csv"),
    ("json", "application/json"),
    ("xml", "application/xml"),
    ("nessus", "application/xml"),
])
def test_content_type_per_format(tmp_path, fmt, expected):
    run_dir = make_run(tmp_path, [{"name": f"scan.{fmt}", "format": fmt}])
    client = FakeClient()
    run_upload(run_dir, client)
    assert client.sent[0]["content_type"] == expected


def test_unintakeable_format_is_an_error_not_a_guess(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "scan.html", "format": "html"}])
    client = FakeClient()
    summary = run_upload(run_dir, client)
    assert summary["errors"] == 1
    assert client.sent == []
    assert "html" in summary["results"][0]["reason"]


# --------------------------------------------------------------------------- #
# One process call per assessment
# --------------------------------------------------------------------------- #

def test_one_process_call_per_assessment_naming_exactly_its_artifacts(tmp_path):
    """Three framework CSVs for one assessment: three uploads, ONE job."""
    run_dir = make_run(tmp_path, [
        {"name": "a.csv"}, {"name": "b.csv"}, {"name": "c.csv"},
        {"name": "other.csv", "assessment_id": OTHER},
    ])
    client = FakeClient()
    summary = run_upload(run_dir, client)
    assert summary["ok"], summary
    assert len(client.processed) == 2
    by_aid = {p["assessment_id"]: p["artifact_ids"] for p in client.processed}
    assert by_aid[ASSESSMENT] == [f"art-{ASSESSMENT[:4]}-{n}" for n in ("a.csv", "b.csv", "c.csv")]
    assert by_aid[OTHER] == [f"art-{OTHER[:4]}-other.csv"]


def test_job_counts_reach_the_summary(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    summary = run_upload(run_dir, FakeClient())
    [entry] = summary["assessments"]
    assert entry["job"]["status"] == "COMPLETED"
    assert entry["job"]["counts"] == COUNTS
    assert entry["operation"] == "PROCESS"


def test_no_process_call_when_nothing_uploaded(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    client = FakeClient(fail_files={"scan.csv"})
    run_upload(run_dir, client)
    assert client.processed == []


# --------------------------------------------------------------------------- #
# The close
# --------------------------------------------------------------------------- #

def test_after_run_on_a_complete_run_processes_and_closes(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "a.csv"}, {"name": "b.csv"}], close_cycle="after_run")
    client = FakeClient()
    summary = run_upload(run_dir, client)
    assert [p["operation"] for p in client.processed] == ["PROCESS_CLOSE"]
    assert summary["assessments"][0]["close_skipped"] is None


def test_never_only_processes(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "a.csv"}], close_cycle="never")
    client = FakeClient()
    run_upload(run_dir, client)
    assert [p["operation"] for p in client.processed] == ["PROCESS"]


def test_a_failed_target_that_wrote_nothing_blocks_the_close(tmp_path):
    """The case invocation records exist for: the failed framework has no report
    record at all, and closing would auto-close every one of its issues."""
    run_dir = make_run(
        tmp_path, [{"name": "fw1.csv"}, {"name": "fw2.csv"}], close_cycle="after_run",
        invocations=[{"fetcher_name": "t_scan", "target": {"framework": "fw3"},
                      "status": "failed", "exit_code": 1, "files": [],
                      "assessment_id": ASSESSMENT, "close_cycle": "after_run"}],
    )
    client = FakeClient()
    summary = run_upload(run_dir, client)
    assert [p["operation"] for p in client.processed] == ["PROCESS"]
    reason = summary["assessments"][0]["close_skipped"]
    assert "1 target(s) failed" in reason and "t_scan[fw3]" in reason


def test_a_scan_that_passed_without_a_report_blocks_the_close(tmp_path):
    silent = {"fetcher_name": "t_scan", "target": {"framework": "fw3"}, "status": "success", "exit_code": 0,
              "files": [], "assessment_id": ASSESSMENT, "close_cycle": "after_run"}
    client = FakeClient()
    summary = run_upload(make_run(tmp_path, [{"name": "a.csv"}], close_cycle="after_run", invocations=[silent]), client)
    assert [p["operation"] for p in client.processed] == ["PROCESS"]
    assert summary["assessments"][0]["close_skipped"] == "close skipped: 1 scan(s) wrote no report (t_scan[fw3])"


def test_a_scan_that_did_not_run_blocks_only_its_own_assessment(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "a.csv"}, {"name": "b.csv", "assessment_id": OTHER}], close_cycle="after_run",
                       skipped=[{"entry_key": "gone#1", "fetcher_name": "gone", "target": None,
                                 "reason": "not discovered", "assessment_id": ASSESSMENT},
                                {"entry_key": "evidence", "fetcher_name": "evidence", "target": None,
                                 "reason": "not discovered", "assessment_id": None}])
    client = FakeClient()
    summary = run_upload(run_dir, client)
    assert [(p["assessment_id"], p["operation"]) for p in client.processed] == [
        (ASSESSMENT, "PROCESS"), (OTHER, "PROCESS_CLOSE")]
    assert summary["assessments"][0]["close_skipped"] == (
        "close skipped: 1 scan(s) did not run (gone#1: not discovered)")


def test_an_override_says_where_a_scan_that_did_not_run_belongs(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "a.csv"}], close_cycle="after_run", skipped=[
        {"entry_key": "gone", "fetcher_name": "gone", "target": None, "reason": "not discovered", "assessment_id": None}])
    client = FakeClient()
    run_upload(run_dir, client, config={"overrides": {"gone": {"assessment_id": ASSESSMENT}}})
    assert [p["operation"] for p in client.processed] == ["PROCESS"]


def test_a_run_without_the_list_of_skipped_scans_never_closes(tmp_path):
    """It was stopped before it ended, or an older version collected it."""
    client = FakeClient()
    summary = run_upload(make_run(tmp_path, [{"name": "a.csv"}], close_cycle="after_run", skipped=None), client)
    assert [p["operation"] for p in client.processed] == ["PROCESS"]
    why = summary["assessments"][0]["close_skipped"]
    assert "check that every scan is there, then close it with `paramify issues close`" in why


def test_a_failed_upload_blocks_the_close(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "a.csv"}, {"name": "b.csv"}], close_cycle="after_run")
    client = FakeClient(fail_files={"b.csv"})
    summary = run_upload(run_dir, client)
    assert client.processed[0]["operation"] == "PROCESS"
    assert client.processed[0]["artifact_ids"] == [f"art-{ASSESSMENT[:4]}-a.csv"]
    assert "not every report" in summary["assessments"][0]["close_skipped"]


def test_a_skipped_failed_collection_blocks_the_close(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "a.csv"}, {"name": "b.csv", "status": "failed"}],
                       close_cycle="after_run")
    client = FakeClient()
    run_upload(run_dir, client)
    assert client.processed[0]["operation"] == "PROCESS"


def test_mixed_policies_on_one_assessment_do_not_close(tmp_path):
    run_dir = make_run(tmp_path, [
        {"name": "a.csv", "fetcher_name": "fa", "close_cycle": "after_run"},
        {"name": "b.csv", "fetcher_name": "fb", "close_cycle": "never"},
    ])
    client = FakeClient()
    summary = run_upload(run_dir, client)
    assert client.processed[0]["operation"] == "PROCESS"
    assert "not after_run for every fetcher" in summary["assessments"][0]["close_skipped"]


def test_an_old_sidecar_never_closes(tmp_path):
    """A 1.0 sidecar cannot show a failed target that wrote nothing — even once
    a policy is supplied for it."""
    run_dir = make_run(tmp_path, [{"name": "a.csv"}], invocations=None)
    client = FakeClient()
    summary = run_upload(run_dir, client,
                         config={"overrides": {"t_scan": {"close_cycle": "after_run"}}})
    assert client.processed[0]["operation"] == "PROCESS"
    assert "paramify issues close" in summary["assessments"][0]["close_skipped"]


def test_missing_close_policy_sends_nothing_for_that_assessment(tmp_path):
    """Checked before upload: an uploaded file sits on the cycle either way."""
    run_dir = make_run(tmp_path, [
        {"name": "a.csv", "close_cycle": None},
        {"name": "b.csv", "assessment_id": OTHER},
    ])
    client = FakeClient()
    summary = run_upload(run_dir, client)
    assert [s["file"] for s in client.sent] == ["b.csv"]
    assert summary["errors"] == 1
    assert "--close-cycle" in summary["results"][0]["reason"]


def test_override_can_set_the_policy(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "a.csv", "close_cycle": None}])
    client = FakeClient()
    run_upload(run_dir, client, config={"overrides": {"t_scan": {"close_cycle": "never"}}})
    assert client.processed[0]["operation"] == "PROCESS"


# --------------------------------------------------------------------------- #
# Waiting on the job
# --------------------------------------------------------------------------- #

def test_a_failed_job_fails_the_run(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    client = FakeClient(job_statuses=["IN_PROGRESS", "FAILED"],
                        job_extra={"error": "preset mapping broke"})
    summary = run_upload(run_dir, client)
    assert not summary["ok"]
    assert summary["jobs_failed"] == 1
    assert summary["assessments"][0]["job"]["error"] == "preset mapping broke"


def test_a_blocked_job_is_reported_not_waited_on(tmp_path):
    """It cannot move until a person retries or cancels the blocker."""
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    client = FakeClient(job_statuses=["QUEUED"], job_extra={"blockedByJobId": "job-old"})
    summary = run_upload(run_dir, client)
    assert client.polls == 1
    assert not summary["ok"]
    assert summary["assessments"][0]["job"]["blocked_by"] == "job-old"


def test_a_job_still_running_at_the_cap_times_out(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    client = FakeClient(job_statuses=["IN_PROGRESS"])
    summary = run_upload(run_dir, client, wait_timeout=60)
    assert summary["assessments"][0]["job"]["timed_out"]
    assert not summary["ok"]


def test_no_wait_queues_and_returns(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    client = FakeClient()
    summary = run_upload(run_dir, client, wait=False)
    assert client.polls == 0
    assert summary["ok"]
    assert summary["assessments"][0]["job"]["status"] == "QUEUED"


def test_events_describe_the_job(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    events = []
    run_upload(run_dir, FakeClient(job_statuses=["IN_PROGRESS", "COMPLETED"]),
               on_event=events.append)
    kinds = [e["event"] for e in events]
    assert kinds[:2] == ["upload_start", "upload_file"]
    assert "job_queued" in kinds and "job_complete" in kinds
    assert [e["status"] for e in events if e["event"] == "job_status"] == ["IN_PROGRESS", "COMPLETED"]
    assert kinds[-1] == "upload_complete"


class PerJobClient(FakeClient):
    """FakeClient whose jobs each report their own statuses: `by_job` maps a job
    id to the statuses its successive polls report, last one repeated."""

    def __init__(self, by_job, **kw):
        super().__init__(**kw)
        self.by_job = {k: list(v) for k, v in by_job.items()}
        self.job_polls = {}

    def get_job(self, job_id):
        n = self.job_polls.get(job_id, 0)
        self.job_polls[job_id] = n + 1
        self.polls += 1
        statuses = self.by_job[job_id]
        status = statuses[min(n, len(statuses) - 1)]
        return {"id": job_id, "status": status, "type": "PROCESS",
                "counts": COUNTS if status == uploader.JOB_COMPLETED else None,
                "error": None, "blockedByJobId": None}


def test_every_assessment_is_queued_before_any_job_is_waited_on(tmp_path):
    """Jobs on different assessments run independently, so the second
    assessment's reports are sent without waiting for the first one's job."""
    run_dir = make_run(tmp_path, [{"name": "a.csv"}, {"name": "b.csv", "assessment_id": OTHER}])
    client = PerJobClient({"job-1": ["IN_PROGRESS", "COMPLETED"],
                           "job-2": ["IN_PROGRESS", "COMPLETED"]})
    events = []
    summary = run_upload(run_dir, client, on_event=events.append)
    kinds = [e["event"] for e in events]
    assert summary["ok"]
    assert max(i for i, k in enumerate(kinds) if k in ("upload_file", "job_queued")) \
        < min(i for i, k in enumerate(kinds) if k == "job_status")
    assert sorted(e["job_id"] for e in events if e["event"] == "job_complete") == ["job-1", "job-2"]
    # Both jobs finish on the second poll, so the wait is one poll interval, not two.
    assert client.clock == uploader_pipelines._POLL_FIRST


def test_the_wait_takes_as_long_as_the_slowest_job(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "a.csv"}, {"name": "b.csv", "assessment_id": OTHER}])
    client = PerJobClient({"job-1": ["COMPLETED"],
                           "job-2": ["IN_PROGRESS", "IN_PROGRESS", "COMPLETED"]})
    events = []
    summary = run_upload(run_dir, client, on_event=events.append)
    assert summary["ok"]
    # The finished job is not polled again while the slow one runs.
    assert client.job_polls == {"job-1": 1, "job-2": 3}
    assert [e["job_id"] for e in events if e["event"] == "job_complete"] == ["job-1", "job-2"]


def test_each_job_is_logged_as_soon_as_it_settles(tmp_path):
    """A run killed while a slow job is still running must already have the
    fast job's outcome on disk."""
    run_dir = make_run(tmp_path, [{"name": "a.csv"}, {"name": "b.csv", "assessment_id": OTHER}])
    client = PerJobClient({"job-1": ["COMPLETED"], "job-2": ["IN_PROGRESS", "COMPLETED"]})
    on_disk = {}

    def on_event(ev):
        # job_complete comes just before that job's save, so at the slow job's
        # event the log shows what the fast job's save wrote.
        if ev["event"] == "job_complete" and ev["job_id"] == "job-2":
            on_disk.update(read_log(run_dir)["jobs"])

    run_upload(run_dir, client, on_event=on_event)
    assert on_disk[ASSESSMENT][-1]["status"] == "COMPLETED"
    assert on_disk[OTHER][-1]["status"] == "QUEUED"
    assert read_log(run_dir)["jobs"][OTHER][-1]["status"] == "COMPLETED"


def test_a_failed_job_on_one_assessment_does_not_hide_the_other(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "a.csv"}, {"name": "b.csv", "assessment_id": OTHER}])
    client = PerJobClient({"job-1": ["IN_PROGRESS", "FAILED"], "job-2": ["COMPLETED"]})
    summary = run_upload(run_dir, client)
    assert summary["jobs_failed"] == 1
    by_aid = {a["assessment_id"]: a["job"]["status"] for a in summary["assessments"]}
    assert by_aid == {ASSESSMENT: "FAILED", OTHER: "COMPLETED"}


def test_jobs_already_queued_are_waited_on_after_a_halt(tmp_path):
    """A workspace-wide refusal stops the sends, not the wait on what is queued."""
    run_dir = make_run(tmp_path, [{"name": "a.csv"}, {"name": "b.csv", "assessment_id": OTHER}])
    client = PerJobClient({"job-1": ["IN_PROGRESS", "COMPLETED"]},
                          raise_on={"b.csv": uploader.IntakeNotEnabled("intake is off")})
    summary = run_upload(run_dir, client)
    assert summary["halted"]
    assert summary["assessments"][0]["job"]["status"] == "COMPLETED"


def test_jobs_with_no_id_are_each_recorded_as_failed(tmp_path):
    """A process reply that is not JSON leaves no job id; two of them must not
    collapse into one entry and drop an assessment."""
    class Bodyless(FakeClient):
        def process(self, assessment_id, artifact_ids, operation):
            super().process(assessment_id, artifact_ids, operation)
            return {}

    run_dir = make_run(tmp_path, [{"name": "a.csv"}, {"name": "b.csv", "assessment_id": OTHER}])
    client = Bodyless()
    events = []
    summary = run_upload(run_dir, client, on_event=events.append)
    assert summary["jobs_failed"] == 2 and not summary["ok"]
    assert all("no job id" in a["job"]["poll_error"] for a in summary["assessments"])
    assert sorted(e["assessment_id"] for e in events if e["event"] == "job_complete") == sorted([ASSESSMENT, OTHER])
    assert client.polls == 0


def test_a_job_still_running_at_the_timeout_fails_the_run(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "a.csv"}, {"name": "b.csv", "assessment_id": OTHER}])
    client = PerJobClient({"job-1": ["IN_PROGRESS"], "job-2": ["COMPLETED"]})
    summary = run_upload(run_dir, client, wait_timeout=60)
    by_aid = {a["assessment_id"]: a["job"] for a in summary["assessments"]}
    assert by_aid[ASSESSMENT]["timed_out"] is True and "timed_out" not in by_aid[OTHER]
    assert summary["jobs_failed"] == 1 and not summary["ok"]


def test_a_poll_error_marks_only_that_assessments_job(tmp_path):
    class OneUnreadable(PerJobClient):
        def get_job(self, job_id):
            if job_id == "job-1":
                raise uploader.PipelineError("read job failed (HTTP 500)")
            return super().get_job(job_id)

    run_dir = make_run(tmp_path, [{"name": "a.csv"}, {"name": "b.csv", "assessment_id": OTHER}])
    summary = run_upload(run_dir, OneUnreadable({"job-2": ["IN_PROGRESS", "COMPLETED"]}))
    by_aid = {a["assessment_id"]: a["job"] for a in summary["assessments"]}
    assert "HTTP 500" in by_aid[ASSESSMENT]["poll_error"]
    assert by_aid[OTHER]["status"] == "COMPLETED" and "poll_error" not in by_aid[OTHER]
    assert summary["jobs_failed"] == 1


def test_jobs_queued_before_a_crash_are_still_waited_on(tmp_path, monkeypatch):
    run_dir = make_run(tmp_path, [{"name": "a.csv"}, {"name": "b.csv", "assessment_id": OTHER}])
    client = PerJobClient({"job-1": ["IN_PROGRESS", "COMPLETED"]})
    real, calls = uploader.close_decision, []

    def close_decision(*args, **kw):
        calls.append(1)
        if len(calls) == 2:
            raise RuntimeError("runner bug")
        return real(*args, **kw)

    monkeypatch.setattr(uploader, "close_decision", close_decision)
    with pytest.raises(RuntimeError, match="runner bug"):
        run_upload(run_dir, client)
    assert read_log(run_dir)["jobs"][ASSESSMENT][-1]["status"] == "COMPLETED"


# --------------------------------------------------------------------------- #
# Dedup and resume — the only thing making a re-run safe
# --------------------------------------------------------------------------- #

def test_second_run_does_not_re_upload_or_re_process(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    first = FakeClient()
    assert run_upload(run_dir, first)["uploaded"] == 1

    second = FakeClient()
    summary = run_upload(run_dir, second)
    assert summary["uploaded"] == 0
    assert summary["skipped_duplicate"] == 1
    assert second.sent == [], "a re-run would have duplicated every issue in the report"
    assert second.processed == [], "a re-run queued a second job over the same artifacts"


def test_a_run_that_died_before_processing_processes_on_re_run(tmp_path):
    """Uploaded, then the process call failed: the re-run sends nothing new and
    processes what is already on the cycle."""
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    summary = run_upload(run_dir, FakeClient(process_error=uploader.PipelineError("HTTP 500")))
    assert not summary["ok"]
    assert "could not queue processing" in summary["assessments"][0]["error"]

    second = FakeClient()
    summary = run_upload(run_dir, second)
    assert second.sent == []
    assert second.processed[0]["artifact_ids"] == [f"art-{ASSESSMENT[:4]}-scan.csv"]
    assert summary["ok"]


def test_a_re_run_finishes_waiting_on_a_job_it_left_running(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    run_upload(run_dir, FakeClient(), wait=False)
    second = FakeClient()
    summary = run_upload(run_dir, second)
    assert second.processed == []
    assert second.polls >= 1
    assert summary["assessments"][0]["job"]["status"] == "COMPLETED"


def test_force_reuploads_and_reprocesses(tmp_path):
    """--force is the supported way to re-send; deleting the log would also
    re-send every other file in the run."""
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    run_upload(run_dir, FakeClient())
    second = FakeClient(id_suffix="-2")  # every intake creates a new artifact
    summary = run_upload(run_dir, second, force=True)
    assert summary["uploaded"] == 1
    assert len(second.sent) == 1 and second.sent[0]["content"] == RAW_CSV
    assert len(second.processed) == 1


def test_intake_log_is_written_per_file(tmp_path):
    """Written after each file, not once at the end: a batch that dies halfway
    through must not re-send what it already sent."""
    run_dir = make_run(tmp_path, [{"name": "a.csv"}, {"name": "b.csv"}])
    client = FakeClient(raise_on={"b.csv": uploader.IntakeNotEnabled("off (HTTP 501)")})
    run_upload(run_dir, client)
    keys = list(read_log(run_dir)["uploaded"])
    assert len(keys) == 1 and keys[0].endswith("|a.csv")


def test_the_log_records_the_job(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    run_upload(run_dir, FakeClient())
    [job] = read_log(run_dir)["jobs"][ASSESSMENT]
    assert job["job_id"] == "job-1"
    assert job["status"] == "COMPLETED"
    assert job["artifact_ids"] == [f"art-{ASSESSMENT[:4]}-scan.csv"]


def test_a_different_assessment_is_not_a_duplicate(tmp_path):
    """Pointing the manifest at another assessment and re-running should send the
    report again — a different destination is not a duplicate."""
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    run_upload(run_dir, FakeClient())
    client = FakeClient()
    summary = run_upload(run_dir, client, config={"overrides": {"t_scan": {"assessment_id": OTHER}}})
    assert summary["uploaded"] == 1
    assert client.sent[0]["assessment_id"] == OTHER


def test_dry_run_sends_nothing_and_writes_no_log(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}], close_cycle="after_run")
    client = FakeClient()
    events = []
    summary = run_upload(run_dir, client, dry_run=True, on_event=events.append)
    assert client.sent == [] and client.processed == []
    assert summary["results"][0]["outcome"] == "would_upload"
    assert not (run_dir / "issue-reports" / "_intake_log.json").exists()
    [plan] = [e for e in events if e["event"] == "process_plan"]
    assert plan["operation"] == "PROCESS_CLOSE" and plan["artifacts"] == 1


def test_dry_run_predicts_duplicates(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "a.csv"}, {"name": "b.csv"}])
    run_upload(run_dir, FakeClient(raise_on={"b.csv": uploader.IntakeNotEnabled("off")}))

    client = FakeClient()
    summary = run_upload(run_dir, client, dry_run=True)
    assert client.sent == [], "a dry-run still sends nothing"
    outcomes = {r["file"]: r["outcome"] for r in summary["results"]}
    assert outcomes == {"a.csv": "skipped_duplicate", "b.csv": "would_upload"}


def test_dry_run_survives_a_corrupt_log(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    (run_dir / "issue-reports" / "_intake_log.json").write_text("{not json")
    summary = run_upload(run_dir, FakeClient(), dry_run=True)
    assert summary["results"][0]["outcome"] == "would_upload"


def test_corrupt_intake_log_refuses_rather_than_re_uploading(tmp_path):
    """Treating an unreadable log as empty would silently duplicate everything."""
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    (run_dir / "issue-reports" / "_intake_log.json").write_text("{not json")
    with pytest.raises(ValueError, match="already intaken"):
        run_upload(run_dir, FakeClient())


def test_the_intake_log_is_never_written_through_a_link(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    outside = tmp_path / "outside.json"
    outside.write_text('{"keep": true}')
    log = run_dir / "issue-reports" / "_intake_log.json"
    log.symlink_to(outside)
    assert run_upload(run_dir, FakeClient())["uploaded"] == 1
    assert outside.read_text() == '{"keep": true}'
    assert not log.is_symlink() and len(read_log(run_dir)["uploaded"]) == 1


def test_a_run_directory_reached_through_a_link_keeps_its_intake_log(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    latest = tmp_path / "latest"
    latest.symlink_to(run_dir, target_is_directory=True)
    assert run_upload(latest, FakeClient())["uploaded"] == 1
    assert run_upload(run_dir, FakeClient())["skipped_duplicate"] == 1


# --------------------------------------------------------------------------- #
# Failure handling
# --------------------------------------------------------------------------- #

def test_missing_assessment_is_reported_with_the_fix(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "scan.csv", "assessment_id": None}])
    client = FakeClient()
    summary = run_upload(run_dir, client)
    assert summary["errors"] == 1
    assert client.sent == []
    assert "assessments select" in summary["results"][0]["reason"]


@pytest.mark.parametrize("error", [
    uploader.IntakeNotEnabled("off (HTTP 501)"),
    uploader.AccessDenied("no View Pipelines (HTTP 403)"),
])
def test_workspace_wide_errors_halt_the_batch(tmp_path, error):
    """Every remaining report would fail the same way, so it stops once."""
    run_dir = make_run(tmp_path, [
        {"name": "a.csv"}, {"name": "b.csv"}, {"name": "c.csv", "assessment_id": OTHER},
    ])
    client = FakeClient(raise_on={"a.csv": error})
    summary = run_upload(run_dir, client)
    assert len(summary["results"]) == 1, "the batch kept going"
    assert "halted" in summary and not summary["ok"]
    assert client.processed == []


def test_a_refused_assessment_stops_only_that_assessment(tmp_path):
    """A 400 (no preset) or 404 is about the assessment: its other files would be
    refused the same way, but another assessment may be fine."""
    run_dir = make_run(tmp_path, [
        {"name": "a.csv"}, {"name": "b.csv"}, {"name": "c.csv", "assessment_id": OTHER},
    ])
    client = FakeClient(raise_on={"a.csv": uploader.AssessmentRefused("no preset (HTTP 400)")})
    summary = run_upload(run_dir, client)
    assert [s["file"] for s in client.sent] == ["c.csv"]
    outcomes = {r["file"]: r.get("reason") or r.get("error") for r in summary["results"]}
    assert "not sent" in outcomes["b.csv"]
    assert [p["assessment_id"] for p in client.processed] == [OTHER]


def test_one_failed_report_does_not_abort_the_batch(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "a.csv"}, {"name": "b.csv"}, {"name": "c.csv"}])
    client = FakeClient(fail_files={"b.csv"})
    summary = run_upload(run_dir, client)
    assert summary["uploaded"] == 2
    assert summary["errors"] == 1
    assert [s["file"] for s in client.sent] == ["a.csv", "c.csv"]
    assert not summary["ok"]


def test_failed_collection_is_skipped_by_default(tmp_path):
    """Opposite default to the evidence uploader, deliberately: a partial scan
    file is parsed into issues, and findings absent from it read as resolved."""
    run_dir = make_run(tmp_path, [{"name": "scan.csv", "status": "failed"}])
    client = FakeClient()
    summary = run_upload(run_dir, client)
    assert summary["skipped_failed"] == 1
    assert client.sent == []


def test_failed_collection_can_be_opted_in_but_never_closes(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "scan.csv", "status": "failed"}],
                       close_cycle="after_run")
    client = FakeClient()
    summary = run_upload(run_dir, client, config={"skip_failed": False})
    assert summary["uploaded"] == 1
    assert client.processed[0]["operation"] == "PROCESS"


def test_oversized_report_is_one_clear_error_not_an_oom(tmp_path, monkeypatch):
    """requests buffers the whole multipart body, so an enormous export would be
    an OOM kill partway through a batch. It is refused with a message instead,
    and the siblings still go."""
    run_dir = make_run(tmp_path, [{"name": "huge.csv"}, {"name": "small.csv"}])
    monkeypatch.setattr(uploader, "_MAX_REPORT_BYTES", 10)  # RAW_CSV is larger
    (run_dir / "issue-reports" / "small.csv").write_bytes(b"x")
    client = FakeClient()
    summary = run_upload(run_dir, client)
    outcomes = {r["file"]: r["outcome"] for r in summary["results"]}
    assert outcomes == {"huge.csv": "error", "small.csv": "uploaded"}
    reason = next(r["reason"] for r in summary["results"] if r["file"] == "huge.csv")
    assert "exceeds" in reason and "streaming" in reason


def test_report_listed_but_missing_from_disk_is_an_error(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "gone.csv", "on_disk": False}])
    summary = run_upload(run_dir, FakeClient())
    assert summary["errors"] == 1
    assert "not on disk" in summary["results"][0]["reason"]


def test_run_with_no_sidecar_is_refused_clearly(tmp_path):
    run_dir = tmp_path / "run-empty"
    run_dir.mkdir()
    with pytest.raises(ValueError, match="collected no issue reports"):
        run_upload(run_dir, FakeClient())


def test_https_is_required_before_the_token_can_leave(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    with pytest.raises(ValueError, match="https"):
        uploader.upload_run(run_dir, token="t", base_url="http://evil.example.com/api/v0")


def test_localhost_may_use_http(tmp_path):
    """So a local stub server works, matching the evidence uploader's exemption."""
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    summary = uploader.upload_run(run_dir, token="t", base_url="http://localhost:8080/api/v0",
                                  pipelines=FakeClient())
    assert summary["ok"]


# --------------------------------------------------------------------------- #
# Earlier jobs of the same run
# --------------------------------------------------------------------------- #

def _first_attempt(tmp_path):
    """a uploads and its job fails; b fails to upload. Policy after_run."""
    run_dir = make_run(tmp_path, [{"name": "a.csv"}, {"name": "b.csv"}], close_cycle="after_run")
    run_upload(run_dir, FakeClient(fail_files={"b.csv"}, job_statuses=["FAILED"]))
    return run_dir


def test_a_failed_earlier_job_blocks_the_close(tmp_path):
    """The close covers the whole cycle: closing while a's job has not completed
    auto-closes every issue only a reported."""
    run_dir = _first_attempt(tmp_path)
    # re-read of job-1 still FAILED, then the new job completes
    client = FakeClient(job_statuses=["FAILED", "COMPLETED"], id_suffix="")
    summary = run_upload(run_dir, client)
    [proc] = client.processed
    assert proc["operation"] == "PROCESS"
    assert proc["artifact_ids"] == [f"art-{ASSESSMENT[:4]}-b.csv"], "a is left to its retry"
    assert "earlier job" in summary["assessments"][0]["close_skipped"]


def test_a_cancelled_earlier_job_releases_its_artifacts(tmp_path):
    """Cancelled means never processed, so a is queued again with b — and with
    every file now in one job, the close is allowed."""
    run_dir = _first_attempt(tmp_path)
    client = FakeClient(job_statuses=["CANCELLED", "COMPLETED"])
    run_upload(run_dir, client)
    [proc] = client.processed
    assert sorted(proc["artifact_ids"]) == sorted(
        [f"art-{ASSESSMENT[:4]}-a.csv", f"art-{ASSESSMENT[:4]}-b.csv"]
    )
    assert proc["operation"] == "PROCESS_CLOSE"


def test_a_retried_earlier_job_that_completed_allows_the_close(tmp_path):
    run_dir = _first_attempt(tmp_path)
    client = FakeClient(job_statuses=["COMPLETED"])
    run_upload(run_dir, client)
    assert client.processed[0]["operation"] == "PROCESS_CLOSE"


def test_no_wait_rerun_reports_the_job_still_queued(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    run_upload(run_dir, FakeClient(), wait=False)
    events = []
    summary = run_upload(run_dir, FakeClient(job_statuses=["QUEUED"]), wait=False,
                         on_event=events.append)
    [skip] = [e for e in events if e["event"] == "process_skipped"]
    assert "already queued as job job-1 (QUEUED)" in skip["reason"]
    assert summary["ok"]
    assert summary["assessments"][0]["job"]["status"] == "QUEUED"


def test_rerun_reports_an_earlier_job_that_failed(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    run_upload(run_dir, FakeClient(job_statuses=["FAILED"]))
    summary = run_upload(run_dir, FakeClient(job_statuses=["FAILED"]))
    assert not summary["ok"]
    assert summary["assessments"][0]["job"]["status"] == "FAILED"


# --------------------------------------------------------------------------- #
# Path containment: the index is untrusted input
# --------------------------------------------------------------------------- #

SECRET = b"API_TOKEN=hunter2-do-not-upload\n"


def _outside_file(tmp_path):
    outside = tmp_path / "outside" / "secrets.env"
    outside.parent.mkdir()
    outside.write_bytes(SECRET)
    return outside


def _assert_never_sent(client):
    """0 bytes of the outside file reached the (mock) Paramify."""
    assert not any(SECRET in item["content"] for item in client.sent)


def test_a_symlink_to_a_file_outside_the_run_is_not_uploaded(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}, {"name": "ok.csv"}])
    link = run_dir / "issue-reports" / "scan.csv"
    link.unlink()
    link.symlink_to(_outside_file(tmp_path))

    client = FakeClient()
    summary = run_upload(run_dir, client)

    _assert_never_sent(client)
    assert [s["file"] for s in client.sent] == ["ok.csv"], "the other report still goes"
    outcomes = {r["file"]: r for r in summary["results"]}
    assert outcomes["scan.csv"]["outcome"] == "error"
    assert "symlink" in outcomes["scan.csv"]["reason"]
    assert outcomes["ok.csv"]["outcome"] == "uploaded"


def test_a_symlink_never_reaches_the_http_layer(tmp_path):
    """Same property one level down: the real client's session sees no POST."""
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    link = run_dir / "issue-reports" / "scan.csv"
    link.unlink()
    link.symlink_to(_outside_file(tmp_path))

    class Session:
        headers: dict = {}
        sent: list = []

        def request(self, *args, **kwargs):
            self.sent.append(args)
            raise AssertionError("nothing should reach the HTTP layer")

    session = Session()
    real = Pipelines(Client("t", "https://example.test/api/v0", session=session))
    uploader.upload_run(run_dir, token="t", base_url="https://example.test/api/v0", pipelines=real)
    assert session.sent == []


def _point_index_at(run_dir, target):
    index_path = run_dir / "issue-reports" / "_issue_reports.json"
    index = json.loads(index_path.read_text())
    index["reports"][0]["file"] = target
    index_path.write_text(json.dumps(index))


def test_an_index_entry_that_climbs_out_of_issue_reports_is_not_read(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    outside = _outside_file(tmp_path)
    climbing = "../../outside/secrets.env"
    assert (run_dir / "issue-reports" / climbing).resolve() == outside.resolve()
    _point_index_at(run_dir, climbing)

    client = FakeClient()
    summary = run_upload(run_dir, client)
    assert client.sent == []
    assert summary["results"][0]["outcome"] == "error"
    assert "outside" in summary["results"][0]["reason"]


def test_an_absolute_index_entry_is_not_read(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    _point_index_at(run_dir, str(_outside_file(tmp_path)))
    client = FakeClient()
    summary = run_upload(run_dir, client)
    assert client.sent == []
    assert summary["results"][0]["outcome"] == "error"


def test_a_symlinked_directory_is_not_followed(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    outside = _outside_file(tmp_path)
    (run_dir / "issue-reports" / "linked").symlink_to(outside.parent, target_is_directory=True)
    _point_index_at(run_dir, "linked/secrets.env")

    client = FakeClient()
    run_upload(run_dir, client)
    assert client.sent == []


def test_a_refused_path_blocks_the_close(tmp_path):
    """An unreadable report means the run is incomplete: never PROCESS_CLOSE."""
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}, {"name": "ok.csv"}],
                       close_cycle="after_run")
    link = run_dir / "issue-reports" / "scan.csv"
    link.unlink()
    link.symlink_to(_outside_file(tmp_path))
    client = FakeClient()
    run_upload(run_dir, client)
    assert [p["operation"] for p in client.processed] == ["PROCESS"]


def test_a_symlink_is_refused_in_a_dry_run_too(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    link = run_dir / "issue-reports" / "scan.csv"
    link.unlink()
    link.symlink_to(_outside_file(tmp_path))
    summary = run_upload(run_dir, FakeClient(), dry_run=True)
    assert summary["results"][0]["outcome"] == "error"


# --------------------------------------------------------------------------- #
# A sidecar that had to be restarted can never close the cycle
# --------------------------------------------------------------------------- #

def _flag_cannot_close(run_dir, reason="the earlier _issue_reports.json was unreadable"):
    path = run_dir / "issue-reports" / "_issue_reports.json"
    index = json.loads(path.read_text())
    index["cannot_close"] = reason
    path.write_text(json.dumps(index))


def test_close_decision_refuses_a_run_flagged_cannot_close():
    group = {"policies": {"after_run"}, "invocations": [{"status": "success"}],
             "records": [], "name": None, "cannot_close": "index restarted"}
    operation, why = uploader.close_decision(group, files_ok=True)
    assert operation == "PROCESS"
    assert "close skipped" in why and "index restarted" in why


def test_corrupt_sidecar_dry_run_shows_the_close_skipped(tmp_path):
    """End to end: framework restarts a corrupt sidecar -> uploader previews PROCESS."""
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}], close_cycle="after_run")
    # Control: a healthy after_run run would close.
    events = []
    run_upload(run_dir, FakeClient(), dry_run=True, on_event=events.append)
    assert [e["operation"] for e in events if e["event"] == "process_plan"] == ["PROCESS_CLOSE"]

    _flag_cannot_close(run_dir)
    events = []
    client = FakeClient()
    run_upload(run_dir, client, dry_run=True, on_event=events.append)
    [plan] = [e for e in events if e["event"] == "process_plan"]
    assert plan["operation"] == "PROCESS"
    assert "close skipped" in (plan.get("close_skipped") or "")


def test_a_real_upload_of_a_cannot_close_run_sends_process_not_close(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}], close_cycle="after_run")
    _flag_cannot_close(run_dir)
    client = FakeClient()
    run_upload(run_dir, client)
    assert [p["operation"] for p in client.processed] == ["PROCESS"]


# --------------------------------------------------------------------------- #
# Cycle placement: uploads land on the oldest open cycle, not the newest
# --------------------------------------------------------------------------- #

OLD_CYCLE = {"id": "cyc-1", "name": "June 2026", "startDate": "2026-06-01T00:00:00.000Z"}
NEW_CYCLE = {"id": "cyc-2", "name": "October 1-31, 2026", "startDate": "2026-10-01T00:00:00.000Z"}


def test_landing_on_an_old_cycle_is_named(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    events = []
    summary = run_upload(run_dir, FakeClient(cycles=[NEW_CYCLE, OLD_CYCLE]),
                         on_event=events.append)
    queued = next(e for e in events if e["event"] == "job_queued")
    assert queued["cycle_name"] == "June 2026"
    assert queued["newer_cycles"] == 1
    assert summary["assessments"][0]["job"]["cycle_name"] == "June 2026"
    log = json.loads((run_dir / "issue-reports" / "_intake_log.json").read_text())
    assert log["jobs"][ASSESSMENT][0]["newer_cycles"] == 1


def test_landing_on_the_newest_cycle_warns_nothing(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    events = []
    run_upload(run_dir, FakeClient(cycles=[OLD_CYCLE]), on_event=events.append)
    queued = next(e for e in events if e["event"] == "job_queued")
    assert queued["cycle_name"] == "June 2026"
    assert queued["newer_cycles"] == 0


def test_a_failed_cycle_lookup_never_fails_the_upload(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    events = []
    summary = run_upload(run_dir, FakeClient(cycles=None), on_event=events.append)
    assert summary["ok"]
    queued = next(e for e in events if e["event"] == "job_queued")
    assert queued["cycle_name"] is None and queued["newer_cycles"] == 0



def test_cycles_sharing_a_start_date_are_ordered_by_creation(tmp_path):
    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    same_day = [
        {"id": "cyc-1", "name": "October 1-31, 2026", "startDate": "2026-10-01T00:00:00.000Z",
         "createdAt": "2026-10-01T22:03:01.000Z"},
        {"id": "cyc-2", "name": "October 1-31, 2026", "startDate": "2026-10-01T00:00:00.000Z",
         "createdAt": "2026-10-01T22:47:04.000Z"},
    ]
    events = []
    run_upload(run_dir, FakeClient(cycles=same_day), on_event=events.append)
    queued = next(e for e in events if e["event"] == "job_queued")
    assert queued["newer_cycles"] == 1


def test_a_job_that_cannot_be_read_is_recorded_not_raised(tmp_path):
    """The reports are up and the job is queued; a poll failure is the job's
    outcome to report, not a crash of the upload."""
    class Unreadable(FakeClient):
        def get_job(self, job_id):
            raise uploader.PipelineError("read job failed (HTTP 500)")

    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    summary = run_upload(run_dir, Unreadable())
    job = summary["assessments"][0]["job"]
    assert "HTTP 500" in job["poll_error"] and job["artifact_ids"]


def test_a_process_with_no_readable_reply_is_not_queued_again(tmp_path):
    """Its artifacts are logged against a job, so a re-run does not process them twice."""
    class Bodyless(FakeClient):
        def process(self, assessment_id, artifact_ids, operation):
            super().process(assessment_id, artifact_ids, operation)
            return {}

    run_dir = make_run(tmp_path, [{"name": "scan.csv"}])
    run_upload(run_dir, Bodyless(), wait=False)
    second = FakeClient()
    run_upload(run_dir, second, wait=False)
    assert second.processed == []

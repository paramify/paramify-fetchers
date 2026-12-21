"""openscap_benchmark_results over hand-built XCCDF 1.2 and ARF 1.1 files shaped like oscap output: no oscap, no Azure.

node-a was scanned twice: an older scan with five high failures and the latest with one high and one medium failure,
a not-applicable rule and a waived rule. node-b's ARF report (gzipped) passes everything. An OVAL results file holds
no XCCDF TestResult.
"""

import importlib.util
import io
import json
import shutil
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES = REPO_ROOT / "tests" / "fixtures" / "openscap_benchmark_results"
sys.path.insert(0, str(REPO_ROOT / "fetchers" / "_lib"))
spec = importlib.util.spec_from_file_location("openscap_benchmark_results_under_test",
                                              REPO_ROOT / "fetchers" / "openscap" / "benchmark_results" / "fetcher.py")
fx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fx)

NOW = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)
CONTAINER = "https://acct.blob.core.windows.net/scan-results"
GITLAB = "https://gitlab.example.com"
PROJECT_API = GITLAB + "/api/v4/projects/example-group%2Fapp"
ENV = ("OPENSCAP_RESULTS_CONTAINER_URL", "OPENSCAP_RESULTS_DIR", "OPENSCAP_RESULTS_PREFIX", "OPENSCAP_EXPECTED_TARGETS",
       "OPENSCAP_MAX_AGE_DAYS", "OPENSCAP_GITLAB_URL", "OPENSCAP_GITLAB_PROJECT", "OPENSCAP_GITLAB_JOB",
       "OPENSCAP_GITLAB_REF", "OPENSCAP_GITLAB_TOKEN")
GITLAB_ENV = {"OPENSCAP_GITLAB_URL": GITLAB + "/", "OPENSCAP_GITLAB_PROJECT": "example-group/app",
              "OPENSCAP_GITLAB_JOB": "stig-scan", "OPENSCAP_GITLAB_TOKEN": "glpat-test-token"}


@pytest.fixture
def results_dir(tmp_path):
    d = tmp_path / "results" / "scans"
    d.mkdir(parents=True)
    for f in FIXTURES.iterdir():
        if f.name != "README.txt":
            shutil.copy(f, d / f.name)
    return tmp_path / "results"


class Response:
    def __init__(self, status, content=b"", headers=None):
        self.status_code, self.content, self.headers = status, content, headers or {}
        self.text = content.decode(errors="replace")

    def json(self):
        return json.loads(self.content)

    def iter_content(self, size):
        for i in range(0, len(self.content), size):
            yield self.content[i:i + size]


class Blob:
    """A fake requests.Session answering List Blobs (two pages) and Get Blob for the fixture files."""

    def __init__(self, files, status=None):
        self.files, self.status, self.calls = files, status or {}, []

    def get(self, url, params=None, headers=None, timeout=None, allow_redirects=None):
        self.calls.append((url, dict(params or {}), dict(headers or {})))
        name = url[len(CONTAINER) + 1:] if url != CONTAINER else None
        if (name or "list") in self.status:
            return Response(self.status[name or "list"], b"<Error><Code>AuthorizationPermissionMismatch</Code></Error>")
        if name is None:
            names = sorted(self.files)
            page = names[:2] if not params.get("marker") else names[2:]
            blobs = "".join(f"<Blob><Name>{n}</Name><Properties><Content-Length>{len(self.files[n])}</Content-Length>"
                            f"</Properties></Blob>" for n in page)
            marker = "" if params.get("marker") else "<NextMarker>page2</NextMarker>"
            return Response(200, f'<?xml version="1.0"?><EnumerationResults ContainerName="{CONTAINER}"><Blobs>{blobs}'
                                 f'</Blobs>{marker}</EnumerationResults>'.encode())
        return Response(200, self.files[name])


def artifacts_zip(files):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return buf.getvalue()


def job(job_id, name="stig-scan", ref="main", archive=True, expire=None):
    """One entry of GET /projects/:id/jobs, shaped like GitLab's answer."""
    entry = {"id": job_id, "name": name, "ref": ref, "status": "success", "finished_at": "2026-11-19T08:00:00.000Z",
             "pipeline": {"id": job_id * 10, "sha": f"{job_id:040x}"}, "commit": {"id": f"{job_id:040x}"},
             "artifacts_expire_at": expire, "artifacts": []}
    if archive:
        entry["artifacts_file"] = {"filename": "artifacts.zip", "size": 1000}
        entry["artifacts"] = [{"file_type": "archive", "filename": "artifacts.zip"}]
    return entry


NEWEST_IS_ANOTHER_JOB = [job(90, name="unit-tests"), job(42)]


class GitLab:
    """A fake requests.Session answering Get a project, List project jobs (newest first, paged), and Download a job's
    artifacts archive.

    With redirect set, the download answers 302 to an object-storage host, as GitLab does with object storage.
    """

    STORAGE = "https://objects.example.com/artifacts.zip?signature=x"

    def __init__(self, archive, status=None, redirect=False, default_branch="main", headers=None, jobs=None,
                 raise_on=None):
        self.archive, self.status, self.redirect, self.calls = archive, status or {}, redirect, []
        self.default_branch, self.headers = default_branch, headers or {}
        self.jobs = NEWEST_IS_ANOTHER_JOB if jobs is None else jobs
        self.raise_on = raise_on or {}

    def get(self, url, params=None, headers=None, timeout=None, allow_redirects=None, stream=None):
        self.calls.append((url, dict(params or {}), dict(headers or {})))
        kind = ("project" if url == PROJECT_API else "jobs" if url == PROJECT_API + "/jobs"
                else "download" if url.startswith(PROJECT_API + "/jobs/") else "storage")
        if kind in self.raise_on:
            raise self.raise_on[kind]
        if kind in self.status:
            return Response(self.status[kind], b'{"message":"404 Not found"}')
        if kind == "project":
            return Response(200, json.dumps({"id": 7, "default_branch": self.default_branch}).encode())
        if kind == "jobs":
            size, page = int(params["per_page"]), int(params["page"])
            return Response(200, json.dumps(self.jobs[(page - 1) * size:page * size]).encode())
        if kind == "download" and self.redirect:
            return Response(302, b"", {"Location": self.STORAGE})
        return Response(200, self.archive, self.headers)


def blob_files(extra=None):
    files = {f"scans/{f.name}": f.read_bytes() for f in FIXTURES.iterdir() if f.name != "README.txt"}
    files["other/notes.txt"] = b"not a result"
    files.update(extra or {})
    return files


@pytest.fixture
def run(monkeypatch, tmp_path):
    def go(session=None, **env):
        for key in ENV:
            monkeypatch.delenv(key, raising=False)
        for key, value in env.items():
            monkeypatch.setenv(key, value)
        out = tmp_path / "out"
        monkeypatch.setenv("EVIDENCE_DIR", str(out))
        monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
        monkeypatch.setattr(fx, "load_dotenv", lambda *a, **k: None)
        monkeypatch.setattr(fx.time, "sleep", lambda s: None)
        monkeypatch.setattr(fx, "_storage_token", lambda: (lambda: "storage-token"))
        monkeypatch.setattr(fx.requests, "Session", lambda: session)
        real = fx.collect
        monkeypatch.setattr(fx, "collect", lambda *a, **k: real(*a, now=NOW))
        code = fx.main()
        status = tmp_path / "status.json"
        return code, json.loads((out / "openscap_benchmark_results.json").read_text()), \
            json.loads(status.read_text()) if status.exists() else None
    return go


def test_latest_scan_per_target_from_a_directory(run, results_dir, assert_summary_documented):
    code, ev, _ = run(OPENSCAP_RESULTS_DIR=str(results_dir))
    s = ev["summary"]
    assert code == 0 and (s["results_source"], s["files_found"], s["files_without_test_results"]) == ("directory", 4, 1)
    assert (s["test_results_read"], s["targets_scanned"], s["profiles"]) == (3, 2, ["xccdf_org.ssgproject.content_profile_stig"])
    # node-a's older scan (five high failures) is superseded by its latest.
    assert (s["rules_failed"], s["rules_failed_by_severity"]) == (2, {"high": 1, "medium": 1, "low": 0, "info": 0, "unknown": 0})
    assert (s["targets_with_failures"], s["targets_with_failures_names"], s["targets_with_errors"]) == (1, ["node-a"], 0)
    assert (s["rules_waived"], s["all_targets_pass"], s["oldest_latest_scan_age_days"]) == (1, False, 2.2)
    # Nothing adopted: expected targets and maximum age are not judged.
    assert (s["expected_targets_missing"], s["targets_scan_older_than_max_age"]) == (None, None)
    assert_summary_documented("openscap/benchmark_results", s)


def test_target_records_keep_ids_and_results_not_rule_text(run, results_dir):
    _, ev, _ = run(OPENSCAP_RESULTS_DIR=str(results_dir))
    by = {t["target"]: t for t in ev["results"]["targets"]}
    a = by["node-a"]
    assert (a["file"], a["end_time"], a["score"]) == ("scans/xccdf-node-a-2026-11-19.xml", "2026-11-19T06:04:10Z", 71.4)
    assert a["rule_results"]["notapplicable"] == 1 and a["failed_rules"][0] == {
        "rule": "xccdf_org.ssgproject.content_rule_sshd_use_approved_ciphers", "severity": "high"}
    assert a["waived_rules"] == [{"rule": "xccdf_org.ssgproject.content_rule_grub2_password", "old_result": "fail", "new_result": "pass"}]
    assert by["node-b"]["file"] == "scans/arf-node-b-2026-11-18.arf.gz" and by["node-b"]["rule_results"]["pass"] == 3
    assert "SECRET-RULE-TEXT" not in json.dumps(ev) and "POA&M" not in json.dumps(ev)


def test_expected_targets_and_maximum_age(run, results_dir, assert_summary_documented):
    code, ev, _ = run(OPENSCAP_RESULTS_DIR=str(results_dir), OPENSCAP_EXPECTED_TARGETS="NODE-A, node-b, node-c",
                      OPENSCAP_MAX_AGE_DAYS="2")
    s = ev["summary"]
    assert code == 0 and (s["expected_targets"], s["expected_targets_missing"], s["expected_targets_missing_names"]) == (["NODE-A", "node-b", "node-c"], 1, ["node-c"])
    # node-b's latest scan is 2.25 days old.
    assert (s["max_age_days"], s["targets_scan_older_than_max_age"]) == (2, 1)
    assert_summary_documented("openscap/benchmark_results", s)


def test_every_target_passing(run, results_dir):
    for f in results_dir.joinpath("scans").glob("xccdf-node-a-*"):
        f.unlink()
    code, ev, _ = run(OPENSCAP_RESULTS_DIR=str(results_dir), OPENSCAP_MAX_AGE_DAYS="7")
    s = ev["summary"]
    assert code == 0 and (s["all_targets_pass"], s["rules_failed"], s["targets_scan_older_than_max_age"]) == (True, 0, 0)


def test_a_container_read_page_by_page_with_the_storage_token(run):
    session = Blob(blob_files())
    code, ev, _ = run(session=session, OPENSCAP_RESULTS_CONTAINER_URL=CONTAINER + "/", OPENSCAP_RESULTS_PREFIX="scans/")
    s = ev["summary"]
    assert code == 0 and (s["results_source"], s["files_found"], s["targets_scanned"]) == ("container", 4, 2)
    lists = [c for c in session.calls if c[0] == CONTAINER]
    assert len(lists) == 2 and lists[0][1]["prefix"] == "scans/" and lists[1][1]["marker"] == "page2"
    assert all(c[2]["Authorization"] == "Bearer storage-token" and c[0].startswith(CONTAINER) for c in session.calls)
    assert ev["metadata"]["results_location"] == CONTAINER


def test_an_unparseable_file_leaves_the_judgement_null(run, results_dir, assert_summary_documented):
    results_dir.joinpath("scans", "truncated.xml").write_text('<?xml version="1.0"?><Benchmark xmlns="http://checklists')
    code, ev, status = run(OPENSCAP_RESULTS_DIR=str(results_dir), OPENSCAP_EXPECTED_TARGETS="node-a")
    s = ev["summary"]
    assert code == 1 and s["files_unreadable"] == 1 and status["code"] == "partial_failure"
    for k in ("targets_scanned", "rules_failed", "rules_failed_by_severity", "all_targets_pass", "expected_targets_missing",
              "targets_with_failures"):
        assert s[k] is None, k
    assert ev["metadata"]["api_failures"][0]["operation"] == "read scans/truncated.xml"
    assert_summary_documented("openscap/benchmark_results", s)


def test_xml_entity_expansion_is_refused(run, results_dir):
    bomb = ('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;">]>'
            '<x>&b;</x>')
    results_dir.joinpath("scans", "bomb.xml").write_text(bomb)
    code, ev, _ = run(OPENSCAP_RESULTS_DIR=str(results_dir))
    assert code == 1 and ev["summary"]["files_unreadable"] == 1


def test_a_refused_container_is_not_authorized(run):
    code, ev, status = run(session=Blob(blob_files(), status={"list": 403}), OPENSCAP_RESULTS_CONTAINER_URL=CONTAINER)
    assert code == 1 and status["code"] == "not_authorized"
    assert (ev["summary"]["files_found"], ev["summary"]["all_targets_pass"]) == (None, None)


def test_an_empty_location_scans_nothing(run, tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    code, ev, _ = run(OPENSCAP_RESULTS_DIR=str(empty))
    s = ev["summary"]
    assert code == 0 and (s["files_found"], s["targets_scanned"], s["all_targets_pass"]) == (0, 0, None)


@pytest.mark.parametrize("env", [{},
                                 {"OPENSCAP_RESULTS_DIR": "/x", "OPENSCAP_RESULTS_CONTAINER_URL": CONTAINER},
                                 {"OPENSCAP_RESULTS_CONTAINER_URL": "http://acct.blob.core.windows.net/c"},
                                 {"OPENSCAP_RESULTS_CONTAINER_URL": "https://acct.blob.core.windows.net/c/sub"},
                                 {"OPENSCAP_RESULTS_DIR": "/x", "OPENSCAP_MAX_AGE_DAYS": "a week"}])
def test_bad_settings_fail_as_bad_config(run, env):
    code, ev, status = run(session=Blob({}), **env)
    assert code == 1 and status["code"] == "bad_config" and ev["metadata"]["api_failures"][0]["operation"].startswith("config")


def test_gitlab_job_artifacts_read_the_same_as_a_directory(run, results_dir, assert_summary_documented):
    _, by_dir, _ = run(OPENSCAP_RESULTS_DIR=str(results_dir))
    session = GitLab(artifacts_zip(blob_files()))
    code, ev, _ = run(session=session, OPENSCAP_RESULTS_PREFIX="scans/", **GITLAB_ENV)
    s = ev["summary"]
    assert code == 0 and s["results_source"] == "gitlab_job_artifacts" and s["files_found"] == 4
    assert ev["results"] == by_dir["results"]
    assert {k: v for k, v in s.items() if k != "results_source"} == {
        k: v for k, v in by_dir["summary"].items() if k != "results_source"}
    # The ref is the project's default branch, the project path is encoded, and the job comes from the jobs list.
    (project, _, _), (jobs, params, _), (download, _, _) = session.calls
    assert project == PROJECT_API and jobs == PROJECT_API + "/jobs" and download == PROJECT_API + "/jobs/42/artifacts"
    assert params == {"scope[]": "success", "per_page": "100", "page": "1"}
    assert all(c[2] == {"PRIVATE-TOKEN": "glpat-test-token"} for c in session.calls)
    assert ev["metadata"]["gitlab_job"] == {
        "project": "example-group/app", "job": "stig-scan", "ref": "main", "job_id": 42, "pipeline_id": 420,
        "commit_sha": f"{42:040x}", "finished_at": "2026-11-19T08:00:00.000Z"}
    assert ev["metadata"]["results_location"] == GITLAB + "/example-group/app"
    assert "glpat-test-token" not in json.dumps(ev)
    assert_summary_documented("openscap/benchmark_results", s)


def test_gitlab_ref_set_skips_the_project_lookup(run):
    session = GitLab(artifacts_zip(blob_files()), jobs=[job(42), job(41, ref="release/1.2")])
    code, ev, _ = run(session=session, OPENSCAP_GITLAB_REF="release/1.2", **GITLAB_ENV)
    assert code == 0 and [c[0] for c in session.calls] == [PROJECT_API + "/jobs", PROJECT_API + "/jobs/41/artifacts"]
    # Without a prefix every result file in the archive is read; notes.txt is not a result file.
    assert ev["summary"]["files_found"] == 4 and ev["metadata"]["gitlab_job"]["ref"] == "release/1.2"


def test_gitlab_redirect_to_object_storage_drops_the_token(run):
    session = GitLab(artifacts_zip(blob_files()), redirect=True)
    code, ev, _ = run(session=session, OPENSCAP_GITLAB_REF="main", **GITLAB_ENV)
    assert code == 0 and ev["summary"]["targets_scanned"] == 2
    assert session.calls[-1][0] == GitLab.STORAGE and session.calls[-1][2] == {}
    assert session.calls[0][2] == {"PRIVATE-TOKEN": "glpat-test-token"}


def test_gitlab_no_successful_job_is_bad_config_not_an_empty_result(run, assert_summary_documented):
    code, ev, status = run(session=GitLab(b"", jobs=[job(90, name="unit-tests"), job(89, ref="develop")]),
                           **GITLAB_ENV)
    s = ev["summary"]
    assert code == 1 and status["code"] == "bad_config"
    assert (s["files_found"], s["targets_scanned"], s["all_targets_pass"]) == (None, None, None)
    message = ev["metadata"]["api_failures"][0]["message"]
    assert "no successful run of job 'stig-scan' on ref 'main'" in message and "job name" in message
    assert ev["metadata"]["gitlab_job"]["job_id"] is None
    assert_summary_documented("openscap/benchmark_results", s)


def test_gitlab_scan_job_missing_from_the_newest_pipelines_is_still_found(run):
    """A scheduled scan job is not in the newest pipelines; the jobs list reaches it on a later page."""
    newer = [job(1000 + i, name="build") for i in range(150)]
    session = GitLab(artifacts_zip(blob_files()), jobs=newer + [job(42, archive=False, expire="2026-01-01T00:00:00Z"),
                                                                 job(41)])
    code, ev, _ = run(session=session, OPENSCAP_GITLAB_REF="main", **GITLAB_ENV)
    assert code == 0 and ev["summary"]["targets_scanned"] == 2
    assert [c[1].get("page") for c in session.calls if c[0] == PROJECT_API + "/jobs"] == ["1", "2"]
    assert session.calls[-1][0] == PROJECT_API + "/jobs/41/artifacts" and ev["metadata"]["gitlab_job"]["job_id"] == 41


def test_gitlab_jobs_list_stops_at_the_page_cap(run, monkeypatch):
    monkeypatch.setattr(fx, "MAX_JOB_PAGES", 2)
    session = GitLab(b"", jobs=[job(1000 + i, name="build") for i in range(250)] + [job(42)])
    code, ev, status = run(session=session, OPENSCAP_GITLAB_REF="main", **GITLAB_ENV)
    assert code == 1 and status["code"] == "bad_config"
    assert len([c for c in session.calls if c[0] == PROJECT_API + "/jobs"]) == 2
    assert "among the newest 200 successful jobs" in ev["metadata"]["api_failures"][0]["message"]


def test_gitlab_expired_or_missing_archive_names_the_cause(run):
    code, ev, status = run(session=GitLab(b"", jobs=[job(42, archive=False, expire="2026-01-01T00:00:00.000Z")]),
                           **GITLAB_ENV)
    message = ev["metadata"]["api_failures"][0]["message"]
    assert code == 1 and status["code"] == "bad_config" and "expired on 2026-01-01T00:00:00Z" in message
    code, ev, _ = run(session=GitLab(b"", jobs=[job(42, archive=False)]), **GITLAB_ENV)
    assert code == 1 and "kept an artifacts archive" in ev["metadata"]["api_failures"][0]["message"]
    code, ev, _ = run(session=GitLab(b"", status={"download": 404}), **GITLAB_ENV)
    assert code == 1 and "expired or was deleted" in ev["metadata"]["api_failures"][0]["message"]


def test_gitlab_wrong_project_path_names_the_project(run):
    code, ev, status = run(session=GitLab(b"", status={"project": 404}), **GITLAB_ENV)
    message = ev["metadata"]["api_failures"][0]["message"]
    assert code == 1 and status["code"] == "bad_config" and "project 'example-group/app' was not found" in message
    code, ev, _ = run(session=GitLab(b"", status={"jobs": 404}), OPENSCAP_GITLAB_REF="main", **GITLAB_ENV)
    assert code == 1 and "project 'example-group/app' was not found" in ev["metadata"]["api_failures"][0]["message"]


def test_gitlab_unreachable_host_is_target_unreachable(run):
    session = GitLab(b"", raise_on={"project": fx.requests.exceptions.ConnectionError("Name or service not known")})
    code, ev, status = run(session=session, **GITLAB_ENV)
    assert code == 1 and status["code"] == "target_unreachable" and ev["summary"]["files_found"] is None
    assert "could not reach gitlab.example.com" in ev["metadata"]["api_failures"][0]["message"]


@pytest.mark.parametrize("where,status,code", [("download", 401, "auth_failed"), ("download", 403, "not_authorized"),
                                               ("project", 403, "not_authorized"), ("jobs", 401, "auth_failed"),
                                               ("download", 500, "partial_failure")])
def test_gitlab_refused_or_failing_calls_fail_the_run(run, where, status, code):
    rc, ev, st = run(session=GitLab(b"", status={where: status}), **GITLAB_ENV)
    assert rc == 1 and st["code"] == code and ev["summary"]["files_found"] is None
    assert ev["metadata"]["api_failures"][0]["operation"] == "list result files"


def test_gitlab_archive_over_the_size_cap_fails(run, monkeypatch):
    archive = artifacts_zip(blob_files())
    code, ev, _ = run(session=GitLab(archive, headers={"Content-Length": str(fx.MAX_ARCHIVE_BYTES + 1)}), **GITLAB_ENV)
    assert code == 1 and "larger than" in ev["metadata"]["api_failures"][0]["message"]
    monkeypatch.setattr(fx, "MAX_ARCHIVE_BYTES", len(archive) - 1)  # no Content-Length: counted while it streams
    code, ev, _ = run(session=GitLab(archive), **GITLAB_ENV)
    assert code == 1 and ev["summary"]["files_found"] is None


@pytest.mark.parametrize("files", [{"../scans/x.xml": b"<x/>"}, {"/abs/x.xml": b"<x/>"}])
def test_gitlab_archive_with_an_unsafe_path_fails(run, files):
    code, ev, _ = run(session=GitLab(artifacts_zip(files)), **GITLAB_ENV)
    assert code == 1 and "unsafe path" in ev["metadata"]["api_failures"][0]["message"]


def test_gitlab_archive_with_too_many_files_or_not_a_zip_fails(run, monkeypatch):
    code, ev, _ = run(session=GitLab(b"not a zip"), **GITLAB_ENV)
    assert code == 1 and "not a zip file" in ev["metadata"]["api_failures"][0]["message"]
    monkeypatch.setattr(fx, "MAX_ARCHIVE_MEMBERS", 3)
    code, ev, _ = run(session=GitLab(artifacts_zip(blob_files())), **GITLAB_ENV)
    assert code == 1 and "more than 3 files" in ev["metadata"]["api_failures"][0]["message"]


def test_gitlab_result_file_over_the_file_cap_fails(run, monkeypatch):
    monkeypatch.setattr(fx, "MAX_FILE_BYTES", 100)
    code, ev, _ = run(session=GitLab(artifacts_zip({"scans/big.xml": b"<x>" + b"a" * 200 + b"</x>"})), **GITLAB_ENV)
    assert code == 1 and "larger than 100 bytes" in ev["metadata"]["api_failures"][0]["message"]


@pytest.mark.parametrize("env", [{**GITLAB_ENV, "OPENSCAP_RESULTS_DIR": "/x"},
                                 {**GITLAB_ENV, "OPENSCAP_RESULTS_CONTAINER_URL": CONTAINER},
                                 {k: v for k, v in GITLAB_ENV.items() if k != "OPENSCAP_GITLAB_TOKEN"},
                                 {k: v for k, v in GITLAB_ENV.items() if k != "OPENSCAP_GITLAB_JOB"},
                                 {"OPENSCAP_GITLAB_REF": "main"},
                                 {**GITLAB_ENV, "OPENSCAP_GITLAB_URL": "http://gitlab.example.com"},
                                 {**GITLAB_ENV, "OPENSCAP_GITLAB_URL": "https://user:secret@gitlab.example.com"}])
def test_bad_gitlab_settings_fail_as_bad_config(run, env):
    session = GitLab(b"")
    code, ev, status = run(session=session, **env)
    assert code == 1 and status["code"] == "bad_config" and ev["metadata"]["api_failures"][0]["operation"] == "config"
    assert session.calls == [] and "glpat-test-token" not in json.dumps(ev)
    assert "secret@" not in json.dumps(ev)


def test_a_gzip_file_that_decompresses_past_the_cap_fails(run, tmp_path, monkeypatch):
    import gzip as gz
    monkeypatch.setattr(fx, "MAX_FILE_BYTES", 1000)
    d = tmp_path / "bomb"
    d.mkdir()
    (d / "zeros.xml.gz").write_bytes(gz.compress(b"<x>" + b"0" * 5000 + b"</x>"))
    code, ev, _ = run(OPENSCAP_RESULTS_DIR=str(d))
    assert code == 1 and ev["summary"]["files_unreadable"] == 1
    assert "larger than 1000 bytes once decompressed" in ev["metadata"]["api_failures"][0]["message"]

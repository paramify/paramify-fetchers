"""paramify_validator_results against a fake Paramify API shaped on the 0.19.0 spec. No network."""

import importlib.util
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
import requests

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "fetchers" / "_lib"))
spec = importlib.util.spec_from_file_location("paramify_validator_results_under_test",
                                              REPO_ROOT / "fetchers" / "paramify" / "validator_results" / "fetcher.py")
vr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(vr)

BASE = "https://paramify.example.test/api/v0"
NOW = datetime.now(timezone.utc)


def ago(days):
    return (NOW - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def artifact(aid, days_old, results, name=None, batch=None, is_url=False):
    return {"id": aid, "title": name or f"{aid}.json", "originalFileName": None if is_url else (name or f"{aid}.json"),
            "createdAt": ago(days_old), "effectiveDate": ago(days_old), "isUrl": is_url, "batchId": batch,
            "validators": [{"id": vid, "name": vid, "result": r} for vid, r in results.items()]}


class FakeParamify:
    def __init__(self):
        self.workspace_tags = ["Security", "Network"]
        self.validators = []
        self.validator_tags = {}
        self.sets = []
        self.artifacts = {}
        self.errors = {}
        self.bodies = {}
        self.pages = {}
        self.calls = []
        self.sequence = {}
        self.slept = []

    def validator(self, vid, tags=(), vtype="AUTOMATED"):
        self.validators.append({"id": vid, "name": f"Validator {vid}", "type": vtype})
        self.validator_tags[vid] = list(tags)

    def evidence_set(self, sid, validator_ids, frequency="NOT_SET", artifacts=(), reference_id=None):
        self.sets.append({"id": sid, "referenceId": reference_id or f"EVD-{sid.upper()}", "name": f"Set {sid}",
                          "frequency": frequency, "artifactCount": len(artifacts),
                          "validators": [{"validatorEvidencePairId": f"pair-{sid}-{v}", "id": v, "name": f"Validator {v}",
                                          "type": "AUTOMATED"} for v in validator_ids]})
        self.artifacts[sid] = list(artifacts)

    def get(self, url, headers=None, params=None, timeout=None):
        assert headers["Authorization"] == "Bearer fake-token"
        path = url.split("/api/v0", 1)[1]
        self.calls.append(path)
        if self.sequence.get(path):
            status, retry_after = self.sequence[path].pop(0)
            response = self._response(status, {"requestId": "r-1", "error": {"message": "slow down"}})
            if retry_after is not None:
                response.headers["Retry-After"] = retry_after
            return response
        if path in self.errors:
            error = self.errors[path]
            if isinstance(error, Exception):
                raise error
            return self._response(error, {"requestId": "r-1", "statusMessage": "Forbidden",
                                          "error": {"message": "denied", "path": path}})
        if path in self.bodies:
            return self._response(200, self.bodies[path])
        if path in self.pages:
            self.calls[-1] = (path, dict(params or {}))
            return self._response(200, self.pages[path][int((params or {}).get("page", 1)) - 1])
        if path == "/custom-tags":
            return self._response(200, {"customTags": self.workspace_tags})
        if path == "/validators":
            return self._response(200, {"validators": self.validators})
        if path.startswith("/custom-tags/validators/"):
            vid = path.rsplit("/", 1)[1]
            if vid not in self.validator_tags:
                return self._response(404, {"error": {"message": "Not Found"}})
            return self._response(200, {"customTags": self.validator_tags[vid]})
        if path == "/evidence":
            return self._response(200, {"evidences": self.sets})
        if path.startswith("/evidence/") and path.endswith("/artifacts"):
            return self._response(200, {"artifacts": self.artifacts[path.split("/")[2]]})
        return self._response(404, {"error": {"message": "Not Found"}})

    @staticmethod
    def _response(status, body):
        response = requests.Response()
        response.status_code = status
        response._content = json.dumps(body).encode()
        response.url = BASE
        return response


@pytest.fixture
def api(monkeypatch, tmp_path):
    fake = FakeParamify()
    monkeypatch.setattr(vr.vc.requests, "get", fake.get)
    monkeypatch.setattr(vr, "load_dotenv", lambda: None)
    monkeypatch.setattr(vr, "sleep", fake.slept.append)
    for var in ("PARAMIFY_UPLOAD_API_TOKEN", "PARAMIFY_STALE_AFTER_DAYS", "PARAMIFY_VALIDATOR_TAG"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("PARAMIFY_API_TOKEN", "fake-token")
    monkeypatch.setenv("PARAMIFY_API_BASE_URL", BASE)
    monkeypatch.setenv("PARAMIFY_VALIDATOR_TAG", "security")
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(tmp_path / "status.json"))
    return fake


def run(tmp_path):
    code = vr.main()
    out = tmp_path / vr.OUTPUT_NAME
    evidence = json.loads(out.read_text()) if out.exists() else None
    status_file = tmp_path / "status.json"
    status = json.loads(status_file.read_text()) if status_file.exists() else None
    return code, evidence, status


def workspace(api):
    """Every result kind, a validator on several sets, an untagged failure and a tagged validator on no set."""
    for vid in ("pass", "fail", "error", "notset", "pending", "notrun", "noart", "multi", "unpaired"):
        api.validator(vid, tags=["Security"] if vid != "multi" else ["Network", "SECURITY"])
    api.validator("attest", tags=["Security"], vtype="ATTESTATION")
    api.validator("untagged", tags=["Network"])
    api.evidence_set("daily", ["pass", "fail", "untagged", "multi"], frequency="DAILY", artifacts=[
        artifact("older", 3, {"pass": "FAIL", "fail": "PASS", "untagged": "PASS", "multi": "FAIL"}, name="daily.json"),
        artifact("newest", 0.5, {"pass": "PASS", "fail": "FAIL", "untagged": "FAIL", "multi": "PASS"},
                 name="daily.json"),
    ])
    api.evidence_set("monthly", ["error", "notset", "pending", "notrun", "attest", "multi"], frequency="MONTHLY",
                     artifacts=[artifact("old", 40, {"error": "ERROR", "notset": "NOT_SET", "pending": None,
                                                     "attest": "NOT_SET", "multi": "FAIL"})])
    api.evidence_set("empty", ["noart"])
    api.evidence_set("untouched", ["untagged"], artifacts=[artifact("u", 1, {"untagged": "FAIL"})])


def test_every_result_kind_with_a_validator_on_several_sets(api, tmp_path, assert_summary_documented):
    workspace(api)
    code, evidence, status = run(tmp_path)

    s = evidence["summary"]
    assert (code, status) == (0, None)
    assert s["validator_tag"] == "Security"
    assert s["tag_status"] == "found"
    assert (s["workspace_validators"], s["tagged_validators"], s["validator_tags_unread"]) == (11, 10, 0)
    assert s["unpaired_tagged_validators"] == 1
    assert s["pairs_checked"] == 10
    assert s["results_by_kind"] == {"PASS": 2, "FAIL": 2, "ERROR": 1, "NOT_SET": 2, "PENDING": 1, "NOT_RUN": 1,
                                    "NO_ARTIFACT": 1, "UNREAD": 0}
    assert (s["decided_results"], s["undetermined_results"]) == (5, 5)
    assert s["failing_results"] == 3
    assert s["stale_results"] == 6
    assert s["own_set_pairs_skipped"] == 0
    assert evidence["metadata"]["partial_failure"] is False

    by_pair = {(r["validator_id"], r["evidence_set_id"]): r for r in evidence["results"]}
    assert ("untagged", "daily") not in by_pair and ("untagged", "untouched") not in by_pair
    assert by_pair[("multi", "daily")]["result"] == "PASS"
    assert by_pair[("multi", "monthly")]["result"] == "FAIL"
    assert by_pair[("pass", "daily")]["latest_artifact_id"] == "newest"
    assert by_pair[("pass", "daily")]["artifacts_judged"] == 1
    assert by_pair[("pass", "daily")]["artifact_results"] == [
        {"artifact_id": "newest", "original_file_name": "daily.json", "created_at": ago(0.5), "batch_id": None,
         "result": "PASS"}]
    assert by_pair[("noart", "empty")]["artifacts_judged"] == 0
    assert by_pair[("pass", "daily")]["stale"] is False
    assert by_pair[("error", "monthly")]["stale"] is True
    assert by_pair[("noart", "empty")]["result"] == "NO_ARTIFACT"
    assert by_pair[("noart", "empty")]["stale"] is None
    assert by_pair[("notrun", "monthly")]["result"] == "NOT_RUN"
    assert by_pair[("attest", "monthly")]["validator_type"] == "ATTESTATION"
    assert evidence["unpaired_tagged_validators"] == [
        {"validator_id": "unpaired", "validator_name": "Validator unpaired", "validator_type": "AUTOMATED"}]
    assert "/evidence/untouched/artifacts" not in api.calls
    assert_summary_documented("paramify/validator_results", s)


def test_one_validator_on_three_sets_counts_each_set(api, tmp_path):
    api.validator("shared", tags=["Security"])
    for sid, result in (("a", "PASS"), ("b", "PASS"), ("c", "FAIL")):
        api.evidence_set(sid, ["shared"], frequency="WEEKLY", artifacts=[artifact(f"art-{sid}", 1, {"shared": result})])
    code, evidence, _ = run(tmp_path)
    assert code == 0
    assert [r["evidence_set_id"] for r in evidence["results"]] == ["a", "b", "c"]
    assert evidence["summary"]["pairs_checked"] == 3
    assert evidence["summary"]["failing_results"] == 1


def test_all_tagged_passing_reads_zero(api, tmp_path):
    api.validator("ok", tags=["Security"])
    api.evidence_set("a", ["ok"], frequency="QUARTERLY", artifacts=[artifact("x", 60, {"ok": "PASS"})])
    code, evidence, _ = run(tmp_path)
    assert code == 0
    assert evidence["summary"]["failing_results"] == 0
    assert evidence["summary"]["stale_results"] == 0


def test_stale_without_frequency_uses_the_setting(api, tmp_path, monkeypatch):
    monkeypatch.setenv("PARAMIFY_STALE_AFTER_DAYS", "7")
    api.validator("v", tags=["Security"])
    api.evidence_set("fresh", ["v"], artifacts=[artifact("f", 6, {"v": "PASS"})])
    api.evidence_set("old", ["v"], artifacts=[artifact("o", 8, {"v": "PASS"})])
    _, evidence, _ = run(tmp_path)
    assert {r["evidence_set_id"]: r["stale"] for r in evidence["results"]} == {"fresh": False, "old": True}
    assert evidence["summary"]["stale_after_days"] == 7
    assert evidence["summary"]["failing_results"] == 0


def test_no_tagged_validators_is_null_never_a_pass(api, tmp_path):
    api.validator("v", tags=["Network"])
    api.evidence_set("a", ["v"], artifacts=[artifact("x", 1, {"v": "PASS"})])
    code, evidence, status = run(tmp_path)
    s = evidence["summary"]
    assert code == 0 and status is None
    assert (s["tag_status"], s["tagged_validators"], s["pairs_checked"]) == ("found", 0, 0)
    assert s["failing_results"] is None
    assert "/evidence" not in api.calls


def test_only_undetermined_results_is_null(api, tmp_path):
    api.validator("a", tags=["Security"])
    api.validator("b", tags=["Security"])
    api.evidence_set("s", ["a"], artifacts=[artifact("x", 1, {"a": "NOT_SET"})])
    api.evidence_set("t", ["b"])
    code, evidence, _ = run(tmp_path)
    assert code == 0
    assert evidence["summary"]["decided_results"] == 0
    assert evidence["summary"]["failing_results"] is None


def test_tagged_validators_on_no_set_is_null(api, tmp_path):
    api.validator("lonely", tags=["Security"])
    code, evidence, _ = run(tmp_path)
    assert code == 0
    assert evidence["summary"]["unpaired_tagged_validators"] == 1
    assert evidence["summary"]["pairs_checked"] == 0
    assert evidence["summary"]["failing_results"] is None


def test_its_own_evidence_set_is_left_out(api, tmp_path):
    api.validator("v", tags=["Security"])
    api.evidence_set("self", ["v"], reference_id=vr.OWN_REFERENCE_ID, artifacts=[artifact("x", 1, {"v": "FAIL"})])
    api.evidence_set("other", ["v"], artifacts=[artifact("y", 1, {"v": "PASS"})])
    code, evidence, _ = run(tmp_path)
    assert code == 0
    assert evidence["summary"]["own_set_pairs_skipped"] == 1
    assert [r["evidence_set_id"] for r in evidence["results"]] == ["other"]
    assert evidence["summary"]["failing_results"] == 0
    assert "/evidence/self/artifacts" not in api.calls


def test_tag_not_configured(api, tmp_path, monkeypatch):
    monkeypatch.delenv("PARAMIFY_VALIDATOR_TAG")
    code, evidence, status = run(tmp_path)
    assert code == 1
    assert status["code"] == "bad_config"
    assert api.calls == []
    s = evidence["summary"]
    assert (s["validator_tag"], s["tag_status"]) == (None, "not_configured")
    assert s["failing_results"] is None and s["results_by_kind"] is None
    assert evidence["results"] is None and evidence["unpaired_tagged_validators"] is None


def test_tag_not_in_workspace(api, tmp_path, monkeypatch):
    monkeypatch.setenv("PARAMIFY_VALIDATOR_TAG", "Securty")
    code, evidence, status = run(tmp_path)
    assert code == 1 and status["code"] == "bad_config"
    assert evidence["summary"]["tag_status"] == "not_in_workspace"
    assert evidence["summary"]["workspace_validators"] is None
    assert evidence["results"] is None
    assert api.calls == ["/custom-tags"]


@pytest.mark.parametrize("status_code,code", [(401, "auth_failed"), (403, "not_authorized")])
def test_tag_list_refused(api, tmp_path, status_code, code):
    api.errors["/custom-tags"] = status_code
    rc, evidence, status = run(tmp_path)
    assert rc == 1 and status["code"] == code
    s = evidence["summary"]
    assert s["tag_status"] == "unread"
    assert s["tagged_validators"] is None and s["failing_results"] is None
    assert evidence["metadata"]["api_failures"][0]["type"] == f"HTTP {status_code}"


def test_validator_tag_reads_refused_stop_at_the_first(api, tmp_path):
    workspace(api)
    api.errors["/custom-tags/validators/pass"] = 403
    rc, evidence, status = run(tmp_path)
    assert rc == 1 and status["code"] == "not_authorized"
    s = evidence["summary"]
    assert s["validator_tags_unread"] == 11
    assert s["tagged_validators"] == 0
    assert s["failing_results"] is None
    assert [c for c in api.calls if c.startswith("/custom-tags/validators/")] == ["/custom-tags/validators/pass"]


def test_a_deleted_validator_does_not_stop_the_tag_reads(api, tmp_path):
    api.validator("v", tags=["Security"])
    api.evidence_set("a", ["v"], artifacts=[artifact("x", 1, {"v": "PASS"})])
    api.validators.insert(0, {"id": "gone", "name": "Deleted", "type": "AUTOMATED"})
    rc, evidence, status = run(tmp_path)
    assert rc == 1 and status["code"] == "partial_failure"
    s = evidence["summary"]
    assert (s["validator_tags_unread"], s["tagged_validators"], s["pairs_checked"]) == (1, 1, 1)
    assert s["failing_results"] is None


def test_artifact_reads_refused(api, tmp_path):
    api.validator("v", tags=["Security"])
    api.evidence_set("a", ["v"], artifacts=[artifact("x", 1, {"v": "PASS"})])
    api.evidence_set("b", ["v"], artifacts=[artifact("y", 1, {"v": "PASS"})])
    api.errors["/evidence/a/artifacts"] = 403
    rc, evidence, status = run(tmp_path)
    assert rc == 1 and status["code"] == "not_authorized"
    assert {r["evidence_set_id"]: r["result"] for r in evidence["results"]} == {"a": "UNREAD", "b": "UNREAD"}
    assert evidence["summary"]["results_by_kind"]["UNREAD"] == 2
    assert evidence["summary"]["failing_results"] is None
    assert "/evidence/b/artifacts" not in api.calls


def test_evidence_list_unread(api, tmp_path):
    api.validator("v", tags=["Security"])
    api.errors["/evidence"] = 500
    rc, evidence, status = run(tmp_path)
    assert rc == 1 and status["code"] == "target_unreachable"
    assert evidence["summary"]["tagged_validators"] == 1
    assert evidence["summary"]["pairs_checked"] is None
    assert evidence["results"] is None


def test_network_error(api, tmp_path):
    api.errors["/custom-tags"] = requests.ConnectionError("connection refused")
    rc, evidence, status = run(tmp_path)
    assert rc == 1 and status["code"] == "target_unreachable"
    assert evidence["metadata"]["api_failures"][0]["type"] == "ConnectionError"


def test_a_cursor_marker_fails_the_run(api, tmp_path):
    api.validator("v", tags=["Security"])
    api.bodies["/evidence"] = {"evidences": [], "nextCursor": "abc"}
    rc, evidence, status = run(tmp_path)
    assert rc == 1 and status["code"] == "partial_failure"
    assert evidence["metadata"]["api_failures"][0]["type"] == "UnexpectedPaging"
    assert evidence["summary"]["failing_results"] is None


@pytest.mark.parametrize("total_pages", [2, "2"])
def test_a_page_numbered_response_is_walked(api, tmp_path, total_pages):
    api.validator("v", tags=["Security"])
    api.evidence_set("a", ["v"], artifacts=[artifact("x", 1, {"v": "PASS"})])
    api.evidence_set("b", ["v"], artifacts=[artifact("y", 1, {"v": "FAIL"})])
    pagination = {"page": 1, "pageSize": 1, "totalCount": 2, "totalPages": total_pages}
    api.pages["/evidence"] = [{"evidences": api.sets[:1], "pagination": pagination},
                              {"evidences": api.sets[1:], "pagination": {**pagination, "page": 2}}]
    rc, evidence, _ = run(tmp_path)
    assert rc == 0
    assert evidence["summary"]["pairs_checked"] == 2
    assert evidence["summary"]["failing_results"] == 1
    assert [c for c in api.calls if isinstance(c, tuple)] == [("/evidence", {}),
                                                             ("/evidence", {"page": 2, "pageSize": 1})]


def test_unreadable_pagination_fails_the_read(api, tmp_path):
    api.validator("v", tags=["Security"])
    api.bodies["/evidence"] = {"evidences": [], "pagination": {"totalPages": "many"}}
    rc, evidence, status = run(tmp_path)
    assert rc == 1 and status["code"] == "partial_failure"
    assert evidence["metadata"]["api_failures"][0]["type"] == "InvalidResponse"
    assert evidence["summary"]["pairs_checked"] is None


def test_single_page_pagination_is_accepted(api, tmp_path):
    api.validator("v", tags=["Security"])
    api.evidence_set("a", ["v"], artifacts=[artifact("x", 1, {"v": "PASS"})])
    api.bodies["/evidence"] = {"evidences": api.sets,
                               "pagination": {"page": 1, "pageSize": 100, "totalCount": 1, "totalPages": 1}}
    rc, evidence, _ = run(tmp_path)
    assert rc == 0 and evidence["summary"]["failing_results"] == 0


def test_an_undocumented_result_is_unread(api, tmp_path):
    api.validator("v", tags=["Security"])
    api.evidence_set("a", ["v"], artifacts=[artifact("x", 1, {"v": "WARN"})])
    rc, evidence, status = run(tmp_path)
    assert rc == 1 and status["code"] == "partial_failure"
    assert evidence["results"][0]["result"] == "UNREAD"
    assert evidence["summary"]["failing_results"] is None


@pytest.mark.parametrize("raw", ["zero", "0", "-3"])
def test_bad_stale_after_days(api, tmp_path, monkeypatch, raw):
    monkeypatch.setenv("PARAMIFY_STALE_AFTER_DAYS", raw)
    rc, evidence, status = run(tmp_path)
    assert rc == 1 and status["code"] == "bad_config"
    assert evidence is None
    assert api.calls == []


def test_a_refusal_is_retried_with_its_retry_after(api, tmp_path):
    api.validator("v", tags=["Security"])
    api.evidence_set("a", ["v"], artifacts=[artifact("x", 1, {"v": "PASS"})])
    api.sequence["/custom-tags/validators/v"] = [(429, "5"), (503, None)]
    rc, evidence, _ = run(tmp_path)
    assert rc == 0 and evidence["summary"]["failing_results"] == 0
    assert api.slept == [5.0, 4.0]
    assert api.calls.count("/custom-tags/validators/v") == 3


def test_retries_give_up_after_three_attempts(api, tmp_path):
    api.validator("v", tags=["Security"])
    api.sequence["/validators"] = [(429, "600"), (429, None), (429, None)]
    rc, evidence, status = run(tmp_path)
    assert rc == 1 and status["code"] == "rate_limited"
    assert api.slept == [vr.MAX_RETRY_DELAY, 4.0]
    assert evidence["summary"]["workspace_validators"] is None


def test_a_validator_with_no_id_fails_the_read(api, tmp_path):
    api.validator("v", tags=["Security"])
    api.evidence_set("a", ["v"], artifacts=[artifact("x", 1, {"v": "PASS"})])
    api.validators.append({"name": "No id", "type": "AUTOMATED"})
    rc, evidence, status = run(tmp_path)
    assert rc == 1 and status["code"] == "partial_failure"
    assert evidence["summary"]["validator_tags_unread"] == 1
    assert evidence["summary"]["failing_results"] is None


def test_an_evidence_set_with_no_id_fails_the_read(api, tmp_path):
    api.validator("v", tags=["Security"])
    api.evidence_set("a", ["v"], artifacts=[artifact("x", 1, {"v": "PASS"})])
    api.evidence_set("b", ["v"])
    api.sets[1].pop("id")
    rc, evidence, _ = run(tmp_path)
    assert rc == 1
    assert evidence["summary"]["pairs_checked"] == 1
    assert evidence["summary"]["failing_results"] is None


def test_ids_are_sent_as_one_path_segment(api, tmp_path):
    api.validators.append({"id": "../../projects?", "name": "V", "type": "AUTOMATED"})
    api.validator_tags["..%2F..%2Fprojects%3F"] = ["Security"]
    api.evidence_set("x/../../projects?", ["../../projects?"])
    api.artifacts["x%2F..%2F..%2Fprojects%3F"] = [artifact("x", 1, {"../../projects?": "PASS"})]
    rc, evidence, _ = run(tmp_path)
    assert rc == 0
    assert [c for c in api.calls if "projects" in c] == ["/custom-tags/validators/..%2F..%2Fprojects%3F",
                                                        "/evidence/x%2F..%2F..%2Fprojects%3F/artifacts"]
    assert [(r["validator_id"], r["evidence_set_id"], r["result"]) for r in evidence["results"]] == [
        ("../../projects?", "x/../../projects?", "PASS")]


@pytest.mark.parametrize("bad", [".", ".."])
def test_a_dot_id_is_never_requested(api, tmp_path, bad):
    api.validator("v", tags=["Security"])
    api.validator(bad, tags=["Security"])
    api.evidence_set("a", ["v"], artifacts=[artifact("x", 1, {"v": "PASS"})])
    api.evidence_set(bad, ["v"])
    rc, evidence, status = run(tmp_path)
    assert rc == 1 and status["code"] == "partial_failure"
    assert evidence["summary"]["validator_tags_unread"] == 1
    assert evidence["summary"]["pairs_checked"] == 1
    assert not [c for c in api.calls if f"/{bad}" in c]


def one_pair(api, frequency, artifacts, vtype="AUTOMATED"):
    api.validator("v", tags=["Security"], vtype=vtype)
    api.evidence_set("s", ["v"], frequency=frequency, artifacts=artifacts)


def test_every_target_of_the_latest_batch_is_judged(api, tmp_path):
    one_pair(api, "DAILY", [artifact("target-a", 5.0001, {"v": "FAIL"}, name="a.json", batch="batch-1"),
                            artifact("target-b", 5.0, {"v": "PASS"}, name="b.json", batch="batch-1")])
    rc, evidence, _ = run(tmp_path)
    record = evidence["results"][0]
    assert rc == 0
    assert evidence["summary"]["failing_results"] == 1
    assert (record["result"], record["latest_artifact_id"], record["artifacts_judged"]) == ("FAIL", "target-b", 2)
    assert [r["result"] for r in record["artifact_results"]] == ["FAIL", "PASS"]
    assert record["stale"] is True


def test_an_older_batch_that_has_since_passed_is_not_counted(api, tmp_path):
    one_pair(api, "DAILY", [artifact("a0", 5, {"v": "FAIL"}, name="a.json", batch="batch-0"),
                            artifact("b0", 5, {"v": "FAIL"}, name="b.json", batch="batch-0"),
                            artifact("a1", 3, {"v": "PASS"}, name="a.json", batch="batch-1"),
                            artifact("b1", 3, {"v": "PASS"}, name="b.json", batch="batch-1")])
    _, evidence, _ = run(tmp_path)
    assert evidence["summary"]["failing_results"] == 0
    assert [r["artifact_id"] for r in evidence["results"][0]["artifact_results"]] == ["a1", "b1"]


def test_a_target_no_longer_uploaded_drops_out_once_stale(api, tmp_path):
    one_pair(api, "DAILY", [artifact("a0", 10, {"v": "PASS"}, name="a.json", batch="batch-0"),
                            artifact("gone", 10, {"v": "FAIL"}, name="removed.json", batch="batch-0"),
                            artifact("a1", 1, {"v": "PASS"}, name="a.json", batch="batch-1")])
    _, evidence, _ = run(tmp_path)
    assert evidence["summary"]["failing_results"] == 0
    assert evidence["results"][0]["artifacts_judged"] == 1


def test_a_fresh_upload_from_another_channel_is_judged(api, tmp_path):
    one_pair(api, "WEEKLY", [artifact("x", 0.5, {"v": "FAIL"}, name="stack-x.json", batch="batch-x"),
                             artifact("y", 0.2, {"v": "PASS"}, name="stack-y.json", batch="batch-y")])
    _, evidence, _ = run(tmp_path)
    assert evidence["summary"]["failing_results"] == 1
    assert evidence["results"][0]["artifacts_judged"] == 2


def test_direct_uploads_judge_the_newest_of_each_file(api, tmp_path):
    one_pair(api, "WEEKLY", [artifact("a-old", 2, {"v": "FAIL"}, name="a.json"),
                             artifact("a-new", 1, {"v": "PASS"}, name="a.json"),
                             artifact("b-new", 1.5, {"v": "ERROR"}, name="b.json")])
    _, evidence, _ = run(tmp_path)
    record = evidence["results"][0]
    assert record["result"] == "ERROR"
    assert [r["artifact_id"] for r in record["artifact_results"]] == ["b-new", "a-new"]


def test_a_later_url_artifact_does_not_hide_a_failure(api, tmp_path):
    one_pair(api, "DAILY", [artifact("file", 5, {"v": "FAIL"}, name="evidence.json"),
                            artifact("link", 0.1, {}, name="Policy link", is_url=True)])
    _, evidence, _ = run(tmp_path)
    record = evidence["results"][0]
    assert (record["result"], record["latest_artifact_id"]) == ("FAIL", "file")
    assert evidence["summary"]["failing_results"] == 1


def test_a_url_artifact_counts_for_a_validator_listed_on_it(api, tmp_path):
    one_pair(api, "QUARTERLY", [artifact("link", 1, {"v": "FAIL"}, name="Policy link", is_url=True)],
             vtype="ATTESTATION")
    _, evidence, _ = run(tmp_path)
    assert evidence["results"][0]["result"] == "FAIL"


def test_url_artifacts_without_the_validator_are_no_artifact(api, tmp_path):
    one_pair(api, "QUARTERLY", [artifact("link", 1, {}, name="Policy link", is_url=True)])
    _, evidence, _ = run(tmp_path)
    assert evidence["results"][0]["result"] == "NO_ARTIFACT"
    assert evidence["summary"]["failing_results"] is None


def test_the_category_report_uri_is_not_required_of_this_fetcher_alone():
    from framework import api as framework_api

    root = framework_api.find_repo_root()
    entry = {"use": "paramify_validator_results", "config": {"validator_tag": "Security"},
             "secrets": {"api_token": "${env:PARAMIFY_API_TOKEN}"}}
    ver = {"use": "paramify_accepted_vulnerabilities", "config": {"report_from": "2026-01-01"},
           "secrets": {"api_token": "${env:PARAMIFY_API_TOKEN}"},
           "targets": [{"project_id": "00000000-0000-4000-8000-000000000001"}]}
    alone = framework_api.validate({"run": {"output_dir": "./evidence", "fetchers": [entry]}}, root)
    with_ver = framework_api.validate({"run": {"output_dir": "./evidence", "fetchers": [entry, ver]}}, root)
    assert not [p for p in alone if "cert_package_uri" in p]
    assert [p for p in with_ver if "cert_package_uri" in p and "paramify_accepted_vulnerabilities" in p]

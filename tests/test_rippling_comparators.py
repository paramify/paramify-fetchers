"""Tests for comparators/rippling/vs_knowbe4_training and comparators/rippling/vs_okta_users."""

from __future__ import annotations

import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
KB4_COMP_PATH = REPO_ROOT / "comparators" / "rippling" / "vs_knowbe4_training" / "fetcher.py"
OKTA_COMP_PATH = REPO_ROOT / "comparators" / "rippling" / "vs_okta_users" / "fetcher.py"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _write_envelope(path: Path, fetcher_name: str, payload: dict, *, run_id: str = "run-1", status: str = "success"):
    envelope = {
        "schema_version": "1.0",
        "metadata": {
            "fetcher_name": fetcher_name,
            "run_id": run_id,
            "status": status,
            "exit_code": 0 if status == "success" else 1,
        },
        "payload": payload,
    }
    path.write_text(json.dumps(envelope))
    return path


def _write_index(path: Path, entries: dict, *, run_id: str = "run-1") -> Path:
    path.write_text(json.dumps({"run_id": run_id, "inputs": entries}))
    return path


def test_rippling_vs_knowbe4_happy_path_and_summary_docs(monkeypatch, tmp_path, assert_summary_documented):
    mod = _load("rippling_vs_knowbe4_training", KB4_COMP_PATH)
    now = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)

    rippling_file = _write_envelope(
        tmp_path / "rippling_current_employees.json",
        "rippling_current_employees",
        {
            "results": [
                {"work_email": "alice@example.com", "firstName": "Alice", "lastName": "A"},
                {"work_email": "bob@example.com", "firstName": "Bob", "lastName": "B"},
                {"work_email": "carol@example.com", "firstName": "Carol", "lastName": "C"},
                {"work_email": "dave@example.com", "firstName": "Dave", "lastName": "D"},
                {"work_email": "eve@example.com", "firstName": "Eve", "lastName": "E"},
            ]
        },
    )
    kb4_file = _write_envelope(
        tmp_path / "knowbe4_security_awareness_training.json",
        "knowbe4_security_awareness_training",
        {
            "results": {
                "users": [
                    {"id": 1, "email": "alice@example.com", "status": "active"},
                    {"id": 2, "email": "bob@example.com", "status": "active"},
                    {"id": 3, "email": "carol@example.com", "status": "active"},
                    {"id": 4, "email": "dave@example.com", "status": "active"},
                    {"id": 9, "email": "former@example.com", "status": "active"},
                ],
                "enrollments": [
                    {"user": {"email": "alice@example.com"}, "status": "Passed", "enrollment_date": "2026-10-01T00:00:00Z"},
                    # Enrolled 45 days ago -> overdue under 30-day default grace
                    {"user": {"email": "bob@example.com"}, "status": "In Progress", "enrollment_date": "2026-11-01T00:00:00Z", "campaign_name": "Annual 2026"},
                    # Enrolled 5 days ago -> within 30-day grace
                    {"user": {"email": "carol@example.com"}, "status": "Not Started", "enrollment_date": "2026-12-11T00:00:00Z", "campaign_name": "Annual 2026"},
                ],
            }
        },
    )
    idx = _write_index(
        tmp_path / "inputs.json",
        {
            "rippling_current_employees": {"in_manifest": True, "invocations": [{"status": "success", "files": [str(rippling_file)]}]},
            "knowbe4_security_awareness_training": {"in_manifest": True, "invocations": [{"status": "success", "files": [str(kb4_file)]}]},
        },
    )

    monkeypatch.setenv("COMPARATOR_INPUTS", str(idx))
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path / "out"))

    rc = mod.run(mod.check_with(30, None, now=now), output=mod.OUTPUT, summary_keys=mod.SUMMARY_KEYS)
    assert rc == 0

    evidence = json.loads((tmp_path / "out" / mod.OUTPUT).read_text())
    verdicts = {r["email"]: r["verdict"] for r in evidence["results"]}
    assert verdicts == {
        "alice@example.com": "passed",
        "bob@example.com": "enrolled_overdue",
        "carol@example.com": "enrolled_within_grace",
        "dave@example.com": "in_knowbe4_not_enrolled",
        "eve@example.com": "not_in_knowbe4",
        "former@example.com": "stale_knowbe4_account",
    }
    assert evidence["summary"] == {
        "rippling_active_employees": 5,
        "knowbe4_active_users": 5,
        "training_enrollments_checked": 3,
        "passed_training": 1,
        "not_in_knowbe4_at_all": 1,
        "in_knowbe4_not_enrolled": 1,
        "enrolled_but_not_passed": 2,
        "enrolled_not_passed_overdue": 1,
        "enrolled_not_passed_within_grace": 1,
        "stale_kb4_accounts_not_in_rippling": 1,
        "percent_completed": 20.0,
        "inputs_complete": True,
    }
    assert_summary_documented("rippling/vs_knowbe4_training", evidence["summary"])


def test_rippling_vs_okta_happy_path_and_summary_docs(monkeypatch, tmp_path, assert_summary_documented):
    mod = _load("rippling_vs_okta_users", OKTA_COMP_PATH)

    rippling_file = _write_envelope(
        tmp_path / "rippling_current_employees.json",
        "rippling_current_employees",
        {
            "results": [
                {"work_email": "alice@example.com", "firstName": "Alice", "lastName": "A"},
                {"work_email": "bob@example.com", "firstName": "Bob", "lastName": "B"},
                {"work_email": "carol@example.com", "firstName": "Carol", "lastName": "C"},
                {"work_email": "dave@example.com", "firstName": "Dave", "lastName": "D"},
            ]
        },
    )
    okta_file = _write_envelope(
        tmp_path / "okta_least_privilege.json",
        "okta_least_privilege",
        {
            "data": {
                "admin_users": [
                    {"id": "u1", "email": "alice@example.com", "name": "Alice A", "status": "ACTIVE", "detection_method": "admin_group=Okta Administrators", "admin_type": "SUPER_ADMIN", "is_super_admin": True},
                    {"id": "u2", "email": "bob@example.com", "name": "Bob B", "status": "ACTIVE", "detection_method": "admin_group=Okta Administrators", "admin_type": "READ_ONLY_ADMIN", "is_super_admin": False},
                    {"id": "u9", "email": "svc@example.com", "name": "Fetcher Bot", "status": "ACTIVE", "detection_method": "admin_group=Okta Administrators", "admin_type": "READ_ONLY_ADMIN", "api_token_name": "Evidence-Fetcher-Okta"},
                    # Neither an admin role nor an API token makes an unlisted account a service account.
                    {"id": "u10", "email": "departed-admin@example.com", "name": "Departed Admin", "status": "ACTIVE", "detection_method": "assigned_role", "admin_type": "SUPER_ADMIN", "is_super_admin": True, "api_token_name": "old-token"},
                ],
                "regular_users": [
                    {"email": "carol@example.com", "name": "Carol C", "status": "ACTIVE"},
                    {"email": "orphan@example.com", "name": "Former User", "status": "ACTIVE"},
                    {"email": "explicit-svc@example.com", "name": "Sync Bot", "status": "ACTIVE"},
                ],
                "group_memberships": [
                    {"id": "g1", "name": "Everyone", "type": "BUILT_IN", "member_count": 4},
                    {"id": "g2", "name": "CloudOps", "type": "OKTA_GROUP", "member_count": 1},
                ],
            }
        },
    )
    idx = _write_index(
        tmp_path / "inputs.json",
        {
            "rippling_current_employees": {"in_manifest": True, "invocations": [{"status": "success", "files": [str(rippling_file)]}]},
            "okta_least_privilege": {"in_manifest": True, "invocations": [{"status": "success", "files": [str(okta_file)]}]},
        },
    )

    monkeypatch.setenv("COMPARATOR_INPUTS", str(idx))
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path / "out"))
    monkeypatch.setenv("OKTA_SERVICE_ACCOUNT_EMAILS", "svc@example.com, Explicit-Svc@example.com")

    assert mod.main() == 0

    evidence = json.loads((tmp_path / "out" / mod.OUTPUT).read_text())
    verdicts = {r["email"]: r["verdict"] for r in evidence["results"]}
    assert verdicts == {
        "alice@example.com": "matched_human",
        "bob@example.com": "matched_human",
        "carol@example.com": "matched_human",
        "dave@example.com": "in_rippling_not_in_okta",
        "orphan@example.com": "in_okta_not_in_rippling",
        "departed-admin@example.com": "in_okta_not_in_rippling",
        "svc@example.com": "service_account",
        "explicit-svc@example.com": "service_account",
    }
    svc_row = next(r for r in evidence["results"] if r["email"] == "svc@example.com")
    assert svc_row["api_token_name"] == "[REDACTED]"

    assert evidence["summary"] == {
        "rippling_active_employees": 4,
        "okta_active_users": 7,
        "matched_both_systems": 3,
        "in_okta_not_in_rippling": 4,
        "orphaned_okta_humans": 2,
        "in_rippling_not_in_okta": 1,
        "service_accounts_detected": 2,
        "okta_human_employees": 3,
        "okta_admin_employees": 2,
        "okta_super_admin_employees": 1,
        "okta_access_pct_display": "75.0%",
        "okta_admin_pct_display": "50.0%",
        "okta_super_admin_pct_display": "25.0%",
        "okta_groups_analyzed": 2,
        "okta_group_breakdown": [
            "Everyone (BUILT_IN): 100.0%",
            "CloudOps (OKTA_GROUP): 25.0%",
        ],
        "inputs_complete": True,
    }
    assert_summary_documented("rippling/vs_okta_users", evidence["summary"])


def test_missing_input_produces_null_summary_and_exits_1(monkeypatch, tmp_path):
    mod = _load("rippling_vs_okta_users", OKTA_COMP_PATH)
    status_file = tmp_path / "status.json"
    okta_file = _write_envelope(
        tmp_path / "okta_least_privilege.json",
        "okta_least_privilege",
        {"data": {"admin_users": [], "regular_users": [], "group_memberships": []}},
    )
    idx = _write_index(
        tmp_path / "inputs.json",
        {
            "rippling_current_employees": {"in_manifest": True, "invocations": []},
            "okta_least_privilege": {"in_manifest": True, "invocations": [{"status": "success", "files": [str(okta_file)]}]},
        },
    )

    monkeypatch.setenv("COMPARATOR_INPUTS", str(idx))
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path / "out"))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(status_file))

    assert mod.main() == 1
    evidence = json.loads((tmp_path / "out" / mod.OUTPUT).read_text())
    assert evidence["results"] == []
    assert evidence["summary"]["inputs_complete"] is False
    for k in mod.SUMMARY_KEYS:
        assert evidence["summary"][k] is None
    assert json.loads(status_file.read_text())["code"] == "input_failed"


def test_failed_input_still_compares_and_exits_1(monkeypatch, tmp_path):
    mod = _load("rippling_vs_knowbe4_training", KB4_COMP_PATH)
    status_file = tmp_path / "status.json"
    rippling_file = _write_envelope(
        tmp_path / "rippling_current_employees.json",
        "rippling_current_employees",
        {"results": []},
        status="failed",
    )
    kb4_file = _write_envelope(
        tmp_path / "knowbe4_security_awareness_training.json",
        "knowbe4_security_awareness_training",
        {"results": {"users": [{"id": 1, "email": "alice@example.com", "status": "active"}], "enrollments": []}},
    )
    idx = _write_index(
        tmp_path / "inputs.json",
        {
            "rippling_current_employees": {"in_manifest": True, "invocations": [{"status": "failed", "error": "403 Forbidden", "files": [str(rippling_file)]}]},
            "knowbe4_security_awareness_training": {"in_manifest": True, "invocations": [{"status": "success", "files": [str(kb4_file)]}]},
        },
    )

    monkeypatch.setenv("COMPARATOR_INPUTS", str(idx))
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path / "out"))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(status_file))

    assert mod.main() == 1
    evidence = json.loads((tmp_path / "out" / mod.OUTPUT).read_text())
    assert evidence["summary"]["inputs_complete"] is False
    assert evidence["summary"]["knowbe4_active_users"] == 1
    assert evidence["summary"]["stale_kb4_accounts_not_in_rippling"] == 1
    assert json.loads(status_file.read_text())["code"] == "input_failed"


def test_a_later_pass_does_not_hide_an_overdue_campaign(monkeypatch, tmp_path):
    mod = _load("rippling_vs_knowbe4_training", KB4_COMP_PATH)
    now = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)
    rippling_file = _write_envelope(
        tmp_path / "rippling_current_employees.json",
        "rippling_current_employees",
        {"results": [{"work_email": "alice@example.com", "firstName": "Alice", "lastName": "A"}]},
    )
    kb4_file = _write_envelope(
        tmp_path / "knowbe4_security_awareness_training.json",
        "knowbe4_security_awareness_training",
        {"results": {
            "users": [{"id": 1, "email": "alice@example.com", "status": "active"}],
            "enrollments": [
                {"user": {"email": "alice@example.com"}, "status": "Passed",
                 "enrollment_date": "2025-01-01T00:00:00Z", "campaign_name": "Annual 2025"},
                {"user": {"email": "alice@example.com"}, "status": "Past Due",
                 "enrollment_date": "2026-01-01T00:00:00Z", "campaign_name": "Annual 2026"},
            ],
        }},
    )
    idx = _write_index(
        tmp_path / "inputs.json",
        {
            "rippling_current_employees": {"in_manifest": True, "invocations": [{"status": "success", "files": [str(rippling_file)]}]},
            "knowbe4_security_awareness_training": {"in_manifest": True, "invocations": [{"status": "success", "files": [str(kb4_file)]}]},
        },
    )
    monkeypatch.setenv("COMPARATOR_INPUTS", str(idx))
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path / "out"))
    assert mod.run(mod.check_with(30, None, now=now), output=mod.OUTPUT, summary_keys=mod.SUMMARY_KEYS) == 0
    evidence = json.loads((tmp_path / "out" / mod.OUTPUT).read_text())
    assert evidence["results"][0]["verdict"] == "enrolled_overdue"
    assert evidence["summary"]["passed_training"] == 0
    assert evidence["summary"]["enrolled_not_passed_overdue"] == 1
    assert evidence["summary"]["percent_completed"] == 0.0


def test_unresolved_or_unmatched_campaign_nulls_training_counts(monkeypatch, tmp_path):
    mod = _load("rippling_vs_knowbe4_training", KB4_COMP_PATH)
    status_file = tmp_path / "status.json"
    rippling_file = _write_envelope(
        tmp_path / "rippling_current_employees.json",
        "rippling_current_employees",
        {"results": [{"work_email": "alice@example.com"}]},
    )
    kb4_file = _write_envelope(
        tmp_path / "knowbe4_security_awareness_training.json",
        "knowbe4_security_awareness_training",
        {"results": {
            "config_resolution": {"status": "unresolved"},
            "users": [{"id": 1, "email": "alice@example.com", "status": "active"}],
            "enrollments": [],
        }},
    )
    idx = _write_index(
        tmp_path / "inputs.json",
        {
            "rippling_current_employees": {"in_manifest": True, "invocations": [{"status": "success", "files": [str(rippling_file)]}]},
            "knowbe4_security_awareness_training": {"in_manifest": True, "invocations": [{"status": "success", "files": [str(kb4_file)]}]},
        },
    )
    monkeypatch.setenv("COMPARATOR_INPUTS", str(idx))
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path / "out"))
    monkeypatch.setenv("FETCHER_STATUS_FILE", str(status_file))
    assert mod.run(mod.check_with(30, None), output=mod.OUTPUT, summary_keys=mod.SUMMARY_KEYS) == 1
    evidence = json.loads((tmp_path / "out" / mod.OUTPUT).read_text())
    assert evidence["summary"]["passed_training"] is None
    assert evidence["summary"]["percent_completed"] is None
    assert json.loads(status_file.read_text())["code"] == "bad_config"

    kb4_file = _write_envelope(
        tmp_path / "knowbe4_security_awareness_training.json",
        "knowbe4_security_awareness_training",
        {"results": {
            "users": [{"id": 1, "email": "alice@example.com", "status": "active"}],
            "enrollments": [{"user": {"email": "alice@example.com"}, "status": "Passed", "campaign_id": "other"}],
        }},
    )
    idx = _write_index(
        tmp_path / "inputs.json",
        {
            "rippling_current_employees": {"in_manifest": True, "invocations": [{"status": "success", "files": [str(rippling_file)]}]},
            "knowbe4_security_awareness_training": {"in_manifest": True, "invocations": [{"status": "success", "files": [str(kb4_file)]}]},
        },
    )
    monkeypatch.setenv("COMPARATOR_INPUTS", str(idx))
    assert mod.run(mod.check_with(30, "missing"), output=mod.OUTPUT, summary_keys=mod.SUMMARY_KEYS) == 1
    evidence = json.loads((tmp_path / "out" / mod.OUTPUT).read_text())
    assert evidence["summary"]["enrolled_not_passed_overdue"] is None


def test_inactive_and_fallback_admins_are_not_counted(monkeypatch, tmp_path):
    mod = _load("rippling_vs_okta_users", OKTA_COMP_PATH)
    rippling_file = _write_envelope(
        tmp_path / "rippling_current_employees.json",
        "rippling_current_employees",
        {"results": [{"work_email": "alice@example.com"}]},
    )
    okta_file = _write_envelope(
        tmp_path / "okta_least_privilege.json",
        "okta_least_privilege",
        {"data": {
            "admin_users": [
                {"id": "u1", "email": "alice@example.com", "status": "ACTIVE",
                 "detection_method": "builtin_group=Everyone", "admin_type": "SUPER_ADMIN", "is_super_admin": True},
                {"id": "u2", "email": "leaver@example.com", "status": "DEPROVISIONED",
                 "detection_method": "resource_creator"},
            ],
            "regular_users": [],
            "group_memberships": [],
        }},
    )
    idx = _write_index(
        tmp_path / "inputs.json",
        {
            "rippling_current_employees": {"in_manifest": True, "invocations": [{"status": "success", "files": [str(rippling_file)]}]},
            "okta_least_privilege": {"in_manifest": True, "invocations": [{"status": "success", "files": [str(okta_file)]}]},
        },
    )
    monkeypatch.setenv("COMPARATOR_INPUTS", str(idx))
    monkeypatch.setenv("EVIDENCE_DIR", str(tmp_path / "out"))
    monkeypatch.delenv("OKTA_SERVICE_ACCOUNT_EMAILS", raising=False)
    assert mod.main() == 0
    evidence = json.loads((tmp_path / "out" / mod.OUTPUT).read_text())
    assert evidence["summary"]["okta_active_users"] == 1
    assert evidence["summary"]["okta_admin_employees"] == 0
    assert evidence["summary"]["orphaned_okta_humans"] == 0
    assert "leaver@example.com" not in {row["email"] for row in evidence["results"]}

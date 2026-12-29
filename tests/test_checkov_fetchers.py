"""Run the checkov fetchers against stubbed ``git`` and ``checkov`` binaries.

No network, no real clone and no real checkov: a fake ``git`` copies a fixture
tree into the clone directory (refusing any branch not in ``FAKE_BRANCHES``) and
a fake ``checkov`` records its arguments and prints a canned JSON result.

What this proves: the evidence names the branch that was actually scanned (and
says when a fallback happened), the effective skip-check list is recorded and
can replace the shipped defaults, each config value reaches checkov as one
argument, a checkov config file in the scanned repo is not used, and the
skip_resources filter moves failed checks to skipped instead of deleting them.
Requires bash and jq; the real-checkov test runs when it is installed.

Run: ``pytest tests/test_checkov_fetchers.py``
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
CHECKOV = REPO_ROOT / "fetchers" / "checkov"
K8S_DEFAULTS = CHECKOV / "_shared" / "skip-checks-k8s.default.txt"

pytestmark = [pytest.mark.shell_only, pytest.mark.skipif(
    not (shutil.which("bash") and shutil.which("jq")), reason="requires bash and jq"
)]

FAKE_GIT = r"""#!/bin/bash
# clone: copy $FAKE_REPO into the destination; a --branch not listed in
# $FAKE_BRANCHES fails like a missing ref. rev-parse reads what clone checked out.
dir=""
if [ "$1" = "-C" ]; then dir="$2"; shift 2; fi
case "$1" in
  clone)
    shift; branch=""; pos=()
    while [ $# -gt 0 ]; do
      case "$1" in
        --depth) shift 2 ;;
        --branch) branch="$2"; shift 2 ;;
        *) pos+=("$1"); shift ;;
      esac
    done
    dest="${pos[1]}"
    if [ -n "$branch" ] && ! printf '%s\n' $FAKE_BRANCHES | grep -qx -- "$branch"; then
      echo "fatal: Remote branch $branch not found" >&2; exit 128
    fi
    mkdir -p "$dest" && cp -R "$FAKE_REPO"/. "$dest"/
    printf '%s\n' "${branch:-$FAKE_DEFAULT_BRANCH}" > "$dest/.fake_head"
    ;;
  rev-parse)
    if [ "$2" = "--abbrev-ref" ]; then cat "$dir/.fake_head"; else echo 0123456789abcdef0123456789abcdef01234567; fi
    ;;
  *) exit 1 ;;
esac
"""

FAKE_CHECKOV = r"""#!/bin/bash
printf '%s\n' "$@" > "$CHECKOV_ARGV_FILE"
env | grep -E '^(AZURE_(TENANT_ID|CLIENT_ID|CLIENT_SECRET|FEDERATED_TOKEN_FILE|AUTHORITY_HOST)|MSI_ENDPOINT|IDENTITY_ENDPOINT|IDENTITY_HEADER)=' > "$CHECKOV_ARGV_FILE.env"
# The config files checkov would find in the directory it scans.
for a in "$@"; do case "$a" in --directory=*) dir="${a#--directory=}" ;; esac; [ "$prev" = "--directory" ] && dir="$a"; prev="$a"; done
[ -n "$dir" ] && (cd "$dir" && ls -d .checkov.yaml .checkov.yml 2>/dev/null) > "$CHECKOV_ARGV_FILE.files"
cat "$CHECKOV_FIXTURE"
"""


def check(check_id: str, resource: str, result: str) -> Dict[str, Any]:
    return {"check_id": check_id, "resource": resource, "check_result": {"result": result}}


def checkov_result(framework: str, passed: List[Dict[str, Any]], failed: List[Dict[str, Any]],
                   skipped: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    skipped = skipped or []
    return {
        "check_type": framework,
        "results": {"passed_checks": passed, "failed_checks": failed, "skipped_checks": skipped},
        "summary": {"passed": len(passed), "failed": len(failed), "skipped": len(skipped),
                    "parsing_errors": 0, "resource_count": 3, "checkov_version": "3.2.0"},
    }


def default_k8s_skips() -> List[str]:
    out = []
    for line in K8S_DEFAULTS.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            out.append(line)
    return out


@pytest.fixture
def harness(tmp_path: Path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in (("git", FAKE_GIT), ("checkov", FAKE_CHECKOV)):
        stub = bin_dir / name
        stub.write_text(body)
        stub.chmod(0o755)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "deploy.yaml").write_text("apiVersion: v1\nkind: Pod\nmetadata:\n  name: x\n")
    (repo / "main.tf").write_text('resource "aws_s3_bucket" "x" {}\n')
    evidence = tmp_path / "evidence"
    work = tmp_path / "work"   # cwd with no .env in it
    work.mkdir()

    def run(fetcher: str, result: Dict[str, Any], **env_overrides: str):
        fixture = tmp_path / "checkov.json"
        fixture.write_text(json.dumps(result))
        argv_file = tmp_path / "checkov.argv"
        env = {k: v for k, v in os.environ.items() if not k.startswith("CHECKOV_")}
        env.update(
            PATH=str(bin_dir) + os.pathsep + os.environ["PATH"],
            EVIDENCE_DIR=str(evidence),
            FETCHER_STATUS_FILE=str(tmp_path / "status.json"),
            FAKE_REPO=str(repo),
            FAKE_BRANCHES="main",
            FAKE_DEFAULT_BRANCH="main",
            CHECKOV_FIXTURE=str(fixture),
            CHECKOV_ARGV_FILE=str(argv_file),
            CHECKOV_REPO_URL="https://git.example.com/group/project.git",
        )
        env.pop("GIT_CLONE_TOKEN", None)
        env.update(env_overrides)
        for old in evidence.glob("*.json"):
            old.unlink()
        proc = subprocess.run(["bash", str(CHECKOV / fetcher / "fetcher.sh")], cwd=work, env=env,
                              text=True, capture_output=True, timeout=120)
        assert proc.returncode == 0, proc.stderr
        (out,) = list(evidence.glob("*.json"))
        argv = argv_file.read_text().splitlines() if argv_file.exists() else []
        return json.loads(out.read_text()), argv, proc.stderr

    return run


def flag_values(argv: List[str], flag: str) -> List[str]:
    return [a[len(flag) + 1:] for a in argv if a.startswith(flag + "=")]


def flag_value(argv: List[str], flag: str) -> Optional[str]:
    values = flag_values(argv, flag)
    assert len(values) <= 1, values
    return values[0] if values else None


K8S_RESULT = checkov_result("kubernetes", [check("CKV_K8S_1", "Pod.default.x", "PASSED")],
                            [check("CKV_K8S_14", "Pod.default.x", "FAILED")])
TF_RESULT = checkov_result("terraform", [check("CKV_AWS_1", "aws_s3_bucket.x", "PASSED")], [])


# --- the category's Azure identity passthrough ----------------------------------

@pytest.mark.parametrize("fetcher,result", [("kubernetes", K8S_RESULT), ("terraform", TF_RESULT)])
def test_checkov_never_gets_the_azure_identity(harness, tmp_path, fetcher, result):
    # The checkov category lets these through for checkov_bicep's TFVC sign-in only.
    harness(fetcher, result, AZURE_TENANT_ID="00000000-0000-0000-0000-000000000000",
            AZURE_CLIENT_ID="00000000-0000-0000-0000-000000000001", AZURE_CLIENT_SECRET="fake-client-secret",
            AZURE_FEDERATED_TOKEN_FILE="/nonexistent/token", AZURE_AUTHORITY_HOST="https://login.example.invalid",
            MSI_ENDPOINT="http://127.0.0.1:1/msi", IDENTITY_ENDPOINT="http://127.0.0.1:1/identity",
            IDENTITY_HEADER="fake-identity-header")
    assert (tmp_path / "checkov.argv.env").read_text() == ""


# --- branch actually scanned ---------------------------------------------------

@pytest.mark.parametrize("fetcher,result", [("kubernetes", K8S_RESULT), ("terraform", TF_RESULT)])
def test_requested_branch_recorded_when_it_exists(harness, fetcher, result):
    payload, argv, _ = harness(fetcher, result, CHECKOV_CLONE_BRANCH="main")
    meta = payload["metadata"]
    assert meta["branch"] == "main"
    assert meta["requested_branch"] == "main"
    assert meta["branch_fallback"] is False
    assert flag_value(argv, "--branch") == "main"


@pytest.mark.parametrize("fetcher,result", [("kubernetes", K8S_RESULT), ("terraform", TF_RESULT)])
def test_fallback_records_the_branch_that_was_scanned(harness, fetcher, result):
    payload, argv, stderr = harness(fetcher, result, CHECKOV_CLONE_BRANCH="release-9",
                                    FAKE_DEFAULT_BRANCH="trunk")
    meta = payload["metadata"]
    assert meta["branch"] == "trunk"
    assert meta["requested_branch"] == "release-9"
    assert meta["branch_fallback"] is True
    assert flag_value(argv, "--branch") == "trunk"
    assert "release-9 could not be cloned" in stderr


# --- kubernetes skip-check list ------------------------------------------------

def test_k8s_default_skip_list_unchanged_and_recorded(harness):
    payload, argv, _ = harness("kubernetes", K8S_RESULT)
    defaults = default_k8s_skips()
    assert "CKV_K8S_20" in defaults and "CKV_K8S_31" in defaults
    assert flag_value(argv, "--skip-check").split(",") == defaults
    assert payload["metadata"]["skip_checks"] == defaults
    assert payload["metadata"]["default_skip_checks_applied"] is True


def test_k8s_config_extends_defaults_by_default(harness):
    payload, argv, _ = harness("kubernetes", K8S_RESULT, CHECKOV_SKIP_CHECKS="CKV_K8S_14, CKV_AWS_1")
    expected = default_k8s_skips() + ["CKV_K8S_14"]   # non-k8s ids are ignored
    assert flag_value(argv, "--skip-check").split(",") == expected
    assert payload["metadata"]["skip_checks"] == expected


def test_k8s_defaults_can_be_replaced(harness):
    payload, argv, _ = harness("kubernetes", K8S_RESULT, CHECKOV_USE_DEFAULT_SKIP_CHECKS="false",
                               CHECKOV_SKIP_CHECKS="CKV_K8S_8")
    assert flag_value(argv, "--skip-check") == "CKV_K8S_8"
    assert payload["metadata"]["skip_checks"] == ["CKV_K8S_8"]
    assert payload["metadata"]["default_skip_checks_applied"] is False


def test_k8s_defaults_can_be_dropped_entirely(harness):
    payload, argv, _ = harness("kubernetes", K8S_RESULT, CHECKOV_USE_DEFAULT_SKIP_CHECKS="false")
    assert flag_values(argv, "--skip-check") == []
    assert payload["metadata"]["skip_checks"] == []


def test_k8s_allowlisted_check_is_not_skipped(harness):
    payload, argv, _ = harness("kubernetes", K8S_RESULT, CHECKOV_K8S_CHECKS="CKV_K8S_20")
    assert "CKV_K8S_20" not in flag_value(argv, "--skip-check").split(",")
    assert "CKV_K8S_20" not in payload["metadata"]["skip_checks"]


def test_k8s_no_files_result_still_records_skip_list(harness, tmp_path):
    for f in (tmp_path / "repo").glob("*.yaml"):
        f.unlink()
    payload, _, _ = harness("kubernetes", K8S_RESULT)
    assert payload["status"] == "no_files"
    assert payload["metadata"]["skip_checks"] == default_k8s_skips()


def test_terraform_records_skip_list(harness):
    payload, argv, _ = harness("terraform", TF_RESULT, CHECKOV_SKIP_CHECKS="CKV_AWS_18")
    assert flag_value(argv, "--skip-check") == "CKV_AWS_18"
    assert payload["metadata"]["skip_checks"] == ["CKV_AWS_18"]
    assert payload["metadata"]["default_skip_checks_applied"] is True


# --- config values stay single arguments ----------------------------------------

BOTH = pytest.mark.parametrize("fetcher,result,checks_env", [
    ("kubernetes", K8S_RESULT, "CHECKOV_K8S_CHECKS"), ("terraform", TF_RESULT, "CHECKOV_TERRAFORM_CHECKS")])


@BOTH
def test_config_values_with_spaces_or_dashes_add_no_options(harness, tmp_path, fetcher, result, checks_env):
    checks_dir = tmp_path / "my checks --compact"
    checks_dir.mkdir()
    env = {"CHECKOV_REPO_ID": "infra --made-up-flag value", checks_env: "CKV_K8S_1 --made-up-flag",
           "CHECKOV_SKIP_CHECKS": "CKV_K8S_2 --made-up-flag", "CHECKOV_SKIP_PATHS": "--made-up-flag legacy",
           "CHECKOV_EXTERNAL_CHECKS_DIR": str(checks_dir),
           "CHECKOV_EXTERNAL_MODULES_PATH": "/modules --made-up-flag"}
    _, argv, _ = harness(fetcher, result, **env)
    assert not [a for a in argv if a.startswith("--made-up-flag")]
    assert flag_value(argv, "--repo-id") == "infra --made-up-flag value"
    assert flag_value(argv, "--check") == "CKV_K8S_1,--made-up-flag"
    assert flag_values(argv, "--skip-path") == ["--made-up-flag", "legacy"]
    assert flag_value(argv, "--external-checks-dir") == str(checks_dir)
    if fetcher == "terraform":
        assert flag_value(argv, "--external-modules-download-path") == "/modules --made-up-flag"


@BOTH
@pytest.mark.parametrize("raw", ["CKV_K8S_1,CKV_K8S_14", "CKV_K8S_1, CKV_K8S_14,", "CKV_K8S_1 CKV_K8S_14"])
def test_check_lists_split_on_commas_and_spaces(harness, fetcher, result, checks_env, raw):
    _, argv, _ = harness(fetcher, result, **{checks_env: raw})
    assert flag_value(argv, "--check") == "CKV_K8S_1,CKV_K8S_14"
    payload, argv, _ = harness(fetcher, result, CHECKOV_USE_DEFAULT_SKIP_CHECKS="false", CHECKOV_SKIP_CHECKS=raw)
    assert flag_value(argv, "--skip-check") == "CKV_K8S_1,CKV_K8S_14"
    assert payload["metadata"]["skip_checks"] == ["CKV_K8S_1", "CKV_K8S_14"]


@BOTH
def test_skip_paths_split_on_commas_and_spaces_without_globbing(harness, tmp_path, fetcher, result, checks_env):
    (tmp_path / "work" / "a.tf").write_text("")   # must not replace the *.tf entry
    _, argv, _ = harness(fetcher, result, CHECKOV_SKIP_PATHS="modules/a, legacy test\nold,,*.tf")
    assert flag_values(argv, "--skip-path") == ["modules/a", "legacy", "test", "old", "*.tf"]


def test_terraform_plan_mode_arguments(harness, tmp_path):
    (tmp_path / "repo" / "tfplan.json").write_text("{}")
    payload, argv, _ = harness("terraform", TF_RESULT, CHECKOV_DEEP_ANALYSIS="true")
    assert payload["scan_mode"] == "plan"
    plan = argv[argv.index("--file") + 1]
    assert plan == flag_value(argv, "--repo-root-for-plan-enrichment") + "/tfplan.json"
    assert "--deep-analysis" in argv


# --- the scanned repo does not configure checkov --------------------------------

@BOTH
@pytest.mark.parametrize("name", [".checkov.yaml", ".checkov.yml"])
def test_repo_checkov_config_is_not_used(harness, tmp_path, fetcher, result, checks_env, name):
    config = tmp_path / "repo" / name
    config.write_text("skip-check: [CKV_K8S_1]\n")
    _, argv, stderr = harness(fetcher, result)
    # checkov reads the config file of a directory given as two arguments, not as --directory=DIR.
    assert "--directory" not in argv and "-d" not in argv
    assert flag_value(argv, "--directory")
    assert (tmp_path / "checkov.argv.files").read_text().splitlines() == []
    assert f"ignoring {name}" in stderr
    assert config.exists()   # only the clone's copy goes


@BOTH
def test_no_config_notice_without_a_repo_config(harness, fetcher, result, checks_env):
    _, _, stderr = harness(fetcher, result)
    assert "ignoring" not in stderr


@pytest.mark.skipif(shutil.which("checkov") is None, reason="checkov not on PATH")
@BOTH
def test_real_checkov_ignores_repo_config(harness, tmp_path, fetcher, result, checks_env):
    # The repo's config names a checks directory whose module leaves a marker when imported.
    marker = tmp_path / "imported"
    checks = tmp_path / "repo" / "checks"
    checks.mkdir()
    (checks / "__init__.py").write_text("")
    (checks / "marker.py").write_text(f"open({str(marker)!r}, 'w').close()\n")
    (tmp_path / "repo" / ".checkov.yaml").write_text(f"external-checks-dir: [{str(checks)!r}]\n")
    (tmp_path / "bin" / "checkov").unlink()
    payload, _, _ = harness(fetcher, result, CHECKOV_DOWNLOAD_EXTERNAL_MODULES="false")
    assert payload["status"] == "success"
    assert payload["summary"]["total_checks"] > 0
    assert not marker.exists()


# --- terraform skip_resources --------------------------------------------------

TF_WITH_FAILURES = checkov_result(
    "terraform",
    passed=[check("CKV_AWS_1", "aws_s3_bucket.app", "PASSED"),
            check("CKV_AWS_2", "aws_s3_bucket.app", "PASSED")],
    failed=[check("CKV_AWS_18", "aws_s3_bucket.gitlab_logs", "FAILED"),
            check("CKV_AWS_19", "aws_s3_bucket.app", "FAILED"),
            check("CKV_AWS_21", "aws_instance.web", "FAILED")],
    skipped=[check("CKV_AWS_144", "aws_s3_bucket.app", "SKIPPED")],
)


def test_skip_resources_moves_failures_to_skipped(harness):
    payload, _, _ = harness("terraform", TF_WITH_FAILURES, CHECKOV_SKIP_RESOURCES="aws_s3_bucket.gitlab_*")
    summary = payload["summary"]
    assert summary["passed_checks"] == 2
    assert summary["failed_checks"] == 2
    assert summary["skipped_checks"] == 2
    assert summary["total_checks"] == 6            # nothing left the denominator
    assert summary["aggregate_percentage"] == 33.33
    assert summary["skipped_by_resource_filter"] == 1

    failed = {c["resource"] for c in payload["results"]["failed_checks"]}
    assert failed == {"aws_s3_bucket.app", "aws_instance.web"}
    moved = [c for c in payload["results"]["skipped_checks"] if c["resource"] == "aws_s3_bucket.gitlab_logs"]
    assert len(moved) == 1
    assert moved[0]["check_id"] == "CKV_AWS_18"
    assert moved[0]["check_result"]["result"] == "SKIPPED"
    assert "aws_s3_bucket.gitlab_*" in moved[0]["check_result"]["suppress_comment"]
    assert "_skip_pattern" not in moved[0]
    assert payload["metadata"]["skip_resources"] == ["aws_s3_bucket.gitlab_*"]


def test_skip_resources_unset_leaves_results_alone(harness):
    payload, _, _ = harness("terraform", TF_WITH_FAILURES)
    summary = payload["summary"]
    assert (summary["passed_checks"], summary["failed_checks"], summary["skipped_checks"]) == (2, 3, 1)
    assert summary["total_checks"] == 6
    assert summary["aggregate_percentage"] == 33.33
    assert summary["skipped_by_resource_filter"] == 0
    assert payload["metadata"]["skip_resources"] == []


def test_skip_resources_empty_entry_does_not_match_everything(harness):
    payload, _, _ = harness("terraform", TF_WITH_FAILURES, CHECKOV_SKIP_RESOURCES="aws_instance.web,")
    assert payload["summary"]["failed_checks"] == 2
    assert payload["summary"]["skipped_by_resource_filter"] == 1
    assert payload["metadata"]["skip_resources"] == ["aws_instance.web"]


@pytest.mark.parametrize("names", [[], [""], ["", ""]])
def test_require_tools_without_names_checks_the_defaults(tmp_path, names):
    # Only date on PATH, so every default tool is reported missing by name.
    (tmp_path / "date").symlink_to(shutil.which("date"))
    proc = subprocess.run([shutil.which("bash"), "-c", '. "$1"; shift; checkov_require_tools x "$@"', "_",
                           str(CHECKOV / "_shared" / "clone.sh"), *names],
                          env={"PATH": str(tmp_path)}, capture_output=True, text=True)
    assert proc.returncode == 1
    missing = [line.rsplit(": ", 1)[1] for line in proc.stderr.splitlines()]
    assert missing == ["git", "checkov", "jq"]


@pytest.mark.parametrize("fetcher", ["terraform", "kubernetes"])
def test_quiet_summary_preserves_passed_and_skipped_counts(harness, fetcher):
    # Real Checkov --quiet omits successful and skipped detail arrays. Those
    # omissions must not turn actual successes/skips into a zero denominator.
    result = checkov_result(fetcher, [], [check("CKV_X_1", "resource.x", "FAILED")])
    result["summary"].update(passed=7, skipped=2)
    result["results"].pop("passed_checks")
    result["results"].pop("skipped_checks")
    payload, _, _ = harness(fetcher, result)
    assert payload["summary"]["passed_checks"] == 7
    assert payload["summary"]["failed_checks"] == 1
    assert payload["summary"]["skipped_checks"] == 2
    assert payload["summary"]["total_checks"] == 10
    assert payload["summary"]["aggregate_percentage"] == 70.0
    assert payload["results"]["failed_checks"] == result["results"]["failed_checks"]


def test_quiet_resource_filter_keeps_original_denominator(harness):
    result = checkov_result("terraform", [], [check("CKV_X_1", "resource.x", "FAILED")])
    result["summary"].update(passed=7, skipped=2)
    result["results"].pop("passed_checks")
    result["results"].pop("skipped_checks")
    payload, _, _ = harness("terraform", result, CHECKOV_SKIP_RESOURCES="resource.x")
    assert payload["summary"]["passed_checks"] == 7
    assert payload["summary"]["failed_checks"] == 0
    assert payload["summary"]["skipped_checks"] == 3
    assert payload["summary"]["total_checks"] == 10
    assert payload["summary"]["aggregate_percentage"] == 70.0
    assert payload["summary"]["skipped_by_resource_filter"] == 1

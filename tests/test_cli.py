"""Tests for the unified `paramify` CLI (framework.cli).

The central guarantee these tests protect is the parity invariant:

    Everything a human can do in the TUI, the CLI can do.

Because every front-end talks only to ``framework.api``, that reduces to: every
``api`` capability the TUI uses has a corresponding CLI command. The
``test_parity_*`` tests enforce that by reading the TUI source directly (AST
walk) — not a hand-maintained literal — so a future TUI capability backed by a
new ``api`` function turns the suite red until a CLI command is added for it.

The rest smoke the commands end-to-end against the real repo, covering both the
``--json`` contract (the AI/skill surface) and the human render (what users see,
including the ``run`` streaming printer).

Run: ``pytest tests/test_cli.py`` (needs an editable install: ``pip install -e .``).
"""

from __future__ import annotations

import ast
import json
import os
from pathlib import Path

import pytest
from typer.main import get_command
from typer.testing import CliRunner

from framework import api, cli
from framework.cli import app
from tests.paramify_fake import reads_through

REPO_ROOT = Path(__file__).resolve().parent.parent
runner = CliRunner()


# --------------------------------------------------------------------------- #
# Command registry introspection
# --------------------------------------------------------------------------- #

def _registered():
    """Return (top_level, manifest_subcommand, scripts_subcommand) names."""
    cmd = get_command(app)
    top = set(cmd.commands.keys())
    manifest = set(cmd.commands["manifest"].commands.keys())
    scripts = set(cmd.commands["scripts"].commands.keys())
    return top, manifest, scripts


def _subcommands(group: str) -> set:
    """Subcommand names registered under one top-level group."""
    return set(get_command(app).commands[group].commands.keys())


EXPECTED_TOP = {
    "list", "catalog", "describe", "ksi", "doctor", "manifests", "runs",
    "evidence", "validate", "run", "upload", "manifest", "scripts", "programs",
    "assessments", "capabilities", "artifacts", "issues", "tui", "stacks",
}
EXPECTED_PROGRAMS = {"list", "target"}
EXPECTED_ASSESSMENTS = {"list", "select"}
EXPECTED_CAPABILITIES = {"list", "show"}
EXPECTED_ARTIFACTS = {"list", "pull"}
EXPECTED_ISSUES = {"upload"}
EXPECTED_MANIFEST = {
    "init", "new", "add", "remove", "set-config", "set-secret",
    "add-target", "remove-target", "set-platform-config",
    "set-passthrough", "set-output-dir", "set-stack", "set-owner", "show",
}
EXPECTED_SCRIPTS = {"sync"}


def test_all_expected_commands_registered():
    top, manifest, scripts = _registered()
    assert EXPECTED_TOP <= top, f"missing top-level commands: {EXPECTED_TOP - top}"
    assert EXPECTED_MANIFEST <= manifest, f"missing manifest subcommands: {EXPECTED_MANIFEST - manifest}"
    assert EXPECTED_SCRIPTS <= scripts, f"missing scripts subcommands: {EXPECTED_SCRIPTS - scripts}"


def test_programs_subcommands_registered():
    """Assert the subcommands are actually attached to the sub-app.

    Worth its own test: a @programs_app.command decorator placed after the
    module's `if __name__ == "__main__": app()` line never runs before dispatch,
    so the group loads but reports "No such command" at runtime.
    """
    programs = set(get_command(app).commands["programs"].commands.keys())
    assert EXPECTED_PROGRAMS <= programs, f"missing programs subcommands: {EXPECTED_PROGRAMS - programs}"


def test_assessments_and_issues_subcommands_registered():
    """Same guard as above for the issue-report groups: a decorator that never
    runs leaves the group visible but every subcommand missing at dispatch."""
    assessments = _subcommands("assessments")
    issues = _subcommands("issues")
    assert EXPECTED_ASSESSMENTS <= assessments, (
        f"missing assessments subcommands: {EXPECTED_ASSESSMENTS - assessments}"
    )
    assert EXPECTED_ISSUES <= issues, f"missing issues subcommands: {EXPECTED_ISSUES - issues}"


def test_workspace_lookups_read_token_from_dotenv(tmp_path, monkeypatch):
    """`paramify assessments list` (and `programs list`) must see a token in
    `.env` the same way `paramify upload` does. Otherwise a working `.env` looks
    unset and the command fails before it ever hits the API."""
    monkeypatch.delenv("PARAMIFY_API_TOKEN", raising=False)
    monkeypatch.delenv("PARAMIFY_UPLOAD_API_TOKEN", raising=False)
    monkeypatch.delenv("PARAMIFY_API_BASE_URL", raising=False)

    def fake_load_dotenv(*_a, **_k):
        os.environ["PARAMIFY_UPLOAD_API_TOKEN"] = "from-dotenv"
        os.environ["PARAMIFY_API_BASE_URL"] = "https://example.test/api/v0"
        return True

    monkeypatch.setattr(api, "load_dotenv", fake_load_dotenv)

    seen: dict = {}

    class _Resp:
        status_code = 200
        text = "{}"

        def json(self):
            return {"assessments": []}

    def fake_get(url, headers=None, params=None, timeout=None):
        seen["auth"] = (headers or {}).get("Authorization")
        seen["url"] = url
        return _Resp()

    monkeypatch.setattr("framework.paramify.client.requests.Session", lambda: reads_through(fake_get))
    api.list_assessments()
    assert seen["auth"] == "Bearer from-dotenv"
    assert seen["url"].startswith("https://example.test/api/v0/")


def test_capabilities_and_artifacts_subcommands_registered():
    """Same decorator guard as the groups above."""
    capabilities = _subcommands("capabilities")
    artifacts = _subcommands("artifacts")
    assert EXPECTED_CAPABILITIES <= capabilities, (
        f"missing capabilities subcommands: {EXPECTED_CAPABILITIES - capabilities}"
    )
    assert EXPECTED_ARTIFACTS <= artifacts, (
        f"missing artifacts subcommands: {EXPECTED_ARTIFACTS - artifacts}"
    )


def test_issues_upload_accepts_force():
    """--force is the supported way to re-intake; if the flag disappears, the
    only remaining option is deleting the log, which re-sends every file."""
    cmd = get_command(app).commands["issues"].commands["upload"]
    assert "force" in {p.name for p in cmd.params}


@pytest.fixture(autouse=True)
def _no_dotenv(monkeypatch):
    """No test here reads the developer's own `.env`: doctor, `run` and set-stack load it."""
    monkeypatch.setenv("PYTHON_DOTENV_DISABLED", "1")


def test_doctor_json_ok_without_manifest():
    """Without a manifest, doctor is a Python-version gate; tools are advisory."""
    result = runner.invoke(app, ["doctor", "--json"])
    assert result.exit_code == 0, result.output
    rep = json.loads(result.output)
    assert rep["python"]["ok"] is True
    assert rep["ok"] is True
    assert rep["tools_required"] is False
    assert rep["manifest"] is None


def test_doctor_with_credential_free_demo_manifest():
    """The demo manifest has no secrets, so doctor passes with a manifest too."""
    result = runner.invoke(app, ["doctor", "examples/demo.yaml", "--json"])
    assert result.exit_code == 0, result.output
    rep = json.loads(result.output)
    assert rep["tools_required"] is True
    assert rep["manifest"]["ok"] is True


# --------------------------------------------------------------------------- #
# Doctor: dependency checks are scoped to the categories a manifest uses, so a
# run is never told to install something it will not touch.
# --------------------------------------------------------------------------- #

def _doctor_json(tmp_path, manifest_body: str, *args) -> dict:
    path = tmp_path / "m.yaml"
    path.write_text(manifest_body)
    result = runner.invoke(app, ["doctor", str(path), "--json", *args])
    return json.loads(result.output)


def test_doctor_scopes_dependencies_to_the_manifests_categories(tmp_path):
    """An azure-only manifest checks azure packages and demands no CLI at all."""
    rep = _doctor_json(tmp_path, "run:\n  fetchers:\n    - use: azure_defender_plans\n")
    assert rep["categories"] == ["azure"]
    assert rep["tools"] == [], "azure is pure-SDK; no binary should be required"
    assert [g["category"] for g in rep["packages"]] == ["azure"]


def test_doctor_does_not_demand_cloud_deps_for_an_unrelated_category(tmp_path):
    """The regression this guards: a GitLab run being told to install the aws CLI."""
    rep = _doctor_json(tmp_path, "run:\n  fetchers:\n    - use: gitlab_project_summary\n")
    assert rep["categories"] == ["gitlab"]
    assert rep["tools"] == []
    assert rep["packages"] == []


def test_doctor_requires_the_declared_tools_for_a_bash_category(tmp_path):
    """k8s reaches EKS through `aws eks update-kubeconfig`, so aws counts too."""
    rep = _doctor_json(tmp_path, "run:\n  fetchers:\n    - use: k8s_eks_microservice_segmentation\n")
    assert {t["name"] for t in rep["tools"]} == {"aws", "kubectl", "jq"}


# The demo category needs nothing installed, which is the point: these two assert
# on the whole-report `ok`, so an azure manifest would have them measuring whether
# the Azure SDKs happen to be present. CI installs only the core dependencies.
DEMO_MANIFEST = "run:\n  fetchers:\n    - use: demo_hello\n"


def test_doctor_reports_upload_readiness_without_gating_on_it(monkeypatch, tmp_path):
    """Collecting without uploading is legitimate, so a missing token informs only."""
    monkeypatch.delenv("PARAMIFY_UPLOAD_API_TOKEN", raising=False)
    monkeypatch.delenv("PARAMIFY_API_TOKEN", raising=False)
    rep = _doctor_json(tmp_path, DEMO_MANIFEST)
    assert rep["upload"]["token_present"] is False
    assert rep["upload"]["ok"] is False
    assert rep["ok"] is True, "a missing upload token must not fail a collect-only preflight"


def test_doctor_require_upload_gates_on_the_token(monkeypatch, tmp_path):
    monkeypatch.delenv("PARAMIFY_UPLOAD_API_TOKEN", raising=False)
    monkeypatch.delenv("PARAMIFY_API_TOKEN", raising=False)
    rep = _doctor_json(tmp_path, DEMO_MANIFEST, "--require-upload")
    assert rep["ok"] is False
    assert rep["upload"]["ok"] is False, "the token is why it failed, not a missing dep"


def test_doctor_reports_the_upload_destination(monkeypatch, tmp_path):
    """Stage-vs-production is silent once an upload succeeds, so surface it first."""
    monkeypatch.setenv("PARAMIFY_UPLOAD_API_TOKEN", "tok")
    monkeypatch.setenv("PARAMIFY_API_BASE_URL", "https://stage.paramify.com/api/v0")
    rep = _doctor_json(tmp_path, "run:\n  fetchers:\n    - use: azure_defender_plans\n")
    assert rep["upload"]["base_url_label"] == "stage"
    assert rep["upload"]["base_url_source"] == "PARAMIFY_API_BASE_URL"


# --------------------------------------------------------------------------- #
# Doctor: a manifest is preflighted for runnability, not just for set env vars.
# The gap these close is a green doctor followed by a failed run — a typo'd
# fetcher name, an unset required field, or a secret whose value is unusable.
# --------------------------------------------------------------------------- #

OKTA_MANIFEST = (
    "run:\n"
    "  fetchers:\n"
    "    - use: okta_phishing_resistant_mfa\n"
    "      secrets:\n"
    "        api_token: ${env:OKTA_API_TOKEN}\n"
    "        org_url: ${env:OKTA_ORG_URL}\n"
)


def test_doctor_rejects_a_manifest_the_runner_would_refuse(tmp_path):
    """A misspelled `use:` has no secrets to scan, so presence checking read clean."""
    rep = _doctor_json(
        tmp_path, "run:\n  fetchers:\n    - use: okta_phishing_resistent_mfa\n"
    )
    assert rep["manifest"]["valid"] is False
    assert any("unknown fetcher" in e for e in rep["manifest"]["errors"])
    assert rep["manifest"]["fetchers"][0]["known"] is False
    assert rep["ok"] is False, "doctor must not pass a manifest the run will refuse"


def test_doctor_reports_a_missing_required_target_field(tmp_path):
    """gitlab_project_summary supports_targets with a required field: no targets[] = no run."""
    rep = _doctor_json(tmp_path, "run:\n  fetchers:\n    - use: gitlab_project_summary\n")
    assert rep["manifest"]["valid"] is False
    assert any("targets" in e for e in rep["manifest"]["errors"])


def test_doctor_reports_an_unparseable_manifest_instead_of_raising(tmp_path):
    """Malformed YAML is a finding, not a traceback out of the CLI."""
    rep = _doctor_json(tmp_path, "run:\n  fetchers:\n   - use: [oops\n")
    assert rep["manifest"]["valid"] is False
    assert any("could not read" in e for e in rep["manifest"]["errors"])
    assert rep["ok"] is False


def test_doctor_counts_a_whitespace_only_secret_as_missing(monkeypatch, tmp_path):
    """The worst case for a presence check: set, so nothing looks wrong; unusable."""
    monkeypatch.setenv("OKTA_API_TOKEN", "   ")
    monkeypatch.setenv("OKTA_ORG_URL", "https://dev-123.okta.com")
    rep = _doctor_json(tmp_path, OKTA_MANIFEST)
    assert rep["manifest"]["secrets_ok"] is False
    assert rep["manifest"]["fetchers"][0]["missing"] == ["OKTA_API_TOKEN"]


def test_doctor_warns_about_unusable_secret_values_without_failing(monkeypatch, tmp_path):
    """Quotes and a scheme-less URL are copy-paste artifacts: report, do not gate.

    They stay advisory because a legitimate value can look odd, and the whole
    point of these is that they are guesses about intent.
    """
    monkeypatch.setenv("OKTA_API_TOKEN", '"abc123"')
    monkeypatch.setenv("OKTA_ORG_URL", "dev-123.okta.com\n")
    rep = _doctor_json(tmp_path, OKTA_MANIFEST)
    warnings = rep["manifest"]["warnings"]
    assert any("wrapped in \" quotes" in w for w in warnings)
    assert any("whitespace" in w for w in warnings)
    assert any("no http(s):// scheme" in w for w in warnings)
    assert rep["manifest"]["secrets_ok"] is True
    assert rep["manifest"]["ok"] is True, "value-shape guesses must not gate the exit code"


def test_doctor_confirms_a_valid_manifest_out_loud(tmp_path):
    """Silence on validity would read as 'not checked'."""
    path = tmp_path / "m.yaml"
    path.write_text("run:\n  fetchers:\n    - use: demo_hello\n")
    result = runner.invoke(app, ["doctor", str(path)])
    assert "Manifest valid" in result.output


# --------------------------------------------------------------------------- #
# Parity invariant: every api function the TUI calls maps to a CLI command.
# Derived from the TUI SOURCE so it can't drift into a tautology.
# --------------------------------------------------------------------------- #

def _tui_api_calls() -> set[str]:
    """Every ``api.<name>`` attribute accessed anywhere under framework/tui/."""
    tui_dir = REPO_ROOT / "framework" / "tui"
    names: set[str] = set()
    for pyf in tui_dir.rglob("*.py"):
        if "__pycache__" in pyf.parts:
            continue
        tree = ast.parse(pyf.read_text(), filename=str(pyf))
        for node in ast.walk(tree):
            if (isinstance(node, ast.Attribute)
                    and isinstance(node.value, ast.Name)
                    and node.value.id == "api"):
                names.add(node.attr)
    return names


# Where each api function the TUI uses surfaces in the CLI. "<implicit>" = used
# by every command (repo discovery / manifest read+write plumbing) rather than
# its own command. Keep this in sync with the TUI; the test below enforces it.
API_TO_CLI = {
    "paramify_status": "status",
    "sync_validators": "validators sync",
    "list_artifacts": "artifacts list",
    "find_repo_root": "<implicit: every command>",
    "update_notice": "update",
    "update_plan": "update",
    "apply_update": "update",
    "rollback_update": "update",
    "discover": "<implicit: one fetcher-tree scan shared across a redraw>",
    "catalog": "list / catalog / describe",
    "fetcher_details": "describe",
    "list_manifests": "manifests",
    "read_manifest": "manifest show",
    # Read-only render helper: the runner's merged config view (platform <- entry)
    # behind what the manifest screen displays. No command of its own — the CLI
    # surfaces the same facts through `manifest show` + `validate`.
    "effective_config": "<implicit: manifest render>",
    "init_manifest": "manifest init",
    "new_manifest_path": "manifest new",
    # The name check new_manifest_path runs first; the TUI asks it alone so a
    # taken name is refused before the stack step.
    "new_manifest_target": "manifest new",
    "add_entry": "manifest add",
    "set_secret": "manifest set-secret",
    "set_fetcher_config": "manifest set-config",
    # The entry form's pattern-list box: a whole list at once, which exclude/unexclude/set-config write piecewise.
    "set_pattern_list": "manifest exclude / manifest unexclude / manifest set-config",
    "category_patterns": "<implicit: the inherited list the form opens on; manifest show prints it>",
    "category_value": "<implicit: the inherited list as written, a reference included; manifest show prints it>",
    "refresh_env": "<implicit: validate and run read .env before checking references>",
    "grammar_text": "describe",
    "set_output_dir": "manifest set-output-dir",
    # The Set up tab works by tool: one edit reaches every fetcher of it, which these commands write entry by entry.
    "add_fetchers": "manifest add",
    "set_shared_targets": "manifest add-target / manifest set-target / manifest remove-target",
    "use_shared_targets": "manifest set-target",
    "rename_variable": "manifest set-secret",
    "set_platform_config": "manifest set-platform-config",
    "clear_platform_config": "manifest unset-platform-config",
    "clear_fetcher_config": "manifest unset-config",
    "tool_views": "<implicit: the manifest by tool; manifest show and validate give the same facts>",
    "value_sources": "<implicit: where each variable's value is; env and doctor report it>",
    "save_secret": "env",  # --set
    "find_tools": "tools",
    "check_tool": "applies",
    "discovery_of": "<implicit: applies refuses a category without one>",
    "sync_env": "env",  # --write
    "remove_entry": "manifest remove",
    "add_target": "manifest add-target",
    "set_target": "manifest set-target",
    "remove_target": "manifest remove-target",
    "dump_manifest": "<implicit: every mutator>",
    "validate": "validate",
    "run": "run",
    "upload_preflight": "upload",
    "plan_upload": "upload",
    "list_stacks": "stacks",
    "set_stack": "manifest set-stack",
    "set_owner": "manifest set-owner",
    "generate_env": "env",
    "set_schedule": "manifest set-frequency",
    "validator_results": "artifacts list",
    "latest_validator_results": "<implicit: the newest result per validator, from artifacts list>",
    "result_for": "<implicit: one validator's row of artifacts list>",
    "newest_pipeline_files": "<implicit: the files a local validator test reads; paramify runs lists the runs>",
    "entry_frequency": "<implicit: the entry detail's frequency row; upload --plan shows the result>",
    "default_upload_values": "<implicit: the default upload.yaml the frequency row reads; upload reads it too>",
    "list_channel_owners": "manifest set-owner",  # and `validate --online`, and the TUI's owner picker
    "owner_notes": "validate",  # --online
    "manifest_owners": "validate",  # --online: only a manifest that sets an owner lists the owners
    "upload_readiness": "manifest set-stack",  # its token check; `doctor` reports it too
    "upload_run": "upload",
    "scripts_sync_preflight": "scripts sync",
    "scripts_sync": "scripts sync",
    "list_runs": "runs",
    "read_evidence": "evidence",
    "read_issue_report": "evidence",
    "preview_issue_report": "evidence",
    "issues_upload_preflight": "issues upload",
    "issues_upload_run": "issues upload",
    "list_assessments": "assessments list",
    "set_assessment": "assessments select",
    "set_close_cycle": "assessments select",  # --close-cycle
    "issues_jobs": "issues jobs",
    "preset_sheet": "preset",
    "render_preset_sheet": "preset",
    "issues_job_action": "issues jobs",  # --retry / --cancel
    "issues_close": "issues close",
    "latest_run": "upload",  # and `issues upload`: the run picked with no run-dir
    # Read-only label helper: how an assessment is named in the picker. The CLI
    # applies the same function to its own list output.
    "assessment_display_name": "<implicit: assessment label>",
    # Backs -f / -m on every manifest-taking CLI command, and --manifest on the
    # console. The two resolving differently is what let a bare name fork a
    # manifest, so both front ends deliberately call the same function.
    "resolve_manifest_path": "<implicit: -f / --manifest resolution>",
    # Not a call — the exception resolve_manifest_path raises, caught in the
    # console's launch path. The walker collects every api.<name> attribute,
    # which is the right breadth, so an exception type has to be mapped too.
    "ManifestNotFound": "<implicit: the -f / --manifest error path>",
}


def test_parity_walker_finds_tui_api_calls():
    """Guard the AST walker itself — if it finds nothing, every parity test
    below would pass vacuously."""
    used = _tui_api_calls()
    assert len(used) >= 15, f"AST walk found only {used} — walker likely broken"


def test_parity_every_tui_api_call_has_a_cli_home():
    """The real invariant, source-derived: if the TUI starts calling a new api
    function, this fails until API_TO_CLI (and a CLI command) covers it."""
    used = _tui_api_calls()
    uncovered = used - set(API_TO_CLI)
    assert not uncovered, (
        f"TUI calls api functions with no CLI mapping: {uncovered}. "
        "Add a CLI command for each (or an <implicit> note in API_TO_CLI)."
    )


def test_parity_mapped_commands_actually_exist():
    """Every concrete command named in API_TO_CLI is really registered."""
    top, manifest, scripts = _registered()
    groups = {
        "manifest": manifest,
        "scripts": scripts,
        "assessments": _subcommands("assessments"),
        "issues": _subcommands("issues"),
        "validators": _subcommands("validators"),
        "artifacts": _subcommands("artifacts"),
    }
    for api_fn, where in API_TO_CLI.items():
        if where.startswith("<implicit"):
            continue
        for token in (t.strip() for t in where.split(" / ")):
            group, _, sub = token.partition(" ")
            if sub and group in groups:
                assert sub in groups[group], f"{api_fn}: {group} subcommand '{sub}' not registered"
            else:
                assert token in top, f"{api_fn}: command '{token}' not registered"


# --------------------------------------------------------------------------- #
# Fixtures
# --------------------------------------------------------------------------- #

@pytest.fixture
def in_repo(monkeypatch):
    """Run with cwd = repo root, so api.find_repo_root() resolves correctly."""
    monkeypatch.chdir(REPO_ROOT)
    return REPO_ROOT


@pytest.fixture(scope="module")
def fetchers():
    """A few representative fetchers pulled from the live catalog."""
    cat = api.catalog(api.find_repo_root(REPO_ROOT))
    allf = [f for c in cat["categories"] for f in c["fetchers"]]
    assert allf, "no fetchers discovered — cannot run parity smoke tests"
    # A fetcher whose only requirements are its secrets: wiring them must make the
    # manifest valid. One with required config that has no default (a portal URL,
    # a course list) would still be invalid, so it is skipped. The catalog lists a
    # category's secrets on each fetcher, but the category's config only in its
    # platform block, so both lists are checked.
    with_secret = next(
        (
            f for cat_ in cat["categories"] for f in cat_["fetchers"]
            if f["secrets"] and not f["supports_targets"]
            and not any(
                c.get("required") and c.get("default") is None
                for c in [*f["config"], *((cat_.get("platform") or {}).get("config") or [])]
            )
        ),
        None,
    )
    fanout = next((f for f in allf if f["supports_targets"]), None)
    return {"any": allf[0], "with_secret": with_secret, "fanout": fanout}


def _json(result):
    """Parse the JSON a --json command printed to stdout (no stderr in json mode)."""
    assert result.exit_code == 0, f"exit={result.exit_code}\n{result.output}"
    return json.loads(result.output)


def _json_err(result):
    """Parse the JSON an error path printed (--json still emits a JSON body on exit 1)."""
    assert result.exit_code == 1, f"exit={result.exit_code}\n{result.output}"
    return json.loads(result.output)


def _entry(manifest_dict, use):
    for e in manifest_dict["run"]["fetchers"]:
        if e["use"] == use:
            return e
    return None


# --------------------------------------------------------------------------- #
# Help (-h parity with the old argparse CLI)
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("argv", [["-h"], ["list", "-h"], ["manifest", "-h"], ["manifest", "add", "-h"]])
def test_dash_h_shows_help_and_exits_0(argv):
    result = runner.invoke(app, argv)
    assert result.exit_code == 0, f"{argv}: exit {result.exit_code}\n{result.output}"
    assert "Usage" in result.output


# --------------------------------------------------------------------------- #
# Read / discover commands — JSON
# --------------------------------------------------------------------------- #

def test_list_json(in_repo):
    data = _json(runner.invoke(app, ["list", "--json"]))
    assert isinstance(data, list) and data
    assert {"name", "version", "supports_targets", "category"} <= set(data[0])


def test_catalog_json(in_repo):
    data = _json(runner.invoke(app, ["catalog", "--json"]))
    assert "categories" in data


def test_describe_json(in_repo, fetchers):
    name = fetchers["any"]["name"]
    data = _json(runner.invoke(app, ["describe", name, "--json"]))
    assert data["name"] == name
    # Existing fetchers omit `kind` in fetcher.yaml, which must still describe as
    # evidence so a front-end does not treat them as issue reports.
    assert data["kind"] == "evidence"
    assert "issue_report" not in data


def test_describe_unknown_exits_1(in_repo):
    result = runner.invoke(app, ["describe", "definitely_not_a_fetcher"])
    assert result.exit_code == 1


def test_manifests_json(in_repo):
    data = _json(runner.invoke(app, ["manifests", "--json"]))
    assert isinstance(data, list)  # repo ships some, but [] is also valid


def test_runs_json_empty(tmp_path):
    data = _json(runner.invoke(app, ["runs", "--output-dir", str(tmp_path), "--json"]))
    assert data == []


def test_evidence_json_raw(tmp_path):
    f = tmp_path / "ev.json"
    f.write_text(json.dumps({"hello": "world"}))
    data = _json(runner.invoke(app, ["evidence", str(f), "--json"]))
    assert data["enveloped"] is False
    assert data["payload"] == {"hello": "world"}


def test_evidence_json_enveloped(tmp_path):
    f = tmp_path / "ev.json"
    f.write_text(json.dumps({
        "schema_version": "1.0",
        "metadata": {"fetcher": "x"},
        "payload": {"k": "v"},
    }))
    data = _json(runner.invoke(app, ["evidence", str(f), "--json"]))
    assert data["enveloped"] is True
    assert data["schema_version"] == "1.0"
    assert data["payload"] == {"k": "v"}


def test_upload_dry_run_json(tmp_path, in_repo):
    run_dir = tmp_path / "run-2026-01-01T00-00-00Z"
    run_dir.mkdir()
    (run_dir / "example.json").write_text(json.dumps({
        "schema_version": "1.0",
        "metadata": {
            "fetcher_name": "example_fetcher",
            "fetcher_version": "0.1.0",
            "run_id": "2026-01-01T00-00-00Z",
            "status": "ok",
            "collected_at": "2026-01-01T00:00:00Z",
            "evidence_set": {
                "reference_id": "TEST-001",
                "name": "Example Evidence",
                "instructions": "Upload test evidence.",
            },
        },
        "payload": {"ok": True},
    }))
    data = _json(runner.invoke(app, ["upload", str(run_dir), "--dry-run", "--json"]))
    assert data["ok"] is True
    assert data["dry_run"] is True
    assert data["files"] == 1
    assert data["results"][0]["outcome"] == "would_upload"


def test_evidence_missing_exits_1(tmp_path):
    result = runner.invoke(app, ["evidence", str(tmp_path / "nope.json")])
    assert result.exit_code == 1


def test_run_missing_manifest_errors_not_noop(tmp_path):
    # Regression: a missing manifest path used to load as an empty manifest and
    # silently produce a zero-fetcher run (exit 0, "invocations": []). It must error.
    missing = tmp_path / "does-not-exist.yaml"
    result = runner.invoke(app, ["run", str(missing)])
    assert result.exit_code == 1
    data = _json_err(runner.invoke(app, ["run", str(missing), "--json"]))
    assert data["ok"] is False and "no such manifest" in data["error"]


def test_validate_missing_manifest_exits_1(tmp_path):
    missing = tmp_path / "does-not-exist.yaml"
    assert runner.invoke(app, ["validate", str(missing)]).exit_code == 1
    data = _json_err(runner.invoke(app, ["validate", str(missing), "--json"]))
    assert data["ok"] is False and any("no such manifest" in e for e in data["errors"])


# --------------------------------------------------------------------------- #
# Read / discover commands — human render (preserved user-facing contract)
# --------------------------------------------------------------------------- #

def test_list_human(in_repo):
    result = runner.invoke(app, ["list"])
    assert result.exit_code == 0
    assert "Discovered" in result.output and "fetchers" in result.output


def test_describe_human(in_repo, fetchers):
    name = fetchers["any"]["name"]
    result = runner.invoke(app, ["describe", name])
    assert result.exit_code == 0
    assert name in result.output and "supports_targets:" in result.output


def test_evidence_human_raw(tmp_path):
    f = tmp_path / "ev.json"
    f.write_text(json.dumps({"hello": "world"}))
    result = runner.invoke(app, ["evidence", str(f)])
    assert result.exit_code == 0
    assert "enveloped: False" in result.output and "payload:" in result.output


# --------------------------------------------------------------------------- #
# validate — exit codes (superset parity vs the old CLI)
# --------------------------------------------------------------------------- #

def test_validate_valid_manifest(in_repo, fetchers, tmp_path):
    """A fetcher with all secrets wired validates clean: exit 0, ok True."""
    m = str(tmp_path / "m.yaml")
    sec = fetchers["with_secret"]
    if not sec:
        pytest.skip("no single-target secret-bearing fetcher to build a valid manifest")
    runner.invoke(app, ["manifest", "init", "-f", m])
    runner.invoke(app, ["manifest", "add", sec["name"], "-f", m])
    for s in sec["secrets"]:
        runner.invoke(app, ["manifest", "set-secret", sec["name"], s["name"], f"{s['name'].upper()}_ENV", "-f", m])

    r = runner.invoke(app, ["validate", m, "--json"])
    assert r.exit_code == 0
    assert json.loads(r.output)["ok"] is True

    human = runner.invoke(app, ["validate", m])
    assert human.exit_code == 0 and human.output.startswith("OK")


def test_validate_invalid_manifest(in_repo, fetchers, tmp_path):
    """A fetcher with unmet secrets fails: exit 1, ok False, non-empty errors."""
    m = str(tmp_path / "m.yaml")
    sec = fetchers["with_secret"]
    if not sec:
        pytest.skip("no secret-bearing fetcher available")
    runner.invoke(app, ["manifest", "init", "-f", m])
    runner.invoke(app, ["manifest", "add", sec["name"], "-f", m])  # secrets left unset

    r = runner.invoke(app, ["validate", m, "--json"])
    assert r.exit_code == 1
    out = json.loads(r.output)
    assert out["ok"] is False and out["errors"]

    assert runner.invoke(app, ["validate", m]).exit_code == 1


# --------------------------------------------------------------------------- #
# run — streaming human printer (the documented per-fetcher render)
# --------------------------------------------------------------------------- #

def test_human_run_printer_emits_contract(capsys):
    """Feed _human_run_printer a synthetic event stream and assert the exact
    lines docs/users depend on. Avoids actually executing fetchers."""
    from framework.cli import _human_run_printer
    cb = _human_run_printer()
    cb({"event": "run_start", "run_id": "R1", "run_dir": "/tmp/run"})
    cb({"event": "fetcher_start", "fetcher": "f1", "fanout": False})
    cb({"event": "fetcher_result", "fetcher": "f1", "exit_code": 0, "duration_sec": 1.2, "target": None})
    cb({"event": "fetcher_start", "fetcher": "f2", "fanout": True, "targets": 3})
    cb({"event": "fetcher_result", "fetcher": "f2", "exit_code": 1, "duration_sec": 0.4, "target": "t1"})
    cb({"event": "fetcher_skip", "fetcher": "f3", "reason": "missing secret"})
    cb({"event": "run_complete", "metadata_path": "/tmp/run/_run_metadata.json"})
    captured = capsys.readouterr()
    out, err = captured.out, captured.err
    assert "Run R1 → /tmp/run" in out
    assert "RUN   f1" in out
    assert "[OK] exit=0" in out
    assert "RUN   f2  (3 targets)" in out
    assert "[FAIL] exit=1" in out and "target=t1" in out
    assert "_run_metadata.json → /tmp/run/_run_metadata.json" in out
    assert "SKIP  f3 (missing secret)" in err  # skips/errors go to stderr


def test_human_run_printer_notes_an_unknown_code_stamp(capsys):
    from framework.cli import _human_run_printer
    cb = _human_run_printer()
    cb({"event": "run_start", "run_id": "R1", "run_dir": "/tmp/run", "code_note": "code stamp unknown: why"})
    cb({"event": "run_start", "run_id": "R2", "run_dir": "/tmp/run"})
    assert capsys.readouterr().err.count("NOTE  code stamp unknown: why") == 1


def test_human_run_printer_says_why_an_invocation_failed(capsys):
    """A failed invocation's reason (the event's `error`) is printed under its
    [FAIL] line, so the CLI says why, as the TUI does. A pass prints none."""
    from framework.cli import _human_run_printer
    cb = _human_run_printer()
    cb({"event": "fetcher_result", "fetcher": "f1", "exit_code": 0, "duration_sec": 0.1, "target": None,
        "error": "ignored on a pass"})
    cb({"event": "fetcher_result", "fetcher": "f1", "exit_code": 1, "duration_sec": 0.1, "target": None,
        "error": "overwrote demo_hello.json, which an earlier entry or target wrote in this run."})
    cb({"event": "fetcher_result", "fetcher": "f2", "exit_code": 2, "duration_sec": 0.1, "target": None})
    err = capsys.readouterr().err
    assert "overwrote demo_hello.json, which an earlier entry or target wrote in this run." in err
    assert "ignored on a pass" not in err


# --------------------------------------------------------------------------- #
# Manifest mutators — JSON contract + actual effects
# --------------------------------------------------------------------------- #

def test_manifest_mutator_json_shape(in_repo, tmp_path):
    """Every mutator's --json output is the stable {ok, path, errors} contract."""
    m = str(tmp_path / "m.yaml")
    out = _json(runner.invoke(app, ["manifest", "init", "-f", m, "--json"]))
    assert set(out) == {"ok", "path", "errors"}
    assert isinstance(out["ok"], bool)
    assert isinstance(out["errors"], list)


def test_manifest_set_secret_writes_ref(in_repo, fetchers, tmp_path):
    """set-secret actually writes the ${env:VAR} ref (not just a valid shape)."""
    sec = fetchers["with_secret"]
    if not sec:
        pytest.skip("no secret-bearing fetcher available")
    m = str(tmp_path / "m.yaml")
    runner.invoke(app, ["manifest", "init", "-f", m])
    runner.invoke(app, ["manifest", "add", sec["name"], "-f", m])
    secret_name = sec["secrets"][0]["name"]
    out = _json(runner.invoke(app, ["manifest", "set-secret", sec["name"], secret_name, "MY_ENV", "-f", m, "--json"]))
    assert isinstance(out["ok"], bool)

    shown = _json(runner.invoke(app, ["manifest", "show", "-f", m, "--json"]))
    entry = _entry(shown, sec["name"])
    assert entry is not None
    assert entry["secrets"][secret_name] == "${env:MY_ENV}"
    # the just-set secret no longer appears among the missing-secret errors
    assert not any(secret_name in e and "missing secret" in e for e in out["errors"])


def test_manifest_remove_target_actually_removes(in_repo, fetchers, tmp_path):
    """remove-target drops the target (count 1 -> 0); an out-of-range index is a
    documented no-op that leaves the target in place."""
    fanout = fetchers["fanout"]
    if not fanout:
        pytest.skip("no fanout fetcher in catalog")
    m = str(tmp_path / "m.yaml")
    runner.invoke(app, ["manifest", "init", "-f", m])
    runner.invoke(app, ["manifest", "add", fanout["name"], "-f", m])
    target_kv = [f"{fld['name']}=x" for fld in fanout["target_schema"]] or ["dummy=x"]
    runner.invoke(app, ["manifest", "add-target", fanout["name"], *target_kv, "-f", m])

    before = _entry(_json(runner.invoke(app, ["manifest", "show", "-f", m, "--json"])), fanout["name"])
    assert len(before.get("targets", [])) == 1

    # out-of-range index: no-op, target still present
    _json(runner.invoke(app, ["manifest", "remove-target", fanout["name"], "99", "-f", m, "--json"]))
    still = _entry(_json(runner.invoke(app, ["manifest", "show", "-f", m, "--json"])), fanout["name"])
    assert len(still.get("targets", [])) == 1

    # valid index: removed
    _json(runner.invoke(app, ["manifest", "remove-target", fanout["name"], "0", "-f", m, "--json"]))
    after = _entry(_json(runner.invoke(app, ["manifest", "show", "-f", m, "--json"])), fanout["name"])
    assert len(after.get("targets", [])) == 0


def test_manifest_set_output_dir_persists(in_repo, tmp_path):
    m = str(tmp_path / "m.yaml")
    runner.invoke(app, ["manifest", "init", "-f", m])
    _json(runner.invoke(app, ["manifest", "set-output-dir", "./custom-out", "-f", m, "--json"]))
    shown = _json(runner.invoke(app, ["manifest", "show", "-f", m, "--json"]))
    assert shown["run"]["output_dir"] == "./custom-out"


# --------------------------------------------------------------------------- #
# Mutator argument-error paths still honor the --json {ok, path, errors} contract
# --------------------------------------------------------------------------- #

def test_set_config_bad_kv_json(in_repo, fetchers, tmp_path):
    m = str(tmp_path / "m.yaml")
    name = fetchers["any"]["name"]
    runner.invoke(app, ["manifest", "init", "-f", m])
    runner.invoke(app, ["manifest", "add", name, "-f", m])
    r = runner.invoke(app, ["manifest", "set-config", name, "noequalshere", "-f", m, "--json"])
    assert r.exit_code == 1
    out = json.loads(r.output)
    assert out["ok"] is False and out["errors"]
    assert "key=value" in out["errors"][0]


def test_set_platform_config_bad_int_json(in_repo, tmp_path):
    """An un-coercible integer must still produce {ok,path,errors}, not a traceback."""
    m = str(tmp_path / "m.yaml")
    runner.invoke(app, ["manifest", "init", "-f", m])
    # rippling.page_size is an integer-typed platform config field in the repo.
    r = runner.invoke(app, ["manifest", "set-platform-config", "rippling", "page_size=notanint", "-f", m, "--json"])
    assert r.exit_code == 1
    out = json.loads(r.output)
    assert out["ok"] is False and out["errors"]
    assert "integer" in out["errors"][0]


def test_set_config_keeps_env_reference_on_a_string_field(in_repo, tmp_path):
    m = str(tmp_path / "m.yaml")
    runner.invoke(app, ["manifest", "init", "-f", m])
    runner.invoke(app, ["manifest", "add", "azure_storage_encryption_status", "-f", m])
    _json(runner.invoke(app, ["manifest", "set-config", "azure_storage_encryption_status",
                              "owner_tag_keys=${env:MY_VALUE}", "-f", m, "--json"]))
    shown = _json(runner.invoke(app, ["manifest", "show", "-f", m, "--json"]))
    assert _entry(shown, "azure_storage_encryption_status")["config"]["owner_tag_keys"] == "${env:MY_VALUE}"


@pytest.mark.parametrize("command", [
    ["set-config", "azure_front_door_origins", "metrics_lookback_days=${env:MY_VALUE}"],  # integer
    ["set-config", "aws_iam_roles", "exclude_aws_managed_roles=${env:MY_VALUE}"],  # boolean
    ["set-platform-config", "rippling", "page_size=${env:MY_VALUE}"],  # integer
    ["set-platform-config", "azure", "metrics_lookback_days=${env:MY_VALUE}"],  # a fetcher's integer
])
def test_env_reference_on_a_typed_config_field_is_refused(in_repo, tmp_path, command):
    m = str(tmp_path / "m.yaml")
    runner.invoke(app, ["manifest", "init", "-f", m])
    if command[0] == "set-config":
        runner.invoke(app, ["manifest", "add", command[1], "-f", m])
    r = runner.invoke(app, ["manifest", *command, "-f", m, "--json"])
    assert r.exit_code == 1
    assert "references work on string config fields only" in json.loads(r.output)["errors"][0]
    shown = _json(runner.invoke(app, ["manifest", "show", "-f", m, "--json"]))
    assert "MY_VALUE" not in json.dumps(shown)


@pytest.mark.parametrize("command, message", [
    (["set-config", "azure_storage_encryption_status", "owner_tag_keys=${env:PARAMIFY_UPLOAD_API_TOKEN}"],
     "config 'owner_tag_keys' reads ${env:PARAMIFY_UPLOAD_API_TOKEN}, which holds a secret"),
    (["set-platform-config", "azure", "owner_tag_keys=${env:AZURE_CLIENT_SECRET}"],
     "config 'owner_tag_keys' reads ${env:AZURE_CLIENT_SECRET}, which holds a secret"),
    (["set-config", "azure_storage_encryption_status", "owner_tag_keys=Owner ${env:MY_VALUE}"],
     "a ${env:} reference must be the whole value"),
    (["set-config", "azure_front_door_tls", "scope_exclusions=qa ${env:MY_VALUE}"],
     "config 'scope_exclusions': a ${env:} reference must be the whole value"),
    (["set-platform-config", "azure", "resource_exclusions=${env:AZURE_CLIENT_SECRET}"],
     "config 'resource_exclusions' reads ${env:AZURE_CLIENT_SECRET}, which holds a secret"),
])
def test_env_reference_to_a_secret_or_inside_a_value_is_refused(in_repo, tmp_path, command, message):
    m = str(tmp_path / "m.yaml")
    runner.invoke(app, ["manifest", "init", "-f", m])
    if command[0] == "set-config":
        runner.invoke(app, ["manifest", "add", command[1], "-f", m])
    r = runner.invoke(app, ["manifest", *command, "-f", m, "--json"])
    assert r.exit_code == 1
    assert message in json.loads(r.output)["errors"][0]
    shown = _json(runner.invoke(app, ["manifest", "show", "-f", m, "--json"]))
    assert "${env:" not in json.dumps(shown)


def test_a_whole_env_reference_is_stored_for_a_pattern_list_and_a_target_field(in_repo, tmp_path):
    m = str(tmp_path / "m.yaml")
    runner.invoke(app, ["manifest", "init", "-f", m])
    runner.invoke(app, ["manifest", "add", "azure_front_door_origins", "-f", m])
    for command in (["set-config", "azure_front_door_origins", "scope_exclusions=${env:FD_SCOPE}"],
                    ["set-platform-config", "azure", "resource_exclusions=${env:AZURE_RESOURCE_EXCLUSIONS}"],
                    ["add-target", "azure_front_door_origins", "production_tag=env=prod"],
                    ["set-target", "azure_front_door_origins", "0", "production_tag=${env:TAG}"]):
        assert runner.invoke(app, ["manifest", *command, "-f", m, "--json"]).exit_code == 0
    run = _json(runner.invoke(app, ["manifest", "show", "-f", m, "--json"]))["run"]
    assert run["platforms"]["azure"]["config"] == {"resource_exclusions": "${env:AZURE_RESOURCE_EXCLUSIONS}"}
    assert run["fetchers"][0]["config"] == {"scope_exclusions": "${env:FD_SCOPE}"}
    assert run["fetchers"][0]["targets"] == [{"production_tag": "${env:TAG}"}]


def test_env_reference_inside_a_target_field_is_refused(in_repo, tmp_path):
    m = str(tmp_path / "m.yaml")
    runner.invoke(app, ["manifest", "init", "-f", m])
    runner.invoke(app, ["manifest", "add", "azure_front_door_origins", "-f", m])
    r = runner.invoke(app, ["manifest", "add-target", "azure_front_door_origins", "production_tag=env=${env:TAG}",
                            "-f", m, "--json"])
    assert r.exit_code == 1 and json.loads(r.output)["errors"] == [
        "production_tag: a ${env:} reference must be the whole value, not part of it"]


# --------------------------------------------------------------------------- #
# `manifest new` — the manifests/<name>.yaml picker convention
# --------------------------------------------------------------------------- #

def test_manifest_new_creates_under_manifests_dir(in_repo):
    name = "_parity_smoke_test"
    target = REPO_ROOT / "manifests" / f"{name}.yaml"
    if target.exists():
        target.unlink()
    try:
        out = _json(runner.invoke(app, ["manifest", "new", name, "--json"]))
        assert out["path"] == str(target)
        assert target.exists()
        listed = _json(runner.invoke(app, ["manifests", "--json"]))
        assert any(item["name"] == f"{name}.yaml" for item in listed)
    finally:
        if target.exists():
            target.unlink()


# --------------------------------------------------------------------------- #
# programs — pick a program by name, target it by UUID
#
# GET /projects is stubbed at the api boundary (never over the wire), so these
# assert the selection/resolution/manifest-wiring logic, not the HTTP client.
# --------------------------------------------------------------------------- #

_PROGRAMS = [
    {"id": "aaaa1111-0000-0000-0000-000000000000", "name": "Alpha Cloud Services",
     "system_name": "Alpha Cloud Services", "short_name": "ACS"},
    {"id": "bbbb2222-0000-0000-0000-000000000000", "name": "Beta Platform",
     "system_name": "Beta Platform", "short_name": "BETA"},
    {"id": "cccc3333-0000-0000-0000-000000000000", "name": "Gamma Analytics",
     "system_name": "Gamma Analytics", "short_name": "GAM"},
]

_VER_FETCHER = "paramify_accepted_vulnerabilities"


@pytest.fixture
def stub_programs(monkeypatch):
    """Stub the workspace lookup so no test touches the network."""
    monkeypatch.setattr(api, "list_programs", lambda *a, **k: list(_PROGRAMS))
    return _PROGRAMS


@pytest.fixture
def ver_manifest(tmp_path, in_repo):
    """A manifest at the point `programs target` is normally reached: the entry
    added and its secret wired, but no targets and no shared config yet — those
    are exactly what the command fills in.
    """
    path = tmp_path / "m.yaml"
    m = api.init_manifest(str(tmp_path / "out"))
    api.add_entry(m, _VER_FETCHER)
    api.set_secret(m, _VER_FETCHER, "api_token", "PARAMIFY_API_TOKEN")
    api.dump_manifest(m, path, in_repo)
    return path


def test_programs_list_json(stub_programs):
    rep = _json(runner.invoke(app, ["programs", "list", "--json"]))
    assert rep["ok"] is True
    assert [p["name"] for p in rep["programs"]] == [p["name"] for p in _PROGRAMS]


def test_programs_list_human_shows_name_and_id(stub_programs):
    result = runner.invoke(app, ["programs", "list"])
    assert result.exit_code == 0, result.output
    assert "Alpha Cloud Services" in result.output
    assert "aaaa1111-0000-0000-0000-000000000000" in result.output


def test_programs_list_reports_missing_token_as_json_error(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("No Paramify API token: set PARAMIFY_API_TOKEN")
    monkeypatch.setattr(api, "list_programs", boom)
    rep = _json_err(runner.invoke(app, ["programs", "list", "--json"]))
    assert rep["ok"] is False
    assert "PARAMIFY_API_TOKEN" in rep["errors"][0]


@pytest.mark.parametrize("selector", [
    "Alpha Cloud Services",              # exact name
    "alpha cloud services",              # case-insensitive
    "Alpha",                             # unique substring
    "aaaa1111-0000-0000-0000-000000000000",  # id
])
def test_resolve_program_accepts_name_or_id(selector):
    assert api.resolve_program(_PROGRAMS, selector)["short_name"] == "ACS"


def test_resolve_program_rejects_ambiguous_substring():
    """'a' hits all three — resolving it silently would target the wrong program."""
    with pytest.raises(ValueError, match="ambiguous"):
        api.resolve_program(_PROGRAMS, "a")


def test_resolve_program_rejects_unknown():
    with pytest.raises(LookupError):
        api.resolve_program(_PROGRAMS, "Nope")


@pytest.mark.parametrize("raw,expected", [
    ("1,3", [0, 2]),
    ("1-3", [0, 1, 2]),
    ("2 3", [1, 2]),
    ("all", [0, 1, 2]),
    ("3,1,3", [2, 0]),  # de-duped, in the order typed
])
def test_parse_selection(raw, expected):
    from framework.cli import _parse_selection
    assert _parse_selection(raw, 3) == expected


@pytest.mark.parametrize("raw", ["0", "4", "2-9", "", "nope"])
def test_parse_selection_rejects_out_of_range(raw):
    from framework.cli import _parse_selection
    with pytest.raises(ValueError):
        _parse_selection(raw, 3)


def _platform_cfg(manifest_dict, category="paramify"):
    return (manifest_dict["run"].get("platforms") or {}).get(category, {}).get("config", {})


# The shared config `programs target` needs; supplied by default so each test's
# argv shows only what that test is actually varying.
_SHARED_ARGS = ["--cert-uri", "https://example.gov/cpo", "--report-from", "2026-01-01"]


def _target(manifest, *args, shared=True):
    return runner.invoke(app, [
        "programs", "target", *args, *(_SHARED_ARGS if shared else []),
        "-f", str(manifest), "--json",
    ])


def test_programs_target_writes_targets_by_name(stub_programs, ver_manifest):
    rep = _json(_target(ver_manifest, _VER_FETCHER,
                        "--program", "Alpha Cloud Services", "--program", "Gamma"))
    assert rep["ok"] is True, rep["errors"]
    m = api.read_manifest(ver_manifest)
    targets = _entry(m, _VER_FETCHER)["targets"]
    assert [t["project_id"] for t in targets] == [_PROGRAMS[0]["id"], _PROGRAMS[2]["id"]]
    assert [t["program_name"] for t in targets] == ["Alpha Cloud Services", "Gamma Analytics"]
    # A target carries ONLY what varies per program.
    assert all("cert_package_uri" not in t for t in targets)


def test_programs_target_writes_cert_uri_as_category_config(stub_programs, ver_manifest):
    """One workspace, one URI: it lands once under platforms.paramify.config."""
    uri = "https://example.gov/cpo?package=abc&v=2"  # '=' in the query must survive
    # shared=False: _SHARED_ARGS is appended after *args, so its --cert-uri would
    # win over this one.
    _json(_target(ver_manifest, _VER_FETCHER, "--all", "--cert-uri", uri,
                  "--report-from", "2026-01-01", shared=False))
    m = api.read_manifest(ver_manifest)
    assert _platform_cfg(m)["cert_package_uri"] == uri
    assert len(_entry(m, _VER_FETCHER)["targets"]) == len(_PROGRAMS)


def test_programs_target_under_json_reuses_existing_cert_uri(stub_programs, ver_manifest):
    """Second run with the URI already in the manifest must not need --cert-uri.

    Under --json there is no prompt to fall back on, so if the command still
    considered it missing this would fail instead of succeeding.
    """
    _json(_target(ver_manifest, _VER_FETCHER, "--program", "Alpha"))
    rep = _json(_target(ver_manifest, _VER_FETCHER, "--program", "Beta", shared=False))
    assert rep["ok"] is True, rep["errors"]
    m = api.read_manifest(ver_manifest)
    assert _platform_cfg(m)["cert_package_uri"] == "https://example.gov/cpo"
    assert len(_entry(m, _VER_FETCHER)["targets"]) == 2


def test_programs_target_all_covers_every_program(stub_programs, ver_manifest):
    rep = _json(_target(ver_manifest, _VER_FETCHER, "--all"))
    assert rep["ok"] is True, rep["errors"]
    targets = _entry(api.read_manifest(ver_manifest), _VER_FETCHER)["targets"]
    assert [t["project_id"] for t in targets] == [p["id"] for p in _PROGRAMS]


def test_programs_target_is_idempotent(stub_programs, ver_manifest):
    _json(_target(ver_manifest, _VER_FETCHER, "--program", "Beta"))
    _json(_target(ver_manifest, _VER_FETCHER, "--program", "Beta"))  # same command again
    targets = _entry(api.read_manifest(ver_manifest), _VER_FETCHER)["targets"]
    assert len(targets) == 1, "re-targeting the same program must not duplicate it"


def test_programs_target_defaults_to_program_taking_entries(stub_programs, ver_manifest):
    """No fetcher argument: every manifest entry that takes a program gets it."""
    rep = _json(_target(ver_manifest, "--program", "Beta"))
    assert rep["ok"] is True, rep["errors"]
    assert _entry(api.read_manifest(ver_manifest), _VER_FETCHER)["targets"]


def test_programs_target_requires_cert_uri_under_json(stub_programs, ver_manifest):
    """--json can't prompt, so a missing URI must fail loudly and say where it goes."""
    rep = _json_err(_target(ver_manifest, _VER_FETCHER, "--program", "Beta", shared=False))
    assert "cert_package_uri" in rep["errors"][0]
    assert "platforms.paramify.config" in rep["errors"][0]
    assert "--cert-uri" in rep["errors"][0]


def test_programs_target_writes_report_from_as_category_config(stub_programs, ver_manifest):
    """report_from is declared per-fetcher but set once at the platform level —
    the runner merges platform config over any field a fetcher declares."""
    _json(_target(ver_manifest, _VER_FETCHER, "--all"))
    m = api.read_manifest(ver_manifest)
    assert _platform_cfg(m)["report_from"] == "2026-01-01"
    assert "report_from" not in (_entry(m, _VER_FETCHER).get("config") or {})


@pytest.mark.parametrize("bad", ["Jan 1 2026", "2026-13-45", "01/01/2026", "soon"])
def test_programs_target_rejects_non_iso_report_from(stub_programs, ver_manifest, bad):
    """An unparseable date yields an empty report window, which silently drops
    every closed issue — so it has to fail here, not at run time."""
    rep = _json_err(_target(ver_manifest, _VER_FETCHER, "--all",
                            "--cert-uri", "https://example.gov/cpo",
                            "--report-from", bad, shared=False))
    assert "report_from" in rep["errors"][0]
    assert "ISO" in rep["errors"][0]


@pytest.mark.parametrize("good", ["2026-01-01", "2026-01-01T00:00:00Z", "2026-06-30T12:00:00+00:00"])
def test_programs_target_accepts_iso_report_from(stub_programs, ver_manifest, good):
    rep = _json(_target(ver_manifest, _VER_FETCHER, "--all",
                        "--cert-uri", "https://example.gov/cpo",
                        "--report-from", good, shared=False))
    assert rep["ok"] is True, rep["errors"]
    assert _platform_cfg(api.read_manifest(ver_manifest))["report_from"] == good


def test_programs_target_requires_report_from_under_json(stub_programs, ver_manifest):
    rep = _json_err(_target(ver_manifest, _VER_FETCHER, "--all",
                            "--cert-uri", "https://example.gov/cpo", shared=False))
    assert "report_from" in rep["errors"][0]
    assert "--report-from" in rep["errors"][0]


def test_programs_target_flag_overrides_existing_shared_config(stub_programs, ver_manifest):
    """Passing a flag is an override — it applies even when a value is already set."""
    _json(_target(ver_manifest, _VER_FETCHER, "--all", "--cert-uri",
                  "https://old.example.gov/cpo", "--report-from", "2026-01-01", shared=False))
    _json(_target(ver_manifest, _VER_FETCHER, "--all", "--cert-uri",
                  "https://new.example.gov/cpo", "--report-from", "2026-04-01", shared=False))
    cfg = _platform_cfg(api.read_manifest(ver_manifest))
    assert cfg["cert_package_uri"] == "https://new.example.gov/cpo"
    assert cfg["report_from"] == "2026-04-01"


def test_programs_target_requires_a_selection_under_json(stub_programs, ver_manifest):
    rep = _json_err(_target(ver_manifest, _VER_FETCHER, shared=False))
    assert "--program" in rep["errors"][0]


# --------------------------------------------------------------------------- #
# Shared config is shown and editable on every interactive run — the manifest is
# never a black box you have to open to see what a re-run will carry forward.
# --------------------------------------------------------------------------- #

@pytest.fixture
def tty(monkeypatch):
    """Let the command prompt. CliRunner's stdin isn't a tty, so `_can_prompt`
    is patched rather than sys.stdin: click reads the runner's piped `input=`
    either way, and this keeps the seam to one function."""
    monkeypatch.setattr(cli, "_can_prompt", lambda json_out: not json_out)


def _target_tty(manifest, *args, keys=""):
    """Invoke without --json, answering the shared-config prompts with `keys`."""
    return runner.invoke(
        app, ["programs", "target", *args, "-f", str(manifest)], input=keys
    )


def _seeded(manifest):
    """A manifest that already carries both shared values, as a second run finds it."""
    _json(_target(manifest, _VER_FETCHER, "--program", "Alpha"))
    return manifest


def test_programs_target_shows_shared_config_on_every_run(stub_programs, ver_manifest, tty):
    """Values already in the manifest are still displayed — a re-run shows what
    it's about to carry forward instead of silently reusing it."""
    result = _target_tty(_seeded(ver_manifest), _VER_FETCHER, "--program", "Beta", keys="\n\n")
    assert result.exit_code == 0, result.output
    assert "https://example.gov/cpo" in result.output   # the URI, as the prompt default
    assert "2026-01-01" in result.output                # the report start, likewise
    assert "set in platforms.paramify" in result.output  # ...and where it lives


def test_programs_target_enter_keeps_shared_config(stub_programs, ver_manifest, tty):
    """Enter at both prompts leaves the platform block byte-identical."""
    before = _platform_cfg(api.read_manifest(_seeded(ver_manifest)))
    result = _target_tty(ver_manifest, _VER_FETCHER, "--program", "Beta", keys="\n\n")
    assert result.exit_code == 0, result.output
    m = api.read_manifest(ver_manifest)
    assert _platform_cfg(m) == before
    assert len(_entry(m, _VER_FETCHER)["targets"]) == 2, "the run still added its target"


def test_programs_target_prompt_updates_shared_config(stub_programs, ver_manifest, tty):
    """Typing over the default is how you fix a wrong URI or roll the window."""
    result = _target_tty(_seeded(ver_manifest), _VER_FETCHER, "--program", "Beta",
                         keys="https://new.example.gov/cpo\n2026-04-01\n")
    assert result.exit_code == 0, result.output
    cfg = _platform_cfg(api.read_manifest(ver_manifest))
    assert cfg["cert_package_uri"] == "https://new.example.gov/cpo"
    assert cfg["report_from"] == "2026-04-01"


def test_programs_target_rejects_a_bad_date_typed_at_the_prompt(stub_programs, ver_manifest, tty):
    """The ISO check guards the prompt too, and failing writes nothing at all."""
    result = _target_tty(_seeded(ver_manifest), _VER_FETCHER, "--program", "Beta",
                         keys="\nsoon\n")
    assert result.exit_code == 1
    assert "ISO" in result.output
    m = api.read_manifest(ver_manifest)
    assert _platform_cfg(m)["report_from"] == "2026-01-01"
    assert len(_entry(m, _VER_FETCHER)["targets"]) == 1, "no target written on a failed run"


def test_programs_target_offers_no_default_when_entries_disagree(stub_programs, ver_manifest, tty):
    """Two entries, two different report starts — either one shown as *the*
    default would misreport the other, so it says so and asks outright: with no
    default, enter re-asks instead of quietly picking a side."""
    other = "paramify_vulnerability_detail_report"
    m = api.read_manifest(_seeded(ver_manifest))
    api.add_entry(m, other)
    api.set_secret(m, other, "api_token", "PARAMIFY_API_TOKEN")
    api.set_fetcher_config(m, other, "report_from", "2025-06-01")  # diverges from the platform value
    api.dump_manifest(m, ver_manifest, REPO_ROOT)
    result = _target_tty(ver_manifest, "--program", "Beta", keys="\n\n2026-05-05\n")
    assert result.exit_code == 0, result.output
    assert "differs across entries" in result.output
    for value in ("[2026-01-01]", "[2025-06-01]"):
        assert value not in result.output, "a disputed value must not be offered as the default"
    assert _platform_cfg(api.read_manifest(ver_manifest))["report_from"] == "2026-05-05"


def test_programs_target_errors_when_no_entry_takes_a_program(stub_programs, tmp_path, in_repo):
    path = tmp_path / "empty.yaml"
    api.dump_manifest(api.init_manifest(str(tmp_path / "out")), path, in_repo)
    rep = _json_err(runner.invoke(app, [
        "programs", "target", "--program", "Beta", "-f", str(path), "--json",
    ]))
    assert "No manifest entry takes a program" in rep["errors"][0]


# --------------------------------------------------------------------------- #
# Manifest discovery — the file this command edits is chosen, never assumed.
#
# `-f` used to default to the literal "manifest.yaml" resolved against the CWD,
# and read_manifest() reads a missing file as an *empty* manifest: from a
# subdirectory, or with a bare name whose file lives under manifests/, the
# command silently found nothing and blamed the contents ("no entry takes a
# program"), then forked a new manifest at the wrong path on the write.
# --------------------------------------------------------------------------- #

@pytest.fixture
def manifest_dir(tmp_path, in_repo, monkeypatch):
    """Point discovery at a scratch manifests/ dir so a picker test doesn't
    depend on what the working tree holds. The real list_manifests() still does
    the discovering — only its root moves."""
    (tmp_path / "manifests").mkdir()
    real = api.list_manifests
    monkeypatch.setattr(api, "list_manifests", lambda root: real(tmp_path))
    return tmp_path / "manifests"


def _ver_manifest_at(path, root):
    """A `ver_manifest` at an arbitrary path: entry added, secret wired, no
    targets yet."""
    m = api.init_manifest(str(path.parent / "out"))
    api.add_entry(m, _VER_FETCHER)
    api.set_secret(m, _VER_FETCHER, "api_token", "PARAMIFY_API_TOKEN")
    api.dump_manifest(m, path, root)
    return path


def test_programs_target_offers_the_discovered_manifests(stub_programs, manifest_dir, in_repo, tty):
    """Manifest names carry no convention to guess from, so the command offers
    the discovered set and edits the one picked."""
    first = _ver_manifest_at(manifest_dir / "aaa-first.yaml", in_repo)
    second = _ver_manifest_at(manifest_dir / "zzz-second.yaml", in_repo)
    result = runner.invoke(
        app, ["programs", "target", _VER_FETCHER, "--program", "Beta", *_SHARED_ARGS],
        input="2\n",
    )
    assert result.exit_code == 0, result.output
    for name in ("aaa-first.yaml", "zzz-second.yaml"):
        assert name in result.output, "every discovered manifest is offered"
    assert _entry(api.read_manifest(second), _VER_FETCHER)["targets"], "the pick got the target"
    assert not _entry(api.read_manifest(first), _VER_FETCHER).get("targets"), \
        "the manifest not picked is untouched"


def test_programs_target_annotates_which_manifests_take_a_program(
    stub_programs, manifest_dir, in_repo, tty
):
    """The pick list says which candidates this command can actually act on —
    that's the difference between choosing and guessing."""
    _ver_manifest_at(manifest_dir / "has-programs.yaml", in_repo)
    api.dump_manifest(api.init_manifest("./out"), manifest_dir / "no-programs.yaml", in_repo)
    result = runner.invoke(
        app, ["programs", "target", _VER_FETCHER, "--program", "Beta", *_SHARED_ARGS],
        input="1\n",
    )
    assert result.exit_code == 0, result.output
    assert "1 program entry" in result.output
    assert "no program entries" in result.output


def test_programs_target_uses_the_only_discovered_manifest(
    stub_programs, manifest_dir, in_repo, tty
):
    """One candidate is no choice at all: it's used without a prompt, but named,
    so the write is never a surprise."""
    only = _ver_manifest_at(manifest_dir / "whatever-name.yaml", in_repo)
    result = runner.invoke(
        app, ["programs", "target", _VER_FETCHER, "--program", "Beta", *_SHARED_ARGS]
    )
    assert result.exit_code == 0, result.output  # a prompt with no input would abort
    assert "whatever-name.yaml" in result.output
    assert _entry(api.read_manifest(only), _VER_FETCHER)["targets"]


def test_programs_target_wants_f_when_it_cannot_prompt(stub_programs, manifest_dir, in_repo):
    """--json has no way to answer the picker: name the candidates and stop
    rather than picking one on the caller's behalf."""
    _ver_manifest_at(manifest_dir / "one.yaml", in_repo)
    _ver_manifest_at(manifest_dir / "two.yaml", in_repo)
    rep = _json_err(runner.invoke(app, [
        "programs", "target", _VER_FETCHER, "--program", "Beta", *_SHARED_ARGS, "--json",
    ]))
    assert rep["path"] is None
    assert "-f" in rep["errors"][0]
    for name in ("one.yaml", "two.yaml"):
        assert name in rep["errors"][0]


def test_programs_target_reports_no_manifests_at_all(stub_programs, manifest_dir, in_repo):
    """An empty workspace is its own message, not "no entry takes a program"."""
    rep = _json_err(runner.invoke(app, [
        "programs", "target", _VER_FETCHER, "--program", "Beta", *_SHARED_ARGS, "--json",
    ]))
    assert "No manifests found" in rep["errors"][0]


def test_programs_target_rejects_a_missing_f_instead_of_reading_it_empty(
    stub_programs, tmp_path, in_repo
):
    """A -f that resolves to nothing is an error — and writes nothing, so a typo
    can't fork a second manifest."""
    ghost = tmp_path / "ghost.yaml"
    rep = _json_err(runner.invoke(app, [
        "programs", "target", _VER_FETCHER, "--program", "Beta", *_SHARED_ARGS,
        "-f", str(ghost), "--json",
    ]))
    assert "no such manifest" in rep["errors"][0]
    assert not ghost.exists(), "a bad -f must not create a manifest"


def test_programs_target_resolves_a_bare_manifest_name(stub_programs, in_repo):
    """`-f <name>` finds manifests/<name>.yaml from anywhere in the tree, with or
    without the extension — a bare name is what people type."""
    name = "_parity_bare_name_test"
    target = REPO_ROOT / "manifests" / f"{name}.yaml"
    if target.exists():
        target.unlink()
    try:
        _ver_manifest_at(target, REPO_ROOT)
        for arg in (f"{name}.yaml", name):
            rep = _json(runner.invoke(app, [
                "programs", "target", _VER_FETCHER, "--program", "Beta", *_SHARED_ARGS,
                "-f", arg, "--json",
            ]))
            assert rep["path"] == str(target), f"-f {arg} landed on {rep['path']}"
    finally:
        if target.exists():
            target.unlink()

# --------------------------------------------------------------------------- #
# `assessments select` — the command that writes an assessment UUID into a
# manifest. Tested at the CLI layer because that is where the decisions are:
# api.resolve_assessment and api.set_assessment are covered in
# tests/test_issue_reports.py, but the ~90 lines choosing which to call with what
# are the ones where a wrong answer files a scan against the wrong system.
#
# No issue-report fetcher ships in the repo yet, so the discovery pass is stubbed
# with a synthetic one rather than waiting on a vendor fetcher to exist.
# --------------------------------------------------------------------------- #

_ASSESSMENTS = [
    {"id": "11111111-1111-4111-8111-111111111111", "name": "Production Vuln Scan",
     "type": "VULNERABILITY", "frequency": "MONTHLY", "reference_id": "AS-1",
     "mechanism_name": "Tenable", "cycle_count": 3},
    {"id": "22222222-2222-4222-8222-222222222222", "name": "Production Config Posture",
     "type": "CONFIGURATION", "frequency": "WEEKLY", "reference_id": "AS-2",
     "mechanism_name": "Wiz", "cycle_count": 1},
    {"id": "33333333-3333-4333-8333-333333333333", "name": "Staging Vuln Scan",
     "type": "VULNERABILITY", "frequency": "MONTHLY", "reference_id": "AS-3",
     "mechanism_name": "Tenable", "cycle_count": 0},
]


def _mk_report_fetcher(name, assessment_type="VULNERABILITY"):
    from framework.contract import Fetcher, IssueReport
    return Fetcher(
        name=name, version="0.1.0", description="d", category="testcat",
        runtime_type="python", runtime_entry="fetcher.py", runtime_timeout=None,
        output_type="csv", output_path="scan.csv", output_aggregation=None,
        secrets=[], supports_targets=False, target_schema={},
        path=Path("/nonexistent") / name, config_schema={}, evidence_set=None,
        kind="issue_report",
        issue_report=IssueReport(assessment_type=assessment_type, title="T"),
    )


@pytest.fixture
def stub_assessments(monkeypatch):
    """Stub the workspace lookup, recording the type filter it was asked for."""
    calls = []

    def _list(assessment_type=None):
        calls.append(assessment_type)
        if assessment_type:
            return [a for a in _ASSESSMENTS if a["type"] == assessment_type]
        return list(_ASSESSMENTS)

    monkeypatch.setattr(api, "list_assessments", _list)
    return calls


@pytest.fixture
def report_manifest(tmp_path, in_repo, monkeypatch):
    """A manifest holding one issue-report entry and one evidence entry.

    `api.validate` is stubbed out: the synthetic fetcher is not on disk, so real
    validation would report it as unknown and bury the assertion under noise.
    Validation has its own tests.
    """
    report = _mk_report_fetcher("testcat_vuln_scan")
    config = _mk_report_fetcher("testcat_cspm", assessment_type="CONFIGURATION")
    evidence = next(iter(api.discover_fetchers(in_repo).values()))

    monkeypatch.setattr(api, "discover", lambda root: {
        "fetchers": {report.name: report, config.name: config,
                     evidence.name: evidence},
        "platforms": {},
    })
    monkeypatch.setattr(api, "validate", lambda *a, **k: [])

    path = tmp_path / "reports.yaml"
    m = api.init_manifest(str(tmp_path / "out"))
    for use in (report.name, evidence.name):
        m["run"]["fetchers"].append({"use": use})
    path.write_text(__import__("yaml").safe_dump(m, sort_keys=False))
    return path


def _select(manifest, *args, json_out=True):
    argv = ["assessments", "select", *args, "-f", str(manifest)]
    if json_out:
        argv.append("--json")
    return runner.invoke(app, argv)


def _entry_config(manifest, use):
    m = __import__("yaml").safe_load(Path(manifest).read_text())
    return next(e.get("config", {}) for e in m["run"]["fetchers"] if e["use"] == use)


def test_assessments_select_writes_id_and_name(stub_assessments, report_manifest):
    """Both fields: the UUID is authoritative, the name makes the manifest
    readable and a stale UUID noticeable."""
    rep = _json(_select(report_manifest, "testcat_vuln_scan", "-a", "Production Vuln Scan"))
    assert rep["ok"] is True
    cfg = _entry_config(report_manifest, "testcat_vuln_scan")
    assert cfg["assessment_id"] == _ASSESSMENTS[0]["id"]
    assert cfg["assessment_name"] == "Production Vuln Scan"


def test_assessments_select_filters_by_the_declared_type(stub_assessments, report_manifest):
    """The fetcher declares CONFIGURATION, so only configuration assessments may
    be offered — this is what makes pointing a CSPM report at a vulnerability
    assessment impossible rather than merely discouraged."""
    _select(report_manifest, "testcat_cspm", "-a", "Production Config Posture")
    assert stub_assessments == ["CONFIGURATION"]


def test_assessments_select_cannot_reach_a_mismatched_assessment(stub_assessments, report_manifest):
    """A vulnerability assessment is not merely deprioritised for a CONFIGURATION
    fetcher — it is not in the list, so naming it fails."""
    rep = _json_err(_select(report_manifest, "testcat_cspm", "-a", "Production Vuln Scan"))
    assert "no assessment matches" in rep["errors"][0].lower()


def test_assessments_select_defaults_to_every_report_entry(stub_assessments, report_manifest):
    """No fetcher argument means every issue-report entry in the manifest, and
    only those — the evidence entry must not acquire an assessment."""
    rep = _json(_select(report_manifest, "-a", "Production Vuln Scan"))
    assert rep["ok"] is True
    assert _entry_config(report_manifest, "testcat_vuln_scan")["assessment_id"]
    evidence = next(
        e["use"] for e in __import__("yaml").safe_load(report_manifest.read_text())
        ["run"]["fetchers"] if e["use"] != "testcat_vuln_scan"
    )
    assert "assessment_id" not in _entry_config(report_manifest, evidence)


def test_assessments_select_refuses_an_evidence_fetcher(stub_assessments, report_manifest):
    """Writing an assessment onto an evidence entry would sit in the manifest
    doing nothing; a silent no-op is worse than a refusal."""
    evidence = next(
        e["use"] for e in __import__("yaml").safe_load(report_manifest.read_text())
        ["run"]["fetchers"] if e["use"] != "testcat_vuln_scan"
    )
    rep = _json_err(_select(report_manifest, evidence, "-a", "Production Vuln Scan"))
    assert "not issue-report fetchers" in rep["errors"][0]


def test_assessments_select_refuses_an_unknown_fetcher(stub_assessments, report_manifest):
    rep = _json_err(_select(report_manifest, "nope_not_real", "-a", "Production Vuln Scan"))
    assert "unknown fetcher" in rep["errors"][0]


def test_assessments_select_refuses_an_ambiguous_name(stub_assessments, report_manifest):
    """"Vuln Scan" matches two. Intaking into the wrong assessment creates issues
    against the wrong system, so an ambiguous pick must never resolve silently."""
    rep = _json_err(_select(report_manifest, "testcat_vuln_scan", "-a", "Vuln Scan"))
    assert "ambiguous" in rep["errors"][0]
    assert "assessment_id" not in _entry_config(report_manifest, "testcat_vuln_scan")


def test_assessments_select_needs_an_explicit_pick_under_json(stub_assessments, report_manifest):
    """--json cannot answer a prompt, so it must fail with the flag that fixes it
    rather than hanging a CI job."""
    rep = _json_err(_select(report_manifest, "testcat_vuln_scan"))
    assert "--assessment" in rep["errors"][0]


def test_assessments_select_accepts_an_id_directly(stub_assessments, report_manifest):
    rep = _json(_select(report_manifest, "testcat_vuln_scan", "-a", _ASSESSMENTS[2]["id"]))
    assert rep["ok"] is True
    assert _entry_config(report_manifest, "testcat_vuln_scan")["assessment_name"] == "Staging Vuln Scan"


# --------------------------------------------------------------------------- #
# One manifest identity across every command that takes one
#
# Sixteen sites resolved -f with a bare Path(x).resolve() while two used a
# ladder. A bare name therefore resolved against the process cwd, so
# `manifest add -f demo` read ./demo as an empty manifest and WROTE a new one
# there while manifests/demo.yaml sat untouched.
# --------------------------------------------------------------------------- #

# (argv, whether --json is accepted) for every command that takes a manifest.
MANIFEST_COMMANDS = [
    (["doctor", "MANIFEST", "--json"], True),
    (["validate", "MANIFEST"], False),
    (["run", "MANIFEST", "--json"], True),
    (["validators", "sync", "-m", "MANIFEST", "--dry-run"], False),
    (["scripts", "sync", "MANIFEST"], False),
    (["manifest", "show", "-f", "MANIFEST"], False),
    (["manifest", "add", "demo_hello", "-f", "MANIFEST"], False),
    (["manifest", "remove", "demo_hello", "-f", "MANIFEST"], False),
    (["manifest", "set-output-dir", "./x", "-f", "MANIFEST"], False),
]


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    """cwd in a scratch dir, but discovery still pointed at the real repo.

    These tests drive commands that WRITE. Running them with cwd = the repo
    root means a regression writes into the repo — which is exactly what
    happened while developing this: a run against the pre-fix code left a
    stray manifest named after the test's own sentinel in the repo root, and
    later runs then found it and passed for the wrong reason.
    """
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(api, "find_repo_root", lambda *a, **k: REPO_ROOT)
    return tmp_path


@pytest.mark.parametrize("argv,_json_ok", MANIFEST_COMMANDS,
                         ids=[" ".join(a[:3]) for a, _ in MANIFEST_COMMANDS])
def test_a_manifest_that_does_not_exist_is_refused(sandbox, argv, _json_ok):
    """Not one of these may treat an absent manifest as an empty one.

    An empty manifest validates clean, so the old behaviour reported a typo'd
    filename as a passing preflight (doctor), a silent no-op (validators sync),
    or a brand-new file at the wrong path (the mutators).
    """
    result = runner.invoke(app, [a.replace("MANIFEST", "no-such-manifest-here") for a in argv])
    assert result.exit_code == 1, f"{argv} exited {result.exit_code}, not 1"
    assert "no such manifest" in result.output
    assert list(sandbox.iterdir()) == [], "a refused command must not write anything"


def test_a_refused_mutation_creates_nothing(sandbox):
    """The failure mode was a new file at the wrong path, so assert on the disk."""
    result = runner.invoke(app, ["manifest", "add", "demo_hello", "-f", "ghost", "--json"])

    assert result.exit_code == 1
    assert list(sandbox.iterdir()) == [], "a refused mutation must not write anything"


@pytest.fixture
def workspace(tmp_path, monkeypatch):
    """A self-contained repo-shaped tree holding manifests/demo.yaml.

    Deliberately NOT the real repo: .gitignore ignores manifests/*, so this
    repo's own manifests are untracked local state. A test that reads them
    passes on a developer's machine and fails in CI, where the directory does
    not exist at all — which is exactly what happened.
    """
    for d in ("fetchers", "framework", "manifests"):
        (tmp_path / d).mkdir()
    (tmp_path / "manifests" / "demo.yaml").write_text(
        "run:\n  output_dir: ./evidence\n  fetchers:\n  - use: demo_hello\n"
    )
    monkeypatch.chdir(tmp_path)
    return tmp_path


@pytest.mark.parametrize("spelling", ["demo", "demo.yaml", "manifests/demo.yaml"])
def test_a_bare_name_finds_the_manifest(workspace, spelling):
    """All three spellings must reach manifests/demo.yaml. A bare name used to
    resolve against cwd, so it found nothing and read as empty."""
    result = runner.invoke(app, ["manifest", "show", "-f", spelling])
    assert result.exit_code == 0, result.output
    assert "demo_hello" in result.output, "did not read the manifest"


def test_the_refusal_names_the_manifests_it_found(workspace):
    """A path error should point at the way out, not just report failure."""
    result = runner.invoke(app, ["manifest", "show", "-f", "ghost"])
    assert "discovered:" in result.output
    assert "demo.yaml" in result.output


def test_manifest_init_still_creates(in_repo, tmp_path):
    """Creation is the one path that must NOT require the file to exist."""
    target = tmp_path / "fresh.yaml"
    result = runner.invoke(app, ["manifest", "init", "-f", str(target), "--json"])
    assert result.exit_code == 0, result.output
    assert target.is_file()


# --------------------------------------------------------------------------- #
# Capabilities and artifacts — the workspace reads a validator author needs
#
# The payload fixtures below are trimmed from real GET responses, so the
# normalizers are tested against the shapes the API actually serves rather than
# the ones the spec implies. Two of those shapes are load-bearing: `referenceId`
# comes back null on a workspace that has not renumbered its template
# capabilities, and an artifact's `pathname` is a presigned S3 link.
# --------------------------------------------------------------------------- #

_CAPABILITY_PAYLOAD = {
    "solutionCapabilities": [
        {
            "id": "4a00a453-5d12-4314-ba4c-d9e477d605c1",
            "templateReferenceId": "RS-12-01-01",
            "referenceId": None,
            "name": "Audit Logging Criteria",
            "implementationStatus": "IMPLEMENTED",
            "family": "System Monitoring",
            "subfamily": "Audit Logging",
            "risk": "Observability",
            "riskFamily": "TechOps",
            "mainComponent": {"id": "5909", "referenceId": "RS-04-04-02", "name": "Log Management"},
            "functions": [
                {"type": "PROVIDER", "name": "Leveraged Component", "narrative": None,
                 "implementationStatus": "IMPLEMENTED"},
                {"type": "END_USER", "name": "Core Process",
                 "narrative": "The role configures Log Management to include audit records.",
                 "implementationStatus": "IMPLEMENTED",
                 "validatorEvidencePairs": [
                     {"validatorEvidencePairId": "p-1", "validatorId": "v-1", "evidenceId": "ev-1"},
                 ]},
            ],
        }
    ]
}

_EVIDENCE_PAYLOAD = {
    "evidences": [
        {"id": "ev-1", "referenceId": "EVD-1", "name": "SSP", "description": "",
         "instructions": "", "artifactCount": 1, "automated": False, "frequency": "ANNUAL",
         "validators": [{"validatorEvidencePairId": "p-1", "id": "v-1", "name": "VAL-1",
                         "type": "AUTOMATED"}]},
        {"id": "ev-2", "referenceId": "EVD-2", "name": "Empty set", "artifactCount": 0},
    ]
}

_ARTIFACT_PAYLOAD = {
    "artifacts": [
        {"id": "aaaaaaaa-0000-0000-0000-000000000001", "title": "Older",
         "originalFileName": "old.json", "pathname": "https://s3.example/old?X-Amz-Signature=x",
         "isUrl": False, "fileType": "application/json", "createdAt": "2026-01-01T00:00:00.000Z",
         "createdBy": {"username": "A", "email": "a@example.test"}, "validators": []},
        {"id": "bbbbbbbb-0000-0000-0000-000000000002", "title": "Newer",
         "originalFileName": "new.json", "pathname": "https://s3.example/new?X-Amz-Signature=y",
         "isUrl": False, "fileType": "application/json", "createdAt": "2026-06-01T00:00:00.000Z",
         "createdBy": {"username": "B", "email": "b@example.test"},
         "validators": [{"name": "All encrypted", "result": "PASS"}]},
    ]
}


class _Resp:
    def __init__(self, body):
        self._body = body
        self.status_code = 200
        self.text = "{}"

    def json(self):
        return self._body


@pytest.fixture
def workspace_reads(monkeypatch):
    """Stub the read path with the real payload shapes, recording every GET."""
    monkeypatch.setenv("PARAMIFY_API_TOKEN", "test-token")
    monkeypatch.setenv("PARAMIFY_API_BASE_URL", "https://example.test/api/v0")
    monkeypatch.setattr("dotenv.load_dotenv", lambda *a, **k: True)
    seen = []

    def fake_get(url, headers=None, params=None, timeout=None):
        seen.append(url)
        if url.endswith("/solution-capabilities"):
            return _Resp(_CAPABILITY_PAYLOAD)
        if url.endswith("/evidence"):
            return _Resp(_EVIDENCE_PAYLOAD)
        if url.endswith("/artifacts"):
            return _Resp(_ARTIFACT_PAYLOAD)
        raise AssertionError(f"unexpected GET {url}")

    monkeypatch.setattr("framework.paramify.client.requests.Session", lambda: reads_through(fake_get))
    return seen


def test_capability_label_falls_back_to_the_template_reference_id():
    """referenceId is null on a workspace that never renumbered its template
    capabilities, and RS-12-01-01 is then the only identifier a user sees. A
    label that skipped to the UUID would make the pick list unreadable."""
    c = {"name": "", "reference_id": "", "template_reference_id": "RS-12-01-01", "id": "uuid"}
    assert api.capability_display_name(c) == "RS-12-01-01"
    assert api.capability_display_name({**c, "template_reference_id": ""}) == "uuid"


def test_list_capabilities_normalizes_and_keeps_only_written_narratives(workspace_reads):
    caps = api.list_capabilities()
    assert len(caps) == 1
    cap = caps[0]
    assert cap["template_reference_id"] == "RS-12-01-01"
    assert cap["reference_id"] == ""          # null collapses to "", never "None"
    assert cap["main_component"] == "Log Management"
    assert len(cap["functions"]) == 2         # both functions are kept …
    written = api.capability_narratives(cap)
    assert len(written) == 1                  # … but only one says anything
    assert written[0]["type"] == "END_USER"


def test_list_evidence_sets_keeps_each_paired_validator(workspace_reads):
    """The pair id is how a set's validators are told apart from the registry's:
    `paramify status` reads it to say which registry validators are paired."""
    sets = {s["reference_id"]: s for s in api.list_evidence_sets()}
    assert sets["EVD-1"]["validators"] == [
        {"pair_id": "p-1", "id": "v-1", "name": "VAL-1", "type": "AUTOMATED"}
    ]
    assert sets["EVD-2"]["validators"] == []


def test_list_capabilities_keeps_each_functions_pairs(workspace_reads):
    functions = {f["type"]: f for f in api.list_capabilities()[0]["functions"]}
    assert functions["END_USER"]["pairs"] == [
        {"pair_id": "p-1", "validator_id": "v-1", "evidence_id": "ev-1"}
    ]
    assert functions["PROVIDER"]["pairs"] == []


def test_capabilities_show_prints_the_narrative(workspace_reads):
    """The narrative is the whole reason the command exists — a `show` that
    printed only metadata would leave the author back at guessing the intent."""
    result = runner.invoke(app, ["capabilities", "show", "RS-12-01-01"])
    assert result.exit_code == 0, result.output
    assert "Audit Logging Criteria" in result.output
    assert "audit records" in result.output


def test_capabilities_show_resolves_by_name_and_reports_a_miss(workspace_reads):
    assert runner.invoke(app, ["capabilities", "show", "Audit Logging"]).exit_code == 0
    miss = runner.invoke(app, ["capabilities", "show", "nope"])
    assert miss.exit_code != 0
    assert "no capability matches" in (miss.output + str(miss.stderr_bytes or b""))


def test_artifacts_list_without_a_set_lists_every_set(workspace_reads):
    result = runner.invoke(app, ["artifacts", "list", "--json"])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert [e["reference_id"] for e in payload["evidence_sets"]] == ["EVD-1", "EVD-2"]
    assert payload["evidence_sets"][1]["artifact_count"] == 0


def test_artifacts_list_sorts_newest_first(workspace_reads):
    """`pull` with no --artifact takes the first entry, so the ordering here is
    what decides which artifact gets authored against."""
    result = runner.invoke(app, ["artifacts", "list", "EVD-1", "--json"])
    assert result.exit_code == 0, result.output
    artifacts = json.loads(result.output)["artifacts"]
    assert [a["title"] for a in artifacts] == ["Newer", "Older"]
    # The validator id is kept (blank when the API leaves it out) so results match by id, then name.
    assert artifacts[0]["validators"] == [{"id": "", "name": "All encrypted", "result": "PASS"}]


def test_pull_artifact_does_not_send_the_api_token_to_s3(workspace_reads, tmp_path, monkeypatch):
    """`pathname` is already presigned. S3 rejects a request carrying both
    signatures ("Only one auth mechanism allowed"), so reusing the authenticated
    read path here would fail on every artifact in the workspace."""
    sent = {}

    class _Download:
        status_code = 200

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def iter_content(self, chunk_size=None):
            yield b'{"schema_version":"1.0","metadata":{"exit_code":0},"payload":{"x":1}}'

    def fake_download(url, stream=None, timeout=None, headers=None):
        sent["headers"] = headers
        sent["url"] = url
        return _Download()

    monkeypatch.setattr("requests.get", fake_download)
    result = api.pull_artifact(
        {"id": "ev-1", "reference_id": "EVD-1", "name": "SSP"},
        {"id": "bbbbbbbb-0000-0000-0000-000000000002", "file_name": "new.json",
         "file_type": "application/json", "is_url": False,
         "download_url": "https://s3.example/new?X-Amz-Signature=y"},
        tmp_path,
    )
    assert sent["headers"] is None, "presigned download must not carry an Authorization header"
    assert result["enveloped"] is True
    assert Path(result["path"]).name == "EVD-1_bbbbbbbb.json"


def test_pull_artifact_flags_a_non_enveloped_file(workspace_reads, tmp_path, monkeypatch):
    """A workspace is full of PDFs and screenshots. Authoring a regex validator
    against one is the mistake this flag exists to stop."""
    class _Download:
        status_code = 200

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def iter_content(self, chunk_size=None):
            yield b"%PDF-1.7 not json at all"

    monkeypatch.setattr("requests.get", lambda *a, **k: _Download())
    result = api.pull_artifact(
        {"id": "ev-1", "reference_id": "EVD-1"},
        {"id": "cccccccc-0000-0000-0000-000000000003", "file_name": "ssp.pdf",
         "file_type": "application/pdf", "is_url": False,
         "download_url": "https://s3.example/ssp"},
        tmp_path,
    )
    assert result["enveloped"] is False
    assert Path(result["path"]).name == "EVD-1_cccccccc.pdf"


def test_pull_artifact_names_the_missing_envelope_keys(workspace_reads, tmp_path, monkeypatch):
    """A bare "not enveloped" is confusing on an artifact that plainly has
    schema_version and metadata — an older or hand-built one carries both and
    still is not readable as an envelope. Live example from a stage workspace:
    `data` where `payload` should be. Naming the gap makes the verdict
    actionable instead of flat."""
    class _Download:
        status_code = 200

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def iter_content(self, chunk_size=None):
            yield b'{"schema_version":"0.1.0","metadata":{"exit_code":1},"data":{}}'

    monkeypatch.setattr("requests.get", lambda *a, **k: _Download())
    result = api.pull_artifact(
        {"id": "ev-1", "reference_id": "EVD-1"},
        {"id": "e" * 8, "file_name": "old.json", "file_type": "application/json",
         "is_url": False, "download_url": "https://s3.example/old"},
        tmp_path,
    )
    assert result["enveloped"] is False
    assert result["missing_envelope_keys"] == ["payload"]


def test_pull_artifact_refuses_a_link_artifact():
    """isUrl artifacts are a pasted link, not a file; downloading the pathname
    would write the target page to disk and call it evidence."""
    with pytest.raises(ValueError, match="link, not a file"):
        api.pull_artifact(
            {"id": "ev-1", "reference_id": "EVD-1"},
            {"id": "d" * 8, "is_url": True, "download_url": "https://example.test/page"},
            "/tmp",
        )


# --------------------------------------------------------------------------- #
# Default custom tags — the off switch is on every command that writes them
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("path", [["upload"], ["scripts", "sync"], ["validators", "sync"]])
def test_no_tags_flag_on_every_tagging_command(path):
    # Read the command's declared options rather than its rendered help: with
    # colour forced (CI), rich styles the option name in pieces, so the literal
    # "--no-tags" is not a substring of the output.
    cmd = get_command(app)
    for part in path:
        cmd = cmd.commands[part]
    opts = {opt for param in cmd.params for opt in getattr(param, "opts", [])}
    assert "--no-tags" in opts


# ---- paramify status ------------------------------------------------------- #

def _status_fixture(second_ready: bool = False) -> dict:
    def row(name, ref, set_id, arts, script, validators, ready):
        return {"name": name, "label": name, "kind": "evidence",
                "evidence_set": {"reference_id": ref, "name": name, "id": set_id,
                                 "exists": set_id is not None, "artifact_count": arts},
                "script": script, "validators": validators, "pairs": [], "ready": ready}
    return {
        "workspace": {"base_url": "https://app.paramify.com/api/v0", "base_url_source": "default", "token": True},
        "fetchers": [
            row("demo_hello", "EVD-DEMO-HELLO", "ev-1", 2, "in_sync",
                [{"key": "k", "role": "completeness", "name": "K", "paired": True}], True),
            row("demo_policy_check", "EVD-DEMO-POLICY-CHECK", None, 0, "create", [], second_ready),
        ],
        "capabilities": [], "pipelines_count": 0, "skipped": [], "errors": {},
    }


@pytest.fixture
def status_manifest(tmp_path):
    path = tmp_path / "status.yaml"
    path.write_text("run:\n  fetchers:\n    - use: demo_hello\n")
    return str(path)


def test_status_json_prints_the_status(monkeypatch, status_manifest):
    monkeypatch.setattr(api, "paramify_status", lambda *a, **k: _status_fixture())
    result = runner.invoke(app, ["status", status_manifest, "--json"])
    assert json.loads(result.output) == _status_fixture()


def test_status_exit_codes(monkeypatch, status_manifest):
    monkeypatch.setattr(api, "paramify_status", lambda *a, **k: _status_fixture(second_ready=True))
    assert runner.invoke(app, ["status", status_manifest]).exit_code == 0
    monkeypatch.setattr(api, "paramify_status", lambda *a, **k: _status_fixture())
    assert runner.invoke(app, ["status", status_manifest]).exit_code == 1

    def broken(*a, **k):
        raise ValueError("validators/x/y.yaml: schema validation failed")

    monkeypatch.setattr(api, "paramify_status", broken)
    result = runner.invoke(app, ["status", status_manifest])
    assert result.exit_code == 2 and "schema validation failed" in result.output


def test_status_table_has_the_totals_line(monkeypatch, status_manifest):
    monkeypatch.setattr(api, "paramify_status", lambda *a, **k: _status_fixture())
    out = runner.invoke(app, ["status", status_manifest]).output
    assert "demo_policy_check" in out
    assert "scripts 1/2" in out and "uploaded 1/2" in out


def test_status_exits_2_when_it_cannot_tell(monkeypatch, status_manifest):
    """2 is what waiting will not fix, so a wait-until-ready loop stops on it."""
    def status_with(**changes):
        s = _status_fixture(second_ready=True)
        for key, value in changes.items():
            if key == "token":
                s["workspace"]["token"] = value
            else:
                s[key] = value
        return s

    cases = {
        "a 401 on a read": status_with(errors={"evidence_sets": "Paramify rejected the token (HTTP 401)"}),
        "no token": status_with(token=False),
        "only an unknown fetcher": status_with(fetchers=[], skipped=["no_such_fetcher"]),
        "an unknown fetcher beside ready ones": status_with(skipped=["no_such_fetcher"]),
        "only scan reports": status_with(fetchers=[], pipelines_count=2),
        "nothing at all": status_with(fetchers=[]),
    }
    for case, status in cases.items():
        monkeypatch.setattr(api, "paramify_status", lambda *a, _s=status, **k: _s)
        for args in ([], ["--json"]):
            result = runner.invoke(app, ["status", status_manifest, *args])
            assert result.exit_code == 2, (case, args, result.output)


def test_status_shows_an_unreadable_config(monkeypatch, status_manifest, tmp_path):
    """`--config typo.yaml` is a setup error, shown, not a bare "no API token"."""
    monkeypatch.setattr("dotenv.load_dotenv", lambda *a, **k: True)
    result = runner.invoke(app, ["status", status_manifest, "--config", str(tmp_path / "typo.yaml")])
    out = result.output + str(result.stderr_bytes or b"")
    assert result.exit_code == 2
    assert "Could not read uploader config" in out and "typo.yaml" in out


def test_status_shows_unknown_when_the_evidence_read_failed(monkeypatch, status_manifest):
    s = _status_fixture()
    s["errors"] = {"evidence_sets": "HTTP 401"}
    row = s["fetchers"][1]
    row["evidence_set"].update(exists=None, artifact_count=None)
    monkeypatch.setattr(api, "paramify_status", lambda *a, **k: s)
    out = runner.invoke(app, ["status", status_manifest]).output
    line = next(ln for ln in out.splitlines() if ln.startswith("demo_policy_check"))
    assert line.split() == ["demo_policy_check", "?", "create", "none", "?", "?"]
    assert "evidence sets ?/2" in out and "uploaded ?/2" in out


def test_status_leaves_the_totals_out_offline(monkeypatch, status_manifest):
    s = _status_fixture()
    s["workspace"]["token"] = False
    monkeypatch.setattr(api, "paramify_status", lambda *a, **k: s)
    out = runner.invoke(app, ["status", status_manifest]).output
    assert "evidence sets" not in out and "uploaded" not in out
    assert "PARAMIFY_UPLOAD_API_TOKEN" in out


def test_status_exits_2_for_a_manifest_that_does_not_exist(monkeypatch, tmp_path):
    """A wait-until-ready loop must stop on a typo, not spin on exit 1."""
    monkeypatch.setattr(api, "paramify_status", lambda *a, **k: pytest.fail("no manifest to read"))
    result = runner.invoke(app, ["status", str(tmp_path / "no-such.yaml")])
    assert result.exit_code == 2


def test_scripts_sync_refuses_a_missing_default_manifest(tmp_path, monkeypatch):
    """Read as empty, the default manifest scoped the sweep to nothing; the
    message points at the way out instead."""
    monkeypatch.setattr(api, "find_repo_root", lambda *a, **k: tmp_path)
    result = runner.invoke(app, ["scripts", "sync", "--dry-run", "--json"])
    assert result.exit_code == 1
    assert "--all" in json.loads(result.output)["errors"][0]


def test_doctor_without_a_manifest_names_categories_not_packages(monkeypatch):
    """Without a manifest nobody knows which packages matter, so they are one line, not dozens."""
    groups = [{"category": c, "packages": [{"name": f"{c}-sdk", "status": "missing", "ok": False}],
               "missing": [f"{c}-sdk"], "conflicts": [], "ok": False} for c in ("azure", "gcp")]
    real = api.doctor
    monkeypatch.setattr(api, "doctor", lambda *a, **k: {**real(*a, **k), "packages": groups})
    plain = runner.invoke(app, ["doctor"]).output
    assert "Packages are missing for azure, gcp." in plain and "azure-sdk" not in plain
    named = runner.invoke(app, ["doctor", "examples/demo.yaml"]).output
    assert "azure-sdk" in named


def test_validators_sync_can_pair_existing(monkeypatch):
    seen = []
    monkeypatch.setattr(api, "sync_validators", lambda *a, **k: seen.append(k["pair_existing"]) or {"ok": True})
    for args in ([], ["--pair-existing"]):
        assert runner.invoke(app, ["validators", "sync", "--json", *args]).exit_code == 0
    assert seen == [False, True]


def test_unset_config_takes_the_values_out_again(tmp_path):
    path = tmp_path / "m.yaml"
    path.write_text("run:\n  fetchers:\n  - use: demo_hello\n    config: {x: 1}\n  platforms:\n    demo:\n      config: {y: 2}\n")
    for args in (["unset-config", "demo_hello", "x"], ["unset-platform-config", "demo", "y"]):
        runner.invoke(app, ["manifest", *args, "-f", str(path), "--json"])
    assert api.read_manifest(path)["run"] == {"fetchers": [{"use": "demo_hello"}]}

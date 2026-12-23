"""Facade for the fetcher framework — one source of truth for every front-end.

The unified `paramify` CLI (driven by humans and AIs) and the `paramify tui`
call ONLY this module. They never re-implement discovery, validation, manifest
editing, or execution; they differ only in how they render the JSON-able values
these functions return.

Design constraints:
- The editable artifact is the manifest (customer-side values). Declarations
  (fetcher.yaml, fetchers/_categories/*.yaml) are read-only — they generate the
  form via catalog(); we never write into fetchers/.
- Secrets are references, never values. set_secret() writes ${env:VAR}; the form
  collects WHICH env var holds a secret, not the credential itself.

The in-memory manifest exchanged with callers is the raw dict ({"run": {...}}),
the same shape as the on-disk YAML and the manifest schema. Manifest is only
materialized internally (parse_manifest) for semantic validation and execution.
"""

import difflib
import importlib.util
import json
import os
import re
import secrets
import shutil
import sys
import tempfile
import threading
from concurrent.futures import Future, ThreadPoolExecutor
from copy import deepcopy
from datetime import datetime, timezone
from functools import partial
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as pkg_version
from pathlib import Path
from typing import (
    Any,
    Callable,
    Dict,
    FrozenSet,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Tuple,
)

import yaml
from dotenv import load_dotenv
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name

from framework import (
    envgen,
    in_use,
    patterns,
    tool_setup,
    upload_config,
    workspace_tools,
    yaml_io,
)
from framework import samples as _samples
from framework.clock import utc_now
from framework.code_stamp import CodeStamp
from framework.code_stamp import stamp as code_stamp
from framework.config_loader import discover_fetchers, discover_platforms
from framework.contract import (
    SCHEDULE_FREQUENCIES,
    ConfigField,
    Fetcher,
    ManifestEntry,
    PlatformConfig,
    Secret,
    TargetField,
    TargetInstance,
    config_hint,
    effective_secrets,
    pipeline_dict,
    platform_category,
    platform_for,
)
from framework.custom_tags import category_display_names
from framework.envelope import ENVELOPE_KEYS, is_enveloped, wrap_outputs
from framework.issue_reports import (
    ASSESSMENT_ID_FIELD,
    ASSESSMENT_NAME_FIELD,
    CLOSE_CYCLE_FIELD,
    CLOSE_CYCLE_VALUES,
    ISSUE_REPORTS_DIR,
    record_failed_entry,
)
from framework.issue_reports import read_index as read_issue_report_index
from framework.issue_reports import record_outputs as record_issue_reports
from framework.paramify.client import ApiError
from framework.paramify.connection import client_for, open_workspace
from framework.paramify.connection import settings as paramify_settings
from framework.paramify.pipelines import (
    DEFAULT_WAIT_TIMEOUT,
    Pipelines,
    job_summary,
    wait_for_job,
)
from framework.paramify.resources import Resources
from framework.paramify_auth import (
    describe_base_url,
)
from framework.probe import probe_categories
from framework.run_files import is_evidence_file
from framework.runner import dependency_graph, manifest_loader
from framework.secret_resolver import (
    env_var_name,
    is_credential_env_name,
    is_env_ref_attempt,
    is_partial_env_ref,
    view_runtime_value,
)
from framework.sync import upload as _sync_upload
from framework.sync.model import Plan
from framework.sync.providers.delivery_routing import PIPELINE_DIRECT
from framework.sync.providers.desired import override_evidence_set
from framework.targets import entry_evidence_sets, resolved_target, set_label

_STDERR_TAIL_CHARS = 4000


# --------------------------------------------------------------------------- #
# Repo discovery
# --------------------------------------------------------------------------- #

def find_repo_root(start: Optional[Path] = None) -> Path:
    """Locate the repo root by walking up for sibling fetchers/ + framework/ dirs."""
    cur = (start or Path.cwd()).resolve()
    for parent in [cur, *cur.parents]:
        if (parent / "fetchers").is_dir() and (parent / "framework").is_dir():
            return parent
    raise RuntimeError(
        "Could not locate repo root (looking for sibling fetchers/ and framework/ dirs)"
    )


def update_notice(root: Path) -> Optional[str]:
    """The one line a front-end shows when an update is waiting, else None.

    The `waiting` text of update.check_for_update ("12 new commits on main"),
    so a front-end that only wants the notice need not read the dict.
    """
    from framework import update

    info = update.check_for_update(root)
    return info["waiting"] if info and info.get("update_available") else None


def _run_update(root: Path, *flags: str) -> dict:
    """Run `paramify update <flags>` in `root` as a subprocess and parse its JSON.

    A subprocess, not an import: an update replaces the code on disk, and the
    running TUI must not load half of it. Output that is not JSON becomes
    {"ok": False, "errors": [<last line it printed>]}.
    """
    import json
    import subprocess
    import sys

    try:
        proc = subprocess.run(
            [sys.executable, "-m", "framework.cli", "update", *flags],
            cwd=root, capture_output=True, text=True,  # no timeout: killing it mid-pip would leave a half install
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "errors": [str(exc)]}
    try:
        doc = json.loads(proc.stdout)
        if isinstance(doc, dict):
            return doc
    except ValueError:
        pass
    lines = [ln.strip() for ln in (proc.stderr or "").splitlines() if ln.strip()]
    lines = lines or [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
    return {"ok": False, "errors": [lines[-1] if lines else f"paramify update exited {proc.returncode} without output"]}


def update_plan(root: Path) -> dict:
    """What `paramify update` would do, without doing it (it asks nothing and changes nothing).

    The plan the CLI draws (framework.update.plan, as `--json` shows it), read
    in this process: reading is safe here, only the move must be a subprocess.
    {ok, errors, current, target, ...}, or {ok: False, errors} when update
    refuses outright. Adds `can_roll_back`: whether `--rollback` would go back
    from here (update.rollback_refusal).
    """
    from framework import update

    try:
        doc = {"ok": True, "errors": [], **update.public(update.plan(root))}
    except update.UpdateError as e:
        doc = {"ok": False, "errors": [str(e)]}
    doc["can_roll_back"] = update.rollback_refusal(root) is None
    return doc


def apply_update(root: Path, expect: str, allow_breaking: bool = False) -> dict:
    """Move to the commit a plan showed (`paramify update --yes --json --expect <sha>`),
    in a subprocess, so the running process never loads half-replaced code. It
    refuses if the target has moved since. Breaking changes that touch this
    clone stop it unless allow_breaking. Returns the CLI's JSON document."""
    flags = ["--yes", "--json", "--expect", expect] + (["--allow-breaking"] if allow_breaking else [])
    return _run_update(root, *flags)


def rollback_update(root: Path) -> dict:
    """Return to where the clone was before the last update (`--rollback --yes --json`)."""
    return _run_update(root, "--rollback", "--yes", "--json")


# --------------------------------------------------------------------------- #
# Catalog — discover + group + describe (powers the UI form and `catalog --json`)
# --------------------------------------------------------------------------- #

def _config_descriptor(f: ConfigField) -> dict:
    d = {
        "name": f.name,
        "kind": "config",
        "type": f.type,
        "required": f.required,
        "default": f.default,
        "description": f.description,
        "env": f.env,
    }
    if f.type == patterns.TYPE:
        d.update(prefixes=list(f.prefixes), bare=f.bare, globs=f.globs)
    return d


def _secret_descriptor(s: Secret) -> dict:
    return {
        "name": s.name,
        "kind": "secret",
        "type": "string",
        "required": s.required,
        "default": None,
        "description": s.description,
        "env": s.env,
        "per_target": s.per_target,
    }


def _target_descriptor(f: TargetField) -> dict:
    return {
        "name": f.name,
        "kind": "target_field",
        "type": f.type,
        "required": f.required,
        "default": f.default,
        "description": f.description,
        "env": f.env,
    }


def _fetcher_descriptor(f, platform_spec=None) -> dict:
    d = {
        "name": f.name,
        "version": f.version,
        "description": f.description,
        "category": f.category,
        "kind": f.kind,
        "source": f.source,
        "status": f.status,
        "supports_targets": f.supports_targets,
        "config": [_config_descriptor(c) for c in f.config_schema.values()],
        # Category-declared secrets are part of what this fetcher takes, so the
        # describe/TUI view shows them exactly as the runner will resolve them.
        "secrets": [_secret_descriptor(s) for s in effective_secrets(f, platform_spec)],
        "target_schema": [_target_descriptor(t) for t in f.target_schema.values()],
    }
    # Where the output goes, so a front-end can say so before anything runs.
    # Evidence names its destination in fetcher.yaml; an issue report names only
    # the kind of assessment it fits, and the manifest picks which one.
    if f.evidence_set is not None:
        d["evidence_set"] = {
            "reference_id": f.evidence_set.reference_id,
            "name": f.evidence_set.name,
            "frequency": f.evidence_set.frequency,
        }
    if f.issue_report is not None:
        # What kind of assessment this report can go to, so a front-end can
        # filter the assessment picker without re-reading fetcher.yaml. The
        # format is the tool's own (csv, nessus, …), never one we convert to.
        d["issue_report"] = {
            "assessment_type": f.issue_report.assessment_type,
            "title": f.issue_report.title,
            "format": f.output_type,
        }
    if f.pipeline is not None:
        d["pipeline"] = pipeline_dict(f.pipeline)
    if f.is_comparator:
        d["depends_on"] = list(f.depends_on)
    if f.applies_to:
        d["applies_to"] = list(f.applies_to)
    return d


def discover(root: Path) -> Dict[str, dict]:
    """One discovery pass, as {"fetchers": …, "platforms": …}.

    Every api function that needs these takes them as optional arguments so a
    caller can scan once and thread the result through. Worth doing: each scan
    walks and jsonschema-validates all ~125 fetcher.yaml files (~165 ms), and the
    tree is immutable for the life of a command or a TUI redraw. Splat it into a
    call — `api.validate(m, root, **discovered)`.
    """
    return {"fetchers": discover_fetchers(root), "platforms": discover_platforms(root)}


def fetcher_details(root: Path, name: str, fetchers: Optional[dict] = None) -> dict:
    """What catalog() leaves out of a fetcher for its size: its KSIs, how it collects (the evidence set's
    instructions) and the payload of its sample, None without one."""
    f = (fetchers if fetchers is not None else discover_fetchers(root))[name]
    sample = _samples.read_sample(f.path)
    return {"ksis": list(f.ksis), "instructions": (f.evidence_set.instructions if f.evidence_set else None) or "",
            "sample": sample.get("payload") if sample else None}


def catalog(root: Path) -> dict:
    """Discover all fetchers, group them by category, and describe every editable
    field. This single structure is both the UI form schema and the AI-readable
    `catalog --json` output."""
    fetchers = discover_fetchers(root)
    platforms = discover_platforms(root)

    by_category: Dict[str, List[Any]] = {}
    for f in fetchers.values():
        by_category.setdefault(f.category or "_uncategorized", []).append(f)

    categories = []
    for name in sorted(by_category):
        spec = platforms.get(name)
        platform_block = None
        # The block is what the category's fetchers take; a comparator takes none of it.
        if spec is not None and any(platform_category(f) for f in by_category[name]):
            platform_block = {
                "config": [_config_descriptor(c) for c in spec.config_schema.values()],
                "secrets": [_secret_descriptor(s) for s in spec.secrets],
                "passthrough_env": list(spec.passthrough_env),
            }
        categories.append({
            "name": name,
            "description": spec.description if spec else None,
            "display_name": spec.display_name if spec else None,
            "known_as": list(spec.known_as) if spec else [],
            "not_known_as": list(spec.not_known_as) if spec else [],
            "platform": platform_block,
            "fetchers": [
                _fetcher_descriptor(f, platform_for(f, platforms))
                for f in sorted(by_category[name], key=lambda x: x.name)
            ],
        })

    return {"categories": categories, "fetcher_count": len(fetchers)}


# --------------------------------------------------------------------------- #
# KSI coverage — join fetcher `ksis` against the FedRAMP KSI reference
# --------------------------------------------------------------------------- #

def _load_ksi_reference(root: Path) -> dict:
    """Load the canonical FedRAMP KSI reference (the coverage denominator)."""
    return yaml_io.load_path(root / "framework" / "reference" / "ksis.yaml")


def ksi_coverage(root: Path) -> dict:
    """Coverage of the FedRAMP KSIs by discovered fetchers.

    Joins each fetcher's `ksis` against framework/reference/ksis.yaml and returns
    one presentation-agnostic model — per-KSI status (covered/gap/organizational),
    per-family rollups, and a summary. The CLI, `--json`, and TUI all render this.

    status: `covered` if any fetcher maps to it; else `gap` when it's
    config-evidenceable; else `organizational` (evidenced by HR/training/manual,
    not cloud config). coverage_pct is over the config-evidenceable set only.
    """
    ref = _load_ksi_reference(root)
    fetchers = discover_fetchers(root)

    by_ksi: Dict[str, List[str]] = {}
    for f in fetchers.values():
        for k in getattr(f, "ksis", None) or []:
            by_ksi.setdefault(k, []).append(f.name)
    for names in by_ksi.values():
        names.sort()

    families = ref.get("families", {})
    ref_ksis = ref.get("ksis", [])
    ref_ids = {k["id"] for k in ref_ksis}

    ksi_entries = []
    for k in ref_ksis:
        fetchers_for = by_ksi.get(k["id"], [])
        evidenceable = bool(k.get("evidenceable", True))
        status = "covered" if fetchers_for else ("gap" if evidenceable else "organizational")
        ksi_entries.append({
            "id": k["id"],
            "family": k.get("family"),
            "statement": k.get("statement"),
            "evidenceable": evidenceable,
            "status": status,
            "fetchers": fetchers_for,
        })

    fam_rollup = []
    for fam, fam_name in families.items():
        members = [e for e in ksi_entries if e["family"] == fam]
        evi = [e for e in members if e["evidenceable"]]
        fam_rollup.append({
            "family": fam,
            "name": fam_name,
            "total": len(members),
            "evidenceable": len(evi),
            "covered": len([e for e in evi if e["fetchers"]]),
            "gaps": [e["id"] for e in evi if not e["fetchers"]],
        })

    evi_all = [e for e in ksi_entries if e["evidenceable"]]
    covered_all = [e for e in evi_all if e["fetchers"]]
    gaps_all = [e for e in evi_all if not e["fetchers"]]
    organizational = [e for e in ksi_entries if not e["evidenceable"]]
    unknown = sorted(k for k in by_ksi if k not in ref_ids)

    return {
        "release": ref.get("release"),
        "summary": {
            "total": len(ksi_entries),
            "evidenceable": len(evi_all),
            "covered": len(covered_all),
            "gaps": len(gaps_all),
            "organizational": len(organizational),
            "coverage_pct": round(100 * len(covered_all) / len(evi_all), 1) if evi_all else 0.0,
        },
        "families": fam_rollup,
        "ksis": ksi_entries,
        "unknown_ksis": [{"id": k, "fetchers": by_ksi[k]} for k in unknown],
    }


# --------------------------------------------------------------------------- #
# Doctor — preflight environment check
# --------------------------------------------------------------------------- #

_ENV_REF = re.compile(r"\$\{env:([^}]+)\}")

# Suffixes whose value should look like a URL. Okta's org URL is the recurring
# case: the fetcher pastes it straight into a request, so a bare hostname fails
# at the first call with a message about the scheme, not about the variable.
_URLISH_SUFFIXES = ("_URL", "_URI", "_ENDPOINT")


def _secret_value_present(name: str) -> bool:
    """Is this env var set to something usable?

    Whitespace-only counts as unset. It reads as set to a presence check and
    then fails at the API, which is the worst of both: doctor says go, the run
    fails on auth, and the variable *is* in the environment so nothing looks
    wrong.
    """
    return bool((os.environ.get(name) or "").strip())


def _secret_value_warnings(name: str) -> List[str]:
    """Advisory complaints about a secret's *value* shape.

    These never gate the exit code. Each one is a copy-paste artifact that
    passes a presence check and fails at the API, but a legitimate value can
    look odd, and a preflight that cries wolf stops being read. Only values with
    content reach here; empty and whitespace-only are reported as missing.
    """
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return []
    out: List[str] = []
    if raw != raw.strip():
        out.append(
            f"{name}: value has leading/trailing whitespace "
            "(a trailing newline from `$(cat file)` is the usual cause)"
        )
    value = raw.strip()
    if len(value) > 1 and value[0] == value[-1] and value[0] in "\"'":
        out.append(
            f"{name}: value is wrapped in {value[0]} quotes — the quotes are part "
            "of the value, since nothing re-parses it as shell"
        )
    if name.upper().endswith(_URLISH_SUFFIXES) and not value.lower().startswith(
        ("http://", "https://")
    ):
        out.append(f"{name}: name reads as a URL but the value has no http(s):// scheme")
    return out


def _requirement_pins(root: Path) -> Dict[str, str]:
    """Map distribution name -> version specifier, from the top-level requirements.txt.

    requirements.txt stays the single source of truth for versions; a category
    file names only which distributions are its own. Unparseable or unpinned
    lines are skipped rather than raising — doctor degrades to a presence check
    rather than failing over a requirements-file quirk.
    """
    pins: Dict[str, str] = {}
    req = root / "requirements.txt"
    if not req.exists():
        return pins
    for line in req.read_text().splitlines():
        line = line.split("#")[0].strip()
        if not line or line.startswith("-"):
            continue
        try:
            parsed = Requirement(line)
        except Exception:
            continue
        pins[canonicalize_name(parsed.name)] = str(parsed.specifier)
    return pins


def _check_python_packages(names: List[str], pins: Dict[str, str]) -> List[dict]:
    """Resolve each distribution to its installed version and check it against the pin.

    Three outcomes worth distinguishing, because they need different fixes:
    missing (pip install), version conflict (pip install -U, or a deliberate
    downgrade), and satisfied. A conflict is not cosmetic for the SDK categories
    — requirements.txt documents azure-mgmt majors that return wrong or empty
    evidence instead of erroring, so a drifted pin is a silent evidence bug.
    """
    out = []
    for name in names:
        key = canonicalize_name(name)
        spec = pins.get(key)
        try:
            found = pkg_version(name)
        except PackageNotFoundError:
            found = None
        if found is None:
            status = "missing"
        elif spec and not SpecifierSet(spec).contains(found, prereleases=True):
            status = "conflict"
        else:
            status = "ok"
        out.append({
            "name": name,
            "installed": found,
            "required": spec or None,
            "status": status,
            "ok": status == "ok",
        })
    return out


def doctor(
    root: Path,
    manifest_path: Optional[Path] = None,
    *,
    upload_config: Optional[Path] = None,
    require_upload: bool = False,
    probe: bool = False,
) -> dict:
    """Preflight check for running fetchers here.

    Reports the Python version, the external CLIs and pip distributions the
    relevant categories declare in their `requires:` block, and — if a manifest is
    given — whether that manifest is runnable at all (`validate`) and whether the
    secret env vars it references hold usable values.
    Presentation-agnostic; the CLI and TUI render this one model.

    A manifest narrows every check to the categories it actually uses, so a
    GitLab-only run is not told to install the aws CLI. `ok` is a go/no-go: Python
    must clear the floor, and when a manifest is supplied it must validate, its
    categories' tools and packages must be present, and its secret env vars must
    be set. Without a manifest, missing dependencies are informational (you may
    only ever run some categories), so `ok` reflects the Python check alone.

    Value-shape complaints (a token with a trailing newline, a URL missing its
    scheme) ride along in `manifest.warnings` and never gate `ok` — see
    _secret_value_warnings.

    Upload readiness is always reported but only counts toward `ok` when
    `require_upload` is set, since collecting evidence without uploading it is a
    legitimate workflow that should not fail a preflight.

    `probe` additionally authenticates against each cloud category and reports
    which identity answered. It is opt-in because it is the only part of doctor
    that touches the network, and its results never gate `ok` — see
    framework/probe.py.
    """
    refresh_env(root)  # judge secrets as `run` will see them, .env included
    py = sys.version_info
    python = {
        "version": f"{py.major}.{py.minor}.{py.micro}",
        "required": "3.11",
        "ok": (py.major, py.minor) >= (3, 11),
    }

    fetchers = discover_fetchers(root)
    platforms = discover_platforms(root)
    categories = sorted({f.category for f in fetchers.values() if f.category})
    tools_required = manifest_path is not None

    manifest_report = None
    if manifest_path is not None:
        errors: List[str] = []
        try:
            data = read_manifest(manifest_path)
        except (OSError, yaml.YAMLError) as exc:
            # A manifest that cannot be parsed is the preflight's answer, not a
            # traceback out of the CLI.
            data = {}
            errors.append(f"could not read {manifest_path}: {exc}")

        entries = (data.get("run") or {}).get("fetchers") or []
        used_cats = sorted({
            c for c in (
                platform_category(fetchers[e["use"]])
                for e in entries
                if e.get("use") in fetchers
            )
            if c
        })
        if used_cats:
            categories = used_cats

        # The same checks the runner enforces, so doctor cannot pass a manifest
        # the run will refuse. Scanning env refs alone can't see this class of
        # problem: a typo'd `use:`, an unset required config key, or a declared
        # secret the manifest never mapped leaves nothing to scan, so it read as
        # a clean bill of health and failed at run time instead.
        if not errors:
            errors = validate(data, root, fetchers=fetchers, platforms=platforms)

        fetcher_reports = []
        secrets_ok = True
        for e in entries:
            refs: set = set()
            for v in (e.get("secrets") or {}).values():
                refs |= set(_ENV_REF.findall(str(v)))
            for t in e.get("targets") or []:
                for v in (t.get("secrets") or {}).values():
                    refs |= set(_ENV_REF.findall(str(v)))
            missing = sorted(r for r in refs if not _secret_value_present(r))
            warnings = [w for r in sorted(refs) for w in _secret_value_warnings(r)]
            secrets_ok = secrets_ok and not missing
            fetcher_reports.append({
                "use": e.get("use"),
                # An unmatched `use` makes the rest of this entry's report
                # meaningless — there is no contract to compare it against, so
                # "no secrets" would read as a pass.
                "known": e.get("use") in fetchers,
                "env_refs": sorted(refs),
                "missing": missing,
                "warnings": warnings,
                "ok": not missing,
            })
        manifest_report = {
            "path": str(manifest_path),
            "fetchers": fetcher_reports,
            "errors": errors,
            "valid": not errors,
            "secrets_ok": secrets_ok,
            "warnings": [w for fr in fetcher_reports for w in fr["warnings"]],
            "ok": secrets_ok and not errors,
        }

    def _tools_for(cat: str) -> List[str]:
        spec = platforms.get(cat)
        return spec.requires.tools if spec else []

    seen: set = set()
    tools = []
    for cat in categories:
        for tool in _tools_for(cat):
            if tool in seen:
                continue
            seen.add(tool)
            resolved = shutil.which(tool)
            tools.append({
                "name": tool,
                "categories": [c for c in categories if tool in _tools_for(c)],
                "present": resolved is not None,
                "path": resolved,
            })
    tools.sort(key=lambda t: str(t["name"]))

    # Package checks are per-category rather than flattened like tools: "azure is
    # ready, gcp is not" is the actionable framing, and a single package can
    # legitimately be required by two categories at different pins.
    pins = _requirement_pins(root)
    packages = []
    for cat in categories:
        spec = platforms.get(cat)
        names = spec.requires.python_packages if spec else []
        if not names:
            continue
        checked = _check_python_packages(names, pins)
        packages.append({
            "category": cat,
            "packages": checked,
            "missing": [p["name"] for p in checked if p["status"] == "missing"],
            "conflicts": [p["name"] for p in checked if p["status"] == "conflict"],
            "ok": all(p["ok"] for p in checked),
        })

    # Upload readiness is always reported and gated only on request. The
    # complaint this answers is discovery — reaching the upload step after a long
    # collection to be told the token is missing — and reporting fixes that
    # without breaking collect-only runs, which legitimately need no token.
    upload = upload_readiness(root, config_path=upload_config)

    # Opt-in because, unlike every other check here, these make network calls.
    # A failed probe is reported but never gates `ok`: it can fail for reasons
    # that are not the operator's problem (an offline laptop, a blocked IMDS
    # endpoint) and a preflight that cries wolf gets ignored.
    probes = probe_categories(categories) if probe else []

    ok = python["ok"]
    if tools_required:
        tools_ok = all(t["present"] for t in tools)
        packages_ok = all(p["ok"] for p in packages)
        ok = ok and tools_ok and packages_ok and (
            manifest_report["ok"] if manifest_report else True
        )
    if require_upload:
        ok = ok and upload["ok"]

    return {
        "python": python,
        "categories": categories,
        "tools": tools,
        "packages": packages,
        "tools_required": tools_required,
        "manifest": manifest_report,
        "upload": upload,
        "upload_required": require_upload,
        "probes": probes,
        "ok": ok,
    }


def upload_readiness(root: Path, config_path: Optional[Path] = None) -> dict:
    """Can this environment upload? Token presence and the destination URL.

    Deliberately does NOT touch the network or need a run directory — it answers
    "will the upload step work" before there is anything to upload, which is the
    whole point. `upload_preflight` is the heavier check that also validates a
    specific run directory.

    The destination is reported as loudly as the token, because pointing at
    stage when you meant production (or the reverse) fails silently: the upload
    succeeds, into the wrong workspace.

    `.env` is loaded first, as `list_stacks` and the upload do (override=False,
    so a real export wins). Without it a token kept only in `.env` reads as
    missing here while `paramify stacks` and `paramify upload` find it.
    """
    load_dotenv()
    try:
        config = upload_config.load(config_path)
    except (OSError, yaml.YAMLError, ValueError) as exc:
        problem = str(exc) if isinstance(exc, ValueError) else f"Could not read uploader config {config_path}: {exc}"
        return {
            "ok": False,
            "token_present": False,
            "token_source": None,
            "base_url": None,
            "base_url_source": None,
            "base_url_label": None,
            "errors": [problem],
        }

    resolved = paramify_settings(config)
    errors = resolved.errors(need_token=True)
    return {
        "ok": not errors,
        "token_present": bool(resolved.token),
        "token_source": resolved.token_source,
        "base_url": resolved.base_url,
        "base_url_source": resolved.base_url_source,
        "base_url_label": describe_base_url(resolved.base_url),
        "errors": errors,
    }


# --------------------------------------------------------------------------- #
# Manifest read / write
# --------------------------------------------------------------------------- #

class ManifestNotFound(FileNotFoundError):
    """No manifest resolved from what the caller asked for.

    Carries the candidates that were tried so the CLI can say where it looked
    without re-deriving the ladder.
    """

    def __init__(self, given: str, tried: List[Path]):
        self.given = given
        self.tried = tried
        super().__init__(f"no such manifest: {given}")


def resolve_manifest_path(root: Path, name: str, *, must_exist: bool = True) -> Path:
    """Resolve what the user typed to a manifest path.

    Tries the value as typed, then — for a bare name with no directory part —
    <root>/manifests/<name> and <root>/manifests/<name>.yaml, then <root>/<name>,
    so a bare name works from anywhere in the tree.

    This is workspace policy, not CLI presentation: the console resolves the
    same way, and the two disagreeing is the bug this replaces. Sixteen call
    sites used a bare Path(x).resolve(), which for a bare name resolves against
    the process's cwd — so `manifest add -f demo` read ./demo as an empty
    manifest and WROTE a brand-new one there, while manifests/demo.yaml sat
    untouched. The manifest silently forks in two and nothing says so.

    must_exist=False is for the create commands (`manifest init`, `manifest
    new`) and returns the first candidate whether or not anything is there.
    Everything else should let this raise.
    """
    given = Path(name)
    candidates: List[Path] = [given]
    if not given.is_absolute():
        if len(given.parts) == 1:
            candidates += [root / "manifests" / name, root / "manifests" / f"{name}.yaml"]
        candidates.append(root / name)

    # `root / name` repeats the as-typed candidate when the CLI already runs
    # from the repo root, which is the common case. Dedupe on the resolved path
    # so the error lists each place once.
    seen, tried = set(), []
    for candidate in candidates:
        key = candidate.resolve()
        if key in seen:
            continue
        seen.add(key)
        tried.append(candidate)
        if candidate.is_file():
            return key

    if not must_exist:
        return tried[0].resolve()
    raise ManifestNotFound(name, tried)


def _atomic_write(path: Path, text: str) -> None:
    """Write via a temp file in the same directory, then rename over the target.

    write_text truncates in place, so a crash or a full disk between truncate
    and write leaves a half-written or empty manifest — and the manifest is the
    only record of what a run is supposed to collect. os.replace is atomic on
    the same filesystem, so a reader sees either the old file or the new one.

    Same directory rather than the system temp dir: a rename across filesystems
    is not atomic and raises OSError.
    """
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", errors="surrogateescape") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def read_manifest(path: Path, *, must_exist: bool = False) -> dict:
    """Read a manifest YAML into its raw dict. Raises yaml.YAMLError on malformed YAML.

    must_exist=True raises ManifestNotFound for a missing file or a non-mapping
    root, instead of returning an empty manifest. Every command that GATES on a
    manifest (doctor, validate, run) or MUTATES one wants that: an empty
    manifest validates clean, so reading a path that isn't there reported a
    typo'd filename as a passing preflight, and reading a non-mapping YAML
    reported it as valid with zero entries.

    The default stays permissive because the editing path genuinely wants it —
    the console opens a not-yet-created manifest and fills it in.
    """
    p = Path(path)
    if not p.exists():
        if must_exist:
            raise ManifestNotFound(str(path), [p])
        return init_manifest()
    data = yaml_io.load_path(p)
    if isinstance(data, dict):
        return data
    if must_exist:
        raise ManifestNotFound(str(path), [p])
    return init_manifest()


def dump_manifest(manifest: dict, path: Path, root: Path) -> None:
    """Write a manifest dict to YAML. Refuses to write a structurally invalid
    (schema-invalid) manifest; semantic gaps (e.g. a not-yet-filled secret) are
    allowed so work-in-progress can be saved."""
    errs = manifest_loader.schema_errors(manifest, root)
    if errs:
        raise ValueError("refusing to write schema-invalid manifest:\n  " + "\n  ".join(errs))
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write(p, yaml.safe_dump(manifest, sort_keys=False, default_flow_style=False))


# --------------------------------------------------------------------------- #
# Manifest mutation helpers (back the AI `manifest` subcommands and the UI PUT)
# All operate in place on the raw dict and return it for chaining.
# --------------------------------------------------------------------------- #

def init_manifest(output_dir: str = "./evidence") -> dict:
    return {"run": {"output_dir": output_dir, "fetchers": []}}


def _run(m: dict) -> dict:
    return m.setdefault("run", {})


def _entries(m: dict) -> list:
    return _run(m).setdefault("fetchers", [])


def _find_entry(m: dict, use: str) -> Optional[dict]:
    return next((e for e in _entries(m) if e.get("use") == use), None)


def _ensure_entry(m: dict, use: str) -> dict:
    entry = _find_entry(m, use)
    if entry is None:
        entry = {"use": use}
        _entries(m).append(entry)
    return entry


def set_output_dir(m: dict, output_dir: str) -> dict:
    _run(m)["output_dir"] = output_dir
    return m


def add_entry(m: dict, use: str, fetchers: Optional[Mapping[str, Any]] = None) -> Dict[str, Optional[str]]:
    """Add `use` and, from `fetchers`, every input a comparator reads (and theirs) that the
    manifest lacks. Done here, not at run time: an input can need targets and secrets a
    run can't supply. Returns {each name added: the comparator it is an input of, or None}."""
    fetchers = fetchers or {}
    added: Dict[str, Optional[str]] = {}
    todo: List[Tuple[str, Optional[str]]] = [(use, None)]
    seen = set()
    while todo:
        name, reader = todo.pop(0)
        if name in seen:
            continue
        seen.add(name)
        if _find_entry(m, name) is None:
            _entries(m).append({"use": name})
            added[name] = reader
        f = fetchers.get(name)
        todo += [(dep, name) for dep in (f.depends_on if f else []) if dep in fetchers]
    return added


def remove_entry(m: dict, use: str, entry_key: Optional[str] = None) -> dict:
    """Remove every entry that uses `use`, or, given `entry_key` (`x#1`), only that entry."""
    run = _run(m)
    if entry_key is None:
        run["fetchers"] = [e for e in _entries(m) if e.get("use") != use]
        return m
    hit = next((e for k, e in _keyed_entries(m) if k == entry_key), None)
    run["fetchers"] = [e for e in _entries(m) if e is not hit]
    return m


def _existing_entry(m: dict, use: str, entry_key: Optional[str]) -> Optional[dict]:
    """The entry named by `entry_key`, else the first using `use`; None when absent."""
    if entry_key is None:
        return _find_entry(m, use)
    return next((e for k, e in _keyed_entries(m) if k == entry_key), None)


def _entry_for(m: dict, use: str, entry_key: Optional[str]) -> dict:
    """The entry to write: the one named by `entry_key` (`x`, `x#1`) when given, else the
    first entry using `use` (created when missing)."""
    if entry_key is None:
        return _ensure_entry(m, use)
    hit = next((e for k, e in _keyed_entries(m) if k == entry_key), None)
    if hit is None:
        raise ValueError(f"no entry {entry_key!r} in the manifest")
    return hit


def set_fetcher_config(m: dict, use: str, key: str, value: Any, entry_key: Optional[str] = None) -> dict:
    _entry_for(m, use, entry_key).setdefault("config", {})[key] = value
    return m


def clear_fetcher_config(m: dict, use: str, key: str, entry_key: Optional[str] = None) -> dict:
    """Drop the entry's own value for `key`, so the tool's setting or the default applies again."""
    entry = _entry_for(m, use, entry_key)
    (entry.get("config") or {}).pop(key, None)
    if not entry.get("config"):
        entry.pop("config", None)
    return m


def clear_platform_config(m: dict, category: str, key: str) -> dict:
    """Drop the tool-wide value for `key`, and the blocks that leaves empty."""
    platforms = _run(m).get("platforms") or {}
    block = platforms.get(category) or {}
    (block.get("config") or {}).pop(key, None)
    if "config" in block and not block["config"]:
        del block["config"]
    if category in platforms and not block:
        del platforms[category]
    if not platforms:
        _run(m).pop("platforms", None)
    return m


def rename_variable(m: dict, category: str, old: str, new: str, root: Path,
                    categories: Optional[List[dict]] = None) -> None:
    """Make every entry of a tool read the variable `new` where it reads `old`."""
    if not re.fullmatch(r"[A-Z_][A-Z0-9_]*", new):
        raise ValueError("Use capital letters, digits and _")
    tool_setup.rename_variable(m, old, new, _tool_of(root, category, categories))


def set_secret(m: dict, use: str, name: str, env_var: str, entry_key: Optional[str] = None) -> dict:
    """Set a (non-per-target) secret reference for a fetcher entry. Stores a
    ${env:VAR} reference — never the secret value. `entry_key` (`x#1`) picks one of
    several entries that use the same fetcher."""
    _entry_for(m, use, entry_key).setdefault("secrets", {})[name] = f"${{env:{env_var}}}"
    return m


def add_target(
    m: dict, use: str, values: Dict[str, Any], secret_env: Optional[Dict[str, str]] = None,
    entry_key: Optional[str] = None,
) -> dict:
    """Append a fanout target. secret_env maps per_target secret name -> ENV_VAR;
    each is stored as a ${env:VAR} reference. `entry_key` (`x#1`) picks one of
    several entries that use the same fetcher."""
    entry = _entry_for(m, use, entry_key)
    target = dict(values)
    if secret_env:
        target["secrets"] = {n: f"${{env:{v}}}" for n, v in secret_env.items()}
    entry.setdefault("targets", []).append(target)
    return m


def set_target(
    m: dict, use: str, index: int, values: Dict[str, Any],
    secret_env: Optional[Dict[str, str]] = None,
    entry_key: Optional[str] = None,
) -> dict:
    """Replace the fanout target at `index`. Raises IndexError if it is not there.

    A replace rather than a merge: the editor hands back every field it showed,
    and a field the user cleared has to actually clear. Per-target secrets are
    preserved when `secret_env` is None, because the editor can show a target's
    values without touching credentials it never displayed. `entry_key` (`x#1`)
    picks one of several entries that use the same fetcher.
    """
    entry = _existing_entry(m, use, entry_key)
    targets = (entry or {}).get("targets") or []
    if not 0 <= index < len(targets):
        raise IndexError(f"{use} has no target at index {index}")
    target = dict(values)
    if secret_env is not None:
        if secret_env:
            target["secrets"] = {n: f"${{env:{v}}}" for n, v in secret_env.items()}
    elif targets[index].get("secrets"):
        target["secrets"] = targets[index]["secrets"]
    targets[index] = target
    return m


def remove_target(m: dict, use: str, index: int, entry_key: Optional[str] = None) -> dict:
    """Remove the fanout target at `index` from a fetcher entry. No-op if the
    entry or index does not exist. `entry_key` (`x#1`) picks one of several
    entries that use the same fetcher."""
    entry = _existing_entry(m, use, entry_key)
    if entry is not None:
        targets = entry.get("targets") or []
        if 0 <= index < len(targets):
            del targets[index]
    return m


def _platform(m: dict, category: str) -> dict:
    return _run(m).setdefault("platforms", {}).setdefault(category, {})


def set_platform_config(m: dict, category: str, key: str, value: Any) -> dict:
    _platform(m, category).setdefault("config", {})[key] = value
    return m


def set_passthrough_env(m: dict, category: str, env_vars: List[str]) -> dict:
    _platform(m, category).setdefault("auth", {})["passthrough_env"] = list(env_vars)
    return m


def pattern_fields(target: str, fetchers: Mapping, platforms: Mapping) -> Tuple[str, Dict[str, ConfigField], List[str]]:
    """Where `target` keeps pattern lists ("entry" for a fetcher, "platform" for a category), the exclusion lists it
    takes, and, for a category, the ones its fetchers declare with different prefixes, which can't be set category-wide.
    A patterns field with `exclusion: false`, such as an allowlist, is never one: exclude must not widen it."""
    if target in fetchers:
        f = fetchers[target]
        spec = platform_for(f, platforms)
        schema = {**(spec.config_schema if spec else {}), **f.config_schema}
        return "entry", {n: d for n, d in schema.items() if d.type == patterns.TYPE and d.exclusion}, []
    members = [f for f in fetchers.values() if platform_category(f) == target]
    if not members and target not in platforms:
        raise LookupError(f"{target!r} is neither a fetcher nor a category")
    spec = platforms.get(target)
    declared = [*(spec.config_schema.values() if spec else ()), *(d for f in members for d in f.config_schema.values())]
    grammars: Dict[str, set] = {}
    fields: Dict[str, ConfigField] = {}
    for d in declared:
        if d.type == patterns.TYPE and d.exclusion:
            grammars.setdefault(d.name, set()).add((frozenset(d.prefixes), d.bare))
            fields.setdefault(d.name, d)
    mixed = sorted(n for n, g in grammars.items() if len(g) > 1)
    return "platform", {n: d for n, d in fields.items() if n not in mixed}, mixed


def pick_pattern_field(fields: Mapping[str, ConfigField], pattern: str, field: Optional[str] = None) -> str:
    """The field `pattern` goes in: `field` when given, else the only one whose prefixes take it."""
    if field is not None:
        if field not in fields:
            raise ValueError(f"{field!r} is not a pattern list here; pattern lists: {', '.join(fields) or 'none'}")
        problem = patterns.check([patterns.Item(pattern)], fields[field].prefixes, fields[field].bare, fields[field].globs)
        if problem:
            raise ValueError(f"{field}: {problem[0]}")
        return field
    fits = [n for n, d in fields.items() if not patterns.check([patterns.Item(pattern)], d.prefixes, d.bare, d.globs)]
    if len(fits) == 1:
        return fits[0]
    if fits:
        raise ValueError(f"{pattern!r} fits {', '.join(fits)}; say which with --field")
    kind, sep, _ = pattern.partition(":")
    owner = next((n for n, d in fields.items() if sep and kind.lower() in d.prefixes), None)
    if owner:
        found = patterns.check([patterns.Item(pattern)], fields[owner].prefixes, fields[owner].bare, fields[owner].globs)
        raise ValueError(f"{owner}: {found[0]}")
    takes = "; ".join(f"{n} takes {grammar_text(d.prefixes, d.bare, d.globs)}" for n, d in fields.items())
    raise ValueError(f"no pattern list here takes {pattern!r} ({takes or 'none declared'})")


def grammar_text(prefixes, bare: bool = True, globs: bool = True) -> str:
    """What a patterns field takes, in words: "rg:, location: or id: patterns", "route: or unprefixed patterns"."""
    named = [f"{p}:" for p in prefixes] + (["unprefixed"] if bare else [])
    if not named:
        return "no patterns"
    text = (", ".join(named[:-1]) + " or " + named[-1] if len(named) > 1 else named[0]) + " patterns"
    return text if globs else text + " without wildcards"


def _pattern_holder(m: dict, scope: str, target: str) -> dict:
    block = _ensure_entry(m, target) if scope == "entry" else _platform(m, target)
    return block.setdefault("config", {})


def _existing_pattern_holder(m: dict, scope: str, target: str) -> Optional[dict]:
    block = _find_entry(m, target) if scope == "entry" else (_run(m).get("platforms") or {}).get(target)
    return (block or {}).get("config")


def _refuse_reference(value: Any, field: str, where: str) -> None:
    """A list held as a ${env:VAR} reference is edited in .env, never by paramify, so add and remove refuse it."""
    var = patterns.reference(value)
    if var:
        raise ValueError(f"{where}.{field} reads ${{env:{var}}}, so its patterns are kept in .env (or the "
                         f"environment), not the manifest; edit {var} there, comma-separated. paramify doesn't edit "
                         f".env")
    problem = patterns.reference_problem(value)
    if problem:
        raise ValueError(f"{where}.{field}: {problem}")


def _pattern_items(holder: Optional[dict], field: str, where: str) -> List[patterns.Item]:
    value = (holder or {}).get(field)
    _refuse_reference(value, field, where)
    items, problems = patterns.parse(value)
    if problems:
        raise ValueError(f"{where}.{field}: {problems[0]}")
    return items


def pattern_location(scope: str, target: str) -> str:
    return f"platforms.{target}.config" if scope == "platform" else f"{target}.config"


def inherited_patterns(m: dict, category: Optional[str], field: str) -> List[patterns.Item]:
    """The patterns a fetcher with no list of its own takes from platforms.<category>.config."""
    if not category:
        return []
    return _pattern_items(_existing_pattern_holder(m, "platform", category), field, f"platforms.{category}.config")


def add_pattern(m: dict, scope: str, target: str, field: str, pattern: str, reason: Optional[str] = None,
                category: Optional[str] = None) -> Tuple[str, List[patterns.Item]]:
    """Add a pattern (or give a listed one this reason) to a fetcher's or a category's pattern list, and say "added",
    "updated" or "unchanged". A string value becomes a list. A fetcher's own list replaces its category's, so when it
    has none yet the category's patterns are copied in first, and returned, so it keeps them."""
    held = _existing_pattern_holder(m, scope, target)
    where = pattern_location(scope, target)
    own = held is not None and field in held
    var = patterns.reference(category_value(m, category, field)) if scope == "entry" and not own else None
    if var:
        # Copying it in would replace the reference with a list that holds none of its patterns.
        raise ValueError(f"{target} takes platforms.{category}.config.{field}, which reads ${{env:{var}}}; a list "
                         f"of its own would replace it. Add the pattern to {var} in .env, or give {target} a "
                         f"reference of its own ({field}: ${{env:VAR}}). paramify doesn't edit .env")
    copied = [] if own or scope != "entry" else inherited_patterns(m, category, field)
    items = _pattern_items(held, field, where) if own else list(copied)
    pattern, reason = pattern.strip(), (reason or "").strip() or None
    outcome = "added"
    for i, item in enumerate(items):
        if item.pattern.lower() == pattern.lower():
            if reason is None or reason == item.reason:
                return "unchanged", []
            items[i], outcome = patterns.Item(item.pattern, reason), "updated"
            break
    else:
        items.append(patterns.Item(pattern, reason))
    _pattern_holder(m, scope, target)[field] = [it.as_manifest() for it in items]
    return outcome, copied


def remove_pattern(m: dict, scope: str, target: str, field: str, pattern: Optional[str] = None,
                   category: Optional[str] = None) -> Optional[int]:
    """Remove a pattern (every pattern when None) from a pattern list: how many went, or None when the field or the
    pattern isn't there. An emptied list is dropped, except a fetcher's whose category lists patterns: that one stays
    as [], so the category's patterns don't come back to it."""
    holder = _existing_pattern_holder(m, scope, target)
    if not holder or field not in holder:
        return None
    # --all too: dropping a reference would quietly drop every pattern it holds.
    _refuse_reference(holder[field], field, pattern_location(scope, target))
    if pattern is None:
        gone = patterns.count(holder[field])
        kept: List[patterns.Item] = []
    else:
        items = _pattern_items(holder, field, pattern_location(scope, target))
        kept = [it for it in items if it.pattern.lower() != pattern.strip().lower()]
        if len(kept) == len(items):
            return None
        gone = len(items) - len(kept)
    if kept or scope == "entry" and category_lists(m, category, field):
        holder[field] = [it.as_manifest() for it in kept]
    else:
        del holder[field]
    return gone


def set_pattern_list(m: dict, use: str, field: str, items: List[patterns.Item], category: Optional[str] = None,
                     entry_key: Optional[str] = None) -> None:
    """Give a fetcher its own pattern list. An empty one stays as [] while its category lists patterns, so those don't
    come back to it, and is dropped otherwise. `entry_key` (`x#1`) picks one of several entries that use `use`."""
    if items or category_lists(m, category, field):
        set_fetcher_config(m, use, field, [it.as_manifest() for it in items], entry_key=entry_key)
    else:
        held = (_existing_entry(m, use, entry_key) or {}).get("config")
        if held is not None:
            held.pop(field, None)


def category_value(m: dict, category: Optional[str], field: str) -> Any:
    """platforms.<category>.config.<field> as written: a list, a string, a ${env:} reference, or None."""
    return ((_existing_pattern_holder(m, "platform", category) if category else None) or {}).get(field)


def category_patterns(m: dict, category: Optional[str], field: str) -> List[patterns.Item]:
    """The patterns platforms.<category>.config.<field> holds in the manifest; none for a reference, whose patterns
    are in the environment."""
    value = category_value(m, category, field)
    return [] if patterns.is_reference(value) or patterns.reference_problem(value) else patterns.parse(value)[0]


def category_lists(m: dict, category: Optional[str], field: str) -> bool:
    """Does the category give its fetchers a list that an emptied list of their own must keep from coming back: one
    with patterns, or a reference?"""
    return patterns.is_reference(category_value(m, category, field)) or bool(category_patterns(m, category, field))


# --------------------------------------------------------------------------- #
# Validation — schema + semantic, returns readable error strings (never raises
# on a merely-incomplete manifest)
# --------------------------------------------------------------------------- #

#: A config key no fetcher or category declares is a validate error; False makes it a validate_notes() line instead.
UNKNOWN_CONFIG_KEYS_ARE_ERRORS = True


def _did_you_mean(name: str, names) -> str:
    close = difflib.get_close_matches(name, sorted(names), n=1, cutoff=0.75)
    return f" (did you mean {close[0]!r}?)" if close else ""


def unknown_config_keys(parsed, fetchers: Mapping, platforms: Mapping) -> List[str]:
    """Config keys the runner would carry but no fetcher reads: a platform key no fetcher of that category (nor its
    category file) declares, a platform block for no category, and an entry key its fetcher doesn't declare."""
    from framework.runner.executor import UNDECLARED_KEYS  # lazy: import cycle

    by_category: Dict[str, set] = {cat: set(spec.config_schema) for cat, spec in platforms.items()}
    comparator_keys: Dict[str, set] = {}
    for f in fetchers.values():
        category = platform_category(f)
        if category:
            by_category.setdefault(category, set()).update(f.config_schema)
        elif f.category:
            comparator_keys.setdefault(f.category, set()).update(f.config_schema)
    out = []
    for cat, block in parsed.platforms.items():
        if cat not in by_category:
            out.append(f"platforms.{cat}: no fetcher category is named {cat}{_did_you_mean(cat, by_category)}")
            continue
        for key in block.config:
            if key in by_category[cat] or key in UNDECLARED_KEYS:
                continue
            why = (" (a comparator takes it, but only on its own entry)" if key in comparator_keys.get(cat, ())
                   else _did_you_mean(key, by_category[cat]))
            out.append(f"platforms.{cat}.config: no {cat} fetcher takes {key!r}{why}")
    for entry in parsed.entries:
        f = fetchers.get(entry.use)
        if f is None:
            continue
        spec = platform_for(f, platforms)
        declared = set(f.config_schema) | set(spec.config_schema if spec else ())
        out += [f"{entry.use}: config {key!r} is not a setting of this fetcher{_did_you_mean(key, declared)}"
                for key in entry.config if key not in declared and key not in UNDECLARED_KEYS]
    return out


def validate_notes(manifest: dict, root: Path, fetchers=None, platforms=None, *, structure: bool = False) -> List[str]:
    """What a reader of a valid manifest should still know: which entries take each category-wide pattern list, and
    the unknown config keys when UNKNOWN_CONFIG_KEYS_ARE_ERRORS is False. `structure` (see validate) reads no
    ${env:} reference's variable."""
    if manifest_loader.schema_errors(manifest, root):
        return []
    fetchers = discover_fetchers(root) if fetchers is None else fetchers
    platforms = discover_platforms(root) if platforms is None else platforms
    parsed = manifest_loader.parse_manifest(manifest)
    from framework.runner.executor import secret_env_vars  # lazy: import cycle

    # The set validate and the run refuse, so a note never reads a secret's variable (see _held_patterns).
    secret_vars = secret_env_vars(fetchers.values(), platforms.values(), parsed.entries)
    notes = []
    for cat, block in parsed.platforms.items():
        entries = [(e, fetchers[e.use]) for e in parsed.entries
                   if e.use in fetchers and platform_category(fetchers[e.use]) == cat]
        schemas = {e.use: {**(platforms[cat].config_schema if cat in platforms else {}), **f.config_schema}
                   for e, f in entries}
        for key, value in block.config.items():
            if not any(key in sc and sc[key].type == patterns.TYPE for sc in schemas.values()):
                continue
            taking = [e.use for e, _ in entries if key in schemas[e.use] and key not in e.config]
            own = [e.use for e, _ in entries if key in schemas[e.use] and key in e.config]
            ignoring = [e.use for e, _ in entries if key not in schemas[e.use]]
            note = (f"platforms.{cat}.config.{key} ({_held_patterns(value, secret_vars, not structure)}) applies to "
                    f"{len(taking)} of "
                    f"{len(entries)} {cat} entries: {', '.join(taking) or 'none'}")
            if own:
                note += f"; replaced by their own list in {', '.join(own)}"
            if ignoring:
                note += f"; not a setting of {', '.join(ignoring)}"
            notes.append(note)
    for entry, key in zip(parsed.entries, manifest_loader.entry_keys(parsed.entries)):
        f = fetchers.get(entry.use)
        schema = {**(platforms[platform_category(f)].config_schema if f and platform_category(f) in platforms else {}),
                  **(f.config_schema if f else {})}
        notes += [f"{key}: config.{name} ({_held_patterns(value, secret_vars, not structure)})"
                  for name, value in entry.config.items()
                  if name in schema and schema[name].type == patterns.TYPE and patterns.is_reference(value)]
    notes += _target_reference_notes(parsed, fetchers, platforms, structure)
    if not UNKNOWN_CONFIG_KEYS_ARE_ERRORS:
        notes += unknown_config_keys(parsed, fetchers, platforms)
    notes += _duplicate_entry_notes(parsed, fetchers)
    notes += _unused_concurrency_notes(parsed, fetchers)
    notes += _unused_concurrent_categories_notes(parsed, fetchers)
    for entry, key in zip(parsed.entries, manifest_loader.entry_keys(parsed.entries)):
        f = fetchers.get(entry.use)
        if f is None or not f.is_pipeline:
            continue
        if manifest_loader.resolved_paramify(parsed, entry, pipeline=True).get("approval") == "MANUAL":
            notes.append(f"{key}: approval MANUAL on a pipeline fetcher; "
                         f"the pipeline waits for someone to approve each batch")
        notes += [f"{key}: ignores run.paramify {setting}: direct; pipeline files always go in a batch"
                  for setting in manifest_loader.ignored_run_direct(parsed, entry)]
    return notes


def _held_patterns(value: Any, secret_vars: FrozenSet[str] = frozenset(), read: bool = True) -> str:
    """What a pattern list holds, for a note: its patterns, or what the ${env:VAR} it reads holds now (with `read`). A
    variable validate refuses as a secret's (in `secret_vars`, or a credential-like name) is never read: its error says
    why."""
    var = patterns.reference(value)
    if var is None:
        if patterns.reference_problem(value):
            return "a ${env:} reference that isn't read"
        n = patterns.count(value)
        return f"{n} pattern{'' if n == 1 else 's'}"
    if var in secret_vars or is_credential_env_name(var):
        return f"${{env:{var}}}, a secret's variable, not read"
    if not read:
        return f"${{env:{var}}}, not read"
    held = patterns.read(var)
    state = patterns.held_state(held)
    if state != "patterns":
        return f"no patterns: ${{env:{var}}} is {state}"
    n = len(patterns.parse(held)[0])
    return f"{n} pattern{'' if n == 1 else 's'} from ${{env:{var}}}"


def _target_reference_notes(parsed, fetchers, platforms, structure: bool = False) -> List[str]:
    """One line naming the variables target values are read from, and how many targets read each. Only references
    validate accepts count: one it refuses is its error, not a value. `structure` reads no variable."""
    from framework.runner.executor import secret_env_vars  # lazy: import cycle

    secret_vars = secret_env_vars(fetchers.values(), platforms.values(), parsed.entries)
    counts: Dict[str, int] = {}
    for e in parsed.entries:
        f = fetchers.get(e.use)
        if f is None:
            continue
        spec = platform_for(f, platforms)
        entry_secret_vars = secret_env_vars([f], [spec] if spec else [], [e]) | secret_vars
        for t in e.targets:
            read = resolved_target(f, t, entry_secret_vars, _stand_ins(e.targets) if structure else None)[0].values
            accepted = {env_var_name(v) for k, v in t.values.items() if read[k] != v}
            for var in {name for name in accepted if name}:
                counts[var] = counts.get(var, 0) + 1
    if not counts:
        return []
    listed = ", ".join(f"{var} in {n} target{'' if n == 1 else 's'}" for var, n in sorted(counts.items()))
    return [f"target values from ${{env:}}: {listed}"]


def _stand_ins(targets: Iterable[TargetInstance]) -> Dict[str, str]:
    """An environment in which every variable the targets reference is set, so they are checked without a value."""
    return {var: "set" for t in targets for var in map(env_var_name, t.values.values()) if var}


def _duplicate_entry_notes(parsed, fetchers) -> List[str]:
    """Entries that run one fetcher with no targets: each writes the same file names,
    so the runner fails every entry after the first (see executor._clobbered)."""
    keys: Dict[str, List[str]] = {}
    for e, key in zip(parsed.entries, manifest_loader.entry_keys(parsed.entries)):
        if e.use in fetchers and not fetchers[e.use].supports_targets:
            keys.setdefault(e.use, []).append(key)
    notes = []
    for same in keys.values():
        if len(same) < 2:
            continue
        names = f"{', '.join(same[:-1])} and {same[-1]}"
        later = "the second entry's run fails" if len(same) == 2 else "every entry after the first fails"
        notes.append(f"entries {names} run the same fetcher with no targets; they write the same files, so {later}.")
    return notes


def _unused_concurrency_notes(parsed, fetchers) -> List[str]:
    """Entries whose `concurrency` the runner ignores: only a fan-out of two or more targets runs at once."""
    notes = []
    for e, key in zip(parsed.entries, manifest_loader.entry_keys(parsed.entries)):
        if e.concurrency <= 1 or e.use not in fetchers:
            continue
        if not fetchers[e.use].supports_targets:
            notes.append(f"{key}: concurrency {e.concurrency} has no effect; the fetcher takes no targets")
        elif len(e.targets) < 2:
            notes.append(f"{key}: concurrency {e.concurrency} has no effect with fewer than two targets")
    return notes


def _unused_concurrent_categories_notes(parsed, fetchers) -> List[str]:
    """`run.concurrent_categories` with fewer than two categories to run at once."""
    if parsed.concurrent_categories <= 1:
        return []
    categories = {fetchers[e.use].category for e in parsed.entries
                  if e.use in fetchers and not fetchers[e.use].is_comparator}
    if len(categories) >= 2:
        return []
    n = parsed.concurrent_categories
    return [f"concurrent_categories {n} has no effect; every fetcher entry is in one category"
            if categories else f"concurrent_categories {n} has no effect; the manifest has no fetcher entries"]


def validate(manifest: dict, root: Path, fetchers=None, platforms=None, *, structure: bool = False) -> List[str]:
    """Validate a manifest dict against the schema and the discovered fetchers.

    Returns a list of human-readable error strings (empty == valid+runnable).
    Mirrors the checks the runner enforces before executing. `fetchers`/`platforms`
    may be passed pre-discovered (e.g. when validating many manifests in a loop)
    to avoid re-scanning the fetcher tree each call. A ${env:} reference is read from
    os.environ as the run reads it: call refresh_env first for a value kept in .env.

    `structure` checks everything but what the references' variables hold, for a
    manifest shared without its values: no variable is read, so an unset target,
    pattern-list or config reference is no error, while a malformed or partial
    reference, a list mixing patterns and a reference, and a secret's or
    credential-like variable still are.
    """
    from framework.runner.executor import (  # lazy: import cycle
        merged_config,
        secret_env_vars,
    )

    errors = manifest_loader.schema_errors(manifest, root)
    if errors:
        return errors  # can't do semantic checks on a structurally-broken manifest

    if fetchers is None:
        fetchers = discover_fetchers(root)
    if platforms is None:
        platforms = discover_platforms(root)
    parsed = manifest_loader.parse_manifest(manifest)
    in_manifest = {e.use for e in parsed.entries}
    problems = dependency_graph.problems(fetchers)
    secret_vars = secret_env_vars(fetchers.values(), platforms.values(), parsed.entries)
    if UNKNOWN_CONFIG_KEYS_ARE_ERRORS:
        errors += unknown_config_keys(parsed, fetchers, platforms)
    # A bad category-wide pattern list is one mistake, reported once with the entries it reaches.
    shared: Dict[Tuple[Optional[str], str], List[str]] = {}

    from framework.validators import (
        discover_validators,
        manifest_reference_ids,
        pipeline_conflicts,
        select_validators,
    )

    # Each message names its entry by key (`x`, `x#1`), so a front-end can tell
    # which of two entries of one fetcher it is about.
    for i, (entry, key) in enumerate(zip(parsed.entries, manifest_loader.entry_keys(parsed.entries))):
        if entry.use not in fetchers:
            errors.append(f"entry[{i}] uses unknown fetcher: {entry.use}")
            continue
        fetcher = fetchers[entry.use]

        if entry.use in problems:
            errors.append(f"{key}: {problems[entry.use]}")
        else:
            # Same run only: an input the manifest doesn't run is reported missing.
            errors.extend(
                f"{key}: reads {dep}, which is not in the manifest (fix: paramify manifest add {dep})"
                for dep in fetcher.depends_on if dep not in in_manifest
            )

        if fetcher.supports_targets and not entry.targets:
            # No targets[] is valid when every target field is optional — the runner
            # does one ambient run ("collect where deployed"). Only an error if a
            # target field is actually required.
            if any(f.required for f in fetcher.target_schema.values()):
                errors.append(
                    f"{key}: supports_targets but no targets[] in manifest "
                    f"(a required target field has no value)"
                )
        if not fetcher.supports_targets and entry.targets:
            errors.append(f"{key}: does not support targets but manifest has targets[]")

        spec = platform_for(fetcher, platforms)
        platform_cfg = platform_for(fetcher, parsed.platforms)
        combined = {}
        if spec:
            combined.update(spec.config_schema)
        combined.update(fetcher.config_schema)
        for name, fdef in combined.items():
            if not fdef.required or fdef.default is not None:
                continue
            in_platform = platform_cfg and name in platform_cfg.config
            in_entry = name in entry.config
            if not (in_platform or in_entry):
                errors.append(f"{key}: required config '{name}' not set ({config_hint(fetcher, name)})")

        # The references the runner would refuse, so a hand edit fails here rather than at run time.
        merged = merged_config(fetcher, spec, platform_cfg, entry, secret_vars, {} if structure else None)
        for name, problem in merged.errors.items():
            fdef = merged.schema.get(name)
            if merged.sources.get(name) == "platform" and fdef is not None and fdef.type == patterns.TYPE:
                shared.setdefault((platform_category(fetcher), problem), []).append(entry.use)
            else:
                errors.append(f"{key}: {problem}")
        target_secret_vars = secret_env_vars([fetcher], [spec] if spec else [], [entry]) | secret_vars
        stand_ins = _stand_ins(entry.targets) if structure else None
        for j, t in enumerate(entry.targets):
            errors += [f"{key} target[{j}]: {p}" for p in resolved_target(fetcher, t, target_secret_vars, stand_ins)[1]]

        # An issue report with no assessment collects fine but can never be
        # intaken, so the gap is reported here rather than at upload time — after
        # someone has already paid for a scan. It is deliberately NOT a required
        # config field: making it one would block collecting without a Paramify
        # connection, which the framework is supposed to allow (docs/architecture_guide.md, step 3).
        if fetcher.is_issue_report:
            values = merged.values
            # A reference unset in this shell may well be set where the run happens, so it is named, not "not set".
            first_unset = {name: var for name, var in reversed(merged.unset)}
            unset = {name for name in (ASSESSMENT_ID_FIELD, CLOSE_CYCLE_FIELD)
                     if values.get(name) is None and name in first_unset}
            errors += [f"{key}: {name} reads ${{env:{first_unset[name]}}}, a reference unset in this environment"
                       for name in sorted(unset) if not structure]
            if not values.get(ASSESSMENT_ID_FIELD) and ASSESSMENT_ID_FIELD not in unset:
                errors.append(
                    f"{key}: no {ASSESSMENT_ID_FIELD} set, so its report cannot be "
                    f"sent to Paramify (fix: paramify assessments select {entry.use})"
                )
            # Same reasoning as assessment_id: not a required field (collecting
            # needs no Paramify decision), but the uploader will not guess it.
            close_cycle = values.get(CLOSE_CYCLE_FIELD)
            if close_cycle is None:
                if CLOSE_CYCLE_FIELD not in unset:
                    errors.append(
                        f"{key}: no {CLOSE_CYCLE_FIELD} set — say whether the "
                        f"assessment's cycle closes after each run "
                        f"({' or '.join(CLOSE_CYCLE_VALUES)}; fix: paramify assessments "
                        f"select {entry.use} --close-cycle after_run|never)"
                    )
            elif close_cycle not in CLOSE_CYCLE_VALUES:
                errors.append(
                    f"{key}: {CLOSE_CYCLE_FIELD} is {close_cycle!r}; expected "
                    f"{' or '.join(CLOSE_CYCLE_VALUES)}"
                )

        # effective_secrets, and skip the optional ones: the runner resolves a
        # category-declared credential exactly like a fetcher-declared one, and it
        # skips an optional secret the manifest omits. Demanding one here failed a
        # manifest that runs perfectly well -- which is every manifest using a
        # fetcher that declares the ambient-identity key pair.
        for secret in effective_secrets(fetcher, spec):
            if not secret.required:
                continue
            if secret.per_target:
                for j, t in enumerate(entry.targets):
                    if secret.name not in t.secrets:
                        errors.append(
                            f"{key} target[{j}] missing per_target secret '{secret.name}'"
                        )
            else:
                if secret.name not in entry.secrets:
                    errors.append(f"{key}: missing secret '{secret.name}'")

        # A pipeline file never goes direct (the upload engine refuses it too; this catches it before a run).
        # A `direct` inherited from run.paramify is ignored (validate_notes says so); the entry's own is an error.
        if fetcher.is_pipeline:
            paramify = manifest_loader.resolved_paramify(parsed, entry, pipeline=True)
            errors += [f"{key}: {setting}: direct is not allowed on a pipeline fetcher; {PIPELINE_DIRECT}"
                       for setting in ("delivery", "no_request") if paramify.get(setting) == "direct"]

    errors += [f"platforms.{cat}.config: {problem} (for {', '.join(uses)})" for (cat, problem), uses in shared.items()]
    # A registry validator is not associated with a pipeline set. A validator already
    # attached in the app does not refuse the upload. Only manifests with a pipeline
    # entry pay for loading the registry.
    if any(e.use in fetchers and fetchers[e.use].is_pipeline for e in parsed.entries):
        try:
            scoped = select_validators(discover_validators(root).values(),
                                       manifest_reference_ids(manifest, fetchers, include_pipeline=True))
            errors += pipeline_conflicts(scoped, fetchers)
        except ValueError as e:
            errors.append(f"validator registry: {e}")
    return errors


# --------------------------------------------------------------------------- #
# Run — the orchestration loop, with an optional event callback for streaming
# --------------------------------------------------------------------------- #


def _invocation_record(r) -> dict:
    record = {
        "fetcher_name": r.fetcher_name,
        "fetcher_version": r.fetcher_version,
        "target": r.target,
        "started_at": r.started_at,
        "completed_at": r.completed_at,
        "duration_sec": r.duration_sec,
        "exit_code": r.exit_code,
        "outputs": r.outputs,
    }
    if r.exit_code != 0 and r.stderr:
        record["stderr_tail"] = r.stderr[-_STDERR_TAIL_CHARS:]
    if r.exit_code != 0:
        # Why it failed, with the precedence the fetcher_result event uses.
        reason = r.error or _last_line(r.stderr)
        if reason:
            record["error"] = reason
        if r.error_code:
            record["error_code"] = r.error_code
    if r.inputs is not None:
        record["inputs"] = r.inputs
    if r.overwritten:
        record["overwritten"] = r.overwritten
    record["entry_key"] = r.entry_key
    return record


def _wrap_results(results, fetcher, run_id: str, run_dir: Path, code: Optional[CodeStamp] = None) -> None:
    """Envelope the outputs of one entry's invocations, all targets at once.

    Every target of an entry runs before any is wrapped. So when a later target
    wrote over an earlier target's file, the earlier result still names it, and
    wrapping it would label the later target's data with the earlier target and
    status. Such a file is left raw; the later invocation already failed for it.
    """
    skip = frozenset(name for r in results for name in r.overwritten)
    for r in results:
        wrap_outputs(r, fetcher, run_id, run_dir, skip=skip, code=code)


def _manifest_id(path, root: Path) -> str:
    """Stable identity for a manifest in run metadata: its path relative to the
    repo root (so attribution survives the repo moving), absolute otherwise."""
    p = Path(path).resolve()
    try:
        return str(p.relative_to(Path(root).resolve()))
    except ValueError:
        return str(p)


def _last_line(text: Optional[str]) -> str:
    """Last non-blank line of `text`, or ''."""
    for line in reversed((text or "").splitlines()):
        if line.strip():
            return line.strip()
    return ""


def _input_record(r) -> dict:
    """What a comparator is told about one invocation of its input; from the result, never the payload."""
    failed = r.exit_code != 0
    return {
        "target": r.target,
        "status": "failed" if failed else "success",
        "exit_code": r.exit_code,
        "error": (r.error or _last_line(r.stderr) or None) if failed else None,
        "error_code": r.error_code if failed else None,
        "collected_at": r.completed_at,
        "outputs": [o for o in r.outputs if o.endswith(".json")],
    }


def _setup_failure_record(error: str) -> dict:
    return {
        "target": None, "status": "failed", "exit_code": None, "error": error,
        "error_code": "runner_setup_failed", "collected_at": None, "outputs": [],
    }


def _inputs_index(fetcher, run_id: str, run_dir: Path, collected: dict, in_manifest: set) -> dict:
    """The $COMPARATOR_INPUTS index: each input's invocations and the paths of their files."""
    return {
        "run_id": run_id,
        "run_dir": str(run_dir),
        "inputs": {
            dep: {
                "in_manifest": dep in in_manifest,
                "invocations": [
                    {**{k: v for k, v in rec.items() if k != "outputs"},
                     "files": [str(run_dir / name) for name in rec["outputs"]]}
                    for rec in collected.get(dep, [])
                ],
            }
            for dep in fetcher.depends_on
        },
    }


def _metadata_inputs(fetcher, run_id: str, collected: dict) -> List[dict]:
    """`metadata.inputs`: one row per input file, or one per input that has none."""
    rows: List[dict] = []
    for dep in fetcher.depends_on:
        records = collected.get(dep)
        if not records:
            rows.append({"fetcher_name": dep, "target": None, "run_id": None,
                         "collected_at": None, "status": "missing", "file": None})
            continue
        for rec in records:
            for name in rec["outputs"] or [None]:
                rows.append({"fetcher_name": dep, "target": rec["target"], "run_id": run_id,
                             "collected_at": rec["collected_at"], "status": rec["status"],
                             "file": name})
    return rows


class _OrderedSends:
    """Deliver each entry's events in manifest order while entries run at once.

    The entry at the head of the order delivers as it goes; a later one's are
    held until it becomes the head. Delivery happens under one lock, so the
    event callback is never called from two threads at once.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._head: Optional[int] = None
        self._held: Dict[int, List[Callable[[], None]]] = {}

    def send(self, index: int, fn: Callable[[], None]) -> None:
        with self._lock:
            if index == self._head:
                fn()
            else:
                self._held.setdefault(index, []).append(fn)

    def advance(self, index: int) -> None:
        with self._lock:
            self._head = index
            for fn in self._held.pop(index, []):
                fn()


def run(
    manifest: dict,
    root: Path,
    on_event: Optional[Callable[[dict], None]] = None,
    manifest_path: Optional[Path] = None,
    only: Optional[Sequence[str]] = None,
) -> dict:
    """Execute a manifest. Wraps each output in the evidence envelope and writes
    _run_metadata.json (unchanged from the original CLI run). Fires on_event for
    run_start / fetcher_start / fetcher_skip / fetcher_note / log_line /
    fetcher_result / fetcher_error / run_complete so a UI can stream live progress.
    Each names its fetcher and its `entry` (the entry key, which tells two entries of one fetcher apart).

    Pass manifest_path so the run metadata records which manifest produced the
    run — that attribution powers each manifest's last_run in list_manifests().

    `only`: entry keys (or bare fetcher names) to run; others are skipped. A bare
    name selects every entry of that fetcher. Comparator `depends_on` inputs that
    are already in the manifest are pulled in. Raises ValueError before creating
    a run directory when a name matches nothing.

    Returns a summary dict: one record per invocation, plus `skipped`, `setup_errors`
    (setup failed before any invocation) and `notes`, each naming its entry.
    Raises ValueError if the manifest is schema-invalid.
    """
    from framework.runner.executor import (  # lazy: avoid import cycle
        _Running,
        entry_staging_dir,
        merge_staged_entry,
        merged_config,
        run_entry,
        secret_env_vars,
    )

    errs = manifest_loader.schema_errors(manifest, root)
    if errs:
        raise ValueError("manifest schema invalid:\n  " + "\n  ".join(errs))
    refresh_env(root)  # a value kept in .env reaches ${env:...}, whoever started the run

    fetchers = discover_fetchers(root)
    platforms = discover_platforms(root)
    parsed = manifest_loader.parse_manifest(manifest)
    # Entry keys are keyed off the full manifest so a partial run still names
    # `foo#1` the same way a full run would.
    full_keys = {
        id(e): k for e, k in zip(parsed.entries, manifest_loader.entry_keys(parsed.entries))
    }
    only_requested = list(only) if only is not None else None
    if only_requested is not None:
        parsed.entries = manifest_loader.select_only_entries(
            parsed.entries, only_requested, fetchers
        )
    secret_vars = secret_env_vars(fetchers.values(), platforms.values(), parsed.entries)

    def emit(event: dict) -> None:
        if on_event is not None:
            on_event(event)

    # The suffix keeps two runs started in the same second apart.
    run_id = f"{datetime.now(timezone.utc):%Y-%m-%dT%H-%M-%SZ}-{secrets.token_hex(2)}"
    run_dir = parsed.output_dir.resolve() / f"run-{run_id}"
    run_dir.mkdir(parents=True, exist_ok=False)
    # Read once per run: every envelope and sidecar record of the run carries the same stamp.
    code = code_stamp(root)
    # Keys come from full-manifest order; dependency_graph.order only reorders the same objects.
    keys = {id(e): full_keys[id(e)] for e in parsed.entries}

    # Two phases: every fetcher in manifest order, then every comparator.
    entries = dependency_graph.order(parsed.entries, fetchers)
    in_manifest = {e.use for e in entries}
    collected: Dict[str, List[dict]] = {}
    problems = dependency_graph.problems(fetchers)

    start_event = {
        "event": "run_start",
        "run_id": run_id,
        "run_dir": str(run_dir),
        "fetchers": [e.use for e in entries],
        "entries": [keys[id(e)] for e in entries],
        "code": code.fields(),
        **({"code_note": code.note} if code.note else {}),
    }
    if only_requested is not None:
        start_event["only"] = only_requested
    emit(start_event)

    all_results = []
    # Entries that end with no invocation, and notes that must not be silent.
    # The summary carries them, so a caller that reads no events still sees them.
    skipped: List[dict] = []
    setup_errors: List[dict] = []
    notes: List[dict] = []
    overall_ok = True
    started_at = utc_now()

    def skip_reason(entry) -> Optional[str]:
        return "not discovered" if entry.use not in fetchers else problems.get(entry.use)

    def skip(entry, key: str, reason: str) -> None:
        nonlocal overall_ok
        emit({"event": "fetcher_skip", "fetcher": entry.use, "entry": key, "reason": reason})
        skipped.append({"entry_key": key, "fetcher": entry.use, "reason": reason})
        overall_ok = False

    def execute(entry, key: str, out_dir: Path, send: Callable[[Callable[[], None]], None],
                running=None):
        """Start one entry and run it into out_dir: (results, setup error, assessment).

        Every event goes through `send`, which calls what it is given now or,
        for an entry running alongside an earlier one, once the earlier one is done.
        """
        fetcher = fetchers[entry.use]
        spec, platform_cfg = platform_for(fetcher, platforms), platform_for(fetcher, parsed.platforms)
        # An ambient run (supports_targets, no targets[]) is a single invocation.
        n_targets = len(entry.targets) if (fetcher.supports_targets and entry.targets) else 1
        start_event = {
            "event": "fetcher_start",
            "fetcher": entry.use,
            "entry": key,
            "targets": n_targets,
            "fanout": fetcher.supports_targets,
        }
        if fetcher.is_comparator:
            start_event["depends_on"] = list(fetcher.depends_on)
        send(lambda: emit(start_event))

        inputs_index = (
            _inputs_index(fetcher, run_id, run_dir, collected, in_manifest) if fetcher.is_comparator else None
        )

        def on_line(line: str, _use=entry.use) -> None:
            event = {"event": "log_line", "fetcher": _use, "entry": key, "line": line}
            send(lambda: emit(event))

        # Its own event, not a log_line: consumers drop log_line by default, and
        # a dropped credential has to reach the operator.
        def on_note(note: str, _use=entry.use, _key=key) -> None:
            def deliver() -> None:
                emit({"event": "fetcher_note", "fetcher": _use, "entry": key, "note": note})
                notes.append({"entry_key": _key, "fetcher": _use, "note": note})
            send(deliver)

        # Which assessment an issue report is destined for, and whether its cycle
        # closes after the run, are resolved from the manifest but injected into
        # no env var — the fetcher has no use for them, only the uploader does.
        # Read them off the same merged config the runner builds so the ladder
        # can't drift.
        assessment = None
        if fetcher.is_issue_report:
            values = merged_config(fetcher, spec, platform_cfg, entry, secret_vars).values
            assessment = {
                ASSESSMENT_ID_FIELD: values.get(ASSESSMENT_ID_FIELD),
                ASSESSMENT_NAME_FIELD: values.get(ASSESSMENT_NAME_FIELD),
                CLOSE_CYCLE_FIELD: values.get(CLOSE_CYCLE_FIELD),
            }

        try:
            results = run_entry(
                fetcher,
                entry,
                out_dir,
                spec,
                platform_cfg,
                on_line=on_line,
                on_note=on_note,
                inputs_index=inputs_index,
                secret_vars=secret_vars,
                entry_key=key,
                running=running,
            )
        except (RuntimeError, ValueError) as e:
            return None, e, assessment
        return results, None, assessment

    def finish(entry, key: str, results, error, assessment,
               send: Callable[[Callable[[], None]], None]) -> None:
        """Record one entry's outcome, once its files are in the run dir: envelopes, sidecars, result events.

        Only the events go through `send`, so the files are written without
        holding up other categories' log lines.
        """
        nonlocal overall_ok
        fetcher = fetchers[entry.use]
        if error is not None:
            event = {"event": "fetcher_error", "fetcher": entry.use, "entry": key, "error": str(error)}
            send(lambda: emit(event))
            setup_errors.append({"entry_key": key, "fetcher": entry.use, "error": str(error)})
            overall_ok = False
            collected.setdefault(entry.use, []).append(_setup_failure_record(str(error)))
            if fetcher.is_issue_report:
                # No invocation ran, so nothing else records it — and a cycle
                # must not close on a run this entry was part of.
                record_failed_entry(fetcher, run_id, run_dir, str(error), assessment)
            return

        collected.setdefault(entry.use, []).extend(_input_record(r) for r in results)
        if fetcher.is_comparator:
            for r in results:
                r.inputs = _metadata_inputs(fetcher, run_id, collected)
        # Exactly one of these applies: an issue report is never enveloped
        # (wrap_outputs returns early on kind), and only an issue report gets
        # a sidecar record.
        _wrap_results(results, fetcher, run_id, run_dir, code)
        for r in results:
            if fetcher.is_issue_report:
                record_issue_reports(r, fetcher, run_id, run_dir, assessment, code)
            if r.exit_code != 0:
                overall_ok = False
            result_event = {
                "event": "fetcher_result",
                "fetcher": entry.use,
                "entry": key,
                "exit_code": r.exit_code,
                "duration_sec": r.duration_sec,
                "target": r.target,
                "outputs": r.outputs,
            }
            if r.exit_code != 0:
                # Why it failed, for a front-end to show next to the status: what
                # the fetcher reported via $FETCHER_STATUS_FILE, else the last
                # line it wrote to stderr (the same precedence the sidecar uses).
                reason = r.error or _last_line(r.stderr)
                if reason:
                    result_event["error"] = reason
                if r.error_code:
                    result_event["error_code"] = r.error_code
            send(partial(emit, result_event))
        all_results.extend(results)

    def now(fn: Callable[[], None]) -> None:
        fn()

    def run_in_order(batch) -> None:
        for entry in batch:
            key = keys[id(entry)]
            reason = skip_reason(entry)
            if reason:
                skip(entry, key, reason)
                continue
            results, error, assessment = execute(entry, key, run_dir, now)
            finish(entry, key, results, error, assessment, now)

    def run_by_category(batch) -> None:
        """Run each category's entries one after another, and up to
        run.concurrent_categories categories at once. Categories start in the
        order they first appear in the manifest, each as a worker frees up.

        Each entry writes to its own staging dir. Its events are held until
        every entry before it in the manifest is done, then its files are moved
        into the run dir, so the run dir, events, notes and _run_metadata.json
        come out as a run in manifest order leaves them. The entry at the head
        of that order streams its events live.
        """
        gate = _OrderedSends()
        group = _Running()
        stop = threading.Event()
        futures: Dict[int, Future] = {i: Future() for i in range(len(batch))}
        stages: Dict[int, Path] = {}
        lanes: Dict[str, List[int]] = {}
        for i, entry in enumerate(batch):
            if not skip_reason(entry):
                lanes.setdefault(fetchers[entry.use].category or "", []).append(i)

        def lane(indexes: List[int]) -> None:
            for i in indexes:
                future = futures[i]
                if stop.is_set():
                    future.cancel()
                    continue
                entry = batch[i]
                try:
                    stages[i] = entry_staging_dir(run_dir, i)
                    future.set_result(execute(entry, keys[id(entry)], stages[i],
                                              partial(gate.send, i), group))
                except BaseException as e:  # noqa: BLE001 — re-raised on the run's thread, in order
                    future.set_exception(e)

        try:
            # A worker never waits on the run's thread (held events are buffered,
            # not blocked on), so capping the workers cannot deadlock the in-order
            # merge. The pool starts lanes in the order they are submitted.
            with ThreadPoolExecutor(max_workers=max(1, min(parsed.concurrent_categories, len(lanes))),
                                    thread_name_prefix="paramify-run") as pool:
                for indexes in lanes.values():
                    pool.submit(lane, indexes)
                try:
                    for i, entry in enumerate(batch):
                        key = keys[id(entry)]
                        gate.advance(i)
                        reason = skip_reason(entry)
                        if reason:
                            skip(entry, key, reason)
                            continue
                        results, error, assessment = futures[i].result()
                        if results is not None:
                            merge_staged_entry(results, stages[i], run_dir)
                        finish(entry, key, results, error, assessment, partial(gate.send, i))
                except BaseException:
                    # Ctrl-C, a SIGTERM turned into SystemExit, or a runner bug: start
                    # no more entries and stop every fetcher still running in any
                    # category. Leaving the pool then waits for the lanes, whose
                    # fetchers are now killed.
                    stop.set()
                    pool.shutdown(wait=False, cancel_futures=True)
                    group.stop()
                    raise
        finally:
            for stage in stages.values():
                shutil.rmtree(stage, ignore_errors=True)

    if parsed.concurrent_categories > 1:
        def is_comparator(e) -> bool:
            return e.use in fetchers and fetchers[e.use].is_comparator
        # Comparators read what the fetchers wrote, so they still run last, in order.
        run_by_category([e for e in entries if not is_comparator(e)])
        run_in_order([e for e in entries if is_comparator(e)])
    else:
        run_in_order(entries)

    completed_at = utc_now()
    metadata: Dict[str, Any] = {
        "run_id": run_id,
        "manifest": _manifest_id(manifest_path, root) if manifest_path else None,
        "started_at": started_at,
        "completed_at": completed_at,
        "invocations": [_invocation_record(r) for r in all_results],
        # With the reason when it is unknown; this file is never uploaded.
        "code": code.record(),
        # The upload reads `every` as the frequency of each set no entry or upload.yaml sets.
        "schedule": dict(parsed.schedule),
        "paramify": {
            keys[id(e)]: {"use": e.use, **manifest_loader.resolved_paramify(
                parsed, e, pipeline=e.use in fetchers and fetchers[e.use].is_pipeline)}
            for e in entries
        },
    }
    if only_requested is not None:
        metadata["only"] = only_requested
    metadata_path = run_dir / "_run_metadata.json"
    metadata_path.write_text(json.dumps(metadata, indent=2, default=str))

    summary = {
        "run_id": run_id,
        "run_dir": str(run_dir),
        "metadata_path": str(metadata_path),
        "ok": overall_ok,
        "started_at": started_at,
        "completed_at": completed_at,
        "invocations": metadata["invocations"],
        "skipped": skipped,
        "setup_errors": setup_errors,
        "notes": notes,
        # Issue reports go to a different endpoint, so a run that collected any is
        # not finished after `paramify upload`. Counted here so every front-end can
        # say so without re-reading the run dir.
        "issue_reports": sum(
            1 for r in all_results for name in r.outputs
            if name.startswith(f"{ISSUE_REPORTS_DIR}/")
        ),
    }
    emit({"event": "run_complete", **summary})
    return summary


# --------------------------------------------------------------------------- #
# Upload — Paramify evidence uploader facade (powers CLI + TUI)
# --------------------------------------------------------------------------- #

UPLOAD_CONFIG_NAME = "upload.yaml"


def default_upload_config(root: Path) -> Optional[Path]:
    """The uploader config used when a caller names none: ``<root>/upload.yaml``.

    The TUI has no way to pass a path, and until it had a default it could reach
    no config at all — no base_url, no overrides, and no channel. Resolving the
    same file for every stage is also what keeps the evidence upload, the issue
    intake, and the scripts sync reading one set of overrides, rather than the
    CLI and the TUI disagreeing about which evidence set a fetcher belongs to.
    """
    path = Path(root) / UPLOAD_CONFIG_NAME
    return path if path.is_file() else None


def _upload_config(root: Path, config_path: Optional[Path]) -> Optional[Path]:
    return Path(config_path) if config_path else default_upload_config(root)


def _load_paramify_validator_syncer(root: Path):
    """Load the source-tree validator syncer without requiring uploaders/ to be packaged."""
    path = Path(root) / "uploaders" / "paramify_validators" / "syncer.py"
    if not path.exists():
        raise RuntimeError(f"Paramify validator syncer not found at {path}")
    spec = importlib.util.spec_from_file_location("paramify_validators_syncer", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load Paramify validator syncer from {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def reference_ids_from_run(run_dir) -> set:
    """The evidence-set reference_ids present in a run directory's envelopes.

    Lets `upload --with-validators` scope the sync to exactly the sets this run
    produced, rather than a manifest.
    """
    refs: set = set()
    run_path = Path(run_dir)
    if not run_path.is_dir():
        return refs
    for p in sorted(run_path.glob("*.json")):
        if not is_evidence_file(p):
            continue
        try:
            env = json.loads(p.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(env, dict):
            continue
        meta = env.get("metadata")
        if not isinstance(meta, dict):
            continue
        es = meta.get("evidence_set")
        if isinstance(es, dict) and es.get("reference_id"):
            refs.add(es["reference_id"])
    return refs


def check_validators(root, select=None, mode="api-today") -> dict:
    """Run the behaviour cases in validators/_cases/ and report what held.

    An authoring aid, not a merge gate: a validator's failure modes are silent,
    so the only way to know one works is to run it against evidence that should
    fail as well as evidence that should pass. Needs `node` — Paramify evaluates
    these with ECMAScript, so Python `re` would use the wrong engine.
    """
    from framework.validator_eval.cases import run_cases

    return run_cases(Path(root), select=select, mode=mode)


def sync_validators(
    root: Path,
    manifest_path: Optional[Path] = None,
    config_path: Optional[Path] = None,
    *,
    reference_ids=None,
    dry_run: bool = False,
    update: bool = False,
    pair_existing: bool = False,
    lock_path: Optional[str] = None,
    on_event: Optional[Callable[[dict], None]] = None,
    custom_tags: bool = True,
) -> dict:
    """Sync registry validators to Paramify and associate them to evidence sets.

    Scope precedence: explicit `reference_ids` > `manifest_path`'s fetchers'
    sets > whole registry. Create-or-skip; associates on create; `update`
    opt-in patches an existing validator that differs; `pair_existing` opt-in
    pairs an existing one with the in-scope sets it isn't paired with yet.
    Fires sync_start / sync_validator / sync_complete.
    Raises ValueError for setup errors. A rejected token mid-sweep stops it: the
    summary's `stopped` says why, and the lock still records what was created.
    """
    syncer = _load_paramify_validator_syncer(root)
    validators = syncer.collect_validators(root, manifest_path, reference_ids)
    # The same default config as the other stages (<root>/upload.yaml), so the
    # base URL and the default tags do not depend on which stage is running.
    config_path = _upload_config(root, config_path)
    config = upload_config.load(config_path)
    return syncer.sync_validators(
        validators,
        config=config,
        dry_run=dry_run,
        update=update,
        pair_existing=pair_existing,
        lock_path=lock_path,
        on_event=on_event,
        display_names=category_display_names(root),
        custom_tags=custom_tags,
    )


def upload_preflight(
    run_dir,
    root: Path,
    config_path: Optional[Path] = None,
    *,
    dry_run: bool = False,
) -> dict:
    """Inspect upload readiness without making Paramify API calls."""
    load_dotenv()
    config_path = _upload_config(root, config_path)
    resolved = paramify_settings(upload_config.load(config_path))

    run_path = Path(run_dir)
    errors: List[str] = []
    file_count = 0
    if not run_path.is_dir():
        errors.append(f"No run directory to upload: {run_path}")
    else:
        file_count = sum(1 for p in run_path.glob("*.json") if is_evidence_file(p))
        if file_count == 0:
            errors.append(f"No evidence files found in {run_path}")

    errors.extend(resolved.errors(need_token=not dry_run))

    return {
        "ok": not errors,
        "run_dir": str(run_path),
        "base_url": resolved.base_url,
        "base_url_source": resolved.base_url_source,
        "base_url_label": describe_base_url(resolved.base_url),
        "config_path": str(config_path) if config_path else None,
        "file_count": file_count,
        "token_present": bool(resolved.token),
        "token_source": resolved.token_source,
        "dry_run": dry_run,
        "errors": errors,
    }


def plan_upload(
    run_dir,
    root: Path,
    config_path: Optional[Path] = None,
    *,
    online: bool,
    stack: Optional[str] = None,
    only_file: Optional[str] = None,
    custom_tags: bool = True,
    with_validators: bool = False,
    manifest_path: Optional[Path] = None,
    owner: Optional[str] = None,
) -> Plan:
    """The upload plan for one run directory; nothing is written.

    Online it reads the workspace and needs a token; `online=False` needs
    neither, and shows routing values as unknown. Raises ValueError for setup
    errors. `framework.sync.render.render_plan` turns the plan into text.

    `stack` and `owner` win over what the run recorded, for every entry.

    The plan notes each Paramify setting (stack, owner, approval, no_request,
    delivery) that `manifest_path` now sets differently from the run. Without
    it, the run's own manifest is used; with neither, nothing is compared. The
    run's settings still apply.
    """
    return _sync_upload.plan_upload(
        run_dir, root, _upload_config(root, config_path), online=online, stack=stack,
        only_file=only_file, custom_tags=custom_tags, with_validators=with_validators,
        manifest_path=manifest_path, owner=owner,
    )


def upload_run(
    run_dir,
    root: Path,
    config_path: Optional[Path] = None,
    *,
    dry_run: bool = False,
    on_event: Optional[Callable[[dict], None]] = None,
    custom_tags: bool = True,
    stack: Optional[str] = None,
    only_file: Optional[str] = None,
    with_validators: bool = False,
    upload_cfg: Optional[dict] = None,
    token: Optional[str] = None,
    base_url: Optional[str] = None,
    deprecations: Sequence[str] = (),
    manifest_path: Optional[Path] = None,
    owner: Optional[str] = None,
) -> dict:
    """Upload one run directory to Paramify, one batch per manifest entry.

    Plans, then applies under a lock on the run. Fires upload_start /
    upload_file / upload_complete (plus the engine's action_* and
    delivery_file events) so front-ends can render progress. A dry run plans
    offline: no token and no API call. Raises ValueError for setup errors;
    otherwise returns the summary (`uploaded`, `skipped_duplicate`,
    `skipped_failed`, `errors`, `ok`, `plan`, `entries`, ...), even when some
    entries failed. `with_validators` syncs validators for the run's sets
    before delivery. `upload_cfg` (a config dict used instead of the file),
    `token` and `base_url` (both ahead of the environment) are for callers that
    already hold them; `deprecations` are notes for `upload_log.json`.
    `manifest_path` is as for plan_upload: the plan notes the settings it now
    sets differently from the run. `stack` and `owner` are as for plan_upload.
    """
    return _sync_upload.run_upload(
        run_dir, root, _upload_config(root, config_path), dry_run=dry_run, on_event=on_event,
        custom_tags=custom_tags, stack=stack, only_file=only_file, with_validators=with_validators,
        upload_cfg=upload_cfg, token=token, base_url=base_url, deprecations=deprecations,
        manifest_path=manifest_path, owner=owner,
    )


def _workspace(root: Optional[Path], config_path: Optional[Path]) -> Resources:
    """Resources for the configured workspace. Raises ValueError with no token or a bad base URL."""
    root = Path(root) if root is not None else find_repo_root()
    _, resources = open_workspace(upload_config.load(_upload_config(root, config_path)))
    assert resources is not None  # a token is required, or open_workspace raised
    return resources


def list_stacks(root: Optional[Path] = None, config_path: Optional[Path] = None) -> List[dict]:
    """The workspace's stacks as `[{"id", "name"}]`, sorted by name. Needs a token.

    Raises ValueError when there is no token or the base URL is invalid; an
    API error is raised as it is.
    """
    stacks = _workspace(root, config_path).stacks()
    return sorted(({"id": s.id, "name": s.name} for s in stacks), key=lambda s: (s["name"], s["id"]))


def list_channel_owners(root: Optional[Path] = None, config_path: Optional[Path] = None) -> List[dict]:
    """The owners of the workspace's channels as `[{"owner", "sets"}]`, sorted by username.

    `sets` counts the evidence sets where the owner has a channel. These are the
    names `paramify.owner` can take. Needs a token; errors as for list_stacks.
    """
    found: Dict[str, Dict[str, Any]] = {}
    for ev in _workspace(root, config_path).evidence_sets():
        for name in {c.owner for c in ev.channels if c.owner}:
            found.setdefault(name.casefold(), {"owner": name, "sets": 0})["sets"] += 1
    return sorted(found.values(), key=lambda r: r["owner"].casefold())


def _run_block(m: dict) -> dict:
    run = m.get("run")
    return run if isinstance(run, dict) else {}


def _keyed_entries(m: dict) -> List[Tuple[str, dict]]:
    """Each fetcher entry with its entry key (`x`, `x#1`), as the runner names them."""
    run = _run_block(m)
    entries = [e for e in run.get("fetchers") or [] if isinstance(e, dict) and isinstance(e.get("use"), str)]
    return list(zip(manifest_loader.entry_keys([ManifestEntry(use=e["use"]) for e in entries]), entries))


def resolve_stack(stacks: Sequence[Mapping[str, Any]], value: str) -> Dict[str, str]:
    """The workspace stack a user's `value` names: an exact id first, then an exact (case-sensitive) name.

    Raises ValueError when nothing matches, or when a name is shared by several
    stacks (the message lists their ids).
    """
    for s in stacks:
        if s["id"] == value:
            return {"id": s["id"], "name": s["name"]}
    named = [s for s in stacks if s["name"] == value]
    if len(named) == 1:
        return {"id": named[0]["id"], "name": named[0]["name"]}
    if named:
        ids = ", ".join(s["id"] for s in named)
        raise ValueError(f"{len(named)} stacks are named {value!r}; use one of these ids: {ids}")
    known = ", ".join(s["name"] for s in stacks) or "none"
    raise ValueError(f"no stack {value!r} in this workspace (stacks: {known})")


def stack_errors(manifest: dict, stacks: Sequence[Mapping[str, Any]]) -> List[str]:
    """One error for each `stack` in the manifest (the default and each entry's) that no workspace stack matches."""
    run = _run_block(manifest)
    places = [("run.paramify.stack", (run.get("paramify") or {}).get("stack"))]
    places += [(f"fetchers[{k}].paramify.stack", (e.get("paramify") or {}).get("stack"))
               for k, e in _keyed_entries(manifest)]
    errors = []
    for where, value in places:
        if not value:
            continue
        try:
            resolve_stack(stacks, str(value))
        except ValueError as exc:
            errors.append(f"{where}: {exc}")
    return errors


def manifest_owners(manifest: dict) -> List[Tuple[str, str]]:
    """Each `owner` the manifest sets, as (where, username): the default, then each entry's."""
    run = _run_block(manifest)
    places = [("run.paramify.owner", (run.get("paramify") or {}).get("owner"))]
    places += [(f"fetchers[{k}].paramify.owner", (e.get("paramify") or {}).get("owner"))
               for k, e in _keyed_entries(manifest)]
    return [(where, str(value)) for where, value in places if value]


def owner_notes(manifest: dict, owners: Sequence[Mapping[str, Any]]) -> List[str]:
    """One note for each `owner` in the manifest that owns no channel in the workspace.

    A note, not an error: the owner is read only where a stack has several
    channels, and there such an owner breaks no tie, so the upload refuses.
    """
    known = {str(o["owner"]).casefold() for o in owners}
    names = ", ".join(str(o["owner"]) for o in owners) or "none"
    return [f"{where}: no channel in this workspace is owned by {value!r} (owners: {names})"
            for where, value in manifest_owners(manifest) if value.casefold() not in known]


def _paramify_block(m: dict, use: Optional[str]) -> dict:
    """The `paramify` block to write: the manifest's, or with `use`, one fetcher entry's.

    `use` is an entry key (`aws_iam_mfa` is the first entry for that fetcher,
    `aws_iam_mfa#1` the second) or a fetcher name; one that matches none, or
    several, raises ValueError naming the entry keys.
    """
    if use is None:
        return _run(m).setdefault("paramify", {})
    pairs = _keyed_entries(m)
    hits = [(k, e) for k, e in pairs if k == use] or [(k, e) for k, e in pairs if e.get("use") == use]
    if len(hits) != 1:
        names = ", ".join(k for k, _ in hits) if hits else ", ".join(k for k, _ in pairs) or "none"
        what = (f"matches several entries; use {hits[0][0]} for the first, {hits[0][0]}#1 for the second"
                if hits else "matches no entry")
        raise ValueError(f"{use!r} {what} (entries: {names})")
    return hits[0][1].setdefault("paramify", {})


def set_stack(m: dict, stack: str, stack_name: Optional[str] = None, use: Optional[str] = None) -> dict:
    """Record the Paramify stack uploads go to: manifest-wide, or for one fetcher entry.

    Writes `run.paramify.stack` (and `stack_name` when given). With `use`, writes
    that entry's `paramify` block instead (see _paramify_block).
    """
    block = _paramify_block(m, use)
    block["stack"] = stack
    if stack_name:
        block["stack_name"] = stack_name
    else:
        block.pop("stack_name", None)
    return m


def set_owner(m: dict, owner: Optional[str], use: Optional[str] = None) -> dict:
    """Record the Paramify username whose channel uploads use when a stack has one per owner.

    Writes `run.paramify.owner`, or with `use` that entry's (see _paramify_block).
    A blank `owner` removes it, so an entry inherits the manifest's again.
    """
    block = _paramify_block(m, use)
    if owner and owner.strip():
        block["owner"] = owner.strip()
    else:
        block.pop("owner", None)
    return m


def set_schedule(m: dict, every: Optional[str], at: Optional[str] = None) -> dict:
    """Record how often the manifest runs: `run.schedule: {every, at}`.

    Each evidence set's frequency follows `every` unless the entry or upload.yaml
    sets one. No `every` removes the schedule; no `at` runs at any time of day.
    """
    run = _run(m)
    if not every:
        run.pop("schedule", None)
        return m
    schedule: Dict[str, Any] = {"every": every}
    if at:
        schedule["at"] = at
    run["schedule"] = schedule
    return m


def set_frequency(m: dict, frequency: Optional[str], use: Optional[str] = None) -> dict:
    """Record how often evidence sets expect a new artifact: manifest-wide
    (`run.schedule.every`, keeping any `at`), or with `use` for one fetcher entry
    (its `paramify.frequency`, see _paramify_block). A blank `frequency` removes
    it. Raises ValueError for a value that isn't one of SCHEDULE_FREQUENCIES:
    NOT_SET is Paramify's, but a schedule always has a cadence.
    """
    value = (frequency or "").strip().upper()
    if value and value not in SCHEDULE_FREQUENCIES:
        raise ValueError(f"{frequency!r} isn't a frequency; use one of {', '.join(SCHEDULE_FREQUENCIES)}")
    if use is None:
        return set_schedule(m, value or None, (_run(m).get("schedule") or {}).get("at") if value else None)
    block = _paramify_block(m, use)
    if value:
        block["frequency"] = value
    else:
        block.pop("frequency", None)
    return m


def default_upload_values(root: Path) -> dict:
    """The default upload.yaml under `root`, parsed; {} when there is none or it can't
    be read (a display value: the upload itself reports a bad config)."""
    try:
        path = default_upload_config(root)
        cfg = (yaml_io.load_path(path) or {}) if path else {}
    except Exception:  # noqa: BLE001
        cfg = {}
    return cfg if isinstance(cfg, dict) else {}


def entry_frequency(m: dict, entry: Mapping[str, Any], declared: Optional[str], root: Path,
                    upload_cfg: Optional[dict] = None) -> Tuple[str, str]:
    """(frequency, source) for one manifest entry's evidence set, as an upload of a
    run made now would resolve it (see desired.resolve_frequency). `upload_cfg` is
    the parsed upload.yaml (a caller showing many entries reads it once); without
    it, the default one under `root` is read. An upload with --config may differ."""
    from framework.sync.providers.desired import resolve_frequency

    cfg = upload_cfg if upload_cfg is not None else default_upload_values(root)
    use = str(entry.get("use") or "")
    return resolve_frequency(
        declared,
        entry=(entry.get("paramify") or {}).get("frequency"),
        fetcher_override=((cfg.get("overrides") or {}).get(use) or {}).get("frequency"),
        upload_default=(cfg.get("defaults") or {}).get("frequency"),
        schedule_every=(_run(m).get("schedule") or {}).get("every"),
    )


# --------------------------------------------------------------------------- #
# Issue reports — assessment-intake facade. Same three functions as the evidence
# uploader above, against the other endpoint; see uploaders/paramify_issues/.
# --------------------------------------------------------------------------- #

def _load_paramify_issues_uploader(root: Path):
    """Load the source-tree issues uploader without packaging uploaders/."""
    path = Path(root) / "uploaders" / "paramify_issues" / "uploader.py"
    if not path.exists():
        raise RuntimeError(f"Paramify issues uploader not found at {path}")
    spec = importlib.util.spec_from_file_location("paramify_issues_uploader", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load Paramify issues uploader from {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _with_manifest_close_cycles(run_dir: Path, root: Path, config: dict, index: Optional[dict]) -> dict:
    """Fill in close_cycle for fetchers whose run recorded none, from the
    manifest that produced the run as it stands now.

    The runner records each entry's close_cycle in the sidecar, so a run
    collected before the policy was set — or before the key existed — carries
    none, and setting it in the manifest afterwards changed nothing: the upload
    stayed refused until the scan was collected again. The run's metadata names
    its manifest, so its current value is the fallback. An explicit uploader
    override and a value the run did record both still win.
    """
    if not index:
        return config
    items = list(index.get("reports") or []) + list(index.get("invocations") or [])
    names = sorted({i.get("fetcher_name") for i in items if i.get("fetcher_name")})
    unset = [
        n for n in names
        if all(i.get(CLOSE_CYCLE_FIELD) is None for i in items if i.get("fetcher_name") == n)
    ]
    if not unset:
        return config
    try:
        meta = json.loads((Path(run_dir) / "_run_metadata.json").read_text())
        manifest_id = meta.get("manifest")
    except (OSError, json.JSONDecodeError):
        return config
    if not manifest_id:
        return config
    path = Path(manifest_id)
    path = path if path.is_absolute() else Path(root) / path
    if not path.is_file():
        return config
    try:
        view = effective_config(read_manifest(path), unset, root)
    except Exception:  # noqa: BLE001 — a fallback; the uploader reports what is still missing
        return config
    overrides = {k: dict(v or {}) for k, v in (config.get("overrides") or {}).items()}
    for name in unset:
        value = view_runtime_value(next((d for d in view.get(name, []) if d["name"] == CLOSE_CYCLE_FIELD), None))
        if value is not None:
            overrides.setdefault(name, {}).setdefault(CLOSE_CYCLE_FIELD, value)
    return {**config, "overrides": overrides}


def issues_upload_preflight(
    run_dir,
    root: Path,
    config_path: Optional[Path] = None,
    *,
    dry_run: bool = False,
) -> dict:
    """Inspect issue-report upload readiness without making Paramify API calls.

    Beyond the evidence preflight's checks this reports which reports have no
    assessment to go to, in `missing_assessment` and as `warnings`. It is worth
    surfacing before a batch starts, since it is fixed in the manifest rather than
    by retrying — but it does not gate `ok`, because the uploader isolates those
    files and sends the rest.
    """
    uploader = _load_paramify_issues_uploader(root)
    load_dotenv()
    config_path = _upload_config(root, config_path)
    config = upload_config.load(config_path)
    resolved = paramify_settings(config)

    run_path = Path(run_dir)
    errors: List[str] = []
    warnings: List[str] = []
    file_count = 0
    missing_assessment: List[str] = []
    # Per assessment: what the upload will send, computed without the network.
    # A report that fails to upload at run time can still downgrade a planned
    # PROCESS_CLOSE to PROCESS; this is the plan when every upload succeeds.
    plan: List[dict] = []
    if not run_path.is_dir():
        errors.append(f"No run directory to upload: {run_path}")
    else:
        try:
            index = read_issue_report_index(run_path)
        except ValueError as e:
            index = None
            errors.append(str(e))
        if index is None and not errors:
            errors.append(
                f"{run_path} collected no issue reports "
                f"(no {ISSUE_REPORTS_DIR}/_issue_reports.json)"
            )
        elif index is not None:
            reports = index.get("reports") or []
            file_count = len(reports)
            if file_count == 0:
                errors.append(f"No issue reports listed in {run_path}")
            missing_assessment = sorted({
                r.get("fetcher_name") or "?" for r in reports if not r.get("assessment_id")
            })
            config = _with_manifest_close_cycles(run_path, root, config, index)
            overrides = config.get("overrides") or {}
            for aid, group in uploader.plan_assessments(index, overrides).items():
                if not aid:
                    continue
                files_ok = all(r.get("status") == "success" for r in group["records"])
                operation, close_skipped = uploader.close_decision(group, files_ok)
                bad = sorted({
                    str(p) for p in group["policies"] if p not in CLOSE_CYCLE_VALUES
                })
                plan.append({
                    "assessment_id": aid,
                    "assessment_name": group["name"],
                    "files": len(group["records"]),
                    "operation": None if bad else operation,
                    "close_skipped": close_skipped,
                    "error": (
                        f"{CLOSE_CYCLE_FIELD} is {', '.join(bad)}; set after_run or never"
                        if bad else None
                    ),
                })
                if bad:
                    # A warning for the same reason as a missing assessment: the
                    # uploader holds back only this assessment's reports.
                    warnings.append(
                        f"assessment {group['name'] or aid}: no valid {CLOSE_CYCLE_FIELD} "
                        f"({', '.join(bad)}), so its reports will not be sent "
                        f"(fix: paramify assessments select --close-cycle after_run|never)"
                    )
            for name in missing_assessment:
                # A warning, not an error. upload_run already isolates this per
                # file and sends the rest, so gating the batch on it stranded
                # reports that were correctly wired — and blocked --dry-run from
                # showing what would have gone.
                warnings.append(
                    f"{name}: no assessment_id, so its report cannot be sent "
                    f"(fix: paramify assessments select {name})"
                )

    errors.extend(resolved.errors(need_token=not dry_run))

    return {
        "ok": not errors,
        "run_dir": str(run_path),
        "base_url": resolved.base_url,
        "base_url_source": resolved.base_url_source,
        "base_url_label": describe_base_url(resolved.base_url),
        "config_path": str(config_path) if config_path else None,
        "file_count": file_count,
        "missing_assessment": missing_assessment,
        "assessments": plan,
        "warnings": warnings,
        "token_present": bool(resolved.token),
        "token_source": resolved.token_source,
        "dry_run": dry_run,
        "errors": errors,
    }


def issues_upload_run(
    run_dir,
    root: Path,
    config_path: Optional[Path] = None,
    *,
    dry_run: bool = False,
    force: bool = False,
    wait: bool = True,
    wait_timeout: Optional[float] = None,
    on_event: Optional[Callable[[dict], None]] = None,
) -> dict:
    """Send one run directory's issue reports into their Paramify pipelines.

    Fires the same upload_start / upload_file / upload_complete events as
    upload_run, so a front-end renders both with one code path, plus the
    pipeline's own: process_plan (dry-run), job_queued, job_status,
    job_complete, process_skipped.
    """
    uploader = _load_paramify_issues_uploader(root)
    config_path = _upload_config(root, config_path)
    config = upload_config.load(config_path)
    try:
        index = read_issue_report_index(Path(run_dir))
    except ValueError:
        index = None  # upload_run reports the unreadable index itself
    config = _with_manifest_close_cycles(Path(run_dir), root, config, index)
    return uploader.upload_run(
        Path(run_dir),
        config=config,
        dry_run=dry_run,
        force=force,
        wait=wait,
        wait_timeout=wait_timeout,
        on_event=on_event,
    )


def _pipelines(root: Path, config_path: Optional[Path] = None) -> Pipelines:
    """The pipeline endpoints, for the commands that act on Paramify directly
    rather than on a run: jobs, retry, cancel, close."""
    config_path = _upload_config(root, config_path)
    config = upload_config.load(config_path)
    _, pipelines = open_workspace(config, wrap=Pipelines)
    assert pipelines is not None  # a token is required, or open_workspace raised
    return pipelines


def issues_jobs(
    root: Path,
    config_path: Optional[Path] = None,
    *,
    assessment_id: Optional[str] = None,
    status: Optional[str] = None,
    limit: int = 50,
) -> List[dict]:
    """Recent pipeline jobs, newest first, as job_summary dicts plus timestamps."""
    return [
        {
            **job_summary(job),
            "assessment_id": job.get("assessmentId"),
            "created_at": job.get("createdAt"),
            "completed_at": job.get("completedAt"),
        }
        for job in _pipelines(root, config_path).list_jobs(
            assessment_id=assessment_id, status=status, limit=limit)
    ]


def issues_job_action(
    root: Path, job_id: str, action: str, config_path: Optional[Path] = None
) -> dict:
    """Retry or cancel one pipeline job. Cancelling also cancels every unfinished
    job queued behind it on the same assessment — that is Paramify's rule."""
    if action not in ("retry", "cancel"):
        raise ValueError(f"unknown job action {action!r}")
    pipelines = _pipelines(root, config_path)
    job = pipelines.retry_job(job_id) if action == "retry" else pipelines.cancel_job(job_id)
    return job_summary(job)


def issues_close(
    root: Path,
    assessment_id: str,
    config_path: Optional[Path] = None,
    *,
    wait: bool = True,
    wait_timeout: Optional[float] = None,
    on_event: Optional[Callable[[dict], None]] = None,
) -> dict:
    """Close an assessment's current cycle on its own, and report what it closed.

    For assessments whose cycle is filled by several runs (`close_cycle: never`):
    closing auto-closes every open issue the cycle never saw, so it belongs after
    the last file has landed, which only a person knows.
    """
    pipelines = _pipelines(root, config_path)
    job = job_summary(pipelines.close(assessment_id))
    if on_event:
        on_event({"event": "job_queued", "assessment_id": assessment_id,
                  "job_id": job["job_id"], "operation": "CLOSE"})
    if not wait:
        return job
    final, timed_out = wait_for_job(pipelines, job["job_id"], timeout=wait_timeout or DEFAULT_WAIT_TIMEOUT)
    result = job_summary(final)
    if timed_out:
        result["timed_out"] = True
    return result


# --------------------------------------------------------------------------- #
# Scripts — Paramify scripts sync facade (powers CLI; provisioning, not per-run)
# --------------------------------------------------------------------------- #

def _load_paramify_scripts_uploader(root: Path):
    """Load the source-tree scripts uploader without packaging uploaders/."""
    path = Path(root) / "uploaders" / "paramify_scripts" / "uploader.py"
    if not path.exists():
        raise RuntimeError(f"Paramify scripts uploader not found at {path}")
    spec = importlib.util.spec_from_file_location("paramify_scripts_uploader", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load Paramify scripts uploader from {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def scripts_sync_preflight(
    root: Path,
    config_path: Optional[Path] = None,
    *,
    dry_run: bool = False,
    include: Optional[set] = None,
) -> dict:
    """Inspect scripts-sync readiness without making Paramify API calls.

    ``include`` restricts the fetcher count to those names (a manifest's
    fetchers); ``None`` counts every discovered fetcher.
    """
    load_dotenv()
    config_path = _upload_config(root, config_path)
    config = upload_config.load(config_path)
    resolved = paramify_settings(config)

    errors: List[str] = []
    fetcher_count = 0
    for f in discover_fetchers(root).values():
        if include is not None and f.name not in include:
            continue
        if f.script_set and f.entry_path.exists():
            fetcher_count += 1
    if fetcher_count == 0:
        scope = "in the manifest " if include is not None else ""
        errors.append(f"No fetchers {scope}with an evidence_set and a readable entry file to sync")

    # A token is required to write; dry-run still wants one to diff the tenant,
    # but tolerates its absence (it then reports every fetcher as a create).
    errors.extend(resolved.errors(need_token=not dry_run))

    return {
        "ok": not errors,
        "base_url": resolved.base_url,
        "base_url_source": resolved.base_url_source,
        "base_url_label": describe_base_url(resolved.base_url),
        "fetcher_count": fetcher_count,
        "token_present": bool(resolved.token),
        "token_source": resolved.token_source,
        "dry_run": dry_run,
        "errors": errors,
    }


def scripts_sync(
    root: Path,
    config_path: Optional[Path] = None,
    *,
    dry_run: bool = False,
    force: bool = False,
    reassociate: bool = False,
    include: Optional[set] = None,
    on_event: Optional[Callable[[dict], None]] = None,
    custom_tags: bool = True,
) -> dict:
    """Sync fetcher entry scripts to Paramify and associate them to evidence sets.

    Fires sync_start / sync_item / sync_complete so front-ends can render
    progress. Raises ValueError for setup errors, and ApiError when the workspace's
    scripts cannot be read at all; a rejected token mid-sweep stops it, with the
    summary's `stopped` saying why.

    ``include`` restricts the sweep to those fetcher names (a manifest's
    fetchers); ``None`` syncs every discovered fetcher.
    """
    uploader = _load_paramify_scripts_uploader(root)
    config_path = _upload_config(root, config_path)
    config = upload_config.load(config_path)
    return uploader.sync_scripts(
        root,
        config=config,
        dry_run=dry_run,
        force=force,
        reassociate=reassociate,
        include=include,
        on_event=on_event,
        custom_tags=custom_tags,
    )


# --------------------------------------------------------------------------- #
# Evidence — read produced run outputs (powers the TUI evidence browser)
# --------------------------------------------------------------------------- #

def _run_summary(run_dir: Path) -> dict:
    """Summarize one run-* directory from its _run_metadata.json + output files."""
    started = completed = manifest_src = None
    invocations: list = []
    meta_path = run_dir / "_run_metadata.json"
    complete = meta_path.exists()
    if meta_path.exists():
        try:
            meta = json.loads(meta_path.read_text())
            started = meta.get("started_at")
            completed = meta.get("completed_at")
            manifest_src = meta.get("manifest")
            invocations = meta.get("invocations") or []
        except (OSError, json.JSONDecodeError):
            pass

    files: list = []
    seen = set()
    report_prefix = f"{ISSUE_REPORTS_DIR}/"
    for inv in invocations:
        for name in inv.get("outputs") or []:
            seen.add(name)
            files.append({
                "name": name,
                "path": str(run_dir / name),
                "fetcher": inv.get("fetcher_name"),
                "target": inv.get("target"),
                "exit_code": inv.get("exit_code"),
                # An issue report is a raw vendor file, so a viewer must not try
                # to read it as an envelope — a .nessus or .csv is not JSON at all.
                "kind": "issue_report" if name.startswith(report_prefix) else "evidence",
            })
    # Any JSON outputs not recorded in the metadata (e.g. legacy/direct runs).
    for p in sorted(run_dir.glob("*.json")):
        # upload_log.json is the evidence uploader's own record, not evidence:
        # counted, a scan-only run someone once ran `paramify upload` on looked
        # like an evidence run and was picked as one.
        if not is_evidence_file(p) or p.name in seen:
            continue
        files.append({"name": p.name, "path": str(p), "fetcher": None, "target": None,
                      "exit_code": None, "kind": "evidence"})
    # Same fallback for reports, so a run dir with no metadata is not treated as
    # empty and skipped by list_runs while holding uploadable reports. Any
    # extension, since the format is the vendor's.
    reports_dir = run_dir / ISSUE_REPORTS_DIR
    if reports_dir.is_dir():
        for p in sorted(reports_dir.iterdir()):
            name = f"{ISSUE_REPORTS_DIR}/{p.name}"
            if not p.is_file() or p.name.startswith("_") or name in seen:
                continue
            files.append({"name": name, "path": str(p), "fetcher": None, "target": None,
                          "exit_code": None, "kind": "issue_report"})
    files.sort(key=lambda f: f["name"])

    name = run_dir.name
    return {
        "run_id": name[len("run-"):] if name.startswith("run-") else name,
        "dir": str(run_dir),
        "manifest": manifest_src,  # _manifest_id of the producing manifest; None = unattributed
        "started_at": started,
        "completed_at": completed,
        "complete": complete,  # False = no _run_metadata.json (run aborted before finishing)
        "ok": sum(1 for i in invocations if i.get("exit_code") == 0),
        "fail": sum(1 for i in invocations if i.get("exit_code") not in (0, None)),
        "files": files,
        # Counted separately because the two kinds go to different endpoints: a
        # front-end needs to know whether this run has anything to intake, and
        # `paramify upload` alone would leave those reports unsent.
        "issue_reports": sum(1 for f in files if f["kind"] == "issue_report"),
    }


def list_runs(output_dir) -> List[dict]:
    """List runs under output_dir, newest first. Each entry summarizes one run-*
    directory (run_id, timing, complete flag, ok/fail counts, and a per-output-file
    list joined with its invocation record). Returns [] if the dir is missing.

    A run-* dir with neither metadata nor output files (an aborted run that wrote
    nothing) is skipped so it doesn't masquerade as a clean empty run; a dir with
    files but no metadata is kept but flagged complete=False."""
    base = Path(output_dir).expanduser()
    if not base.is_absolute():
        base = Path.cwd() / base
    base = base.resolve()
    if not base.is_dir():
        return []
    runs = []
    for d in sorted(base.glob("run-*"), reverse=True):
        if not d.is_dir():
            continue
        summary = _run_summary(d)
        if not summary["complete"] and not summary["files"]:
            continue  # pure ghost: nothing was written
        runs.append(summary)
    return runs


RUN_KINDS = ("evidence", "issue_report")


def run_has(run: dict, kind: str) -> bool:
    """Whether a list_runs entry holds anything for this kind's upload."""
    if kind == "issue_report":
        return bool(run.get("issue_reports"))
    if kind == "evidence":
        # What the upload would send: the run's top-level evidence *.json, the
        # same glob as framework/sync/upload.py. Not the metadata outputs, which
        # can be in discovery/, deleted, or not JSON.
        return any(is_evidence_file(p) for p in Path(run["dir"]).glob("*.json"))
    raise ValueError(f"unknown run kind {kind!r}; expected one of {RUN_KINDS}")


def latest_run(
    output_dir,
    *,
    kind: Optional[str] = None,
    manifest_path=None,
    root: Optional[Path] = None,
) -> Optional[dict]:
    """The newest run under output_dir worth uploading, or None.

    `kind` skips runs with nothing of that kind: an evidence manifest and a
    pipeline manifest usually share an output_dir, and "the newest run" alone
    handed `paramify issues upload` an evidence-only run while the scan run sat
    beside it. `manifest_path` keeps only runs that manifest produced (its
    _manifest_id in the run metadata), for two manifests of the same kind.
    """
    runs = list_runs(output_dir)
    if manifest_path is not None:
        mid = _manifest_id(manifest_path, root or find_repo_root())
        runs = [r for r in runs if r.get("manifest") == mid]
    if kind is not None:
        runs = [r for r in runs if run_has(r, kind)]
    return runs[0] if runs else None


def _read_envelope(path: Path) -> Optional[dict]:
    """The JSON object in `path`, or None when it cannot be read as one."""
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def newest_pipeline_files(output_dir, fetcher: Fetcher) -> List[Tuple[Path, Optional[dict]]]:
    """The fetcher's files in the newest run under output_dir that has any, with each one's
    JSON (None: unreadable), sorted by name. [] when no run has one.

    Runs come from list_runs: newest first, ghost runs skipped. A run's invocations
    name the fetcher's outputs (`<stem>_<target>.json` for a per-target fetcher). A
    run without them is searched for `<output_path stem>*.json` files whose envelope
    names the fetcher; an unreadable one is kept, so the sheet can say so.
    """
    stem = Path(fetcher.output_path).stem
    for run in list_runs(output_dir):
        files = run.get("files") or []
        recorded = sorted(Path(f["path"]) for f in files if f.get("fetcher") == fetcher.name)
        found = [(p, _read_envelope(p)) for p in recorded if p.is_file()]
        if not recorded:
            for f in sorted(files, key=lambda f: f["name"]):
                p = Path(f["path"])
                if f.get("fetcher") is not None or p.suffix != ".json" or not p.name.startswith(stem):
                    continue
                env = _read_envelope(p)
                if env is None or (env.get("metadata") or {}).get("fetcher_name") == fetcher.name:
                    found.append((p, env))
        if found:
            return found
    return []


def _merged_asset_types(envelopes: List[dict]) -> Dict[str, int]:
    """Each envelope's metadata.inventory.by_asset_type, summed: largest count first, then by name."""
    total: Dict[str, int] = {}
    for env in envelopes:
        counts = ((env.get("metadata") or {}).get("inventory") or {}).get("by_asset_type")
        if isinstance(counts, dict):
            for k, v in counts.items():
                if isinstance(v, int):
                    total[k] = total.get(k, 0) + v
    return dict(sorted(total.items(), key=lambda kv: (-kv[1], kv[0])))


def preset_sheet(root: Path, name: str, output_dir: Optional[Path] = None) -> Dict[str, Any]:
    """The settings to enter when building the Paramify preset for a pipeline fetcher.

    Reads the fetcher's `pipeline:` block and its files in the newest run that
    has any under output_dir (default <root>/evidence). With several target files
    the sample is the first by name and `asset_types` sums them. `problem` names
    a file that could not be read. Raises KeyError for an unknown fetcher and
    ValueError for one with no `pipeline:` block.
    """
    fetchers = discover_fetchers(root)
    if name not in fetchers:
        raise KeyError(name)
    f = fetchers[name]
    pipe = f.pipeline
    if pipe is None:
        raise ValueError(f"{name} is not a pipeline fetcher")
    inventory = pipe.type == "inventory"
    out = Path(output_dir) if output_dir is not None else Path(root) / "evidence"
    found = newest_pipeline_files(out, f)
    sample = str(found[0][0]) if found else None
    unreadable = [p for p, env in found if env is None]
    problem = f"could not read {unreadable[0]}" if unreadable else None
    asset_types = None
    if inventory and found and not unreadable:
        asset_types = _merged_asset_types([env for _p, env in found if env is not None])
    return {
        "fetcher": name,
        "type": pipe.type,
        "evidence_set": f.evidence_set.reference_id if f.evidence_set else None,
        "sample": sample,
        "problem": problem,
        "data_path": "payload.data" if inventory else None,
        "unique_id": "unique_asset_identifier" if inventory else None,
        "id_scheme": pipe.id_scheme,
        "asset_id_field": pipe.asset_id_field,
        "asset_types": asset_types,
        "linked": sorted(
            n for n, o in fetchers.items()
            if n != name and o.pipeline is not None and o.pipeline.id_scheme == pipe.id_scheme
        ),
    }


def render_preset_sheet(sheet: Dict[str, Any]) -> str:
    """The text of the preset sheet (spec section 5); the CLI and the TUI both show it."""
    ref = sheet["evidence_set"] or sheet["fetcher"]
    inventory = sheet["data_path"] is not None
    rows = [("Sample file", sheet["sample"] or "none yet: run the fetcher first")]
    if inventory:
        rows.append(("Data path", sheet["data_path"]))
        rows.append(("Unique ID", f"{sheet['unique_id']}   (scheme: {sheet['id_scheme']})"))
        if sheet.get("problem"):
            rows.append(("Parent component", f"derive from asset_type. {sheet['problem']}"))
        elif sheet["asset_types"] is None:
            rows.append(("Parent component", "derive from asset_type. The asset_type values need a run (run the fetcher first)"))
        elif not sheet["asset_types"]:
            rows.append(("Parent component", "derive from asset_type. The last run had no assets"))
        else:
            counts = " · ".join(f"{k} {v}" for k, v in sheet["asset_types"].items())
            rows.append(("Parent component", f"derive from asset_type. Values in the last run:\n{' ' * 22}{counts}"))
    else:
        rows.append(("Asset ID field", f"{sheet['asset_id_field']}   (scheme: {sheet['id_scheme']})"))
    rows.append(("Evidence set", "approval must be automatic"))
    linked = ", ".join(sheet["linked"]) if sheet["linked"] else f"none in the catalog use {sheet['id_scheme']}"
    rows.append(("Linked fetchers", linked))
    head = f"{sheet['type'].capitalize()} pipeline for {ref}  (attach it to this set, not a new one)"
    return "\n".join([head] + [f"  {k:<17} {v}" for k, v in rows])


def read_evidence(path) -> dict:
    """Read one evidence JSON file, normalized. Splits the standard envelope
    (schema_version/metadata/payload); a raw (un-enveloped) file comes back with
    metadata={} and the whole object as payload. Raises ValueError if unreadable."""
    p = Path(path)
    try:
        raw = json.loads(p.read_text())
    except (OSError, json.JSONDecodeError) as e:
        raise ValueError(f"cannot read evidence file {p}: {e}")
    if is_enveloped(raw):
        return {
            "enveloped": True,
            "schema_version": raw.get("schema_version"),
            "metadata": raw.get("metadata") or {},
            "payload": raw.get("payload"),
        }
    return {"enveloped": False, "schema_version": None, "metadata": {}, "payload": raw}


def read_issue_report(path) -> dict:
    """Return the sidecar record for one issue-report file.

    Issue reports are the vendor's own bytes and are not JSON, so `read_evidence`
    cannot open them. The sidecar carries the facts a viewer needs (fetcher,
    assessment, sha256, size). Raises ValueError if the sidecar is missing or
    the file is not listed.
    """
    p = Path(path)
    if not p.is_file():
        raise ValueError(f"no such issue-report file: {p}")
    # The report lives in <run>/issue-reports/<file>; the sidecar is beside it.
    run_dir = p.parent.parent if p.parent.name == ISSUE_REPORTS_DIR else p.parent
    index = read_issue_report_index(run_dir)
    if index is None:
        raise ValueError(f"no issue-report index next to {p.name}")
    rec = next((r for r in index.get("reports") or [] if r.get("file") == p.name), None)
    if rec is None:
        raise ValueError(f"{p.name} is not listed in the issue-report index")
    return rec


# --------------------------------------------------------------------------- #
# Evidence samples — one representative record per fetcher (framework/samples.py)
# --------------------------------------------------------------------------- #

def sample_status(root: Path, fetchers: Optional[dict] = None) -> List[dict]:
    """One row per evidence fetcher: whether it has a committed sample, and if
    so where it came from, whether a person has reviewed it, and whether it was
    captured from the fetcher's current version. Issue-report fetchers are left
    out — their output is the vendor's own file, not an evidence payload."""
    fetchers = fetchers if fetchers is not None else discover_fetchers(root)
    rows = []
    for name in sorted(fetchers):
        f = fetchers[name]
        if f.is_issue_report:
            continue
        doc = _samples.read_sample(f.path)
        row = {"fetcher": name, "category": f.category, "version": f.version,
               "has_sample": doc is not None}
        if doc is not None:
            row.update({
                "source": doc.get("source"),
                "reviewed": bool(doc.get("reviewed")),
                "captured_on": doc.get("captured_on"),
                "sample_version": doc.get("fetcher_version"),
                "current": doc.get("fetcher_version") == f.version,
                "records": {c["path"]: c["records"] for c in doc.get("collections") or []},
            })
        rows.append(row)
    return rows


def read_sample(root: Path, name: str, fetchers: Optional[dict] = None) -> dict:
    """The committed sample for one fetcher. Raises ValueError if the fetcher is
    unknown or has no sample yet."""
    fetchers = fetchers if fetchers is not None else discover_fetchers(root)
    f = fetchers.get(name)
    if f is None:
        raise ValueError(f"unknown fetcher: {name}")
    doc = _samples.read_sample(f.path)
    if doc is None:
        raise ValueError(f"{name} has no sample yet ({_samples.SAMPLE_FILENAME} beside its fetcher.yaml)")
    return doc


def backfill_samples(
    root: Path,
    evidence_dir,
    only: Optional[List[str]] = None,
    scrub: Optional[List[str]] = None,
    force: bool = False,
    dry_run: bool = False,
    fetchers: Optional[dict] = None,
) -> dict:
    """Build a sample for every fetcher that has evidence with records under
    `evidence_dir` (searched recursively), from the best file it has: one with
    records, from the current fetcher version, that succeeded, and showed the
    most. Existing samples are kept unless `force`.

    Sanitizing uses the identifiers of EVERY scanned file, not only the chosen
    one, so an account id from one run is caught in another's sample. A sample
    that still contains a known identifier after sanitizing is not written; it
    is reported under "blocked" with what leaked.

    Returns {"written": [...], "skipped": [...], "blocked": [...],
    "no_records": [...], "unknown": [...]}, each a list of row dicts.
    """
    fetchers = fetchers if fetchers is not None else discover_fetchers(root)
    candidates = _samples.scan_evidence(Path(evidence_dir))
    extra = _samples.collect_all_needles(candidates)
    out: Dict[str, List[dict]] = {
        "written": [], "skipped": [], "blocked": [], "no_records": [], "unknown": [],
    }
    for name in sorted(candidates):
        if only and name not in only:
            continue
        f = fetchers.get(name)
        if f is None or f.is_issue_report:
            out["unknown"].append({"fetcher": name})
            continue
        best = _samples.best_candidate(candidates[name], f.version)
        if not _samples.has_records(best.profiled):
            out["no_records"].append({"fetcher": name, "files": len(candidates[name])})
            continue
        if _samples.read_sample(f.path) is not None and not force:
            out["skipped"].append({"fetcher": name, "reason": "sample exists (use --force)"})
            continue
        doc, leaks = _samples.build_sample(best, scrub=scrub or (), extra=extra)
        row = {
            "fetcher": name,
            "source_file": str(best.path),
            "sample_version": doc["fetcher_version"],
            "current": doc["fetcher_version"] == f.version,
            "records": {c["path"]: c["records"] for c in doc["collections"]},
        }
        if leaks:
            out["blocked"].append({**row, "leaks": leaks})
            continue
        if not dry_run:
            row["path"] = str(_samples.write_sample(f.path, doc))
        out["written"].append(row)
    return out


def preview_issue_report(path) -> str:
    """Human-readable sidecar record for one issue-report file."""
    p = Path(path)
    rec = read_issue_report(p)
    lines = [
        f"{p.name}   (issue report — raw, never enveloped)",
        f"fetcher: {rec.get('fetcher_name', '?')}  v{rec.get('fetcher_version', '?')}  [{rec.get('category', '?')}]",
        f"status: {rec.get('status', '?')}   exit {rec.get('exit_code', '?')}   collected {rec.get('collected_at', '?')}",
        f"format: {rec.get('format', '?')}   {rec.get('bytes', '?')} bytes",
    ]
    tgt = rec.get("target")
    if isinstance(tgt, dict) and tgt:
        lines.append("target: " + "  ".join(f"{k}={v}" for k, v in tgt.items()))
    if rec.get("assessment_name") or rec.get("assessment_id"):
        lines.append(
            f"assessment: {rec.get('assessment_name') or ''} ({rec.get('assessment_id') or ''})  "
            f"[{rec.get('assessment_type') or ''}]"
        )
    if rec.get("sha256"):
        lines.append(f"sha256: {rec['sha256']}")
    if rec.get("error"):
        lines.append(f"error: {rec['error']}")
    lines += [
        "",
        "This file is the vendor's own bytes. Open it in the source tool (or a CSV/XML",
        "reader) rather than here — re-serializing it would be the thing this kind of",
        "fetcher exists to avoid.",
    ]
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Manifests — discover selectable run manifests (powers the welcome screen)
# --------------------------------------------------------------------------- #

def _manifest_summary(path: Path, root: Path, fetchers=None, platforms=None) -> Optional[dict]:
    """Summarize a manifest file, or return None if it isn't a run manifest
    (its top level must be a mapping with a `run` key)."""
    summary = {
        "name": path.name,
        "path": str(path),
        "fetcher_count": 0,
        "issues": None,          # None = couldn't validate; else int error count
        "runnable": False,
        "last_run": None,
        "last_result": None,
        "readable": True,
    }
    try:
        raw = yaml_io.load_path(path)
    except (OSError, yaml.YAMLError):
        summary["readable"] = False
        return summary
    if not isinstance(raw, dict) or "run" not in raw:
        return None  # a stray / non-manifest YAML file — don't offer it as a manifest
    run = raw.get("run") or {}
    summary["fetcher_count"] = len(run.get("fetchers") or [])
    try:
        errors = validate(raw, root, fetchers, platforms)
        summary["issues"] = len(errors)
        summary["runnable"] = not errors
    except Exception:
        pass
    try:
        # last_run: the newest run in the manifest's output_dir that THIS
        # manifest produced (run metadata records its _manifest_id). Runs
        # without attribution — predating that field, or another manifest
        # sharing the output_dir — don't count, so a manifest stays "never
        # run" until it is run again.
        mid = _manifest_id(path, root)
        runs = [r for r in list_runs(run.get("output_dir") or "./evidence")
                if r.get("manifest") == mid]
        if runs:
            last = runs[0]
            total = last["ok"] + last["fail"]
            summary["last_run"] = last["run_id"]
            summary["last_result"] = f"{last['ok']}/{total} ok" if total else None
    except Exception:
        pass
    return summary


def list_manifests(root) -> List[dict]:
    """Discover selectable run manifests: <root>/manifests/*.yaml, plus a legacy
    <root>/manifest.yaml if present (listed first). Each is summarized with its
    fetcher count, validity (issues), and last-run info for the welcome picker.
    Non-manifest YAML files (no top-level `run`) are skipped."""
    root = Path(root)
    paths: List[Path] = []
    mdir = root / "manifests"
    if mdir.is_dir():
        paths += sorted(mdir.glob("*.yaml"))
    legacy = root / "manifest.yaml"
    if legacy.exists() and legacy.resolve() not in {p.resolve() for p in paths}:
        paths.insert(0, legacy)
    if not paths:
        return []
    # Discover the fetcher tree once and reuse it across every manifest's
    # validate() — otherwise the welcome screen re-scans all fetchers per file.
    fetchers: Optional[dict] = None
    platforms: Optional[dict] = None
    try:
        fetchers = discover_fetchers(root)
        platforms = discover_platforms(root)
    except Exception:
        pass
    refresh_env(root)  # each summary validates: a ${env:} reference reads .env, as the run does
    summaries = [_manifest_summary(p, root, fetchers, platforms) for p in paths]
    return [s for s in summaries if s is not None]


def new_manifest_target(root, name: str) -> Path:
    """The path `new_manifest_path` would create for `name`, without writing it.

    Raises ValueError on a bad name and FileExistsError if the manifest is
    already there. A front-end asks this before it asks anything else, so a
    taken name is refused while it is still the only thing typed.
    """
    safe = name.strip()
    if not safe or "/" in safe or safe.startswith("."):
        raise ValueError(f"invalid manifest name: {name!r}")
    if not safe.endswith(".yaml"):
        safe += ".yaml"
    path = Path(root) / "manifests" / safe
    if path.exists():
        raise FileExistsError(str(path))
    return path


def new_manifest_path(
    root,
    name: str,
    output_dir: str = "./evidence",
    *,
    stack: Optional[str] = None,
    stack_name: Optional[str] = None,
) -> Path:
    """Create a fresh manifest file at <root>/manifests/<name>.yaml and return
    its path. Raises FileExistsError if it already exists, ValueError on a bad
    name.

    With `stack`, the manifest starts with `run.paramify.stack` (and
    `stack_name`) set, as `set_stack` writes them, in the same single write.
    """
    path = new_manifest_target(root, name)
    m = init_manifest(output_dir)
    if stack:
        set_stack(m, stack, stack_name)
    path.parent.mkdir(parents=True, exist_ok=True)
    # "x" so a manifest made between the check and here is never overwritten.
    with path.open("x") as fh:
        fh.write(yaml.safe_dump(m, sort_keys=False))
    return path


# --------------------------------------------------------------------------- #
# Paramify workspace — program (project) discovery
#
# The Paramify API identifies programs by UUID, but the product UI shows people
# names. These helpers let a front-end offer the readable pick list and hand the
# UUID to the manifest, so nobody has to copy a UUID by hand.
# --------------------------------------------------------------------------- #

_PROGRAMS_PATH = "/projects"  # the UI's "programs" are the API's projects
_ASSESSMENTS_PATH = "/assessment"


def _workspace_get(
    path: str, params: Optional[Dict[str, Any]] = None, *, base_url: Optional[str] = None,
) -> Any:
    """GET a read-only workspace endpoint and return the decoded body.

    `base_url` is the instance to read; None resolves it from the environment.
    A caller that has already resolved it with the uploader config (as
    `paramify_status` does) passes it, so every call it makes goes to one host.
    Reads prefer the read-scope token (PARAMIFY_API_TOKEN). A person is usually
    waiting, so a failing read is reported at once, not retried.

    Raises RuntimeError with a message a CLI can print verbatim.
    """
    # A token in `.env` is a first-class source, as it is for the uploads.
    # override=False so a real shell export wins.
    load_dotenv()
    resolved = paramify_settings(base_url=base_url, read=True)
    problems = resolved.errors(need_token=True)
    if problems:
        raise RuntimeError(problems[0])
    url = f"{resolved.base_url.rstrip('/')}{path}"
    client = client_for(resolved, retry_budget_s=0)
    try:
        body = client.get(path, params or None)
    except ApiError as e:
        if e.status in (401, 403):
            raise RuntimeError(
                f"Paramify rejected the token (HTTP {e.status}) for {url}; "
                "check that it has read scope on this workspace"
            ) from e
        if e.status is None:
            raise RuntimeError(f"could not reach {url}: {e.message}") from e
        if e.status < 400:
            raise RuntimeError(f"GET {url} returned a non-JSON body: {e.body[:200]}") from e
        raise RuntimeError(f"GET {url} failed (HTTP {e.status}): {e.body[:300]}") from e
    if body is None:
        raise RuntimeError(f"GET {url} returned a non-JSON body: (empty)")
    return body


def program_display_name(program: dict) -> str:
    """Best human-readable label for a program, falling back to its UUID."""
    return (
        program.get("name")
        or program.get("system_name")
        or program.get("short_name")
        or program.get("id", "")
    )


def list_programs() -> List[dict]:
    """Fetch the workspace's programs via GET /projects.

    Returns [{"id", "name", "system_name", "short_name"}] sorted by display name.
    Raises RuntimeError with an actionable message on missing credentials, a
    non-https endpoint, or a transport/HTTP failure — the CLI turns that into
    {"ok": false, "errors": [...]}.
    """
    payload = _workspace_get(_PROGRAMS_PATH)

    # List endpoints wrap in {"projects": [...]}; tolerate a bare list.
    raw = payload.get("projects", []) if isinstance(payload, dict) else payload
    programs = [
        {
            "id": p.get("id", ""),
            "name": p.get("name") or "",
            "system_name": p.get("systemName") or "",
            "short_name": p.get("systemShortName") or "",
        }
        for p in raw
        if isinstance(p, dict) and p.get("id")
    ]
    programs.sort(key=lambda p: program_display_name(p).lower())
    return programs


def resolve_program(programs: List[dict], selector: str) -> dict:
    """Resolve one program from a user-supplied id or name.

    Exact id, then exact case-insensitive display name, then a unique
    case-insensitive substring of the display name. Raises LookupError when
    nothing matches and ValueError when a substring is ambiguous — an ambiguous
    pick must never silently target the wrong program.
    """
    needle = selector.strip()
    for p in programs:
        if p["id"] == needle:
            return p
    lowered = needle.lower()
    exact = [p for p in programs if program_display_name(p).lower() == lowered]
    if len(exact) == 1:
        return exact[0]
    if len(exact) > 1:
        raise ValueError(
            f"{selector!r} matches {len(exact)} programs by name; use the program id instead"
        )
    partial = [p for p in programs if lowered in program_display_name(p).lower()]
    if len(partial) == 1:
        return partial[0]
    if len(partial) > 1:
        names = ", ".join(f"{program_display_name(p)} ({p['id']})" for p in partial[:5])
        raise ValueError(f"{selector!r} is ambiguous — matches: {names}")
    raise LookupError(f"no program matches {selector!r}")


# Fetchers whose target IS a Paramify program. Scoped by category, not by field
# name alone: gitlab's fetchers also declare a `project_id` target field, and
# selecting on that name would write Paramify program UUIDs into gitlab targets
# in any manifest holding both. The category is the honest discriminator while
# this command group is Paramify-specific; a target_schema field declaring what
# it identifies would let it generalize (follow-up).
PROGRAM_CATEGORY = "paramify"
PROGRAM_ID_FIELD = "project_id"
PROGRAM_NAME_FIELD = "program_name"


def program_target_fetchers(m: dict, root: Path, fetchers: Optional[dict] = None) -> List[str]:
    """Manifest entries whose target is a Paramify program — the default set, so
    `programs target` with no fetcher argument does the obvious thing.

    `fetchers` is the {name: Fetcher} mapping from discover_fetchers(), passed in
    when the caller already has one."""
    discovered = fetchers if fetchers is not None else discover_fetchers(root)
    return [
        entry["use"] for entry in _entries(m)
        if (f := discovered.get(entry.get("use"))) is not None
        and f.category == PROGRAM_CATEGORY
        and f.supports_targets
        and PROGRAM_ID_FIELD in f.target_schema
    ]


def _targeted_program_ids(m: dict, use: str) -> List[str]:
    """project_id values already targeted on a fetcher entry — so re-running
    `programs target` tops up the manifest instead of duplicating targets."""
    entry = _find_entry(m, use) or {}
    return [t[PROGRAM_ID_FIELD] for t in (entry.get("targets") or []) if t.get(PROGRAM_ID_FIELD)]


def add_program_targets(
    m: dict, uses: List[str], programs: List[dict], root: Optional[Path] = None,
    fetchers: Optional[dict] = None,
) -> dict:
    """Add one target per (fetcher x program), skipping programs already targeted.

    A target carries only what varies per program: project_id and its readable
    program_name. Everything uniform across the workspace — the Certification
    Package Overview URI, the API base URL — is category config, set once under
    platforms.<category>.config.

    Mutates `m` in place and returns a JSON-able report rather than the manifest:
    this is a composite of add_target() calls, and the caller needs to know what
    landed and what was already there.
    """
    discovered = fetchers if fetchers is not None else (discover_fetchers(root) if root else {})
    added: List[dict] = []
    skipped: List[dict] = []
    for use in uses:
        existing = set(_targeted_program_ids(m, use))
        for program in programs:
            label = program_display_name(program)
            if program["id"] in existing:
                skipped.append({"use": use, "program_id": program["id"], "program_name": label,
                                "reason": "already targeted"})
                continue
            values: Dict[str, Any] = {PROGRAM_ID_FIELD: program["id"]}
            f = discovered.get(use)
            declares_name = f is not None and PROGRAM_NAME_FIELD in f.target_schema
            if declares_name and label and label != program["id"]:
                values[PROGRAM_NAME_FIELD] = label
            add_target(m, use, values)
            existing.add(program["id"])
            added.append({"use": use, "program_id": program["id"], "program_name": label})
    return {"added": added, "skipped": skipped}


# --------------------------------------------------------------------------- #
# Assessments — read the workspace's vulnerability/configuration assessments and
# write the chosen one into a manifest, so nobody copies a UUID by hand. Exactly
# the shape of the programs block above, for the same reason: the API identifies
# an assessment by UUID while operators know it by name.
# --------------------------------------------------------------------------- #

ASSESSMENT_TYPES = ("VULNERABILITY", "CONFIGURATION")


def assessment_display_name(assessment: dict) -> str:
    """Best human-readable label for an assessment, falling back to its UUID."""
    return assessment.get("name") or assessment.get("reference_id") or assessment.get("id", "")


def list_assessments(assessment_type: Optional[str] = None) -> List[dict]:
    """Fetch the workspace's assessments via GET /assessment.

    `assessment_type` ("VULNERABILITY" / "CONFIGURATION") filters server-side.
    Passing the type an issue-report fetcher declares is how the picker makes
    pointing a CSPM report at a vulnerability assessment impossible, rather than
    catching it afterwards.

    Returns [{"id", "name", "type", "frequency", "reference_id", "mechanism_name",
    "cycle_count"}] sorted by display name. Raises RuntimeError with an
    actionable message on missing credentials or a transport/HTTP failure.
    """
    if assessment_type is not None and assessment_type not in ASSESSMENT_TYPES:
        raise ValueError(
            f"assessment_type must be one of {', '.join(ASSESSMENT_TYPES)}, got {assessment_type!r}"
        )
    # `type` is an array parameter in the spec, so it goes out as a one-element
    # list rather than a bare string.
    params = {"type": [assessment_type]} if assessment_type else None
    payload = _workspace_get(_ASSESSMENTS_PATH, params)

    raw = payload.get("assessments", []) if isinstance(payload, dict) else payload
    assessments = []
    for a in raw:
        if not isinstance(a, dict) or not a.get("id"):
            continue
        mechanism = a.get("mechanism") or {}
        assessments.append({
            "id": a["id"],
            "name": a.get("name") or "",
            "type": a.get("type") or "",
            "frequency": a.get("frequency") or "",
            "reference_id": a.get("referenceId") or "",
            # Two assessments often differ only by which scanner feeds them, so
            # the mechanism is part of telling them apart in a picker.
            "mechanism_name": (mechanism.get("name") or "") if isinstance(mechanism, dict) else "",
            "cycle_count": len(a.get("cycles") or []),
        })
    assessments.sort(key=lambda a: assessment_display_name(a).lower())
    return assessments


def resolve_assessment(assessments: List[dict], selector: str) -> dict:
    """Resolve one assessment from a user-supplied id or name.

    Exact id, then exact case-insensitive display name, then a unique
    case-insensitive substring. Raises LookupError when nothing matches and
    ValueError when a substring is ambiguous — intaking a scan into the wrong
    assessment creates issues against the wrong system, so an ambiguous pick
    must never resolve silently.
    """
    needle = selector.strip()
    for a in assessments:
        if a["id"] == needle:
            return a
    lowered = needle.lower()
    exact = [a for a in assessments if assessment_display_name(a).lower() == lowered]
    if len(exact) == 1:
        return exact[0]
    if len(exact) > 1:
        raise ValueError(
            f"{selector!r} matches {len(exact)} assessments by name; use the assessment id instead"
        )
    partial = [a for a in assessments if lowered in assessment_display_name(a).lower()]
    if len(partial) == 1:
        return partial[0]
    if len(partial) > 1:
        names = ", ".join(f"{assessment_display_name(a)} ({a['id']})" for a in partial[:5])
        raise ValueError(f"{selector!r} is ambiguous — matches: {names}")
    raise LookupError(f"no assessment matches {selector!r}")


def issue_report_fetchers(
    m: dict, root: Path, fetchers: Optional[dict] = None
) -> List[str]:
    """Manifest entries that produce an issue report — the default set, so
    `assessments select` with no fetcher argument does the obvious thing."""
    discovered = fetchers if fetchers is not None else discover_fetchers(root)
    return [
        entry["use"] for entry in _entries(m)
        if (f := discovered.get(entry.get("use"))) is not None and f.is_issue_report
    ]


def set_assessment(
    m: dict, use: str, assessment: dict, close_cycle: Optional[str] = None,
    entry_key: Optional[str] = None,
) -> dict:
    """Point one manifest entry at an assessment, and optionally set its close policy.

    Writes the UUID (authoritative) and the display name (so the manifest reads
    as something a human recognises, and a UUID that no longer resolves can be
    spotted). Goes through set_fetcher_config, so this produces exactly the
    manifest a hand-written `manifest set-config` would. `entry_key` (`x#1`) picks
    one of several entries that use `use`.
    """
    set_fetcher_config(m, use, ASSESSMENT_ID_FIELD, assessment["id"], entry_key=entry_key)
    label = assessment_display_name(assessment)
    if label and label != assessment["id"]:
        set_fetcher_config(m, use, ASSESSMENT_NAME_FIELD, label, entry_key=entry_key)
    if close_cycle is not None:
        set_close_cycle(m, use, close_cycle, entry_key)
    return m


def set_close_cycle(m: dict, use: str, close_cycle: str, entry_key: Optional[str] = None) -> dict:
    """Set whether an issue-report entry's cycle closes after each run."""
    if close_cycle not in CLOSE_CYCLE_VALUES:
        raise ValueError(
            f"{CLOSE_CYCLE_FIELD} must be {' or '.join(CLOSE_CYCLE_VALUES)}, "
            f"got {close_cycle!r}"
        )
    set_fetcher_config(m, use, CLOSE_CYCLE_FIELD, close_cycle, entry_key=entry_key)
    return m


# --------------------------------------------------------------------------- #
# Paramify workspace — solution capabilities
#
# A capability carries the narrative an assessor actually reads: the claim the
# evidence is supposed to substantiate. Authoring a validator against a fetcher
# description instead is guessing at that claim, so the narrative has to be
# readable from the same place the evidence is.
#
# The capability -> evidence set link is NOT readable here: it is write-only via
# POST /evidence/{id}/associate. These helpers list and resolve capabilities;
# pairing one with an evidence set stays a human decision, made per run.
# --------------------------------------------------------------------------- #

_CAPABILITIES_PATH = "/solution-capabilities"


def find_tools(root: Path, base_url: Optional[str] = None, categories: Optional[List[dict]] = None) -> dict:
    """Which of the workspace's tools have fetchers, from its components (GET /elements). Read-only.

    Returns {"workspace", "found": {category: [component names]}, "unmatched": [component names]}.
    Raises RuntimeError with a message for people when the workspace can't be read.
    """
    refresh_env(root)
    payload = _workspace_get("/elements", base_url=base_url)
    names = workspace_tools.component_names(payload)
    out = workspace_tools.match(names, categories if categories is not None else catalog(root)["categories"])
    return {"workspace": paramify_settings(base_url=base_url, read=True).base_url,
            "found": out.found, "unmatched": out.unmatched}


def discovery_of(category: Mapping[str, Any]) -> Optional[dict]:
    """The fetcher that can say which of a tool's fetchers apply, or None when the tool has none. `category` is a
    catalog block."""
    if not any(f.get("applies_to") for f in category["fetchers"]):
        return None
    return next((f for f in category["fetchers"] if f["kind"] == "discovery"), None)


def _discovery_targets(d: Mapping[str, Any], targets: Sequence[dict]) -> List[Tuple[Optional[dict], Optional[str]]]:
    """[(target, regions)] to run the discovery fetcher with: one per account, however many of its regions the tool
    reads, because discovery lists many regions in one run. `regions` is None for every region the account has."""
    many = "regions" in {c["name"] for c in d["config"]}
    accounts: List[Tuple[dict, List[Optional[str]]]] = []
    for t in tool_setup.project(targets, d):
        account = {k: v for k, v in t.items() if not (many and k == "region")}
        have = next((regions for a, regions in accounts if a == account), None)
        if have is None:
            accounts.append((account, have := []))
        have.append(t.get("region"))
    return [({**a, **({"region": rs[0]} if many and rs[0] else {})} or None,
             ",".join(dict.fromkeys(r for r in rs if r)) if many and all(rs) else None)
            for a, rs in accounts] or [(None, None)]


def check_tool(manifest: dict, category: str, root: Path, targets: Sequence[dict],
               categories: Optional[List[dict]] = None, on_event: Optional[Callable[[dict], None]] = None) -> dict:
    """Which of a tool's fetchers have something to read in the accounts `targets` name (none: the ambient login).

    Runs the tool's discovery fetcher into a folder that is deleted again, with the credentials the manifest gives
    the tool. Read-only, and leaves the manifest alone. Returns {"fetchers": {name: in_use.Verdict},
    "suggested": [names to tick], "account": who it read as}. Raises ValueError with the reason when an account
    could not be read at all.
    """
    block = next(c for c in categories if c["name"] == category) if categories is not None else \
        next((c for c in catalog(root)["categories"] if c["name"] == category), None)
    d = discovery_of(block) if block else None
    if block is None or d is None:
        raise ValueError(f"{category} has no way to tell which fetchers apply")
    m = deepcopy(manifest)
    add_fetchers(m, [d["name"]], root, [block])
    entry = next(e for e in _entries(m) if e["use"] == d["name"])
    entries = []
    for target, regions in _discovery_targets(d, targets):
        e = deepcopy(entry)
        e.pop("targets", None)
        if target:
            e["targets"] = [target]
        if regions:
            e.setdefault("config", {})["regions"] = regions
        entries.append(e)
    _run(m)["fetchers"] = entries
    with tempfile.TemporaryDirectory(prefix="paramify-check-") as folder:
        set_output_dir(m, folder)
        errors: List[str] = []

        def watch(ev: dict) -> None:
            if ev["event"] in ("fetcher_result", "fetcher_error", "fetcher_skip") and ev.get("exit_code", 1):
                errors.append(str(ev.get("error") or ev.get("reason") or "it failed without a reason"))
            if on_event is not None:
                on_event(ev)

        out = run(m, root, on_event=watch)
        documents = [json.loads(p.read_text()) for p in sorted(Path(out["run_dir"]).glob("discovery/*.json"))]
    # An account with no document was not read; one with a document says itself what it couldn't read.
    if len(documents) < len(entries):
        raise ValueError(errors[0] if errors else "nothing was found")
    found = in_use.verdicts(documents, block["fetchers"])
    return {"fetchers": found, "suggested": in_use.suggested(block["fetchers"], found, {k for t in targets for k in t}),
            "account": ", ".join(doc["identity"] for doc in documents if doc.get("identity"))}


_EVIDENCE_SETS_PATH = "/evidence"
_ARTIFACT_DOWNLOAD_TIMEOUT = 120
# A pulled artifact is real tenant evidence. 200 MB is well past any enveloped
# fetcher payload and stops a mis-selected disk image from filling the disk.
_ARTIFACT_MAX_BYTES = 200 * 1024 * 1024


def _resolve_workspace_item(
    items: List[dict], selector: str, display: Callable[[dict], str],
    noun: str, id_fields: Tuple[str, ...],
) -> dict:
    """Resolve one workspace object from an id, reference id, or name.

    Exact match on any `id_fields` value, then exact case-insensitive display
    name, then a unique case-insensitive substring of it. Raises LookupError
    when nothing matches and ValueError when a substring is ambiguous — the
    same contract as resolve_program / resolve_assessment, which predate this
    and keep their own copies.
    """
    needle = selector.strip()
    for item in items:
        if any((item.get(f) or "") == needle for f in id_fields):
            return item
    lowered = needle.lower()
    exact = [i for i in items if display(i).lower() == lowered]
    if len(exact) == 1:
        return exact[0]
    if len(exact) > 1:
        raise ValueError(
            f"{selector!r} matches {len(exact)} {noun}s by name; use the id instead"
        )
    partial = [i for i in items if lowered in display(i).lower()]
    if len(partial) == 1:
        return partial[0]
    if len(partial) > 1:
        names = ", ".join(f"{display(i)} ({i['id']})" for i in partial[:5])
        raise ValueError(f"{selector!r} is ambiguous — matches: {names}")
    raise LookupError(f"no {noun} matches {selector!r}")


def capability_display_name(capability: dict) -> str:
    """Best human-readable label for a capability, falling back to its UUID.

    `reference_id` is null on a workspace that has not renumbered its template
    capabilities, so `template_reference_id` (RS-12-01-01) is the identifier
    people actually see there.
    """
    return (
        capability.get("name")
        or capability.get("reference_id")
        or capability.get("template_reference_id")
        or capability.get("id", "")
    )


def list_capabilities(base_url: Optional[str] = None) -> List[dict]:
    """Fetch the workspace's solution capabilities via GET /solution-capabilities.

    Returns [{"id", "name", "reference_id", "template_reference_id", "family",
    "subfamily", "risk", "risk_family", "implementation_status",
    "main_component", "functions"}] sorted by display name, where `functions` is
    [{"type", "name", "narrative", "implementation_status", "pairs"}] — the
    narratives being the point of the call. `pairs` is
    [{"pair_id", "validator_id", "evidence_id"}]: the validator-evidence pairs
    the function holds.

    `base_url` is the instance to read; None resolves it from the environment.

    Raises RuntimeError with an actionable message on missing credentials, a
    non-https endpoint, or a transport/HTTP failure.
    """
    payload = _workspace_get(_CAPABILITIES_PATH, base_url=base_url)
    raw = payload.get("solutionCapabilities", []) if isinstance(payload, dict) else payload

    capabilities = []
    for c in raw:
        if not isinstance(c, dict) or not c.get("id"):
            continue
        main = c.get("mainComponent") or {}
        functions = []
        for fn in c.get("functions") or []:
            if not isinstance(fn, dict):
                continue
            functions.append({
                "type": fn.get("type") or "",
                "name": fn.get("name") or "",
                # The narrative is a template until someone fills it in, and an
                # unfilled one still carries #PLACEHOLDER tokens. Passed through
                # verbatim: deciding whether it says anything is the reader's job.
                "narrative": fn.get("narrative") or "",
                "implementation_status": fn.get("implementationStatus") or "",
                # Each pair is one validator on one evidence set; the function
                # holds the pairs that prove it.
                "pairs": [
                    {
                        "pair_id": p.get("validatorEvidencePairId") or "",
                        "validator_id": p.get("validatorId") or "",
                        "evidence_id": p.get("evidenceId") or "",
                    }
                    for p in fn.get("validatorEvidencePairs") or [] if isinstance(p, dict)
                ],
            })
        capabilities.append({
            "id": c["id"],
            "name": c.get("name") or "",
            "reference_id": c.get("referenceId") or "",
            "template_reference_id": c.get("templateReferenceId") or "",
            "family": c.get("family") or "",
            "subfamily": c.get("subfamily") or "",
            "risk": c.get("risk") or "",
            "risk_family": c.get("riskFamily") or "",
            "implementation_status": c.get("implementationStatus") or "",
            "main_component": (main.get("name") or "") if isinstance(main, dict) else "",
            "functions": functions,
        })
    capabilities.sort(key=lambda c: capability_display_name(c).lower())
    return capabilities


def capability_narratives(capability: dict) -> List[dict]:
    """The capability's functions that actually carry narrative text.

    Most capabilities have three functions and only one or two are written, so
    a reader (or a validator author) wants the written ones without scanning
    past the empty ones.
    """
    return [f for f in capability.get("functions") or [] if (f.get("narrative") or "").strip()]


def resolve_capability(capabilities: List[dict], selector: str) -> dict:
    """Resolve one capability from a user-supplied id, reference id, or name."""
    return _resolve_workspace_item(
        capabilities, selector, capability_display_name, "capability",
        ("id", "reference_id", "template_reference_id"),
    )


# --------------------------------------------------------------------------- #
# Paramify workspace — evidence sets and their artifacts
#
# `paramify evidence <path>` reads a file this repo produced. These read the
# other direction: what is already attached in the workspace, including
# artifacts nobody here collected (a customer upload, another team's fetcher).
# That is the only way to author a validator for evidence this repo does not
# generate.
# --------------------------------------------------------------------------- #

def evidence_set_display_name(evidence_set: dict) -> str:
    """Best label for an evidence set. The reference id leads: EVD-IAM-MFA is
    how a set is named in fetcher.yaml, in the registry, and in conversation —
    the UI name is prose and not stable."""
    return (
        evidence_set.get("reference_id")
        or evidence_set.get("name")
        or evidence_set.get("id", "")
    )


def list_evidence_sets(base_url: Optional[str] = None) -> List[dict]:
    """Fetch the workspace's evidence sets via GET /evidence.

    Returns [{"id", "reference_id", "name", "description", "instructions",
    "artifact_count", "automated", "frequency", "validators"}] sorted by display
    name, where `validators` is [{"pair_id", "id", "name", "type"}].
    `artifact_count` is what says whether there is anything here to author
    against at all. `base_url` is the instance to read; None resolves it from
    the environment.
    """
    payload = _workspace_get(_EVIDENCE_SETS_PATH, base_url=base_url)
    raw = payload.get("evidences", []) if isinstance(payload, dict) else payload

    sets = []
    for e in raw:
        if not isinstance(e, dict) or not e.get("id"):
            continue
        sets.append({
            "id": e["id"],
            "reference_id": e.get("referenceId") or "",
            "name": e.get("name") or "",
            "description": e.get("description") or "",
            "instructions": e.get("instructions") or "",
            "artifact_count": e.get("artifactCount") or 0,
            # Derived server-side from whether a validator is attached; read-only.
            "automated": bool(e.get("automated")),
            "frequency": e.get("frequency") or "",
            # The validators paired with this set, each with its pair id.
            "validators": [
                {
                    "pair_id": v.get("validatorEvidencePairId") or "",
                    "id": v.get("id") or "",
                    "name": v.get("name") or "",
                    "type": v.get("type") or "",
                }
                for v in e.get("validators") or [] if isinstance(v, dict)
            ],
        })
    sets.sort(key=lambda e: evidence_set_display_name(e).lower())
    return sets


def resolve_evidence_set(sets: List[dict], selector: str) -> dict:
    """Resolve one evidence set from a user-supplied id, reference id, or name."""
    return _resolve_workspace_item(
        sets, selector, evidence_set_display_name, "evidence set",
        ("id", "reference_id"),
    )


def list_artifacts(evidence_set_id: str) -> List[dict]:
    """Fetch one evidence set's artifacts via GET /evidence/{id}/artifacts.

    Returns [{"id", "title", "file_name", "file_type", "is_url", "created_at",
    "created_by", "effective_date", "download_url", "validators"}] newest
    first. `download_url` is a presigned S3 link that expires in about an hour,
    so it is fetched, not stored.
    """
    payload = _workspace_get(f"{_EVIDENCE_SETS_PATH}/{evidence_set_id}/artifacts")
    raw = payload.get("artifacts", []) if isinstance(payload, dict) else payload

    artifacts = []
    for a in raw:
        if not isinstance(a, dict) or not a.get("id"):
            continue
        creator = a.get("createdBy") or {}
        validators = []
        for v in a.get("validators") or []:
            if isinstance(v, dict):
                validators.append({"id": v.get("id") or "", "name": v.get("name") or "",
                                   "result": v.get("result") or ""})
        artifacts.append({
            "id": a["id"],
            "title": a.get("title") or "",
            "file_name": a.get("originalFileName") or "",
            "file_type": a.get("fileType") or "",
            # A pasted link, not an uploaded file: there is nothing to download.
            "is_url": bool(a.get("isUrl")),
            "created_at": a.get("createdAt") or "",
            "created_by": (creator.get("username") or creator.get("email") or "")
                          if isinstance(creator, dict) else "",
            "effective_date": a.get("effectiveDate") or "",
            "download_url": a.get("pathname") or "",
            "validators": validators,
        })
    artifacts.sort(key=lambda a: a.get("created_at") or "", reverse=True)
    return artifacts


def latest_validator_results(artifacts: List[dict]) -> Dict[str, dict]:
    """Each validator's latest result in Paramify, from one set's artifacts.

    `artifacts` as list_artifacts returns them, newest first. Validation runs on
    upload, so a validator's latest result is the one on the newest artifact that
    has one (the reading `pfy validators failing` uses): an empty or NOT_SET
    result is not one, so an older real verdict shows through it. Keyed by
    Paramify validator id, and by name too for a validator with no id match:
    {id or name: {"id", "name", "result", "at", "artifact"}}, where `result` is
    PASS, FAIL or ERROR and `at` is the upload time ("2026-11-19 14:02"). A
    validator no artifact has a real result for is absent (not run).
    """
    out: Dict[str, dict] = {}
    for art in artifacts:
        for v in art.get("validators") or []:
            result = v.get("result") or ""
            if result in ("", "NOT_SET"):
                continue
            found = {"id": v.get("id") or "", "name": v.get("name") or "",
                     "result": result,
                     "at": (art.get("created_at") or "")[:16].replace("T", " "),
                     "artifact": art.get("title") or art.get("file_name") or ""}
            for key in (found["id"], f"name:{found['name']}"):
                if key and key != "name:" and key not in out:
                    out[key] = found
    return out


def result_for(results: Dict[str, dict], paramify_id: Optional[str], name: str) -> Optional[dict]:
    """One registry validator's entry in latest_validator_results: by its
    Paramify id when known, else by name. None when it has no result."""
    return (results.get(paramify_id) if paramify_id else None) or results.get(f"name:{name}")


def validator_results(root: Path, reference_id: str, validators: Iterable,
                      config_path: Optional[Path] = None) -> dict:
    """The latest Paramify result of each registry validator on one evidence set.

    Read-only: two GETs (the evidence sets, then this set's artifacts). Returns
    {"state": "no_token" | "no_set" | "ok", "results": {registry key: entry}},
    each entry as latest_validator_results gives it. A validator with no result
    yet is absent. Matches by the `validators sync` lock's id, then by name, as
    paramify_status pairs them. Raises RuntimeError when a read fails.
    """
    root = Path(root)
    config_path = _upload_config(root, config_path)
    readiness = upload_readiness(root, config_path=config_path)
    if not readiness.get("token_present"):
        return {"state": "no_token", "results": {}}
    sets = {s["reference_id"]: s for s in list_evidence_sets(base_url=readiness.get("base_url"))}
    found = sets.get(reference_id)
    if found is None:
        return {"state": "no_set", "results": {}}
    latest = latest_validator_results(list_artifacts(found["id"]))
    lock = _validator_lock(root, config_path)
    results = {}
    for v in validators:
        entry = result_for(latest, lock.get(v.key), v.name)
        if entry is not None:
            results[v.key] = entry
    return {"state": "ok", "results": results}


def _artifact_filename(evidence_set: dict, artifact: dict) -> str:
    """A stable, collision-free local name: the set's reference id, the
    artifact's id, and the original extension. Named for the set rather than the
    uploaded filename because two sets routinely carry `evidence.json`."""
    stem = (evidence_set_display_name(evidence_set) or "artifact").replace("/", "_")
    suffix = Path(artifact.get("file_name") or "").suffix
    if not suffix:
        suffix = {
            "application/json": ".json", "text/csv": ".csv", "application/pdf": ".pdf",
            "text/plain": ".txt", "application/xml": ".xml", "text/xml": ".xml",
        }.get(artifact.get("file_type") or "", "")
    return f"{stem}_{artifact['id'][:8]}{suffix}"


def pull_artifact(evidence_set: dict, artifact: dict, dest_dir) -> dict:
    """Download one artifact to `dest_dir` and report what landed.

    Returns {"path", "bytes", "file_type", "enveloped", "artifact_id",
    "evidence_set"}. `enveloped` is the fact a validator author needs before
    reading any further: an artifact is only this repo's envelope shape when
    someone uploaded it from here, and a workspace is full of PDFs and
    screenshots that no regex validator can be authored against.

    Raises RuntimeError with an actionable message; ValueError when the artifact
    is a pasted URL rather than a file.
    """
    import requests  # local, as elsewhere on the network path

    if artifact.get("is_url"):
        raise ValueError(
            f"artifact {artifact['id']} is a link, not a file "
            f"({artifact.get('download_url') or 'no target'}) — nothing to download"
        )
    url = artifact.get("download_url")
    if not url:
        raise RuntimeError(f"artifact {artifact['id']} has no download target")

    dest = Path(dest_dir).expanduser()
    dest.mkdir(parents=True, exist_ok=True)
    path = dest / _artifact_filename(evidence_set, artifact)

    # No Authorization header. The URL is already presigned, and S3 rejects a
    # request carrying both signatures ("Only one auth mechanism allowed") — so
    # reusing _workspace_get here would fail on every artifact.
    try:
        with requests.get(url, stream=True, timeout=_ARTIFACT_DOWNLOAD_TIMEOUT) as resp:
            if resp.status_code != 200:
                raise RuntimeError(
                    f"downloading artifact {artifact['id']} failed "
                    f"(HTTP {resp.status_code}); the presigned link expires after "
                    f"about an hour — re-list the artifacts to get a fresh one"
                )
            written = 0
            with open(path, "wb") as fh:
                for chunk in resp.iter_content(chunk_size=64 * 1024):
                    written += len(chunk)
                    if written > _ARTIFACT_MAX_BYTES:
                        fh.close()
                        path.unlink(missing_ok=True)
                        raise RuntimeError(
                            f"artifact {artifact['id']} exceeds "
                            f"{_ARTIFACT_MAX_BYTES // (1024 * 1024)} MB — refusing to pull"
                        )
                    fh.write(chunk)
    except requests.RequestException as e:
        path.unlink(missing_ok=True)
        raise RuntimeError(f"could not download artifact {artifact['id']}: {e}") from e

    # "Not enveloped" is confusing on its own: an older or hand-built artifact
    # can carry schema_version and metadata and still not be readable as one.
    # Say which keys are missing so the verdict is actionable rather than flat.
    enveloped, missing = False, []
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        enveloped = is_enveloped(doc)
        if not enveloped and isinstance(doc, dict):
            missing = sorted(ENVELOPE_KEYS - set(doc.keys()))
    except (ValueError, OSError, UnicodeDecodeError):
        pass  # not JSON, or not readable as text: not our envelope

    return {
        "path": str(path),
        "bytes": written,
        "file_type": artifact.get("file_type") or "",
        "enveloped": enveloped,
        "missing_envelope_keys": missing,
        "artifact_id": artifact["id"],
        "evidence_set": evidence_set_display_name(evidence_set),
    }


# --------------------------------------------------------------------------- #
# Paramify workspace — setup status
#
# One read-only answer to "what does each of this manifest's fetchers have in
# Paramify?": its evidence set, its script, its validators, the capabilities its
# pairs prove, and its artifacts. Built from the same reads and the same scripts
# dry run the syncs use, so the status and a sync never disagree.
# --------------------------------------------------------------------------- #

# The scripts dry run's item outcomes, as script states.
_SCRIPT_STATES = {
    "would_noop": "in_sync",
    "would_update": "update",
    "would_create": "create",
    "would_drift": "drift",
    "error": "error",
}


def _validator_lock(root: Path, config_path: Optional[Path]) -> Dict[str, str]:
    """The customer-side {registry key: Paramify validator id} lock that
    `validators sync` writes, or {} when it is absent or unreadable."""
    try:
        syncer = _load_paramify_validator_syncer(root)
        config = upload_config.load(config_path)
        # As given, like the syncer: a relative path is from the working
        # directory, which is where `validators sync` wrote it.
        lock_path = Path((config.get("validators") or {}).get("lock_path") or syncer.DEFAULT_LOCK_PATH)
        lock = syncer.load_lock(lock_path)
    except Exception:  # noqa: BLE001 — a missing or broken lock only loses the id match
        return {}
    return lock if isinstance(lock, dict) else {}


def paramify_status(root: Path, manifest_path: Path, config_path: Optional[Path] = None) -> dict:
    """What each of the manifest's evidence fetchers has in the Paramify workspace.

    Read-only: it never writes to Paramify. Returns::

        {"workspace": {"base_url", "base_url_source", "token"},
         "fetchers": [{"name", "kind",
                       "evidence_set": {"reference_id", "name", "id" | None,
                                        "exists": bool | None, "artifact_count": int | None},
                       "script": "in_sync" | "update" | "create" | "drift" | "error" | None,
                       "validators": [{"key", "role", "name", "paired": bool | None,
                                       "id": the Paramify id once read (None: not paired)}],
                       "pairs": [{"pair_id", "validator_key", "capability_id", "function"}],
                       "ready": bool}],
         "capabilities": [{"id", "reference_id", "name",
                           "functions": [{"type", "pairs": [{"pair_id", "validator_id", "evidence_id"}]}]}],
         "pipelines_count": int, "skipped": [str], "errors": {part: message}}

    None means unknown: the evidence sets were not read (no token) or the read
    failed. Then `exists`, `artifact_count` and each validator's `paired` are
    None, never a value that looks read; `exists` False with `artifact_count` 0
    means the read found no such set. `script` is None when the dry run did not
    report the fetcher. A row is `ready` only on known values.

    Scan-report fetchers are only counted (they go to Pipelines); discovery
    fetchers are left out; a fetcher named twice is one row; a name discovery
    does not know is listed in `skipped`. Without a token nothing is read from
    the workspace. Each workspace part (evidence sets, scripts, capabilities)
    is read on its own: a failure sets `errors[part]` and leaves the rest.
    Every read goes to the base URL `upload_readiness` resolves, with the
    uploader config, which is the one the scripts dry run uses.
    Raises ValueError for setup errors (an unreadable manifest, registry or
    uploader config).
    """
    from framework import validators as _registry  # local: keeps CLI startup light

    root = Path(root)
    manifest = read_manifest(Path(manifest_path), must_exist=True)
    discovered = discover_fetchers(root)
    registry = list(_registry.discover_validators(root).values())
    config_path = _upload_config(root, config_path)
    readiness = upload_readiness(root, config_path=config_path)
    if readiness.get("base_url") is None:
        # Only an unreadable uploader config leaves it unresolved. Its base URL
        # and overrides are unknown then, so nothing below would be right.
        raise ValueError("; ".join(readiness.get("errors") or ["could not read the uploader config"]))
    base_url = readiness["base_url"]
    token = bool(readiness["token_present"])
    # The uploader config can send a fetcher to another set (overrides.<name>);
    # the scripts sync and the upload both follow it, so the status does too.
    try:
        overrides = upload_config.load(config_path).get("overrides") or {}
    except (OSError, yaml.YAMLError, ValueError):
        overrides = {}  # upload_readiness read it just now and reported it

    rows: List[dict] = []
    seen: set = set()
    skipped: List[str] = []
    pipelines = 0
    for entry in (manifest.get("run") or {}).get("fetchers") or []:
        use = entry.get("use") if isinstance(entry, dict) else None
        if not use or use in seen:
            continue
        seen.add(use)
        fetcher = discovered.get(use)
        if fetcher is None:
            skipped.append(use)
            continue
        if fetcher.kind == "issue_report":
            pipelines += 1
            continue
        if fetcher.evidence_set is None:
            continue  # discovery: reports what exists, never uploaded
        override = overrides.get(use)
        for es in entry_evidence_sets(entry, fetcher):
            resolved = override_evidence_set(
                {"reference_id": es.reference_id, "name": es.name, "per_target": fetcher.per_target_sets},
                override if isinstance(override, dict) else {})
            rows.append({
                "name": use,
                "label": set_label(use, fetcher, es),
                "kind": fetcher.kind,
                "scripted": fetcher.script_set is not None,
                "evidence_set": {"reference_id": resolved["reference_id"], "name": resolved["name"],
                                 "id": None, "exists": None, "artifact_count": None},
                "script": None,
                "validators": [
                    {"key": v.key, "role": v.role or "", "name": v.name, "paired": None}
                    for v in _registry.tracked_for(entry, es.reference_id, registry)  # what the entry tracks
                ],
                "pairs": [],
                "ready": False,
            })

    status: dict = {
        "workspace": {"base_url": readiness.get("base_url"),
                      "base_url_source": readiness.get("base_url_source"), "token": token},
        "fetchers": rows,
        "capabilities": [],
        "pipelines_count": pipelines,
        "skipped": skipped,
        "errors": {},
    }
    if not token or not rows:
        return status
    errors = status["errors"]

    sets: Optional[Dict[str, dict]] = None  # None: not read
    try:
        sets = {s["reference_id"]: s for s in list_evidence_sets(base_url=base_url)}
    except Exception as exc:  # noqa: BLE001 — shown where the data would be
        errors["evidence_sets"] = str(exc)

    outcomes: Dict[str, str] = {}

    def on_script(ev: dict) -> None:
        if ev.get("event") == "sync_item" and ev.get("fetcher"):
            outcomes[ev["fetcher"]] = ev.get("outcome") or ""

    try:
        scripts_sync(root, config_path, dry_run=True, include={r["name"] for r in rows}, on_event=on_script)
    except Exception as exc:  # noqa: BLE001
        errors["scripts"] = str(exc)

    try:
        capabilities = list_capabilities(base_url=base_url)
    except Exception as exc:  # noqa: BLE001
        errors["capabilities"] = str(exc)
        capabilities = []
    status["capabilities"] = [
        {"id": c["id"], "reference_id": c.get("reference_id") or c.get("template_reference_id") or "",
         "name": c.get("name") or "",
         "functions": [{"type": f.get("type") or "", "pairs": list(f.get("pairs") or [])}
                       for f in c.get("functions") or []]}
        for c in capabilities
    ]

    lock = _validator_lock(root, config_path)
    for row in rows:
        if outcomes.get(row["name"]) is not None:
            row["script"] = _SCRIPT_STATES.get(outcomes[row["name"]], "error")
        if sets is None:
            continue  # unknown: leave exists, artifact_count and paired None
        found = sets.get(row["evidence_set"]["reference_id"])
        row["evidence_set"]["exists"] = found is not None
        if found is None:
            row["evidence_set"]["artifact_count"] = 0
            for v in row["validators"]:
                v["paired"] = False
            continue
        row["evidence_set"]["id"] = found["id"]
        row["evidence_set"]["artifact_count"] = found.get("artifact_count") or 0
        paired = found.get("validators") or []
        ids = {v["id"] for v in paired}
        names = {v["name"]: v["id"] for v in paired}
        key_by_id: Dict[str, str] = {}
        for v in row["validators"]:
            vid = lock.get(v["key"]) if lock.get(v["key"]) in ids else names.get(v["name"])
            v["paired"] = vid is not None
            v["id"] = vid  # its Paramify id, which its results are read by
            if vid is not None:
                key_by_id[vid] = v["key"]
        for cap in status["capabilities"]:
            for fn in cap["functions"]:
                for pair in fn["pairs"]:
                    if pair.get("evidence_id") == found["id"]:
                        row["pairs"].append({
                            "pair_id": pair.get("pair_id") or "",
                            "validator_key": key_by_id.get(pair.get("validator_id") or ""),
                            "capability_id": cap["id"],
                            "function": fn["type"],
                        })
        row["ready"] = (
            (row["script"] == "in_sync" or not row["scripted"])
            and all(v["paired"] for v in row["validators"])
            and row["evidence_set"]["artifact_count"] > 0
        )
    return status


def effective_config(
    m: dict, uses: List[str], root: Path, fetchers: Optional[dict] = None,
    platforms: Optional[dict] = None,
) -> Dict[str, List[dict]]:
    """Per entry, every config field that applies to it, with its value and where
    that value comes from — the runner's own merge (executor.merged_config):

        platform defaults <- platform values <- per-fetcher values

    `uses` holds entry keys (manifest_loader.entry_keys): a fetcher name is its
    first entry's key, and `x#1` is the second entry that uses `x`. A key no entry
    has is read as a fetcher name with no entry of its own.

    Returns {key: [descriptor + {"value", "source"}]}, where source is "entry",
    "platforms.<category>", "default", or None when nothing supplies it. When the
    value as written is a ${env:} reference, "reference" holds it and
    "reference_state" says "set", "unset" (value and source are then the next
    value down, as at run time) or "invalid". A pattern list's reference holding
    no patterns (unset, empty or `none`) is "unset" too, and "no_patterns" says
    which: the list is empty, never the next value down. "value" is what the
    runner injects, except that a value read from a reference is shown as the reference, never
    what it resolves to, and "value_from_env" is then True (see
    secret_resolver.view_runtime_value for the value itself). A field the category
    declares (and the fetcher doesn't) is included too, since it is injected into
    that fetcher's environment just the same.

    Front-ends need this to render config honestly: reading only the entry's own
    `config` block reports a value set once at the category level as unset on
    every entry that inherits it. Batched over `uses` so a caller redrawing a
    table scans the fetcher tree once, not once per row.
    """
    from framework.runner.executor import (  # lazy: import cycle
        merged_config,
        secret_env_vars,
    )

    discovered = fetchers if fetchers is not None else discover_fetchers(root)
    specs = platforms if platforms is not None else discover_platforms(root)
    run = _run(m)
    parsed = manifest_loader.parse_manifest({"run": {**run, "fetchers": run.get("fetchers") or []}})
    # By entry key, so two entries of one fetcher each get their own view.
    entries = dict(zip(manifest_loader.entry_keys(parsed.entries), parsed.entries))
    # The whole manifest's secrets, so a config reference reading one shows as invalid, as at run time.
    secret_vars = secret_env_vars(discovered.values(), specs.values(), parsed.entries)

    out: Dict[str, List[dict]] = {}
    for key in uses:
        entry = entries.get(key) or ManifestEntry(use=key)
        f = discovered.get(entry.use)
        if f is None:
            out[key] = []
            continue
        spec = platform_for(f, specs)
        platform_cfg = platform_for(f, parsed.platforms) or PlatformConfig()
        platform_values, entry_values = platform_cfg.config, entry.config
        merged = merged_config(f, spec, platform_cfg, entry, secret_vars)
        labels = {"entry": "entry", "platform": f"platforms.{f.category}", "default": "default"}

        fields: List[dict] = []
        for name, fdef in merged.schema.items():
            d = _config_descriptor(fdef)
            d["category"] = f.category
            d["value"] = merged.referenced.get(name, merged.values.get(name))
            if name in merged.referenced:
                d["value_from_env"] = True
            d["source"] = labels.get(merged.sources.get(name, ""))
            # The value as written, when it is a reference: "set" when the runner resolves it,
            # "unset" when the next value down applies (for a pattern list, unset or empty: it holds no patterns),
            # "invalid" when the runner refuses it.
            top_source, top = next(((label, v) for label, v in (("entry", entry_values.get(name)),
                                                                ("platform", platform_values.get(name)),
                                                                ("default", fdef.default)) if v is not None),
                                   (None, None))
            if is_env_ref_attempt(top) or is_partial_env_ref(top):
                d["reference"] = top
                d["reference_state"] = ("unset" if name in merged.no_patterns else "invalid" if name in merged.errors
                                        else "set" if merged.sources.get(name) == top_source else "unset")
                if name in merged.no_patterns:
                    d["no_patterns"] = merged.no_patterns[name][1]
            fields.append(d)
        out[key] = fields
    return out

def shared_config_state(
    m: dict, uses: List[str], field_name: str, root: Path, *,
    fetchers: Optional[dict] = None, platforms: Optional[dict] = None,
) -> dict:
    """What a front-end needs to show and edit one config field shared across
    `uses` — the kind set once per category rather than per entry:

        categories  every category among `uses` that accepts `field_name`
        value       the value they all resolve to today, as written (a reference
                    stays one), or None when nothing supplies one or the entries
                    disagree
        sources     where those values come from ("entry", "platforms.<cat>",
                    "default"), distinct, in the order met
        conflict    True when the entries resolve to different values at run time
        missing     categories where nothing supplies a required value

    A view over effective_config() rather than a second merge, so "is it set"
    can't mean membership here and truthiness there — which is exactly how the
    two functions this replaced had already drifted apart. Offering `value` as an
    edit default is honest only while `conflict` is False: one entry's override
    presented as the manifest's answer would misreport the other entries.
    """
    categories: List[str] = []
    missing: List[str] = []
    values: List[Any] = []
    runtime: List[Any] = []
    sources: List[str] = []
    for fields in effective_config(m, uses, root, fetchers, platforms).values():
        for d in fields:
            if d["name"] != field_name or not d["category"]:
                continue
            if d["category"] not in categories:
                categories.append(d["category"])
            if d["required"] and d["source"] is None and d["category"] not in missing:
                missing.append(d["category"])
            if d["source"] is None:
                continue
            # Compared as the runner sees them, so ${env:TAG} and the literal it reads agree, and so do a
            # pattern list that is `none` and one that is [].
            now = view_runtime_value(d)
            if now is not None and d["type"] == patterns.TYPE:
                now = patterns.to_env(now)
            if now not in runtime:
                runtime.append(now)
                values.append(d["value"])
            if d["source"] not in sources:
                sources.append(d["source"])
    return {
        "categories": categories,
        "value": values[0] if len(runtime) == 1 else None,
        "sources": sources,
        "conflict": len(runtime) > 1,
        "missing": missing,
    }


# --------------------------------------------------------------------------- #
# The manifest by tool — what the TUI's Set up tab shows and edits (tool_setup)
# --------------------------------------------------------------------------- #

def bucket_errors(errors: Iterable[str], manifest: dict) -> Dict[str, List[str]]:
    """validate()'s messages by entry key. It uses two prefixes: "<entry key>: ..." / "<entry key> ..." for a
    known fetcher and "entry[<i>] ..." for an unknown one; anything else is under ""."""
    keys = [k for k, _ in _keyed_entries(manifest)]
    out: Dict[str, List[str]] = {}
    for msg in errors:
        m = re.match(r"entry\[(\d+)\]", msg)
        if m and int(m.group(1)) < len(keys):
            key = keys[int(m.group(1))]
        else:
            key = next((k for k in keys if msg.startswith((f"{k}:", f"{k} "))), "")
        out.setdefault(key, []).append(msg)
    return out


def tool_views(manifest: dict, root: Path, categories: Optional[List[dict]] = None,
               found: Optional[Mapping[str, Any]] = None,
               before: Optional[Mapping[str, List[dict]]] = None) -> dict:
    """The manifest by tool: {"tools": [tool_setup.ToolView], "problems": [...], "upload_needs": [...]}.

    One view per tool with an entry, in catalog order. `problems` is what validate() says about no known
    tool (an unknown fetcher, a bad run setting). `upload_needs` names the variables only an upload reads
    that have no value. `before` is each tool's shared targets as last shown, which settles a tie
    (tool_setup.shared_targets); the edits below take the same. `categories` (catalog()["categories"]) and `found` (discover()) save a scan.
    """
    found = found or discover(root)
    categories = categories if categories is not None else catalog(root)["categories"]
    refresh_env(root)  # a ${env:} reference reads .env, as the run does
    errors = bucket_errors(validate(manifest, root, **found), manifest)
    keyed = _keyed_entries(manifest)
    config = effective_config(manifest, [k for k, _ in keyed], root, **found)
    variables = generate_env(root, manifest, found=found)["variables"]
    sources = value_sources(root, [v["name"] for v in variables])
    uses = {e.get("use") for _, e in keyed}
    tools = [tool_setup.view(manifest, c, sources, config, errors, (before or {}).get(c["name"], ())) for c in categories
             if any(f["name"] in uses for f in c["fetchers"])]
    known = {e.key for t in tools for e in t.entries}
    return {
        "tools": tools,
        "problems": [m for k, msgs in errors.items() if k not in known for m in msgs],
        "upload_needs": [v["name"] for v in variables if v["required"] and not v["set"] and not v["fetchers"]],
    }


def _tool_of(root: Path, category: str, categories: Optional[List[dict]]) -> Dict[str, dict]:
    """A tool's fetchers by name, as catalog() describes them (`categories` saves a scan)."""
    block = next((c for c in categories or catalog(root)["categories"] if c["name"] == category), None)
    if block is None:
        raise KeyError(category)
    return {f["name"]: f for f in block["fetchers"]}


def add_fetchers(m: dict, names: Iterable[str], root: Path, categories: Optional[List[dict]] = None,
                 found: Optional[Mapping[str, Any]] = None,
                 before: Optional[Mapping[str, List[dict]]] = None) -> List[str]:
    """Add fetchers (and any comparator's inputs), each set up like the rest of its tool: the same
    credential variables and the shared targets. Returns the names added."""
    fetchers = (found or discover(root))["fetchers"]
    added: List[str] = []
    for name in names:
        added += add_entry(m, name, fetchers)
    categories = categories or catalog(root)["categories"]
    for category in {fetchers[n].category or "_uncategorized" for n in added}:
        tool_setup.wire(m, added, _tool_of(root, category, categories), (before or {}).get(category, ()))
    return added


def set_shared_targets(m: dict, category: str, targets: List[dict], root: Path,
                       categories: Optional[List[dict]] = None, before: Sequence[dict] = ()) -> List[str]:
    """Give `targets` to each of the tool's entries that has no targets of its own. Returns the keys changed."""
    return tool_setup.set_shared_targets(m, targets, _tool_of(root, category, categories), before)


def use_shared_targets(m: dict, entry_key: str, category: str, root: Path,
                       categories: Optional[List[dict]] = None, before: Sequence[dict] = ()) -> None:
    """Replace the entry's own targets with its tool's shared ones."""
    tool_setup.use_shared_targets(m, entry_key, _tool_of(root, category, categories), before)


def env_file(root: Path) -> Path:
    """The .env that `run` and `doctor` read, and `paramify env` writes by default."""
    return Path(root) / ".env"


def refresh_env(root: Path) -> List[str]:
    """Copy into os.environ each `.env` value (env_file) whose variable is
    unset or empty here. Returns the names it filled.

    A run resolves ${env:...} from os.environ, so without this a value kept
    only in `.env` (the file `paramify env --write` makes) reaches a run only
    when something else happened to load it first. And `load_dotenv` never
    overrides: a line still empty when it ran (`OKTA_API_TOKEN=`) leaves the
    variable set to "", so a value typed in later would never be read. A
    non-empty export always wins; an empty .env value is never copied; a value
    this function set earlier is refreshed, and removed once `.env` holds it
    empty or not at all, unless something else has replaced it since. Called
    before anything that validates or runs a manifest reads os.environ.

    The variables .env assigns an explicit empty value (`VAR=`) are recorded
    for pattern-list references only, so their note says "empty" rather than
    "unset" (see patterns.read); either way the list holds no patterns.
    """

    path = env_file(root)
    # The words python-dotenv (1.2) accepts in its private _load_dotenv_disabled; the demo's offline guard sets it.
    disabled = os.environ.get("PYTHON_DOTENV_DISABLED", "").casefold() in {"1", "true", "t", "yes", "y"}
    text = "" if disabled else _read_env(path)[1]
    patterns.set_dotenv_empty(envgen.assigned_empty(text))
    assigned = envgen.assigned(text)
    for name, mine in list(_FILLED_FROM_DOTENV.items()):
        if os.environ.get(name) == mine and not assigned.get(name):
            del os.environ[name]
        if os.environ.get(name) != mine:
            del _FILLED_FROM_DOTENV[name]
    filled = []
    for name, value in assigned.items():
        if value and (name in _FILLED_FROM_DOTENV or not (os.environ.get(name) or "").strip()):
            os.environ[name] = value
            _FILLED_FROM_DOTENV[name] = value
            filled.append(name)
    return filled


# {name: value} refresh_env set, as opposed to real exports: in a long-lived process (the TUI) they are
# read again on every run, so a value rotated in .env is picked up and one cleared there stops applying.
_FILLED_FROM_DOTENV: Dict[str, str] = {}


def _read_env(path: Path) -> Tuple[Path, str]:
    """The file a .env path really is (through a symlink), and its text with line endings kept."""
    target = path.resolve() if path.is_symlink() else path
    if not target.is_file():
        return target, ""
    # surrogateescape carries bytes that aren't UTF-8 through unchanged, as os.environ does: one odd
    # byte in a comment neither stops the read nor is lost when a line is added.
    with target.open(newline="", encoding="utf-8", errors="surrogateescape") as fh:
        return target, fh.read()


def save_secret(root: Path, name: str, value: str, replace: bool = False) -> dict:
    """Save one credential to `.env` (env_file) and make it readable by a run in this process.

    Returns {"name", "path", "shell_wins"}, never the value. `shell_wins` is True when the
    environment already holds another value for `name`: runs use that one, not the saved one.
    Raises envgen.ValueSet when `.env` holds another value and `replace` is not set.
    """
    path = env_file(root)
    target, existing = _read_env(path)
    text = envgen.with_value(existing, name, value, replace)
    if text != existing:
        _atomic_write(target, text)
    refresh_env(root)
    exported = (os.environ.get(name) or "").strip()
    return {"name": name, "path": str(path), "shell_wins": exported not in ("", envgen.assigned(text)[name])}


def value_sources(root: Path, names: Iterable[str]) -> Dict[str, str]:
    """Where each variable's value comes from, for those that have one: "shell" (exported, which always
    wins) or ".env"."""
    held = envgen.assigned(_read_env(env_file(root))[1])
    out = {}
    for name in names:
        exported = (os.environ.get(name) or "").strip()
        if exported and name not in _FILLED_FROM_DOTENV:
            out[name] = "shell"
        elif held.get(name, "").strip():
            out[name] = ".env"
    return out


def sync_env(root: Path, manifest: Mapping[str, Any], found: Optional[Mapping[str, Any]] = None) -> List[str]:
    """Add a line to `.env` for each variable the manifest reads that has none yet, and return their names.

    What the TUI does after a fetcher is added. Like `paramify env --write` it changes no line that is
    there; unlike it, a variable the shell already sets gets no line.
    """
    found = found or discover(root)
    groups, _ = envgen.env_groups(found["fetchers"], found["platforms"], manifest)
    for g in groups:
        g.vars = [v for v in g.vars if v.name in _FILLED_FROM_DOTENV or not _secret_value_present(v.name)]
    target, existing = _read_env(env_file(root))
    text, result = envgen.merged(existing, groups)
    if result.text:
        _atomic_write(target, text)
    return result.added


def generate_env(root: Path, manifest: Mapping[str, Any], write: bool = False, path: Optional[Path] = None,
                 found: Optional[Mapping[str, Any]] = None) -> dict:
    """The .env a manifest needs, merged with the one at `path` (default
    env_file(root)) without changing anything already in it.

    Returns {"text", "added", "already_set", "missing_values", "variables",
    "unmapped", "path"}. `variables` is every variable the manifest needs:
    {name, tool, required, default, note, fetchers (who reads it; empty for
    Paramify's upload token), set (has a value in the file or environment)};
    never a value. `text`
    is what is added (the whole file when there was none), never existing
    content, so printing it cannot leak a value. `missing_values` names required
    variables that would still be empty: empty in the file and not exported
    (non-empty) in this process's environment. `unmapped` names the required
    secrets the manifest doesn't map yet ({fetcher, secret, env, per_target,
    target}): the run
    stops on those whatever .env holds. Writes only when `write` is set:
    atomically, through a symlinked .env to its file, keeping CRLF line endings.
    `found` is a discover(root) the caller already has (the TUI's rebuild).
    """

    path = Path(path) if path else env_file(root)
    target, existing = _read_env(path)
    found = found or discover(root)
    groups, unmapped = envgen.env_groups(found["fetchers"], found["platforms"], manifest)
    text, result = envgen.merged(existing, groups)
    if write and result.text:
        _atomic_write(target, text)
    variables = [{"name": v.name, "tool": g.title, "required": v.required, "default": v.default, "note": v.note,
                  "fetchers": list(v.fetchers), "set": v.name in result.has_value}
                 for g in groups for v in g.vars]
    return {"text": result.text, "added": result.added, "already_set": result.already_set,
            "missing_values": result.missing, "path": str(path), "variables": variables,
            "unmapped": [vars(u) for u in unmapped]}

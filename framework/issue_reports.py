"""Issue reports: the raw-file half of the collection contract.

An evidence fetcher's identity travels *inside* its output — the runner wraps the
payload in `{schema_version, metadata, payload}` and the uploader reads
`metadata.evidence_set` back out. An issue report cannot work that way. Paramify's
file intake preset parses the source tool's own CSV/XML/JSON/Nessus structure, so
anything the framework adds to the file breaks the parse. The file must land on
disk byte-for-byte as the tool emitted it.

So identity moves out of band. Issue reports go to `<run>/issue-reports/`, and
this module writes `_issue_reports.json` beside them: one record per file,
carrying everything the envelope would have carried plus the assessment the
report is destined for. The uploader reads that index instead of opening the
reports. Same job as framework/envelope.py, done next to the file rather than
inside it.

Two things follow from the sidecar being the only channel:

- It is written on every run that produced a report, success or failure. A failed
  collection still gets a record (`status: failed`), because "the scan ran and
  came back empty" and "the scan never ran" are different facts and the uploader
  has to be able to tell them apart.
- The `_` prefix keeps it out of the uploader's own file set, the same convention
  `_run_metadata.json` uses.

See docs/issue_report_fetchers_guide.md, step 5.
"""

import hashlib
import json
import logging
import os
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from framework.code_stamp import CodeStamp, unknown
from framework.contract import ConfigField, Fetcher, InvocationResult, TargetField
from framework.run_files import write_text_atomic

logger = logging.getLogger("framework.issue_reports")

# Subdirectory of the run dir that raw reports land in. The runner points
# EVIDENCE_DIR here for an issue-report fetcher, so fetchers never name it.
ISSUE_REPORTS_DIR = "issue-reports"
SIDECAR_NAME = "_issue_reports.json"
# 1.1 adds `invocations`: one entry per issue-report invocation, including the
# ones that failed without writing a file. The uploader needs it to tell a
# complete run from a partial one before it may close a cycle.
# 1.2 adds `skipped`: the scans that did not run, written once the run has ended.
SIDECAR_SCHEMA_VERSION = "1.2"

# Set on the index when the previous sidecar could not be read and a fresh one
# had to be started. The value says why. A fresh index lists only the
# invocations seen since, so it cannot show that the whole run succeeded: the
# uploader must PROCESS and never PROCESS_CLOSE (closing auto-closes every open
# issue the cycle did not see).
CANNOT_CLOSE_FIELD = "cannot_close"

# See record_skipped. An index without it is from a run that never ended, or an older version.
SKIPPED_FIELD = "skipped"

# Where the uploader records what it already sent (see the uploader's dedup note).
INTAKE_LOG_NAME = "_intake_log.json"

# Files the sidecar and the uploader both ignore when looking for reports.
RESERVED_NAMES = frozenset({SIDECAR_NAME, INTAKE_LOG_NAME})

# Framework-reserved config fields every issue-report fetcher accepts. Injected
# into the fetcher's config_schema at load time rather than restated in each
# fetcher.yaml — they are framework knowledge (which assessment to intake into),
# not fetcher knowledge, and a field every issue-report fetcher must declare
# identically is a field that will eventually be declared differently.
#
# Neither carries an `env`: the fetcher has no use for them. The runner resolves
# them from the manifest and writes them into the sidecar for the uploader.
#
# `required: False` is deliberate. A required config field raises before the
# fetcher runs, which would make "collect now, decide where it goes later"
# impossible — and collecting with no Paramify connection at all is a property
# the framework is supposed to have (docs/architecture_guide.md, step 3). A missing assessment is
# instead reported by `paramify validate` and refused by the uploader, at the
# points where it actually matters.
ASSESSMENT_ID_FIELD = "assessment_id"
ASSESSMENT_NAME_FIELD = "assessment_name"
CLOSE_CYCLE_FIELD = "close_cycle"

# Whether the uploader closes the assessment's cycle after processing a run.
# Closing is what tells Paramify which issues are resolved: it auto-closes every
# open issue the cycle never saw. So it is a statement about the customer's
# process, not a default the framework can pick — one monthly report per cycle
# closes every run; several files that make up one cycle close only once the
# last has landed, and that is a person's call. No default: `paramify validate`
# asks for it, and the uploader refuses to guess.
CLOSE_AFTER_RUN = "after_run"
CLOSE_NEVER = "never"
CLOSE_CYCLE_VALUES = (CLOSE_AFTER_RUN, CLOSE_NEVER)

_NO_STAMP = unknown("the caller passed no code stamp")


def reserved_config_schema() -> Dict[str, ConfigField]:
    """The config fields the framework adds to every issue-report fetcher."""
    return {
        ASSESSMENT_ID_FIELD: ConfigField(
            name=ASSESSMENT_ID_FIELD,
            type="string",
            required=False,
            description=(
                "UUID of the Paramify assessment this report is intaken into. Set it by "
                "name with `paramify assessments select` rather than by hand — that "
                "command reads the workspace and writes the UUID for you."
            ),
        ),
        ASSESSMENT_NAME_FIELD: ConfigField(
            name=ASSESSMENT_NAME_FIELD,
            type="string",
            required=False,
            description=(
                "Human-readable name of the assessment, written alongside assessment_id "
                "so the manifest is readable and a stale UUID is recognisable. Not used "
                "to resolve the assessment — assessment_id is authoritative."
            ),
        ),
        CLOSE_CYCLE_FIELD: ConfigField(
            name=CLOSE_CYCLE_FIELD,
            type="string",
            required=False,
            description=(
                "after_run: close the assessment's cycle once a run's reports are "
                "processed, if every scan of it left a report (one report per "
                "cycle, e.g. a monthly scan). never: process only, and close the "
                "cycle in Paramify or with `paramify issues close` once every file "
                "for it has landed. Closing auto-closes open issues the cycle never "
                "saw, so a partial run is never closed."
            ),
        ),
    }


# The settings a target can carry itself, over its entry's.
ASSESSMENT_FIELDS = (ASSESSMENT_ID_FIELD, ASSESSMENT_NAME_FIELD, CLOSE_CYCLE_FIELD)

# Kept beside an entry's settings, never in the index: its assessment_id reference, when unset.
UNSET_REFERENCE = "unset_reference"


def reserved_target_schema() -> Dict[str, TargetField]:
    """The target fields the framework adds to every issue-report fetcher that has targets:
    the same three settings, for a target whose report goes to its own assessment. No `env`,
    for the reason the config fields have none."""
    return {
        name: TargetField(name=name, type="string", required=False,
                          description=f"This target's own {name}. Not set: the entry's. {f.description}")
        for name, f in reserved_config_schema().items()
    }


def assessment_for(target: Optional[Mapping[str, Any]], entry: Optional[Mapping[str, Any]]) -> Dict[str, Any]:
    """Where one target's report goes, and whether its cycle closes: each value the target
    sets, else the entry's. The entry's name is never put on a target's own assessment."""
    own = {n: v for n in ASSESSMENT_FIELDS if (v := (target or {}).get(n)) not in (None, "")}
    merged = {n: (entry or {}).get(n) for n in ASSESSMENT_FIELDS}
    if ASSESSMENT_ID_FIELD in own:
        merged[ASSESSMENT_NAME_FIELD] = None
    elif UNSET_REFERENCE in (entry or {}):
        merged[UNSET_REFERENCE] = (entry or {})[UNSET_REFERENCE]
    return {**merged, **own}


def target_label(target: Optional[Mapping[str, Any]]) -> Optional[str]:
    """What names a target in a title or a message: its first value that is not an assessment setting."""
    return next((str(v) for n, v in (target or {}).items() if v and n not in ASSESSMENT_FIELDS), None)


def _readable(assessment: Optional[Mapping[str, Any]], who: str) -> Tuple[Dict[str, Any], Optional[str]]:
    """The assessment settings, less an assessment_id whose ${env:} reference could not be read, and then why no
    cycle may close: nobody can name the assessment it meant, and another scan of the run may report to it."""
    settings = dict(assessment or {})
    unread = settings.pop(UNSET_REFERENCE, None)
    aid = settings.get(ASSESSMENT_ID_FIELD)
    if isinstance(aid, str) and "${" in aid:
        settings[ASSESSMENT_ID_FIELD], unread = None, aid
    return settings, f"the {ASSESSMENT_ID_FIELD} {unread} of {who} could not be read" if unread else None


def _who(name: str, target: Optional[Mapping[str, Any]]) -> str:
    label = target_label(target)
    return f"{name}[{label}]" if label else name


def reports_dir(run_dir: Path) -> Path:
    return Path(run_dir) / ISSUE_REPORTS_DIR


def sidecar_path(run_dir: Path) -> Path:
    return reports_dir(run_dir) / SIDECAR_NAME


def _sha256(path: Path) -> Optional[str]:
    """Hash a report in chunks — a Nessus export can be hundreds of MB."""
    h = hashlib.sha256()
    try:
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
    except OSError as e:
        logger.warning("issue_reports: cannot hash %s (%s)", path.name, e)
        return None
    return h.hexdigest()


def _title(fetcher: Fetcher, result: InvocationResult, filename: str) -> str:
    """Artifact title: the declared one, plus a target identifier for a fanout run.

    Falls back to the filename, which is what the intake endpoint would default to
    anyway, so a fetcher that declares no title still produces something readable.
    """
    base = (fetcher.issue_report.title if fetcher.issue_report else None) or filename
    suffix = target_label(result.target)
    return f"{base} - {suffix}" if suffix else base


def build_record(
    filename: str,
    result: InvocationResult,
    fetcher: Fetcher,
    run_id: str,
    run_dir: Path,
    assessment: Optional[Dict[str, Any]] = None,
    code: Optional[CodeStamp] = None,
) -> dict:
    """One sidecar record. Mirrors envelope.build_metadata field for field, so a
    reader who knows the envelope can read this without a second reference."""
    assessment = assessment or {}
    path = reports_dir(run_dir) / filename
    record = {
        "file": filename,
        "fetcher_name": result.fetcher_name,
        "fetcher_version": result.fetcher_version,
        "category": fetcher.category,
        "run_id": run_id,
        "target": result.target,
        "collected_at": result.completed_at,
        "status": "success" if result.exit_code == 0 else "failed",
        "exit_code": result.exit_code,
        "format": fetcher.output_type,
        "title": _title(fetcher, result, filename),
        "assessment_id": assessment.get(ASSESSMENT_ID_FIELD),
        "assessment_name": assessment.get(ASSESSMENT_NAME_FIELD),
        "close_cycle": assessment.get(CLOSE_CYCLE_FIELD),
        "assessment_type": (
            fetcher.issue_report.assessment_type if fetcher.issue_report else None
        ),
        "sha256": _sha256(path),
        "bytes": path.stat().st_size if path.exists() else None,
    }
    if result.exit_code != 0:
        # Same precedence as the envelope: what the fetcher reported via
        # $FETCHER_STATUS_FILE wins, stderr tail is the fallback.
        error = result.error or (result.stderr[-4000:] if result.stderr else None)
        if error:
            record["error"] = error
        if result.error_code:
            record["error_code"] = result.error_code
    record.update((code or _NO_STAMP).fields())
    return record


def record_outputs(
    result: InvocationResult,
    fetcher: Fetcher,
    run_id: str,
    run_dir: Path,
    assessment: Optional[Dict[str, Any]] = None,
    code: Optional[CodeStamp] = None,
) -> List[dict]:
    """Append this invocation, and any reports it wrote, to the run's sidecar.

    Every invocation is recorded, including one that failed without writing a
    file: "every target in this run succeeded" is what lets the uploader close a
    cycle, and a failed target that left no report would otherwise be invisible.

    Read-modify-write rather than accumulate-in-memory so the index is complete
    on disk after every invocation: a run killed halfway through still leaves an
    uploadable index for what it did collect. Returns the records added.

    `result.outputs` are run-dir-relative (`issue-reports/scan.csv`); anything
    outside the issue-reports directory is ignored, so an issue-report fetcher
    that also writes elsewhere cannot corrupt the index.
    """
    assessment, cannot_close = _readable(assessment, _who(result.fetcher_name, result.target))
    prefix = f"{ISSUE_REPORTS_DIR}/"
    names = [
        name[len(prefix):]
        for name in result.outputs
        if name.startswith(prefix) and Path(name).name not in RESERVED_NAMES
    ]
    added = [
        build_record(name, result, fetcher, run_id, run_dir, assessment, code) for name in names
    ]
    invocation = _invocation(
        result.fetcher_name,
        target=result.target,
        ok=result.exit_code == 0,
        exit_code=result.exit_code,
        files=names,
        assessment=assessment,
        error=result.error if result.exit_code != 0 else None,
    )
    # A report this invocation wrote over holds its rows, not those of the target that recorded it.
    lost = [name[len(prefix):] for name in result.overwritten if name.startswith(prefix)]
    if lost and not cannot_close:
        cannot_close = f"{result.fetcher_name} overwrote {', '.join(lost)}, a report from earlier in this run"
    if not _write_index(run_dir, run_id, added, invocation, cannot_close, lost):
        return []
    return added


def record_failed_entry(
    fetcher: Fetcher,
    run_id: str,
    run_dir: Path,
    error: str,
    assessment: Optional[Dict[str, Any]] = None,
) -> None:
    """Record an issue-report entry that raised before any invocation ran.

    It wrote no file, so it has no report record — but a run it belonged to is
    still incomplete, and the uploader must not close a cycle on the strength of
    the other targets alone.
    """
    assessment, cannot_close = _readable(assessment, fetcher.name)
    _write_index(run_dir, run_id, [], _invocation(
        fetcher.name, target=None, ok=False, exit_code=None, files=[],
        assessment=assessment, error=error,
    ), cannot_close)


def record_skipped(run_dir: Path, skipped: Iterable[Mapping[str, Any]], ran: Iterable[str]) -> None:
    """Complete the run's index once every entry is done, with the scans that did not run.

    Each has entry_key, fetcher_name, target, reason and its assessment settings. `ran`
    names the fetcher of each invocation that should be in the index: one that isn't was
    lost to a failed write, so no cycle may close. A run with no index collected no
    reports, so there is nothing to upload or close.
    """
    path = sidecar_path(run_dir)
    if not path.exists():
        return
    try:
        index = read_index(run_dir) or {}
        lost = Counter(ran) - Counter(inv.get("fetcher_name") for inv in index.get("invocations") or [])
        if lost:
            index.setdefault(CANNOT_CLOSE_FIELD, f"{', '.join(sorted(lost))} ran, but could not be written to {path.name}")
        index[SKIPPED_FIELD] = []
        for scan in skipped:
            settings, cannot_close = _readable(scan, _who(scan["entry_key"], scan["target"]))
            if cannot_close:
                index.setdefault(CANNOT_CLOSE_FIELD, cannot_close)
            index[SKIPPED_FIELD].append(
                {n: settings.get(n) for n in ("entry_key", "fetcher_name", "target", "reason", ASSESSMENT_ID_FIELD)})
        _atomic_write_json(path, index)
    except (OSError, ValueError) as e:
        logger.error("issue_reports: could not complete %s (%s); the cycle will not be closed", path, e)


def _invocation(
    fetcher_name: str,
    *,
    target: Optional[dict],
    ok: bool,
    exit_code: Optional[int],
    files: List[str],
    assessment: Optional[Dict[str, Any]],
    error: Optional[str],
) -> dict:
    assessment = assessment or {}
    entry = {
        "fetcher_name": fetcher_name,
        "target": target,
        "status": "success" if ok else "failed",
        "exit_code": exit_code,
        "files": files,
        "assessment_id": assessment.get(ASSESSMENT_ID_FIELD),
        "close_cycle": assessment.get(CLOSE_CYCLE_FIELD),
    }
    if error:
        entry["error"] = str(error)[-1000:]
    return entry


def _atomic_write_json(path: Path, data: Any) -> None:
    """Write `data` to `path` atomically. A killed run leaves either the old index
    or the new one, never a truncated one."""
    path.parent.mkdir(parents=True, exist_ok=True)
    write_text_atomic(path, json.dumps(data, indent=2, default=str))


def _write_index(run_dir: Path, run_id: str, added: List[dict], invocation: dict,
                 cannot_close: Optional[str] = None, lost: Iterable[str] = ()) -> bool:
    """Read-modify-write the sidecar with this invocation and its reports, less the
    earlier records of the files in `lost`.

    An existing sidecar that cannot be parsed is NOT silently replaced: starting
    fresh would drop the earlier invocations, and a run whose failed targets were
    among them would then look complete and be closed. The unreadable file is kept
    beside it as `_issue_reports.json.corrupt`, a new index is started so this
    invocation's reports are still uploadable, and the index is marked
    `cannot_close` so the uploader processes but never closes the cycle.
    """
    path = sidecar_path(run_dir)
    index: Dict[str, Any] = {
        "schema_version": SIDECAR_SCHEMA_VERSION, "run_id": run_id,
        "reports": [], "invocations": [],
    }
    if path.exists():
        try:
            existing = json.loads(path.read_text())
            if not (isinstance(existing, dict) and isinstance(existing.get("reports"), list)):
                raise ValueError("not an issue-report index (no reports list)")
            index = existing
        except (OSError, ValueError) as e:
            backup = path.with_name(path.name + ".corrupt")
            try:
                os.replace(path, backup)
                kept = f"kept as {backup.name}"
            except OSError:
                kept = "could not be set aside"
            reason = (
                f"the earlier {path.name} was unreadable ({e}) and {kept}; this index "
                f"starts from the next invocation, so it cannot show the whole run "
                f"succeeded"
            )
            logger.error("issue_reports: %s; the cycle will not be closed", reason)
            index[CANNOT_CLOSE_FIELD] = reason

    if cannot_close:
        index.setdefault(CANNOT_CLOSE_FIELD, cannot_close)
    index["schema_version"] = SIDECAR_SCHEMA_VERSION
    # Without case: on macOS and Windows, Prod.csv and prod.csv are one file.
    gone = {name.casefold() for name in lost}
    index["reports"] = [r for r in index.get("reports") or []
                        if str(r.get("file")).casefold() not in gone] + added
    index["invocations"] = list(index.get("invocations") or []) + [invocation]
    try:
        _atomic_write_json(path, index)
    except OSError as e:
        logger.error(
            "issue_reports: could not write %s (%s) — these reports will not be "
            "uploadable until it is rewritten", path, e
        )
        return False
    return True


def read_index(run_dir: Path) -> Optional[dict]:
    """Read a run's sidecar index, or None when the run collected no reports.

    None and an empty `reports` list mean different things to the uploader: no
    index at all is "this run had no issue-report fetchers", which is not an
    error.
    """
    path = sidecar_path(run_dir)
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as e:
        raise ValueError(f"cannot read issue-report index {path}: {e}") from e
    if not isinstance(data, dict) or not isinstance(data.get("reports"), list):
        raise ValueError(f"{path} is not an issue-report index (no reports list)")
    return data

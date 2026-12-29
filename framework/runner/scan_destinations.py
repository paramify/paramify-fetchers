"""Which Paramify assessment a manifest entry's scan report goes to: for a scan that runs, and for
one that does not, so the uploader can keep that assessment's cycle open."""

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
)

from framework.contract import (
    Fetcher,
    ManifestEntry,
    PlatformConfig,
    PlatformSpec,
    TargetInstance,
    platform_for,
)
from framework.issue_reports import (
    ASSESSMENT_FIELDS,
    ASSESSMENT_ID_FIELD,
    assessment_for,
)
from framework.runner.executor import merged_config, secret_env_vars
from framework.targets import resolved_target

LEFT_OUT = "left out by --only"


def entry_assessment(fetcher: Fetcher, entry: ManifestEntry, spec: Optional[PlatformSpec],
                     platform_cfg: Optional[PlatformConfig], secret_vars: FrozenSet[str]) -> Optional[Dict[str, Any]]:
    """An issue-report entry's assessment settings; None for any other kind.

    Injected into no env var: only the uploader needs them. Read off the config the runner
    merges, so the ladder can't drift. An unset assessment_id reference stays as written.
    """
    if not fetcher.is_issue_report:
        return None
    merged = merged_config(fetcher, spec, platform_cfg, entry, secret_vars)
    assessment = {name: merged.values.get(name) for name in ASSESSMENT_FIELDS}
    unset = dict(merged.unset).get(ASSESSMENT_ID_FIELD)
    if unset and assessment[ASSESSMENT_ID_FIELD] is None:
        assessment[ASSESSMENT_ID_FIELD] = f"${{env:{unset}}}"
    return assessment


def skipped_scans(entries: Iterable[ManifestEntry], keys: Mapping[int, str], selected: Sequence[ManifestEntry],
                  skip_reason: Callable[[ManifestEntry], Optional[str]], fetchers: Mapping[str, Fetcher],
                  specs: Mapping[str, PlatformSpec], platforms: Mapping[str, PlatformConfig],
                  secret_vars: FrozenSet[str]) -> List[Dict[str, Any]]:
    """The manifest's scans that the run did not start, one per target, for issue_reports.record_skipped."""
    chosen = {id(e) for e in selected}
    out: List[Dict[str, Any]] = []
    for entry in entries:
        reason = skip_reason(entry) if id(entry) in chosen else LEFT_OUT
        if not reason:
            continue
        fetcher = fetchers.get(entry.use) or _undiscovered(entry.use, platforms)
        assessment = entry_assessment(fetcher, entry, platform_for(fetcher, specs), platform_for(fetcher, platforms),
                                      secret_vars)
        if assessment is None:
            continue
        held = secret_vars | secret_env_vars([fetcher], [], [entry])
        targets: List[Optional[TargetInstance]] = [*entry.targets] or [None]
        for written in targets:
            target = resolved_target(fetcher, written, held)[0].values if written else None
            out.append({"entry_key": keys[id(entry)], "fetcher_name": entry.use, "target": target,
                        "reason": reason, **assessment_for(target, assessment)})
    return out


def _undiscovered(name: str, categories: Iterable[str]) -> Fetcher:
    """A stand-in for a fetcher this install doesn't have, read as a scan: an evidence entry names no
    assessment. Its category comes from its name, which starts with it."""
    category = max((c for c in categories if name.startswith(f"{c}_")), key=len, default=None)
    return Fetcher(
        name=name, version="", description="", category=category, runtime_type="", runtime_entry="",
        runtime_timeout=None, output_type="", output_path="", output_aggregation=None, secrets=[],
        supports_targets=True, target_schema={}, path=Path(), kind="issue_report",
    )

"""Which assessments a manifest's scan reports go to, for the Pipelines page. No widgets here."""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Tuple

from framework.contract import Fetcher
from framework.issue_reports import (
    ASSESSMENT_ID_FIELD,
    ASSESSMENT_NAME_FIELD,
    assessment_for,
)
from framework.runner.manifest_loader import parse_targets
from framework.secret_resolver import view_runtime_value
from framework.targets import resolved_target
from framework.tui import render


def scan_assessments(
    scans: Iterable[Tuple[dict, dict, Optional[Fetcher], Optional[List[dict]]]],
) -> List[Tuple[str, str]]:
    """(id, name, or the id when there is none) for each assessment, once.

    `scans` holds (entry, descriptor, fetcher, merged config) per scan-report entry. The rules
    are the runner's own: the merged config, with a target's own assessment first. A target the
    runner would refuse sends nothing, so it is left out, as is a fetcher that isn't installed.
    A name counts only when it is set in the same place as the id: one from the platform, or on
    a target with no id of its own, can be another assessment's.
    """
    seen: Dict[str, str] = {}
    for entry, _, fetcher, view in scans:
        if fetcher is None:
            continue
        values = {d["name"]: view_runtime_value(d) for d in view or []}
        if not render.assessment_name(view):
            values[ASSESSMENT_NAME_FIELD] = None
        targets = [resolved_target(fetcher, t) for t in parse_targets(entry)]
        sending: List[Dict[str, Any]] = [t.values for t, problems in targets if not problems] if targets else [{}]
        for target in sending:
            if not target.get(ASSESSMENT_ID_FIELD):
                target = {**target, ASSESSMENT_NAME_FIELD: None}
            sent = assessment_for(target, values)
            aid = sent[ASSESSMENT_ID_FIELD]
            if aid and aid not in seen:
                seen[aid] = sent[ASSESSMENT_NAME_FIELD] or aid
    return list(seen.items())

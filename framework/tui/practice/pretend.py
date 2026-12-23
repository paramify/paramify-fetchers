"""Paramify, as the practice run sees it: every evidence set is there, waiting for its first file.

`answers` maps names of framework.api to what stands in for them. The TUI and api.paramify_status look those names up
when they call, so putting them on the module is enough. Everything about a run on disk stays real.
"""

from __future__ import annotations

import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List

from framework import api
from framework import validators as registry
from framework.tui.practice.workspace import ADDRESS

NOT_HERE = "That isn't part of the practice run."
# What needs a real account, checkout or workspace.
REFUSED = ("check_tool", "sync_validators", "list_stacks", "list_channel_owners", "list_assessments", "update_plan",
           "apply_update", "rollback_update", "issues_upload_preflight", "issues_upload_run", "issues_jobs",
           "issues_job_action", "issues_close", "_workspace_get")


def _refuse(*_a: Any, **_k: Any) -> Any:
    raise RuntimeError(NOT_HERE)


class Paramify:
    def __init__(self, root: Path, pace: float = 0.3) -> None:
        self.root, self.pace = root, pace
        checks = registry.discover_validators(root).values()
        self.names: Dict[str, str] = {f.evidence_set.reference_id: f.evidence_set.name
                                      for f in api.discover(root)["fetchers"].values() if f.evidence_set}
        self.checks: Dict[str, List[dict]] = {
            ref: [{"id": v.key, "name": v.name, "type": "", "pair_id": ""} for v in checks if ref in v.evidence_sets]
            for ref in self.names}
        self.files: Dict[str, List[dict]] = {}  # reference id -> artifacts, newest first

    def list_evidence_sets(self, base_url: Any = None) -> List[dict]:
        return [{"id": ref, "reference_id": ref, "name": name, "description": "", "instructions": "", "automated": True,
                 "frequency": None, "artifact_count": len(self.files.get(ref, [])), "validators": self.checks[ref]}
                for ref, name in self.names.items()]

    def list_artifacts(self, evidence_set_id: str) -> List[dict]:
        return list(self.files.get(evidence_set_id, []))

    def scripts_sync(self, root: Path, config_path: Any = None, *, dry_run: bool = False, include: Any = None,
                     on_event: Any = None, **_: Any) -> dict:
        """Every script is there already."""
        for name in sorted(include or ()):
            if on_event:
                on_event({"event": "sync_item", "fetcher": name, "outcome": "would_noop" if dry_run else "noop"})
        return {"created": 0, "updated": 0, "associated": 0, "errors": 0, "ok": True}

    def upload_run(self, run_dir: Any, root: Path, *_a: Any, on_event: Any = None, **_k: Any) -> dict:
        """The real dry run decides what would go; that is then "sent"."""
        tell = on_event or (lambda ev: None)
        plan: List[dict] = []
        _dry_run(run_dir, root, dry_run=True, on_event=plan.append)
        files = [ev for ev in plan if ev.get("event") == "upload_file"]
        base = {"run_dir": str(run_dir), "base_url": ADDRESS, "dry_run": False, "files": len(files)}
        tell({"event": "upload_start", **base})
        sent = 0
        for ev in files:
            if ev["outcome"] == "would_upload":
                time.sleep(self.pace)
                self._receive(ev["reference_id"], ev["file"])
                sent, ev = sent + 1, {**ev, "outcome": "uploaded", "reason": None}
            tell(ev)
        done = {**base, "uploaded": sent, "skipped_duplicate": 0, "errors": 0, "ok": True, "entries": {}}
        tell({"event": "upload_complete", **done})
        return done

    def plan_upload(self, run_dir: Any, root: Path, *a: Any, online: bool, **k: Any) -> Any:
        """The real plan made offline, with what it could not know filled in."""
        plan = _plan(run_dir, root, *a, online=False, **k)
        for act in plan.actions:
            act.summary = act.summary.replace(": state unknown (offline)", " exists").replace(
                " (routing unknown offline)", "")
        return plan

    def _receive(self, ref: str, name: str) -> None:
        now = datetime.now(timezone.utc)
        self.files.setdefault(ref, []).insert(0, {
            "id": f"{ref}-{now.timestamp()}", "title": name, "file_name": name, "file_type": "application/json",
            "is_url": False, "created_at": now.isoformat(), "created_by": "practice", "download_url": "",
            "effective_date": now.date().isoformat(),
            "validators": [{"id": v["id"], "name": v["name"], "result": "PASS"} for v in self.checks.get(ref, [])]})


_dry_run, _plan = api.upload_run, api.plan_upload  # the real ones, before anything stands in for them


def answers(root: Path, pace: float = 0.3) -> Dict[str, Callable]:
    p = Paramify(root, pace)
    return {
        **dict.fromkeys(REFUSED, _refuse),
        "update_notice": lambda root: None,
        "find_tools": lambda root, **_: {"workspace": ADDRESS, "found": {"okta": ["Okta Workforce Identity"]}, "unmatched": []},
        "list_capabilities": lambda base_url=None: [],
        "list_evidence_sets": p.list_evidence_sets,
        "list_artifacts": p.list_artifacts,
        "scripts_sync": p.scripts_sync,
        "plan_upload": p.plan_upload,
        "upload_run": p.upload_run,
    }

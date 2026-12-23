"""Paramify, as the practice run sees it: an empty workspace that fills as you go.

`answers` maps names of framework.api to what stands in for them. The TUI and api.paramify_status look those names up
when they call, so putting them on the module is enough. Everything about a run on disk stays real.
"""

from __future__ import annotations

import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Set

from framework import api
from framework import validators as registry
from framework.tui.practice.workspace import ADDRESS

NOT_HERE = "That isn't part of the practice run."
# What needs a real account, checkout or workspace.
REFUSED = ("check_tool", "list_stacks", "list_channel_owners", "list_assessments", "update_plan",
           "apply_update", "rollback_update", "issues_upload_preflight", "issues_upload_run", "issues_jobs",
           "issues_job_action", "issues_close", "_workspace_get")


def _refuse(*_a: Any, **_k: Any) -> Any:
    raise RuntimeError(NOT_HERE)


class Paramify:
    """An empty workspace: the scripts sync makes the evidence sets, the validators sync the checks on them, and a check
    looks at each file as it arrives."""

    def __init__(self, root: Path, pace: float = 0.3) -> None:
        self.root, self.pace = root, pace
        self.fetchers = api.discover(root)["fetchers"]
        self.registry = registry.discover_validators(root)
        self.names = {f.evidence_set.reference_id: f.evidence_set.name for f in self.fetchers.values() if f.evidence_set}
        self.sets: Dict[str, List[dict]] = {}  # the evidence sets there are, each with its files, newest first
        self.scripts: Set[str] = set()  # the fetchers whose script is there
        self.checks: Dict[str, Set[str]] = {}  # validator key -> the sets it is paired with

    def list_evidence_sets(self, base_url: Any = None) -> List[dict]:
        return [{"id": ref, "reference_id": ref, "name": self.names[ref], "description": "", "instructions": "",
                 "automated": True, "frequency": None, "artifact_count": len(files),
                 "validators": [{"id": v.key, "name": v.name, "type": "", "pair_id": ""} for v in self._on(ref)]}
                for ref, files in self.sets.items()]

    def _on(self, ref: str) -> List[Any]:
        return [self.registry[key] for key, refs in self.checks.items() if ref in refs]

    def list_artifacts(self, evidence_set_id: str) -> List[dict]:
        return list(self.sets.get(evidence_set_id, []))

    def scripts_sync(self, root: Path, config_path: Any = None, *, dry_run: bool = False, include: Any = None,
                     on_event: Any = None, **_: Any) -> dict:
        new = 0
        for name in sorted(include or ()):
            ref = self.fetchers[name].evidence_set.reference_id
            outcome = "noop" if name in self.scripts else "create"
            if outcome == "create" and not dry_run:
                time.sleep(self.pace)
                self.scripts.add(name)
                self.sets.setdefault(ref, [])
                new += 1
            if on_event:
                on_event({"event": "sync_item", "fetcher": name, "reference_id": ref,
                          "outcome": f"would_{outcome}" if dry_run else outcome})
        done = {"created": new, "updated": 0, "associated": new, "errors": 0, "ok": True}
        if on_event:
            on_event({"event": "sync_complete", **done})
        return done

    def sync_validators(self, root: Path, manifest_path: Any = None, *_a: Any, dry_run: bool = False, on_event: Any = None,
                        **_: Any) -> dict:
        uses = {e["use"] for e in api.read_manifest(manifest_path)["run"].get("fetchers") or []}
        scope = {f.evidence_set.reference_id for name, f in self.fetchers.items() if name in uses and f.evidence_set}
        created = paired = 0
        for v in self.registry.values():
            if not scope & set(v.evidence_sets):
                continue
            there = v.key in self.checks
            missing = sorted((scope & set(v.evidence_sets) & set(self.sets)) - self.checks.get(v.key, set()))
            if dry_run:
                ev = {"outcome": "would_skip_exists" if there else "would_create", "would_pair": missing if there else []}
            else:
                time.sleep(self.pace)
                self.checks.setdefault(v.key, set()).update(missing)
                created, paired = created + (not there), paired + len(missing)
                ev = {"outcome": "skipped_exists" if there else "created", "paired": missing}
            if on_event:
                on_event({"event": "sync_validator", "key": v.key, **ev})
        done = {"created": created, "updated": 0, "associated": paired, "errors": 0, "ok": True}
        if on_event:
            on_event({"event": "sync_complete", **done})
        return done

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
                self._receive(ev["reference_id"], Path(run_dir) / ev["file"])
                sent, ev = sent + 1, {**ev, "outcome": "uploaded", "reason": None}
            tell(ev)
        done = {**base, "uploaded": sent, "skipped_duplicate": 0, "errors": 0, "ok": True, "entries": {}}
        tell({"event": "upload_complete", **done})
        return done

    def plan_upload(self, run_dir: Any, root: Path, *a: Any, online: bool, **k: Any) -> Any:
        """The real plan made offline, with what it could not know filled in."""
        plan = _plan(run_dir, root, *a, online=False, **k)
        for act in plan.actions:
            act.summary = act.summary.replace(" (routing unknown offline)", "")
            if act.provider == "evidence_sets":
                there = act.key in self.sets
                act.verb = "noop" if there else "create"
                act.summary = f"evidence set {act.key} exists" if there else f"create evidence set {act.key}"
        return plan

    def _receive(self, ref: str, file: Path) -> None:
        now, text, name = datetime.now(timezone.utc), file.read_text(), file.name
        self.sets.setdefault(ref, []).insert(0, {
            "id": f"{ref}-{now.timestamp()}", "title": name, "file_name": name, "file_type": "application/json",
            "is_url": False, "created_at": now.isoformat(), "created_by": "practice", "download_url": "",
            "effective_date": now.date().isoformat(),
            "validators": [{"id": v.key, "name": v.name, "result": _verdict(v, text)} for v in self._on(ref)]})


def _verdict(validator: Any, text: str) -> str:
    """Only the practice's own checks are really made. They count matches; the others need JavaScript, and pass."""
    if not validator.key.startswith("practice_"):
        return "PASS"
    found = re.search(validator.regex, text) is not None
    return "PASS" if found == (validator.role == "completeness") else "FAIL"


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
        "sync_validators": p.sync_validators,
        "plan_upload": p.plan_upload,
        "upload_run": p.upload_run,
    }

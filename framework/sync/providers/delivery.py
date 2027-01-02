"""Deliver each manifest entry's files as one batch per run: the plan side.

For each entry, in this order (the first refusal ends the entry):

1. channel: by the evidence set's channels and the entry's stack;
2. artifact request on that channel: the current one, else the latest past one;
3. batch: this entry's batch for this run is found anywhere on the evidence
   set, through one artifacts query by file name, so a second upload of a run
   skips or resumes it, even after the cycle rolled over, and never makes
   another. A file that a submitted or approved batch of this run does not
   have is reported dropped, never as already delivered. A rejected batch of
   this run refuses the entry: a re-upload never resends what a person
   rejected. A file of this run that the pre-batch uploader already sent (an
   artifact with no batch) is left out; when every file was, the entry is a
   no-op. A pipeline entry sends such a file again in its batch, with a
   warning: a direct upload built nothing. A pipeline entry on a set with
   validators is refused, unless this run's batch is already submitted or
   approved (then it is a no-op).

An entry is sent direct (the route before batches: no batch, no submit) when
the workspace has no batches or the entry says `delivery: direct`; then it
reads no artifact requests and no batches. It is also sent direct when step 2
finds no request and `no_request` is `direct`. A direct entry keeps step 1,
and sends only the files of this run that are not on the set yet.

The rules live in `delivery_routing` as pure functions; `diff` composes them.

Apply, per `deliver` action: re-check that a new batch's request is still
current (else re-plan the entry once; a re-plan can send it direct), create the batch and record its id at
once (or resume), upload each missing file, drop a file on a permanent
failure and hold the batch OPEN on a temporary one, submit only when nothing
is held, and read the batch back. A direct action uploads each missing file
straight onto the set, with the routed channel's id, through the same per-file
loop; a held file is sent by the next upload of the run. It has no batch, so
no request re-check, no submit and no read-back.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from framework.clock import utc_now
from framework.paramify.client import ApiError, ErrorKind
from framework.paramify.resources import (
    Artifact,
    ArtifactRequest,
    Batch,
    Channel,
    EvidenceSet,
    Reader,
    Stack,
)
from framework.paramify.version import Capability
from framework.sync.model import UNKNOWN, Action, Outcome, Ref, SyncContext
from framework.sync.providers.delivery_routing import (
    DONE,
    PIPELINE_DIRECT,  # noqa: F401  (defined beside pipeline_refusal; re-exported here with the other copy)
    DirectRoute,
    Refusal,
    ahead_in_line,
    attribute,
    delivered_before_batches,
    delivered_files,
    own_batch_ids,
    pipeline_refusal,
    rejected,
    resolve_channel,
    resolve_request,
    stack_drift,
    stack_name,
)
from framework.sync.providers.desired import (
    DeliveryFile,
    EntryDesired,
    artifact_content,
    desired_from_run,
    is_enveloped,
)
from framework.sync.state import RunState

EVIDENCE_LEVEL_WARNING = "evidence-level batch: does not count toward the solution capability"
ALL_DROPPED = "every file was dropped"
BEFORE_BATCHES = "already delivered before batches"
PIPELINE_BATCHES_OFF = "this workspace has no batches, so the pipeline file goes direct, the pre-batch way"
PIPELINE_MANUAL = "{batch} approves MANUAL; the {type} pipeline waits for someone to approve it"
PIPELINE_RUNS = " → pipeline runs"
PIPELINE_RUNS_IF_THEY_PASS = " → pipeline runs only if they pass"
# A validator on a pipeline set does not stop the upload, but the plan says what it can do.
PIPELINE_VALIDATORS_HOLD = ("{ref} has {n} validator(s) ({names}); {batch} approves only when they pass, "
                            "and validators can FAIL on a large pipeline file")
PIPELINE_VALIDATORS_FAIL = ("{ref} has {n} validator(s) ({names}); they can FAIL on a large pipeline file, "
                            "and a FAIL counts against the solution capability")
PIPELINE_RESEND = "{n} file(s) of this run went direct before; sending them again in a batch so the pipeline runs"
WAF_BLOCKED = "blocked by the production WAF"
PIPELINE_DIRECT_SENT = "sent direct: this workspace has no batches; the pipeline runs the pre-batch way"
BATCHES_OFF = "batches are off for this workspace"
DELIVERY_DIRECT = "delivery: direct"
DIRECT = "DIRECT"  # the payload target of an entry sent direct
_BATCH_TARGETS = ("ARTIFACT_REQUEST", "EVIDENCE")
_FAILING = ("FAIL", "ERROR")
# The statuses of the batches that hold up later ones in their line.
_LINE_STATUSES = ("OPEN", "SUBMITTED", "REJECTED")
# The batches ahead in the line that a warning names one by one.
_LINE_NAMED = 3
# How far along a batch is: a status read back never moves a batch backwards.
_STATUS_RANK = {"OPEN": 0, "REJECTED": 0, "SUBMITTED": 1, "APPROVED": 2}
# The longest createdAt window the artifacts read lists day by day; an older run reads without one.
MAX_CREATED_SPAN_DAYS = 31


def delivery_mode(target: Any) -> Optional[str]:
    """How an entry with this payload target is sent: "direct", "batch", or None (never routed)."""
    if target == DIRECT:
        return "direct"
    return "batch" if target in _BATCH_TARGETS else None


def created_window(collected_on: Optional[date], today: date) -> Optional[List[date]]:
    """Each day from the day before the run started to tomorrow, or None (no date filter).

    A day of margin each side covers the gap between UTC and the workspace's day.
    """
    if collected_on is None:
        return None
    start, end = collected_on - timedelta(days=1), today + timedelta(days=1)
    span = (end - start).days
    if span < 0 or span > MAX_CREATED_SPAN_DAYS:
        return None
    return [start + timedelta(days=n) for n in range(span + 1)]


@dataclass
class EntryObserved:
    """What observe read for one entry. `evidence` is None when the set does not exist yet."""

    evidence: Optional[EvidenceSet]
    stacks: List[Stack] = field(default_factory=list)
    requests: List[ArtifactRequest] = field(default_factory=list)
    current_ids: Set[str] = field(default_factory=set)
    batches: List[Batch] = field(default_factory=list)
    artifacts: Dict[str, List[Artifact]] = field(default_factory=dict)  # batch id -> artifacts
    # This run's files the pre-batch uploader already sent (their artifacts have no batch).
    before_batches: List[str] = field(default_factory=list)
    # This entry's artifacts on the set, from the read by file name (any run, any batch).
    found: List[Artifact] = field(default_factory=list)
    # The set's batches that are not approved: open, submitted or rejected. Paramify
    # approves a batch only after every earlier one in its line (see `ahead_in_line`).
    queue: List[Batch] = field(default_factory=list)


@dataclass(frozen=True)
class _Route:
    channel: Optional[Channel]
    request: Optional[ArtifactRequest]  # None: deliver on the evidence set
    warning: Optional[str]
    direct_reason: Optional[str] = None  # set: send direct, not in a batch


@dataclass
class _Delivered:
    """What apply did for one entry; `result` is the outcome's JSON."""

    batch_id: Optional[str] = None
    batch_reference: Optional[str] = None
    status: Optional[str] = None
    approval: str = ""
    uploaded: List[str] = field(default_factory=list)
    already_present: List[str] = field(default_factory=list)
    dropped: List[Dict[str, str]] = field(default_factory=list)  # {name, reason}
    held: List[str] = field(default_factory=list)
    validators_failed: List[str] = field(default_factory=list)
    # The batches ahead in the line that keep this SUBMITTED batch from approval.
    waiting_behind: List[str] = field(default_factory=list)
    mode: Optional[str] = "batch"  # or "direct" (no batch, no submit), or None (never routed)
    pipeline_type: Optional[str] = None  # set for a pipeline entry

    def result(self, state: str) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "state": state, "batch_id": self.batch_id, "batch_reference": self.batch_reference,
            "status": self.status, "uploaded": list(self.uploaded), "already_present": list(self.already_present),
            "dropped": [dict(d) for d in self.dropped], "validators_failed": list(self.validators_failed),
            "mode": self.mode, "waiting_behind": list(self.waiting_behind),
        }
        if self.pipeline_type:
            # Direct: no batch, so "approved" does not apply (None, not False).
            out["pipeline"] = {"type": self.pipeline_type,
                               "approved": None if self.mode == "direct" else self._approved}
        return out

    @property
    def _approved(self) -> bool:
        """Whether the batch is approved, or will be with no one reviewing it.

        A batch approved on submission can read back SUBMITTED for a moment after
        the submit (see the read-back in apply); Paramify approves it on its own,
        so the pipeline runs and no one needs telling to approve it.
        """
        if self.status == "APPROVED":
            return True
        return (self.status == "SUBMITTED" and self.approval == "SUBMISSION" and not self.validators_failed
                and not self.waiting_behind)

    @property
    def name(self) -> str:
        return self.batch_reference or self.batch_id or "the batch"


def _route(entry: EntryDesired, obs: EntryObserved, today: date, direct: Optional[str]) -> _Route | Refusal:
    """Steps 1 and 2: channel, then artifact request. A set that does not exist yet has no channels.

    `direct` (a reason) skips step 2: the entry is sent direct on the routed channel.
    """
    if obs.evidence is None:
        return _Route(None, None, None, direct)
    channel = resolve_channel(entry, obs.evidence, obs.stacks)
    if isinstance(channel, Refusal):
        return channel
    if direct is not None:
        return _Route(channel, None, None, direct)
    if channel is None:
        return _Route(None, None, None)
    request = resolve_request(entry, channel, obs.requests, obs.current_ids, today)
    if isinstance(request, DirectRoute):
        return _Route(channel, None, f"{request.reason}; sent direct, as before batches", request.reason)
    if isinstance(request, Refusal):
        return request
    if request is None:
        return _Route(channel, None, EVIDENCE_LEVEL_WARNING)
    late = None if request.id in obs.current_ids else (
        f"late submission to {request.reference_id} (due {request.due_date.isoformat()})")
    return _Route(channel, request, late)


def _batch_target(
    mine: Batch, channel: Optional[Channel], obs: EntryObserved
) -> Tuple[Optional[ArtifactRequest], Optional[str], Optional[str]]:
    """(request, request id, warning) for this run's batch where it already is."""
    ar_id = mine.artifact_request_id
    if ar_id is None:
        return None, None, EVIDENCE_LEVEL_WARNING
    known = next((r for r in obs.requests
                  if r.id == ar_id and (channel is None or r.channel_id == channel.id)), None)
    if ar_id in obs.current_ids:
        return known, ar_id, None
    if known is None:
        return None, ar_id, f"resuming {mine.reference_id} on an earlier artifact request"
    return known, ar_id, f"late submission to {known.reference_id} (due {known.due_date.isoformat()})"


def _age(arts: List[Artifact], today: date) -> str:
    dates = []
    for a in arts:
        try:
            dates.append(date.fromisoformat(a.created_at[:10]))
        except ValueError:
            continue
    return f"open {_count((today - min(dates)).days, 'day')}" if dates else "age unknown"


_UNTIL = {
    "OPEN": "submitted and approved, or deleted",
    "REJECTED": "resubmitted and approved, or deleted; a rejection does not release it",
}


def _line_warnings(ahead: List[Batch], line: str, earlier_runs: Dict[str, str],
                   artifacts: Dict[str, List[Artifact]], today: date) -> List[str]:
    """One warning per batch ahead in the line (an open one of this entry's earlier runs gives its run and age)."""
    out = []
    for b in ahead[:_LINE_NAMED]:
        detail = b.status
        if b.id in earlier_runs:
            detail += f", from run {earlier_runs[b.id]}, {_age(artifacts.get(b.id) or [], today)}"
        until = _UNTIL.get(b.status, "approved or deleted")
        out.append(f"{b.reference_id} ({detail}) is ahead of this batch on {line}: "
                   f"Paramify holds this batch until {b.reference_id} is {until}")
    rest = ahead[_LINE_NAMED:]
    if rest:
        named = ", ".join(b.reference_id for b in rest[:10]) + (", …" if len(rest) > 10 else "")
        out.append(f"{len(ahead)} batches are ahead of this batch on {line} and not approved; "
                   f"{len(rest)} more: {named}")
    return out


def _count(n: int, noun: str) -> str:
    return f"{n} {noun}" if n == 1 else f"{n} {noun}s"


def _run_batches(e: EntryDesired, obs: EntryObserved) -> List[str]:
    """This run's batches of the entry that a direct upload leaves as they are: reference, else id.

    A batch observe read and found SUBMITTED or APPROVED is left out.
    """
    ids = own_batch_ids(obs.found, e)
    if e.recorded_batch_id and e.recorded_batch_id not in ids:
        ids.append(e.recorded_batch_id)
    known = {b.id: b for b in obs.batches}
    return [known[i].reference_id if i in known and known[i].reference_id else i
            for i in ids if not (i in known and known[i].status in DONE)]


def _delivered_run(e: EntryDesired, obs: EntryObserved) -> bool:
    """This run's batch of the entry is submitted or approved: the run is delivered."""
    mine = attribute(obs.batches, obs.artifacts, e).mine
    return mine is not None and mine.status in DONE


def _file_json(f: DeliveryFile) -> Dict[str, Any]:
    return {"path": str(f.path), "original_file_name": f.original_file_name, "title": f.title, "note": f.note,
            "effective_date": f.effective_date, "pipeline": f.pipeline}


def _batch_meta(meta: Dict[str, Any]) -> Dict[str, Any]:
    """The artifact meta for the batch route, whose `effectiveDate` is a date only.

    The direct route takes the whole `collected_at` timestamp, as the pre-batch
    uploader sent it. The batch route accepts only `YYYY-MM-DD` and refuses
    anything else with a 400, which would drop every file. So it gets the UTC
    date of that timestamp, or today's UTC date when the timestamp is unreadable.
    """
    when = str(meta.get("effectiveDate") or "")
    try:
        day = datetime.fromisoformat(when.replace("Z", "+00:00")).astimezone(timezone.utc).date()
    except ValueError:
        day = datetime.now(timezone.utc).date()
    return {**meta, "effectiveDate": day.isoformat()}


# How a new batch is approved, as the plan says it (the entry's `approval`).
_APPROVAL_TEXT = {
    "SUBMISSION": "approved on submit",
    "SUBMISSION_WITH_PASSING_VALIDATORS": "approved when its validators pass",
    "MANUAL": "reviewed in the app",
}


def _create_batch(resources: Any, ar_id: Optional[str], ev_id: str,
                  when_to_approve: Optional[str], *,
                  allow_approval_fallback: bool = True) -> Tuple[Batch, Optional[str]]:
    """Create the batch with its approval; returns it and a note when the approval could not be set.

    Each new batch gets the entry's `approval` (default SUBMISSION), not the
    evidence set's. An API from before POST /batches took `whenToApprove`
    refuses the key with a 400; the batch is then made without it, and copies
    the set's setting, as it did before.
    """
    target = {"artifact_request_id": ar_id} if ar_id else {"evidence_id": ev_id}
    if not when_to_approve:
        return resources.create_batch(**target), None
    try:
        return resources.create_batch(**target, when_to_approve=when_to_approve), None
    except ApiError as exc:
        if (not allow_approval_fallback or exc.status != 400 or "Unrecognized key" not in exc.message
                or "whenToApprove" not in exc.message):
            raise
    made = resources.create_batch(**target)
    return made, (f"this workspace's API cannot set a batch's approval, so {made.reference_id} "
                  f"uses the evidence set's ({made.when_to_approve or 'unknown'}), not {when_to_approve}")


# ---- provider -------------------------------------------------------------- #

class _RequestClosed(Exception):
    """The planned request stopped being the current open request."""


class DeliveryProvider:
    name: str = "delivery"
    runs_after: tuple[str, ...] = ("evidence_sets", "validators")

    def __init__(
        self,
        run_state: Optional[RunState] = None,
        today: Callable[[], date] = date.today,
        on_event: Optional[Callable[[dict], None]] = None,
        capability: Optional[Capability] = None,
        current_request_only: bool = False,
    ) -> None:
        self._run_state = run_state
        self._capability = capability  # None: batches are assumed (offline)
        self._current_request_only = current_request_only
        self._today = today
        self._on_event = on_event
        self._payload_mode = "envelope"
        self.entries: Dict[str, EntryDesired] = {}  # by entry key, for apply's re-plan

    # -- desired ---------------------------------------------------------- #
    def desired(self, ctx: SyncContext) -> list:
        mode = ctx.upload_cfg.get("artifact_payload", "envelope")
        if mode not in ("envelope", "payload"):
            raise ValueError(f"artifact_payload must be 'envelope' or 'payload', got {mode!r}")
        self._payload_mode = mode
        entries = desired_from_run(
            ctx.run_dir, ctx.upload_cfg, stack_override=ctx.stack_override, only_file=ctx.only_file,
            owner_override=ctx.owner_override,
        ) if ctx.run_dir is not None else []
        self.entries = {e.entry_key: e for e in entries}
        return entries

    def _mode_for(self, pipeline: bool) -> str:
        """A pipeline file is always the envelope: Paramify's pipeline reads `payload.data` from it."""
        return "envelope" if pipeline else self._payload_mode

    def _read(self, path: Path, pipeline: bool) -> bytes:
        mode = self._mode_for(pipeline)
        # The payload mode is `_content`'s default, so only an override is passed.
        return self._content(path) if mode == self._payload_mode else self._content(path, mode)

    def _content(self, path: Path, mode: Optional[str] = None) -> bytes:
        """The bytes an upload of `path` sends, in `mode` (default: this run's payload mode). Raises OSError."""
        mode = mode or self._payload_mode
        raw = path.read_bytes()
        try:
            envelope = json.loads(raw)
        except ValueError:
            return raw
        return artifact_content(envelope, mode) if is_enveloped(envelope) else raw

    def _split(self, entry: EntryDesired) -> Tuple[List[DeliveryFile], List[Dict[str, str]]]:
        """(sendable files, skipped files).

        Every sendable file is sent. A file the production WAF refuses is
        dropped when the upload gets the 403 (see `_send_files`), not guessed
        at here: the upload routes are exempt from the WAF's body rules.
        """
        files: List[DeliveryFile] = []
        skipped: List[Dict[str, str]] = []
        for f in entry.files:
            if f.skip_reason:
                skipped.append({"original_file_name": f.original_file_name, "reason": f.skip_reason,
                                "kind": f.skip_kind})
            else:
                files.append(f)
        return files, skipped

    def _direct_reason(self, entry: EntryDesired) -> Optional[str]:
        """Why this entry is sent direct before any request routing, or None."""
        if self._capability is not None and not self._capability.batches:
            return BATCHES_OFF
        if entry.delivery == "direct" and not entry.pipeline:  # a pipeline entry is refused instead
            return DELIVERY_DIRECT
        return None

    # -- observe ---------------------------------------------------------- #
    def observe(self, desired: list, reader: Any) -> dict:
        if reader is None:
            return {e.entry_key: UNKNOWN for e in desired}
        # Same refs, same order as the evidence_sets provider, so the reader's memo answers.
        refs = list(dict.fromkeys(
            e.reference_id for e in desired if e.reference_id and any(f.skip_reason is None for f in e.files)
        ))
        sets = reader.evidence_by_reference(refs) if refs else {}
        return {
            e.entry_key: self._observe_entry(e, sets.get(e.reference_id), reader)
            for e in desired
            if self._split(e)[0]
        }

    def _observe_entry(self, e: EntryDesired, ev: Optional[EvidenceSet], reader: Any) -> EntryObserved:
        obs = EntryObserved(evidence=ev)
        if e.stack or (ev is not None and len(ev.channels) > 1):
            obs.stacks = reader.stacks()
        if ev is None:
            return obs  # created in this run: no batches yet
        # This run's batch, wherever it is (the cycle may have rolled over since
        # the last upload): one query by this entry's file names, then only the
        # batches those artifacts name. Reads stay flat as the set's history grows.
        # It runs before routing: a run sent before batches existed needs no route.
        names = [f.original_file_name for f in e.files if f.skip_reason is None]
        # No names would make the filter vanish and read the whole set's artifacts.
        window = created_window(e.collected_on, self._today())
        found = reader.artifacts(ev.id, original_file_names=names, created_on=window) if names else []
        obs.found = found
        obs.before_batches = delivered_before_batches(found, e)
        if self._direct_reason(e) is not None:
            return obs  # direct: no artifact requests, no batches
        channel = resolve_channel(e, ev, obs.stacks)
        if isinstance(channel, Refusal):
            return obs
        target: Optional[ArtifactRequest] = None
        if channel is not None:
            obs.requests = reader.artifact_requests(ev.id)
            obs.current_ids = {
                r.id for r in reader.artifact_requests(ev.id, current=True)
                if not self._current_request_only or (r.status == "OPEN" and r.evidence_id == ev.id)
            }
            request = resolve_request(e, channel, obs.requests, obs.current_ids, self._today())
            if isinstance(request, (Refusal, DirectRoute)):
                return obs  # refused, or sent direct: no batches to read
            target = request
        candidates = own_batch_ids(found, e)
        if e.recorded_batch_id and e.recorded_batch_id not in candidates:
            candidates.append(e.recorded_batch_id)  # may still have no artifacts
        for bid in candidates:
            try:
                b = reader.batch(bid)
            except ApiError as exc:
                if exc.kind is not ErrorKind.MISSING:
                    raise
                continue  # a stale id, e.g. from a run uploaded to another workspace
            if b.evidence_id == ev.id:
                obs.batches.append(b)
                obs.artifacts[b.id] = [a for a in found if a.batch_id == b.id]
        # The line: the set's batches that are not approved, one read per status, so
        # reads stay flat as approved history grows.
        obs.queue = [b for status in _LINE_STATUSES for b in reader.batches(evidence_id=ev.id, status=status)]
        # Other runs' open batches on the chosen target, for attribution.
        target_id = target.id if target is not None else None
        open_here = [b for b in obs.queue if b.status == "OPEN" and b.artifact_request_id == target_id]
        for b in open_here:
            if b.id not in obs.artifacts:
                obs.batches.append(b)
            obs.artifacts[b.id] = reader.artifacts(ev.id, batch_id=b.id)
        return obs

    # -- diff ------------------------------------------------------------- #
    def diff(self, desired: list, observed: dict) -> List[Action]:
        today = self._today()
        return [self._plan_entry(e, observed.get(e.entry_key, UNKNOWN), today) for e in desired]

    def _plan_entry(self, e: EntryDesired, obs: Any, today: date) -> Action:
        files, skipped = self._split(e)
        payload: Dict[str, Any] = {
            "entry_key": e.entry_key, "reference_id": e.reference_id, "evidence_id": None, "target": None, "artifact_request_id": None,
            "planned_current": False, "resume_batch_id": None,
            "files": [_file_json(f) for f in files], "skipped": skipped,
            "pipeline": e.pipeline,
        }

        def action(verb: Any, summary: str, **kw: Any) -> Action:
            return Action(id=f"{self.name}/{e.entry_key}", provider=self.name, key=e.entry_key,
                          verb=verb, summary=summary, payload=payload, **kw)

        if not files:
            return action("noop", f"nothing to send: {_count(len(skipped), 'file')} skipped")
        refusal = pipeline_refusal(e)
        if refusal is not None:
            return action("refuse", refusal.message, fix=refusal.fix)
        if obs is UNKNOWN:
            payload.update(evidence_id=UNKNOWN, target=UNKNOWN)
            return action(
                "deliver", f"deliver {_count(len(files), 'file')} to {e.reference_id} (routing unknown offline)",
                changes={"stack": UNKNOWN, "channel": UNKNOWN, "target": UNKNOWN},
            )

        warnings = [w for w in (stack_drift(e, obs.stacks),) if w]
        sendable = len(files)
        direct = self._direct_reason(e)
        if e.pipeline and direct == BATCHES_OFF:
            warnings.append(PIPELINE_BATCHES_OFF)
        route = _route(e, obs, today, direct)
        # A direct entry counts the files sent before batches as on the set (below). A
        # batch entry leaves them out first, so the no-op comes ahead of a refusal.
        # A pipeline entry sends them again in its batch: a direct upload built nothing.
        goes_direct = direct is not None or (not isinstance(route, Refusal) and route.direct_reason is not None)
        earlier = [f.original_file_name for f in files if f.original_file_name in obs.before_batches]
        resend: List[str] = []
        if earlier and not goes_direct and e.pipeline:
            resend = earlier
        elif earlier and not goes_direct:
            payload["before_batches"] = earlier
            if len(earlier) == len(files):
                return action("noop", f"{BEFORE_BATCHES} ({_count(len(files), 'file')})", warnings=warnings)
            files = [f for f in files if f.original_file_name not in earlier]
            payload["files"] = [_file_json(f) for f in files]
        if isinstance(route, Refusal):
            return action("refuse", route.message, fix=route.fix, warnings=warnings)
        channel = route.channel
        named = stack_name(channel.stack_id, obs.stacks) if channel else None
        if route.direct_reason is not None:
            if route.warning:
                warnings.append(route.warning)
            warnings += [f"this run's batch {name} stays open; its files count as delivered, "
                         "and the direct upload does not submit it" for name in _run_batches(e, obs)]
            on_set = delivered_files(obs.found, e)
            missing = [f for f in files if f.original_file_name not in on_set]
            payload.update(
                evidence_id=obs.evidence.id if obs.evidence is not None
                else Ref(f"evidence_sets/{e.reference_id}", "id"),
                target=DIRECT, channel_id=channel.id if channel else None,
                direct_reason=route.direct_reason, files=[_file_json(f) for f in missing],
            )
            direct_changes: Dict[str, Any] = {
                "stack": {"id": channel.stack_id, "name": named} if channel else None,
                "channel": channel.reference_id if channel else None,
                "target": DIRECT,
            }
            if not missing:
                return action("noop", f"already delivered ({_count(sendable, 'file')})",
                              changes=direct_changes, warnings=warnings)
            on = f"channel {channel.reference_id}" if channel else "no channel"
            return action(
                "deliver",
                f"deliver {_count(len(missing), 'file')} to {e.reference_id} direct ({on}): {route.direct_reason}",
                changes=direct_changes, warnings=warnings,
            )
        attribution = attribute(obs.batches, obs.artifacts, e)
        mine = attribution.mine
        route_ar = route.request.id if route.request else None
        request, ar_id, target_warning = route.request, route_ar, route.warning
        if mine is not None and mine.artifact_request_id != route_ar:
            # This run's batch is on another target: it stays there.
            request, ar_id, target_warning = _batch_target(mine, channel, obs)
            if mine.status in DONE:
                target_warning = None
        if self._current_request_only and route.request is not None and channel is not None:
            open_on_channel = {
                r.id for r in obs.requests if r.channel_id == channel.id and r.id in obs.current_ids
            }
            if open_on_channel != {ar_id} or ar_id != route_ar:
                return action("refuse", "the selected channel needs one current open artifact request; "
                              "an existing batch must belong to that request")
            payload["channel_id"] = channel.id
        if target_warning:
            warnings.append(target_warning)
        line_channel = channel if channel is not None and ar_id is not None else None
        ahead = [] if mine is not None and mine.status == "APPROVED" else ahead_in_line(
            obs.queue + obs.batches, obs.requests, line_channel.id if line_channel else None, mine)
        payload["ahead"] = [{"id": b.id, "reference_id": b.reference_id} for b in ahead]
        warnings += _line_warnings(
            ahead, f"channel {line_channel.reference_id}" if line_channel else "the evidence set",
            {b.id: rid for b, rid in attribution.earlier_open}, obs.artifacts, today)

        if obs.evidence is None:
            payload["evidence_id"] = Ref(f"evidence_sets/{e.reference_id}", "id")
            where = f"{e.reference_id} (new evidence set, evidence level)"
        else:
            payload["evidence_id"] = obs.evidence.id
            where = f"{e.reference_id} (evidence level)"
        if ar_id is not None:
            route_text = f"{f'stack {named}, ' if named else ''}channel {channel.reference_id}" if channel else e.reference_id
            where = f"{request.reference_id if request else 'an earlier artifact request'} ({route_text})"
        payload.update(
            target="ARTIFACT_REQUEST" if ar_id else "EVIDENCE",
            artifact_request_id=ar_id,
            planned_current=bool(ar_id and ar_id in obs.current_ids),
        )
        changes: Dict[str, Any] = {
            # A channel shows for a request batch or a direct entry (above), never for an
            # evidence-level batch, even when routing found one first.
            "stack": {"id": channel.stack_id, "name": named} if channel and ar_id else None,
            "channel": channel.reference_id if channel and ar_id else None,
            "target": payload["target"],
            "artifact_request": None if ar_id is None else {
                "id": ar_id,
                "reference_id": request.reference_id if request else None,
                "requested_date": request.requested_date.isoformat() if request else None,
                "due_date": request.due_date.isoformat() if request else None,
                "current": payload["planned_current"],
            },
        }

        if mine is not None:
            changes["batch"] = {"id": mine.id, "reference_id": mine.reference_id, "status": mine.status}
            refusal = rejected(mine)
            if refusal is not None:
                return action("refuse", refusal.message, fix=refusal.fix, changes=changes, warnings=warnings)
        have = {a.original_file_name for a in obs.artifacts.get(mine.id) or []} if mine is not None else set()
        missing = [f for f in files if f.original_file_name not in have]
        if mine is not None and mine.status in DONE:
            # A file the batch does not have was dropped when it was sent (or never
            # planned into it): it is not delivered. Report it; a resend would be
            # refused again, and a finished batch takes no more files.
            reason = f"not in {mine.status.lower()} batch {mine.reference_id}"
            payload.update(
                batch_id=mine.id, batch_reference=mine.reference_id, status=mine.status,
                files=[_file_json(f) for f in files if f.original_file_name in have],
                not_in_batch=[{"original_file_name": f.original_file_name, "reason": reason} for f in missing],
            )
            summary = f"already delivered in {mine.reference_id}"
            if missing:
                summary += f"; not in it: {', '.join(f.original_file_name for f in missing)}"
            return action("noop", summary, changes=changes, warnings=warnings)
        resent = [f for f in missing if f.original_file_name in resend]
        if resent:
            warnings.append(PIPELINE_RESEND.format(n=len(resent)))
        approval = e.approval
        if self._current_request_only and obs.evidence is not None:
            if not e.approval_explicit:
                approval = obs.evidence.approval
            if not approval:
                return action("refuse", "batch approval policy could not be verified")
            payload["expected_approval"] = approval
        if mine is None:
            payload["when_to_approve"] = (None if self._current_request_only and not e.approval_explicit else approval)
            tail = f"new batch ({_APPROVAL_TEXT.get(approval, f'approval {approval}')})"
        else:
            payload.update(resume_batch_id=mine.id, files=[_file_json(f) for f in missing])
            tail = f"resume {mine.reference_id} ({len(missing)} missing)" if missing \
                else f"resume {mine.reference_id} (submit only)"
        n = _count(len(payload["files"]), "file")
        summary = f"deliver {n} to {where}: {tail}"
        if e.pipeline:
            # A new batch takes the entry's approval; a resumed one keeps its own.
            # The set's setting only matters on an API that cannot set a batch's
            # approval, which apply reports when it happens.
            approval = e.approval if mine is None else mine.when_to_approve
            batch = "the new batch" if mine is None else mine.reference_id
            v = obs.evidence.validators if obs.evidence is not None else ()
            held = bool(v) and approval == "SUBMISSION_WITH_PASSING_VALIDATORS"
            if v:
                facts = dict(ref=e.reference_id, n=len(v), names=", ".join(v), batch=batch)
                warnings.append((PIPELINE_VALIDATORS_HOLD if held else PIPELINE_VALIDATORS_FAIL).format(**facts))
            if approval == "MANUAL":
                warnings.append(PIPELINE_MANUAL.format(batch=batch, type=e.pipeline.get("type")))
            else:
                summary += PIPELINE_RUNS_IF_THEY_PASS if held else PIPELINE_RUNS
        return action("deliver", summary, changes=changes, warnings=warnings)

    # -- apply ------------------------------------------------------------ #
    def apply(self, action: Action, resources: Any, resolve: Callable[[Any], Any]) -> Outcome:
        p = action.payload
        if action.verb == "noop":
            return self._noop(action.id, p, action.summary)
        if action.verb != "deliver":
            return Outcome(action.id, "failed", message=f"unexpected verb {action.verb}")
        if self._current_request_only:
            if (p.get("target") != "ARTIFACT_REQUEST" or not p.get("planned_current")
                    or not self._request_is_current(p, resources)):
                return Outcome(action.id, "refused", _Delivered(mode=None).result("refused"),
                               "the planned artifact request is no longer the current open request; plan again")
            return self._deliver(action.id, p, resources, "")
        if p.get("target") == DIRECT:  # no batch, so no request to re-check
            return self._deliver_direct(action.id, p, resources, resolve)
        note = ""
        # Step 1. A resumed batch stays on its own request by design, so only a
        # new batch on a request planned as current is re-checked.
        if p.get("planned_current") and not p.get("resume_batch_id"):
            try:
                current = {r.id for r in resources.artifact_requests(p["evidence_id"], current=True)}
                again = None if p["artifact_request_id"] in current else self._replan(p, resources)
            except ApiError as exc:
                if exc.kind is not ErrorKind.TEMPORARY:
                    raise
                return self._held(action.id, _Delivered(), f"the artifact request check failed temporarily ({exc.message})")
            if again is not None:
                summary = again.summary
                if again.payload.get("target") == DIRECT:  # the reason is in the warning too
                    summary = summary.removesuffix(f": {again.payload.get('direct_reason')}")
                note = "; ".join([f"re-planned, the artifact request rolled over: {summary}", *again.warnings])
                if again.verb == "refuse":
                    return Outcome(action.id, "refused", _Delivered(mode=None).result("refused"),
                                   "; ".join([f"{again.summary}: {again.fix}", *again.warnings]))
                if again.verb == "noop":
                    return self._noop(action.id, again.payload, note)
                if again.payload.get("target") == DIRECT:
                    return self._deliver_direct(action.id, again.payload, resources, resolve, note)
                p = resolve(again.payload)
        return self._deliver(action.id, p, resources, note)

    def _request_is_current(self, p: Dict[str, Any], resources: Any) -> bool:
        current = resources.artifact_requests(p["evidence_id"], current=True)
        return {r.id for r in current if r.status == "OPEN" and r.evidence_id == p["evidence_id"]
                and r.channel_id == p["channel_id"]} == {p["artifact_request_id"]}

    def _replan(self, p: Dict[str, Any], resources: Any) -> Action:
        """This entry's action from a fresh read, once (the caller does not loop)."""
        entry = self.entries.get(p["entry_key"])
        if entry is None:
            raise ValueError(f"artifact request {p['artifact_request_id']} is no longer current; plan again")
        reader = Reader(resources)
        ev = reader.evidence_by_reference([entry.reference_id]).get(entry.reference_id)
        return self._plan_entry(entry, self._observe_entry(entry, ev, reader), self._today())

    def _noop(self, action_id: str, p: Dict[str, Any], message: str) -> Outcome:
        done = _Delivered(p.get("batch_id"), p.get("batch_reference"), p.get("status"),
                          already_present=list(p.get("before_batches") or []), mode=delivery_mode(p.get("target")),
                          pipeline_type=(p.get("pipeline") or {}).get("type"))
        if done.status == "SUBMITTED":
            done.waiting_behind = [b["reference_id"] for b in p.get("ahead") or []]
        if p.get("target") == DIRECT:
            # A direct no-op plans no files: each sendable file is on the set already.
            done.already_present = self._wanted(p)
        # A batch no-op names the files sent before batches here: they are not in its payload files.
        for name in done.already_present:
            self._emit(action_id, name, "already_present", None, 0, 0)
        for d in p.get("not_in_batch") or []:
            done.dropped.append({"name": d["original_file_name"], "reason": d["reason"]})
            self._emit(action_id, d["original_file_name"], "dropped", None, 0, 0, d["reason"])
        return Outcome(action_id, "noop", done.result("noop"), message)

    def _wanted(self, p: Dict[str, Any]) -> List[str]:
        """This entry's sendable file names, from the entry, else from the payload."""
        entry = self.entries.get(p["entry_key"])
        return [f.original_file_name for f in self._split(entry)[0]] if entry is not None \
            else [*(p.get("before_batches") or []), *(f["original_file_name"] for f in p.get("files") or [])]

    def _started(self, p: Dict[str, Any], mode: str = "batch") -> _Delivered:
        # Files that are errors (unreadable, not evidence) show in the entry state
        # as drops, so a delivered entry that left some behind says so.
        return _Delivered(mode=mode, pipeline_type=(p.get("pipeline") or {}).get("type"), dropped=[
            {"name": s["original_file_name"], "reason": s["reason"]}
            for s in p.get("skipped") or [] if s.get("kind") == "error"])

    def _emit(self, action_id: str, name: str, outcome: str, n: Optional[int], of: int, size: int,
              reason: Optional[str] = None) -> None:
        if self._on_event is not None:
            event = {"event": "delivery_file", "action_id": action_id, "file": name,
                     "outcome": outcome, "n": n, "of": of, "bytes": size}
            if reason:
                event["reason"] = reason
            self._on_event(event)

    def _verify_open_batch(self, batch: Batch, p: Dict[str, Any]) -> None:
        if (batch.evidence_id != p["evidence_id"] or batch.artifact_request_id != p["artifact_request_id"]
                or batch.status != "OPEN" or batch.when_to_approve != p["expected_approval"]):
            raise ValueError("open batch identity, request, or approval policy did not match the plan")

    def _deliver(self, action_id: str, p: Dict[str, Any], resources: Any, note: str) -> Outcome:
        run = self._started(p)
        ev_id, ar_id = p["evidence_id"], p.get("artifact_request_id")
        target = f"artifact request {ar_id}" if ar_id else f"evidence set {ev_id}"
        # Step 2: create (and record at once) or resume.
        try:
            if p.get("resume_batch_id"):
                run.batch_id = p["resume_batch_id"]
                if self._current_request_only:
                    self._verify_open_batch(resources.batch(run.batch_id), p)
                present = {a.original_file_name for a in resources.artifacts(ev_id, batch_id=run.batch_id)}
            else:
                made, settings_note = _create_batch(resources, ar_id, ev_id, p.get("when_to_approve"),
                                                    allow_approval_fallback=not self._current_request_only)
                if settings_note:
                    note = f"{note}; {settings_note}" if note else settings_note
                run.batch_id, run.batch_reference, run.status = made.id, made.reference_id, made.status
                if self._run_state is not None:
                    self._run_state.record_batch(p["entry_key"], made.id)
                if self._current_request_only:
                    self._verify_open_batch(made, p)
                present = set()
        except ApiError as exc:
            if exc.kind is ErrorKind.TEMPORARY:  # an outage, not a configuration gap
                return self._held(action_id, run, exc.message)
            return self._failed(action_id, exc, run, resources, ev_id, target)

        # Step 3: upload what the batch does not have yet.
        present |= set(p.get("before_batches") or [])  # sent before batches existed

        def upload_file(name: str, content: bytes, meta: Dict[str, Any]) -> None:
            if self._current_request_only and not self._request_is_current(p, resources):
                raise _RequestClosed
            resources.upload_to_batch(run.batch_id, name, content, _batch_meta(meta))

        try:
            error = self._send(action_id, p, run, present, upload_file)
        except _RequestClosed:
            return self._held(action_id, run, "the request closed before all files were uploaded")
        if error is not None:
            return self._failed(action_id, error, run, resources, ev_id, f"batch {run.name}")

        # Step 4: submit only when nothing is held and the batch is not empty.
        if run.held:
            self._read_back(run, resources, ev_id)
            return self._held(action_id, run, f"{', '.join(run.held)} failed temporarily")
        if not run.uploaded and not run.already_present:
            self._read_back(run, resources, ev_id)
            return Outcome(action_id, "failed", run.result("failed"), ALL_DROPPED)
        submitted: Optional[Batch] = None
        try:
            if self._current_request_only and not self._request_is_current(p, resources):
                return self._held(action_id, run, "the request closed before submission")
            submitted = resources.submit_batch(run.batch_id)
        except ApiError as exc:
            if exc.kind is not ErrorKind.TEMPORARY:
                return self._failed(action_id, exc, run, resources, ev_id, f"batch {run.name}")
            self._read_back(run, resources, ev_id)
            if run.status not in DONE:  # the submit may still have taken effect
                return self._held(action_id, run, f"the submit failed temporarily ({exc.message})")
        # Step 5: read the batch back. The read can lag the submit: on stage a batch
        # approved on submission once read back as SUBMITTED. So the submit's answer
        # stands when the read fails, or when it is further along and the batch is
        # approved on submission. Validator-gated batches trust the read: validators
        # decide after the submit answers.
        parts = [note] if note else []
        read = self._read_back(run, resources, ev_id)
        if submitted is not None and submitted.status and (not read or (
                (run.approval or submitted.when_to_approve) == "SUBMISSION"
                and _STATUS_RANK.get(submitted.status, -1) > _STATUS_RANK.get(run.status or "", -1))):
            run.status = submitted.status
            run.batch_reference = run.batch_reference or submitted.reference_id or None
            run.approval = run.approval or submitted.when_to_approve
            read = True
        if read and run.status == "SUBMITTED":
            run.waiting_behind = self._waiting_behind(run, p, resources, ev_id, ar_id)
        if not read:
            run.status = None  # the submit took effect; what it led to is unknown
            parts.append("submitted; status could not be read back")
        elif run.status == "SUBMITTED" and run.validators_failed:
            parts.append(f"{run.name} SUBMITTED: held because validators failed: {', '.join(run.validators_failed)}")
        elif run.status == "SUBMITTED" and run.waiting_behind:
            refs = ", ".join(run.waiting_behind)
            each = refs if len(run.waiting_behind) == 1 else "each"
            parts.append(f"{run.name} SUBMITTED: waiting behind {refs}; it moves on once {each} is approved "
                         "or deleted in Paramify" + ("; the pipeline runs after that" if run.pipeline_type else ""))
        elif run.status == "SUBMITTED" and run.approval == "SUBMISSION":
            # Paramify approves such a batch a moment after the submit answers; no one reviews it.
            parts.append(f"{run.name} SUBMITTED: approved on submission; not approved yet when read back"
                         + ("; the pipeline runs once Paramify approves it" if run.pipeline_type else ""))
        elif run.status == "SUBMITTED" and run.pipeline_type:
            parts.append(f"{run.name} SUBMITTED: waiting for approval; the pipeline has not run")
        elif run.status == "SUBMITTED":
            parts.append(f"{run.name} SUBMITTED: waiting for review (approval {run.approval or 'unknown'})")
        elif run.status == "APPROVED" and run.pipeline_type:
            where = "Monitoring → Inventory" if run.pipeline_type == "inventory" else "Monitoring → Issues"
            parts.append(f"{run.name} APPROVED: pipeline runs now; check {where}")
        else:
            parts.append(f"{run.name} {run.status}")
        if run.dropped:
            parts.append(f"dropped {', '.join(d['name'] for d in run.dropped)}")
        return Outcome(action_id, "applied", run.result("delivered_with_drops" if run.dropped else "delivered"),
                       "; ".join(parts))

    def _deliver_direct(self, action_id: str, p: Dict[str, Any], resources: Any,
                        resolve: Callable[[Any], Any], note: str = "") -> Outcome:
        """Each planned file straight onto the set, with the routed channel's id (when one was routed)."""
        run = self._started(p, mode="direct")
        ev_id = resolve(p["evidence_id"])
        channel_id = p.get("channel_id")
        planned = {f["original_file_name"] for f in p.get("files") or []}
        present = {n for n in self._wanted(p) if n not in planned}  # on the set at plan time

        def upload(name: str, content: bytes, meta: Dict[str, Any]) -> Any:
            return resources.upload_to_evidence(ev_id, name, content,
                                                {**meta, "channelId": channel_id} if channel_id else meta)

        error = self._send(action_id, p, run, present, upload)
        if error is not None:
            return self._failed(action_id, error, run, resources, ev_id, f"evidence set {ev_id}")
        if run.held:
            return Outcome(action_id, "failed", run.result("held"),
                           f"held: {', '.join(run.held)} failed temporarily; "
                           f"the next upload sends {'them' if len(run.held) > 1 else 'it'}")
        if not run.uploaded and not run.already_present:
            return Outcome(action_id, "failed", run.result("failed"), ALL_DROPPED)
        parts = [note] if note else []
        parts.append(f"{_count(len(run.uploaded), 'file')} sent direct")
        if run.pipeline_type:
            parts.append(PIPELINE_DIRECT_SENT)
        if run.dropped:
            parts.append(f"dropped {', '.join(d['name'] for d in run.dropped)}")
        return Outcome(action_id, "applied", run.result("delivered_with_drops" if run.dropped else "delivered"),
                       "; ".join(parts))

    def _send(self, action_id: str, p: Dict[str, Any], run: _Delivered, present: Set[str],
              upload: Callable[[str, bytes, Dict[str, Any]], Any]) -> Optional[ApiError]:
        """Upload each planned file not in `present`, in both modes: `upload(name, content, meta)`.

        A permanent failure drops the file and a temporary one holds it; the rest
        still go. Returns the error that ends the entry, or None.
        """
        run.already_present = [n for n in self._wanted(p) if n in present]
        to_send = [f for f in p.get("files") or [] if f["original_file_name"] not in present]
        for name in run.already_present:
            self._emit(action_id, name, "already_present", None, len(to_send), 0)
        for n, f in enumerate(to_send, 1):
            name = f["original_file_name"]
            try:
                content = self._read(Path(f["path"]), bool(f.get("pipeline")))
            except OSError as exc:
                run.dropped.append({"name": name, "reason": f"cannot read {name}: {exc.strerror or exc}"})
                # An unreadable file is an error, as it is at plan time; the rest still goes in.
                self._emit(action_id, name, "error", n, len(to_send), 0, run.dropped[-1]["reason"])
                continue
            reason: Optional[str] = None
            try:
                # effectiveDate: when the evidence was collected, not when it was uploaded,
                # as the pre-batch uploader sent it. Without a collected_at, the upload time.
                upload(name, content, {"title": f["title"], "note": f["note"],
                                       "effectiveDate": f.get("effective_date") or utc_now()})
                run.uploaded.append(name)
                outcome = "uploaded"
            except ApiError as exc:
                if exc.kind is ErrorKind.PERMANENT:
                    reason = WAF_BLOCKED if exc.status == 403 else exc.message
                    run.dropped.append({"name": name, "reason": reason})
                    outcome = "dropped"
                elif exc.kind is ErrorKind.TEMPORARY:
                    run.held.append(name)
                    outcome, reason = "held", exc.message
                else:
                    return exc
            self._emit(action_id, name, outcome, n, len(to_send), len(content), reason)
        return None

    def _waiting_behind(self, run: _Delivered, p: Dict[str, Any], resources: Any, ev_id: str,
                        ar_id: Optional[str]) -> List[str]:
        """The batches ahead of this SUBMITTED batch in its line, read again after the submit.

        The plan's line is older than the apply: an earlier entry of this upload, or a
        person, can add a batch to the line after the plan. When the read fails, the
        plan's line stands, less the batches that are now approved or deleted.
        """
        try:
            queue = [b for status in _LINE_STATUSES for b in resources.batches(evidence_id=ev_id, status=status)]
            # A batch on a request follows the channel of that request.
            requests = resources.artifact_requests(ev_id) \
                if ar_id is not None or any(b.artifact_request_id for b in queue) else []
        except ApiError as exc:
            if exc.fatal:
                raise
            return self._still_ahead(p.get("ahead") or [], resources)
        channel_id = next((r.channel_id for r in requests if r.id == ar_id), None) if ar_id else None
        mine = Batch(run.batch_id or "", run.batch_reference or "", "SUBMITTED", ev_id, ar_id, 0,
                     run.approval or "")
        return [b.reference_id for b in ahead_in_line(queue, requests, channel_id, mine)]

    def _still_ahead(self, ahead: List[Dict[str, str]], resources: Any) -> List[str]:
        """The batches the plan found ahead in the line that are still there and not approved.

        One that cannot be read counts as still ahead; one that is gone (deleted) does not.
        """
        still = []
        for b in ahead:
            try:
                if resources.batch(b["id"]).status == "APPROVED":
                    continue
            except ApiError as exc:
                if exc.fatal:
                    raise
                if exc.kind is ErrorKind.MISSING:
                    continue
            still.append(b["reference_id"])
        return still

    def _held(self, action_id: str, run: _Delivered, why: str) -> Outcome:
        """A temporary failure: the next upload of this run resumes (or creates) the batch."""
        then = (f"{run.name} stays OPEN for the next upload to resume; until then, Paramify holds every "
                "later batch on its channel or evidence set behind it" if run.batch_id
                else "no batch was recorded; the next upload tries again")
        return Outcome(action_id, "failed", run.result("held"), f"held: {why}; {then}")

    def _failed(self, action_id: str, exc: ApiError, run: _Delivered, resources: Any, ev_id: str,
                what: str) -> Outcome:
        """A failure that ends the entry. FATAL stops the whole apply."""
        if exc.fatal:
            raise exc
        if exc.kind is ErrorKind.CONFLICT and run.batch_id:
            self._read_back(run, resources, ev_id)
            message = f"{run.name} is {run.status or 'in an unknown state'}: {exc.message}"
        elif exc.kind is ErrorKind.MISSING:
            message = f"{what} no longer exists; plan the upload again"
        else:
            message = exc.message
        return Outcome(action_id, "failed", run.result("failed"), message)

    def _read_back(self, run: _Delivered, resources: Any, ev_id: str) -> bool:
        """Status and reference from the API; failing validators of a batch held for them.

        False when the batch could not be read (a fatal error still raises).
        """
        try:
            b = resources.batch(run.batch_id)
        except ApiError as exc:
            if exc.fatal:
                raise
            return False
        run.batch_reference, run.status, run.approval = b.reference_id, b.status, b.when_to_approve
        if b.status == "SUBMITTED" and b.when_to_approve == "SUBMISSION_WITH_PASSING_VALIDATORS":
            try:
                arts = resources.artifacts(ev_id, batch_id=b.id)
            except ApiError as exc:
                if exc.fatal:
                    raise
                return True  # the status is known; which validators failed is not
            run.validators_failed = list(dict.fromkeys(
                name for a in arts for name, result in a.validators if result in _FAILING))
        return True

"""A manifest target's values as the runner reads them, and the evidence sets they give.

The runner, `validate` and the env generator read a target's ${env:} references
here. The evidence-set listings (validator scoping, `paramify status`, the TUI) need
no environment: a target's set is named by values written in the manifest.
"""

import os
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, Optional, Tuple

from framework.contract import EvidenceSet, Fetcher, ManifestEntry, TargetInstance
from framework.runner.manifest_loader import parse_targets
from framework.secret_resolver import (
    env_var_name,
    is_credential_env_name,
    is_env_ref_attempt,
    is_partial_env_ref,
)


def resolved_target(fetcher: Fetcher, target: TargetInstance, secret_vars: FrozenSet[str] = frozenset(),
                    environ: Optional[Mapping[str, str]] = None) -> Tuple[TargetInstance, List[str]]:
    """The target with each field value that is a ${env:VAR} reference read from `environ` (default os.environ), and
    what stops one being read: a reference that is only part of the value or malformed, one on a field that isn't a
    string, one reading a secret's variable (see merged_config), and one whose variable is unset or empty. The read
    value is used as a literal one would be: in the fetcher's env, its target label and the evidence metadata."""
    env = os.environ if environ is None else environ
    values: Dict[str, Any] = {}
    problems: List[str] = []
    for name, value in target.values.items():
        values[name] = value
        if not (is_env_ref_attempt(value) or is_partial_env_ref(value)):
            continue
        var = env_var_name(value)
        fdef = fetcher.target_schema.get(name)
        if is_partial_env_ref(value):
            problems.append(f"{name}: a ${{env:}} reference must be the whole value, not part of it")
        elif var is None:
            problems.append(f"{name}: {value.strip()!r} is a malformed reference; write ${{env:VAR}}, VAR in "
                            f"uppercase letters, digits and underscores")
        elif var in secret_vars or is_credential_env_name(var):
            problems.append(f"{name} reads ${{env:{var}}}, which holds a secret; target references can't read secrets")
        elif fdef is not None and fdef.type != "string":
            problems.append(f"{name} is {fdef.type}; ${{env:}} references work on string target fields only")
        elif not (env.get(var) or "").strip():
            problems.append(f"{name} reads ${{env:{var}}}, which is unset or empty")
        else:
            values[name] = env[var]
    es = fetcher.evidence_set
    if es is not None and fetcher.evidence_set_for(target.values) is None:
        problems.append(f"the target can't name its evidence set {es.reference_id}: each field it names "
                        "needs a value written in the manifest (not a ${env:} reference)")
    return TargetInstance(values=values, secrets=target.secrets), problems


def target_collisions(entries: Iterable[Tuple[str, ManifestEntry]], fetchers: Mapping[str, Fetcher],
                      secret_vars: FrozenSet[str] = frozenset(),
                      environ: Optional[Mapping[str, str]] = None) -> Dict[Tuple[str, int], str]:
    """Why each target that shares a destination with another one can't run, by (entry key, target index).

    Two target names can differ and still give one file name or one evidence set: `prod.eu` and `prod eu`.
    One file would hold the other target's rows, and the second upload to one inventory set archives the
    first target's assets. Nothing says which target is the right one, so every one of them is refused.
    File names are compared without case, as macOS and Windows store them. A target whose values can't be
    read is left out: resolved_target reports it."""
    used: Dict[Tuple[str, str], List[Tuple[str, int]]] = {}
    shown: Dict[Tuple[str, str], str] = {}
    for key, entry in entries:
        fetcher = fetchers.get(entry.use)
        if fetcher is None or not fetcher.supports_targets:
            continue
        for i, written in enumerate(entry.targets):
            target, problems = resolved_target(fetcher, written, secret_vars, environ)
            if problems:
                continue
            es = fetcher.evidence_set_for(target.values) if fetcher.per_target_sets else None
            for what, value in (("output file", fetcher.output_file_for(target.values)),
                                ("evidence set", es.reference_id if es else None)):
                if value:
                    slot = (what, value.casefold())
                    shown.setdefault(slot, value)
                    used.setdefault(slot, []).append((key, i))
    out: Dict[Tuple[str, int], str] = {}
    for slot, where in used.items():
        for at in where if len(where) > 1 else ():
            others = ", ".join(f"{k} target[{i}]" for k, i in where if (k, i) != at)
            reason = f"has the same {slot[0]} ({shown[slot]}) as {others}"
            out[at] = f"{out[at]}, and {reason}" if at in out else reason
    return {at: f"{reason}; give each target a name that differs in its letters or digits"
            for at, reason in out.items()}


def entry_evidence_sets(entry: Mapping[str, Any], fetcher: Fetcher) -> List[EvidenceSet]:
    """The evidence sets one manifest entry's evidence goes to, in target order.

    One set for most fetchers. A per-target set gives one set for each target that
    fills it; the runner refuses a target that can't.
    """
    if not fetcher.per_target_sets:
        return [fetcher.evidence_set] if fetcher.evidence_set else []
    out: List[EvidenceSet] = []
    for target in parse_targets(entry):
        es = fetcher.evidence_set_for(target.values)
        if es is not None and all(r.reference_id != es.reference_id for r in out):
            out.append(es)
    return out


def set_label(use: str, fetcher: Fetcher, es: EvidenceSet) -> str:
    """How a list of a manifest's evidence sets names one: by fetcher, and for a
    per-target set by its reference_id too, since the fetcher name repeats."""
    return f"{use} {es.reference_id}" if fetcher.per_target_sets else use

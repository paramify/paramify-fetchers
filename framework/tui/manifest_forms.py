"""The fields of the manifest editor's forms, and what a saved form changes.

Plain functions from a fetcher and its manifest entry to form fields, so a test
needs no running app. The widget is screens/manifest.py; FormModal draws them.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from framework import api, patterns
from framework.tui.components.forms import env_name_from_ref
from framework.tui.words import FREQUENCY_CHOICES, frequency

APPROVALS = ("MANUAL", "SUBMISSION_WITH_PASSING_VALIDATORS", "SUBMISSION")
NO_REQUESTS = ("direct", "evidence", "refuse")
PIPELINE_NO_REQUESTS = ("evidence", "refuse")  # a pipeline file never goes direct
DELIVERIES = ("auto", "direct")


@dataclass(frozen=True)
class EntryForm:
    groups: Dict[str, List[dict]]
    pattern_lists: frozenset[str]  # the config fields that hold a pattern list
    paramify_opened: Dict[str, Any]  # what each paramify field showed: see apply_paramify


def entry_form(d: dict, entry: dict, manifest: dict) -> EntryForm:
    """The form that edits one entry of the manifest. Targets have their own form."""
    cfg = entry.get("config") or {}
    fields = d.get("config", [])
    lists = frozenset(c["name"] for c in fields if c.get("type") == patterns.TYPE)
    config = [
        patterns_spec(c, cfg, manifest, d.get("category")) if c["name"] in lists
        else config_spec(c, cfg.get(c["name"]))
        for c in fields
    ]
    schedule = ((manifest.get("run") or {}).get("schedule") or {}).get("every")
    paramify = paramify_specs(entry.get("paramify") or {}, bool(d.get("pipeline")), schedule)
    return EntryForm(
        groups={"config": config, "secrets": secret_specs(d, entry.get("secrets") or {}), "paramify": paramify},
        pattern_lists=lists,
        paramify_opened={s["key"]: s["value"] for s in paramify},
    )


def target_form(d: dict, target: Optional[dict] = None) -> Dict[str, List[dict]]:
    """The form for one target: the fields of `target`, or empty ones for a new target."""
    current = target or {}
    values = [config_spec(t, current.get(t["name"])) for t in d.get("target_schema", [])]
    secrets = secret_specs(d, current.get("secrets") or {}, per_target=True, suggest=target is not None)
    return {"values": values, "secrets": secrets}


def missing_target_fields(d: dict, values: dict) -> List[str]:
    """The required fields of a target that have no value and no default."""
    return [
        t["name"] for t in d.get("target_schema", [])
        if t.get("required") and t.get("default") is None and t["name"] not in values
    ]


def secret_specs(d: dict, refs: dict, *, per_target: bool = False, suggest: bool = True) -> List[dict]:
    """A field for each secret, holding the variable it reads: the one in `refs`, else
    (with `suggest`) the fetcher's documented default."""
    return [
        {
            "key": s["name"], "label": s["name"], "kind": "secret",
            "value": env_name_from_ref(refs.get(s["name"])) or (s.get("env") or "" if suggest else ""),
            "placeholder": s.get("env") or "", "required": True, "help": "",
        }
        for s in d.get("secrets", []) if bool(s.get("per_target")) == per_target
    ]


def _known(value: Any, choices: Any) -> Any:
    """`value` if the select offers it, else None: a select can't show any other."""
    return value if value in choices else None


def paramify_specs(pf: dict, pipeline: bool, schedule: Optional[str]) -> List[dict]:
    """The fields for an entry's `paramify` block (`pf`). `schedule` is how often the manifest runs."""
    no_requests = PIPELINE_NO_REQUESTS if pipeline else NO_REQUESTS
    follows = f"Blank follows the schedule ({frequency(schedule)})." if schedule else "Blank uses the fetcher's default."
    specs: List[dict] = [
        {"key": "stack", "label": "stack", "kind": "text", "value": pf.get("stack"),
         "placeholder": "inherit", "required": False, "help": "Stack id or name. Blank uses the manifest's."},
        {"key": "owner", "label": "owner", "kind": "text", "value": pf.get("owner"),
         "placeholder": "inherit", "required": False,
         "help": "Paramify username, for a stack with one channel per owner. Blank uses the manifest's."},
        {"key": "approval", "label": "approval", "kind": "select", "value": _known(pf.get("approval"), APPROVALS),
         "options": [(v, v) for v in APPROVALS], "required": False,
         "help": ("MANUAL waits for someone to approve the batch."
                  if pipeline else "Blank uses the manifest's.")},
        {"key": "no_request", "label": "no_request", "kind": "select",
         "value": _known(pf.get("no_request"), no_requests),
         "options": [(v, v) for v in no_requests], "required": False,
         "help": ("If the set has no artifact request: evidence (or blank) still sends a batch, refuse stops."
                  if pipeline else "Blank uses the manifest's.")},
        {"key": "delivery", "label": "delivery", "kind": "select", "value": _known(pf.get("delivery"), DELIVERIES),
         "options": [(v, v) for v in DELIVERIES], "required": False, "help": "Blank uses the manifest's."},
        {"key": "frequency", "label": "frequency", "kind": "select",
         "value": _known(pf.get("frequency"), dict(FREQUENCY_CHOICES)),
         "options": [(words, value) for value, words in FREQUENCY_CHOICES], "required": False,
         "help": follows},
    ]
    if pipeline:
        # A pipeline file always goes in a batch, so `delivery` does not apply (and
        # no_request offers no `direct`). The save leaves a key the form hides alone.
        specs = [s for s in specs if s["key"] != "delivery"]
    return specs


def config_spec(field: dict, current: Any) -> dict:
    """The form field for one declared config value or target field."""
    t = field.get("type")
    kind = "bool" if t == "boolean" else "int" if t == "integer" else "text"
    default = field.get("default")
    if kind == "bool":
        value = current if current is not None else bool(default)
    else:
        value = current
    return {
        "key": field["name"],
        "label": field["name"],
        "kind": kind,
        "value": value,
        "placeholder": "" if default is None else f"default: {default}",
        "required": field.get("required", False),
        "help": field.get("description") or "",
    }


def patterns_spec(field: dict, cfg: dict, m: dict, category: Optional[str]) -> dict:
    """A pattern list opens on the entry's own list, or on the category's, which it inherits until edited. A list
    read from a ${env:VAR} reference, its own or the one it inherits, shows read-only: its patterns are in .env."""
    name = field["name"]
    where = f"platforms.{category}"
    inherited = api.category_patterns(m, category, name)
    n = len(inherited)
    held = f"{n} pattern{'' if n == 1 else 's'}"
    own_ref = name in cfg and patterns.is_reference(cfg[name])
    ref = cfg[name] if own_ref else None if name in cfg else api.category_value(m, category, name)
    readonly = patterns.is_reference(ref)
    if readonly:
        var = patterns.reference(ref)
        value = str(ref).strip()
        note = (f"{'this entry reads' if own_ref else f'inherits {where}, which reads'} ${{env:{var}}}: read-only "
                f"here; edit {var} in .env, comma-separated")
    elif name in cfg:
        value = patterns.to_lines(cfg[name])
        note = "this entry's own list"
        if inherited:
            note = f"{note}; replaces {where}'s {held}" if value else f"empty here: {where}'s {held} don't apply"
    elif inherited:
        value = patterns.to_lines([it.as_manifest() for it in inherited])
        note = f"inherits {where} ({held}) until edited here"
    else:
        value, note = "", ""
    return {
        "key": name,
        "label": name,
        "kind": "patterns",
        "value": value,
        "placeholder": "one per line: pattern  # reason",
        "required": field.get("required", False),
        "help": api.grammar_text(field.get("prefixes") or (), field.get("bare", True), field.get("globs", True)),
        "prefixes": tuple(field.get("prefixes") or ()),
        "bare": field.get("bare", True),
        "globs": field.get("globs", True),
        "case_sensitive": field.get("case_sensitive", False),
        "note": note,
        "readonly": readonly,
    }


def apply_paramify(entry: dict, values: dict, opened: Dict[str, Any]) -> None:
    """Write the entry's `paramify` block from the form; a blank field removes its key.

    `opened` is what each field of the form showed. Only those keys are touched:
    one the form hid keeps its value. A field still at the value it opened with is
    left alone too, so a value the form can't show (an older frequency NOT_SET) isn't removed unasked.
    """
    block = dict(entry.get("paramify") or {})
    for key, was in opened.items():
        if (values.get(key) or None) == (was or None):
            continue
        if values.get(key):
            block[key] = values[key]
        else:
            block.pop(key, None)
    if block.get("stack") != (entry.get("paramify") or {}).get("stack"):
        block.pop("stack_name", None)  # a name belongs to the id it was stored with
    if block:
        entry["paramify"] = block
    else:
        entry.pop("paramify", None)

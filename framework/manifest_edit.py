"""Changes to a manifest: add an entry, set a target, a secret, a pattern list, a stack.

They back the CLI's `manifest` commands and the TUI's editor, which call them
through framework.api. Each one works in place on the raw manifest dict and
returns it for chaining. Nothing here reads a file or the network; api.dump_manifest
saves the result.
"""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Optional, Tuple

from framework import patterns
from framework.contract import (
    SCHEDULE_FREQUENCIES,
    ConfigField,
    ManifestEntry,
    platform_category,
    platform_for,
)
from framework.runner import manifest_loader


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


def _run_block(m: dict) -> dict:
    run = m.get("run")
    return run if isinstance(run, dict) else {}


def _keyed_entries(m: dict) -> List[Tuple[str, dict]]:
    """Each fetcher entry with its entry key (`x`, `x#1`), as the runner names them."""
    run = _run_block(m)
    entries = [e for e in run.get("fetchers") or [] if isinstance(e, dict) and isinstance(e.get("use"), str)]
    return list(zip(manifest_loader.entry_keys([ManifestEntry(use=e["use"]) for e in entries]), entries))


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

"""Check a manifest before a run: `validate` gives what is wrong, `validate_notes` what a reader should still know.

Front-ends call both through framework.api. The checks mirror what the runner refuses,
so a mistake shows here and not halfway through a run. Each check is one function that
returns its messages; validate and validate_notes hold the order they come out in.
"""

import difflib
from dataclasses import dataclass
from pathlib import Path
from typing import (
    Any,
    Dict,
    FrozenSet,
    Iterable,
    Iterator,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Tuple,
)

from framework import patterns, validators
from framework.config_loader import discover_fetchers, discover_platforms
from framework.contract import (
    ConfigField,
    Fetcher,
    Manifest,
    ManifestEntry,
    PlatformConfig,
    PlatformSpec,
    TargetInstance,
    config_hint,
    effective_secrets,
    platform_category,
    platform_for,
)
from framework.issue_reports import (
    ASSESSMENT_FIELDS,
    ASSESSMENT_ID_FIELD,
    CLOSE_CYCLE_FIELD,
    CLOSE_CYCLE_VALUES,
    assessment_for,
    target_label,
)
from framework.runner import dependency_graph, manifest_loader
from framework.runner.executor import (
    UNDECLARED_KEYS,
    MergedConfig,
    merged_config,
    secret_env_vars,
)
from framework.secret_resolver import (
    env_var_name,
    is_credential_env_name,
    is_env_ref_attempt,
)
from framework.sync.providers.delivery_routing import PIPELINE_DIRECT
from framework.targets import resolved_target, target_collisions

#: A config key no fetcher or category declares is a validate error; False makes it a validate_notes() line instead.
UNKNOWN_CONFIG_KEYS_ARE_ERRORS = True


class _Entry(NamedTuple):
    """One manifest entry whose fetcher was found, with the category blocks that apply to it."""
    key: str  # `x`, `x#1`: tells two entries of one fetcher apart, in every message
    entry: ManifestEntry
    fetcher: Fetcher
    spec: Optional[PlatformSpec]
    platform_cfg: Optional[PlatformConfig]

    def schema(self) -> Dict[str, ConfigField]:
        return {**(self.spec.config_schema if self.spec else {}), **self.fetcher.config_schema}


@dataclass(frozen=True)
class _Context:
    """A parsed manifest and the catalog it is checked against."""
    parsed: Manifest
    fetchers: Mapping[str, Fetcher]
    platforms: Mapping[str, PlatformSpec]
    # The set validate and the run refuse in a config or target reference.
    secret_vars: FrozenSet[str]
    structure: bool  # see validate

    @classmethod
    def load(cls, manifest: dict, root: Path, fetchers, platforms, structure: bool) -> "_Context":
        fetchers = discover_fetchers(root) if fetchers is None else fetchers
        platforms = discover_platforms(root) if platforms is None else platforms
        parsed = manifest_loader.parse_manifest(manifest)
        return cls(parsed, fetchers, platforms,
                   secret_env_vars(fetchers.values(), platforms.values(), parsed.entries), structure)

    def keyed(self) -> Iterator[Tuple[str, ManifestEntry]]:
        return zip(manifest_loader.entry_keys(self.parsed.entries), self.parsed.entries)

    def entry(self, key: str, entry: ManifestEntry) -> Optional[_Entry]:
        """None when no fetcher has the entry's name."""
        f = self.fetchers.get(entry.use)
        if f is None:
            return None
        return _Entry(key, entry, f, platform_for(f, self.platforms), platform_for(f, self.parsed.platforms))

    def known(self) -> List[_Entry]:
        return [e for e in (self.entry(key, entry) for key, entry in self.keyed()) if e is not None]

    def resolved_targets(self, e: _Entry) -> List[Tuple[TargetInstance, List[str]]]:
        """Each target as the runner reads it, and what is wrong with its references. With `structure`,
        every variable the targets reference counts as set, so they are checked without a value."""
        own = secret_env_vars([e.fetcher], [e.spec] if e.spec else [], [e.entry]) | self.secret_vars
        stand_ins = ({var: "set" for t in e.entry.targets for var in map(env_var_name, t.values.values()) if var}
                     if self.structure else None)
        return [resolved_target(e.fetcher, t, own, stand_ins) for t in e.entry.targets]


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
    errors = manifest_loader.schema_errors(manifest, root)
    if errors:
        return errors  # can't do semantic checks on a structurally-broken manifest

    ctx = _Context.load(manifest, root, fetchers, platforms, structure)
    input_problems = dependency_graph.problems(ctx.fetchers)
    if UNKNOWN_CONFIG_KEYS_ARE_ERRORS:
        errors += unknown_config_keys(ctx.parsed, ctx.fetchers, ctx.platforms)
    # A bad category-wide pattern list is one mistake, reported once with the entries it reaches.
    shared: Dict[Tuple[Optional[str], str], List[str]] = {}
    for i, (key, entry) in enumerate(ctx.keyed()):
        e = ctx.entry(key, entry)
        if e is None:
            errors.append(f"entry[{i}] uses unknown fetcher: {entry.use}")
            continue
        merged = merged_config(e.fetcher, e.spec, e.platform_cfg, entry, ctx.secret_vars, {} if structure else None)
        errors += _input_errors(ctx, e, input_problems.get(entry.use))
        errors += _targets_errors(e)
        errors += _required_config_errors(e)
        errors += _config_reference_errors(e, merged, shared)
        errors += [f"{key} target[{j}]: {p}" for j, (_, bad) in enumerate(ctx.resolved_targets(e)) for p in bad]
        errors += _assessment_errors(e, merged, structure)
        errors += _secret_errors(e)
        errors += _pipeline_delivery_errors(ctx, e)

    # Read with no environment for `structure`, so a target named by a reference is not compared.
    collisions = target_collisions(ctx.keyed(), ctx.fetchers, ctx.secret_vars, {} if structure else None)
    errors += [f"{key} target[{j}]: {problem}" for (key, j), problem in collisions.items()]
    errors += [f"platforms.{cat}.config: {problem} (for {', '.join(uses)})" for (cat, problem), uses in shared.items()]
    errors += _validator_errors(ctx, manifest, root)
    return errors


# -- validate's checks, in the order their messages come out ------------------ #


def _input_errors(ctx: _Context, e: _Entry, problem: Optional[str]) -> List[str]:
    """A comparator's inputs: `problem` is what dependency_graph found, whatever the manifest holds."""
    if problem is not None:
        return [f"{e.key}: {problem}"]
    # Same run only: an input the manifest doesn't run is reported missing.
    in_manifest = {entry.use for entry in ctx.parsed.entries}
    return [f"{e.key}: reads {dep}, which is not in the manifest (fix: paramify manifest add {dep})"
            for dep in e.fetcher.depends_on if dep not in in_manifest]


def _targets_errors(e: _Entry) -> List[str]:
    if e.entry.targets:
        return [] if e.fetcher.supports_targets else [
            f"{e.key}: does not support targets but manifest has targets[]"]
    # No targets[] is valid when every target field is optional — the runner
    # does one ambient run ("collect where deployed"). Only an error if a
    # target field is actually required.
    if e.fetcher.supports_targets and any(f.required for f in e.fetcher.target_schema.values()):
        return [f"{e.key}: supports_targets but no targets[] in manifest (a required target field has no value)"]
    return []


def _required_config_errors(e: _Entry) -> List[str]:
    in_platform = e.platform_cfg.config if e.platform_cfg else {}
    return [f"{e.key}: required config '{name}' not set ({config_hint(e.fetcher, name)})"
            for name, fdef in e.schema().items()
            if fdef.required and fdef.default is None and name not in in_platform and name not in e.entry.config]


def _config_reference_errors(e: _Entry, merged: MergedConfig,
                             shared: Dict[Tuple[Optional[str], str], List[str]]) -> List[str]:
    """The config values the runner would refuse, so a hand edit fails here rather than at run time. One in a
    category-wide pattern list goes to `shared`: {(category, problem): the entries it reaches}."""
    errors = []
    for name, problem in merged.errors.items():
        fdef = merged.schema.get(name)
        if merged.sources.get(name) == "platform" and fdef is not None and fdef.type == patterns.TYPE:
            shared.setdefault((platform_category(e.fetcher), problem), []).append(e.entry.use)
        else:
            errors.append(f"{e.key}: {problem}")
    return errors


def _assessment_errors(e: _Entry, merged: MergedConfig, structure: bool) -> List[str]:
    """Where an issue report goes, and whether its cycle closes.

    A report with no assessment collects fine but can never be intaken, so the gap
    is reported here rather than at upload time — after someone has already paid for
    a scan. Neither setting is a required config field: that would block collecting
    without a Paramify connection, which the framework is supposed to allow
    (docs/architecture_guide.md, step 3). The uploader will not guess either one.
    """
    if not e.fetcher.is_issue_report:
        return []
    # A reference unset in this shell may well be set where the run happens, so it is named, not "not set".
    first_unset = {name: var for name, var in reversed(merged.unset)}
    unset = {name for name in (ASSESSMENT_ID_FIELD, CLOSE_CYCLE_FIELD)
             if merged.values.get(name) is None and name in first_unset}
    errors = [] if structure else [
        f"{e.key}: {name} reads ${{env:{first_unset[name]}}}, a reference unset in this environment"
        for name in sorted(unset)]

    # One check for the entry, or one for each target once any target sets its own.
    if not any(t.values.get(n) for t in e.entry.targets for n in ASSESSMENT_FIELDS):
        return errors + _destination_errors(e.key, e.entry.use, assessment_for(None, merged.values), unset)
    policies: Dict[str, Dict[str, List[str]]] = {}  # {assessment: {close_cycle: the targets that set it}}
    for j, t in enumerate(e.entry.targets):
        where = f"{e.key} target[{j}]"
        dest = assessment_for(t.values, merged.values)
        errors += _destination_errors(where, f"{e.entry.use} --target {target_label(t.values)}", dest, unset)
        aid, close_cycle = dest[ASSESSMENT_ID_FIELD], dest[CLOSE_CYCLE_FIELD]
        if aid and close_cycle in CLOSE_CYCLE_VALUES:
            policies.setdefault(aid, {}).setdefault(close_cycle, []).append(where)
    return errors + [f"{e.key}: targets that share assessment {aid} set different {CLOSE_CYCLE_FIELD} values "
                     f"({'; '.join(f'{p}: ' + ', '.join(w) for p, w in by.items())})"
                     for aid, by in policies.items() if len(by) > 1]


def _destination_errors(where: str, selector: str, dest: Mapping[str, Any], unset: Iterable[str]) -> List[str]:
    """One destination's settings. `selector` is what the fix passes to `paramify assessments select`;
    a setting in `unset` already has its error."""
    errors = []
    if not dest[ASSESSMENT_ID_FIELD] and ASSESSMENT_ID_FIELD not in unset:
        errors.append(f"{where}: no {ASSESSMENT_ID_FIELD} set, so its report cannot be "
                      f"sent to Paramify (fix: paramify assessments select {selector})")
    close_cycle = dest[CLOSE_CYCLE_FIELD]
    if close_cycle is None:
        if CLOSE_CYCLE_FIELD not in unset:
            errors.append(f"{where}: no {CLOSE_CYCLE_FIELD} set — say whether the "
                          f"assessment's cycle closes after each run "
                          f"({' or '.join(CLOSE_CYCLE_VALUES)}; fix: paramify assessments "
                          f"select {selector} --close-cycle after_run|never)")
    # A target's reference is read at run time; resolved_target reports an unset one.
    elif not is_env_ref_attempt(close_cycle) and close_cycle not in CLOSE_CYCLE_VALUES:
        errors.append(f"{where}: {CLOSE_CYCLE_FIELD} is {close_cycle!r}; expected {' or '.join(CLOSE_CYCLE_VALUES)}")
    return errors


def _secret_errors(e: _Entry) -> List[str]:
    """Required secrets the manifest gives no reference for.

    effective_secrets, and skip the optional ones: the runner resolves a
    category-declared credential exactly like a fetcher-declared one, and it
    skips an optional secret the manifest omits. Demanding one here failed a
    manifest that runs perfectly well -- which is every manifest using a
    fetcher that declares the ambient-identity key pair.
    """
    errors = []
    for secret in effective_secrets(e.fetcher, e.spec):
        if not secret.required:
            continue
        if secret.per_target:
            errors += [f"{e.key} target[{j}] missing per_target secret '{secret.name}'"
                       for j, t in enumerate(e.entry.targets) if secret.name not in t.secrets]
        elif secret.name not in e.entry.secrets:
            errors.append(f"{e.key}: missing secret '{secret.name}'")
    return errors


def _pipeline_delivery_errors(ctx: _Context, e: _Entry) -> List[str]:
    """A pipeline file never goes direct (the upload engine refuses it too; this catches it before a run).
    A `direct` inherited from run.paramify is ignored (validate_notes says so); the entry's own is an error."""
    if not e.fetcher.is_pipeline:
        return []
    paramify = manifest_loader.resolved_paramify(ctx.parsed, e.entry, pipeline=True)
    return [f"{e.key}: {setting}: direct is not allowed on a pipeline fetcher; {PIPELINE_DIRECT}"
            for setting in ("delivery", "no_request") if paramify.get(setting) == "direct"]


def _validator_errors(ctx: _Context, manifest: dict, root: Path) -> List[str]:
    """A registry validator is not associated with a pipeline set. A validator already
    attached in the app does not refuse the upload. Only manifests with a pipeline
    entry pay for loading the registry."""
    if not any(e.fetcher.is_pipeline for e in ctx.known()):
        return []
    fetchers = dict(ctx.fetchers)
    try:
        scoped = validators.select_validators(
            validators.discover_validators(root).values(),
            validators.manifest_reference_ids(manifest, fetchers, include_pipeline=True))
        return validators.pipeline_conflicts(scoped, fetchers, manifest)
    except ValueError as err:
        return [f"validator registry: {err}"]


def _did_you_mean(name: str, names) -> str:
    close = difflib.get_close_matches(name, sorted(names), n=1, cutoff=0.75)
    return f" (did you mean {close[0]!r}?)" if close else ""


def unknown_config_keys(parsed, fetchers: Mapping, platforms: Mapping) -> List[str]:
    """Config keys the runner would carry but no fetcher reads: a platform key no fetcher of that category (nor its
    category file) declares, a platform block for no category, and an entry key its fetcher doesn't declare."""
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
    ctx = _Context.load(manifest, root, fetchers, platforms, structure)
    notes = _category_pattern_notes(ctx)
    notes += [f"{e.key}: config.{name} ({_held_patterns(ctx, value)})"
              for e in ctx.known() for name, value in e.entry.config.items()
              if _is_pattern_list(e, name) and patterns.is_reference(value)]
    notes += _target_reference_notes(ctx)
    if not UNKNOWN_CONFIG_KEYS_ARE_ERRORS:
        notes += unknown_config_keys(ctx.parsed, ctx.fetchers, ctx.platforms)
    notes += _duplicate_entry_notes(ctx)
    notes += _unused_concurrency_notes(ctx)
    notes += _unused_concurrent_categories_notes(ctx)
    notes += _pipeline_notes(ctx)
    return notes


# -- validate_notes' checks --------------------------------------------------- #


def _is_pattern_list(e: _Entry, name: str) -> bool:
    fdef = e.schema().get(name)
    return fdef is not None and fdef.type == patterns.TYPE


def _category_pattern_notes(ctx: _Context) -> List[str]:
    """For each category-wide pattern list: the entries that take it, replace it, or have no such setting."""
    notes = []
    for cat, block in ctx.parsed.platforms.items():
        entries = [e for e in ctx.known() if platform_category(e.fetcher) == cat]
        for key, value in block.config.items():
            if not any(_is_pattern_list(e, key) for e in entries):
                continue
            having = [e for e in entries if key in e.schema()]
            taking = [e.entry.use for e in having if key not in e.entry.config]
            own = [e.entry.use for e in having if key in e.entry.config]
            ignoring = [e.entry.use for e in entries if key not in e.schema()]
            note = (f"platforms.{cat}.config.{key} ({_held_patterns(ctx, value)}) applies to "
                    f"{len(taking)} of {len(entries)} {cat} entries: {', '.join(taking) or 'none'}")
            if own:
                note += f"; replaced by their own list in {', '.join(own)}"
            if ignoring:
                note += f"; not a setting of {', '.join(ignoring)}"
            notes.append(note)
    return notes


def _held_patterns(ctx: _Context, value: Any) -> str:
    """What a pattern list holds, for a note: its patterns, or what the ${env:VAR} it reads holds now (not with
    `structure`). A variable validate refuses as a secret's (in `secret_vars`, or a credential-like name) is never
    read: its error says why."""
    var = patterns.reference(value)
    if var is None:
        if patterns.reference_problem(value):
            return "a ${env:} reference that isn't read"
        n = patterns.count(value)
        return f"{n} pattern{'' if n == 1 else 's'}"
    if var in ctx.secret_vars or is_credential_env_name(var):
        return f"${{env:{var}}}, a secret's variable, not read"
    if ctx.structure:
        return f"${{env:{var}}}, not read"
    held = patterns.read(var)
    state = patterns.held_state(held)
    if state != "patterns":
        return f"no patterns: ${{env:{var}}} is {state}"
    n = len(patterns.parse(held)[0])
    return f"{n} pattern{'' if n == 1 else 's'} from ${{env:{var}}}"


def _target_reference_notes(ctx: _Context) -> List[str]:
    """One line naming the variables target values are read from, and how many targets read each. Only references
    validate accepts count: one it refuses is its error, not a value."""
    counts: Dict[str, int] = {}
    for e in ctx.known():
        for t, (read, _) in zip(e.entry.targets, ctx.resolved_targets(e)):
            accepted = {env_var_name(v) for k, v in t.values.items() if read.values[k] != v}
            for var in {name for name in accepted if name}:
                counts[var] = counts.get(var, 0) + 1
    if not counts:
        return []
    listed = ", ".join(f"{var} in {n} target{'' if n == 1 else 's'}" for var, n in sorted(counts.items()))
    return [f"target values from ${{env:}}: {listed}"]


def _duplicate_entry_notes(ctx: _Context) -> List[str]:
    """Entries that run one fetcher with no targets: each writes the same file names,
    so the runner fails every entry after the first (see executor._clobbered)."""
    keys: Dict[str, List[str]] = {}
    for e in ctx.known():
        if not e.fetcher.supports_targets:
            keys.setdefault(e.entry.use, []).append(e.key)
    notes = []
    for same in keys.values():
        if len(same) < 2:
            continue
        names = f"{', '.join(same[:-1])} and {same[-1]}"
        later = "the second entry's run fails" if len(same) == 2 else "every entry after the first fails"
        notes.append(f"entries {names} run the same fetcher with no targets; they write the same files, so {later}.")
    return notes


def _unused_concurrency_notes(ctx: _Context) -> List[str]:
    """Entries whose `concurrency` the runner ignores: only a fan-out of two or more targets runs at once."""
    notes = []
    for e in ctx.known():
        if e.entry.concurrency <= 1:
            continue
        if not e.fetcher.supports_targets:
            notes.append(f"{e.key}: concurrency {e.entry.concurrency} has no effect; the fetcher takes no targets")
        elif len(e.entry.targets) < 2:
            notes.append(f"{e.key}: concurrency {e.entry.concurrency} has no effect with fewer than two targets")
    return notes


def _unused_concurrent_categories_notes(ctx: _Context) -> List[str]:
    """`run.concurrent_categories` with fewer than two categories to run at once."""
    n = ctx.parsed.concurrent_categories
    categories = {e.fetcher.category for e in ctx.known() if not e.fetcher.is_comparator}
    if n <= 1 or len(categories) >= 2:
        return []
    return [f"concurrent_categories {n} has no effect; every fetcher entry is in one category"
            if categories else f"concurrent_categories {n} has no effect; the manifest has no fetcher entries"]


def _pipeline_notes(ctx: _Context) -> List[str]:
    """Settings on a pipeline fetcher that hold its batch, or that it ignores."""
    notes = []
    for e in ctx.known():
        if not e.fetcher.is_pipeline:
            continue
        if manifest_loader.resolved_paramify(ctx.parsed, e.entry, pipeline=True).get("approval") == "MANUAL":
            notes.append(f"{e.key}: approval MANUAL on a pipeline fetcher; "
                         f"the pipeline waits for someone to approve each batch")
        notes += [f"{e.key}: ignores run.paramify {setting}: direct; pipeline files always go in a batch"
                  for setting in manifest_loader.ignored_run_direct(ctx.parsed, e.entry)]
    return notes

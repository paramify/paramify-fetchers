"""Execute fetchers via subprocess — single-target or fanout.

The runner's contract with a fetcher:
- Set EVIDENCE_DIR to the per-run output directory (for a `kind: issue_report`
  fetcher, to the issue-reports/ subdirectory of it — see _invocation_dir)
- Set FETCHER_STATUS_FILE to a path the fetcher reports its failure reason to
- Resolve every declared secret and set the corresponding env var
- For fanout: also set target_schema fields → env vars per target_schema.<field>.env
- Exec the fetcher's entry script
- Capture stdout, stderr, exit code, duration
- Diff the output dir to discover what files the fetcher wrote
- Continue on per-target failures (each target is its own failure domain)
- With an entry's `concurrency` above 1, run up to that many targets at once,
  each writing to its own staging dir that is moved into place in target order
- For a comparator: set COMPARATOR_INPUTS to an index of its inputs' files, and
  pass no category secrets, config or passthrough env
"""

import dataclasses
import json
import os
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from typing import (
    Any,
    Callable,
    Dict,
    FrozenSet,
    Iterable,
    List,
    Mapping,
    NamedTuple,
    Optional,
    Set,
    Tuple,
    Union,
)

from framework import patterns
from framework.clock import utc_now
from framework.contract import (
    ConfigField,
    Fetcher,
    InvocationResult,
    ManifestEntry,
    PlatformConfig,
    PlatformSpec,
    TargetInstance,
    config_hint,
    effective_secrets,
)
from framework.discovery import DISCOVERY_DIR
from framework.issue_reports import (
    ASSESSMENT_ID_FIELD,
    ASSESSMENT_NAME_FIELD,
    CLOSE_CYCLE_FIELD,
    ISSUE_REPORTS_DIR,
)
from framework.secret_resolver import (
    SecretResolutionError,
    UnsetSecretError,
    env_var_name,
    is_env_ref_attempt,
    is_partial_env_ref,
    resolve,
)

_INHERITED_ENV_VARS = ("PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "USER", "TZ")

# Per-invocation wall-clock cap so a hung fetcher can't stall the whole run.
# Override per fetcher via runtime.timeout in fetcher.yaml.
_DEFAULT_TIMEOUT_SEC = 600
# Exit code recorded when the runner kills a fetcher for exceeding its timeout
# (matches the shell convention for SIGTERM-on-timeout).
_TIMEOUT_EXIT_CODE = 124

# Mask resolved secret VALUES out of captured fetcher output before it is
# persisted (envelope metadata.error, _run_metadata.json stderr_tail) or streamed
# to a front-end. The runner is the only place that knows the exact values it
# injected, so we redact those literals — not patterns/guesses. Values shorter
# than _MIN_SECRET_LEN_TO_MASK are left alone so a trivial secret like "1"/"true"
# can't blank out unrelated text and corrupt the evidence. This masks only what
# the runner injected verbatim; a secret the fetcher DERIVES at runtime or
# transforms (encodes/truncates) won't match, so fetchers must still never print
# secrets.
_REDACTION_PLACEHOLDER = "***REDACTED***"
_MIN_SECRET_LEN_TO_MASK = 5

# Env var naming the path a fetcher writes its failure report to. Deliberately
# OUTSIDE EVIDENCE_DIR: outputs are discovered by diffing that directory, so a
# .json dropped there would be collected as evidence and enveloped.
_STATUS_FILE_ENV = "FETCHER_STATUS_FILE"
# A comparator's input index; beside the status file, so outside EVIDENCE_DIR.
COMPARATOR_INPUTS_ENV = "COMPARATOR_INPUTS"
# Bound on the reported reason. Truncates the tail, not the head — the useful
# part of an error message is the front (stderr is the opposite; see envelope.py).
_STATUS_ERROR_MAX_CHARS = 4000
# error_code the runner sets when an invocation overwrote or deleted a file an
# earlier invocation in the same run wrote (see _clobbered).
OUTPUT_OVERWRITTEN_CODE = "output_overwritten"
# Exit code the runner records for an invocation it never started (setup failed).
_NOT_STARTED_EXIT_CODE = 255
# Prefix of the per-invocation staging dirs a concurrent fan-out writes to. A dot
# dir inside the run dir: the same filesystem as the destination, so moving the
# files into place is a rename, and no uploader collects it (they read top-level
# files). It is removed once the entry finishes.
_STAGING_PREFIX = ".paramify-staging-"


class _FileId(NamedTuple):
    """What tells one write of a file from another: a rewrite changes at least one."""
    ino: int
    size: int
    mtime_ns: int


def _file_ids(directory: Path) -> Dict[str, _FileId]:
    """Each regular file in `directory` by name, with its identity.

    Directories are left out: their mtime changes whenever a file is added
    inside them, which is not an overwrite.
    """
    if not directory.exists():
        return {}
    ids = {}
    for p in directory.iterdir():
        try:
            st = p.stat()
        except OSError:
            continue
        if p.is_file():
            ids[p.name] = _FileId(st.st_ino, st.st_size, st.st_mtime_ns)
    return ids


def _clobbered(before: Dict[str, _FileId], directory: Path) -> Tuple[List[str], Optional[str]]:
    """The names the invocation overwrote, and why it failed if it overwrote or
    deleted a file that existed before it ran.

    Outputs are found by the names that are new after an invocation, and the run
    directory is new for each run. So a file that was there before the invocation
    came from an earlier entry or target in this run. Fetchers pick fixed file
    names, so two entries of one fetcher, or a fan-out that names its file the
    same for each target, write over that file. The earlier evidence is then lost,
    and nothing else says so.
    """
    after = _file_ids(directory)
    overwritten = sorted(n for n, fid in before.items() if n in after and after[n] != fid)
    deleted = sorted(n for n in before if n not in after)
    return overwritten, _clobber_reason(overwritten, deleted)


def _clobber_reason(overwritten: List[str], deleted: List[str]) -> Optional[str]:
    """Why an invocation fails for writing over or deleting earlier files, or None if it did neither."""
    if not overwritten and not deleted:
        return None
    parts = []
    if overwritten:
        parts.append("overwrote " + ", ".join(overwritten))
    if deleted:
        parts.append("deleted " + ", ".join(deleted))
    return (f"{' and '.join(parts)}, which an earlier entry or target wrote in this run. "
            "Give each entry its own target, or remove the duplicate entry.")


def _redact(text: str, secret_values) -> str:
    """Replace each known secret value in `text` with a placeholder. Longest
    first, so a value that contains another is fully masked before its substring
    is processed. Safe on empty/None inputs."""
    if not text or not secret_values:
        return text
    maskable = sorted(
        (s for s in secret_values if isinstance(s, str) and len(s) >= _MIN_SECRET_LEN_TO_MASK),
        key=len,
        reverse=True,
    )
    for value in maskable:
        if value in text:
            text = text.replace(value, _REDACTION_PLACEHOLDER)
    return text


def _read_status_file(path: Path, secret_values) -> Tuple[Optional[str], Optional[str]]:
    """Read the failure reason a fetcher reported via $FETCHER_STATUS_FILE.

    Returns (error, code), either of which may be None.

    The file is fetcher-authored text, so it gets the same masking as captured
    stderr — this is the only place the injected secret values are still in
    scope, which is the whole reason the read happens here and not in
    framework/envelope.py.

    A missing, unreadable, malformed, or empty file is NOT an error. It means
    the fetcher didn't use the channel, and the envelope falls back to the
    stderr tail — the behavior every fetcher had before this existed. A fetcher
    must not be able to break a run by writing a bad status file.
    """
    try:
        raw = json.loads(path.read_text())
    except (OSError, ValueError):
        return None, None
    if not isinstance(raw, dict):
        return None, None
    error = raw.get("error")
    code = raw.get("code")
    error = (
        _redact(error, secret_values)[:_STATUS_ERROR_MAX_CHARS]
        if isinstance(error, str) and error.strip()
        else None
    )
    code = code if isinstance(code, str) and code.strip() else None
    return error, code


# passthrough_env mixes credential material (AWS_SECRET_ACCESS_KEY,
# AWS_SESSION_TOKEN, …) with non-sensitive identity/region selectors (AWS_PROFILE,
# AWS_DEFAULT_REGION, AWS_ROLE_ARN, …) and path/endpoint vars (…_FILE, …_URI). We
# mask the credential ones out of captured output, but NOT the selectors/paths —
# region/profile/ARN are legitimate evidence content and masking them would
# corrupt the evidence.
_SENSITIVE_NAME_PARTS = ("SECRET", "TOKEN", "PASSWORD", "PASSWD", "CREDENTIAL", "PRIVATE_KEY")


def _is_sensitive_env_name(name: str) -> bool:
    """Heuristic: does this env var NAME denote credential material (vs. an
    identity/region selector or a file/endpoint path)?"""
    up = name.upper()
    if up.endswith("_FILE") or up.endswith("_URI"):
        return False
    return any(part in up for part in _SENSITIVE_NAME_PARTS)


# Config references only: broader than _is_sensitive_env_name, which drives output masking and must leave
# selectors such as AWS_ACCESS_KEY_ID unmasked, while a config value never needs to read a key.
_CREDENTIAL_NAME_WORDS = {"KEY", "KEYS", "APIKEY", "PAT", "PASS", "PWD", "SAS"}


def is_credential_env_name(name: str) -> bool:
    """Does this env var NAME look like it holds a credential, for a config ${env:} reference to be refused?"""
    up = name.upper()
    if _is_sensitive_env_name(up):
        return True
    if up.endswith("_FILE") or up.endswith("_URI"):
        return False
    return bool(_CREDENTIAL_NAME_WORDS & set(up.split("_"))) or "CONNECTION_STRING" in up


def _coerce_env(value) -> str:
    """Serialize a config value for an env var. Booleans become lowercase
    'true'/'false' (what shell scripts compare against), everything else str()."""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


# Issue-report keys the manifest carries without any schema declaring them.
UNDECLARED_KEYS = (ASSESSMENT_ID_FIELD, ASSESSMENT_NAME_FIELD, CLOSE_CYCLE_FIELD)


class MergedConfig(NamedTuple):
    schema: Dict[str, ConfigField]
    values: Dict[str, object]       # what the runner injects, references resolved
    sources: Dict[str, str]         # per value: "entry", "platform" or "default"
    unset: List[Tuple[str, str]]    # (field, VAR) for every reference whose variable was unset or empty
    errors: Dict[str, str]          # per field: a reference the runner refuses
    referenced: Dict[str, str]      # per value read from a reference: the reference as written
    no_patterns: Dict[str, Tuple[str, str]]  # per referenced pattern list with no patterns: (VAR, its held_state)


def secret_env_vars(fetchers: Iterable[Fetcher], platform_specs: Iterable[PlatformSpec],
                    entries: Iterable[ManifestEntry]) -> FrozenSet[str]:
    """Every env var that may hold a secret: each fetcher's and category's declared secrets and static credentials,
    and each variable a secret reference in the manifest reads. No config reference may read one."""
    names = {s.env for f in fetchers for s in f.secrets if s.env}
    for spec in platform_specs:
        names |= {s.env for s in spec.secrets if s.env} | set(spec.credential_env)
    refs = [v for e in entries for v in (*e.secrets.values(), *(x for t in e.targets for x in t.secrets.values()))]
    return frozenset(names | {var for var in map(env_var_name, refs) if var})


def merged_config(
    fetcher: Fetcher,
    platform_spec: Optional[PlatformSpec],
    platform_cfg: Optional[PlatformConfig],
    entry: ManifestEntry,
    secret_vars: FrozenSet[str] = frozenset(),
    environ: Optional[Mapping[str, str]] = None,
) -> MergedConfig:
    """Resolve a fetcher's effective config.

    The precedence ladder, lowest to highest: schema defaults, platform values,
    per-fetcher values. A string field's value may be a ${env:VAR} reference; one
    whose variable is unset or empty gives way to the next value down, as if it
    had not been set. These are errors for that field, and the text as written
    stays the value so a view can show it: a reference on an integer or boolean
    field, a malformed one, one that is only part of the value, and one reading a
    variable whose name looks like a credential's or that holds a secret (this
    fetcher's, or any in `secret_vars`, see secret_env_vars), which is never resolved.
    A patterns field's value is checked against the prefixes it declares. It may be one whole ${env:VAR}
    reference holding the patterns comma-separated, checked the same way once read. A variable that is unset, empty,
    only separators or `none` means no patterns, never the next value down: the value is then "", as an empty list
    would be, and no_patterns records which (see patterns.held_state). Any other field refuses a list or a map.
    Only this fetcher's fields and the issue-report keys the manifest
    carries undeclared are resolved; any other key (a sibling fetcher's, or a
    stale one) passes through as written. Extracted from _apply_config so callers that need a resolved value
    the fetcher never sees can read it without re-implementing the ladder —
    `api.run()` does this for the issue-report `assessment_id`, which is resolved
    from the manifest but injected into no env var. `environ` (default
    os.environ) is where references are looked up; `paramify env` passes an
    empty one to learn every variable the config would read.
    """
    schema: Dict[str, ConfigField] = {}
    if platform_spec:
        schema.update(platform_spec.config_schema)
    schema.update(fetcher.config_schema)  # per-fetcher overrides platform on name clash

    platform_values = platform_cfg.config if platform_cfg else {}
    secret_vars = secret_env_vars([fetcher], [platform_spec] if platform_spec else [], [entry]) | secret_vars
    values: Dict[str, object] = {}
    sources: Dict[str, str] = {}
    unset: List[Tuple[str, str]] = []
    errors: Dict[str, str] = {}
    referenced: Dict[str, str] = {}
    no_patterns: Dict[str, Tuple[str, str]] = {}
    for name in dict.fromkeys([*schema, *platform_values, *entry.config]):
        fdef = schema.get(name) or ConfigField(name=name)
        resolved = name in schema or name in UNDECLARED_KEYS
        layers = (("entry", entry.config.get(name)), ("platform", platform_values.get(name)),
                  ("default", fdef.default))
        for source, value in layers:
            if value is None:
                continue
            var = env_var_name(value)
            if resolved and fdef.type == patterns.TYPE:
                if var and (var in secret_vars or is_credential_env_name(var)):
                    errors[name] = (f"config '{name}' reads ${{env:{var}}}, which holds a secret; "
                                    f"config references can't read secrets")
                elif var:
                    # Unset, empty or none is no patterns, as an empty list is; an entry's own still replaces the
                    # platform's. The notes say which, so it is never silent.
                    held = patterns.read(var, environ)
                    state = patterns.held_state(held)
                    if state != "patterns":
                        referenced[name], value = value, ""
                        no_patterns[name] = (var, state)
                    else:
                        referenced[name], value = value, held
                        # Checked pattern by pattern, so a reference inside the variable is refused, never read.
                        found = patterns.check(patterns.parse(held)[0], fdef.prefixes, fdef.bare, fdef.globs)
                        if found:
                            errors[name] = f"config '{name}' from ${{env:{var}}}: " + "; ".join(found)
                else:
                    found = patterns.problems(value, fdef.prefixes, fdef.bare, fdef.globs)
                    if found:
                        errors[name] = f"config '{name}': " + "; ".join(found)
            elif resolved and isinstance(value, (list, dict)):
                given = "list" if isinstance(value, list) else "map"
                where = {"entry": f"{fetcher.name}.config", "platform": f"platforms.{fetcher.category}.config",
                         "default": "its fetcher.yaml default"}[source]
                kind = f"{'an' if fdef.type[:1] in 'aeiou' else 'a'} {fdef.type}"
                errors[name] = (f"config '{name}' is {kind} field of {fetcher.name}, but {where} gives it a "
                                f"{given}; only a `type: patterns` field takes a list")
            elif resolved and is_partial_env_ref(value):
                errors[name] = f"config '{name}': a ${{env:}} reference must be the whole value, not part of it"
            elif resolved and var and (var in secret_vars or is_credential_env_name(var)):
                errors[name] = (f"config '{name}' reads ${{env:{var}}}, which holds a secret; "
                                f"config references can't read secrets")
            elif resolved and is_env_ref_attempt(value):
                if fdef.type != "string":
                    errors[name] = (f"config '{name}' is {fdef.type}; ${{env:}} references work on "
                                    f"string config fields only")
                else:
                    try:
                        referenced[name], value = value, resolve(value, environ)
                    except UnsetSecretError as e:
                        unset.append((name, e.env_var))
                        continue
                    except SecretResolutionError as e:
                        errors[name] = f"config '{name}': {e}"
            values[name], sources[name] = value, source
            break
    return MergedConfig(schema, values, sources, unset, errors, referenced, no_patterns)


def config_patterns(merged: MergedConfig) -> Optional[Dict[str, List[dict]]]:
    """Each pattern list the fetcher receives, item by item with its reason and where it was set ("entry",
    "platform" or "default", or "env" for one read from a ${env:} reference), for `metadata.config_patterns`. None
    when it receives no pattern, so that envelope stays as it was."""
    out: Dict[str, List[dict]] = {}
    for name, fdef in merged.schema.items():
        if fdef.type != patterns.TYPE or not fdef.env or name in merged.errors or name not in merged.values:
            continue
        source = "env" if name in merged.referenced else merged.sources[name]
        items = patterns.parse(merged.values[name])[0]
        if items:
            out[name] = [{"pattern": i.pattern, "reason": i.reason, "source": source} for i in items]
    return out or None


def config_patterns_unread(merged: MergedConfig) -> Optional[Dict[str, str]]:
    """Each pattern list the fetcher receives empty because its ${env:} reference holds no patterns, with what the
    variable held ("unset", "empty" or "none", see patterns.held_state), for `metadata.config_patterns_unread`. None
    when there is none, so that envelope stays as it was."""
    out = {name: state for name, (_, state) in merged.no_patterns.items() if merged.schema[name].env}
    return out or None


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
    if es is not None and es.per_target and not problems:
        # A per-target evidence set takes its reference id from the target's fields.
        # A target that can't fill it would send its evidence to no set, or another's.
        try:
            es.for_target(fetcher.target_values(values))
        except ValueError as e:
            problems.append(str(e))
    return TargetInstance(values=values, secrets=target.secrets), problems


def _apply_config(
    env: Dict[str, str],
    fetcher: Fetcher,
    platform_spec: Optional[PlatformSpec],
    platform_cfg: Optional[PlatformConfig],
    entry: ManifestEntry,
    secret_sink: Optional[set] = None,
    merged: Optional[MergedConfig] = None,
) -> None:
    """Inject each merged config field (see merged_config) that declares an `env`
    mapping. Also lets the platform's auth passthrough_env vars through the
    whitelist."""
    if merged is None:
        merged = merged_config(fetcher, platform_spec, platform_cfg, entry)
    if merged.errors:
        raise RuntimeError(f"{fetcher.name}: {next(iter(merged.errors.values()))}")

    for name, fdef in merged.schema.items():
        if not fdef.env:
            continue
        if name not in merged.values:
            if fdef.required:
                refs = ", ".join(f"${{env:{var}}}" for field, var in merged.unset if field == name)
                if refs:
                    raise RuntimeError(
                        f"{fetcher.name}: required config '{name}' reads {refs}, "
                        f"unset or empty in the runner's environment"
                    )
                raise RuntimeError(
                    f"{fetcher.name}: required config '{name}' has no value ({config_hint(fetcher, name)})"
                )
            if fdef.type == patterns.TYPE:
                env[fdef.env] = ""  # set, so the fetcher's load_dotenv() can't fill it from a .env
            continue
        value = merged.values[name]
        env[fdef.env] = patterns.to_env(value) if fdef.type == patterns.TYPE else _coerce_env(value)
    # A value read from a reference is masked out of captured output like a secret; the evidence is the fetcher's own.
    # A pattern list isn't: its patterns go into metadata.config_patterns as they would from the manifest.
    if secret_sink is not None:
        secret_sink.update(str(merged.values[name]) for name in merged.referenced
                           if merged.schema.get(name) is None or merged.schema[name].type != patterns.TYPE)

    passthrough = set(platform_spec.passthrough_env if platform_spec else [])
    if platform_cfg:
        passthrough.update(platform_cfg.passthrough_env)
    # A pattern list comes from the manifest, or the variable a reference there names, never from a passthrough.
    passthrough -= {fdef.env for fdef in merged.schema.values() if fdef.type == patterns.TYPE and fdef.env}
    for var in passthrough:
        if var in os.environ:
            value = os.environ[var]
            env[var] = value
            # Ambient creds (AWS_SECRET_ACCESS_KEY / AWS_SESSION_TOKEN, …) are
            # injected verbatim like declared secrets, so mask them out of
            # captured output too; identity/region/path selectors are not masked.
            if secret_sink is not None and _is_sensitive_env_name(var):
                secret_sink.add(value)


def _drop_superseded_credentials(
    env: Dict[str, str],
    target_set_env: List[str],
    platform_spec: Optional[PlatformSpec],
    shadow_sink: Optional[List[Tuple[str, str]]] = None,
) -> None:
    """Remove static credentials that a target's identity selector supersedes.

    A target naming `profile: Audit` is an explicit statement of WHICH identity
    to collect as. Static keys reach the same invocation through passthrough_env
    or a manifest `secrets:` block, and the AWS credential chain consults env
    keys BEFORE a profile's assume-role config whenever the profile is selected
    via AWS_PROFILE — the `--profile` FLAG suppresses the env provider, the env
    var does not. One stale key in the deployment therefore defeats every target
    of a multi-account fanout at once, and the failure names the wrong culprit:
    InvalidClientTokenId against a ~/.aws/config that is perfectly correct.

    Dropping is the only resolution that honours the manifest. Letting the key
    win collects the WRONG ACCOUNT's evidence under a target labelled with the
    right one — evidence that looks valid and is attributed to an account it did
    not come from, which is worse than a failed run.

    Scoped to targets deliberately: a target-LESS entry means "collect here", so
    ambient keys remain exactly how local dev and non-AWS runners authenticate.
    """
    if platform_spec is None or not target_set_env:
        return
    selectors = sorted(set(platform_spec.selector_env) & set(target_set_env))
    if not selectors:
        return
    for var in platform_spec.credential_env:
        if var in env:
            del env[var]
            if shadow_sink is not None:
                shadow_sink.append((var, selectors[0]))


def _emit_shadowed(
    shadowed: List[Tuple[str, str]], on_note: Optional[Callable[[str], None]]
) -> None:
    """Say which static credentials the target's selector displaced.

    Silence would be its own trap: the run goes green and nobody learns a stale
    key is still sitting in the deployment, ready to break every entry whose
    target does NOT name a profile.
    """
    if on_note is None or not shadowed:
        return
    names = ", ".join(sorted({var for var, _ in shadowed}))
    selector = shadowed[0][1]
    plural = "s" if len({var for var, _ in shadowed}) > 1 else ""
    on_note(
        f"target selects {selector}; ignored ambient credential{plural} {names} "
        f"for this invocation — env keys outrank a profile's assume-role config"
    )


def invocation_dir(fetcher: Fetcher, run_dir: Path) -> Path:
    """Where this fetcher writes — the run dir, or its issue-reports/ or discovery/ subdir.

    Redirecting EVIDENCE_DIR is what keeps issue reports out of the fetcher's
    concern entirely: an issue-report fetcher writes to EVIDENCE_DIR exactly like
    every other fetcher, and only the runner knows the path differs. The
    alternative — telling fetchers to write to a subdirectory — makes the layout
    a contributor's responsibility, which is how half of them would get it wrong.
    Discovery output gets its own subdir for the same reason, and because the
    evidence uploader collects every top-level *.json in a run.
    """
    if fetcher.is_issue_report:
        return run_dir / ISSUE_REPORTS_DIR
    if fetcher.is_discovery:
        return run_dir / DISCOVERY_DIR
    return run_dir


def _build_env(
    fetcher: Fetcher,
    entry: ManifestEntry,
    target: Optional[TargetInstance],
    output_dir: Path,
    platform_spec: Optional[PlatformSpec] = None,
    platform_cfg: Optional[PlatformConfig] = None,
    secret_sink: Optional[set] = None,
    note_sink: Optional[List[Tuple[str, str]]] = None,
    shadow_sink: Optional[List[Tuple[str, str]]] = None,
    merged: Optional[MergedConfig] = None,
) -> Dict[str, str]:
    """Build the env dict to pass to a single fetcher invocation.

    Does NOT inherit the runner's full env — only a small whitelist of innocuous
    vars (PATH for tool resolution, locale vars, etc.), plus any platform
    auth passthrough vars. Secrets and config are set explicitly from the
    manifest + fetcher.yaml + category platform spec.
    """
    env = {k: os.environ[k] for k in _INHERITED_ENV_VARS if k in os.environ}
    env["PYTHONUNBUFFERED"] = "1"
    env["EVIDENCE_DIR"] = str(output_dir.resolve())

    _apply_config(env, fetcher, platform_spec, platform_cfg, entry, secret_sink, merged)

    # An optional secret the manifest omits is simply not injected: the fetcher's
    # credential chain falls through to ambient identity (IRSA, workload identity,
    # managed identity). Omitting a REQUIRED one is still a hard error before the
    # fetcher runs, which is the fail-fast the ambient categories otherwise lack.
    #
    # A reference the manifest DOES carry but cannot resolve is treated the same
    # way when the secret is optional. That case is not hypothetical: the TUI
    # auto-wires every optional secret to its default env var on add, so an
    # ambient deployment (ECS task role, IRSA) inherits `${env:AWS_ACCESS_KEY_ID}`
    # refs for keys it deliberately does not set. Erroring there fails the whole
    # entry at setup, before the fetcher runs, for credentials it never needed.
    # A MALFORMED reference still raises even when optional — that is an
    # authoring bug, not an ambient deployment, and silently ignoring it would
    # hand the fetcher a literal "${env:...}" or skip a credential the operator
    # meant to supply.
    for secret in effective_secrets(fetcher, platform_spec):
        if secret.per_target:
            if target is None:
                if not secret.required:
                    continue
                raise RuntimeError(
                    f"{fetcher.name}: per_target secret '{secret.name}' "
                    f"declared but no target was provided"
                )
            ref = target.secrets.get(secret.name)
            if ref is None:
                if not secret.required:
                    continue
                raise RuntimeError(
                    f"{fetcher.name}: target is missing per_target secret '{secret.name}'"
                )
        else:
            ref = entry.secrets.get(secret.name)
            if ref is None:
                if not secret.required:
                    continue
                raise RuntimeError(
                    f"{fetcher.name}: manifest entry is missing secret '{secret.name}'"
                )
        try:
            resolved = resolve(ref)
        except UnsetSecretError as e:
            if secret.required:
                raise
            if note_sink is not None:
                note_sink.append((secret.name, e.env_var))
            continue
        env[secret.env] = resolved
        if secret_sink is not None:
            secret_sink.add(resolved)

    target_set: List[str] = []
    if target is not None:
        for field_name, field_spec in fetcher.target_schema.items():
            if not field_spec.env:
                continue
            value = target.values.get(field_name, field_spec.default)
            if value is None and field_spec.required:
                raise RuntimeError(
                    f"{fetcher.name}: target is missing required field '{field_name}'"
                )
            if value is not None:
                env[field_spec.env] = str(value)
                target_set.append(field_spec.env)

    # Last, so it sees every credential the steps above injected, from either
    # source: passthrough_env (ambient) or a manifest `secrets:` block.
    _drop_superseded_credentials(env, target_set, platform_spec, shadow_sink)

    return env


#: Ceiling on waiting for the drain threads once the child is gone, shared
#: across both joins. Reachable when a fetcher leaves a grandchild holding
#: the pipe — either one that escaped the process group, or one left running
#: by a fetcher that exited 0, which no timeout covers.
_DRAIN_JOIN_TIMEOUT = 10.0


def _kill_process_group(proc: subprocess.Popen) -> None:
    """SIGKILL the child's whole process group, falling back to the child alone.

    start_new_session put the child in its own group, so this reaches the
    grandchildren a bash fetcher spawned. Both lookups race with normal exit:
    the process may be gone between wait() timing out and the kill landing,
    which is not an error.
    """
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except ProcessLookupError:
            pass


class _Running:
    """The fetcher processes a concurrent fan-out (or a whole run) has running, so an interrupt can stop them all.

    stop() kills every one and marks the group stopped; a process added after
    that is killed at once, which covers a worker that started its fetcher
    while the interrupt was being handled.

    A group can have a `parent` (the run's group, when entries of different
    categories run at once): every process is registered with both, so stopping
    the run reaches a fan-out's processes, while stopping a fan-out leaves its
    siblings in other categories running.
    """

    def __init__(self, parent: Optional["_Running"] = None) -> None:
        self._lock = threading.Lock()
        self._procs: Set[subprocess.Popen] = set()
        self._stopped = False
        self._parent = parent

    @property
    def stopped(self) -> bool:
        with self._lock:
            stopped = self._stopped
        return stopped or (self._parent is not None and self._parent.stopped)

    def add(self, proc: subprocess.Popen) -> None:
        if self._parent is not None:
            self._parent.add(proc)
        with self._lock:
            self._procs.add(proc)
            stopped = self._stopped
        if stopped:
            _kill_process_group(proc)

    def discard(self, proc: subprocess.Popen) -> None:
        if self._parent is not None:
            self._parent.discard(proc)
        with self._lock:
            self._procs.discard(proc)

    def stop(self) -> None:
        with self._lock:
            self._stopped = True
            procs = list(self._procs)
        for proc in procs:
            _kill_process_group(proc)


@contextmanager
def sigterm_exits():
    """Turn SIGTERM into SystemExit(143) for the duration, so a terminated run stops its fetchers.

    Python's default SIGTERM ends the process without unwinding, which leaves
    every running fetcher behind in its own session. As an exception, it reaches
    the same cleanup as Ctrl-C. Signal handlers can only be set from the main
    thread; anywhere else this does nothing.
    """
    if threading.current_thread() is not threading.main_thread():
        yield
        return

    def handler(signum, frame):
        raise SystemExit(128 + signum)

    previous = signal.signal(signal.SIGTERM, handler)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, previous)


def _drain(stream, sink: List[str], on_line: Optional[Callable[[str], None]],
           secret_values=None) -> None:
    """Read a subprocess pipe to EOF, accumulating lines and optionally
    forwarding each to on_line. Runs in its own thread so stdout/stderr are
    drained concurrently (no pipe-buffer deadlock) and stdout can stream live.
    Forwarded lines are secret-redacted so a live front-end never shows an
    injected secret value; the accumulated sink is redacted once at the end."""
    try:
        for line in stream:
            sink.append(line)
            if on_line is not None:
                try:
                    on_line(_redact(line.rstrip("\n"), secret_values))
                except Exception:
                    # A raising consumer must not take the fetcher down with it.
                    # This thread's finally closes the pipe, the child dies on
                    # its next write, and the run reports a fetcher failure for
                    # a failure the runner caused. The TUI is the live case: it
                    # forwards each line as a Textual message, which raises once
                    # the screen is torn down — quitting mid-run would fail the
                    # fetcher. Dropping the line is the right trade; the sink
                    # still has it, so nothing is lost from the record.
                    on_line = None
    finally:
        stream.close()


def _invoke(
    fetcher: Fetcher,
    env: Dict[str, str],
    target: Optional[TargetInstance],
    output_dir: Path,
    on_line: Optional[Callable[[str], None]] = None,
    secret_values=None,
    run_dir: Optional[Path] = None,
    inputs_index: Optional[dict] = None,
    entry_key: Optional[str] = None,
    patterns_meta: Optional[Dict[str, List[dict]]] = None,
    running: Optional[_Running] = None,
    patterns_unread: Optional[Dict[str, str]] = None,
) -> InvocationResult:
    """Run one fetcher invocation.

    When on_line is provided, each stdout line is forwarded as it arrives (live
    streaming for front-ends such as the TUI run console). When None, behavior
    matches the previous blocking run — full stdout/stderr are still captured
    into the result either way. The wall-clock timeout fires even if the fetcher
    emits no output.

    `output_dir` is where the fetcher writes; `run_dir` is the root the reported
    outputs are named relative to. They differ only for an issue-report fetcher,
    and defaulting run_dir to output_dir keeps every existing caller correct.
    """
    run_dir = run_dir or output_dir
    if fetcher.runtime_type == "python":
        cmd = [sys.executable, str(fetcher.entry_path)]
    elif fetcher.runtime_type == "bash":
        cmd = ["bash", str(fetcher.entry_path)]
    else:
        raise RuntimeError(f"Unknown runtime: {fetcher.runtime_type}")

    started_at = utc_now()
    start = time.monotonic()

    before = {p.name for p in output_dir.iterdir()} if output_dir.exists() else set()
    before_ids = _file_ids(output_dir)

    timeout = fetcher.runtime_timeout or _DEFAULT_TIMEOUT_SEC

    # The status file lives in a per-invocation temp dir that goes away with the
    # invocation, so it can never be mistaken for evidence or outlive the run.
    # Cleanup errors are swallowed: a fetcher that leaves something undeletable
    # in there must not fail an invocation that otherwise succeeded.
    with tempfile.TemporaryDirectory(prefix="paramify-status-", ignore_cleanup_errors=True) as status_dir:
        status_path = Path(status_dir) / "status.json"
        env = {**env, _STATUS_FILE_ENV: str(status_path)}
        if inputs_index is not None:
            index_path = Path(status_dir) / "inputs.json"
            index_path.write_text(json.dumps(inputs_index, indent=2, default=str))
            env[COMPARATOR_INPUTS_ENV] = str(index_path)

        proc = subprocess.Popen(
            cmd,
            env=env,
            cwd=str(fetcher.path),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,  # line-buffered so on_line fires per line
            # Own process group, so a timeout can kill the whole tree. Most
            # fetchers here are bash and shell out to aws/curl/kubectl; killing
            # only the direct child leaves the grandchild holding the inherited
            # pipe, and the drain threads then block until *it* exits.
            start_new_session=True,
        )

        stdout_lines: List[str] = []
        stderr_lines: List[str] = []
        t_out = threading.Thread(target=_drain, args=(proc.stdout, stdout_lines, on_line, secret_values))
        t_err = threading.Thread(target=_drain, args=(proc.stderr, stderr_lines, None, secret_values))
        t_out.start()
        t_err.start()

        if running is not None:
            running.add(proc)
        timed_out = False
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_process_group(proc)
            proc.wait()
        except BaseException:
            # Ctrl-C or a SIGTERM turned into SystemExit: the fetcher is in its
            # own session, so nothing else would stop it.
            _kill_process_group(proc)
            proc.wait()
            raise
        finally:
            if running is not None:
                running.discard(proc)

        # The group kill closes every inherited pipe write end, so both threads
        # see EOF. The deadline is belt-and-braces, and it covers the case a
        # timeout does NOT: a fetcher that exits 0 having left a grandchild
        # running in the background still holds the pipe open, and no kill is
        # ever issued for it. One shared deadline across both joins, so the
        # bound is what it says rather than twice it. Losing a few trailing log
        # lines beats never returning.
        drain_deadline = time.monotonic() + _DRAIN_JOIN_TIMEOUT
        t_out.join(timeout=max(0.0, drain_deadline - time.monotonic()))
        t_err.join(timeout=max(0.0, drain_deadline - time.monotonic()))

        # Read before the temp dir is removed. Skipped on timeout: the runner's
        # own "killed" message below is the accurate reason, and a status file
        # the fetcher managed to write first would only hide it.
        error, error_code = (None, None) if timed_out else _read_status_file(status_path, secret_values)

    exit_code = _TIMEOUT_EXIT_CODE if timed_out else proc.returncode
    stdout = _redact("".join(stdout_lines), secret_values)
    stderr = _redact("".join(stderr_lines), secret_values)
    if timed_out:
        stderr += f"\nrunner: killed — exceeded timeout of {timeout}s"

    duration = time.monotonic() - start
    completed_at = utc_now()

    after = {p.name for p in output_dir.iterdir()} if output_dir.exists() else set()
    # Reported relative to the run dir, so every consumer — _run_metadata.json,
    # api._run_summary, the sidecar — reads one path convention regardless of
    # which subdirectory the fetcher actually wrote to.
    rel = output_dir.relative_to(run_dir) if output_dir != run_dir else None
    outputs = sorted(f"{rel}/{name}" if rel else name for name in (after - before))

    overwritten, clobber = _clobbered(before_ids, output_dir)

    result = InvocationResult(
        fetcher_name=fetcher.name,
        fetcher_version=fetcher.version,
        target=target.values if target else None,
        started_at=started_at,
        completed_at=completed_at,
        duration_sec=round(duration, 3),
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        outputs=outputs,
        error=error,
        error_code=error_code,
        entry_key=entry_key,
        config_patterns=patterns_meta,
        config_patterns_unread=patterns_unread,
    )
    _fail_for_clobber(result, [f"{rel}/{name}" if rel else name for name in overwritten], clobber)
    return result


def _fail_for_clobber(result: InvocationResult, overwritten: List[str], clobber: Optional[str]) -> None:
    """Record what the invocation wrote over, and fail it if it overwrote or deleted earlier files.

    A file the invocation wrote over is not one of its outputs (its name was
    there before), so it would be lost without a word. Fail the invocation the
    way a timeout does: a non-zero exit, a reason, and the runner's own code.
    """
    result.overwritten = overwritten
    if not clobber:
        return
    if result.exit_code == 0:
        result.exit_code = 1
    result.error = f"{result.error}; {clobber}" if result.error else clobber
    result.error_code = result.error_code or OUTPUT_OVERWRITTEN_CODE
    result.stderr += f"\nrunner: {clobber}"


def _emit_notes(
    notes: List[Tuple[str, str]], on_note: Optional[Callable[[str], None]]
) -> None:
    """Surface runner-side setup notes about how an invocation was assembled.

    Deliberately NOT on_line: that channel carries the fetcher's own stdout and
    the CLI drops it unless asked, whereas skipping a credential must not be
    silent. A typo'd var name looks exactly like an ambient deployment, and the
    fetcher would then collect under whatever identity the environment happens
    to hold — so the operator has to see which credential was dropped.
    """
    if on_note is None or not notes:
        return
    # One line per invocation, not per secret: a cloud category declares three
    # or four static-key secrets and an ambient deployment drops all of them, so
    # per-secret notes would bury the run output in text nobody reads.
    dropped = ", ".join(f"{name} (${{env:{var}}})" for name, var in notes)
    plural = "s" if len(notes) > 1 else ""
    on_note(
        f"{len(notes)} optional secret{plural} not injected — reference{plural} "
        f"unset: {dropped}. Credential chain falls through to ambient identity."
    )


def _emit_config_notes(merged: MergedConfig, on_note: Optional[Callable[[str], None]]) -> None:
    """Say which config ${env:} references were unset and what applied instead, and which pattern lists hold no
    patterns because their reference's variable is unset, empty or none."""
    if on_note is None:
        return
    for name, (var, state) in merged.no_patterns.items():
        on_note(f"{name}: {patterns.no_patterns(var, state)}.")
    unset = [(name, var) for name, var in merged.unset if name not in merged.errors]
    if not unset:
        return
    refs: Dict[str, List[str]] = {}
    for name, var in unset:
        refs.setdefault(name, []).append(f"${{env:{var}}}")
    applied = {"platform": "the platform value", "default": "the default"}
    fields = "; ".join(f"{name} ({', '.join(r)}) uses {applied.get(merged.sources.get(name, ''), 'no value')}"
                       for name, r in refs.items())
    plural = "s" if len(unset) > 1 else ""
    on_note(f"{len(unset)} config reference{plural} unset: {fields}.")


def run_entry(
    fetcher: Fetcher,
    entry: ManifestEntry,
    output_dir: Path,
    platform_spec: Optional[PlatformSpec] = None,
    platform_cfg: Optional[PlatformConfig] = None,
    on_line: Optional[Callable[[str], None]] = None,
    on_note: Optional[Callable[[str], None]] = None,
    inputs_index: Optional[dict] = None,
    secret_vars: FrozenSet[str] = frozenset(),
    entry_key: Optional[str] = None,
    running: Optional[_Running] = None,
) -> List[InvocationResult]:
    """Run one manifest entry: single invocation, or one per target for fanout.

    Per-target failures are isolated — they don't abort sibling targets.
    When on_line is provided, each invocation streams its stdout lines to it.
    on_note reports how the invocation was assembled — an optional secret
    dropped because its reference could not be resolved, a config reference
    that was unset, and a static credential ignored because the target named an
    identity that supersedes it.

    `output_dir` is the run directory. An issue-report fetcher is pointed at its
    issue-reports/ subdirectory instead, and reports its outputs relative to the
    run dir either way (see invocation_dir / _invoke).

    `secret_vars` are the secret variables of the whole catalog and manifest
    (secret_env_vars), which no config reference may read.

    `entry_key` is stamped on every InvocationResult, whatever the number of targets.

    A comparator gets `inputs_index` as $COMPARATOR_INPUTS. Callers pick the
    category blocks with contract.platform_for, which gives a comparator none: no
    secrets, config or passthrough env, so it gets no credentials from the runner.

    `entry.concurrency` above 1 runs up to that many targets at once (see
    _run_concurrently). Results are in target order either way.

    `running` registers every fetcher process this entry starts, so a caller
    running entries on other threads can stop them all on an interrupt.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    inv_dir = invocation_dir(fetcher, output_dir)
    inv_dir.mkdir(parents=True, exist_ok=True)
    # Config is per entry: merged once, and its notes given once, whatever the number of targets.
    merged = merged_config(fetcher, platform_spec, platform_cfg, entry, secret_vars)
    _emit_config_notes(merged, on_note)
    patterns_meta = config_patterns(merged)
    patterns_unread = config_patterns_unread(merged)

    if not fetcher.supports_targets:
        secrets_seen: set = set()
        notes: List[Tuple[str, str]] = []
        env = _build_env(fetcher, entry, None, inv_dir, platform_spec, platform_cfg,
                         secrets_seen, notes, merged=merged)
        _emit_notes(notes, on_note)
        return [_invoke(fetcher, env, None, inv_dir, on_line, secrets_seen, output_dir,
                        inputs_index, entry_key=entry_key, patterns_meta=patterns_meta,
                        running=running, patterns_unread=patterns_unread)]

    if not entry.targets:
        # No targets[] given. If every target field is optional, run once with the
        # ambient identity/region (the AWS credential chain's default) rather than
        # fanning out — "collect where deployed." A still-required target field is a
        # real manifest error, so keep raising in that case.
        if any(f.required for f in fetcher.target_schema.values()):
            raise RuntimeError(
                f"{fetcher.name}: supports_targets but manifest entry has no targets[]"
            )
        secrets_seen = set()
        notes = []
        env = _build_env(fetcher, entry, None, inv_dir, platform_spec, platform_cfg,
                         secrets_seen, notes, merged=merged)
        _emit_notes(notes, on_note)
        return [_invoke(fetcher, env, None, inv_dir, on_line, secrets_seen, output_dir,
                        entry_key=entry_key, patterns_meta=patterns_meta, running=running,
                        patterns_unread=patterns_unread)]

    # Each target's ${env:} field values are read here, once; one that can't be read fails that target alone.
    target_secret_vars = secret_env_vars([fetcher], [platform_spec] if platform_spec else [], [entry]) | secret_vars
    unread: Dict[int, str] = {}
    targets: List[TargetInstance] = []
    for written in entry.targets:
        target, problems = resolved_target(fetcher, written, target_secret_vars)
        if problems:
            target = written
            unread[id(target)] = "; ".join(problems)
        targets.append(target)
    entry = dataclasses.replace(entry, targets=targets)

    def setup(target: TargetInstance, env_dir: Path):
        """The env and seen secrets for one target, or the failed result if it cannot be set up."""
        secrets_seen: set = set()
        if id(target) in unread:
            reason = f"runner: failed to set up target invocation: {fetcher.name}: target {unread[id(target)]}"
            return _not_started(fetcher, target, entry_key, reason, "runner_setup_failed"), None
        try:
            notes: List[Tuple[str, str]] = []
            shadowed: List[Tuple[str, str]] = []
            env = _build_env(fetcher, entry, target, env_dir, platform_spec, platform_cfg,
                             secrets_seen, notes, shadowed, merged)
            _emit_notes(notes, on_note)
            _emit_shadowed(shadowed, on_note)
            return env, secrets_seen
        except (RuntimeError, SecretResolutionError) as e:
            # The fetcher never ran, so it had no chance to report anything. The
            # runner knows exactly what went wrong here, so it fills the channel
            # in itself rather than leaving the envelope to guess from stderr.
            reason = _redact(f"runner: failed to set up target invocation: {e}", secrets_seen)
            return _not_started(fetcher, target, entry_key, reason, "runner_setup_failed"), None

    if entry.concurrency > 1 and len(entry.targets) > 1:
        return _run_concurrently(fetcher, entry, output_dir, inv_dir, setup, on_line,
                                 entry_key, patterns_meta, running, patterns_unread)

    results = []
    for target in entry.targets:
        env, secrets_seen = setup(target, inv_dir)
        if secrets_seen is None:
            results.append(env)
            continue
        results.append(_invoke(fetcher, env, target, inv_dir, on_line, secrets_seen, output_dir,
                               entry_key=entry_key, patterns_meta=patterns_meta, running=running,
                               patterns_unread=patterns_unread))
    return results


def _not_started(fetcher: Fetcher, target: Optional[TargetInstance], entry_key: Optional[str],
                 reason: str, error_code: str) -> InvocationResult:
    """The failed result of an invocation the runner never started."""
    now = utc_now()
    return InvocationResult(
        fetcher_name=fetcher.name,
        fetcher_version=fetcher.version,
        target=target.values if target else None,
        started_at=now,
        completed_at=now,
        duration_sec=0.0,
        exit_code=_NOT_STARTED_EXIT_CODE,
        stdout="",
        stderr=reason,
        outputs=[],
        error=reason,
        error_code=error_code,
        entry_key=entry_key,
    )


def _target_label(target: TargetInstance) -> str:
    return ", ".join(f"{k}={v}" for k, v in target.values.items()) or "target"


def _run_concurrently(fetcher, entry, output_dir, inv_dir, setup, on_line,
                      entry_key, patterns_meta, parent: Optional[_Running] = None,
                      patterns_unread: Optional[Dict[str, str]] = None) -> List[InvocationResult]:
    """Run an entry's targets up to entry.concurrency at a time.

    Every target is set up first, in target order and on this thread, so notes
    arrive in the order a serial run gives them. Each invocation then writes to
    its own empty staging dir (EVIDENCE_DIR), so its outputs are exactly what it
    wrote, whatever its siblings are doing. Staged files are moved into the
    invocation dir in target order, as each target and every one before it is
    done, so a name two targets share is caught as an overwrite of the earlier
    target's file, as in a serial run. A fetcher cannot see its siblings' files
    while it runs, so it can no longer delete an earlier target's file.

    Live lines are prefixed with the target, since siblings interleave, and the
    callback is never called from two threads at once.
    """
    staging_root = output_dir / f"{_STAGING_PREFIX}{secrets.token_hex(4)}"
    lock = threading.Lock()
    rel = inv_dir.relative_to(output_dir) if inv_dir != output_dir else None

    def line_sink(target):
        if on_line is None:
            return None
        label = _target_label(target)

        def forward(line: str) -> None:
            with lock:
                on_line(f"[{label}] {line}")
        return forward

    running = _Running(parent)

    def work(target, env, secrets_seen, stage):
        return _invoke(fetcher, env, target, stage, line_sink(target), secrets_seen, stage,
                       entry_key=entry_key, patterns_meta=patterns_meta, running=running,
                       patterns_unread=patterns_unread)

    results: List[InvocationResult] = []
    try:
        with ThreadPoolExecutor(max_workers=min(entry.concurrency, len(entry.targets)),
                                thread_name_prefix=f"paramify-{fetcher.name}") as pool:
            prepared = []
            for i, target in enumerate(entry.targets):
                stage = staging_root / str(i)
                stage.mkdir(parents=True)
                prepared.append((target, stage, *setup(target, stage)))
            # Submitted only once every note is out, so on_note (this thread) and
            # on_line (the workers) are never called at the same time.
            # Each item is the submitted invocation, or the result of a target whose setup failed.
            pending: List[Tuple[Union["Future[InvocationResult]", InvocationResult], Path]] = [
                (env if secrets_seen is None else pool.submit(work, target, env, secrets_seen, stage), stage)
                for target, stage, env, secrets_seen in prepared
            ]
            try:
                for item, stage in pending:
                    if isinstance(item, InvocationResult):
                        results.append(item)
                        continue
                    result = item.result()
                    names = [(f"{rel}/{src.name}" if rel else src.name, src, inv_dir / src.name)
                             for src in sorted(stage.iterdir())]
                    _merge_staged(result, names)
                    results.append(result)
            except BaseException:
                pool.shutdown(wait=False, cancel_futures=True)
                running.stop()
                raise
    finally:
        shutil.rmtree(staging_root, ignore_errors=True)
    return results


def _merge_staged(result: InvocationResult, names: List[Tuple[str, Path, Path]]) -> None:
    """Move what one staged invocation wrote into place, and set its outputs.

    `names` is (output name, staged path, destination) for each thing it wrote.
    A destination that already exists came from an earlier entry or target, as
    in a serial run: a file is replaced and the invocation fails for overwriting
    it; a directory is merged into and is not one of its outputs; a file and a
    directory of one name are left as they were, and the invocation fails.
    A staged path that is gone was removed by a later target of the same entry,
    so it stays an output, as in a serial run.
    """
    outputs, overwritten, conflicts = [], [], []
    for name, src, dest in names:
        if not src.exists() and not src.is_symlink():
            outputs.append(name)
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        if not dest.exists() and not dest.is_symlink():
            os.replace(src, dest)
            outputs.append(name)
        elif src.is_dir() and not src.is_symlink() and dest.is_dir() and not dest.is_symlink():
            conflicts.extend(_merge_dir(src, dest, name))
        elif dest.is_file() and not src.is_dir():
            os.replace(src, dest)
            overwritten.append(name)
        else:
            conflicts.append(name)
    result.outputs = sorted(outputs)
    clobber = _clobber_reason(overwritten, [])
    if conflicts:
        both = (f"wrote {', '.join(conflicts)}, which an earlier entry or target wrote in this run "
                f"as a different kind of file; kept the earlier one")
        clobber = f"{clobber}; {both}" if clobber else both
    _fail_for_clobber(result, list(result.overwritten or []) + overwritten, clobber)


def _merge_dir(src: Path, dest: Path, name: str) -> List[str]:
    """Move src's contents into the existing dir dest, as a serial run would have left it.

    A file replaces a file of the same name. Where a file and a directory share a
    name, the earlier one stays: a serial fetcher could not have written over it.
    Returns those names, under name (src's path in the invocation dir).
    """
    conflicts: List[str] = []
    for child in sorted(src.iterdir()):
        target = dest / child.name
        child_name = f"{name}/{child.name}"
        child_dir = child.is_dir() and not child.is_symlink()
        target_dir = target.is_dir() and not target.is_symlink()
        if child_dir and target_dir:
            conflicts.extend(_merge_dir(child, target, child_name))
        elif not target.exists() and not target.is_symlink():
            os.replace(child, target)
        elif not child_dir and not target_dir:
            os.replace(child, target)
        else:
            conflicts.append(child_name)
    return conflicts


def entry_staging_dir(run_dir: Path, index: int) -> Path:
    """A fresh staging dir for one entry that runs alongside entries of other categories.

    It mirrors the run dir (issue-reports/ and discovery/ subdirs included), so
    run_entry can be pointed at it unchanged; merge_staged_entry moves its files
    into the run dir afterwards. The name starts with a dot, like a fan-out's
    staging dir, so nothing that reads the run dir mistakes it for evidence.
    """
    stage = run_dir / f"{_STAGING_PREFIX}entry-{index}-{secrets.token_hex(4)}"
    stage.mkdir(parents=True)
    return stage


def merge_staged_entry(results: List[InvocationResult], stage: Path, run_dir: Path) -> None:
    """Move what one staged entry wrote into the run dir, in result order, then remove the stage.

    Called in manifest order, so the run dir ends as a serial run leaves it (see
    _merge_staged). Outputs are already named relative to the run dir.
    """
    try:
        for result in results:
            _merge_staged(result, [(name, stage / name, run_dir / name) for name in result.outputs])
    finally:
        shutil.rmtree(stage, ignore_errors=True)

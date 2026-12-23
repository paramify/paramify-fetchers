"""Load and validate run manifests."""

from pathlib import Path
from typing import Any, Dict, List, Mapping, Sequence

from framework import yaml_io
from framework.config_loader import schema_validator
from framework.contract import (
    Fetcher,
    Manifest,
    ManifestEntry,
    PlatformConfig,
    TargetInstance,
)


def schema_errors(data: dict, repo_root: Path) -> List[str]:
    """Return manifest schema-validation errors as readable strings (empty if valid)."""
    _, validator = schema_validator(repo_root, "run_manifest_schema.json")
    return [
        f"{'.'.join(str(p) for p in e.absolute_path) or '<root>'}: {e.message}"
        for e in validator.iter_errors(data)
    ]


def parse_targets(entry: Mapping[str, Any]) -> List[TargetInstance]:
    """A manifest entry's targets: each one's field values, and its `secrets` apart."""
    return [
        TargetInstance(values={k: v for k, v in t.items() if k != "secrets"}, secrets=t.get("secrets") or {})
        for t in entry.get("targets") or []
        if isinstance(t, dict)
    ]


def parse_manifest(data: dict) -> Manifest:
    """Build a Manifest from an already-loaded (and ideally schema-valid) dict.

    Pure structure mapping — does NOT schema-validate. Callers that read from
    disk go through load_manifest (which validates first); the api facade and
    in-memory editors validate separately via schema_errors().
    """
    run = data["run"]
    output_dir = Path(run.get("output_dir", "./evidence"))

    platforms = {}
    for category, pdata in (run.get("platforms") or {}).items():
        pdata = pdata or {}
        auth = pdata.get("auth") or {}
        platforms[category] = PlatformConfig(
            config=pdata.get("config") or {},
            passthrough_env=list(auth.get("passthrough_env") or []),
        )

    entries = []
    for entry in run["fetchers"]:
        targets = parse_targets(entry)
        entries.append(ManifestEntry(
            use=entry["use"],
            config=entry.get("config") or {},
            secrets=entry.get("secrets") or {},
            targets=targets,
            paramify=entry.get("paramify") or {},
            concurrency=entry.get("concurrency") or 1,
        ))

    return Manifest(output_dir=output_dir, entries=entries, platforms=platforms,
                    paramify=run.get("paramify") or {}, schedule=run.get("schedule") or {},
                    concurrent_categories=run.get("concurrent_categories") or 1)


def entry_keys(entries: Sequence[ManifestEntry]) -> List[str]:
    """A stable key per manifest entry: the fetcher name, with `#n` added to the
    second and later entries that use the same fetcher (`aws_iam_mfa`, `aws_iam_mfa#1`)."""
    seen: Dict[str, int] = {}
    keys = []
    for e in entries:
        n = seen.get(e.use, 0)
        seen[e.use] = n + 1
        keys.append(e.use if n == 0 else f"{e.use}#{n}")
    return keys


def select_only_entries(
    entries: Sequence[ManifestEntry],
    only: Sequence[str],
    fetchers: Mapping[str, Fetcher],
) -> List[ManifestEntry]:
    """The entries named by `only`, plus comparator `depends_on` already in `entries`.

    Names are entry keys (`foo`, `foo#1`). A bare fetcher name with no `#` selects
    every entry whose `use` matches; `foo#0` is only the first of them. Comparator deps already present in the
    manifest are pulled in transitively so a selected comparator still has its
    inputs; a required dep with no manifest entry is an error.

    Raises ValueError when a name matches nothing, the selection is empty, or a
    comparator needs a dep the manifest does not run.
    """
    keys = entry_keys(entries)
    by_key = {k if "#" in k else f"{k}#0": e for k, e in zip(keys, entries)}
    by_use: Dict[str, List[ManifestEntry]] = {}
    for e in entries:
        by_use.setdefault(e.use, []).append(e)
    key_of = {id(e): k for e, k in zip(entries, keys)}

    selected: set[int] = set()
    unknown: List[str] = []
    for name in only:
        # A bare fetcher name (no `#`) means every entry of that use. `foo#1` is
        # an entry key and picks only that one — checked first so `foo` is never
        # treated as only the first entry's key.
        if "#" in name:
            if name in by_key:
                selected.add(id(by_key[name]))
            else:
                unknown.append(name)
        elif name in by_use:
            selected.update(id(e) for e in by_use[name])
        else:
            unknown.append(name)

    if unknown:
        listed = ", ".join(keys) if keys else "(none)"
        raise ValueError(
            f"--only names not in the manifest: {', '.join(unknown)}. "
            f"Entry keys: {listed}"
        )
    if not selected:
        raise ValueError("--only selected no manifest entries")

    # Pull in comparator inputs that the manifest already lists, transitively.
    growing = True
    while growing:
        growing = False
        for e in entries:
            if id(e) not in selected:
                continue
            f = fetchers.get(e.use)
            if f is None or not f.is_comparator:
                continue
            for dep in f.depends_on:
                if dep not in by_use:
                    raise ValueError(
                        f"{key_of[id(e)]}: depends_on {dep}, which is not an entry "
                        f"in the manifest"
                    )
                for dep_e in by_use[dep]:
                    if id(dep_e) not in selected:
                        selected.add(id(dep_e))
                        growing = True

    return [e for e in entries if id(e) in selected]


#: What a pipeline entry uses in place of a `direct` it inherits from run.paramify:
#: a pipeline file always goes in a batch (a direct upload builds nothing).
PIPELINE_DEFAULTS = {"delivery": "auto", "no_request": "evidence"}


def ignored_run_direct(manifest: Manifest, entry: ManifestEntry) -> List[str]:
    """The settings a pipeline entry inherits as `direct` from run.paramify, and so ignores.

    The same setting on the entry itself is its own choice: validate refuses it.
    """
    return [k for k in PIPELINE_DEFAULTS
            if manifest.paramify.get(k) == "direct" and k not in entry.paramify]


def resolved_paramify(manifest: Manifest, entry: ManifestEntry, *, pipeline: bool = False) -> Dict[str, Any]:
    """The `paramify` settings that apply to one entry: its own values win over the
    manifest's. A key set in neither is absent.

    `stack` and `stack_name` are a pair: the label comes only from the level that
    set the stack, so an entry's own stack never takes the run-level label (that
    would warn of a rename that never happened).

    `pipeline`: the entry's fetcher feeds a Paramify pipeline. A `direct` it would
    inherit from run.paramify is replaced by the pipeline default (`delivery: auto`,
    `no_request: evidence`); its own `direct` stays.
    """
    merged = {**manifest.paramify, **entry.paramify}
    if pipeline:
        for key in ignored_run_direct(manifest, entry):
            merged[key] = PIPELINE_DEFAULTS[key]
    source = entry.paramify if "stack" in entry.paramify else manifest.paramify
    merged.pop("stack_name", None)
    if "stack" in source and "stack_name" in source:
        merged["stack_name"] = source["stack_name"]
    return merged


def load_manifest(path: Path, repo_root: Path) -> Manifest:
    """Load a manifest yaml, validate against the manifest schema, return a Manifest.

    Raises ValueError if the file is schema-invalid.
    """
    data = yaml_io.load_path(path)
    errors = schema_errors(data, repo_root)
    if errors:
        detail = "\n".join(f"  {e}" for e in errors)
        raise ValueError(f"{path}: manifest validation failed:\n{detail}")
    return parse_manifest(data)

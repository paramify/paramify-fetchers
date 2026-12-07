"""Discover fetchers in the repo and validate their fetcher.yaml files.

Walks `fetchers/<category>/<short_name>/fetcher.yaml` and
`comparators/<category>/<short_name>/fetcher.yaml`, skipping any directory that
starts with `_` (e.g. _shared, _categories, _template).
"""

import copy
import json
from pathlib import Path
from typing import Dict, Optional, Tuple

from jsonschema import Draft202012Validator

from framework import yaml_io
from framework.contract import (
    _PLACEHOLDER,
    DEFAULT_EVIDENCE_FREQUENCY,
    ConfigField,
    EvidenceSet,
    Fetcher,
    IssueReport,
    Pipeline,
    PlatformSpec,
    Requires,
    Secret,
    TargetField,
)
from framework.issue_reports import reserved_config_schema


def _load_schema(repo_root: Path, name: str = "fetcher_schema.json") -> dict:
    return json.loads((repo_root / "framework" / "schemas" / name).read_text())


def _parse_config_schema(raw: Optional[dict]) -> dict:
    """Parse a config_schema mapping (shared by fetcher + category files)."""
    out = {}
    for field_name, spec in (raw or {}).items():
        spec = spec or {}
        out[field_name] = ConfigField(
            name=field_name,
            type=spec.get("type", "string"),
            required=spec.get("required", False),
            env=spec.get("env"),
            default=spec.get("default"),
            description=spec.get("description"),
            prefixes=tuple(spec.get("prefixes") or ()),
            bare=spec.get("bare", True),
            globs=spec.get("globs", True),
            exclusion=spec.get("exclusion", True),
        )
    return out


def _fetcher_dirs(tree_root: Path):
    for category_dir in sorted(tree_root.iterdir()):
        if not category_dir.is_dir() or category_dir.name.startswith("_"):
            continue
        for fetcher_dir in sorted(category_dir.iterdir()):
            if fetcher_dir.is_dir() and not fetcher_dir.name.startswith("_"):
                yield fetcher_dir


#: A file's identity for the caches below: it changes when the file is edited or replaced.
_Stamp = Tuple[int, int, int]


def _stamp(path: Path) -> _Stamp:
    st = path.stat()
    return (st.st_mtime_ns, st.st_size, st.st_ino)


#: {schema path: (stamp, validator)}.
_validators: Dict[Path, Tuple[_Stamp, Draft202012Validator]] = {}
#: {fetcher.yaml path: (its stamp, the schema's stamp, its parsed and schema-valid data)}.
_valid_fetcher_yaml: Dict[Path, Tuple[_Stamp, _Stamp, dict]] = {}


def _fetcher_validator(repo_root: Path) -> Tuple[_Stamp, Draft202012Validator]:
    path = repo_root / "framework" / "schemas" / "fetcher_schema.json"
    stamp = _stamp(path)
    hit = _validators.get(path)
    if hit is None or hit[0] != stamp:
        hit = (stamp, Draft202012Validator(json.loads(path.read_text())))
        _validators[path] = hit
    return hit


def _load_valid_fetcher_yaml(yaml_path: Path, schema_stamp: _Stamp,
                             validator: Draft202012Validator) -> dict:
    """The parsed fetcher.yaml, checked against the schema. Raises ValueError if it is invalid.

    Parsing and checking 350 files takes about 0.13s, and the TUI discovers
    several times per start and on every reload. A file is read again only when
    it or the schema changes. Each caller gets its own copy, so a caller that
    changes the data or the Fetcher built from it changes nothing for the next.
    """
    stamp = _stamp(yaml_path)
    hit = _valid_fetcher_yaml.get(yaml_path)
    if hit is None or hit[0] != stamp or hit[1] != schema_stamp:
        data = yaml_io.load_path(yaml_path)
        errors = list(validator.iter_errors(data))
        if errors:
            _valid_fetcher_yaml.pop(yaml_path, None)
            detail = "\n".join(f"  {e.message}" for e in errors)
            raise ValueError(f"{yaml_path}: schema validation failed:\n{detail}")
        hit = (stamp, schema_stamp, data)
        _valid_fetcher_yaml[yaml_path] = hit
    return copy.deepcopy(hit[2])


def discover_fetchers(repo_root: Path) -> Dict[str, Fetcher]:
    """Walk fetchers/*/*/fetcher.yaml and comparators/*/*/fetcher.yaml into one namespace.

    Raises ValueError on schema-invalid yaml or duplicate names. A comparator's
    inputs are checked by `validate` and `run`, not here.
    """
    schema_stamp, validator = _fetcher_validator(repo_root)

    fetchers: Dict[str, Fetcher] = {}
    trees = [repo_root / "fetchers"]
    if (repo_root / "comparators").is_dir():
        trees.append(repo_root / "comparators")

    for tree_root in trees:
        for fetcher_dir in _fetcher_dirs(tree_root):
            yaml_path = fetcher_dir / "fetcher.yaml"
            if not yaml_path.exists():
                continue

            data = _load_valid_fetcher_yaml(yaml_path.resolve(), schema_stamp, validator)
            fetcher = _parse_fetcher(data, fetcher_dir)
            if fetcher.name in fetchers:
                raise ValueError(
                    f"Duplicate fetcher name '{fetcher.name}': "
                    f"{fetchers[fetcher.name].path} and {fetcher_dir}"
                )
            fetchers[fetcher.name] = fetcher

    return fetchers


def _parse_secrets(raw) -> list:
    """Parse a `secrets:` block — the same shape in fetcher.yaml and a category file."""
    return [
        Secret(
            name=s["name"],
            env=s["env"],
            per_target=s.get("per_target", False),
            required=s.get("required", True),
            description=s.get("description"),
        )
        for s in (raw or [])
    ]


def _check_per_target_set(es: EvidenceSet, supports_targets: bool,
                          target_schema: Dict[str, TargetField], path: Path) -> None:
    """A per-target evidence set must name only target fields, on a fanout fetcher,
    and its reference_id must start from a required one: an optional field can be
    left out, and the target's evidence would then reach no set."""
    where = path / "fetcher.yaml"
    if not supports_targets:
        raise ValueError(f"{where}: evidence_set.reference_id names target fields, "
                         "but the fetcher does not set supports_targets: true")
    unknown = [n for n in es.template_fields() if n not in target_schema]
    if unknown:
        raise ValueError(f"{where}: evidence_set names {', '.join(unknown)}, "
                         "which target_schema does not declare")
    for alternatives in _PLACEHOLDER.findall(es.reference_id):
        if not any(target_schema[n].required for n in alternatives.split("|")):
            raise ValueError(f"{where}: evidence_set.reference_id placeholder {{{alternatives}}} "
                             "needs a required target field")


def _parse_fetcher(data: dict, path: Path) -> Fetcher:
    secrets = _parse_secrets(data.get("secrets"))

    target_schema = {}
    for field_name, spec in (data.get("target_schema") or {}).items():
        target_schema[field_name] = TargetField(
            name=field_name,
            type=spec.get("type", "string"),
            required=spec.get("required", True),
            env=spec.get("env"),
            default=spec.get("default"),
            description=spec.get("description"),
        )

    output = data["output"]
    runtime = data["runtime"]

    evidence_set = None
    raw_es = data.get("evidence_set")
    if raw_es:
        evidence_set = EvidenceSet(
            reference_id=raw_es["reference_id"],
            name=raw_es["name"],
            instructions=raw_es.get("instructions"),
            description=raw_es.get("description") or data["description"],
            frequency=raw_es.get("frequency", DEFAULT_EVIDENCE_FREQUENCY),
        )

    if evidence_set is not None and evidence_set.per_target:
        _check_per_target_set(evidence_set, data.get("supports_targets", False), target_schema, path)

    issue_report = None
    raw_ir = data.get("issue_report")
    if raw_ir:
        issue_report = IssueReport(
            assessment_type=raw_ir["assessment_type"],
            title=raw_ir.get("title"),
        )

    pipeline = None
    raw_pl = data.get("pipeline")
    if raw_pl:
        pipeline = Pipeline(
            type=raw_pl["type"],
            id_scheme=raw_pl["id_scheme"],
            asset_id_field=raw_pl.get("asset_id_field"),
        )

    config_schema = _parse_config_schema(data.get("config_schema"))
    if data.get("kind") == "issue_report":
        # Every issue-report fetcher takes the same two fields naming the
        # assessment its report is intaken into. Added here rather than declared
        # in each fetcher.yaml because they are framework knowledge, and because
        # a field that must be declared identically 30 times eventually won't be.
        # The fetcher's own config wins on a name clash, matching every other
        # merge in the loader.
        config_schema = {**reserved_config_schema(), **config_schema}

    return Fetcher(
        name=data["name"],
        version=data["version"],
        description=data["description"],
        category=data.get("category"),
        runtime_type=runtime["type"],
        runtime_entry=runtime["entry"],
        runtime_timeout=runtime.get("timeout"),
        output_type=output["type"],
        output_path=output["path"],
        output_aggregation=output.get("aggregation"),
        secrets=secrets,
        supports_targets=data.get("supports_targets", False),
        target_schema=target_schema,
        path=path.resolve(),
        config_schema=config_schema,
        evidence_set=evidence_set,
        ksis=list(data.get("ksis") or []),
        kind=data.get("kind", "evidence"),
        source=data.get("source") or "paramify",
        status=data.get("status") or "stable",
        issue_report=issue_report,
        pipeline=pipeline,
        depends_on=list(data.get("depends_on") or []),
    )


def discover_platforms(repo_root: Path) -> Dict[str, PlatformSpec]:
    """Load fetchers/_categories/<name>.yaml into {category: PlatformSpec}.

    Empty or absent files yield an empty spec for that category. Raises
    ValueError on schema-invalid category files.
    """
    schema = _load_schema(repo_root, "category_schema.json")
    validator = Draft202012Validator(schema)

    platforms: Dict[str, PlatformSpec] = {}
    categories_dir = repo_root / "fetchers" / "_categories"
    if not categories_dir.is_dir():
        return platforms

    for yaml_path in sorted(categories_dir.glob("*.yaml")):
        category = yaml_path.stem
        data = yaml_io.load_path(yaml_path) or {}
        errors = list(validator.iter_errors(data))
        if errors:
            detail = "\n".join(f"  {e.message}" for e in errors)
            raise ValueError(f"{yaml_path}: schema validation failed:\n{detail}")

        auth = data.get("auth") or {}
        requires = data.get("requires") or {}
        platforms[category] = PlatformSpec(
            category=category,
            config_schema=_parse_config_schema(data.get("config_schema")),
            secrets=_parse_secrets(data.get("secrets")),
            passthrough_env=list(auth.get("passthrough_env") or []),
            selector_env=list(auth.get("selector_env") or []),
            credential_env=list(auth.get("credential_env") or []),
            requires=Requires(
                tools=list(requires.get("tools") or []),
                python_packages=list(requires.get("python_packages") or []),
            ),
            description=data.get("description"),
            display_name=data.get("display_name"),
        )

    return platforms

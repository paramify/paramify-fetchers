"""Dataclasses for the runner's internal representation of fetchers, manifests, and run results.

These are the in-memory shapes the runner uses; the on-disk yaml/json shapes are
documented in framework/schemas/*.json and parsed by config_loader / manifest_loader.
"""

import re
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple, TypeVar

from framework.secret_resolver import is_env_ref_attempt, is_partial_env_ref


@dataclass
class Secret:
    """A credential the fetcher reads from the environment at run time.

    `required=False` declares a credential the fetcher CAN use but does not need.
    That is the ambient-identity case: the AWS, Azure, GCP and k8s categories all
    authenticate through a credential chain whose preferred links — IRSA, workload
    identity, managed identity — hand over no secret at all, while the same chain
    also accepts static keys. Declaring those keys optional is what lets a fetcher
    advertise "you may supply these" without breaking the deployments that supply
    none.
    """
    name: str
    env: str
    per_target: bool = False
    required: bool = True
    description: Optional[str] = None


def effective_secrets(fetcher, platform_spec=None) -> List["Secret"]:
    """The secrets a fetcher actually takes: category-declared, then its own.

    Per-fetcher wins on a name clash, matching how `_apply_config` merges
    config (platform defaults <- per-fetcher). Both the describe/TUI surface and
    the runner resolve through here so what the UI advertises and what the runner
    demands cannot drift apart.
    """
    merged: Dict[str, "Secret"] = {}
    if platform_spec is not None:
        for s in platform_spec.secrets:
            merged[s.name] = s
    for s in fetcher.secrets:
        merged[s.name] = s
    return list(merged.values())


T = TypeVar("T")


def platform_category(fetcher: "Fetcher") -> Optional[str]:
    """The category whose platform block this fetcher takes; None for a comparator, which takes none."""
    return None if fetcher.is_comparator else fetcher.category


def platform_for(fetcher: "Fetcher", platforms: Mapping[str, T]) -> Optional[T]:
    """The fetcher's entry in `platforms` (a spec, a manifest block, or raw config), by platform_category."""
    category = platform_category(fetcher)
    return platforms.get(category) if category else None


def config_hint(fetcher: "Fetcher", name: str) -> str:
    """Where to set required config field `name` when nothing supplies it."""
    if fetcher.is_comparator:
        return (
            f"set it on this entry: paramify manifest set-config {fetcher.name} {name}=<value>; "
            f"a comparator ignores platforms.{fetcher.category}.config"
        )
    return f"set it under platforms.{fetcher.category}.config or the fetcher's config"


@dataclass
class TargetField:
    name: str
    type: str
    required: bool = True
    env: Optional[str] = None
    default: Any = None
    description: Optional[str] = None


# How often a set expects a new artifact — the `frequency` enum on Paramify's
# /evidence endpoints (API 0.10.0). Every fetcher defaults to THREE_DAY.
EVIDENCE_FREQUENCIES = (
    "NOT_SET", "DAILY", "THREE_DAY", "WEEKLY", "BIWEEKLY",
    "MONTHLY", "QUARTERLY", "BIANNUAL", "ANNUAL",
)
DEFAULT_EVIDENCE_FREQUENCY = "THREE_DAY"
# What a manifest can choose (run.schedule.every, an entry's paramify.frequency), shortest
# first. NOT_SET is left out: a schedule always has a cadence.
SCHEDULE_FREQUENCIES = tuple(f for f in EVIDENCE_FREQUENCIES if f != "NOT_SET")
# Each value as a person says it, for messages and the TUI.
FREQUENCY_WORDS = {
    "NOT_SET": "not set", "DAILY": "daily", "THREE_DAY": "every 3 days", "WEEKLY": "weekly",
    "BIWEEKLY": "every 2 weeks", "MONTHLY": "monthly", "QUARTERLY": "quarterly",
    "BIANNUAL": "twice a year", "ANNUAL": "yearly",
}


# A target field in output.path: splunk_search_<name>.json.
_PATH_FIELD = re.compile(r"<([A-Za-z_][A-Za-z0-9_]*)>")


# A placeholder in a per-target evidence set's reference_id or name: {field},
# or {field|other} for the first of the named target fields that has a value.
_PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*(?:\|[A-Za-z_][A-Za-z0-9_]*)*)\}")


def _reference_part(value: str) -> str:
    """A target value as part of a reference_id: upper case, and each run of other
    characters than A-Z and 0-9 as one hyphen. `priority cases` is PRIORITY-CASES."""
    return re.sub(r"[^A-Z0-9]+", "-", value.upper()).strip("-")


@dataclass
class EvidenceSet:
    """Paramify evidence-set identity for a fetcher.

    Shipped default declared in fetcher.yaml; the runner carries it into the
    envelope and the uploader get-or-creates the set by reference_id. Customers
    override reference_id per program in the uploader config, not here.

    Usually 1 fetcher = 1 evidence set. A fanout fetcher can instead give each
    target its own set: a `{field}` placeholder in reference_id (and in name)
    takes that target field's value, so EVD-SERVICENOW-{name} is
    EVD-SERVICENOW-PRIORITY-CASES for the target named priority cases.
    """
    reference_id: str
    name: str
    instructions: Optional[str] = None
    description: Optional[str] = None
    frequency: str = DEFAULT_EVIDENCE_FREQUENCY

    @property
    def per_target(self) -> bool:
        """True when reference_id names target fields, so each target has its own set."""
        return bool(_PLACEHOLDER.search(self.reference_id))

    def target_problems(self, target_schema: Mapping[str, TargetField]) -> List[str]:
        """Why some target of this schema could not fill the set: a placeholder that
        names no target field, or a reference_id placeholder with no required field,
        which a target can leave out."""
        problems = []
        for where, text in (("reference_id", self.reference_id), ("name", self.name)):
            for alternatives in _PLACEHOLDER.findall(text):
                names = alternatives.split("|")
                unknown = [n for n in names if n not in target_schema]
                if unknown:
                    problems.append(f"evidence_set.{where} names {', '.join(unknown)}, "
                                    "which target_schema does not declare")
                elif where == "reference_id" and not any(target_schema[n].required for n in names):
                    problems.append(f"evidence_set.reference_id placeholder {{{alternatives}}} "
                                    "needs a required target field")
        return problems

    def for_target(self, values: Mapping[str, Any]) -> Optional["EvidenceSet"]:
        """This set with its placeholders filled from one target's values, or None when
        the target can't name it: a field it names holds a ${env:} reference (a set's
        identity is written in the manifest, so every reader of the manifest names the
        same set as the run), or a placeholder has no value (none, blank, or for
        reference_id no letter or digit)."""
        named = {n for text in (self.reference_id, self.name)
                 for alternatives in _PLACEHOLDER.findall(text) for n in alternatives.split("|")}
        if any(is_env_ref_attempt(values.get(n)) or is_partial_env_ref(values.get(n)) for n in named):
            return None

        def fill(text: str, part) -> Optional[str]:
            missing = False

            def one(m: "re.Match[str]") -> str:
                nonlocal missing
                for name in m.group(1).split("|"):
                    value = part(str(values.get(name) or "").strip())
                    if value:
                        return value
                missing = True
                return ""
            filled = _PLACEHOLDER.sub(one, text)
            return None if missing else filled

        reference_id = fill(self.reference_id, _reference_part)
        name = fill(self.name, lambda v: v)
        if reference_id is None or name is None:
            return None
        return replace(self, reference_id=reference_id, name=name)


@dataclass
class Pipeline:
    """The Paramify pipeline a fetcher's output feeds (the `pipeline:` block).

    `type` is inventory, vulnerability or configuration. `id_scheme` names the
    kind of identifier the records carry, so a pipeline's runs can be matched to
    one another. `asset_id_field` names the report column holding the asset's
    identifier and applies only to a non-inventory pipeline (an inventory's ID is
    always `unique_asset_identifier`).
    """
    type: str
    id_scheme: str
    asset_id_field: Optional[str] = None


def pipeline_dict(p: Pipeline) -> Dict[str, str]:
    """A Pipeline as the plain dict the envelope metadata and API descriptor carry."""
    d = {"type": p.type, "id_scheme": p.id_scheme}
    if p.asset_id_field:
        d["asset_id_field"] = p.asset_id_field
    return d


@dataclass
class IssueReport:
    """Paramify assessment-intake identity for a `kind: issue_report` fetcher.

    The analogue of EvidenceSet, and the same kind of knowledge: what this report
    is, declared in fetcher.yaml, shipped with the code. It deliberately carries
    no assessment id — which assessment a report feeds is a per-customer choice
    that lives in the manifest as `config.assessment_id`, the way a program UUID
    does. `assessment_type` filters the assessment picker so a CSPM report cannot
    be pointed at a vulnerability assessment.
    """
    assessment_type: str
    title: Optional[str] = None


@dataclass
class Validator:
    """A validator from the central validators/ registry (validators/<cat>/<key>.yaml).

    A first-class, deduplicated object: defined once, it names every evidence set
    it applies to via `evidence_sets` (reference_ids). `key` is the stable
    repo-side identity; the Paramify id is resolved per instance at sync time and
    never stored here. See framework/schemas/validator_schema.json and
    docs/validators_guide.md.
    """
    key: str
    name: str
    type: str
    statement: str
    evidence_sets: List[str]
    regex: Optional[str] = None
    rules_summary: Optional[str] = None
    role: Optional[str] = None
    validation_rules: List[Any] = field(default_factory=list)
    attestation_rules: List[Any] = field(default_factory=list)
    path: Optional[Path] = None
    #: The registry directory the validator sits in (`validators/<category>/`),
    #: which is the service axis the uploaders tag it by.
    category: Optional[str] = None
    #: Who made it: "paramify" or "community" (absent in the yaml = paramify).
    #: Only Paramify-made validators are tracked by default.
    source: str = "paramify"


@dataclass
class ConfigField:
    """A non-secret config knob a fetcher (or platform) accepts.

    Mirrors TargetField: declared in fetcher.yaml `config_schema` (per-fetcher)
    or in fetchers/_categories/<category>.yaml `config_schema` (platform-wide).
    The runner resolves a value and, when `env` is set, injects it as that env
    var for the invocation.
    """
    name: str
    type: str = "string"
    required: bool = False
    env: Optional[str] = None
    default: Any = None
    description: Optional[str] = None
    #: For type `patterns`: the prefixes a pattern may start with (rg for rg:...), and whether one may have none.
    prefixes: Tuple[str, ...] = ()
    bare: bool = True
    #: For type `patterns`: whether a pattern may hold the wildcards * and ?; False takes literal patterns only.
    globs: bool = True
    #: For type `patterns`: whether the fetcher matches with case, so two spellings of a pattern are two patterns.
    case_sensitive: bool = False
    #: For type `patterns`: whether `manifest exclude`/`unexclude` may change it. An allowlist sets False.
    exclusion: bool = True


@dataclass
class Fetcher:
    name: str
    version: str
    description: str
    category: Optional[str]
    runtime_type: str
    runtime_entry: str
    runtime_timeout: Optional[int]
    output_type: str
    output_path: str
    output_aggregation: Optional[str]
    secrets: List[Secret]
    supports_targets: bool
    target_schema: Dict[str, TargetField]
    path: Path
    config_schema: Dict[str, ConfigField] = field(default_factory=dict)
    evidence_set: Optional["EvidenceSet"] = None
    ksis: List[str] = field(default_factory=list)
    kind: str = "evidence"
    #: Who made it: "paramify" or "community" (absent in fetcher.yaml = paramify).
    source: str = "paramify"
    #: How proven it is: "stable" or "beta" (absent in fetcher.yaml = stable).
    status: str = "stable"
    issue_report: Optional["IssueReport"] = None
    #: The Paramify pipeline this fetcher's output feeds. Required of an inventory.
    pipeline: Optional["Pipeline"] = None
    #: The fetchers whose evidence from the same run this one reads. Non-empty
    #: makes it a comparator (comparators/<category>/<name>/).
    depends_on: List[str] = field(default_factory=list)

    @property
    def entry_path(self) -> Path:
        return self.path / self.runtime_entry

    def evidence_set_for(self, target: Optional[Mapping[str, Any]]) -> Optional[EvidenceSet]:
        """The evidence set this target's evidence goes to: the fetcher's set, or for a
        per-target set the one the target's values (target_schema defaults filled in)
        give. None when the fetcher has no set or the target cannot fill it."""
        es = self.evidence_set
        if es is None or not es.per_target:
            return es
        values = {n: f.default for n, f in self.target_schema.items() if f.default is not None}
        values.update(target or {})
        return es.for_target(values)

    def output_file_for(self, target: Optional[Mapping[str, Any]]) -> Optional[str]:
        """The file this target writes, when output.path names target fields as `<field>`.
        The fetcher must build it the same way: each character other than A-Z, a-z, 0-9,
        `_` and `-` as `_`. None when the path names no target field, or one has no value."""
        fields = _PATH_FIELD.findall(self.output_path)
        if not fields or any(n not in self.target_schema for n in fields):
            return None
        values = {n: f.default for n, f in self.target_schema.items()}
        values.update(target or {})
        if any(values[n] in (None, "") for n in fields):
            return None
        return _PATH_FIELD.sub(lambda m: re.sub(r"[^A-Za-z0-9_-]", "_", str(values[m.group(1)])), self.output_path)

    @property
    def per_target_sets(self) -> bool:
        """True when each target's evidence goes to its own set (see EvidenceSet)."""
        return self.evidence_set is not None and self.evidence_set.per_target

    @property
    def script_set(self) -> Optional[EvidenceSet]:
        """The one set the scripts sync attaches this fetcher's code to. A per-target
        fetcher has none: its sets come from a manifest's targets, which that sync
        does not read."""
        return None if self.per_target_sets else self.evidence_set

    @property
    def is_comparator(self) -> bool:
        """True when this fetcher's source is other fetchers' evidence from the same run."""
        return bool(self.depends_on)

    @property
    def is_issue_report(self) -> bool:
        """True when this fetcher writes a raw tool report rather than evidence.

        The one flag that decides where the runner points EVIDENCE_DIR, whether
        the output gets enveloped, and which uploader will collect it. The schema
        guarantees `issue_report` is present whenever this is true, so callers
        can read that block without a second guard.
        """
        return self.kind == "issue_report"

    @property
    def is_pipeline(self) -> bool:
        """True when this fetcher's output feeds a Paramify pipeline."""
        return self.pipeline is not None

    @property
    def is_inventory(self) -> bool:
        """True when this fetcher's evidence is an asset inventory.

        An inventory is evidence in every other respect (enveloped, sent to its
        evidence set by the evidence uploader). The difference is the payload
        contract, checked when the output is enveloped, and that the uploader
        only sends one the run collected completely. See framework/inventory.py.
        """
        return self.kind == "inventory"

    @property
    def is_discovery(self) -> bool:
        """True when this fetcher enumerates a platform rather than collecting evidence.

        Decides where the runner points EVIDENCE_DIR (<run>/discovery/), which is
        also what keeps the output away from both uploaders: they read the run
        dir's top level and issue-reports/, never discovery/.
        """
        return self.kind == "discovery"


@dataclass
class Requires:
    """What must be installed for a category's fetchers to run at all.

    `tools` are external binaries the bash fetchers shell out to, checked against
    PATH. `python_packages` are distribution names the SDK-based fetchers import;
    doctor checks both that they are installed and that the installed version
    satisfies the pin in requirements.txt, which stays the single source of truth
    for versions. Those pins are load-bearing — requirements.txt documents six
    azure-mgmt majors that return wrong or empty evidence rather than erroring, so
    an unpinned upgrade is a silent evidence regression rather than a crash.
    """
    tools: List[str] = field(default_factory=list)
    python_packages: List[str] = field(default_factory=list)


@dataclass
class PlatformSpec:
    """Code-side declaration for a category, from fetchers/_categories/<name>.yaml.

    Holds config and secrets shared across every fetcher in the category plus the
    default auth passthrough list. Empty/absent category files yield an empty spec.

    `secrets` exists so a category whose credentials are the same for every
    fetcher declares them once. Azure's service principal is three env vars used
    identically by all 27 of its fetchers; repeating that in 27 fetcher.yaml files
    is duplication that drifts. Per-fetcher secrets still win on a name clash,
    mirroring how config_schema already merges.
    """
    category: str
    config_schema: Dict[str, ConfigField] = field(default_factory=dict)
    secrets: List["Secret"] = field(default_factory=list)
    passthrough_env: List[str] = field(default_factory=list)
    #: Env vars that constitute an explicit identity CHOICE when a target sets
    #: one (AWS_PROFILE). Setting one supersedes `credential_env` for that
    #: invocation — see executor._drop_superseded_credentials.
    selector_env: List[str] = field(default_factory=list)
    #: Static credential vars a selector displaces. Listed separately from
    #: passthrough_env because they stay passable for ambient (target-less)
    #: collection; they are only dropped when a target names an identity.
    credential_env: List[str] = field(default_factory=list)
    requires: "Requires" = field(default_factory=lambda: Requires())
    description: Optional[str] = None
    #: How the service is named to people (`AWS`, `Okta`): the custom tag the
    #: uploaders put on every resource of this category. Declared, not derived —
    #: no rule turns `aws` into `AWS`. None means the category gets no service tag.
    display_name: Optional[str] = None


@dataclass
class PlatformConfig:
    """Customer-side values for a category, from a manifest `platforms:` block."""
    config: Dict[str, Any] = field(default_factory=dict)
    passthrough_env: List[str] = field(default_factory=list)


@dataclass
class TargetInstance:
    """A single target from a manifest entry — values for one fanout iteration."""
    values: Dict[str, Any]
    secrets: Dict[str, str]


@dataclass
class ManifestEntry:
    use: str
    config: Dict[str, Any] = field(default_factory=dict)
    secrets: Dict[str, str] = field(default_factory=dict)
    targets: List[TargetInstance] = field(default_factory=list)
    paramify: Dict[str, Any] = field(default_factory=dict)
    concurrency: int = 1


@dataclass
class Manifest:
    output_dir: Path
    entries: List[ManifestEntry]
    platforms: Dict[str, PlatformConfig] = field(default_factory=dict)
    paramify: Dict[str, Any] = field(default_factory=dict)
    #: run.concurrent_categories: how many categories' entries run at once (1: one after another).
    concurrent_categories: int = 1
    # run.schedule: {"every": <frequency>, "at": "HH:MM"}; empty when the manifest sets none.
    schedule: Dict[str, Any] = field(default_factory=dict)


@dataclass
class InvocationResult:
    """Result of a single fetcher invocation (one target if fanout, else just one)."""
    fetcher_name: str
    fetcher_version: str
    target: Optional[Dict[str, Any]]
    started_at: str
    completed_at: str
    duration_sec: float
    exit_code: int
    stdout: str
    stderr: str
    outputs: List[str]
    # What the fetcher reported via $FETCHER_STATUS_FILE, already secret-redacted
    # by the executor (the only place the injected values are still in scope).
    # None when the fetcher wrote nothing readable, which is not an error — the
    # envelope then falls back to the stderr tail. See docs/fetcher_contract_guide.md, step 4.
    error: Optional[str] = None
    error_code: Optional[str] = None
    # A comparator's inputs, as the runner records them in `metadata.inputs`.
    inputs: Optional[List[Dict[str, Any]]] = None
    # The manifest entry this invocation belongs to (see manifest_loader.entry_keys);
    # every target of a fan-out shares it.
    entry_key: Optional[str] = None
    # The pattern lists the fetcher received, per field, for `metadata.config_patterns`; None when it got none.
    config_patterns: Optional[Dict[str, List[Dict[str, Any]]]] = None
    # Per pattern list whose ${env:} reference held no patterns, what its variable held ("unset", "empty" or "none"),
    # for `metadata.config_patterns_unread`; None when there is none.
    config_patterns_unread: Optional[Dict[str, str]] = None
    # Files that existed before this invocation and that it wrote over, in the
    # `outputs` path convention. They now hold this invocation's data, whatever
    # an earlier invocation's record says, so they are never wrapped or uploaded.
    overwritten: List[str] = field(default_factory=list)

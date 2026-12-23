"""A manifest seen by tool: one set of credentials, one list of what to read, and the fetchers that use them.

The manifest keeps a separate entry per fetcher, each with its own secrets and targets. People think in
tools ("our GitHub organization"), and nearly every fetcher of a tool takes the same values. This module
works out what a tool's entries share and writes shared edits back to each of them. It stores nothing: the
shared targets are read from the entries every time, so a manifest edited by hand or by the CLI shows the
same way. An entry that differs has its own targets, and a shared edit never touches it.

Reached through framework.api (tool_views, add_fetchers, set_shared_targets, use_shared_targets).
"""

from __future__ import annotations

import re
from collections import Counter
from copy import deepcopy
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from framework.contract import ManifestEntry
from framework.runner.manifest_loader import entry_keys
from framework.secret_resolver import env_var_name

Descriptor = Mapping[str, Any]  # one fetcher, as api.catalog describes it

_WORDS = {"api": "API", "url": "URL", "id": "ID", "ocid": "OCID", "uid": "UID", "ssl": "SSL", "pat": "access token",
          "org": "organization", "apigateway": "API Gateway", "cloudtrail": "CloudTrail", "cloudwatch": "CloudWatch",
          "guardduty": "GuardDuty", "dynamodb": "DynamoDB", "aks": "AKS", "github": "GitHub", "gitlab": "GitLab",
          **{w: w.upper() for w in ("acl acm alb aoag aws ca cd ci cve db dms dns ebs ec2 ecr ecs efs eks emr gke iam "
                                    "ip kms ksi mfa msk nacl nsg oci os rbac rds s3 saml sbom scp sns sqs ssh ssm sso "
                                    "tls vm vms vpc vpn waf").split()}}


def label(name: str) -> str:
    """A field name in words: `api_token` -> "API token", `org` -> "Organization"."""
    text = " ".join(_WORDS.get(w, w) for w in name.split("_") if w)
    return text[:1].upper() + text[1:]


def fetcher_label(name: str, category: str) -> str:
    """`github_branch_protection` under GitHub reads as "Branch protection"."""
    return label(name.removeprefix(f"{category}_"))


def holds_credential(name: str) -> bool:
    """False for a value the framework calls a secret but nobody hides (an address, a region, an email),
    so a form can show it while it is typed: a mistyped address is a common reason for a failed run."""
    return not re.search(r"(^|_)(url|uri|region|email|username|days)$", name)


@dataclass
class Credential:
    """One variable the tool's entries read a secret from."""
    name: str
    env: str
    required: bool
    per_target: bool
    description: str
    source: Optional[str]  # "shell" or ".env", where its value is; None when it has none
    keys: List[str] = field(default_factory=list)  # the entries that read it


@dataclass
class EntryView:
    key: str
    use: str
    takes_targets: bool
    follows: bool  # its targets are the tool's shared ones
    needs: List[str]
    blocked: bool = False  # a run of it would fail: something here, or something the whole tool needs, is missing


@dataclass
class ToolView:
    category: str
    title: str
    entries: List[EntryView]
    credentials: List[Credential]
    fields: List[dict]  # target fields the tool's fetchers share
    target_secrets: List[dict]  # per-target secrets they share
    targets: List[dict]
    settings: List[dict]  # the category's own config fields
    needs: List[str]

    @property
    def ready(self) -> bool:
        return bool(self.entries) and not self.needs


def _keyed(manifest: Mapping[str, Any]) -> List[Tuple[str, dict]]:
    entries = [e for e in (manifest.get("run") or {}).get("fetchers") or [] if isinstance(e, dict)]
    return list(zip(entry_keys([ManifestEntry(use=str(e.get("use", "?"))) for e in entries]), entries))


def _missing(target: Mapping[str, Any], d: Descriptor) -> List[str]:
    """The required target fields `target` leaves without a value."""
    return [f["name"] for f in d.get("target_schema") or []
            if f["required"] and f.get("default") is None and target.get(f["name"]) in (None, "")]


def project(targets: Sequence[Mapping[str, Any]], d: Descriptor) -> List[dict]:
    """The shared `targets` as this fetcher takes them: only its own fields and secrets, without the ones
    that lack a field it requires, and each once (two regions of one account are one target for a fetcher
    that takes no region)."""
    names = [f["name"] for f in d.get("target_schema") or []]
    secrets = [s["name"] for s in d.get("secrets") or [] if s.get("per_target")]
    out: List[dict] = []
    for t in targets:
        mine = {n: t[n] for n in names if t.get(n) not in (None, "")}
        if _missing(mine, d):
            continue
        refs = {n: v for n, v in (t.get("secrets") or {}).items() if n in secrets}
        if refs:
            mine["secrets"] = refs
        if mine and mine not in out:
            out.append(mine)
    return out


def _common(items: Sequence[Sequence[dict]]) -> List[dict]:
    """The descriptors at least half of `items` declare, by name, in the order first met. One is required
    when every list that declares it says so."""
    seen: Dict[str, dict] = {}
    count: Counter = Counter()
    for fields in items:
        for f in fields:
            count[f["name"]] += 1
            have = seen.setdefault(f["name"], dict(f))
            have["required"] = have["required"] and f["required"]
    return [f for n, f in seen.items() if count[n] * 2 >= len(items)]


def shared_fields(descriptors: Sequence[Descriptor]) -> Tuple[List[dict], List[dict]]:
    """(target fields, per-target secrets) a tool's fetchers have in common. Over the whole tool, not the
    ticked ones, so the form doesn't change shape as fetchers are ticked."""
    takers = [d for d in descriptors if d.get("supports_targets")]
    return (_common([d["target_schema"] for d in takers]),
            _common([[s for s in d["secrets"] if s.get("per_target")] for d in takers]))


def shared_targets(entries: Sequence[Mapping[str, Any]], descriptors: Mapping[str, Descriptor],
                   before: Sequence[dict] = ()) -> List[dict]:
    """The targets most of a tool's entries have: the entry's list that explains the most entries. On a tie
    it is the one they shared `before` (with two entries, changing one is a tie), else the fuller one.
    Empty when no entry has targets."""
    fields, secrets = shared_fields([d for d in descriptors.values()])
    allowed = {f["name"] for f in fields}
    allowed_secrets = {s["name"] for s in secrets}
    takers = [(e, descriptors[e["use"]]) for e in entries
              if e.get("targets") and descriptors.get(e.get("use") or "", {}).get("supports_targets")]
    best: Tuple[int, bool, int, List[dict]] = (0, False, 0, [])
    tried: List[List[dict]] = []
    for e, _ in takers:
        mine = e["targets"]
        if mine in tried or any(set(t) - allowed - {"secrets"} or set(t.get("secrets") or {}) - allowed_secrets
                                for t in mine):
            continue
        tried.append(mine)
        score = (sum(other["targets"] == project(mine, d) for other, d in takers), mine == list(before),
                 sum(len(t) for t in mine))
        if score[0] and score > best[:3]:
            best = (*score, mine)
    return deepcopy(best[3])


def _follows(entry: Mapping[str, Any], d: Descriptor, shared: Sequence[dict]) -> bool:
    """Whether a shared edit reaches this entry: it has the shared targets, or it has none and can't run without."""
    if not d.get("supports_targets"):
        return False
    have = entry.get("targets") or []
    return have == project(shared, d) or (not have and bool(_missing({}, d)))


def _of_tool(manifest: Mapping[str, Any], descriptors: Mapping[str, Descriptor]) -> List[Tuple[str, dict]]:
    return [(k, e) for k, e in _keyed(manifest) if e.get("use") in descriptors]


def _write_targets(entry: dict, targets: List[dict]) -> None:
    if targets:
        entry["targets"] = deepcopy(targets)
    else:
        entry.pop("targets", None)


def set_shared_targets(manifest: dict, targets: Sequence[dict], descriptors: Mapping[str, Descriptor],
                       before: Sequence[dict] = ()) -> List[str]:
    """Give `targets` to every entry of the tool that follows the shared ones. Returns the entry keys changed.
    `descriptors` is the tool's fetchers by name."""
    entries = _of_tool(manifest, descriptors)
    old = shared_targets([e for _, e in entries], descriptors, before)
    changed = []
    for key, e in entries:
        d = descriptors[e["use"]]
        if _follows(e, d, old) and (new := project(targets, d)) != (e.get("targets") or []):
            _write_targets(e, new)
            changed.append(key)
    return changed


def use_shared_targets(manifest: dict, key: str, descriptors: Mapping[str, Descriptor],
                       before: Sequence[dict] = ()) -> None:
    """Drop the entry's own targets for the tool's shared ones."""
    entries = dict(_of_tool(manifest, descriptors))
    others = [e for k, e in entries.items() if k != key]
    _write_targets(entries[key], project(shared_targets(others, descriptors, before), descriptors[entries[key]["use"]]))


def wire(manifest: dict, names: Sequence[str], descriptors: Mapping[str, Descriptor],
         before: Sequence[dict] = ()) -> None:
    """Give newly added entries what their tool's other entries already use: the same variable for each
    credential (its suggested name when the tool has none yet), and the shared targets (those from
    `before` when no other entry is left to take them from)."""
    new = set(names)
    entries = _of_tool(manifest, descriptors)
    others = [e for _, e in entries if e["use"] not in new]
    shared = shared_targets(others, descriptors, before) or list(before)
    used: Dict[Tuple[str, str], str] = {}
    for e in others:
        for s in descriptors[e["use"]]["secrets"]:
            ref = (e.get("secrets") or {}).get(s["name"])
            if ref:
                used.setdefault((s["name"], s["env"]), ref)
    for _, e in entries:
        if e["use"] not in new:
            continue
        d = descriptors[e["use"]]
        for s in d["secrets"]:
            if not s.get("per_target"):
                ref = used.get((s["name"], s["env"]), f"${{env:{s['env']}}}")
                e.setdefault("secrets", {}).setdefault(s["name"], ref)
        if d.get("supports_targets") and not e.get("targets"):
            _write_targets(e, project(shared, d))


def env_for_target(env: str, target: Mapping[str, Any], taken: Sequence[str]) -> str:
    """The variable for one more target's credential: the suggested name, or, when another target has it,
    that name with this target's first value (GITHUB_TOKEN_ACME)."""
    if env not in taken:
        return env
    first = next((str(v) for k, v in target.items() if k != "secrets" and v not in (None, "")), "")
    tail = re.sub(r"[^A-Z0-9]+", "_", re.sub(r"^https?://", "", first.lower()).upper()).strip("_")[:40]
    base = f"{env}_{tail}" if tail else env
    name, n = base, 2
    while name in taken:
        name, n = f"{base}_{n}", n + 1
    return name


def rename_variable(manifest: dict, old: str, new: str, descriptors: Mapping[str, Descriptor]) -> None:
    """Make the tool's entries read `new` wherever they read `old`."""
    for _, e in _of_tool(manifest, descriptors):
        for holder in [e, *(e.get("targets") or [])]:
            for name, ref in (holder.get("secrets") or {}).items():
                if env_var_name(ref) == old:
                    holder["secrets"][name] = f"${{env:{new}}}"


def _credentials(entries: Sequence[Tuple[str, dict]], descriptors: Mapping[str, Descriptor],
                 sources: Mapping[str, str]) -> List[Credential]:
    out: Dict[str, Credential] = {}
    for key, e in entries:
        for s in descriptors[e["use"]]["secrets"]:
            holders = (e.get("targets") or []) if s.get("per_target") else [e]
            for holder in holders:
                env = env_var_name((holder.get("secrets") or {}).get(s["name"]))
                if env is None:
                    continue
                c = out.setdefault(env, Credential(s["name"], env, False, bool(s.get("per_target")),
                                                   s.get("description") or "", sources.get(env)))
                c.required = c.required or bool(s["required"])
                if key not in c.keys:
                    c.keys.append(key)
    return sorted(out.values(), key=lambda c: (c.per_target, not c.required))


def _one_target(names: Sequence[str]) -> str:
    return " and ".join(label(n)[0].lower() + label(n)[1:] if label(n)[1:2].islower() else label(n) for n in names)


def view(manifest: Mapping[str, Any], category: Mapping[str, Any], sources: Mapping[str, str],
         config: Mapping[str, List[dict]], errors: Mapping[str, List[str]],
         before: Sequence[dict] = ()) -> ToolView:
    """One tool as the Set up page shows it.

    `category` is its api.catalog block, `sources` says where each variable's value is
    (api.value_sources), `config` is
    api.effective_config by entry key, `errors` is api.validate's messages by entry key: anything
    not said more plainly here is passed on, so a tool never reads as ready when a run would refuse it.
    """
    descriptors = {f["name"]: f for f in category["fetchers"]}
    entries = _of_tool(manifest, descriptors)
    fields, target_secrets = shared_fields(list(descriptors.values()))
    shared = shared_targets([e for _, e in entries], descriptors, before)
    credentials = _credentials(entries, descriptors, sources)

    needs = [label(c.name) for c in credentials if c.required and not c.source]
    views = []
    for key, e in entries:
        d = descriptors[e["use"]]
        mine: List[str] = []
        required = _missing({}, d) if d.get("supports_targets") else []
        if required and not e.get("targets"):
            common = {f["name"] for f in fields}
            given = {n for t in shared for n in t}
            if not shared and set(required) & common:
                what = _one_target([n for n in required if n in common])
                if what not in needs:
                    needs.append(what)
            own = [n for n in required if n not in (given or common)]
            if own:
                mine.append(_one_target(own))
        for i, t in enumerate(e.get("targets") or []):
            mine += [f"{label(n)} (target {i + 1})" for n in _missing(t, d)]
            mine += [f"{label(s['name'])} (target {i + 1})" for s in d["secrets"]
                     if s.get("per_target") and s["required"] and not (t.get("secrets") or {}).get(s["name"])]
        mine += [label(s["name"]) for s in d["secrets"]
                 if not s.get("per_target") and s["required"] and not (e.get("secrets") or {}).get(s["name"])]
        mine += [label(c["name"]) for c in config.get(key) or [] if c.get("required") and c.get("source") is None]
        if d["kind"] == "issue_report" and any("assessment_id" in m for m in errors.get(key) or []):
            mine.append("a Paramify assessment")
        said = mine or (required and not e.get("targets"))
        if not said:
            mine += [m.removeprefix(f"{key}: ") for m in errors.get(key) or []]
        needs += [f"{', '.join(mine)} for {fetcher_label(key, category['name'])}"] if mine else []
        views.append(EntryView(key, e["use"], bool(d.get("supports_targets")), _follows(e, d, shared), mine,
                               bool(mine or (required and not e.get("targets"))
                                    or any(c.required and not c.source and key in c.keys for c in credentials))))
    return ToolView(
        category["name"], category.get("display_name") or label(category["name"]), views, credentials, fields,
        target_secrets, shared, list((category.get("platform") or {}).get("config") or []), needs)

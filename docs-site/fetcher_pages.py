"""Make one page for each fetcher: what it collects, what it needs, and the commands that run it."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Optional

ROOT = "../../../"  # from fetchers/<category>/<fetcher>/index.md to the top of the site
KINDS = {"inventory": "Asset inventory", "issue_report": "Scan report", "discovery": "Discovery"}
NEXT_STEP = {
    "evidence": f"Then [read the evidence]({ROOT}docs/envelope_guide.md), "
                f"or [upload it to Paramify]({ROOT}docs/uploader_guide.md).\n",
    "issue_report": f"Then [send the scan report to an assessment]({ROOT}docs/pipelines_guide.md).\n",
    "inventory": f"Then [send the inventory to Paramify]({ROOT}docs/inventory_fetchers_guide.md).\n",
}
SAMPLE_LINES = 60
SAMPLE_FIELDS = 30


@dataclass
class Fetcher:
    """What the search and the page show about a fetcher."""

    name: str
    title: str
    description: str
    platform: str
    category: str
    logo: str
    path: str
    contract: dict  # as `paramify describe --json` prints it
    ksis: list[str] = field(default_factory=list)  # without the KSI- prefix
    search_text: str = ""


def without_ksi_prefix(description: str) -> str:
    """Some descriptions start with `FedRAMP KSI-IAM-APM evidence.`, which the page shows in another place."""
    return re.sub(r"^FedRAMP (KSI-[A-Z-]+ )?evidence\. ", "", description)


def _needs_value(item: dict) -> bool:
    return item["required"] and item.get("default") is None


def _placeholder(item: dict) -> str:
    return f"{item['name']}=YOUR_{item['name'].upper()}"


def _with_dependencies(contract: dict, contracts: dict[str, dict]) -> list[dict]:
    """The fetchers that `manifest add` adds: those it depends on, then the fetcher."""
    chain: list[dict] = []
    for name in contract.get("depends_on") or []:
        chain += [c for c in _with_dependencies(contracts[name], contracts) if c not in chain]
    return chain + [contract]


def _platform_config(contract: dict) -> list[dict]:
    """The settings that all the fetchers of the platform share, without those the fetcher declares itself."""
    own = {item["name"] for item in contract["config"]}
    return [item for item in contract.get("platform_config", []) if item["name"] not in own]


def commands(contract: dict, contracts: dict[str, dict]) -> list[str]:
    """The commands that set up a manifest for the fetcher and run it."""
    manifest = contract["category"]
    flag = f" -f {manifest}"
    out = [f"paramify manifest new {manifest}     # skip this if you have the manifest",
           f"paramify manifest add {contract['name']}{flag}"]
    has_secret = False
    platform_done = set()
    for c in _with_dependencies(contract, contracts):
        name = c["name"]
        for item in _platform_config(c):
            key = (c["category"], item["name"])
            if _needs_value(item) and key not in platform_done:
                platform_done.add(key)
                out.append(f"paramify manifest set-platform-config {c['category']} {_placeholder(item)}{flag}")
        secrets = [s for s in c["secrets"] if s["required"]]
        has_secret = has_secret or bool(secrets)
        out += [f"paramify manifest set-secret {name} {s['name']} {s['env']}{flag}"
                for s in secrets if not s.get("per_target")]
        out += [f"paramify manifest set-config {name} {_placeholder(item)}{flag}"
                for item in c["config"] if _needs_value(item)]
        target = [_placeholder(item) for item in c["target_schema"] if _needs_value(item)]
        target_secrets = [f" --secret {s['name']}={s['env']}" for s in secrets if s.get("per_target")]
        if target or target_secrets:
            out.append(f"paramify manifest add-target {name} {' '.join(target)}{''.join(target_secrets)}{flag}")
    if contract["kind"] == "issue_report":
        out.append(f"paramify assessments select {contract['name']}{flag}     # choose the Paramify assessment")
    if has_secret:
        out.append(f"paramify env -m manifests/{manifest}.yaml --write     # then enter the values in .env")
    return out + [f"paramify doctor manifests/{manifest}.yaml", f"paramify run manifests/{manifest}.yaml"]


def _cell(text: Any) -> str:
    text = re.sub(r"\s+", " ", str(text)).strip()
    return text.replace("|", "\\|").replace("<", "&lt;").replace("{", "&#123;")


def _table(items: list[dict], first: str) -> str:
    rows = [f"| {first} | Required | Default | What it is |", "|---|---|---|---|"]
    for item in items:
        name = item.get("env") if first == "Variable" else item["name"]
        default = "" if item.get("default") in (None, "") else f"`{item['default']}`"
        required = "Yes" if item["required"] else "No"
        rows.append(f"| `{name}` | {required} | {default} | {_cell(item.get('description') or '')} |")
    return "\n".join(rows)


def _sample(sample: dict, url: str) -> str:
    """The evidence itself if a person has reviewed the sample, or else only the names of its fields."""
    if sample.get("reviewed"):
        lines = json.dumps(sample["payload"], indent=2, ensure_ascii=False).split("\n")
        more = len(lines) > SAMPLE_LINES
        text = "\n".join(lines[:SAMPLE_LINES]) + ("\n..." if more else "")
        link = f"\n[See the full example]({url})\n" if more else ""
        return f"This is real output, with the names and IDs replaced.\n\n```json\n{text}\n```\n{link}"
    # A key that is not a plain name can be data, such as an account ID.
    names = [name for c in sample.get("collections", []) for name in c.get("fields", {})
             if re.fullmatch(r"[A-Za-z_]\w*", name)]
    names = list(dict.fromkeys(names))
    if not names:
        return ""
    more = f", and {len(names) - SAMPLE_FIELDS} more" if len(names) > SAMPLE_FIELDS else ""
    return "Each record can have these fields: " + ", ".join(f"`{n}`" for n in names[:SAMPLE_FIELDS]) + more + ".\n"


def _front_matter(f: Fetcher) -> str:
    named = f.platform.lower().split()[0] in f.title.lower()
    title = (f.title if named else f"{f.title} ({f.platform})") + ": compliance evidence"
    about = f.description if len(f.description) <= 160 else f.description[:156].rsplit(" ", 1)[0] + "..."
    return (f"---\ntitle: {json.dumps(title, ensure_ascii=False)}\n"
            f"description: {json.dumps(about, ensure_ascii=False)}\n"
            f"source: {f.path}/fetcher.yaml\nhide: [navigation, path]\n---\n")


def _facts(f: Fetcher, ksi_names: dict[str, str]) -> str:
    facts = [("Service", f.platform), ("Type", KINDS.get(f.contract["kind"], "Evidence"))]
    if f.ksis:
        facts.append(("FedRAMP 20x KSIs",
                      "<br>".join(f"[{k}]({ROOT}find.md?ksi={k}): {ksi_names.get(k, '')}" for k in f.ksis)))
    evidence_set = f.contract.get("evidence_set") or {}
    if evidence_set.get("reference_id"):
        facts.append(("Evidence set in Paramify",
                      f"{_cell(evidence_set.get('name') or '')} (`{evidence_set['reference_id']}`)"))
    facts.append(("Fetcher name", f"`{f.name}`"))
    if f.contract.get("status") not in (None, "stable"):
        facts.append(("Status", f.contract["status"].capitalize()))
    return "| | |\n|---|---|\n" + "\n".join(f"| **{name}** | {value} |" for name, value in facts) + "\n"


def _needs(f: Fetcher, paths: dict[str, str]) -> list[str]:
    c = f.contract
    required = [s for s in c["secrets"] if s["required"]]
    optional = [s for s in c["secrets"] if not s["required"]]
    platform_page = f"[{f.platform} page](../index.md)"
    out = ["## What you need\n"]
    if required:
        out.append(_table(required, "Variable") + "\n")
    elif optional:
        out.append(f"No credential is always necessary. The {platform_page} shows the ways to sign in.\n")
    else:
        out.append("This fetcher needs no credentials.\n")
    needed = c.get("depends_on") or []
    if needed:
        names = " and ".join(f"[`{d}`]({ROOT}{paths[d]}/index.md)" if d in paths else f"`{d}`" for d in needed)
        out.append(f"This fetcher uses the results of {names}. "
                   f"The `add` command adds {'it' if len(needed) == 1 else 'them'} too.\n")
    if c["kind"] == "issue_report":
        out.append("You also need an assessment in Paramify, and a "
                   f"[Paramify API token]({ROOT}docs/uploader_guide.md).\n")
    if c["secrets"]:
        out.append(f"To create read-only access, follow the steps on the {platform_page}.\n")
    if required and optional:
        table = "\n".join("    " + line for line in _table(optional, "Variable").split("\n"))
        out.append(f'??? note "Optional credentials"\n\n{table}\n')
    return out


def _run(f: Fetcher, contracts: dict[str, dict]) -> str:
    lines = commands(f.contract, contracts)
    values = ", with your own values in place of each `YOUR_` name" if any("YOUR_" in x for x in lines) else ""
    return (f"## Run it\n\n[Install Paramify Fetchers]({ROOT}docs/install_guide.md) first. "
            f"Then run these commands{values}:\n\n```bash\n" + "\n".join(lines) + "\n```\n")


def page(f: Fetcher, contracts: dict[str, dict], ksi_names: dict[str, str], readme: str, sample: Optional[dict],
         related: list[Fetcher], paths: dict[str, str], github: str) -> str:
    """The Markdown of the fetcher's page. `readme` is the fetcher's own README, without its title."""
    c = f.contract
    about = without_ksi_prefix(c["description"])
    out = [
        _front_matter(f),
        f"[All fetchers]({ROOT}find.md) / [{f.platform} fetchers]({ROOT}find.md?service={f.category})\n"
        f"{{ .pf-crumb }}\n\n# {f.title}\n\n{_cell(about)}\n",
        "[Run this fetcher](#run-it){ .md-button .md-button--primary }\n"
        f"[Set up access to {f.platform}](../index.md){{ .md-button }}\n"
        f"[View source]({github}tree/main/{f.path}){{ .md-button }}\n",
        _facts(f, ksi_names),
    ]
    example = _sample(sample, f"{github}blob/main/{f.path}/sample.json") if sample else ""
    if example:
        out.append("## What the evidence looks like\n\n" + example)
    out += _needs(f, paths)
    out.append(_run(f, contracts))
    if c["kind"] in NEXT_STEP:
        out.append(NEXT_STEP[c["kind"]])
    settings = _platform_config(c) + c["config"] + c["target_schema"]
    if settings:
        per_target = ("Set the target fields one time for each account, project or system that you read.\n\n"
                      if c["target_schema"] else "")
        out.append(f"## Settings\n\n{per_target}{_table(settings, 'Setting')}\n")
    if readme:
        out.append(f"## More about this fetcher\n\n{readme}\n")
    if related:
        out.append("## Related fetchers\n\n"
                   + "\n".join(f"- [{r.title}]({ROOT}{r.path}/index.md) ({r.platform})" for r in related) + "\n")
    return "\n".join(out)

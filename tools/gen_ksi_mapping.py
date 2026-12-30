#!/usr/bin/env python3
"""Generate docs/ksi_mapping.md — the full fetcher <-> KSI mapping.

The mapping is live data: it changes every time a fetcher's `ksis` changes or the
KSI reference is re-keyed. Hand-maintaining a doc this size guarantees it goes
stale, so we generate it (the same "generate the rot-prone parts" pattern as
tools/gen_ksi_coverage.py).

Reads framework/reference/ksis.yaml for indicator names/statements/controls and
framework.api.ksi_coverage() for the fetcher join, then writes the doc:

    python tools/gen_ksi_mapping.py

CI can run it and fail on any diff, which keeps the committed doc honest.
"""

from __future__ import annotations

import re
import sys
from collections import defaultdict
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

import yaml  # noqa: E402

from framework import api  # noqa: E402

OUT = REPO_ROOT / "docs" / "ksi_mapping.md"
SOURCE_URL = "https://github.com/FedRAMP/rules/blob/main/fedramp-consolidated-rules.json"


def fetcher_link(fetcher, label: str) -> str:
    """A repo-relative link to the fetcher's directory."""
    return f"[{label}](../{fetcher.path.relative_to(REPO_ROOT).as_posix()})"


def readable_name(fetcher, platform: str) -> str:
    """The evidence set's name, without the platform that the row already names."""
    es = fetcher.evidence_set
    name = es.name if es and es.name else fetcher.name.split("_", 1)[-1].replace("_", " ").capitalize()
    if name.lower().startswith(platform.lower() + " "):
        name = name[len(platform) + 1:]
    return name.replace("|", "\\|")


def anchor(heading: str) -> str:
    """The id that GitHub gives a heading."""
    text = re.sub(r"[`*]", "", heading).lower()
    return re.sub(r"[^\w\- ]", "", text).replace(" ", "-")


def shortlist(names: list[str], limit: int = 4) -> str:
    """`AWS, Azure, GCP and 6 more`, so a long list still fits in a table cell."""
    if len(names) > limit:
        return ", ".join(names[:limit - 1]) + f" and {len(names) - limit + 1} more"
    return ", ".join(names[:-1]) + " and " + names[-1] if len(names) > 1 else "".join(names)


def count(n: int) -> str:
    return f"{n} fetcher{'' if n == 1 else 's'}"


def main() -> int:
    ref = yaml.safe_load((REPO_ROOT / "framework" / "reference" / "ksis.yaml").read_text())
    cov = api.ksi_coverage(REPO_ROOT)
    s = cov["summary"]
    meta = {k["id"]: k for k in ref["ksis"]}
    fetchers = api.discover_fetchers(REPO_ROOT)
    specs = api.discover_platforms(REPO_ROOT)

    def platform(name: str) -> str:
        category = fetchers[name].category or "other"
        spec = specs.get(category)
        return (spec.display_name if spec else None) or category

    def by_platform(names) -> dict[str, list[str]]:
        """Platform -> its fetchers, with the platform that has the most first."""
        groups: dict[str, list[str]] = defaultdict(list)
        for n in sorted(names):
            groups[platform(n)].append(n)
        return dict(sorted(groups.items(), key=lambda g: (-len(g[1]), g[0].lower())))

    # reverse index: fetcher -> [ksi ids]
    rev: dict[str, list[str]] = defaultdict(list)
    for k in cov["ksis"]:
        for f in k["fetchers"]:
            rev[f].append(k["id"])
    unmapped = sorted(n for n in fetchers if n not in rev)
    gaps = [k for k in cov["ksis"] if k["status"] == "gap"]

    def heading(k) -> str:
        opt = " *(optional at Low)*" if meta[k["id"]].get("optional_for_class_b") else ""
        return f"`{k['id']}` — {meta[k['id']]['name']}{opt}"

    L: list[str] = []
    w = L.append

    # ---- header -------------------------------------------------------------
    w("# FedRAMP 20x KSI evidence mapping")
    w("")
    w("Find the fetchers that collect evidence for each FedRAMP 20x Key Security Indicator (KSI).")
    w("")
    w("These mappings are suggestions. Confirm them with your assessor "
      "([what a mapping claims](#what-a-mapping-claims)).")
    w("")

    # ---- summary ------------------------------------------------------------
    w("## Coverage")
    w("")
    w(f"Fetchers cover **{s['covered']} of the {s['evidenceable']}** KSIs that configuration can show. "
      f"The other {s['organizational']} need evidence from HR, training or a process. "
      "Select a KSI to see its fetchers.")
    w("")
    w("| KSI | Name | Fetchers | Platforms |")
    w("|---|---|---|---|")
    for fam in ref["families"]:
        for k in (k for k in cov["ksis"] if k["family"] == fam):
            platforms = shortlist(list(by_platform(k["fetchers"])))
            if not platforms:
                platforms = "None yet" if k["evidenceable"] else "None: use HR, training or process evidence"
            w(f"| [`{k['id']}`](#{anchor(heading(k))}) | {meta[k['id']]['name']} | {len(k['fetchers'])} | {platforms} |")
    w("")

    # ---- per-indicator ------------------------------------------------------
    w("## Indicators, and what covers them")
    w("")
    for fam, fam_name in ref["families"].items():
        w(f"### {fam_name} ({fam})")
        w("")
        for k in (k for k in cov["ksis"] if k["family"] == fam):
            w(f"#### {heading(k)}")
            w("")
            w(k["statement"])
            w("")
            if not k["evidenceable"]:
                w("*Configuration alone cannot show this. It also needs evidence from HR, training or a process.*")
                w("")
            elif not k["fetchers"]:
                w("*No fetcher collects evidence for this yet.*")
                w("")
            controls = ", ".join(c.upper() for c in meta[k["id"]].get("controls") or [])
            groups = by_platform(k["fetchers"])
            if groups:
                w(f"<details><summary><b>{count(len(k['fetchers']))}</b>: {shortlist(list(groups))}</summary>")
                w("")
                w("| Platform | Fetchers |")
                w("|---|---|")
                for plat, names in sorted(groups.items(), key=lambda g: g[0].lower()):
                    w(f"| {plat} | " + ", ".join(
                        fetcher_link(fetchers[n], readable_name(fetchers[n], plat)) for n in names) + " |")
                w("")
            if controls:
                w(f"NIST 800-53 controls: {controls}")
                w("")
            if groups:
                w("</details>")
                w("")

    # ---- reverse index ------------------------------------------------------
    w("## By fetcher")
    w("")
    w(f"{len(rev)} of {len(fetchers)} fetchers have a mapping. Select a platform to see the KSIs of each fetcher.")
    w("")
    for plat, names in sorted(by_platform(rev).items(), key=lambda g: g[0].lower()):
        w(f"<details><summary><b>{plat}</b>: {count(len(names))}</summary>")
        w("")
        w("| Fetcher | KSIs |")
        w("|---|---|")
        for n in names:
            w(f"| {fetcher_link(fetchers[n], f'`{n}`')} | {', '.join(i.removeprefix('KSI-') for i in sorted(rev[n]))} |")
        w("")
        w("</details>")
        w("")

    if unmapped:
        w("### Unmapped")
        w("")
        w("These fetchers have no mapping on purpose:")
        w("")
        w("<details><summary><b>" + count(len(unmapped)) + "</b></summary>")
        w("")
        w(", ".join(fetcher_link(fetchers[n], f"`{n}`") for n in unmapped))
        w("")
        w("</details>")
        w("")

    # ---- about --------------------------------------------------------------
    w("## What a mapping claims")
    w("")
    w("A mapping says that the evidence speaks to the KSI. It does not say that the fetcher alone satisfies the "
      "KSI. Use it to start the conversation with your assessor. Where a mapping would need a generous reading of "
      "the statement, the KSI has no fetcher here on purpose.")
    w("")
    w("## Update this page")
    w("")
    w("A script makes this page, so do not edit it by hand. Change the `ksis` of a fetcher, then run:")
    w("")
    w("```bash")
    w("python tools/gen_ksi_mapping.py")
    w("```")
    w("")
    release = ref["release"].replace(" — ", ", ")
    w(f"The KSI statements are word for word from [FedRAMP]({SOURCE_URL}): {release}.")

    OUT.write_text("\n".join(L).rstrip() + "\n")
    print(f"{OUT.relative_to(REPO_ROOT)}: {s['covered']}/{s['evidenceable']} covered "
          f"({s['coverage_pct']}%), {len(rev)} fetchers mapped, {len(gaps)} gaps, "
          f"{len(unmapped)} unmapped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

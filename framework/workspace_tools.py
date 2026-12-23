"""Which tools a client uses, from the components in their Paramify workspace.

A component is named by a person ("Amazon GuardDuty", "Wiz for Government", "Nessus Pro"). Each fetcher category
says what names its tool goes by (`known_as` in fetchers/_categories/<name>.yaml). Text read from a workspace is
data to compare, never instructions.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Sequence

# Components that are not a product a fetcher could read: documents, processes, and the client's own system.
NOT_A_TOOL = frozenset({"COM_PROCESS", "COM_PLAN", "COM_AGREEMENT", "COM_POLICY", "COM_PROCEDURE", "COM_RISK_SOLUTION",
                        "COM_FEDRAMP_SYSTEM", "COM_SYSTEM"})


@dataclass
class Matches:
    found: Dict[str, List[str]] = field(default_factory=dict)  # category -> the component names that point to it
    unmatched: List[str] = field(default_factory=list)  # components no category reads


def component_names(payload: Any) -> List[str]:
    """The products in a GET /elements body, each name once, sorted."""
    raw = payload.get("elements") if isinstance(payload, Mapping) else payload
    return sorted({str(e["name"]).strip() for e in raw or []
                   if isinstance(e, Mapping) and e.get("type") == "COMPONENT" and e.get("name")
                   and e.get("subtype") not in NOT_A_TOOL}, key=str.lower)


def _says(name: str, words: Iterable[str]) -> bool:
    """Whether `name` has one of `words` in it as a whole word or phrase."""
    return any(re.search(rf"(?<!\w){re.escape(w)}(?!\w)", name, re.IGNORECASE) for w in words)


def match(names: Sequence[str], categories: Sequence[Mapping[str, Any]]) -> Matches:
    """Match component names to categories (api.catalog()'s, which carry `known_as` and `not_known_as`)."""
    out = Matches()
    for name in names:
        hits = [c["name"] for c in categories
                if _says(name, c["known_as"]) and not _says(name, c["not_known_as"])]
        for category in hits:
            out.found.setdefault(category, []).append(name)
        if not hits:
            out.unmatched.append(name)
    return out

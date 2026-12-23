"""Which of a tool's fetchers have something to read, from what its discovery fetcher found. No I/O.

A fetcher names the resource types it reads (`applies_to` in fetcher.yaml). One found is enough. A type that
could not be read is never taken for one that isn't there. Reached through framework.api.check_tool.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Collection, Dict, Iterable, List, Mapping, Sequence

IN_USE, UNKNOWN, NOTHING, ALWAYS = "in_use", "unknown", "nothing", "always"


@dataclass(frozen=True)
class Verdict:
    state: str
    count: int = 0
    regions: List[str] = field(default_factory=list)  # where it was found, for a tool that has regions
    reason: str = ""  # unknown: why a type couldn't be read

    @property
    def applies(self) -> bool:
        return self.state != NOTHING


def verdicts(documents: Iterable[Mapping[str, Any]], fetchers: Sequence[Mapping[str, Any]]) -> Dict[str, Verdict]:
    """{fetcher: Verdict} for every fetcher but discovery. `documents` are discovery documents, one per account."""
    by_type: Dict[str, List[Mapping[str, Any]]] = {}
    for doc in documents:
        for r in doc.get("resources") or []:
            by_type.setdefault(r["type"], []).append(r)
    return {f["name"]: _verdict(f.get("applies_to") or [], by_type) for f in fetchers if f["kind"] != "discovery"}


def _verdict(types: Sequence[str], by_type: Mapping[str, Sequence[Mapping[str, Any]]]) -> Verdict:
    if not types:
        return Verdict(ALWAYS)
    read = [r for t in types for r in by_type.get(t, [])]
    found = [r for r in read if r.get("count")]
    if found:
        regions = {region for r in found if (region := (r.get("scope") or {}).get("region")) is not None}
        return Verdict(IN_USE, sum(r["count"] for r in found), sorted(regions))
    unread = [r for r in read if r["status"] not in ("ok", "not_enabled")]
    if unread or any(t not in by_type for t in types):
        return Verdict(UNKNOWN, reason=str(unread[0].get("reason") or "") if unread else "not listed")
    return Verdict(NOTHING)


def suggested(fetchers: Sequence[Mapping[str, Any]], found: Mapping[str, Verdict],
              given: Collection[str] = ()) -> List[str]:
    """The fetchers to tick for the user: evidence that applies and that asks for nothing more. A scan report, an
    inventory or a required value needs an answer first, and ticking one would stop the run. `given` names the
    target fields the user has filled in."""
    return [f["name"] for f in fetchers
            if f["name"] in found and found[f["name"]].applies and f["kind"] == "evidence" and not f.get("depends_on")
            and not any(v["required"] and v.get("default") is None and v["name"] not in given
                        for v in [*f["config"], *f["target_schema"]])]

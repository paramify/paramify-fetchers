"""Scope exclusions: case-insensitive glob patterns that take named items out of a fetcher's verdicts while keeping them listed in the evidence."""

from __future__ import annotations

import logging
import os
import re
from fnmatch import fnmatchcase
from typing import Iterable, Optional

SEPARATORS = re.compile(r"[\s,]+")
# A run with no space or comma outside double quotes, so tag:"Cost Center"=Shared is one pattern.
TOKEN = re.compile(r'(?:"[^"]*"?|[^\s,"])+')


def plural(kind: str) -> str:
    return kind[:-1] + "ies" if kind.endswith("y") and kind[-2:-1] not in "aeiou" else kind + "s"


def normalize(name: str) -> str:
    # DNS names compare without case or the root's trailing dot.
    return str(name).strip().lower().rstrip(".")


def split_kind(pattern: str) -> tuple[Optional[str], str]:
    """("route", "qa*") for "route:qa*"; (None, pattern) for a bare pattern, which matches host or record names only."""
    kind, sep, glob = pattern.partition(":")
    return (normalize(kind), normalize(glob)) if sep else (None, normalize(pattern))


def parse_patterns(raw: Optional[str]) -> list[str]:
    """Comma- or whitespace-separated globs, in configured order, duplicates (ignoring case) dropped."""
    parts: list[str] = []
    for part in TOKEN.findall(raw or ""):
        # "route: qa-*" is one pattern, not an empty route: plus a bare host pattern.
        if parts and parts[-1].endswith(":") and part:
            parts[-1] += part
        else:
            parts.append(part)
    patterns, seen = [], set()
    for part in parts:
        key = normalize(part)
        if key and key not in seen:
            seen.add(key)
            patterns.append(part.strip())
    return patterns


class ScopeExclusions:
    """Answers whether a name is excluded and by which pattern, and remembers which patterns ever matched."""

    def __init__(self, patterns: Iterable[str] = (), kinds: Iterable[str] = ()):
        self.patterns = list(patterns)
        self.kinds = tuple(kinds)  # the prefixes this fetcher matches on, such as "route"
        self._keys = [split_kind(p) for p in self.patterns]
        self._matched: set = set()
        self._unread = False

    @classmethod
    def from_env(cls, env_var: str, kinds: Iterable[str] = ()) -> "ScopeExclusions":
        return cls(parse_patterns(os.environ.get(env_var)), kinds)

    def __bool__(self) -> bool:
        return bool(self.patterns)

    def match(self, *names: Optional[str], kind: Optional[str] = None) -> Optional[str]:
        """The first pattern of this kind (bare when None) matching any of the names, else None; every match counts as used."""
        keys = [normalize(n) for n in names if n]
        first = None
        for pattern, (pattern_kind, key) in zip(self.patterns, self._keys):
            if pattern_kind == kind and any(fnmatchcase(name, key) for name in keys):
                self._matched.add(pattern)
                first = first or pattern
        return first

    def invalid(self) -> list[str]:
        """Patterns with a prefix this fetcher doesn't know, or nothing after the prefix; they can never match."""
        return [p for p, (kind, key) in zip(self.patterns, self._keys) if (kind is not None and kind not in self.kinds) or not key]

    def record_invalid(self, collector, env_var: str) -> None:
        """Fail the run for each invalid pattern, rather than leave in scope what it was meant to exclude."""
        known = ", ".join(f"{k}:" for k in self.kinds) or "none"
        for pattern in self.invalid():
            collector.record(f"config {env_var}", ValueError(
                f"scope exclusion pattern {pattern!r} has an unknown prefix or nothing after it (known prefixes: {known})"))

    def mark_unread(self) -> None:
        """A list was not read: no pattern was compared to it, so none can be called unmatched."""
        self._unread = True

    def unmatched(self) -> Optional[list[str]]:
        return None if self._unread else [p for p in self.patterns if p not in self._matched]

    def summary(self, excluded: list[dict], kinds: Iterable[str], in_scope: dict) -> dict:
        """The patterns, the unmatched ones, and per-kind excluded and in-scope counts; None for a list not read."""
        if any(count is None for count in in_scope.values()):
            self.mark_unread()
        return {
            "scope_exclusion_patterns": list(self.patterns),
            "scope_exclusion_patterns_unmatched": self.unmatched(),
            **{f"excluded_{plural(kind)}": None if in_scope.get(plural(kind), 0) is None
               else sum(1 for e in excluded if e["kind"] == kind) for kind in kinds},
            **{f"in_scope_{name}": count for name, count in in_scope.items()},
        }

    def warn_unmatched(self, logger: logging.Logger) -> None:
        for pattern in self.unmatched() or ():
            logger.warning("scope exclusion pattern %r matched nothing", pattern)


def excluded_item(kind: str, name: Optional[str], pattern: Optional[str], reason: str = "name_matched", **context) -> dict:
    """One excluded item; `pattern` is None when the item is out of scope only because the items it serves are, or
    when no inclusion took it in (a resource scope's not_included or scope_unknown answer, which becomes the reason)."""
    if getattr(pattern, "scope_reason", None):
        pattern, reason = None, pattern.scope_reason
    return {"kind": kind, "name": name, "pattern": pattern, "reason": reason, **context}

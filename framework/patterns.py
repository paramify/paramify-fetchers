"""Pattern-list config fields (`type: patterns`): glob patterns written in the manifest, each with an optional reason,
or one ${env:VAR} reference whose variable holds them comma-separated. Either way they're checked against the
prefixes the field declares and handed to the fetcher as one comma-separated string."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Any, Iterable, List, Mapping, Optional, Sequence, Tuple

from framework.secret_resolver import env_var_name, is_env_ref_attempt

TYPE = "patterns"
SEPARATORS = re.compile(r"[\s,]+")
WILDCARDS = re.compile(r"[*?]")
# A run with no space or comma outside double quotes, so tag:"Cost Center"=Shared is one pattern.
TOKEN = re.compile(r'(?:"[^"]*"?|[^\s,"])+')
QUOTED = re.compile(r'"[^"]*"')
ITEM_KEYS = ("pattern", "reason")
MIXED_REFUSAL = ("a pattern list is its patterns or one ${env:VAR} reference as the whole value, not both; "
                 "keep every pattern in the variable, comma-separated")
PARTIAL_REFUSAL = "a ${env:} reference must be the whole value, not part of it"
# The whole value, in any case, that a referenced list's variable holds to say "no patterns" outright. Unset, empty
# or only separators means no patterns too; each is reported as a validate note and a run note, never silent.
NONE = "none"

# Variables `.env` assigns an empty value (`VAR=`), recorded by api.refresh_env, so a pattern-list reference to one
# is reported as empty rather than unset. Either way it holds no patterns.
_EMPTY_IN_DOTENV: frozenset = frozenset()


@dataclass(frozen=True)
class Item:
    pattern: str
    reason: Optional[str] = None

    def as_manifest(self):
        return {"pattern": self.pattern, "reason": self.reason} if self.reason else self.pattern


def _split_string(raw: str) -> List[str]:
    # Read as the fetchers' own parser reads it: "route: qa-*" is one pattern.
    parts: List[str] = []
    for part in TOKEN.findall(raw):
        if parts and parts[-1].endswith(":"):
            parts[-1] += part
        else:
            parts.append(part)
    return parts


def parse(value: Any) -> Tuple[List[Item], List[str]]:
    """The items a manifest value holds (a list of patterns or {pattern, reason} maps, or one comma- or
    space-separated string) and the problems with its shape."""
    if value is None:
        return [], []
    if isinstance(value, str):
        return [Item(p) for p in _split_string(value)], []
    if not isinstance(value, list):
        return [], [f"expected a list of patterns, got {type(value).__name__}"]
    items: List[Item] = []
    problems: List[str] = []
    for n, raw in enumerate(value, 1):
        if isinstance(raw, str):
            if raw.strip():
                items.append(Item(raw.strip()))
            else:
                problems.append(f"item {n} is empty")
            continue
        if not isinstance(raw, dict):
            problems.append(f"item {n} is {type(raw).__name__}; write a pattern or a pattern/reason pair")
            continue
        pattern, reason = raw.get("pattern"), raw.get("reason")
        unknown = sorted(str(k) for k in raw if k not in ITEM_KEYS)
        if unknown:
            problems.append(f"item {n} has {', '.join(unknown)}; an item takes only pattern and reason")
        elif not isinstance(pattern, str) or not pattern.strip():
            problems.append(f"item {n} has no pattern")
        elif reason is not None and not isinstance(reason, str):
            problems.append(f"item {n}'s reason is {type(reason).__name__}; write it as text")
        else:
            items.append(Item(pattern.strip(), (reason or "").strip() or None))
    return items, problems


def check(items: Sequence[Item], prefixes: Sequence[str] = (), bare: bool = True, globs: bool = True,
          case_sensitive: bool = False) -> List[str]:
    """Each pattern the field's grammar refuses; the fetcher would fail the run on it, or it would never match.
    With case_sensitive, two spellings are two patterns: only an exact repeat is listed twice."""
    known = ", ".join(f"{p}:" for p in prefixes)
    problems: List[str] = []
    seen = set()
    for item in items:
        p = item.pattern
        kind, sep, glob = p.partition(":")
        same = p if case_sensitive else p.lower()
        if "${env:" in p:
            problems.append(f"pattern {p!r} holds a ${{env:}} reference; a reference isn't read inside a pattern")
        elif p.count('"') % 2:
            problems.append(f"pattern {p!r} has an unclosed double quote")
        elif SEPARATORS.search(QUOTED.sub("", p)):
            problems.append(f"pattern {p!r} has a space or a comma; write each pattern as its own item, with no spaces "
                            "outside double quotes")
        elif sep and kind.lower() not in prefixes:
            takes = f"this field takes {known}" if prefixes else "this field takes no prefixes"
            problems.append(f"pattern {p!r} has the unknown prefix {kind + ':'!r}; {takes}")
        elif sep and not glob:
            problems.append(f"pattern {p!r} has nothing after its prefix")
        elif sep and kind.lower() == "tag" and not _tag_name(glob):
            problems.append(f"pattern {p!r} has no tag name; write tag:Name or tag:Name=value")
        elif not sep and not bare:
            problems.append(f"pattern {p!r} needs one of the prefixes {known}")
        elif not globs and WILDCARDS.search(glob if sep else p):
            problems.append(f"pattern {p!r} has a wildcard (* or ?); this field takes literal patterns only")
        elif same in seen:
            problems.append(f"pattern {p!r} is listed twice")
        seen.add(same)
    return problems


def _tag_name(body: str) -> str:
    """The tag name before the first = outside double quotes, unquoted, as the fetchers read it."""
    quoted = False
    for i, ch in enumerate(body):
        if ch == '"':
            quoted = not quoted
        elif ch == "=" and not quoted:
            body = body[:i]
            break
    return body.replace('"', "").strip()


def problems(value: Any, prefixes: Sequence[str] = (), bare: bool = True, globs: bool = True,
             case_sensitive: bool = False) -> List[str]:
    """Everything wrong with a value for a patterns field; empty when the runner can hand it over. A whole ${env:VAR}
    reference has none of its own: the runner reads it (see read) and checks what it holds here."""
    if is_reference(value):
        return []
    problem = reference_problem(value)
    if problem:
        return [problem]
    items, shape = parse(value)
    return shape + check(items, prefixes, bare, globs, case_sensitive)


def reference(value: Any) -> Optional[str]:
    """The VAR of a value that is one well-formed ${env:VAR} reference, the whole value; else None."""
    return env_var_name(value)


def is_reference(value: Any) -> bool:
    return reference(value) is not None


def reference_problem(value: Any) -> Optional[str]:
    """Why a value that mentions ${env:} isn't one whole reference: a malformed one, one inside a string of patterns,
    or one among a list's items. None when the value is one, or mentions none."""
    if is_reference(value):
        return None
    if isinstance(value, str):
        if is_env_ref_attempt(value):
            return (f"{value.strip()!r} is a malformed reference; write ${{env:VAR}}, VAR in uppercase letters, "
                    f"digits and underscores")
        return PARTIAL_REFUSAL if "${env:" in value else None
    if isinstance(value, list):
        for n, raw in enumerate(value, 1):
            text = raw.get("pattern") if isinstance(raw, dict) else raw
            if isinstance(text, str) and "${env:" in text:
                return f"item {n} is a ${{env:}} reference; {MIXED_REFUSAL}"
    return None


def set_dotenv_empty(names: Iterable[str]) -> None:
    """Record the variables `.env` assigns an empty value, so a reference to one is reported as empty."""
    global _EMPTY_IN_DOTENV
    _EMPTY_IN_DOTENV = frozenset(names)


def read(var: str, environ: Optional[Mapping[str, str]] = None) -> Optional[str]:
    """What ${env:VAR} holds for a pattern list: the variable's value; "" when it is set but empty, in the environment
    or by an explicit `VAR=` in .env; None when it is unset. `environ` (default os.environ) is where it is looked up,
    and .env's empty assignments count only with the default."""
    value = (os.environ if environ is None else environ).get(var)
    if value is not None:
        return value
    return "" if environ is None and var in _EMPTY_IN_DOTENV else None


def held_state(held: Optional[str]) -> str:
    """What a referenced list's variable holds (see read): "patterns"; or, for no patterns, "unset", "empty" (nothing
    or only separators) or "none" (the word)."""
    if held is None:
        return "unset"
    if held.strip().lower() == NONE:
        return "none"
    return "patterns" if parse(held)[0] else "empty"


def no_patterns(var: str, state: str) -> str:
    """Why a referenced list holds no patterns, for a note: "no patterns (${env:VAR} is unset)"."""
    return f"no patterns (${{env:{var}}} is {state})"


def count(value: Any) -> int:
    """How many patterns a value written in the manifest holds; a reference holds none there."""
    return 0 if is_reference(value) or reference_problem(value) else len(parse(value)[0])


def to_env(value: Any) -> str:
    """The comma-separated string the fetcher reads from its env var."""
    return ",".join(item.pattern for item in parse(value)[0])


def display(value: Any) -> str:
    """The patterns on one line; a reference as written, since its patterns aren't in the manifest."""
    if is_reference(value):
        return value.strip()
    return ", ".join(item.pattern for item in parse(value)[0])


def to_lines(value: Any) -> str:
    """A value as editor text: one pattern per line, with its reason after `  # `, its own lines joined by spaces."""
    def line(item: Item) -> str:
        reason = " ".join(part.strip() for part in (item.reason or "").splitlines() if part.strip())
        return f"{item.pattern}  # {reason}" if reason else item.pattern
    return "\n".join(line(i) for i in parse(value)[0])


def _unquoted_hash(line: str) -> int:
    quoted = False
    for i, ch in enumerate(line):
        if ch == '"':
            quoted = not quoted
        elif ch == "#" and not quoted:
            return i
    return -1


def from_lines(text: str) -> Tuple[List[Item], List[str]]:
    """Editor text back into items: a line is `pattern` or `pattern  # reason`; blank lines are skipped."""
    items: List[Item] = []
    problems: List[str] = []
    for n, line in enumerate(text.splitlines(), 1):
        at = _unquoted_hash(line)
        pattern, reason = (line, "") if at < 0 else (line[:at], line[at + 1:])
        pattern, reason = pattern.strip(), reason.strip()
        if pattern:
            items.append(Item(pattern, reason or None))
        elif reason:
            problems.append(f"line {n} has a reason but no pattern")
    return items, problems


def from_cli(raw: str) -> List[Any]:
    """A comma- or space-separated CLI value as manifest list items."""
    return [item.as_manifest() for item in parse(raw)[0]]

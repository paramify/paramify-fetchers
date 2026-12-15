"""Which shared code a fetcher's entry script reaches, and what its instructions list.

"Shared code" is any file under fetchers/<category>/_shared/ or fetchers/_lib/,
plus another fetcher's entry loaded through azure's sibling_fetchers.load().
The walk follows, transitively:
  - Python imports whose top-level name is a module in some _shared/ or _lib/
    (stems must be unique across the tree, which the tests' shared sys.path needs;
    shared_modules() raises on a repeat);
  - `sibling_fetchers.load("<name>")`, or `load("<name>")` after
    `from sibling_fetchers import load`, which runs fetchers/azure/<name>/fetcher.py;
  - bash `source` / `.` lines whose path runs through _shared/ or _lib/.

The lines are in a fixed order, which the test checks: first the files the entry
script itself calls into (a call through a name it imports from a shared module,
a sibling fetcher it loads, or a file a bash entry sources), then the files it only
imports (reached through other shared code, or imported with no call). Within each
group, the category's own _shared/ files come before _lib/, each by path.

It can't see a file loaded by path with importlib (`spec_from_file_location`).
istio/encryption_coverage loads its own `_collector.py` that way, and that file
imports _lib/fetcher_status.py, so the walk finds no shared code for it.

Usage:
  python tools/shared_code.py fetchers/datadog/agent_hosts   # prints the Shared code: lines, in order, with the
                                                             # words already listed for each file
  python tools/shared_code.py --unlisted                     # fetchers that reach shared code without listing it
                                                             # (this output is tests/shared_code_baseline.txt)
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path
from typing import AbstractSet, Dict, Iterable, List, Optional, Set, Tuple

import yaml

REPO = Path(__file__).resolve().parent.parent
FETCHERS = REPO / "fetchers"
GITHUB = "https://github.com/paramify/paramify-fetchers/blob/main/fetchers/"

_SOURCE = re.compile(r"^\s*(?:source|\.)\s+(.+)$", re.M)
_SHARED_PATH = re.compile(r"/(_shared|_lib)/([\w.-]+)")
_SECTION = re.compile(r"^Shared code:\s*$(.*?)(?:^\s*$|\Z)", re.M | re.S)
# Anything that looks like the heading: other case, other spacing, links on the same line.
_HEADING_LIKE = re.compile(r"^\W*shared[\s_-]*code\s*(?::|$)", re.M | re.I)
_LINK = re.compile(re.escape(GITHUB) + r"(\S+)")
_LISTED_LINE = re.compile(r"^\s*- " + re.escape(GITHUB) + r"(\S+)(?: — (.*))?$", re.M)


def shared_modules(root: Optional[Path] = None) -> Dict[str, Path]:
    """Every shared Python module by import name. Raises if two share a name."""
    root = root or FETCHERS
    found: Dict[str, Path] = {}
    for path in sorted(root.glob("*/_shared/*.py")) + sorted(root.glob("_lib/*.py")):
        if path.stem in found:
            raise ValueError(f"two shared modules are named {path.stem}: {found[path.stem]} and {path}")
        found[path.stem] = path
    return found


def _python_reach(path: Path, modules: Dict[str, Path]) -> Set[Path]:
    tree = ast.parse(path.read_text(), filename=str(path))
    # Names bound to sibling_fetchers.load by `from sibling_fetchers import load [as x]`.
    bare = {a.asname or a.name for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and node.module == "sibling_fetchers"
            for a in node.names if a.name == "load"}
    out: Set[Path] = set()
    for node in ast.walk(tree):
        names: Iterable[str] = ()
        if isinstance(node, ast.Import):
            names = (a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            names = (node.module.split(".")[0],)
        elif isinstance(node, ast.Call):
            out |= _sibling_load(node, bare)
        out |= {modules[n] for n in names if n in modules}
    return out


def _called(entry: Path, modules: Dict[str, Path]) -> Set[Path]:
    """The shared files the entry script itself calls into: a call through a name it imports from a
    shared module (`paginate_offset(...)`, `datadog_paging.walk(...)`), a sibling fetcher it loads, or,
    for a bash entry, a file it sources. A module imported only for a class or constant isn't called."""
    if entry.suffix != ".py":
        return _bash_reach(entry)
    tree = ast.parse(entry.read_text(), filename=str(entry))
    bound: Dict[str, Path] = {}
    bare: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                if top in modules:
                    bound[alias.asname or top] = modules[top]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            top = node.module.split(".")[0]
            for alias in node.names:
                if top in modules:
                    bound[alias.asname or alias.name] = modules[top]
                if node.module == "sibling_fetchers" and alias.name == "load":
                    bare.add(alias.asname or alias.name)
    out: Set[Path] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            root = node.func
            while isinstance(root, ast.Attribute):
                root = root.value
            if isinstance(root, ast.Name) and root.id in bound:
                out.add(bound[root.id])
            out |= _sibling_load(node, bare)
    return out


def ordered(entry: Path, modules: Optional[Dict[str, Path]] = None) -> List[str]:
    """Every shared file the entry reaches (relative to fetchers/), in the Shared code: order: the
    files the entry calls into, then the ones it only imports; in each group the category's own
    _shared/ before _lib/, each by path."""
    modules = modules if modules is not None else shared_modules()
    reach = relative(reached(entry, modules))
    called = relative(_called(entry, modules))
    return sorted(reach, key=lambda rel: (rel not in called, rel.startswith("_lib/"), rel))


def _sibling_load(call: ast.Call, bare: AbstractSet[str] = frozenset()) -> Set[Path]:
    """`sibling_fetchers.load("x")`, or `load("x")` where `bare` holds the name
    `from sibling_fetchers import load` bound. Only a literal name is followed."""
    func = call.func
    named = (isinstance(func, ast.Attribute) and func.attr == "load"
             and isinstance(func.value, ast.Name) and func.value.id == "sibling_fetchers") \
        or (isinstance(func, ast.Name) and func.id in bare)
    if not named or not call.args or not isinstance(call.args[0], ast.Constant):
        return set()
    target = FETCHERS / "azure" / str(call.args[0].value) / "fetcher.py"
    return {target} if target.is_file() else set()


def _bash_reach(path: Path) -> Set[Path]:
    out: Set[Path] = set()
    for line in _SOURCE.findall(path.read_text()):
        match = _SHARED_PATH.search(line)
        if not match:
            continue
        kind, name = match.groups()
        if kind == "_lib":
            target = FETCHERS / "_lib" / name
        else:
            category_dir = path.parent if path.parent.name == "_shared" else path.parent.parent
            target = category_dir / "_shared" / name
        if target.is_file():
            out.add(target)
    return out


def reached(entry: Path, modules: Optional[Dict[str, Path]] = None) -> Set[Path]:
    """Every shared file the entry reaches, directly or through another shared file."""
    modules = modules if modules is not None else shared_modules()
    seen: Set[Path] = set()
    todo = [entry.resolve()]
    while todo:
        path = todo.pop()
        found = _python_reach(path, modules) if path.suffix == ".py" else _bash_reach(path)
        for target in found - seen:
            seen.add(target)
            todo.append(target)
    seen.discard(entry.resolve())
    return seen


def listed(instructions: str) -> Optional[Set[str]]:
    """Paths (relative to fetchers/) in the instructions' `Shared code:` section; None if it has none.
    A heading in any other form reads as none: misheaded() catches that."""
    in_order = listed_in_order(instructions)
    return None if in_order is None else set(in_order)


def listed_in_order(instructions: str) -> Optional[List[str]]:
    """The same paths as listed(), in the order the section lists them."""
    match = _SECTION.search(instructions or "")
    if not match:
        return None
    return _LINK.findall(match.group(1))


def descriptions(instructions: str) -> Dict[str, str]:
    """The words after ` — ` on each Shared code: line, by path, so the generator can keep them."""
    match = _SECTION.search(instructions or "")
    if not match:
        return {}
    return {rel: (words or "").strip() for rel, words in _LISTED_LINE.findall(match.group(1))}


def misheaded(instructions: str) -> bool:
    """Something like a `Shared code:` heading (`Shared Code:`, links on the same line)
    that listed() can't read, so the section would go unchecked."""
    return bool(_HEADING_LIKE.search(instructions or "")) and not _SECTION.search(instructions or "")


def relative(paths: Iterable[Path]) -> Set[str]:
    return {str(p.resolve().relative_to(FETCHERS)) for p in paths}


def fetchers() -> List[Tuple[str, Path, str]]:
    """(category/name, entry path, instructions) for every fetcher."""
    out = []
    for spec_path in sorted(FETCHERS.glob("*/*/fetcher.yaml")):
        if any(part.startswith("_") for part in spec_path.relative_to(FETCHERS).parts[:-1]):
            continue
        spec = yaml.safe_load(spec_path.read_text())
        if spec.get("kind") == "issue_report":  # no evidence set, so no instructions to list shared code in
            continue
        entry = spec_path.parent / ((spec.get("runtime") or {}).get("entry") or "fetcher.py")
        instructions = (spec.get("evidence_set") or {}).get("instructions") or ""
        out.append((str(spec_path.parent.relative_to(FETCHERS)), entry, instructions))
    return out


def unlisted(found: List[Tuple[str, Path, str]], reach: Dict[str, Set[str]]) -> List[str]:
    """Fetchers that reach shared code but have no Shared code: section, sorted."""
    return sorted(name for name, _entry, instructions in found if reach[name] and listed(instructions) is None)


def main(argv: list[str]) -> int:
    if argv[1:] == ["--unlisted"]:
        found, modules = fetchers(), shared_modules()
        reach = {name: relative(reached(entry, modules)) for name, entry, _ in found}
        print("\n".join(unlisted(found, reach)))
        return 0
    fetcher_dir = Path(argv[1]).resolve()
    entry = next((p for p in (fetcher_dir / "fetcher.py", fetcher_dir / "fetcher.sh") if p.is_file()), None)
    if entry is None:
        print(f"shared_code: no fetcher.py or fetcher.sh in {argv[1]}", file=sys.stderr)
        return 2
    spec_path = fetcher_dir / "fetcher.yaml"
    spec = yaml.safe_load(spec_path.read_text()) if spec_path.is_file() else {}
    words = descriptions(((spec or {}).get("evidence_set") or {}).get("instructions") or "")
    print("Shared code:")
    for rel in ordered(entry):
        print(f"- {GITHUB}{rel} — {words.get(rel, '')}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

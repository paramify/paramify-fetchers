"""Which shared code a fetcher's entry script reaches, and what its instructions list.

"Shared code" is any file under fetchers/<category>/_shared/ or fetchers/_lib/,
plus another fetcher's entry loaded through azure's sibling_fetchers.load().
The walk follows, transitively:
  - Python imports whose top-level name is a module in some _shared/ or _lib/
    (stems are unique across the tree, which the tests' shared sys.path needs);
  - `sibling_fetchers.load("<name>")`, which runs fetchers/azure/<name>/fetcher.py;
  - bash `source` / `.` lines whose path runs through _shared/ or _lib/.

Usage:
  python tools/shared_code.py fetchers/datadog/agent_hosts   # prints the Shared code: lines
  python tools/shared_code.py --unlisted                     # fetchers that reach shared code without listing it
                                                             # (this output is tests/shared_code_baseline.txt)
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

import yaml

REPO = Path(__file__).resolve().parent.parent
FETCHERS = REPO / "fetchers"
GITHUB = "https://github.com/paramify/paramify-fetchers/blob/main/fetchers/"

_SOURCE = re.compile(r"^\s*(?:source|\.)\s+(.+)$", re.M)
_SHARED_PATH = re.compile(r"/(_shared|_lib)/([\w.-]+)")
_SECTION = re.compile(r"^Shared code:\s*$(.*?)(?:^\s*$|\Z)", re.M | re.S)
_LINK = re.compile(re.escape(GITHUB) + r"(\S+)")


def shared_modules() -> Dict[str, Path]:
    """Every shared Python module by import name."""
    found: Dict[str, Path] = {}
    for path in sorted(FETCHERS.glob("*/_shared/*.py")) + sorted(FETCHERS.glob("_lib/*.py")):
        found[path.stem] = path
    return found


def _python_reach(path: Path, modules: Dict[str, Path]) -> Set[Path]:
    tree = ast.parse(path.read_text(), filename=str(path))
    out: Set[Path] = set()
    for node in ast.walk(tree):
        names: Iterable[str] = ()
        if isinstance(node, ast.Import):
            names = (a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            names = (node.module.split(".")[0],)
        elif isinstance(node, ast.Call):
            out |= _sibling_load(node)
        out |= {modules[n] for n in names if n in modules}
    return out


def _sibling_load(call: ast.Call) -> Set[Path]:
    """`sibling_fetchers.load("x")` or a bare `load("x")` imported from it."""
    func = call.func
    named = (isinstance(func, ast.Attribute) and func.attr == "load"
             and isinstance(func.value, ast.Name) and func.value.id == "sibling_fetchers")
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
    """Paths (relative to fetchers/) in the instructions' `Shared code:` section; None if it has none."""
    match = _SECTION.search(instructions or "")
    if not match:
        return None
    return set(_LINK.findall(match.group(1)))


def relative(paths: Iterable[Path]) -> Set[str]:
    return {str(p.resolve().relative_to(FETCHERS)) for p in paths}


def fetchers() -> List[Tuple[str, Path, str]]:
    """(category/name, entry path, instructions) for every fetcher."""
    out = []
    for spec_path in sorted(FETCHERS.glob("*/*/fetcher.yaml")):
        if any(part.startswith("_") for part in spec_path.relative_to(FETCHERS).parts[:-1]):
            continue
        spec = yaml.safe_load(spec_path.read_text())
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
    entry = next(p for p in (fetcher_dir / "fetcher.py", fetcher_dir / "fetcher.sh") if p.is_file())
    print("Shared code:")
    for rel in sorted(relative(reached(entry))):
        print(f"- {GITHUB}{rel} — ")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

"""Find request-error handlers that end a fetch without recording a failure.

The defect it targets: an `except` around an API call whose body only logs and
then breaks, continues or returns nothing (`[]`, `{}`, `0`, `None`), so a
failed call reads as "done" or "empty". A handler is fine when it raises, or
records the failure first: a call to something named for failing, recording or
reporting (`report_failure`, `record(...)`, `api_failures.append`), or an
assignment to an `error`/`fail`/`partial` target.

It reads syntax only. It can't see a status-code branch (`if r.status_code ==
403: return []`); behaviour tests on a fake API catch those.

Usage: python tools/failure_lint.py   # prints every finding
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path
from typing import Iterator, List, Optional

REPO = Path(__file__).resolve().parent.parent
FETCHERS = REPO / "fetchers"

# Exception names that mean "a request failed" (or catch everything).
_REQUEST_WORDS = ("Request", "HTTP", "Http", "Client", "Azure", "Connection", "Timeout", "Api", "API", "URLError")
_CATCH_ALL = {"bare", "Exception", "BaseException"}
_RECORDING_WORDS = ("fail", "record", "report", "error_result")
_FLAG_WORDS = ("error", "fail", "partial")
_LOGGERS = {"log", "logger", "logging", "LOG", "LOGGER", "_LOGGER", "_log"}


def _is_request_handler(handler: ast.ExceptHandler) -> bool:
    text = ast.unparse(handler.type) if handler.type else "bare"
    names = {n.strip() for n in text.strip("()").split(",")}
    return bool(names & _CATCH_ALL) or any(w in text for w in _REQUEST_WORDS)


def _silent_exit(stmt: ast.stmt) -> bool:
    if isinstance(stmt, (ast.Break, ast.Continue)):
        return True
    if not isinstance(stmt, ast.Return):
        return False
    v = stmt.value
    if v is None:
        return True
    if isinstance(v, ast.Constant):
        return v.value in (None, 0, False, "")
    if isinstance(v, (ast.List, ast.Tuple, ast.Set)):
        return not v.elts
    if isinstance(v, ast.Dict):
        return not v.keys
    return False


def _records(handler: ast.ExceptHandler) -> bool:
    for node in ast.walk(handler):
        if isinstance(node, ast.Raise):
            return True
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute):
                owner = ast.unparse(func.value)
                if owner in _LOGGERS:
                    continue
                name = f"{owner}.{func.attr}".lower()
            else:
                name = ast.unparse(func).lower()
            if any(w in name for w in _RECORDING_WORDS):
                return True
        if isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(w in ast.unparse(t).lower() for t in targets for w in _FLAG_WORDS):
                return True
    return False


def findings_in(source: str, label: str) -> Iterator[str]:
    """`label::function::exception::n` for each silent handler, n counting within the function."""
    tree = ast.parse(source)

    def visit(node: ast.AST, scope: str) -> Iterator[str]:
        seen: dict = {}
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                yield from visit(child, f"{scope}.{child.name}" if scope else child.name)
                continue
            for sub in _walk_same_scope(child):
                if isinstance(sub, ast.ExceptHandler) and _is_request_handler(sub) and sub.body \
                        and _silent_exit(sub.body[-1]) and not _records(sub):
                    kind = ast.unparse(sub.type) if sub.type else "bare"
                    seen[kind] = seen.get(kind, 0) + 1
                    yield f"{label}::{scope or '<module>'}::{kind}::{seen[kind]}"

    yield from visit(tree, "")


def _walk_same_scope(node: ast.AST) -> Iterator[ast.AST]:
    """ast.walk that stops at nested functions and classes (visit() handles those)."""
    yield node
    for child in ast.iter_child_nodes(node):
        if not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            yield from _walk_same_scope(child)


def all_findings(root: Optional[Path] = None) -> List[str]:
    root = root or FETCHERS
    out: List[str] = []
    for path in sorted(root.rglob("*.py")):
        rel = path.relative_to(root)
        if any(part.startswith("_template") or part == "__pycache__" for part in rel.parts):
            continue
        out.extend(findings_in(path.read_text(), str(rel)))
    return out


if __name__ == "__main__":
    found = all_findings()
    print("\n".join(found))
    print(f"{len(found)} handler(s)", file=sys.stderr)

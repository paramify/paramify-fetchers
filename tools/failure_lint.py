"""Find request-error handlers that end a fetch without recording a failure.

The defect it targets: an `except` around an API call whose body only logs and
then breaks, continues or returns nothing (`[]`, `{}`, `0`, `None`), so a
failed call reads as "done" or "empty". A handler is fine when it raises, or
records the failure first: a call whose name is for failing, recording or
reporting (`report_failure`, `self.record(...)`), a call that adds to a ledger
(`append`, `extend`, `add`, `update`, `setdefault` and the rest of `_ADDS`; a
read such as `get` or `copy` doesn't count), or an assignment to an attribute,
string key or ledger named for it (`records.error = e`,
`result["partial_failure"] = True`, `self.errors[url] = msg`). A ledger is a
chain of names, attributes, keys and method calls whose last part or string key
is named for failures or errors (`api_failures.append`,
`self.failures[url].append`, `metadata["api_failures"].append`,
`self.state().failures.append`), or a `setdefault` whose string key is
(`result.setdefault("errors", []).append`). Neither counts when it starts at
the handler's own exception (`error.response.json()` only reads it,
`error.setdefault(...)` writes to it) or at what a plain function returns
(`str(error).lower`), or when it goes through a method that returns a copy, a
default or a removed value (`copy`, `get`, `items`, `keys`, `values`, `pop`:
`result.get("meta", {}).setdefault("errors", [])` may write to a throwaway).
What a key reads never counts (`cache[str(error)] = None`). A plain local (`last_error = e`) is not recording
unless the function reads it again after the handler, as a retry loop does when
it raises with the last error once the attempts run out; a read that only logs
or prints it doesn't count.

Every function is checked, including one defined inside an `if`, `try` or `with`.

It reads syntax only, so it can't see:
- what another method returns: `self.snapshot().failures.append` counts as
  `self.state().failures.append` does;
- a status-code branch (`if r.status_code == 403: return []`);
- a handler that returns what it has so far (`return out`), which may be partial;
- a handler that logs and falls through to the code after the try.
Behaviour tests on a fake API catch those.

Usage: python tools/failure_lint.py   # prints every finding, sorted; the baseline is this output
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path
from typing import Iterator, List, Optional, Union

REPO = Path(__file__).resolve().parent.parent
FETCHERS = REPO / "fetchers"

# Exception names that mean "a request failed" (or catch everything).
_REQUEST_WORDS = ("Request", "HTTP", "Http", "Client", "Azure", "Connection", "Timeout", "Api", "API", "URLError",
                  "BotoCore", "Credentials", "CalledProcess", "SSL", "OSError", "IOError", "socket")
_CATCH_ALL = {"bare", "Exception", "BaseException"}
# A tuple with one of these is parsing a value, even when it also lists OSError
# (datetime.fromtimestamp raises it); only a request word that isn't OSError counts then.
_PARSE_ERRORS = {"ValueError", "OverflowError", "TypeError", "KeyError"}
_OS_WORDS = ("OSError", "IOError", "socket")
_RECORDING_WORDS = ("fail", "record", "report", "error_result")  # in the called name
_LEDGER_WORDS = ("fail", "error")  # in the last part of what it is called on: `records.extend(page)` is not a ledger
_ADDS = {"append", "extend", "insert", "add", "update", "setdefault", "appendleft", "extendleft", "put", "put_nowait"}
_FRESH = {"copy", "deepcopy", "__copy__", "get", "items", "keys", "values", "pop", "popitem"}  # no live ledger after these
_FLAG_WORDS = ("error", "fail", "partial")
_LOGGERS = {"log", "logger", "logging", "LOG", "LOGGER", "_LOGGER", "_log"}
_Scope = Union[ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef]


def _is_request_handler(handler: ast.ExceptHandler) -> bool:
    text = ast.unparse(handler.type) if handler.type else "bare"
    names = {n.strip() for n in text.strip("()").split(",")}
    if names & _CATCH_ALL:
        return True
    words = _REQUEST_WORDS if not names & _PARSE_ERRORS else tuple(w for w in _REQUEST_WORDS if w not in _OS_WORDS)
    return any(w in text for w in words)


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


def _root(node: ast.expr) -> Optional[str]:
    """The name a chain of attributes, keys and method calls starts at: `self.state().failures[url]` starts at
    "self". None for anything else, such as what a plain function returns (`str(error).lower`), or a chain
    through a copy or a default (`self.state.copy().failures`, `result.get("meta", {}).setdefault(...)`)."""
    while isinstance(node, (ast.Attribute, ast.Subscript, ast.Call)):
        if isinstance(node, ast.Call):
            if not isinstance(node.func, ast.Attribute) or node.func.attr in _FRESH:
                return None
            node = node.func
        node = node.value
    return node.id if isinstance(node, ast.Name) else None


def _string_key(node: Optional[ast.expr]) -> List[str]:
    return [node.value] if isinstance(node, ast.Constant) and isinstance(node.value, str) else []


def _named_parts(node: ast.expr, bound: Optional[str]) -> List[str]:
    """The parts of a chain that can name a ledger: its last part, its own string key (`metadata["api_failures"]`),
    or the string key of a `setdefault` it ends in. An empty list when it starts at the handler's own exception
    or at what a plain function returns."""
    root = _root(node)
    if root is None or root == bound:
        return []
    parts = _string_key(node.slice) if isinstance(node, ast.Subscript) else []
    while isinstance(node, ast.Subscript):
        node = node.value
    if isinstance(node, ast.Call):
        setdefault = isinstance(node.func, ast.Attribute) and node.func.attr == "setdefault" and node.args
        return parts + (_string_key(node.args[0]) if setdefault else [])
    return parts + [node.attr if isinstance(node, ast.Attribute) else root]


def _is_ledger(owner: ast.expr, bound: Optional[str]) -> bool:
    return any(w in part.lower() for part in _named_parts(owner, bound) for w in _LEDGER_WORDS)


def _names_a_failure(target: ast.expr, bound: Optional[str]) -> bool:
    return isinstance(target, (ast.Attribute, ast.Subscript)) \
        and any(w in part.lower() for part in _named_parts(target, bound) for w in _FLAG_WORDS)


def _records(handler: ast.ExceptHandler, scope: ast.AST) -> bool:
    for node in ast.walk(handler):
        if isinstance(node, ast.Raise):
            return True
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute):
                owner = ast.unparse(func.value)
                if owner in _LOGGERS:
                    continue
                if any(w in func.attr.lower() for w in _RECORDING_WORDS) \
                        or (func.attr in _ADDS and _is_ledger(func.value, handler.name)):
                    return True
            elif any(w in ast.unparse(func).lower() for w in _RECORDING_WORDS):
                return True
        if isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(_names_a_failure(t, handler.name) for t in targets):
                return True
    return _keeps_error_for_later(handler, scope)


def _is_log_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if isinstance(func, ast.Name):
        return func.id == "print"
    return isinstance(func, ast.Attribute) and ast.unparse(func.value) in _LOGGERS


def _keeps_error_for_later(handler: ast.ExceptHandler, scope: ast.AST) -> bool:
    """`last_error = e` in the handler, and the function reads `last_error` outside it,
    other than in a log or print call."""
    kept = {n.id for node in ast.walk(handler) if isinstance(node, ast.Assign)
            for t in node.targets for n in ast.walk(t)
            if isinstance(n, ast.Name) and any(w in n.id.lower() for w in _FLAG_WORDS)}
    if not kept:
        return False
    ignored = {id(n) for n in ast.walk(handler)}
    ignored |= {id(n) for call in ast.walk(scope) if _is_log_call(call) for n in ast.walk(call)}
    return any(isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and n.id in kept and id(n) not in ignored
               for n in ast.walk(scope))


def findings_in(source: str, label: str) -> Iterator[str]:
    """`label::function::exception::n` for each silent handler, n counting within the function."""
    tree = ast.parse(source)

    def visit(node: ast.AST, scope: str) -> Iterator[str]:
        seen: dict = {}
        nested: List[_Scope] = []
        for child in ast.iter_child_nodes(node):
            for sub in _walk_same_scope(child, nested):
                if isinstance(sub, ast.ExceptHandler) and _is_request_handler(sub) and sub.body \
                        and _silent_exit(sub.body[-1]) and not _records(sub, node):
                    kind = ast.unparse(sub.type) if sub.type else "bare"
                    seen[kind] = seen.get(kind, 0) + 1
                    yield f"{label}::{scope or '<module>'}::{kind}::{seen[kind]}"
        for child in nested:
            yield from visit(child, f"{scope}.{child.name}" if scope else child.name)

    yield from visit(tree, "")


def _walk_same_scope(node: ast.AST, nested: List[_Scope]) -> Iterator[ast.AST]:
    """ast.walk that stops at functions and classes, and collects them in `nested`
    (at any depth: a def inside an `if` or `try` is collected too) for visit()."""
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        nested.append(node)
        return
    if isinstance(node, ast.Lambda):
        return
    yield node
    for child in ast.iter_child_nodes(node):
        yield from _walk_same_scope(child, nested)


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
    found = sorted(all_findings())
    print("\n".join(found))
    print(f"{len(found)} handler(s)", file=sys.stderr)

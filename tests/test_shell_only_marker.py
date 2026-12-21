"""The shell_only marker is true of every module that carries it.

CI runs a shell_only module on the deployed Python only: the other Python rows
pass -m "not shell_only". That is safe only while the module runs no product
Python, since then its result cannot depend on the Python version. These tests
check that claim by reading each marked module, and every tests/ helper it
imports, without running it.

A module that fails here either imports or runs framework, fetcher or tool
code: take the marker off, and it runs on every Python again.
"""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
TESTS = REPO_ROOT / "tests"

# Top-level packages and trees of product Python. A marked module imports none.
PRODUCT = {"framework", "fetchers", "comparators", "validators", "tools"}
# Ways to load or run Python other than an import statement.
LOADERS = {"spec_from_file_location", "import_module", "run_path", "run_module", "__import__"}
# Text that starts product Python in a subprocess: a Python fetcher, the CLI, the
# framework as a module, or the interpreter that runs this suite.
RUNS_PYTHON = ("fetcher.py", '"paramify"', "'paramify'", "-m framework", '"-m", "framework')


def is_marked(path: Path) -> bool:
    """True if the module's own `pytestmark` carries shell_only."""
    source = path.read_text(encoding="utf-8")
    if "shell_only" not in source:  # most modules; parsing all of them took 2s
        return False
    for node in ast.parse(source).body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "pytestmark" for t in node.targets):
            return any(isinstance(n, ast.Attribute) and n.attr == "shell_only" for n in ast.walk(node.value))
    return False


def marked_modules() -> list[Path]:
    return sorted(p for p in TESTS.glob("test_*.py") if is_marked(p))


def problems(path: Path, seen: set | None = None) -> list[str]:
    """What in `path`, or in a tests/ helper it imports, runs product Python."""
    seen = set() if seen is None else seen
    if path in seen:
        return []
    seen.add(path)
    source = path.read_text(encoding="utf-8")
    found = []
    for node in ast.walk(ast.parse(source)):
        names = []
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names = [node.module]
        for name in names:
            top = name.split(".")[0]
            if top in PRODUCT:
                found.append(f"{path.name} imports {name}")
            elif top == "tests" and "." in name:
                helper = REPO_ROOT.joinpath(*name.split(".")).with_suffix(".py")
                found += problems(helper, seen) if helper.exists() else [f"{path.name}: cannot find {name}"]
        if isinstance(node, ast.Attribute) and node.attr in LOADERS:
            found.append(f"{path.name} uses {node.attr}")
        if isinstance(node, ast.Name) and node.id in LOADERS:
            found.append(f"{path.name} uses {node.id}")
    # A fake CLI written with sys.executable as its shebang is test scaffolding, so
    # sys.executable alone is allowed; running a fetcher.py or `paramify` is not.
    found += [f"{path.name} mentions {text}" for text in RUNS_PYTHON if text in source]
    return found


def test_some_modules_are_marked():
    """The CI rows that skip the marker would otherwise skip nothing, and the checks below nothing."""
    assert len(marked_modules()) >= 10


@pytest.mark.parametrize("path", marked_modules(), ids=lambda p: p.name)
def test_a_marked_module_runs_no_product_python(path):
    assert problems(path) == []


def test_the_check_finds_an_import_of_product_code(tmp_path):
    module = tmp_path / "test_x.py"
    module.write_text("import pytest\nfrom framework.contract import Fetcher\npytestmark = pytest.mark.shell_only\n")
    assert problems(module) == ["test_x.py imports framework.contract"]


def test_the_check_finds_a_loaded_fetcher_and_a_python_fetcher_run(tmp_path):
    module = tmp_path / "test_x.py"
    module.write_text(
        "import importlib.util, subprocess\n"
        "spec = importlib.util.spec_from_file_location('f', 'fetchers/x/y/fetcher.py')\n"
        "subprocess.run(['paramify', 'run'])\n"
    )
    assert problems(module) == [
        "test_x.py uses spec_from_file_location",
        "test_x.py mentions fetcher.py",
        "test_x.py mentions 'paramify'",
    ]


def test_the_check_follows_a_tests_helper():
    """tests/aws_cli_fake.py is stdlib only, so a module that uses it stays clean."""
    assert problems(TESTS / "aws_cli_fake.py") == []

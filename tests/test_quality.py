"""tools/quality.py: new code stays inside the limits, old code can't get worse."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("quality", REPO / "tools" / "quality.py")
assert spec and spec.loader
quality = importlib.util.module_from_spec(spec)
spec.loader.exec_module(quality)

BRANCHY = "def f(x):\n" + "".join(f"    if x == {i}:\n        return {i}\n" for i in range(12))


def measured(tmp_path: Path, source: str) -> dict:
    (tmp_path / "framework").mkdir(exist_ok=True)
    (tmp_path / "framework" / "a.py").write_text(source)
    return quality.measure(tmp_path)


@pytest.mark.parametrize(
    ("source", "kind", "key"),
    [
        (BRANCHY, "complexity", "framework/a.py::f"),
        ("class C:\n" + "    x = 1\n" * 400, "class", "framework/a.py::C"),
        ("x = 1\n" * 601, "file", "framework/a.py"),
        # `noqa` hides a handler from ruff, not from this count.
        ("try:\n    pass\nexcept Exception:  # noqa: BLE001\n    pass\n", "broad", "framework/a.py"),
    ],
)
def test_new_code_over_a_limit_fails(tmp_path, source, kind, key):
    found = quality.problems(measured(tmp_path, source), {})
    assert len(found) == 1 and found[0].startswith(f"{key}: ") and quality.WHAT[kind] in found[0]


def test_code_inside_the_limits_passes(tmp_path):
    assert quality.problems(measured(tmp_path, "def f():\n    return 1\n"), {}) == []


def test_recorded_code_may_stay_but_not_get_worse(tmp_path):
    baseline = quality.recorded(measured(tmp_path, BRANCHY))
    assert quality.problems(measured(tmp_path, BRANCHY), baseline) == []
    worse = BRANCHY + "    if x:\n        return 0\n"
    assert "at most 13" in quality.problems(measured(tmp_path, worse), baseline)[0]


def test_a_small_fix_in_a_large_file_passes(tmp_path):
    baseline = quality.recorded(measured(tmp_path, "x = 1\n" * 610))
    assert baseline["file"] == {"framework/a.py": 650}
    assert quality.problems(measured(tmp_path, "x = 1\n" * 650), baseline) == []
    assert quality.problems(measured(tmp_path, "x = 1\n" * 651), baseline)


def test_update_records_better_numbers_and_never_worse_ones(tmp_path):
    metrics = measured(tmp_path, BRANCHY)  # complexity 13
    key = "framework/a.py::f"
    assert quality.tightened(metrics, {"complexity": {key: 20}})["complexity"] == {key: 13}
    assert quality.tightened(metrics, {"complexity": {key: 12}})["complexity"] == {key: 12}
    assert quality.tightened(metrics, {"complexity": {"framework/gone.py::g": 20}})["complexity"] == {}


def test_the_committed_baseline_covers_the_framework():
    assert quality.problems(quality.measure(REPO), json.loads(quality.BASELINE.read_text())) == []


def test_the_next_file_to_audit_is_unread_then_oldest_then_largest():
    files = {f"framework/tui/{n}.py": size for n, size in [("a", 200), ("b", 300), ("c", 900), ("d", 400), ("e", 50)]}
    log = "| 2026-12-28 | `framework/tui/c.py` | x | y |\n| 2026-12-01 | `framework/tui/d.py` | x | y |\n"
    order = quality.audit_order({**files, "framework/api.py": 4000}, log)
    assert [Path(p).stem for p in order] == ["b", "a", "d", "c"]


def test_review_counts_framework_python_and_names_the_risky_files():
    small = quality.review_advice("5\t2\tframework/tui/render.py\n900\t0\ttests/test_x.py\n-\t-\ta.png")
    assert small.startswith("7 changed lines") and "No risky files" in small
    big = quality.review_advice("390\t20\tframework/sync/upload.py\n1\t0\tframework/tui/palette.py")
    assert "Over 400" in big and "framework/sync/upload.py (410)" in big and "palette" not in big

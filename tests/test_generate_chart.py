"""tools/generate_chart.py: which paths count, and stable output."""

from __future__ import annotations

import datetime
import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def gc():
    spec = importlib.util.spec_from_file_location("generate_chart", ROOT / "tools" / "generate_chart.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look their module up here
    try:
        spec.loader.exec_module(module)
        yield module
    finally:
        sys.modules.pop(spec.name, None)


def test_validator_category_counts_service_yaml(gc):
    assert gc.validator_category("validators/aws/alb_encryption_in_transit.yaml") == "aws"


@pytest.mark.parametrize(
    "path",
    [
        "validators/_cases/aws_x.yaml",
        "validators/_template/x.yaml",
        "validators/common/collection_succeeded.yaml",
        "validators/aws/sub/x.yaml",
        "validators/aws/x.yml",
        "validators/aws/README.md",
        "validators/x.yaml",
        "fetchers/aws/iam_roles/fetcher.yaml",
    ],
)
def test_validator_category_skips(gc, path):
    assert gc.validator_category(path) is None


def test_fetcher_category_unchanged(gc):
    assert gc.fetcher_category("fetchers/aws/iam_roles/fetcher.yaml") == "aws"
    assert gc.fetcher_category("fetchers/_lib/x/fetcher.yaml") is None
    assert gc.fetcher_category("validators/aws/x.yaml") is None


def test_trim_leading_zeros(gc):
    d = datetime.date
    points = [(d(2026, 6, 1), 0), (d(2026, 9, 3), 2), (d(2026, 9, 4), 12)]
    assert gc.trim_leading_zeros(points) == points[1:]


def test_trim_leading_zeros_keeps_a_later_zero(gc):
    d = datetime.date
    points = [(d(2026, 9, 3), 2), (d(2026, 9, 4), 0)]
    assert gc.trim_leading_zeros(points) == points


def test_validator_chart_render_is_stable_and_labelled(gc):
    d = datetime.date
    validators = [(d(2026, 9, 3), 2), (d(2026, 11, 23), 400), (d(2026, 12, 18), 526)]
    services = [(d(2026, 9, 3), 1), (d(2026, 12, 18), 14)]
    first = gc.render(gc.LIGHT, validators, services, d(2026, 12, 18), gc.VALIDATOR_LABELS)
    second = gc.render(gc.LIGHT, validators, services, d(2026, 12, 18), gc.VALIDATOR_LABELS)
    assert first == second
    assert "VALIDATOR COVERAGE OVER TIME" in first
    assert ">526</tspan>" in first and "validators" in first
    assert "Validators rise from 2 to 526" in first


def test_chart_workflow_publishes_only_from_main():
    # A manual run from another branch would walk that branch's history and
    # replace the README's charts with unmerged numbers.
    yaml = pytest.importorskip("yaml")
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "coverage-chart.yml").read_text())
    job = workflow["jobs"]["chart"]
    assert job.get("if") == "github.ref == 'refs/heads/main'"
    assert workflow["concurrency"]["group"] == "coverage-chart"

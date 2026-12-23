"""The temporary workspace of a practice run: the real catalog with a stub for every fetcher's script."""

from __future__ import annotations

import shutil
import sys
from pathlib import Path
from typing import List

import yaml

from framework import api
from framework.paramify_auth import BASE_URL_ENV, UPLOAD_TOKEN_ENV

STUB = Path(__file__).with_name("stub.py")
ADDRESS = "https://practice.paramify.invalid/api/v0"  # .invalid never resolves
# Filled in already, so that the practice asks for one credential.
_ENV = f"""\
# Made up for the practice run.
{UPLOAD_TOKEN_ENV}=practice
{BASE_URL_ENV}={ADDRESS}
OKTA_ORG_URL=https://northwind.okta.invalid
"""
# Two made-up checks on every Okta evidence set: one passes, and one finds the account without MFA.
_CHECKS = {
    "practice_okta_collected": ("Okta Accounts Were Read", "completeness", "The fetcher read at least one account.",
                                r'"user":', "NOT_EQUALS"),
    "practice_okta_mfa": ("Every Okta Account Has MFA", "configuration", "No account is without MFA.",
                          r'"mfa":\s*false', "EQUALS"),
}


def _add_checks(root: Path, sets: List[str]) -> None:
    (root / "validators" / "okta").mkdir()
    for key, (name, role, statement, regex, criteria) in _CHECKS.items():
        (root / "validators" / "okta" / f"{key}.yaml").write_text(yaml.safe_dump({
            "key": key, "name": name, "type": "AUTOMATED", "role": role, "statement": statement, "regex": regex,
            "rules_summary": f"MATCH_COUNT {criteria} 0", "evidence_sets": sets,
            "validation_rules": [{"regexOperation": {"type": "MATCH_COUNT"}, "criteria": criteria,
                                  "value": {"type": "CUSTOM_TEXT", "customText": "0"}}]}, sort_keys=False))


def build(root: Path, source: Path, pace: float = 0.8) -> Path:
    """Lay the workspace out in the empty directory `root`, from the checkout at `source`. Returns its manifest.

    `pace` is how many seconds each stub takes."""
    for tree in ("fetchers", "comparators"):
        if (source / tree / "_categories").is_dir():
            shutil.copytree(source / tree / "_categories", root / tree / "_categories")
    for part in ("schemas", "reference"):
        shutil.copytree(source / "framework" / part, root / "framework" / part)
    shutil.copytree(source / "validators", root / "validators",
                    ignore=shutil.ignore_patterns("_cases", "__pycache__", "*.py"))
    (root / "fetchers" / "_practice").mkdir()
    stub = shutil.copy(STUB, root / "fetchers" / "_practice" / "stub.py")
    fetchers = api.discover(source)["fetchers"].values()
    _add_checks(root, sorted(f.evidence_set.reference_id for f in fetchers if f.category == "okta" and f.evidence_set))
    for f in fetchers:
        here = root / f.path.resolve().relative_to(source.resolve())
        here.mkdir(parents=True)
        shutil.copy(f.path / "fetcher.yaml", here)
        about = {"CATEGORY": f.category, "OUTPUT": f.output_path, "PACE": pace,
                 "ABOUT": f.evidence_set.name if f.evidence_set else f.name}
        script = here / "practice.py"
        script.write_text(f"import runpy\nrunpy.run_path({str(stub)!r}, {about!r}, '__main__')\n")
        (here / f.runtime_entry).write_text(
            script.read_text() if f.runtime_type == "python" else f"exec '{sys.executable}' '{script}'\n")
    (root / ".env").write_text(_ENV)
    manifest = root / "manifests" / "practice.yaml"
    api.dump_manifest(api.init_manifest(), manifest, root)
    return manifest

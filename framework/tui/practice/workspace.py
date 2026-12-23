"""The temporary workspace of a practice run: the real catalog with a stub for every fetcher's script."""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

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
    for f in api.discover(source)["fetchers"].values():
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

"""The workflow that publishes the container image (.github/workflows/release-image.yml).

The plan step runs here against a fake `gh`. The build and the push need Docker
and a registry: image-check.yml builds the image and runs tools/image_smoke.sh.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import tomllib
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
RELEASE_IMAGE = yaml.safe_load((WORKFLOWS / "release-image.yml").read_text())
JOBS = RELEASE_IMAGE["jobs"]

# `gh api` for the three calls the plan step makes. `--jq` is applied here by hand.
FAKE_GH = """#!/bin/sh
case "$*" in
  *releases/tags/*) printf '%s' "$RELEASE" ;;
  *releases/latest*) printf '%s\\n' "$LATEST_TAG" ;;
  *packages/container/*)
    if [ -n "$PACKAGE_ERROR" ]; then echo "gh: $PACKAGE_ERROR" >&2; exit 1; fi
    printf '%s\\n' $IMAGE_TAGS ;;
esac
"""


def plan(tmp_path, tag, **env):
    gh = tmp_path / "gh"
    gh.write_text(FAKE_GH)
    gh.chmod(0o755)
    output = tmp_path / "output"
    [step] = JOBS["plan"]["steps"]
    env = {"RELEASE": json.dumps({"prerelease": "-" in tag}), "LATEST_TAG": "", "IMAGE_TAGS": "", "PACKAGE_ERROR": "",
           "TAG": tag, "IMAGE": "ghcr.io/paramify/paramify-fetchers", "GITHUB_OUTPUT": str(output),
           "GITHUB_REPOSITORY": "paramify/paramify-fetchers", "PATH": f"{tmp_path}:{os.environ['PATH']}", **env}
    proc = subprocess.run(["bash", "-c", step["run"]], cwd=tmp_path, env=env, capture_output=True, text=True)
    values = dict(line.split("=", 1) for line in output.read_text().splitlines()) if output.exists() else {}
    return proc, values


def test_a_prerelease_gets_its_version_and_not_latest(tmp_path):
    proc, values = plan(tmp_path, "v0.13.0-beta", IMAGE_TAGS="0.12.0-beta")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert values == {"version": "0.13.0-beta", "latest": "false"}


@pytest.mark.parametrize("newest, latest", [("v1.0.0", "true"), ("v1.1.0", "false")])
def test_latest_is_only_for_the_newest_full_release(tmp_path, newest, latest):
    _, values = plan(tmp_path, "v1.0.0", LATEST_TAG=newest)
    assert values == {"version": "1.0.0", "latest": latest}


def test_the_first_image_has_no_package_to_look_at(tmp_path):
    proc, values = plan(tmp_path, "v0.13.0-beta", PACKAGE_ERROR="Package not found. (HTTP 404)")
    assert proc.returncode == 0 and values["version"] == "0.13.0-beta"


@pytest.mark.parametrize("tag, env", [
    ("v0.13.0-beta", {"IMAGE_TAGS": "0.12.0-beta 0.13.0-beta"}),  # its image is out
    ("v0.13.0-beta", {"PACKAGE_ERROR": "Server Error (HTTP 502)"}),  # can't tell if it is
    ("main", {}),
    ("v1.0.0-ourbuild", {}),
])
def test_the_plan_stops_before_a_build(tmp_path, tag, env):
    proc, values = plan(tmp_path, tag, **env)
    assert proc.returncode != 0 and values == {}


def test_only_publish_can_write_and_it_runs_no_repository_code():
    assert RELEASE_IMAGE["permissions"] == {}
    writers = {name for name, job in JOBS.items() if "write" in (job.get("permissions") or {}).values()}
    assert writers == {"publish"}
    assert not any("actions/checkout" in step.get("uses", "") for step in JOBS["publish"]["steps"])


def test_the_sbom_action_does_not_add_a_file_to_the_release():
    [sbom] = [s for s in JOBS["build"]["steps"] if "anchore/sbom-action" in s.get("uses", "")]
    assert sbom["with"]["upload-release-assets"] is False  # the action's default is true


@pytest.mark.parametrize("name", ["release-image", "image-check"])
def test_the_image_has_every_extra_a_fetcher_can_need(name):
    extras = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text())["project"]["optional-dependencies"]
    [built] = re.findall(r"INSTALL_EXTRAS=(\S+)", (WORKFLOWS / f"{name}.yml").read_text())
    assert set(built.split(",")) == set(extras) - {"dev", "snapshots", "all"}


def test_the_wolfi_build_unpins_the_base_packages_before_it_upgrades_them():
    dockerfile = (REPO_ROOT / "deploy" / "Dockerfile.wolfi").read_text()
    # With the pins in /etc/apk/world, `apk upgrade` does nothing and exits 0.
    assert re.search(r"RUN sed -i 's/=\.\*//' /etc/apk/world \\\n    && apk upgrade", dockerfile)

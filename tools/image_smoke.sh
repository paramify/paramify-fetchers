#!/usr/bin/env bash
#
# Check that a built container image works, before anyone publishes or merges it.
#
#   tools/image_smoke.sh IMAGE               any image built from deploy/
#   tools/image_smoke.sh IMAGE --published   also what the image on GHCR promises:
#                                            not root, all fetchers' tools and packages,
#                                            a known code stamp
#
# No container here gets a network or a secret. Used by
# .github/workflows/release-image.yml and image-check.yml.
set -euo pipefail

image="${1:?usage: tools/image_smoke.sh IMAGE [--published]}"
published="${2:-}"
if [ -n "$published" ] && [ "$published" != "--published" ]; then
  echo "usage: tools/image_smoke.sh IMAGE [--published]" >&2
  exit 2
fi

step() { echo "==> $*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
in_image() { docker run --rm --network none "$image" "$@"; }

step "paramify --help and paramify list"
in_image paramify --help > /dev/null
in_image paramify list > /dev/null

step "the demo manifest writes an evidence file"
in_image bash -c 'paramify run examples/demo.yaml && jq -e .metadata evidence/run-*/demo_hello.json > /dev/null'

step "no local state in the image"
# .dockerignore keeps these out. manifests/ is not in it: a client's own image
# holds the client's manifests, but a published image must hold none.
found="$(in_image bash -c '
  find /app \( -name ".env*" -o -name secrets.json -o -name .git \) -print
  find /app/evidence -mindepth 1 -print
  ls -d /app/manifest.yaml 2>/dev/null || true
')"
[ -z "$found" ] || fail "files that must not be in an image: $found"

[ "$published" = "--published" ] || { echo "ok: $image"; exit 0; }

step "runs as a user that is not root"
uid="$(in_image id -u)"
[ "$uid" != 0 ] || fail "the image runs as root"

step "no manifests in the image"
found="$(in_image bash -c 'find /app/manifests -mindepth 1 -print 2>/dev/null || true')"
[ -z "$found" ] || fail "manifests in the image: $found"

step "each tool and Python package that a fetcher declares is installed"
docker run --rm -i --network none "$image" python - <<'PY' || fail "a fetcher cannot run in this image"
import shutil
import sys
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

import yaml

missing = set()
files = [*Path("fetchers").rglob("fetcher.yaml"), *Path("fetchers/_categories").glob("*.yaml")]
for path in files:
    requires = (yaml.safe_load(path.read_text(encoding="utf-8")) or {}).get("requires") or {}
    missing |= {f"tool {t} ({path})" for t in requires.get("tools") or [] if not shutil.which(t)}
    for name in requires.get("python_packages") or []:
        try:
            version(name)
        except PackageNotFoundError:
            missing.add(f"package {name} ({path})")
print("\n".join(sorted(missing)) or f"checked {len(files)} files")
sys.exit(bool(missing))
PY

step "evidence names the commit it came from"
in_image python -I -c '
import sys
sys.path.insert(0, "/app")
from pathlib import Path
from framework.code_stamp import stamp
code = stamp(Path("/app"))
print(code.fields())
sys.exit(not code.known or bool(code.dirty) or code.note or 0)'

echo "ok: $image"

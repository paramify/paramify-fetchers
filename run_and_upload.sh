#!/usr/bin/env bash
#
# Customer orchestration glue: collect evidence (runner) then upload that run.
# The framework keeps these as SEPARATE stages on purpose; this script just chains
# them — the kind of thing that lives in your CI job / cron, not in the framework.
#
# In a container, use deploy/run-and-upload.sh instead (see deploy/README.md). Use
# it for scan reports too: its --with-issues sends them, and this script does not.
#
# Secrets must already be in the environment before running (never put values here):
#   the variables your manifest reads  — for collection (`paramify env -m <manifest>` lists them)
#   PARAMIFY_UPLOAD_API_TOKEN          — for upload
#
# Config (non-secret) is set here / overridable via env:
#   MANIFEST                 (default: manifest.yaml)
#   PARAMIFY_API_BASE_URL    (default: production; export to override — e.g. a stage URL)

set -uo pipefail
cd "$(dirname "$0")"   # repo root

MANIFEST="${MANIFEST:-manifest.yaml}"
# Upload target is the uploader's own default (production: app.paramify.com).
# Export PARAMIFY_API_BASE_URL before running to point elsewhere (e.g. stage);
# the uploader subprocess inherits it. We deliberately do NOT default it to
# stage here — customers copy this script, and a silent stage default would
# route real evidence to staging.

echo "==> collect: $MANIFEST"
# Requires the package installed in the venv: pip install -e .
# --print-run-dir: the run directory on stdout; the progress log (each result,
# failure reason, skipped entry, setup error and note) on stderr.
run_dir=$(.venv/bin/paramify run "$MANIFEST" --print-run-dir)
collect_rc=$?
if [ $collect_rc -ne 0 ]; then
    echo "WARN: collect exited $collect_rc (a fetcher reported failures); uploading whatever was produced" >&2
fi
if [ -z "$run_dir" ]; then
    echo "collect produced no run directory; nothing to upload" >&2
    if [ $collect_rc -ne 0 ]; then exit $collect_rc; fi
    exit 1
fi

echo "==> upload $run_dir -> ${PARAMIFY_API_BASE_URL:-<production default>}"
.venv/bin/paramify upload "$run_dir"
upload_rc=$?

# Surface the worst non-zero so cron/monitoring can alert.
if [ $collect_rc -ne 0 ]; then exit $collect_rc; fi
exit $upload_rc

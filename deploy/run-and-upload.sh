#!/usr/bin/env bash
#
# Collect a manifest, then upload the resulting run to Paramify.
# These are two SEPARATE framework stages; this script just chains them — the
# kind of glue that lives in your cron/CI, not in the framework itself.
#
#   ./deploy/run-and-upload.sh [--with-issues] <manifest> [stack]    # e.g. manifests/minimal.yaml
#
# --with-issues also sends the run's scan reports, with `paramify issues upload`,
# after the evidence and inventory. That can close the assessment's cycle, so it is
# off unless you ask (deploy/README.md, "Send scan reports too").
#
# [stack] is optional: a stack name or id, passed to `paramify upload --stack`
# (it overrides the manifest's run.paramify.stack for this upload). Scan reports
# have no stack: they go to the assessment the manifest names.
#
# <manifest> is a path (relative to the repo root, or absolute) — the same value
# you'd pass to `paramify run`. There is one source of manifests (./manifests/,
# what the TUI builds); name them however makes sense for your schedule.
#
# The upload step sends the run the collect step just made, not whichever run is
# newest on disk: `paramify run --print-run-dir` prints its directory to stdout.
# It prints the rest of its output (each fetcher's result, why one failed, every
# skipped entry, setup error and note) to stderr, so all of it reaches the log.
#
# Secrets must already be in the environment (the manifest references them as
# ${env:VAR}); PARAMIFY_UPLOAD_API_TOKEN is required for the upload steps.
set -uo pipefail
cd "$(dirname "$0")/.."   # repo root (/app in the image)

usage() {
    echo "usage: ./deploy/run-and-upload.sh [--with-issues] <manifest> [stack]   (e.g. manifests/minimal.yaml)" >&2
    exit 2
}

with_issues=""
manifest=""
stack=""
for arg in "$@"; do
    case "$arg" in
        --with-issues) with_issues=1 ;;
        -*) echo "unknown option: '$arg'" >&2; usage ;;
        *)
            if [ -z "$manifest" ]; then manifest="$arg"
            elif [ -z "$stack" ]; then stack="$arg"
            else echo "unexpected argument: '$arg'" >&2; usage; fi ;;
    esac
done
if [ -z "$manifest" ]; then usage; fi
if [ ! -f "$manifest" ]; then
    echo "no such manifest: '$manifest' (run from the repo root; see ./manifests/)" >&2
    exit 2
fi

echo "==> collect: $manifest"
run_dir=$(paramify run "$manifest" --print-run-dir)
collect_rc=$?
if [ "$collect_rc" -ne 0 ]; then
    echo "WARN: collect exited $collect_rc (a fetcher reported failures); uploading whatever was produced" >&2
fi
if [ -z "$run_dir" ]; then
    echo "collect produced no run directory; nothing to upload" >&2
    exit "$([ "$collect_rc" -ne 0 ] && echo "$collect_rc" || echo 1)"
fi

# Each upload command fails when the run has nothing for it, so look first.
has_issues=""
if [ -d "$run_dir/issue-reports" ]; then has_issues=1; fi

# The same files `paramify upload` sends (is_evidence_file in framework/run_files.py).
has_evidence() {
    local f
    for f in "$run_dir"/*.json; do
        case "${f##*/}" in
            _*|upload_log.json|"*.json") ;;
            *) return 0 ;;
        esac
    done
    return 1
}

upload_rc=0
if [ -n "$with_issues" ] && [ -n "$has_issues" ] && ! has_evidence; then
    echo "==> no evidence in this run; sending its scan reports only"
else
    echo "==> upload $run_dir -> ${PARAMIFY_API_BASE_URL:-<default>}"
    upload_args=("$run_dir")
    if [ -n "$stack" ]; then upload_args+=(--stack "$stack"); fi
    paramify upload "${upload_args[@]}"
    upload_rc=$?
fi

# After the inventory: a finding links only to an asset Paramify already has.
issues_rc=0
if [ -n "$with_issues" ] && [ -n "$has_issues" ]; then
    echo "==> issues upload $run_dir -> ${PARAMIFY_API_BASE_URL:-<default>}"
    paramify issues upload "$run_dir"
    issues_rc=$?
elif [ -n "$with_issues" ]; then
    echo "==> no scan reports in this run"
elif [ -n "$has_issues" ]; then
    echo "WARN: this run's scan reports were not sent; add --with-issues to send them" >&2
fi

# Surface a non-zero from any step so cron/monitoring can alert.
if [ "$collect_rc" -ne 0 ]; then exit "$collect_rc"; fi
if [ "$upload_rc" -ne 0 ]; then exit "$upload_rc"; fi
exit "$issues_rc"

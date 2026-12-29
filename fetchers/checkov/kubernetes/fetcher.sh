#!/bin/bash
#
# Checkov — Kubernetes IaC security scan
#
# Clones a git repo (generic — any host) and runs the local `checkov` CLI over its
# Kubernetes manifests (.yaml/.yml), emitting structured JSON evidence. One repo
# per invocation; the runner fans out across repos (supports_targets: true).
#
# Output: $EVIDENCE_DIR/checkov_kubernetes_<repo>.json
# Target env (per repo): CHECKOV_REPO_URL (required), CHECKOV_CLONE_BRANCH
# Secret (per repo):     GIT_CLONE_TOKEN (omit for public repos)
# Config env:            CHECKOV_SOFT_FAIL, CHECKOV_COMPACT, CHECKOV_SKIP_CHECKS,
#                        CHECKOV_USE_DEFAULT_SKIP_CHECKS, CHECKOV_SKIP_PATHS,
#                        CHECKOV_K8S_CHECKS, CHECKOV_EXTERNAL_CHECKS_DIR,
#                        CHECKOV_REPO_ID, CHECKOV_GIT_USERNAME
# Required tools:        git, checkov, jq
#
# Exit codes: 0 = scan completed (findings present or not — findings are evidence);
#             1 = could not acquire source / checkov failed to run / missing input.
#
set -o pipefail

COMPONENT="checkov_kubernetes"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# Interim v0.x: load .env for the dev loop if present. The runner injects env directly.
[ -f .env ] && { set -a; . .env; set +a; }
# The category lets an Entra identity through for checkov_bicep's TFVC sign-in; this fetcher never uses it.
unset AZURE_TENANT_ID AZURE_CLIENT_ID AZURE_CLIENT_SECRET AZURE_FEDERATED_TOKEN_FILE AZURE_AUTHORITY_HOST \
      MSI_ENDPOINT IDENTITY_ENDPOINT IDENTITY_HEADER

. "$SCRIPT_DIR/../_shared/clone.sh"
# The one place a fetcher reports WHY it failed (docs/fetcher_contract_guide.md, step 6).
source "$(dirname "$0")/../../_lib/status.sh"
FETCHER="$COMPONENT"   # attributes report_failure's log line to this fetcher

OUTPUT_DIR="${EVIDENCE_DIR:-./evidence}"
mkdir -p "$OUTPUT_DIR"

log_info()  { printf '%s INFO %s %s\n'  "$(date -u +'%Y-%m-%d %H:%M:%S')" "$COMPONENT" "$*" >&2; }
log_error() { printf '%s ERROR %s %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$COMPONENT" "$*" >&2; }

TIMESTAMP="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

CLONE_DIR=""; RAW=""; ERR=""; NORM=""
cleanup() {
    [ -n "$CLONE_DIR" ] && rm -rf "$CLONE_DIR"
    for f in "$RAW" "$ERR" "$NORM"; do [ -n "$f" ] && rm -f "$f"; done
}
trap cleanup EXIT

# --- inputs ---
REPO_URL="${CHECKOV_REPO_URL:-}"
BRANCH="${CHECKOV_CLONE_BRANCH:-main}"
TOKEN="${GIT_CLONE_TOKEN:-}"
GIT_USER="${CHECKOV_GIT_USERNAME:-oauth2}"
REPO_ID="${CHECKOV_REPO_ID:-evidence-fetchers-kubernetes}"

if [ -z "$REPO_URL" ]; then
    report_failure "CHECKOV_REPO_URL is not set" bad_config
    exit 1
fi
# checkov_require_tools names the missing tool(s) on stderr; report_failure gets
# the reason into $FETCHER_STATUS_FILE too.
checkov_require_tools "$COMPONENT" || {
    report_failure "required tool missing from PATH (this fetcher needs git, checkov and jq)" internal_error
    exit 1
}

_TARGET_ID="$(printf '%s' "$REPO_URL" | sed -e 's#^https\{0,1\}://##' -e 's#\.git$##' | tr -c 'A-Za-z0-9._-' '_')"
OUTPUT_JSON="$OUTPUT_DIR/${COMPONENT}_${_TARGET_ID}.json"

# --- skip-checks: the shipped defaults file (unless use_default_skip_checks is
# false) + CHECKOV_SKIP_CHECKS (k8s-prefixed only), minus any explicitly-requested
# checks. A check passed to --skip-check is absent from checkov's output (not
# even under skipped_checks), so the effective list is recorded in metadata.
SKIP_CHECKS_LIST=""
checkov_split_words "${CHECKOV_K8S_CHECKS:-}"
REQUESTED_CHECKS="$(IFS=,; printf '%s' "${_WORDS[*]}")"
add_skip() {
    local c="$1"; [ -z "$c" ] && return
    case ",$REQUESTED_CHECKS," in *",$c,"*) return ;; esac
    case ",$SKIP_CHECKS_LIST," in *",$c,"*) return ;; esac
    SKIP_CHECKS_LIST="${SKIP_CHECKS_LIST:+$SKIP_CHECKS_LIST,}$c"
}
DEFAULT_SKIPS_APPLIED=true
[ "${CHECKOV_USE_DEFAULT_SKIP_CHECKS:-true}" = "false" ] && DEFAULT_SKIPS_APPLIED=false
DEFAULT_SKIP_CHECKS_FILE="$SCRIPT_DIR/../_shared/skip-checks-k8s.default.txt"
if [ "$DEFAULT_SKIPS_APPLIED" = "true" ] && [ -f "$DEFAULT_SKIP_CHECKS_FILE" ]; then
    while IFS= read -r c || [ -n "$c" ]; do
        c="$(printf '%s' "$c" | xargs)"; [ -z "$c" ] && continue
        case "$c" in \#*) continue ;; esac
        add_skip "$c"
    done < "$DEFAULT_SKIP_CHECKS_FILE"
fi
if [ -n "${CHECKOV_SKIP_CHECKS:-}" ]; then
    IFS=$', \t' read -ra _U <<< "$CHECKOV_SKIP_CHECKS"
    for c in "${_U[@]}"; do
        c="$(printf '%s' "$c" | xargs)"
        case "$c" in CKV_K8S_*|CKV2_K8S_*) add_skip "$c" ;; esac
    done
fi

# What was actually checked out; checkov_clone_repo overwrites these.
SCANNED_BRANCH="$BRANCH"; BRANCH_FALLBACK=false

# Provenance + scan configuration, shared by every result this fetcher writes.
metadata_json() {
    jq -n --arg repo "$REPO_URL" --arg branch "$SCANNED_BRANCH" --arg requested "$BRANCH" \
          --argjson fallback "$BRANCH_FALLBACK" --arg sha "${1:-unknown}" --arg ts "$TIMESTAMP" \
          --arg skips "$SKIP_CHECKS_LIST" --argjson defaults "$DEFAULT_SKIPS_APPLIED" \
       '{repo_url: $repo, branch: $branch, requested_branch: $requested, branch_fallback: $fallback,
         commit_sha: $sha, scan_timestamp: $ts,
         skip_checks: ($skips | split(",") | map(select(. != ""))),
         default_skip_checks_applied: $defaults}'
}

write_status_json() {
    local status="$1" message="$2" sha="${3:-unknown}"
    jq -n --argjson meta "$(metadata_json "$sha")" --arg ts "$TIMESTAMP" \
          --arg status "$status" --arg msg "$message" --arg src "$REPO_URL" \
       '{
          metadata: $meta,
          framework: "kubernetes", scan_timestamp: $ts, source_type: "git", source: $src,
          status: $status, message: $msg,
          summary: {passed_checks: 0, failed_checks: 0, skipped_checks: 0, total_checks: 0, aggregate_percentage: 0},
          results: []
        }' > "$OUTPUT_JSON"
}

# --- acquire source ---
if ! checkov_clone_repo "$REPO_URL" "$BRANCH" "$TOKEN" "$GIT_USER" "$COMPONENT"; then
    write_status_json error "git clone failed" "unknown"
    # No code: clone.sh discards git's stderr (it can carry a credentialed URL),
    # so a bad token, a missing repo and an unreachable host are indistinguishable.
    report_failure "git clone of $REPO_URL (branch $BRANCH, then default branch) failed - check the repo URL, the branch and GIT_CLONE_TOKEN"
    exit 1
fi
log_info "Cloned $REPO_URL @ ${COMMIT_SHA:0:12} (branch $SCANNED_BRANCH)"

# No manifests is meaningful evidence (not a failure).
if [ -z "$(find "$CLONE_DIR" \( -name '*.yaml' -o -name '*.yml' \) -type f -print -quit 2>/dev/null)" ]; then
    log_info "No Kubernetes manifest files found in $REPO_URL"
    write_status_json no_files "No Kubernetes manifest files found" "$COMMIT_SHA"
    exit 0
fi

# --- build checkov args ---
# An array of --flag=value elements, so a configured value stays one argument whatever it contains.
CHECKOV_ARGS=(--framework kubernetes --output json --quiet "--repo-id=$REPO_ID" "--branch=$SCANNED_BRANCH")
[ "${CHECKOV_SOFT_FAIL:-true}" = "true" ] && CHECKOV_ARGS+=(--soft-fail)
[ "${CHECKOV_COMPACT:-true}" = "true" ]   && CHECKOV_ARGS+=(--compact)
[ -n "$REQUESTED_CHECKS" ]                && CHECKOV_ARGS+=("--check=$REQUESTED_CHECKS")
if [ -n "${CHECKOV_EXTERNAL_CHECKS_DIR:-}" ] && [ -d "$CHECKOV_EXTERNAL_CHECKS_DIR" ]; then
    CHECKOV_ARGS+=("--external-checks-dir=$CHECKOV_EXTERNAL_CHECKS_DIR")
fi

[ -n "$SKIP_CHECKS_LIST" ] && CHECKOV_ARGS+=("--skip-check=$SKIP_CHECKS_LIST")

checkov_split_words "${CHECKOV_SKIP_PATHS:-}"
for p in "${_WORDS[@]}"; do CHECKOV_ARGS+=("--skip-path=$p"); done

# --- run checkov ---
# --directory=DIR in one argument: given as two, checkov also reads a .checkov.yaml/.yml in DIR
# (--config-file adds to that file, it does not replace it). The operator's own one in $HOME still applies.
RAW="$(mktemp)"; ERR="$(mktemp)"; NORM="$(mktemp)"
log_info "Scanning Kubernetes manifests"
checkov "--directory=$CLONE_DIR" "${CHECKOV_ARGS[@]}" > "$RAW" 2> "$ERR"

if ! jq -e '(if type=="array" then (.[0] // {}) else . end) | has("summary")' "$RAW" >/dev/null 2>&1; then
    ERR_HEAD="$(head -c 500 "$ERR" | tr '\n' ' ')"
    write_status_json error "checkov scan failed: $ERR_HEAD" "$COMMIT_SHA"
    report_failure "checkov produced no parseable result for $REPO_URL: $ERR_HEAD" internal_error
    exit 1
fi
# The kubernetes framework emits an array (one element per check_type); take the first.
jq 'if type=="array" then .[0] else . end' "$RAW" > "$NORM"

# --quiet omits passed/skipped detail arrays. Checkov's summary remains
# authoritative; the resource filter transfers failures without changing total.
PASSED=$(jq '.summary.passed // ((.results.passed_checks // []) | length)' "$NORM")
FAILED=$(jq 'if .summary.failed != null then .summary.failed else ((.results.failed_checks // []) | length) end' "$NORM")
SKIPPED=$(jq 'if .summary.skipped != null then .summary.skipped else ((.results.skipped_checks // []) | length) end' "$NORM")
TOTAL=$((PASSED + FAILED + SKIPPED))
PCT=$(awk "BEGIN { if ($TOTAL > 0) printf \"%.2f\", ($PASSED / $TOTAL) * 100; else print 0 }")

jq --argjson meta "$(metadata_json "$COMMIT_SHA")" --arg ts "$TIMESTAMP" \
   --arg src "$REPO_URL" \
   --argjson passed "$PASSED" --argjson failed "$FAILED" --argjson skipped "$SKIPPED" \
   --argjson total "$TOTAL" --argjson pct "$PCT" \
   '. + {
       metadata: $meta,
       framework: "kubernetes", scan_timestamp: $ts, source_type: "git", source: $src,
       status: "success",
       summary: ((.summary // {}) + {
           passed_checks: $passed, failed_checks: $failed, skipped_checks: $skipped,
           total_checks: $total, aggregate_percentage: $pct
       })
   }' "$NORM" > "$OUTPUT_JSON"

log_info "Evidence saved to $OUTPUT_JSON (passed=$PASSED failed=$FAILED skipped=$SKIPPED)"
exit 0

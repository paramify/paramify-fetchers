#!/usr/bin/env bash
# Shared KnowBe4 Reporting API reads for the bash fetchers. SOURCED, not executed.
#
# The Reporting API allows 4 requests per second and a burst of 50 requests per
# minute. A full Paramify run calls four KnowBe4 fetchers back to back, each
# paging users, campaigns, groups, and enrollments. Without pacing, the last
# fetcher hits HTTP 429 mid-pagination, keeps the pages it already has, and
# exits partial_failure. The default page size is 100; this asks for 500 so a
# tenant's enrollment list takes fewer calls.
#
# Usage:
#   source "$(dirname "$0")/../_shared/reporting_api.sh"
#   users=$(make_paginated_api_call "users")
#
# Requires KNOWBE4_API_KEY, KNOWBE4_REGION, and _FAILURE_LOG.
# Optional: KNOWBE4_PER_PAGE (default 500), KNOWBE4_MIN_INTERVAL_MS (default 250),
# KNOWBE4_MAX_ATTEMPTS (default 4), KNOWBE4_RETRY_BASE_SEC (default 1).

_KNOWBE4_PER_PAGE="${KNOWBE4_PER_PAGE:-500}"
_KNOWBE4_MAX_PAGES=1000
_KNOWBE4_MAX_ATTEMPTS="${KNOWBE4_MAX_ATTEMPTS:-4}"
_KNOWBE4_MIN_INTERVAL_MS="${KNOWBE4_MIN_INTERVAL_MS:-250}"
_KNOWBE4_RETRY_BASE_SEC="${KNOWBE4_RETRY_BASE_SEC:-1}"

knowbe4_log_warn() {
    if declare -F log_warn >/dev/null 2>&1; then
        log_warn "$@"
    elif declare -F log_error >/dev/null 2>&1; then
        log_error "$@"
    else
        printf '%s\n' "$*" >&2
    fi
}

# Sleeps before every request. Callers run make_api_call inside $(...), so a
# last-request time kept in a variable would be lost with the subshell.
knowbe4_pace() {
    local interval="${_KNOWBE4_MIN_INTERVAL_MS}"
    case "$interval" in
        ''|*[!0-9]*) interval=250 ;;
    esac
    [ "$interval" -eq 0 ] && return 0
    sleep "$(awk -v ms="$interval" 'BEGIN { printf "%.3f", ms / 1000 }')"
}

knowbe4_retryable() {
    case "$1" in
        ''|000|408|429|500|502|503|504) return 0 ;;
        *) return 1 ;;
    esac
}

knowbe4_with_page_size() {
    local endpoint="$1" sep="?"
    [[ "$endpoint" == *\?* ]] && sep="&"
    if [[ "$endpoint" != *per_page=* ]]; then
        endpoint="${endpoint}${sep}per_page=${_KNOWBE4_PER_PAGE}"
    fi
    printf '%s' "$endpoint"
}

knowbe4_retry_sleep() {
    local attempt="$1" base="${_KNOWBE4_RETRY_BASE_SEC}"
    case "$base" in
        ''|*[!0-9]*) base=1 ;;
    esac
    [ "$base" -eq 0 ] && return 0
    sleep $((base * attempt))
}

# printf '%s', never echo: bash's echo leaves backslashes alone but sh's and zsh's
# do not, and KnowBe4 group and campaign titles are free text.
make_api_call() {
    local endpoint=$1
    local url body_file http_code attempt=1
    url="https://${KNOWBE4_REGION}.api.knowbe4.com/v1/$(knowbe4_with_page_size "$endpoint")"
    body_file="$(mktemp -t knowbe4_body.XXXXXX)"

    while [ "$attempt" -le "$_KNOWBE4_MAX_ATTEMPTS" ]; do
        knowbe4_pace
        http_code=$(curl -sS -o "$body_file" -w '%{http_code}' \
            -H "Authorization: Bearer ${KNOWBE4_API_KEY}" \
            -H "Content-Type: application/json" \
            "$url" || true)
        if [ "$http_code" = "200" ] && jq -e 'type == "array"' "$body_file" >/dev/null 2>&1; then
            cat "$body_file"
            rm -f "$body_file"
            return 0
        fi
        if [ "$attempt" -lt "$_KNOWBE4_MAX_ATTEMPTS" ] && knowbe4_retryable "$http_code"; then
            knowbe4_log_warn "GET ${endpoint} HTTP ${http_code:-curl}; retry ${attempt} of ${_KNOWBE4_MAX_ATTEMPTS}"
            knowbe4_retry_sleep "$attempt"
            attempt=$((attempt + 1))
            continue
        fi
        break
    done

    if [ "$http_code" = "200" ]; then
        printf 'GET %s (response was not a JSON array)\n' "$endpoint" >> "$_FAILURE_LOG"
    else
        printf 'GET %s (HTTP %s)\n' "$endpoint" "${http_code:-curl}" >> "$_FAILURE_LOG"
    fi
    rm -f "$body_file"
    printf '%s' '[]'
    return 1
}

make_paginated_api_call() {
    local endpoint="$1"
    local page=1 all_results="[]" response count separator
    if [[ "$endpoint" == *\?* ]]; then separator="&"; else separator="?"; fi

    while [ "$page" -le "$_KNOWBE4_MAX_PAGES" ]; do
        if ! response=$(make_api_call "${endpoint}${separator}page=${page}"); then
            break
        fi
        count=$(printf '%s' "$response" | jq 'length')
        [ "$count" -eq 0 ] && break
        all_results=$(printf '%s\n%s' "$all_results" "$response" | jq -s '.[0] + .[1]')
        page=$((page + 1))
    done
    if [ "$page" -gt "$_KNOWBE4_MAX_PAGES" ]; then
        printf 'GET %s (stopped at the %s-page cap)\n' "$endpoint" "$_KNOWBE4_MAX_PAGES" >> "$_FAILURE_LOG"
    fi
    printf '%s' "$all_results"
}

knowbe4_api_failure_reason() {
    local count detail
    count=$(wc -l < "$_FAILURE_LOG" 2>/dev/null | tr -d ' ')
    count=${count:-0}
    detail=$(tr '\n' ';' < "$_FAILURE_LOG" 2>/dev/null)
    if [ -n "$detail" ]; then
        printf 'encountered %s API failure(s) during collection: %s' "$count" "$detail"
    else
        printf 'encountered %s API failure(s) during collection' "$count"
    fi
}

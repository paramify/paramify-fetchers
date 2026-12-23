#!/bin/bash
# For each EKS cluster: ValidatingAdmissionPolicy, Kyverno and OPA Gatekeeper policies, and Pod Security Admission labels.

set -o pipefail

[ -f .env ] && { set -a; . .env; set +a; }

OUTPUT_DIR="${EVIDENCE_DIR:-./evidence}"
mkdir -p "$OUTPUT_DIR"

# PROFILE and REGION (set by eks.sh) go in the evidence metadata only; empty =
# the ambient identity and region.
PROFILE="${AWS_PROFILE:-}"

OUTPUT_JSON="$OUTPUT_DIR/k8s_admission_policies.json"
PAGE_LIMIT=500
_WORK="$(mktemp -d -t k8s_admission_policies.XXXXXX)"
_CLUSTERS_NDJSON="$_WORK/clusters.ndjson"   # one result object per cluster read
_UNREADABLE="$_WORK/unreadable.ndjson"      # names of clusters that could not be reached
_API_FAILURES="$_WORK/api_failures.ndjson"  # {operation, type, message} per failed read
: > "$_CLUSTERS_NDJSON"
: > "$_UNREADABLE"
: > "$_API_FAILURES"

log_info() { printf '%s INFO k8s_admission_policies %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }

# Per-run kubeconfig, the CLI error text behind each failure, and the shared
# failure path (report_failure writes the reason to $FETCHER_STATUS_FILE).
source "$(dirname "$0")/../_shared/eks.sh"
trap 'rm -rf "$_WORK"; eks_cleanup' EXIT

error_occurred=false

# record_read_failure <cluster> <step> [text] -- keep a failed read for the final
# report and for metadata.api_failures. The text defaults to kubectl's stderr.
record_read_failure() {
    local cluster="$1" step="$2" text="${3-}"
    [ -n "$text" ] || text="$(eks_last_kubectl_error)"
    eks_record_failure "$cluster" "$step" "$text"
    printf '%s\n' "$text" > "$_WORK/err.txt"
    jq -cn --arg op "$step (cluster $cluster)" --arg type "$(_eks_classify_code "$_WORK/err.txt")" \
        --arg msg "$(tail -n 1 "$_EKS_FAILURES")" \
        '{operation: $op, type: $type, message: $msg}' >> "$_API_FAILURES"
    error_occurred=true
}

# discover_group <group> -- the server's APIGroup document for <group>, kept in
# $_C/disc. Returns 0 when served, 2 when the server does not serve the group
# (404: the engine is not installed), 1 when the read failed.
discover_group() {
    if kubectl get --raw "/apis/$1" --request-timeout=60s > "$_C/disc/$1.json" 2>/dev/null; then
        return 0
    fi
    eks_last_kubectl_error | grep -q '(NotFound)' && return 2
    return 1
}

# version_serving <group> <resource> [version ...] -- print the first version of
# <group> that serves <resource>: in the given order, else in the server's
# preference order. Needs discover_group first. Returns 0 when found, 2 when no
# version serves it, 1 when a read failed.
version_serving() {
    local group="$1" resource="$2" versions v f
    shift 2
    if [ $# -gt 0 ]; then
        versions="$*"
    else
        versions="$(jq -r '.versions[]?.version' "$_C/disc/$group.json")" || return 1
    fi
    for v in $versions; do
        jq -e --arg v "$v" 'any(.versions[]?; .version == $v)' "$_C/disc/$group.json" >/dev/null || continue
        f="$_C/disc/$group.$v.json"
        if [ ! -s "$f" ]; then
            kubectl get --raw "/apis/$group/$v" --request-timeout=60s > "$f" 2>/dev/null || { rm -f "$f"; return 1; }
        fi
        if jq -e --arg r "$resource" 'any(.resources[]?; .name == $r)' "$f" >/dev/null; then
            printf '%s' "$v"
            return 0
        fi
    done
    return 2
}

# list_all <api-path> <out-file> -- every item of a list, page by page, written
# to <out-file> as one JSON array. Files, not variables: a large list is too
# long for a command-line argument. On failure <out-file> is not written and
# LIST_ERROR holds the reason when it is not kubectl's own stderr.
list_all() {
    local path="$1" out="$2" cont="" url
    LIST_ERROR=""
    : > "$_C/items.ndjson"
    while :; do
        url="$path?limit=$PAGE_LIMIT"
        [ -n "$cont" ] && url="$url&continue=$cont"
        kubectl get --raw "$url" --request-timeout=60s > "$_C/page.json" 2>/dev/null || return 1
        if ! jq -e '.items | type == "array"' "$_C/page.json" >/dev/null 2>&1; then
            LIST_ERROR="the response to GET $path was not a list"
            return 1
        fi
        jq -c '.items[]' "$_C/page.json" >> "$_C/items.ndjson" || return 1
        cont="$(jq -r '.metadata.continue // "" | @uri' "$_C/page.json")" || return 1
        [ -n "$cont" ] || break
    done
    jq -s '.' "$_C/items.ndjson" > "$out"
}

# read_list <cluster> <step> <api-path> <out-file> -- list_all, with a failure
# recorded and <out-file> left null.
read_list() {
    if ! list_all "$3" "$4"; then
        echo null > "$4"
        record_read_failure "$1" "$2" "$LIST_ERROR"
        return 1
    fi
}

# Each collect_* leaves its lists in $_C as a JSON array, [] when the engine is
# not installed, or null when it could not be read, and sets its installed flag:
# true, false, or null when discovery failed.

collect_vap() {
    local cluster="$1" g=admissionregistration.k8s.io ver rc
    VAP_INSTALLED=null VAP_VERSION=""
    echo null > "$_C/vap_policies.json"
    echo null > "$_C/vap_bindings.json"
    discover_group "$g"; rc=$?
    if [ $rc -eq 0 ]; then
        ver="$(version_serving "$g" validatingadmissionpolicies v1 v1beta1)"; rc=$?
    fi
    case $rc in
        1) record_read_failure "$cluster" "discover $g"; return ;;
        2) VAP_INSTALLED=false
           echo '[]' > "$_C/vap_policies.json"
           echo '[]' > "$_C/vap_bindings.json"
           return ;;
    esac
    VAP_INSTALLED=true VAP_VERSION="$g/$ver"
    read_list "$cluster" "list $g/$ver validatingadmissionpolicies" \
        "/apis/$g/$ver/validatingadmissionpolicies" "$_C/vap_policies.json"
    read_list "$cluster" "list $g/$ver validatingadmissionpolicybindings" \
        "/apis/$g/$ver/validatingadmissionpolicybindings" "$_C/vap_bindings.json"
}

collect_kyverno() {
    local cluster="$1" g=kyverno.io ver exc rc
    KYV_INSTALLED=null KYV_VERSION="" KYV_EXCEPTIONS_SERVED=null
    echo null > "$_C/kyv_cluster_policies.json"
    echo null > "$_C/kyv_policies.json"
    echo null > "$_C/kyv_exceptions.json"
    discover_group "$g"; rc=$?
    if [ $rc -eq 0 ]; then
        ver="$(version_serving "$g" clusterpolicies)"; rc=$?
    fi
    case $rc in
        1) record_read_failure "$cluster" "discover $g"; return ;;
        2) KYV_INSTALLED=false KYV_EXCEPTIONS_SERVED=false
           echo '[]' > "$_C/kyv_cluster_policies.json"
           echo '[]' > "$_C/kyv_policies.json"
           echo '[]' > "$_C/kyv_exceptions.json"
           return ;;
    esac
    KYV_INSTALLED=true KYV_VERSION="$g/$ver"
    read_list "$cluster" "list $g/$ver clusterpolicies" "/apis/$g/$ver/clusterpolicies" "$_C/kyv_cluster_policies.json"
    read_list "$cluster" "list $g/$ver policies" "/apis/$g/$ver/policies" "$_C/kyv_policies.json"
    exc="$(version_serving "$g" policyexceptions)"; rc=$?
    case $rc in
        0) KYV_EXCEPTIONS_SERVED=true
           read_list "$cluster" "list $g/$exc policyexceptions" "/apis/$g/$exc/policyexceptions" "$_C/kyv_exceptions.json" ;;
        1) record_read_failure "$cluster" "discover $g policyexceptions" ;;
        2) KYV_EXCEPTIONS_SERVED=false
           echo '[]' > "$_C/kyv_exceptions.json" ;;
    esac
}

# kyv_cel_list <cluster> <resource> <out-file> -- one kind of policies.kyverno.io,
# at the version that the server prefers. [] when the server does not serve the
# kind. Returns the version_serving code; KCEL_LAST_VERSION holds the version.
kyv_cel_list() {
    local cluster="$1" resource="$2" out="$3" g=policies.kyverno.io rc
    KCEL_LAST_VERSION="$(version_serving "$g" "$resource")"; rc=$?
    case $rc in
        0) read_list "$cluster" "list $g/$KCEL_LAST_VERSION $resource" \
               "/apis/$g/$KCEL_LAST_VERSION/$resource" "$out" ;;
        1) record_read_failure "$cluster" "discover $g $resource" ;;
        2) echo '[]' > "$out" ;;
    esac
    return $rc
}

# Kyverno's CEL policy types (policies.kyverno.io): ValidatingPolicy and
# ImageValidatingPolicy, their namespaced kinds, and the PolicyExceptions for
# them. Kyverno deprecates ClusterPolicy and Policy in favor of these types.
collect_kyverno_cel() {
    local cluster="$1" g=policies.kyverno.io rc vp ivp f
    KCEL_SERVED=null KCEL_VERSION=""
    for f in vpol nvpol ivpol nivpol exc; do echo null > "$_C/kcel_$f.json"; done
    discover_group "$g"; rc=$?
    case $rc in
        1) record_read_failure "$cluster" "discover $g"; return ;;
        2) KCEL_SERVED=false
           for f in vpol nvpol ivpol nivpol exc; do echo '[]' > "$_C/kcel_$f.json"; done
           return ;;
    esac
    kyv_cel_list "$cluster" validatingpolicies "$_C/kcel_vpol.json"; vp=$?
    [ $vp -eq 0 ] && KCEL_VERSION="$g/$KCEL_LAST_VERSION"
    kyv_cel_list "$cluster" imagevalidatingpolicies "$_C/kcel_ivpol.json"; ivp=$?
    [ $ivp -eq 0 ] && [ -z "$KCEL_VERSION" ] && KCEL_VERSION="$g/$KCEL_LAST_VERSION"
    kyv_cel_list "$cluster" namespacedvalidatingpolicies "$_C/kcel_nvpol.json"
    kyv_cel_list "$cluster" namespacedimagevalidatingpolicies "$_C/kcel_nivpol.json"
    kyv_cel_list "$cluster" policyexceptions "$_C/kcel_exc.json"
    if [ $vp -eq 0 ] || [ $ivp -eq 0 ]; then
        KCEL_SERVED=true
    elif [ $vp -eq 2 ] && [ $ivp -eq 2 ]; then
        KCEL_SERVED=false
    fi
}

collect_gatekeeper() {
    local cluster="$1" g=templates.gatekeeper.sh cg=constraints.gatekeeper.sh ver cver rc plural kind failed=false
    GK_INSTALLED=null GK_VERSION=""
    echo null > "$_C/gk_templates.json"
    echo null > "$_C/gk_constraints.json"
    discover_group "$g"; rc=$?
    if [ $rc -eq 0 ]; then
        ver="$(version_serving "$g" constrainttemplates)"; rc=$?
    fi
    case $rc in
        1) record_read_failure "$cluster" "discover $g"; return ;;
        2) GK_INSTALLED=false
           echo '[]' > "$_C/gk_templates.json"
           echo '[]' > "$_C/gk_constraints.json"
           return ;;
    esac
    GK_INSTALLED=true GK_VERSION="$g/$ver"
    read_list "$cluster" "list $g/$ver constrainttemplates" "/apis/$g/$ver/constrainttemplates" "$_C/gk_templates.json"

    # Each ConstraintTemplate creates one constraint kind in $cg. Discovery
    # lists the kinds the server serves, so no template is missed.
    discover_group "$cg"; rc=$?
    case $rc in
        1) record_read_failure "$cluster" "discover $cg"; return ;;
        2) echo '[]' > "$_C/gk_constraints.json"; return ;;
    esac
    cver="$(jq -r '.preferredVersion.version // .versions[0].version // empty' "$_C/disc/$cg.json")"
    if [ -z "$cver" ] || ! kubectl get --raw "/apis/$cg/$cver" --request-timeout=60s > "$_C/disc/$cg.$cver.json" 2>/dev/null; then
        record_read_failure "$cluster" "discover $cg/${cver:-?}"
        return
    fi
    if ! jq -r '.resources[]? | select(.name | contains("/") | not) | "\(.name) \(.kind)"' \
            "$_C/disc/$cg.$cver.json" > "$_C/gk_kinds.txt"; then
        record_read_failure "$cluster" "discover $cg/$cver" "jq could not process the resource list"
        return
    fi
    : > "$_C/gk_constraints.ndjson"
    while read -r plural kind; do
        [ -n "$plural" ] || continue
        if ! list_all "/apis/$cg/$cver/$plural" "$_C/gk_kind.json"; then
            record_read_failure "$cluster" "list $cg/$cver $plural" "$LIST_ERROR"
            failed=true
            continue
        fi
        jq -c --arg kind "$kind" '.[] | . + {kind: $kind}' "$_C/gk_kind.json" >> "$_C/gk_constraints.ndjson"
    done < "$_C/gk_kinds.txt"
    # One unreadable kind makes the whole list unknown: a partial list would
    # read as complete.
    if [ "$failed" = false ]; then
        jq -s '.' "$_C/gk_constraints.ndjson" > "$_C/gk_constraints.json"
    fi
}

collect_namespaces() {
    echo null > "$_C/namespaces.json"
    read_list "$1" "list namespaces" "/api/v1/namespaces" "$_C/namespaces.json"
}

# One cluster's result. Registry extraction is best-effort; each record keeps
# the raw rule, expression or parameters it came from.
read -r -d '' CLUSTER_JQ <<'JQ'
def registry_like:
  type == "string" and length > 0 and (test("\\s") | not) and (test("/") or (split(":")[0] | test("\\.")));
def lits: [scan("['\"]([^'\"]*)['\"]") | .[0] | select(length > 0)];
# One CEL comment or string literal: triple-quoted, raw (r"...") or plain. The
# comment comes first, so an apostrophe in it does not open a literal.
def cel_token:
  "(?<comment>//[^\\n]*)"
  + "|[bB]?[rR][bB]?(?:\"{3}[\\s\\S]*?\"{3}|'{3}[\\s\\S]*?'{3}|\"[^\"]*\"|'[^']*')"
  + "|[bB]?(?:\"{3}(?:\\\\[\\s\\S]|[^\\\\])*?\"{3}|'{3}(?:\\\\[\\s\\S]|[^\\\\])*?'{3}"
  + "|\"(?:\\\\[\\s\\S]|[^\"\\\\])*\"|'(?:\\\\[\\s\\S]|[^'\\\\])*')";
# CEL text without its string literals: a "!" in a literal is not an operator.
def cel_code: gsub(cel_token; "");
# An expression that is true when its call does not match: a "!" that is not
# part of "!=", a comparison with false, or a count that must be 0. Its literals
# can name what is blocked, so it gives no allowed registries. "!has(" is only a
# guard for an optional field.
def cel_negated:
  cel_code | gsub("!\\s*has\\s*\\("; "has(")
  | test("!(?!=)|==\\s*false\\b|\\bfalse\\s*==|!=\\s*true\\b|\\btrue\\s*!=|\\?\\s*false\\b")
    or (test("\\bsize\\s*\\(") and test("(?:==|<=)\\s*0\\b|<\\s*1\\b|\\b0\\s*(?:==|>=)|\\b1\\s*>"));
# The names of the variables that a CEL expression uses.
def cel_variables: [cel_code | scan("\\bvariables\\s*\\.\\s*([A-Za-z_][A-Za-z0-9_]*)") | .[0]];
# <names> and every variable that they use, directly or through another variable.
def with_used_variables($named):
  . as $names
  | ([$named[] | select(.name | IN($names[])) | .expression | cel_variables[]] + $names | unique)
  | if length == ($names | unique | length) then . else with_used_variables($named) end;
def is_expression_key: test("^(expression|messageExpression|valueExpression)$");
def cel_http: test("\\bhttp\\s*\\.") or (cel_code | test("\\bhttp\\s*\\."));
def redact_literals: gsub(cel_token; if .comment then "" else "\"REDACTED\"" end);
# Kyverno's CEL http.Get and http.Post take request headers, which can hold a
# token. Replace the string literals of each expression that uses http, and of
# each variable that such an expression uses.
def redact_http:
  [.. | objects | to_entries[] | select(.key | is_expression_key) | .value | strings | select(cel_http)] as $http
  | if $http == [] then . else
      [.. | objects | select((.name | type) == "string" and (.expression | type) == "string")] as $named
      | ([$http[] | cel_variables[]] | unique | with_used_variables($named)) as $used
      | walk(if type == "object" then
               (if (.name | type) == "string" then .name else null end) as $n
               | with_entries(if (.key | is_expression_key) and (.value | type) == "string"
                                 and ((.value | cel_http) or ($n != null and ($n | IN($used[]))))
                              then .value |= redact_literals else . end)
             else . end)
    end;
# A matches() pattern names a registry only when it starts with a host name
# and has a "/" (".+:.+" checks a tag, not a registry).
def host_pattern: sub("^\\^"; "") | gsub("\\\\"; "") | test("^[A-Za-z0-9-]+(\\.[A-Za-z0-9-]+)+(:[0-9]+)?/");
# Allowed registry literals in a CEL expression that mentions image and is not
# negated: the argument of startsWith, a host pattern in matches, and string
# lists used with in, exists or all.
def cel_registries:
  if (test("image"; "i") | not) or cel_negated then [] else
    [ scan("\\.startsWith\\(\\s*['\"]([^'\"]+)['\"]") | .[0] ]
    + [ scan("\\.matches\\(\\s*['\"]([^'\"]+)['\"]") | .[0] | select(host_pattern) ]
    + [ scan("\\bin\\s*(\\[[^\\]]*\\])") | .[0] | lits[] ]
    + [ scan("(\\[[^\\]]*\\])\\s*\\.\\s*(?:exists|all)\\(") | .[0] | lits[] ]
  end;
# The allowed registries of a ValidatingAdmissionPolicy or a Kyverno
# ValidatingPolicy: from its expressions, and from the literals of a variable
# that a non-negated image expression uses. A variable that a negated expression
# uses gives none, because it can name what is blocked.
def cel_spec_registries:
  [.spec.variables[]? | select((.name | type) == "string" and (.expression | type) == "string")] as $vars
  | ([.spec.validations[]?.expression | strings]) as $checks
  | ([($checks + [$vars[].expression])[] | select(cel_negated) | cel_variables[]] | unique
     | with_used_variables($vars)) as $blocked
  | ([$vars[] | select(.name | IN($blocked[]) | not)]) as $usable
  | ($checks + [$usable[].expression]) as $exprs
  | ([$exprs[] | select(test("image"; "i") and (cel_negated | not)) | cel_variables[]]) as $image_vars
  | ([$exprs[] | cel_registries[]]
     + [$usable[] | select(.name | IN($image_vars[])) | .expression | lits[]])
    | map(select(registry_like)) | unique;
# Kyverno pattern operators: "|" is OR and "&" is AND. Each part is one pattern.
def split_alts: [splits("[|&]")] | map(gsub("^\\s+|\\s+$"; "")) | map(select(length > 0));
# Kyverno validate block: every image pattern, as written, under any anchor.
def kyv_image_patterns:
  [ paths(type == "string") as $p
    | select(($p[-1] | type) == "string" and ($p[-1] | test("^([=X^+<]?\\()?image\\)?$")))
    | getpath($p) ];
# The image patterns that an image must match: a plain image key or an equality
# anchor =(image). A conditional (image) or global <(image) anchor only selects
# the images that the rest of the pattern checks, so it allows nothing.
def kyv_allow_patterns:
  [ paths(type == "string") as $p | select(($p[-1] | type) == "string" and ($p[-1] | IN("image", "=(image)")))
    | getpath($p) ];
# A Kyverno context entry can make an API call with request headers.
def no_context: walk(if type == "object" and (.context | type) == "array" then del(.context) else . end);
# Kyverno conditions on an image or registry variable; NotIn-style operators
# list what is allowed.
def kyv_conditions:
  [ .. | objects | select(has("key") and has("operator") and has("value"))
    | select((.key | type) == "string" and (.key | test("image|registry"; "i")))
    | { allow: (.operator | IN("AnyNotIn", "AllNotIn", "NotIn", "NotEquals")),
        values: ([.value] | flatten | map(select(type == "string" and (contains("{{") | not)))) } ];
def kyv_rule:
  (if .validate then "validate" elif .mutate then "mutate" elif .generate then "generate"
   elif .verifyImages then "verifyImages" else null end) as $type
  | (if $type == "validate" then (.validate | kyv_image_patterns) else [] end) as $pats
  | (if $type == "validate" then (.validate | kyv_allow_patterns) else [] end) as $allow
  | (if $type == "validate" then (.validate | kyv_conditions) else [] end) as $conds
  | (if $type == "validate" then [.validate.cel.expressions[]?.expression | strings | cel_registries[]] else [] end) as $cel
  | { name: .name,
      type: $type,
      failure_action: (if $type == "validate" then .validate.failureAction
                       elif $type == "verifyImages" then ([.verifyImages[]?.failureAction | strings] | first)
                       else null end),
      image_references: (if $type == "verifyImages"
                         then [.verifyImages[]? | ((.imageReferences // [])[]), (.image // empty)] | unique
                         else [] end),
      image_patterns: (($pats + [$conds[].values[]]) | unique),
      allowed_registries: (([$allow[] | split_alts[] | select(startswith("!") | not)]
                            + [$conds[] | select(.allow) | .values[]] + $cel)
                           | map(select(registry_like)) | unique),
      # generate and mutate rules can hold a whole Secret or an environment
      # value, so only their name and type are kept.
      raw: (if $type == "validate" or $type == "verifyImages" then no_context else null end) };
def kyv_policy($kind):
  ([.spec.rules[]? | kyv_rule]) as $rules
  | { name: .metadata.name,
      namespace: .metadata.namespace,
      kind: $kind,
      validation_failure_action: .spec.validationFailureAction,
      validation_failure_action_overrides: .spec.validationFailureActionOverrides,
      failure_policy: .spec.failurePolicy,
      background: .spec.background,
      rules: $rules,
      allowed_registries: ([$rules[].allowed_registries[]] | unique) };
def cel_validations: [.spec.validations[]? | {expression, message, message_expression: .messageExpression, reason}];
def vap_policy:
  { name: .metadata.name,
      failure_policy: .spec.failurePolicy,
      match_constraints: .spec.matchConstraints,
      match_conditions: .spec.matchConditions,
      param_kind: .spec.paramKind,
      variables: .spec.variables,
      validations: cel_validations,
      audit_annotations: .spec.auditAnnotations,
      allowed_registries: cel_spec_registries };
def kyv_validating_policy($kind):
  { name: .metadata.name,
    namespace: .metadata.namespace,
    kind: $kind,
    validation_actions: .spec.validationActions,
    failure_policy: .spec.failurePolicy,
    evaluation: .spec.evaluation,
    match_constraints: .spec.matchConstraints,
    match_conditions: .spec.matchConditions,
    variables: .spec.variables,
    validations: cel_validations,
    audit_annotations: .spec.auditAnnotations,
    allowed_registries: cel_spec_registries };
# An image policy checks signatures and attestations of the images that
# matchImageReferences selects. It does not block other registries, so it has
# no allowed_registries. Its credentials (Secret names) are not copied.
def kyv_image_policy($kind):
  { name: .metadata.name,
    namespace: .metadata.namespace,
    kind: $kind,
    validation_actions: .spec.validationActions,
    failure_policy: .spec.failurePolicy,
    evaluation: .spec.evaluation,
    match_constraints: .spec.matchConstraints,
    match_conditions: .spec.matchConditions,
    match_image_references: .spec.matchImageReferences,
    images: .spec.images,
    attestors: .spec.attestors,
    attestations: .spec.attestations,
    validation_configurations: .spec.validationConfigurations,
    variables: .spec.variables,
    validations: cel_validations,
    audit_annotations: .spec.auditAnnotations };
def vap_binding:
  { name: .metadata.name,
    policy_name: .spec.policyName,
    validation_actions: .spec.validationActions,
    match_resources: .spec.matchResources,
    param_ref: .spec.paramRef };
def gk_constraint:
  .kind as $kind
  | { name: .metadata.name,
      kind: $kind,
      enforcement_action: .spec.enforcementAction,
      scoped_enforcement_actions: .spec.scopedEnforcementActions,
      match: .spec.match,
      parameters: .spec.parameters,
      total_violations: .status.totalViolations,
      audit_timestamp: .status.auditTimestamp,
      allowed_registries: (if ($kind | test("disallow|block|deny|prohibit"; "i")) then [] else
        [ (.spec.parameters // {}) | objects | to_entries[]
          | select(.key | test("repo|registr|image"; "i"))
          | select(.key | test("disallow|block|deny|exempt|exclud"; "i") | not)
          | .value | (if type == "array" then .[] else . end) | select(registry_like) ] | unique end) };
def psa_namespace:
  (.metadata.labels // {}) as $l
  | { name: .metadata.name,
      enforce: $l["pod-security.kubernetes.io/enforce"],
      enforce_version: $l["pod-security.kubernetes.io/enforce-version"],
      audit: $l["pod-security.kubernetes.io/audit"],
      audit_version: $l["pod-security.kubernetes.io/audit-version"],
      warn: $l["pod-security.kubernetes.io/warn"],
      warn_version: $l["pod-security.kubernetes.io/warn-version"] };
def maplist(f): if . == null then null else map(f) end;
# Every policy record goes through this, so no http literal reaches the evidence.
def policies(f): maplist(.spec |= redact_http | f);
def count: if . == null then null else length end;
def with_registries: if . == null then null else map(select(.allowed_registries | length > 0)) | length end;
def both($a; $b): if $a == null or $b == null then null else $a + $b end;

($vap_p[0] | policies(vap_policy)) as $vp
| ($vap_b[0] | maplist(vap_binding)) as $vb
| ($kyv_cp[0] | policies(kyv_policy("ClusterPolicy"))) as $kcp
| ($kyv_p[0] | policies(kyv_policy("Policy"))) as $kp
| ($kyv_e[0] | maplist({ name: .metadata.name, namespace: .metadata.namespace, exceptions: .spec.exceptions,
                         match: .spec.match, conditions: .spec.conditions, background: .spec.background })) as $ke
| both($kcel_vp[0] | policies(kyv_validating_policy("ValidatingPolicy"));
       $kcel_nvp[0] | policies(kyv_validating_policy("NamespacedValidatingPolicy"))) as $kvp
| both($kcel_ivp[0] | policies(kyv_image_policy("ImageValidatingPolicy"));
       $kcel_nivp[0] | policies(kyv_image_policy("NamespacedImageValidatingPolicy"))) as $kivp
| ($kcel_e[0] | policies({ name: .metadata.name, namespace: .metadata.namespace, policy_refs: .spec.policyRefs,
                          match_conditions: .spec.matchConditions, images: .spec.images,
                          expires_at: .spec.expiresAt })) as $kce
| ($gk_t[0] | maplist({ name: .metadata.name, kind: .spec.crd.spec.names.kind,
                        targets: [.spec.targets[]?.target], created: .status.created })) as $gt
| ($gk_c[0] | maplist(gk_constraint) | if . == null then null else sort_by(.kind, .name) end) as $gc
| ($ns[0] | maplist(psa_namespace)) as $nss
| { cluster: $name,
    validating_admission_policy: {
      installed: $vap_installed,
      api_version: (if $vap_version == "" then null else $vap_version end),
      policies: $vp, bindings: $vb,
      policy_count: ($vp | count), binding_count: ($vb | count),
      policies_with_allowed_registries: ($vp | with_registries) },
    kyverno: {
      installed: $kyv_installed,
      api_version: (if $kyv_version == "" then null else $kyv_version end),
      policy_exceptions_served: $kyv_exc,
      cluster_policies: $kcp, policies: $kp, policy_exceptions: $ke,
      cluster_policy_count: ($kcp | count), policy_count: ($kp | count), policy_exception_count: ($ke | count),
      cel_policies_served: $kcel_served,
      cel_api_version: (if $kcel_version == "" then null else $kcel_version end),
      validating_policies: $kvp, image_validating_policies: $kivp, cel_policy_exceptions: $kce,
      validating_policy_count: ($kvp | count), image_validating_policy_count: ($kivp | count),
      cel_policy_exception_count: ($kce | count),
      policies_with_allowed_registries:
        (if $kcp == null or $kp == null or $kvp == null then null
         else ($kcp | with_registries) + ($kp | with_registries) + ($kvp | with_registries) end) },
    gatekeeper: {
      installed: $gk_installed,
      api_version: (if $gk_version == "" then null else $gk_version end),
      constraint_templates: $gt, constraints: $gc,
      constraint_template_count: ($gt | count), constraint_count: ($gc | count),
      # Gatekeeper's audit writes totalViolations also when it is 0, so a
      # constraint without it was not audited and the total is unknown.
      total_violations: (if $gc == null or any($gc[]; .total_violations | type != "number") then null
                         else ([$gc[].total_violations] | add // 0) end),
      constraints_not_audited:
        (if $gc == null then null else [$gc[] | select(.total_violations | type != "number")] | length end),
      constraints_with_allowed_registries: ($gc | with_registries) },
    pod_security_admission: {
      namespaces: $nss,
      namespace_count: ($nss | count),
      namespaces_by_enforce_level: (if $nss == null then null else
        reduce $nss[] as $n ({privileged: 0, baseline: 0, restricted: 0, unset: 0};
          .[$n.enforce // "unset"] += 1) end) } }
JQ

# The evidence file: every cluster read, and a summary that adds their counts.
# A count is null when any cluster's value is null (could not be read), and
# when no cluster was read because of a failure.
read -r -d '' OUTPUT_JQ <<'JQ'
(($clusters | length) == 0 and ($failures | length) > 0) as $unknown
| def total(f): if $unknown or any(.[]; f == null) then null else (map(f) | add // 0) end;
  def installed(f): if $unknown or any(.[]; f == null) then null else map(select(f == true)) | length end;
{ metadata: {
    region: $region, profile: $profile, datetime: $datetime,
    partial_failure: ($failures | length > 0), api_failures: $failures },
  summary: ($clusters | {
    clusters: length,
    clusters_unreadable: $unreadable,
    vap_clusters: installed(.validating_admission_policy.installed),
    kyverno_clusters: installed(.kyverno.installed),
    kyverno_cel_clusters: installed(.kyverno.cel_policies_served),
    gatekeeper_clusters: installed(.gatekeeper.installed),
    validating_admission_policies: total(.validating_admission_policy.policy_count),
    validating_admission_policy_bindings: total(.validating_admission_policy.binding_count),
    kyverno_cluster_policies: total(.kyverno.cluster_policy_count),
    kyverno_policies: total(.kyverno.policy_count),
    kyverno_policy_exceptions: total(.kyverno.policy_exception_count),
    kyverno_validating_policies: total(.kyverno.validating_policy_count),
    kyverno_image_validating_policies: total(.kyverno.image_validating_policy_count),
    kyverno_cel_policy_exceptions: total(.kyverno.cel_policy_exception_count),
    gatekeeper_constraint_templates: total(.gatekeeper.constraint_template_count),
    gatekeeper_constraints: total(.gatekeeper.constraint_count),
    gatekeeper_total_violations: total(.gatekeeper.total_violations),
    gatekeeper_constraints_not_audited: total(.gatekeeper.constraints_not_audited),
    policies_with_allowed_registries: total(
      if .validating_admission_policy.policies_with_allowed_registries == null
         or .kyverno.policies_with_allowed_registries == null
         or .gatekeeper.constraints_with_allowed_registries == null then null
      else .validating_admission_policy.policies_with_allowed_registries
           + .kyverno.policies_with_allowed_registries + .gatekeeper.constraints_with_allowed_registries end),
    namespaces: total(.pod_security_admission.namespace_count),
    namespaces_by_enforce_level: (
      if $unknown or any(.[]; .pod_security_admission.namespaces_by_enforce_level == null) then null else
        reduce (.[].pod_security_admission.namespaces_by_enforce_level | to_entries[]) as $e
          ({privileged: 0, baseline: 0, restricted: 0, unset: 0}; .[$e.key] += $e.value) end) }),
  results: $clusters }
JQ

DATETIME="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

write_output() {
    jq -n --slurpfile clusters "$_CLUSTERS_NDJSON" --slurpfile unreadable "$_UNREADABLE" \
        --slurpfile failures "$_API_FAILURES" \
        --arg region "$REGION" --arg profile "$PROFILE" --arg datetime "$DATETIME" \
        "$OUTPUT_JQ" > "$_WORK/output.json" && mv "$_WORK/output.json" "$OUTPUT_JSON"
}

# An empty result first, so a run that fails before any cluster still leaves
# a well-formed file.
write_output

if ! clusters=$(eks_list_clusters); then
    jq -cn --arg msg "$(tail -n 1 "$_EKS_FAILURES")" --arg type "$(_eks_classify_code)" \
        '{operation: "aws eks list-clusters", type: $type, message: $msg}' >> "$_API_FAILURES"
    write_output
    eks_report_failure "Failed to list EKS clusters" ""
    exit 1
fi

if ! printf '%s' "$clusters" | jq -r '.[]' > "$_WORK/cluster_names.txt"; then
    eks_record_failure "all" "cluster list" "jq could not process the cluster list"
    write_output
    eks_report_failure "Failed to read the list of EKS clusters" ""
    exit 1
fi

any_cluster_successful=false
_C="$_WORK/cluster"

while read -r cluster_name; do
    log_info "Processing cluster $cluster_name"

    if ! eks_use_cluster "$cluster_name"; then
        jq -cn --arg c "$cluster_name" '$c' >> "$_UNREADABLE"
        printf '%s\n' "$(tail -n 1 "$_EKS_FAILURES")" > "$_WORK/err.txt"
        jq -cn --arg op "connect (cluster $cluster_name)" --arg type "$(_eks_classify_code "$_WORK/err.txt")" \
            --arg msg "$(tail -n 1 "$_EKS_FAILURES")" \
            '{operation: $op, type: $type, message: $msg}' >> "$_API_FAILURES"
        error_occurred=true
        continue
    fi

    rm -rf "$_C"
    mkdir -p "$_C/disc"
    collect_vap "$cluster_name"
    collect_kyverno "$cluster_name"
    collect_kyverno_cel "$cluster_name"
    collect_gatekeeper "$cluster_name"
    collect_namespaces "$cluster_name"

    if ! jq -nc --arg name "$cluster_name" \
            --argjson vap_installed "$VAP_INSTALLED" --arg vap_version "$VAP_VERSION" \
            --slurpfile vap_p "$_C/vap_policies.json" --slurpfile vap_b "$_C/vap_bindings.json" \
            --argjson kyv_installed "$KYV_INSTALLED" --arg kyv_version "$KYV_VERSION" \
            --argjson kyv_exc "$KYV_EXCEPTIONS_SERVED" \
            --slurpfile kyv_cp "$_C/kyv_cluster_policies.json" --slurpfile kyv_p "$_C/kyv_policies.json" \
            --slurpfile kyv_e "$_C/kyv_exceptions.json" \
            --argjson kcel_served "$KCEL_SERVED" --arg kcel_version "$KCEL_VERSION" \
            --slurpfile kcel_vp "$_C/kcel_vpol.json" --slurpfile kcel_nvp "$_C/kcel_nvpol.json" \
            --slurpfile kcel_ivp "$_C/kcel_ivpol.json" --slurpfile kcel_nivp "$_C/kcel_nivpol.json" \
            --slurpfile kcel_e "$_C/kcel_exc.json" \
            --argjson gk_installed "$GK_INSTALLED" --arg gk_version "$GK_VERSION" \
            --slurpfile gk_t "$_C/gk_templates.json" --slurpfile gk_c "$_C/gk_constraints.json" \
            --slurpfile ns "$_C/namespaces.json" \
            "$CLUSTER_JQ" >> "$_CLUSTERS_NDJSON"; then
        # The cluster's data is lost, so name it with the clusters that could
        # not be reached.
        jq -cn --arg c "$cluster_name" '$c' >> "$_UNREADABLE"
        record_read_failure "$cluster_name" "admission policy summary" "jq could not process the API responses"
        continue
    fi

    any_cluster_successful=true
done < "$_WORK/cluster_names.txt"

# The clusters and reads that worked are kept even when others failed.
if ! write_output; then
    eks_record_failure "all" "summary" "jq could not write $OUTPUT_JSON"
    error_occurred=true
fi

if [ "$any_cluster_successful" = false ]; then
    eks_report_failure "No clusters were successfully processed" ""
    exit 1
fi

if [ "$error_occurred" = true ]; then
    eks_report_failure "Some admission policy reads failed"
    exit 1
fi

log_info "Evidence saved to $OUTPUT_JSON"

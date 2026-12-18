#!/bin/bash
#
# AWS — Network Firewall Rules
#
# Lists AWS Network Firewall firewalls and, for each, the firewall policy's
# default actions, the stateless/stateful rule groups it references (with any
# override), and each group's rules with their actions. Maps to KSI-CNA-RNT.
#
# Output: $EVIDENCE_DIR/aws_network_firewall_rules_<target>.json
# Optional env (else the AWS CLI ambient identity/region): AWS_PROFILE, AWS_DEFAULT_REGION
# Required tools: aws, jq

set -o pipefail

[ -f .env ] && { set -a; . .env; set +a; }

OUTPUT_DIR="${EVIDENCE_DIR:-./evidence}"
mkdir -p "$OUTPUT_DIR"

# Identity/region come from the AWS CLI credential chain. A manifest target may
# set AWS_PROFILE/AWS_DEFAULT_REGION (multi-account / multi-region fanout); when
# unset, the CLI uses the ambient identity/region. The helper sets PROFILE/REGION
# (for metadata) and provides aws_target_id (for the output filename).
source "$(dirname "$0")/../_shared/aws.sh"

# Network Firewall is a regional service, so the output filename includes the
# region (profile+region) so multi-target runs don't overwrite.
_TARGET_ID="$(aws_target_id "$REGION")"
OUTPUT_JSON="$OUTPUT_DIR/aws_network_firewall_rules_${_TARGET_ID}.json"
_FETCHER_TMP_JSON="$(mktemp -t aws_network_firewall_rules.XXXXXX.json)"
_FAILURE_LOG="$(mktemp -t aws_network_firewall_rules_fail.XXXXXX)"
# A rule group can hold megabytes of rules, so each piece of evidence goes from
# jq to jq through a file here, never through argv (--argjson).
_WORK="$(mktemp -d -t aws_network_firewall_rules_work.XXXXXX)"
trap 'rm -f "$_FETCHER_TMP_JSON" "$_FAILURE_LOG" "$_AWS_ERR_LOG"; rm -rf "$_WORK"' EXIT

# Most characters of Suricata rule text kept for one rule group (about 1,000
# rules). AWS allows 2,000,000, and the text repeats for every firewall that
# uses the group. The counts always cover every rule.
SURICATA_TEXT_LIMIT=200000

log_info() { printf '%s INFO aws_network_firewall_rules %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }
log_error() { printf '%s ERROR aws_network_firewall_rules %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }

CALLER_IDENTITY=$(aws sts get-caller-identity --output json 2>/dev/null)
if [ $? -ne 0 ]; then
    echo "aws sts get-caller-identity failed" >> "$_FAILURE_LOG"
    CALLER_IDENTITY='{"Account":"unknown","Arn":"unknown"}'
fi
ACCOUNT_ID=$(echo "$CALLER_IDENTITY" | jq -r '.Account // "unknown"')
ARN=$(echo "$CALLER_IDENTITY" | jq -r '.Arn // "unknown"')
DATETIME=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

jq -n \
  --arg profile "$PROFILE" --arg region "$REGION" --arg datetime "$DATETIME" \
  --arg account_id "$ACCOUNT_ID" --arg arn "$ARN" \
  '{"metadata": {"profile": $profile, "region": $region, "datetime": $datetime, "account_id": $account_id, "arn": $arn}, "results": []}' \
  > "$OUTPUT_JSON"

_ERR="$(mktemp -t aws_network_firewall_rules_err.XXXXXX)"
firewall_arns=$(aws network-firewall list-firewalls --query 'Firewalls[*].FirewallArn' --output text 2>"$_ERR")
list_exit=$?
if [ $list_exit -ne 0 ] && aws_service_unavailable "$_ERR"; then
    log_info "Network Firewall not in use for this account (not subscribed / not enabled); recording not-enabled status"
    jq '.results += [{"Status": "not-enabled", "Detail": "AWS Network Firewall is not subscribed/enabled for this account"}]' \
      "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"
    rm -f "$_ERR"
elif [ $list_exit -ne 0 ]; then
    echo "aws network-firewall list-firewalls (list) failed (exit=$list_exit)" >> "$_FAILURE_LOG"
    log_error "Failed to list network firewalls"
    rm -f "$_ERR"
else
    rm -f "$_ERR"
    for fw_arn in $(aws_text_list "$firewall_arns"); do
        firewall=$(aws network-firewall describe-firewall --firewall-arn "$fw_arn" --output json 2>/dev/null)
        fw_exit=$?
        if [ $fw_exit -ne 0 ]; then
            echo "aws network-firewall describe-firewall ($fw_arn) failed" >> "$_FAILURE_LOG"
            continue
        fi

        # FirewallEndpoints ties a route to this firewall: the route's target is
        # one of these endpoint IDs. [] means no endpoints yet. null means the
        # endpoints are not in the answer, and FirewallEndpointsReason says why:
        #   no-firewall-status         -- the answer had no FirewallStatus;
        #   transit-gateway-attachment -- the firewall is attached to a transit
        #                                 gateway, so it has no SyncStates. Its
        #                                 attachment is in TransitGatewayAttachment.
        fw_data=$(echo "$firewall" | jq '
            (if .FirewallStatus == null then "no-firewall-status"
             elif .FirewallStatus.SyncStates == null and .Firewall.TransitGatewayId != null then "transit-gateway-attachment"
             else null end) as $endpoints_reason
            | {
            "FirewallArn": .Firewall.FirewallArn,
            "FirewallName": .Firewall.FirewallName,
            "VpcId": .Firewall.VpcId,
            "FirewallPolicyArn": .Firewall.FirewallPolicyArn,
            "DeleteProtection": (.Firewall.DeleteProtection // false),
            "SubnetMappings": [.Firewall.SubnetMappings[]? | {"SubnetId": .SubnetId, "IPAddressType": (.IPAddressType // "IPV4")}],
            "FirewallPolicy": {},
            "FirewallEndpoints": (if $endpoints_reason != null then null else
                [.FirewallStatus.SyncStates // {} | to_entries[] | select(.value.Attachment != null) | {
                    "AvailabilityZone": .key,
                    "EndpointId": .value.Attachment.EndpointId,
                    "SubnetId": .value.Attachment.SubnetId,
                    "Status": .value.Attachment.Status}] end),
            "FirewallEndpointsReason": $endpoints_reason,
            "TransitGatewayId": .Firewall.TransitGatewayId,
            "TransitGatewayAttachment": (.FirewallStatus.TransitGatewayAttachmentSyncState
                | if . == null then null else {
                    "AttachmentId": .AttachmentId,
                    "Status": .TransitGatewayAttachmentStatus} end)
        }')

        policy_arn=$(echo "$firewall" | jq -r '.Firewall.FirewallPolicyArn // empty')
        if [ -n "$policy_arn" ]; then
            policy=$(aws network-firewall describe-firewall-policy --firewall-policy-arn "$policy_arn" --output json 2>/dev/null)
            policy_exit=$?
            if [ $policy_exit -ne 0 ]; then
                echo "aws network-firewall describe-firewall-policy ($policy_arn) failed" >> "$_FAILURE_LOG"
            else
                printf '%s' "$policy" > "$_WORK/policy.json"
                : > "$_WORK/rule_groups.jsonl"
                : > "$_WORK/rule_groups_read"

                rg_arns=$(jq -r '[.FirewallPolicy.StatelessRuleGroupReferences[]?.ResourceArn, .FirewallPolicy.StatefulRuleGroupReferences[]?.ResourceArn] | .[]' "$_WORK/policy.json")
                for rg_arn in $rg_arns; do
                    # A group is AWS-managed when its ARN has "aws-managed" in place
                    # of an account ID. AWS answers describe-rule-group for some of
                    # these groups and rejects it for others with
                    # InvalidRequestException. For a rejected group the metadata is
                    # read instead. The metadata has no rules, so the counts are not
                    # known (RulesCollected metadata-only).
                    managed=false
                    [[ "$rg_arn" == *:aws-managed:* ]] && managed=true
                    aws network-firewall describe-rule-group --rule-group-arn "$rg_arn" --output json > "$_WORK/rule_group.json" 2>"$_WORK/rule_group.err"
                    rg_exit=$?
                    if [ $rg_exit -ne 0 ] && [ "$managed" = true ] && grep -q 'InvalidRequestException' "$_WORK/rule_group.err"; then
                        aws network-firewall describe-rule-group-metadata --rule-group-arn "$rg_arn" --output json > "$_WORK/rule_group.json" 2>/dev/null
                        if [ $? -ne 0 ]; then
                            echo "aws network-firewall describe-rule-group-metadata ($rg_arn) failed" >> "$_FAILURE_LOG"
                            continue
                        fi
                        jq -c --arg arn "$rg_arn" --slurpfile policy "$_WORK/policy.json" '{
                            "RuleGroupArn": .RuleGroupArn,
                            "RuleGroupName": .RuleGroupName,
                            "Type": .Type,
                            "Capacity": .Capacity,
                            "StatefulRuleCount": null,
                            "StatelessRuleCount": null,
                            "StatefulRuleSource": null,
                            "Managed": true,
                            "SourceRuleGroupArn": null,
                            "OverrideAction": ([$policy[0].FirewallPolicy.StatefulRuleGroupReferences[]?
                                                | select(.ResourceArn == $arn) | .Override.Action][0]),
                            "RuleOrder": .StatefulRuleOptions.RuleOrder,
                            "RulesCollected": "metadata-only",
                            "StatefulRuleActionCounts": null,
                            "StatelessRules": null,
                            "StatelessCustomActions": null,
                            "StatefulRules": null,
                            "DomainList": null,
                            "SuricataRules": null,
                            "SuricataRulesOmitted": null,
                            "RuleVariables": null,
                            "ReferenceSets": null
                        }' "$_WORK/rule_group.json" > "$_WORK/rule_group_out.json"
                        if [ $? -ne 0 ]; then
                            echo "could not read the describe-rule-group-metadata answer for $rg_arn" >> "$_FAILURE_LOG"
                            continue
                        fi
                        cat "$_WORK/rule_group_out.json" >> "$_WORK/rule_groups.jsonl"
                        printf '%s\n' "$rg_arn" >> "$_WORK/rule_groups_read"
                        continue
                    fi
                    if [ $rg_exit -ne 0 ]; then
                        echo "aws network-firewall describe-rule-group ($rg_arn) failed" >> "$_FAILURE_LOG"
                        continue
                    fi
                    # A stateful group's rules come from exactly one of three
                    # sources, and before 0.2.0 only the first was counted, so a
                    # group written in Suricata or as a domain list reported 0:
                    #   StatefulRules   -- one rule per entry;
                    #   RulesString     -- Suricata text: one rule per line that
                    #                      is not blank or a # comment, after
                    #                      joining backslash-continued lines;
                    #   RulesSourceList -- a domain allow/deny list: one per
                    #                      domain in Targets (AWS expands each
                    #                      into a rule per TargetType; the
                    #                      count is of domains, not of those).
                    # StatefulRuleSource names which one was counted (null for
                    # a stateless group or a group with no rules source).
                    #
                    # RulesCollected says how much of the rules this entry holds:
                    #   all         -- every rule;
                    #   truncated   -- Suricata text over SURICATA_TEXT_LIMIT.
                    #                  Pass rules are kept first, because they
                    #                  are the allowed paths;
                    #   counts-only -- an AWS-managed group that AWS answered. Its
                    #                  rules belong to AWS, change without notice
                    #                  and can number thousands, so only the
                    #                  count for each action is kept;
                    #   metadata-only -- an AWS-managed group that AWS rejected
                    #                  (above): no rules and no counts;
                    #   not-exposed -- AWS returned no rules source for the
                    #                  group, so both counts are null (not
                    #                  known), not 0.
                    jq -c --arg arn "$rg_arn" --argjson managed "$managed" --argjson limit "$SURICATA_TEXT_LIMIT" --slurpfile policy "$_WORK/policy.json" '
                        (.RuleGroup.RulesSource // {}) as $src
                        | (if $src.StatefulRules != null then "StatefulRules"
                           elif $src.RulesString != null then "RulesString"
                           elif $src.RulesSourceList != null then "RulesSourceList"
                           else null end) as $kind
                        | (if $kind == "RulesString" then
                               [$src.RulesString | gsub("\\\\[ \t]*\r?\n"; " ") | split("\n")[]
                                | gsub("^\\s+|\\s+$"; "") | select(. != "" and (startswith("#") | not))]
                           else [] end) as $lines
                        | ([$lines | to_entries[]
                           | {i: .key, text: .value, action: (.value | split(" ")[0] | split("\t")[0] | ascii_upcase)}]
                        # Spend the limit on pass rules first, then restore the order.
                        | [foreach (map(select(.action == "PASS")) + map(select(.action != "PASS")))[] as $r
                               (0; . + ($r.text | length); . as $used | $r + {kept: ($used <= $limit)})]
                        | sort_by(.i)) as $suricata
                        | (if $kind == null and $src.StatelessRulesAndCustomActions == null then "not-exposed"
                           elif $managed then "counts-only"
                           elif ($suricata | all(.kept) | not) then "truncated"
                           else "all" end) as $collected
                        | ($collected == "all" or $collected == "truncated") as $keep_rules
                        | def by_action: reduce .[] as $a ({"PASS": 0, "DROP": 0, "REJECT": 0, "ALERT": 0, "OTHER": 0};
                              (if $a == "PASS" or $a == "DROP" or $a == "REJECT" or $a == "ALERT" then $a else "OTHER" end) as $key
                              | .[$key] += 1);
                        {
                        "RuleGroupArn": .RuleGroupResponse.RuleGroupArn,
                        "RuleGroupName": .RuleGroupResponse.RuleGroupName,
                        "Type": .RuleGroupResponse.Type,
                        "Capacity": .RuleGroupResponse.Capacity,
                        "StatefulRuleCount": (
                            if $collected == "not-exposed" then null
                            elif $kind == "StatefulRules" then ($src.StatefulRules | length)
                            elif $kind == "RulesString" then ($lines | length)
                            elif $kind == "RulesSourceList" then ($src.RulesSourceList.Targets // [] | length)
                            else 0 end),
                        "StatelessRuleCount": (if $collected == "not-exposed" then null
                            else ($src.StatelessRulesAndCustomActions.StatelessRules | length? // 0) end),
                        "StatefulRuleSource": $kind,
                        "Managed": $managed,
                        "SourceRuleGroupArn": .RuleGroupResponse.SourceMetadata.SourceArn,
                        "OverrideAction": ([$policy[0].FirewallPolicy.StatefulRuleGroupReferences[]?
                                            | select(.ResourceArn == $arn) | .Override.Action][0]),
                        "RuleOrder": .RuleGroup.StatefulRuleOptions.RuleOrder,
                        "RulesCollected": $collected,
                        "StatefulRuleActionCounts": (
                            if $kind == "StatefulRules" then ($src.StatefulRules | map(.Action // "" | ascii_upcase) | by_action)
                            elif $kind == "RulesString" then ($suricata | map(.action) | by_action)
                            elif $kind == "RulesSourceList" then
                                ({"ALLOWLIST": "PASS", "DENYLIST": "DROP", "REJECTLIST": "REJECT", "ALERTLIST": "ALERT"}
                                 [$src.RulesSourceList.GeneratedRulesType // ""] // "OTHER") as $action
                                | ($src.RulesSourceList.Targets // [] | map($action) | by_action)
                            else null end),
                        "StatelessRules": (if $keep_rules then $src.StatelessRulesAndCustomActions.StatelessRules else null end),
                        "StatelessCustomActions": (if $keep_rules then $src.StatelessRulesAndCustomActions.CustomActions else null end),
                        "StatefulRules": (if $keep_rules then $src.StatefulRules else null end),
                        "DomainList": (if $keep_rules then $src.RulesSourceList else null end),
                        "SuricataRules": (if $keep_rules and $kind == "RulesString" then [$suricata[] | select(.kept) | .text] else null end),
                        "SuricataRulesOmitted": (if $keep_rules and $kind == "RulesString" then
                            [$suricata[] | select(.kept | not) | .action] | by_action
                            else null end),
                        "RuleVariables": .RuleGroup.RuleVariables,
                        "ReferenceSets": .RuleGroup.ReferenceSets
                    }' "$_WORK/rule_group.json" > "$_WORK/rule_group_out.json"
                    if [ $? -ne 0 ]; then
                        echo "could not read the describe-rule-group answer for $rg_arn" >> "$_FAILURE_LOG"
                        continue
                    fi
                    cat "$_WORK/rule_group_out.json" >> "$_WORK/rule_groups.jsonl"
                    printf '%s\n' "$rg_arn" >> "$_WORK/rule_groups_read"
                done

                # RuleGroups holds only the groups that could be read, and is
                # absent when there are none. The two reference lists hold every
                # group the policy uses, so a group that failed is visible.
                jq --slurpfile groups "$_WORK/rule_groups.jsonl" --rawfile read "$_WORK/rule_groups_read" '
                    ($read | split("\n")) as $read_arns
                    | def was_read: .ResourceArn as $a | ($read_arns | index($a)) != null;
                    {
                    "StatelessDefaultActions": (.FirewallPolicy.StatelessDefaultActions // []),
                    "StatelessFragmentDefaultActions": (.FirewallPolicy.StatelessFragmentDefaultActions // []),
                    "StatefulDefaultActions": (.FirewallPolicy.StatefulDefaultActions // []),
                    "StatefulEngineOptions": (.FirewallPolicy.StatefulEngineOptions // {}),
                    "StatelessRuleGroups": [.FirewallPolicy.StatelessRuleGroupReferences[]?.ResourceArn],
                    "StatefulRuleGroups": [.FirewallPolicy.StatefulRuleGroupReferences[]?.ResourceArn]
                    }
                    + (if ($groups | length) > 0 then {"RuleGroups": $groups} else {} end)
                    + {
                    "StatelessRuleGroupReferences": [.FirewallPolicy.StatelessRuleGroupReferences[]?
                        | {"ResourceArn": .ResourceArn, "Priority": .Priority, "RuleGroupRead": was_read}],
                    "StatefulRuleGroupReferences": [.FirewallPolicy.StatefulRuleGroupReferences[]?
                        | {"ResourceArn": .ResourceArn, "Priority": .Priority, "OverrideAction": .Override.Action, "RuleGroupRead": was_read}],
                    "StatelessCustomActions": .FirewallPolicy.StatelessCustomActions,
                    "PolicyVariables": .FirewallPolicy.PolicyVariables
                }' "$_WORK/policy.json" > "$_WORK/policy_out.json" || {
                    aws_report_render_failed "could not build the evidence for $policy_arn"
                    exit 1
                }
                fw_data=$(printf '%s' "$fw_data" | jq --slurpfile p "$_WORK/policy_out.json" '.FirewallPolicy = $p[0]')
            fi
        fi

        printf '%s' "$fw_data" | jq --slurpfile data /dev/stdin '.results += $data' "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" && mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON" || {
            aws_report_render_failed "could not add $fw_arn to $OUTPUT_JSON"
            exit 1
        }
    done
fi

aws_finish

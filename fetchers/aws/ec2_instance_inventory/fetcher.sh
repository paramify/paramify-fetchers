#!/bin/bash
# Lists EC2 instances with their state, type, platform, network, boot and metadata
# service configuration, and the AMI each one was launched from, as an inventory
# of compute resources in the target region.
# Output: $EVIDENCE_DIR/aws_ec2_instance_inventory.json
# Optional env (else the AWS CLI ambient identity/region): AWS_PROFILE, AWS_DEFAULT_REGION
# Required tools: aws, jq

set -o pipefail

[ -f .env ] && { set -a; . .env; set +a; }

OUTPUT_DIR="${EVIDENCE_DIR:-./evidence}"
mkdir -p "$OUTPUT_DIR"

source "$(dirname "$0")/../_shared/aws.sh"

_TARGET_ID="$(aws_target_id "$REGION")"
OUTPUT_JSON="$OUTPUT_DIR/aws_ec2_instance_inventory_${_TARGET_ID}.json"
_FETCHER_TMP_JSON="$(mktemp -t aws_ec2_instance_inventory.XXXXXX.json)"
_FAILURE_LOG="$(mktemp -t aws_ec2_instance_inventory_fail.XXXXXX)"
trap 'rm -f "$_FETCHER_TMP_JSON" "$_FAILURE_LOG" "$_AWS_ERR_LOG"' EXIT

log_info()  { printf '%s INFO  aws_ec2_instance_inventory %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }
log_error() { printf '%s ERROR aws_ec2_instance_inventory %s\n' "$(date -u +'%Y-%m-%d %H:%M:%S')" "$*" >&2; }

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
  '{"metadata":{"profile":$profile,"region":$region,"datetime":$datetime,"account_id":$account_id,"arn":$arn},"results":{"instances":[],"summary":{}}}' \
  > "$OUTPUT_JSON"

log_info "Collecting EC2 instance inventory"

instances_read=true
# Flatten reservations: each reservation holds one or more instances.
instances=$(aws ec2 describe-instances \
    --query 'Reservations[*].Instances[*].{InstanceId:InstanceId,InstanceType:InstanceType,State:State.Name,Platform:Platform,PlatformDetails:PlatformDetails,LaunchTime:LaunchTime,SubnetId:SubnetId,VpcId:VpcId,PrivateIpAddress:PrivateIpAddress,PublicIpAddress:PublicIpAddress,Tags:Tags,ImageId:ImageId,BootMode:BootMode,CurrentInstanceBootMode:CurrentInstanceBootMode,TpmSupport:TpmSupport,MetadataOptions:MetadataOptions}' \
    --output json 2>/dev/null)
if [ $? -ne 0 ]; then
    instances_read=false
    echo "aws ec2 describe-instances failed" >> "$_FAILURE_LOG"
    instances='[[]]'
fi

# Flatten the outer reservation grouping (array-of-arrays → flat array).
instances_flat=$(echo "$instances" | jq '[.[] | .[]]')

total_count=$(echo "$instances_flat" | jq 'length')
running_count=$(echo "$instances_flat" | jq '[.[] | select(.State == "running")] | length')
stopped_count=$(echo "$instances_flat" | jq '[.[] | select(.State == "stopped")] | length')

_INSTANCES_JSON="$(mktemp -t aws_ec2_instances.XXXXXX.json)"
_IMAGES_JSON="$(mktemp -t aws_ec2_images.XXXXXX.json)"
_UNREAD_IMAGE_IDS="$(mktemp -t aws_ec2_unread_images.XXXXXX)"
trap 'rm -f "$_FETCHER_TMP_JSON" "$_FAILURE_LOG" "$_AWS_ERR_LOG" "$_INSTANCES_JSON" "$_IMAGES_JSON" "$_UNREAD_IMAGE_IDS"' EXIT
printf '%s' "$instances_flat" > "$_INSTANCES_JSON"

# Read each distinct AMI, 100 in a call. The IDs go in a filter, not --image-ids:
# one ID that no longer exists fails an --image-ids call with
# InvalidAMIID.NotFound, but is only absent from the answer to a filter. Without
# the two --include flags, a deprecated or disabled AMI is absent too.
while read -r batch; do
    [ -z "$batch" ] && continue
    images=$(aws ec2 describe-images --include-deprecated --include-disabled \
        --filters "Name=image-id,Values=$batch" \
        --query 'Images[*].{ImageId:ImageId,Name:Name,OwnerId:OwnerId,ImageOwnerAlias:ImageOwnerAlias,CreationDate:CreationDate,DeprecationTime:DeprecationTime,Public:Public,State:State}' \
        --output json 2>/dev/null)
    ec=$?
    if [ $ec -ne 0 ] || ! printf '%s' "$images" | jq -e 'type == "array"' >/dev/null 2>&1; then
        echo "aws ec2 describe-images failed (exit=$ec)" >> "$_FAILURE_LOG"
        printf '%s\n' "$batch" >> "$_UNREAD_IMAGE_IDS"
        continue
    fi
    printf '%s\n' "$images" >> "$_IMAGES_JSON"
done < <(jq -r '[.[].ImageId | values] | unique | range(0; length; 100) as $i | .[$i:$i + 100] | join(",")' "$_INSTANCES_JSON")

# ImageStatus tells an AMI that AWS did not return (not_found) from one whose
# read failed (read_failed). Both have null details.
jq --slurpfile instances "$_INSTANCES_JSON" \
   --slurpfile image_pages "$_IMAGES_JSON" \
   --rawfile unread_image_ids "$_UNREAD_IMAGE_IDS" \
   --argjson instances_read "$instances_read" \
   --arg total   "$total_count" \
   --arg running "$running_count" \
   --arg stopped "$stopped_count" \
   '($image_pages | add // [] | map({key: .ImageId, value: .}) | from_entries) as $found
   | ($unread_image_ids | split("[,\n]"; null) | map({key: ., value: true}) | from_entries) as $unread
   | def image($id):
         {ImageId: $id,
          ImageStatus: (if $id == null then null elif $found[$id] then "found"
                        elif $unread[$id] then "read_failed" else "not_found" end)}
         + (($found[$id // ""] // {}) | {Name, OwnerId, ImageOwnerAlias, CreationDate, DeprecationTime, Public, State});
   .results = {
       "instances": [($instances[0] // [])[]
           | image(.ImageId) as $image
           | . + {ImageStatus: $image.ImageStatus, ImageName: $image.Name,
                  ImageOwnerId: $image.OwnerId, ImageOwnerAlias: $image.ImageOwnerAlias}],
       "images": (if $instances_read
                  then [[($instances[0] // [])[].ImageId | values] | unique[] | image(.)]
                  else null end),
       "summary": {
         "total_instances":   ($total   | tonumber),
         "running_instances": ($running | tonumber),
         "stopped_instances": ($stopped | tonumber)
       }
   }' "$OUTPUT_JSON" > "$_FETCHER_TMP_JSON" || {
    log_error "Failed to render the evidence JSON"
    aws_report_render_failed "could not render $OUTPUT_JSON from the collected EC2 responses"
    exit 1
}
mv "$_FETCHER_TMP_JSON" "$OUTPUT_JSON"

log_info "Evidence saved to $OUTPUT_JSON (total: $total_count, running: $running_count, stopped: $stopped_count)"

aws_finish

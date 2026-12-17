#!/usr/bin/env bash
# Pull the lab's CloudTrail evidence: who did what, per agent identity.
# Management events (AssumeRole, IssueWorkloadIdentityContext) come from event
# history; S3 object reads come from the lab trail. Allow ~15 minutes of delay.
source "$(dirname "$0")/lib.sh"
EV="$OUT/evidence"; rm -rf "$EV"; mkdir -p "$EV/s3"
START=$(date -u -v-6H +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d '6 hours ago' +%Y-%m-%dT%H:%M:%SZ)

step "CloudTrail: role sessions and identity issuance"
for e in AssumeRole IssueWorkloadIdentityContext GetWebIdentityToken; do
  aws cloudtrail lookup-events --start-time "$START" \
    --lookup-attributes AttributeKey=EventName,AttributeValue=$e --output json > "$EV/$e.json"
done
aws cloudtrail lookup-events --start-time "$START" \
  --lookup-attributes AttributeKey=EventName,AttributeValue=AssumeRoleForPodIdentity --output json > "$EV/AssumeRoleForPodIdentity.json"
python3 "$ROOT/app/trail_report.py" "$EV"/*.json | grep -E 'time \(UTC\)|awi-lab-agents-role|agents/|sandbox/|AccessDenied' || true

step "CloudTrail: S3 object reads in the lab buckets"
aws s3 cp "s3://$(trail_bucket)/" "$EV/s3/" --recursive --quiet --exclude '*' --include '*CloudTrail/*.json.gz'
files=$(find "$EV/s3" -name '*.json.gz' | sort)
[[ -n "$files" ]] && python3 "$ROOT/app/trail_report.py" $files || info "no S3 data events delivered yet; try again in a few minutes"

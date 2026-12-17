#!/usr/bin/env bash
# Lab 3: a bucket policy that only payments-agent's identity can read through.
source "$(dirname "$0")/lib.sh"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
B=$(sensitive_bucket)

step "Lab 3: least privilege per agent, same role"
render sensitive-bucket-policy.json > "$TMP/bucket.json"
aws s3api put-bucket-policy --bucket "$B" --policy "file://$TMP/bucket.json"
info "Bucket policy: deny s3:GetObject unless"
info "  aws:OriginIdentity/Subject = $(spiffe_id "$NS" payments-agent)"
info "  aws:OriginIdentity/Issuer  = $(state_get PROVIDER_ARN)"
sleep 10
echo
read_table "$NS" "$B" payroll.csv "${AGENTS[@]}"
echo
info "And me, the account administrator, from my laptop:"
if aws s3 cp "s3://$B/payroll.csv" - >/dev/null 2>&1; then r=ALLOWED; else r=DENIED; fi
printf '   %-16s s3://%s/payroll.csv  →  %s\n' "admin (laptop)" "$B" "$r"
info "The Deny applies to every principal without that identity, administrators included."

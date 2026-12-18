#!/usr/bin/env bash
# Lab 7: two questions a reader asked about labs 3 and 4.
#   A. If one agent's credentials are stolen and replayed somewhere else, does
#      the bucket policy still stop them?
#   B. When the kill switch flips, what happens to credentials and tokens the
#      agent was already given?
# Run after labs 2 to 4. Copied credentials and tokens stay in a private temp
# folder that is deleted on exit, and are never printed.
source "$(dirname "$0")/lib.sh"
TMP=$(mktemp -d); chmod 700 "$TMP"; trap 'rm -rf "$TMP"' EXIT
umask 077
B=$(sensitive_bucket); D=$(docs_bucket)
PAY=$(spiffe_id "$NS" payments-agent)
PROVIDER_ARN=$(state_get PROVIDER_ARN)
[[ -n "$PROVIDER_ARN" ]] || die "no workload identity provider in $STATE: run labs 2 to 4 first"
VERIFY=(uv run --quiet --no-project --with 'pyjwt[crypto]==2.10.1' python3 "$ROOT/app/verify_jwt.py")

# What an attacker with a shell in the pod could take: the pod's live AWS session.
steal() {  # steal <agent> <file>
  in_pod "$NS" "$1" "aws configure export-credentials --format env-no-export" > "$2" 2>/dev/null ||
    die "could not export $1's credentials"
  [[ $(grep -cE '^AWS_(ACCESS_KEY_ID|SECRET_ACCESS_KEY|SESSION_TOKEN)=' "$2") == 3 ]] ||
    die "export of $1's credentials is incomplete"
}
expires() { grep -E '^AWS_CREDENTIAL_EXPIRATION=' "$1" | cut -d= -f2- || echo "unknown"; }

# Load copied credentials into the environment. Used in the pod and on the laptop.
LOAD='while IFS= read -r l; do case "$l" in AWS_ACCESS_KEY_ID=*|AWS_SECRET_ACCESS_KEY=*|AWS_SESSION_TOKEN=*) export "${l%%=*}=${l#*=}";; esac; done'

replay_in_pod() {  # replay_in_pod <agent> <creds-file> <bucket> <key>
  local out rc=0  # environment credentials come first, ahead of the pod's own
  out=$(kubectl -n "$NS" exec -i "deploy/$1" -- sh -c \
        "$LOAD; aws s3api get-object --bucket \"\$0\" --key \"\$1\" $GET_OBJECT_OPTS 2>&1 >/dev/null" \
        "$3" "$4" < "$2" 2>/dev/null) || rc=$?
  read_result "$rc" "$out"
}
replay_local() {  # replay_local <creds-file> <bucket> <key>
  local out rc=0
  # shellcheck disable=SC2086
  out=$( (unset AWS_PROFILE AWS_DEFAULT_PROFILE; eval "$LOAD" < "$1"
          aws s3api get-object --bucket "$2" --key "$3" $GET_OBJECT_OPTS 2>&1 >/dev/null) ) || rc=$?
  read_result "$rc" "$out"
}
new_token() {  # new_token <agent>: can the agent still get a token? The token is discarded.
  local out rc=0
  out=$(in_pod "$NS" "$1" "aws sts get-web-identity-token --token-type JWT_SVID --signing-algorithm RS256 --audience $AUDIENCE --duration-seconds 300 2>&1 >/dev/null" 2>/dev/null) || rc=$?
  [[ $rc == 0 ]] && echo ISSUED || read_result "$rc" "$out"
}
row() { printf '   %-50s →  %s\n' "$1" "$2"; }

step "Lab 7: stolen credentials and the kill switch"
info "Starting from the end of labs 3 and 4: payroll is readable only as payments-agent,"
info "and rogue-agent is quarantined."
render sensitive-bucket-policy.json > "$TMP/bucket.json"
aws s3api put-bucket-policy --bucket "$B" --policy "file://$TMP/bucket.json"
render kill-switch.json > "$TMP/kill-rogue.json"
aws iam put-role-policy --role-name "$ROLE" --policy-name quarantine-rogue-agent --policy-document "file://$TMP/kill-rogue.json"
for p in quarantine-payments-agent revoke-payments-sessions; do
  aws iam delete-role-policy --role-name "$ROLE" --policy-name "$p" 2>/dev/null || true
done
sleep 15
row "payments-agent, its own pod, payroll"       "$(try_read "$NS" payments-agent "$B" payroll.csv)"
row "rogue-agent, its own pod, payroll"          "$(try_read "$NS" rogue-agent "$B" payroll.csv)"
row "rogue-agent, its own pod, handbook"         "$(try_read "$NS" rogue-agent "$D" handbook.txt)"

# --- Part A: replay -------------------------------------------------------------
step "Lab 7a: replaying payments-agent's stolen session"
steal payments-agent "$TMP/pay.env"
info "Copied payments-agent's AWS session out of its pod (not printed). It expires $(expires "$TMP/pay.env")."
echo
row "stolen session, inside rogue-agent's pod"    "$(replay_in_pod rogue-agent "$TMP/pay.env" "$B" payroll.csv)"
row "stolen session, on my laptop"                "$(replay_local "$TMP/pay.env" "$B" payroll.csv)"
info "The SPIFFE ID is part of the session, not of the place the call comes from."
info "rogue-agent is quarantined, but these aren't its credentials."

echo
info "Narrowing where: an S3 gateway endpoint in the cluster's VPC, and aws:SourceVpce in the bucket policy"
VPC=$(aws eks describe-cluster --name "$CLUSTER" --query cluster.resourcesVpcConfig.vpcId --output text)
VPCE=$(state_get VPCE_ID)
if [[ -z "$VPCE" ]] || ! aws ec2 describe-vpc-endpoints --vpc-endpoint-ids "$VPCE" \
     --query "VpcEndpoints[?State=='available'].VpcEndpointId" --output text 2>/dev/null | grep -q vpce-; then
  RTS=$(aws ec2 describe-route-tables --filters "Name=vpc-id,Values=$VPC" --query 'RouteTables[].RouteTableId' --output text)
  # shellcheck disable=SC2086
  VPCE=$(aws ec2 create-vpc-endpoint --vpc-id "$VPC" --vpc-endpoint-type Gateway \
           --service-name "com.amazonaws.$AWS_REGION.s3" --route-table-ids $RTS \
           --tag-specifications "ResourceType=vpc-endpoint,Tags=[{Key=purpose,Value=medium-lab},{Key=project,Value=awi-lab}]" \
           --query VpcEndpoint.VpcEndpointId --output text)
  state_set VPCE_ID "$VPCE"
fi
for _ in $(seq 1 30); do
  [[ $(aws ec2 describe-vpc-endpoints --vpc-endpoint-ids "$VPCE" --query 'VpcEndpoints[0].State' --output text) == available ]] && break
  sleep 5
done
info "  endpoint $VPCE is available"
render sensitive-bucket-policy-vpce.json > "$TMP/bucket-vpce.json"
aws s3api put-bucket-policy --bucket "$B" --policy "file://$TMP/bucket-vpce.json"
info "  bucket policy: also deny s3:GetObject unless aws:SourceVpce = $VPCE"
sleep 20
echo
row "payments-agent, its own pod"                 "$(try_read "$NS" payments-agent "$B" payroll.csv)"
row "stolen session, inside rogue-agent's pod"    "$(replay_in_pod rogue-agent "$TMP/pay.env" "$B" payroll.csv)"
row "stolen session, on my laptop"                "$(replay_local "$TMP/pay.env" "$B" payroll.csv)"
info "aws:SourceVpce narrows where a stolen session works: inside this VPC, not which pod."

# --- Part B: the kill switch and what was already issued -------------------------
step "Lab 7b: what a kill switch does to credentials and tokens already issued"
ISSUER=$(aws iam get-workload-identity-provider --workload-identity-provider-arn "$PROVIDER_ARN" --output json | jq -r '[.. | objects | .OidcIssuerUri? // empty] | first')
[[ -n "$ISSUER" && "$ISSUER" != null ]] || die "provider has no OIDC issuer URI"
steal payments-agent "$TMP/before.env"
in_pod "$NS" payments-agent "aws sts get-web-identity-token --token-type JWT_SVID --signing-algorithm RS256 --audience $AUDIENCE --duration-seconds 300 --query WebIdentityToken --output text" > "$TMP/before.jwt" 2>/dev/null
EXP=$(python3 "$ROOT/app/jwt_claim.py" exp < "$TMP/before.jwt")
[[ "$EXP" =~ ^[0-9]+$ ]] || die "payments-agent got no token before the switch"
info "Issued before the switch (not printed): payments-agent's AWS session, and a 5-minute token for $AUDIENCE"
row "session issued before, replayed, handbook"   "$(replay_in_pod rogue-agent "$TMP/before.env" "$D" handbook.txt)"

echo
render kill-switch.json | sed "s|$(spiffe_id "$NS" rogue-agent)|$PAY|" > "$TMP/kill-pay.json"
aws iam put-role-policy --role-name "$ROLE" --policy-name quarantine-payments-agent --policy-document "file://$TMP/kill-pay.json"
info "Kill switch on: Deny * when aws:OriginIdentity/Subject = $PAY"
sleep 15
row "payments-agent, its own pod, handbook"      "$(try_read "$NS" payments-agent "$D" handbook.txt)"
row "session issued before, replayed, handbook"   "$(replay_in_pod rogue-agent "$TMP/before.env" "$D" handbook.txt)"
row "payments-agent asks for a new token"         "$(new_token payments-agent)"
LEFT=$(( EXP - $(date +%s) ))
row "token issued before, at the outside API"     "$("${VERIFY[@]}" --issuer "$ISSUER" --audience "$AUDIENCE" --allow-sub "$PAY" --token-file "$TMP/before.jwt" || true) (expires in ${LEFT}s)"
row "same token, API blocks payments-agent"       "$("${VERIFY[@]}" --issuer "$ISSUER" --audience "$AUDIENCE" --allow-sub "$PAY" --deny-sub "$PAY" --token-file "$TMP/before.jwt" || true)"
info "AWS checks the Deny on every request, so sessions issued before it stop working."
info "A token already handed to an outside API is out of AWS's reach until it expires."

echo
info "Recovering: revoke the old sessions instead of quarantining the agent"
CUTOFF=$(date -u +%Y-%m-%dT%H:%M:%SZ)
render revoke-sessions.json | sed "s|__ISSUED_BEFORE__|$CUTOFF|" > "$TMP/revoke.json"
aws iam put-role-policy --role-name "$ROLE" --policy-name revoke-payments-sessions --policy-document "file://$TMP/revoke.json"
aws iam delete-role-policy --role-name "$ROLE" --policy-name quarantine-payments-agent
info "  Deny * when Subject = payments-agent and aws:TokenIssueTime < $CUTOFF; kill switch off"
sleep 15
info "  restarting payments-agent so it gets a new session"
rollout "$NS" payments-agent
sleep 10
row "payments-agent, new pod, handbook"           "$(try_read "$NS" payments-agent "$D" handbook.txt)"
row "session issued before, replayed, handbook"   "$(replay_in_pod rogue-agent "$TMP/before.env" "$D" handbook.txt)"
info "The agent is back; the stolen session stays dead even after the kill switch is off."
info "The bucket policy keeps the VPC endpoint condition; cleanup removes it with the bucket."

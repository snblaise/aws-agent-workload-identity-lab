#!/usr/bin/env bash
# Lab 8: trim the shared role to what each agent actually does.
# A reader pointed out that the shared role still holds every agent's permissions
# combined, so each agent's limits depend on identity conditions staying right.
# This lab records each agent's real calls in CloudTrail, rebuilds the role's policy
# from them (first as one union, then one statement per agent identity), and tests
# what each version allows and what breaks.
# Run after lab 2. About 20 minutes, mostly waiting for CloudTrail.
source "$(dirname "$0")/lib.sh"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
S=$(sensitive_bucket); D=$(docs_bucket); LNS=sandbox; L=payments-agent
PROVIDER_ARN=$(state_get PROVIDER_ARN); TEMPLATE_ARN=$(state_get TEMPLATE_ARN)
[[ -n "$PROVIDER_ARN" && -n "$TEMPLATE_ARN" ]] || die "no workload identity provider in $STATE: run lab 2 first"
ROLE_ARN=$(aws iam get-role --role-name "$ROLE" --query Role.Arn --output text)
L8="$OUT/lab8"; rm -rf "$L8"; mkdir -p "$L8/s3"
USAGE=(python3 "$ROOT/app/usage_policy.py" --role "$ROLE")
row() { printf '   %-44s →  %s\n' "$1" "$2"; }

association() {  # association <ns> <sa> [workload-identity-config]: create once, print its ID
  local id
  id=$(aws eks list-pod-identity-associations --cluster-name "$CLUSTER" --namespace "$1" --service-account "$2" \
         --query 'associations[0].associationId' --output text)
  if [[ "$id" == None || -z "$id" ]]; then
    local wi=(); [[ -n "${3:-}" ]] && wi=(--workload-identity-config "$3")
    id=$(aws eks create-pod-identity-association --cluster-name "$CLUSTER" --namespace "$1" --service-account "$2" \
           --role-arn "$ROLE_ARN" --tags purpose=medium-lab,project=awi-lab ${wi[@]+"${wi[@]}"} \
           --query association.associationId --output text)
  fi
  echo "$id"
}

check_all() {
  row "research-agent: handbook"                   "$(try_read "$NS" research-agent "$D" handbook.txt)"
  row "research-agent: payroll"                    "$(try_read "$NS" research-agent "$S" payroll.csv)"
  row "research-agent: a new doc, faq.txt"         "$(try_read "$NS" research-agent "$D" faq.txt)"
  row "payments-agent: payroll"                    "$(try_read "$NS" payments-agent "$S" payroll.csv)"
  row "payments-agent: token for the outside API"  "$(try_token "$NS" payments-agent)"
  row "payments-agent: list the payroll bucket"    "$(try_list "$NS" payments-agent "$S")"
  row "rogue-agent: handbook"                      "$(try_read "$NS" rogue-agent "$D" handbook.txt)"
  row "rogue-agent: payroll"                       "$(try_read "$NS" rogue-agent "$S" payroll.csv)"
  row "rogue-agent: token for the outside API"     "$(try_token "$NS" rogue-agent)"
  row "look-alike (sandbox/payments-agent): handbook" "$(try_read "$LNS" "$L" "$D" handbook.txt)"
  row "plain-agent (no identity): handbook"        "$(try_read "$NS" plain-agent "$D" handbook.txt)"
}

step "Lab 8: the shared role is every agent's permissions combined"
info "Setting up: the broad role from the start of the lab, no bucket policy, no Deny statements,"
info "a new file in the docs bucket, and two outsiders on the same role."
render agents-role-permissions.json > "$TMP/perms.json"
aws iam put-role-policy --role-name "$ROLE" --policy-name lab-permissions --policy-document "file://$TMP/perms.json"
for p in $(aws iam list-role-policies --role-name "$ROLE" --query PolicyNames --output text); do
  [[ "$p" == lab-permissions ]] || aws iam delete-role-policy --role-name "$ROLE" --policy-name "$p"
done
aws s3api delete-bucket-policy --bucket "$S" 2>/dev/null || true
echo "Frequently asked questions (lab data)" | aws s3 cp - "s3://$D/faq.txt" --quiet
kubectl apply -f "$ROOT/k8s/plain-agent.yaml" >/dev/null
state_set ASSOC_plain_agent "$(association "$NS" plain-agent)"
kubectl apply -f "$ROOT/k8s/lookalike.yaml" >/dev/null
state_set ASSOC_lookalike "$(association "$LNS" "$L" "enabled=true,templateArn=$TEMPLATE_ARN,providerArn=$PROVIDER_ARN")"
sleep 20   # let EKS register new associations before the pods start
rollout "$NS" plain-agent
rollout "$LNS" "$L"
if [[ "$(try_read "$LNS" "$L" "$D" handbook.txt)" == "NO CREDENTIALS" ]]; then
  info "The look-alike gets no identity (lab 5 narrowed the attestation policy). Restoring the original."
  render attestation-policy.json > "$TMP/att.json"
  aws iam put-workload-identity-template-attestation-policy --workload-identity-template-arn "$TEMPLATE_ARN" --attestation-policy "file://$TMP/att.json"
  sleep 180; rollout "$LNS" "$L"
fi
sleep 15
info "  plain-agent:  same role, no workload identity"
info "  look-alike:   same role, its own identity ($(spiffe_id "$LNS" "$L" | sed 's|.*/ns/|.../ns/|'))"
echo
info "Before: the broad role (s3:GetObject and s3:ListBucket on both buckets, plus tokens)"
check_all

# --- Watch the agents work --------------------------------------------------------
step "Lab 8: recording what each agent actually does"
# CloudTrail times have one-second resolution: leave a gap so no "before" call lands in the window.
sleep 3; T0=$(date -u +%Y-%m-%dT%H:%M:%SZ); sleep 2
for _ in 1 2 3; do
  try_read "$NS" research-agent "$D" handbook.txt >/dev/null
  try_read "$NS" payments-agent "$S" payroll.csv >/dev/null
  try_read "$NS" rogue-agent "$D" handbook.txt >/dev/null
done
try_read "$NS" payments-agent "$D" handbook.txt >/dev/null
try_token "$NS" payments-agent >/dev/null; try_token "$NS" payments-agent >/dev/null
info "Since $T0, each agent did its normal job:"
info "  research-agent read the handbook; payments-agent read payroll and the handbook"
info "  and asked for API tokens; rogue-agent read the handbook."
REQ=()
for a in research-agent payments-agent rogue-agent; do REQ+=(--require "s3:GetObject@$(spiffe_id "$NS" "$a")"); done
REQ+=(--require "sts:GetWebIdentityToken@$(spiffe_id "$NS" payments-agent)")
fetch() {
  aws s3 cp "s3://$(trail_bucket)/" "$L8/s3/" --recursive --quiet --exclude '*' --include '*CloudTrail/*.json.gz'
  aws cloudtrail lookup-events --start-time "$T0" --output json \
    --lookup-attributes AttributeKey=EventName,AttributeValue=GetWebIdentityToken > "$L8/sts.json"
}
files() { find "$L8/s3" -name '*.json.gz' | sort; echo "$L8/sts.json"; }
info "Waiting for CloudTrail to deliver those calls (usually 5 to 15 minutes)..."
ready=no
for _ in $(seq 1 25); do
  fetch
  # shellcheck disable=SC2046
  if msg=$("${USAGE[@]}" --since "$T0" "${REQ[@]}" $(files)); then ready=yes; break; fi
  info "  $msg"; sleep 60
done
[[ $ready == yes ]] || die "CloudTrail hasn't delivered the calls yet; re-run lab 8 later"
sleep 60; fetch   # one more round, for calls that landed in the next log file
echo
info "What CloudTrail recorded, per agent identity:"
# shellcheck disable=SC2046
"${USAGE[@]}" --since "$T0" --issuer "$PROVIDER_ARN" --union-out "$L8/union.json" --per-agent-out "$L8/per-agent.json" --summary $(files)

# --- Trim to the union ------------------------------------------------------------
step "Lab 8: trim the role to the union of what was used"
aws iam put-role-policy --role-name "$ROLE" --policy-name lab-permissions --policy-document "file://$L8/union.json"
info "Role policy: $(jq '.Statement | length' "$L8/union.json") statements, only the actions and objects used. No identity conditions."
sleep 15
check_all
info "Unused permissions are gone. But the union is still every agent combined:"
info "research-agent can read payroll because payments-agent does."

# --- One statement per agent ------------------------------------------------------
step "Lab 8: one Allow statement per agent identity"
aws iam put-role-policy --role-name "$ROLE" --policy-name lab-permissions --policy-document "file://$L8/per-agent.json"
info "Role policy: $(jq '.Statement | length' "$L8/per-agent.json") statements, each with aws:OriginIdentity/Subject and /Issuer."
info "Still no bucket policy and no Deny anywhere."
sleep 15
check_all
info "Each agent can do its own job and nothing else, with the role alone."
info "Sessions with no identity, or someone else's, match no statement and get nothing."
info "The new file breaks: no agent read it while CloudTrail was watching."

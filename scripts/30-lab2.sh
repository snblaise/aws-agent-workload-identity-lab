#!/usr/bin/env bash
# Lab 2: give each agent its own identity: a provider, a template, and
# workload identity turned on for each pod's association.
source "$(dirname "$0")/lib.sh"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

step "Lab 2: give every agent a name"

PROVIDER_ARN=$(state_get PROVIDER_ARN)
if [[ -z "$PROVIDER_ARN" ]]; then
  aws iam create-workload-identity-provider --provider-name "$PROVIDER" --scheme SPIFFE \
    --workload-identity-domain "$TRUST_DOMAIN" --description "Lab: agent identities" \
    --tags "${TAG_ARGS[@]}" > "$OUT/provider.json"
  PROVIDER_ARN=$(jq -r '[.. | objects | .Arn? // empty] | first' "$OUT/provider.json")
  state_set PROVIDER_ARN "$PROVIDER_ARN"
fi
info "Provider:  $PROVIDER_ARN"
info "           trust domain $TRUST_DOMAIN"

PATTERN='{aws:RequestedRegion}/eks/{aws:WorkloadAttestation/aws/eks/ClusterName}/ns/{aws:WorkloadAttestation/aws/eks/Namespace}/sa/{aws:WorkloadAttestation/aws/eks/ServiceAccount}'
TEMPLATE_ARN=$(state_get TEMPLATE_ARN)
if [[ -z "$TEMPLATE_ARN" ]]; then
  render attestation-policy.json > "$TMP/attestation.json"
  aws iam create-workload-identity-template --name "$TEMPLATE" --resource-scope ACCOUNT \
    --workload-identity-provider-arn "$PROVIDER_ARN" --path-prefix "$PATH_PREFIX" \
    --path-pattern "$PATTERN" --attestation-policy "file://$TMP/attestation.json" \
    --tags "${TAG_ARGS[@]}" > "$OUT/template.json"
  TEMPLATE_ARN=$(jq -r '[.. | objects | .Arn? // empty] | first' "$OUT/template.json")
  state_set TEMPLATE_ARN "$TEMPLATE_ARN"
fi
info "Template:  $TEMPLATE_ARN"
info "           path  $PATH_PREFIX/$PATTERN"

echo
info "Turning on workload identity for each agent's Pod Identity association"
for a in "${AGENTS[@]}"; do
  aws eks update-pod-identity-association --cluster-name "$CLUSTER" \
    --association-id "$(state_get "ASSOC_${a//-/_}")" \
    --workload-identity-config "enabled=true,templateArn=$TEMPLATE_ARN,providerArn=$PROVIDER_ARN" >/dev/null
  info "  $a ✓"
done
info "Identity is applied when a pod starts, so restart the agents"
rollout "$NS" "${AGENTS[@]}"

echo
info "Each agent's identity, read from a token it requests (the token itself is never printed):"
for a in "${AGENTS[@]}"; do
  sub=$(in_pod "$NS" "$a" "aws sts get-web-identity-token --token-type JWT_SVID --signing-algorithm RS256 --audience $AUDIENCE --duration-seconds 60 --query WebIdentityToken --output text" \
        | python3 "$ROOT/app/jwt_claim.py" sub)
  printf '   %-16s %s\n' "$a" "$sub"
done
echo
info "Can each agent read the payroll file?"
read_table "$NS" "$(sensitive_bucket)" payroll.csv "${AGENTS[@]}"
info "Still all allowed: a name changes nothing until a policy uses it."

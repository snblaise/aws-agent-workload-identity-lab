#!/usr/bin/env bash
# Lab 5: a look-alike pod copies payments-agent's service account name and role,
# but runs in another namespace.
source "$(dirname "$0")/lib.sh"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
LNS=sandbox; L=payments-agent
ROLE_ARN=$(aws iam get-role --role-name "$ROLE" --query Role.Arn --output text)

step "Lab 5: the door check"
kubectl apply -f "$ROOT/k8s/lookalike.yaml" >/dev/null
assoc=$(aws eks list-pod-identity-associations --cluster-name "$CLUSTER" --namespace "$LNS" --service-account "$L" --query 'associations[0].associationId' --output text)
if [[ "$assoc" == "None" || -z "$assoc" ]]; then
  assoc=$(aws eks create-pod-identity-association --cluster-name "$CLUSTER" --namespace "$LNS" \
    --service-account "$L" --role-arn "$ROLE_ARN" --tags purpose=medium-lab,project=awi-lab \
    --workload-identity-config "enabled=true,templateArn=$(state_get TEMPLATE_ARN),providerArn=$(state_get PROVIDER_ARN)" \
    --query association.associationId --output text)
fi
state_set ASSOC_lookalike "$assoc"
sleep 20   # let EKS register the association before the pod starts
rollout "$LNS" "$L"

info "Part A: the look-alike gets an identity, but not payments-agent's"
sub=$(in_pod "$LNS" "$L" "aws sts get-web-identity-token --token-type JWT_SVID --signing-algorithm RS256 --audience $AUDIENCE --duration-seconds 60 --query WebIdentityToken --output text" | python3 "$ROOT/app/jwt_claim.py" sub)
info "  $LNS/$L is $sub"
read_table "$LNS" "$(sensitive_bucket)" payroll.csv "$L"
read_table "$LNS" "$(docs_bucket)" handbook.txt "$L"
info "The name comes from proven facts (the namespace), so copying the service account name doesn't help."
info "But the shared role still lets it read the handbook."

echo
info "Part B: only issue identities to pods in namespace '$NS'"
render attestation-policy-agents-only.json > "$TMP/att.json"
aws iam put-workload-identity-template-attestation-policy --workload-identity-template-arn "$(state_get TEMPLATE_ARN)" --attestation-policy "file://$TMP/att.json"
info "Attestation policy now requires aws:WorkloadAttestation/aws/eks/Namespace = $NS"
info "Waiting 3 minutes for the change to propagate..."
sleep 180
rollout "$LNS" "$L"
rollout "$NS" payments-agent
echo
r=$(in_pod "$LNS" "$L" 'aws sts get-caller-identity --query Arn --output text 2>&1' 2>/dev/null || true)
info "Look-alike asks AWS who it is:"
info "  $(tr '\n' ' ' <<<"$r" | sed -E 's/.*\(AccessDeniedException\): //' | cut -c1-160)"
read_table "$LNS" "$(docs_bucket)" handbook.txt "$L"
read_table "$NS" "$(sensitive_bucket)" payroll.csv payments-agent
info "No identity, no credentials: the look-alike fails closed, even for what the role allows."
info "The error blames EKS permissions. CloudTrail shows AssumeRoleForPodIdentity AccessDenied from the node,"
info "naming the cluster but not the pod. Alert on it."

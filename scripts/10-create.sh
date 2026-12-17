#!/usr/bin/env bash
# Create the lab: two buckets, a data-event trail, the EKS cluster, one shared
# IAM role and three agent pods. No workload identity yet; that's lab 2.
source "$(dirname "$0")/lib.sh"
need_tools

SENSITIVE=$(sensitive_bucket); DOCS=$(docs_bucket); TRAILB=$(trail_bucket)
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

make_bucket() {
  if aws s3api head-bucket --bucket "$1" >/dev/null 2>&1; then info "bucket $1 exists"; return; fi
  aws s3api create-bucket --bucket "$1" >/dev/null
  aws s3api put-bucket-tagging --bucket "$1" --tagging 'TagSet=[{Key=purpose,Value=medium-lab},{Key=project,Value=awi-lab}]'
  info "created bucket $1"
}

step "Buckets"
make_bucket "$SENSITIVE"; make_bucket "$DOCS"; make_bucket "$TRAILB"
printf 'employee_id,name,monthly_salary\nE-0001,Sample Person,0000\n' > "$TMP/payroll.csv"   # fake data
printf 'Lab handbook: nothing secret here.\n' > "$TMP/handbook.txt"
aws s3 cp "$TMP/payroll.csv" "s3://$SENSITIVE/payroll.csv" --quiet
aws s3 cp "$TMP/handbook.txt" "s3://$DOCS/handbook.txt" --quiet

step "CloudTrail data events for the two lab buckets only"
render trail-bucket-policy.json > "$TMP/trail-bucket-policy.json"
aws s3api put-bucket-policy --bucket "$TRAILB" --policy "file://$TMP/trail-bucket-policy.json"
if ! aws cloudtrail get-trail --name "$TRAIL" >/dev/null 2>&1; then
  aws cloudtrail create-trail --name "$TRAIL" --s3-bucket-name "$TRAILB" \
    --tags-list Key=purpose,Value=medium-lab Key=project,Value=awi-lab >/dev/null
fi
aws cloudtrail put-event-selectors --trail-name "$TRAIL" --advanced-event-selectors "[{
  \"Name\": \"S3 object reads in the lab buckets\",
  \"FieldSelectors\": [
    {\"Field\": \"eventCategory\", \"Equals\": [\"Data\"]},
    {\"Field\": \"resources.type\", \"Equals\": [\"AWS::S3::Object\"]},
    {\"Field\": \"resources.ARN\", \"StartsWith\": [\"arn:aws:s3:::$SENSITIVE/\", \"arn:aws:s3:::$DOCS/\"]}
  ]}]" >/dev/null
aws cloudtrail start-logging --name "$TRAIL"
info "trail $TRAIL logging S3 object reads to s3://$TRAILB"

step "EKS cluster (15–20 minutes)"
if aws eks describe-cluster --name "$CLUSTER" >/dev/null 2>&1; then
  info "cluster $CLUSTER exists"
else
  MY_IP=$(curl -s https://checkip.amazonaws.com | tr -d '[:space:]')
  sed "s|__MY_IP__|$MY_IP|" "$ROOT/cluster/eksctl.yaml" > "$TMP/eksctl.yaml"
  eksctl create cluster -f "$TMP/eksctl.yaml"
fi
aws eks update-kubeconfig --name "$CLUSTER" --alias "$CLUSTER" >/dev/null

step "Nodes: IMDSv2 only, hop limit 1 (pods can't borrow the node's role)"
for id in $(aws ec2 describe-instances --filters "Name=tag:eks:cluster-name,Values=$CLUSTER" "Name=instance-state-name,Values=running" --query 'Reservations[].Instances[].InstanceId' --output text); do
  aws ec2 modify-instance-metadata-options --instance-id "$id" --http-tokens required --http-put-response-hop-limit 1 >/dev/null
  info "$id: hop limit 1"
done

step "One IAM role shared by all three agents"
if ! aws iam get-role --role-name "$ROLE" >/dev/null 2>&1; then
  render trust-policy.json > "$TMP/trust.json"
  aws iam create-role --role-name "$ROLE" --assume-role-policy-document "file://$TMP/trust.json" \
    --description "Lab: one role shared by three agent pods" --tags "${TAG_ARGS[@]}" >/dev/null
fi
render agents-role-permissions.json > "$TMP/perms.json"
aws iam put-role-policy --role-name "$ROLE" --policy-name lab-permissions --policy-document "file://$TMP/perms.json"
ROLE_ARN=$(aws iam get-role --role-name "$ROLE" --query Role.Arn --output text)
info "role $ROLE"

step "Agents"
kubectl apply -f "$ROOT/k8s/agents.yaml" >/dev/null
for a in "${AGENTS[@]}"; do
  existing=$(aws eks list-pod-identity-associations --cluster-name "$CLUSTER" --namespace "$NS" --service-account "$a" --query 'associations[0].associationId' --output text)
  if [[ "$existing" == "None" || -z "$existing" ]]; then
    existing=$(aws eks create-pod-identity-association --cluster-name "$CLUSTER" --namespace "$NS" \
      --service-account "$a" --role-arn "$ROLE_ARN" --tags purpose=medium-lab,project=awi-lab \
      --query association.associationId --output text)
  fi
  state_set "ASSOC_${a//-/_}" "$existing"
  info "$NS/$a → $ROLE ($existing)"
done
info "Waiting 20s for EKS to register the new associations"; sleep 20
rollout "$NS" "${AGENTS[@]}"
kubectl -n "$NS" get pods

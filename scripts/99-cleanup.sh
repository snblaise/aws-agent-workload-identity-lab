#!/usr/bin/env bash
# Delete everything the lab created, in dependency order. Safe to re-run.
source "$(dirname "$0")/lib.sh"
set +e
SENSITIVE=$(sensitive_bucket); DOCS=$(docs_bucket); TRAILB=$(trail_bucket)

step "S3 VPC endpoint (lab 7)"
# Delete it before the cluster: eksctl can't delete a VPC whose route tables an endpoint still uses.
VPCES=$(aws ec2 describe-vpc-endpoints --filters "Name=tag:project,Values=awi-lab" \
          --query "VpcEndpoints[?State!='deleted'].VpcEndpointId" --output text 2>/dev/null)
if [[ -n "$VPCES" && "$VPCES" != None ]]; then
  # shellcheck disable=SC2086
  aws ec2 delete-vpc-endpoints --vpc-endpoint-ids $VPCES >/dev/null && info "deleting $VPCES"
  for _ in $(seq 1 24); do
    left=$(aws ec2 describe-vpc-endpoints --filters "Name=tag:project,Values=awi-lab" \
             --query "VpcEndpoints[?State!='deleted'].VpcEndpointId" --output text 2>/dev/null)
    [[ -z "$left" || "$left" == None ]] && { info "VPC endpoint deleted"; break; }
    sleep 5
  done
else info "no VPC endpoint"; fi

step "EKS cluster, node group, VPC and Pod Identity associations"
if aws eks describe-cluster --name "$CLUSTER" >/dev/null 2>&1; then
  eksctl delete cluster --name "$CLUSTER" --region "$AWS_REGION" --wait --disable-nodegroup-eviction
else info "no cluster"; fi
kubectl config delete-context "$CLUSTER" >/dev/null 2>&1

step "Workload identity templates and provider"
for t in $(aws iam list-workload-identity-templates --workload-identity-provider-arn "$(state_get PROVIDER_ARN)" --resource-scope ACCOUNT --query "WorkloadIdentityTemplates[].Arn" --output text 2>/dev/null); do
  aws iam delete-workload-identity-template --workload-identity-template-arn "$t" && info "deleted template $t"
done
PROVIDER_ARN=$(state_get PROVIDER_ARN)
if [[ -n "$PROVIDER_ARN" ]] && aws iam get-workload-identity-provider --workload-identity-provider-arn "$PROVIDER_ARN" >/dev/null 2>&1; then
  task=$(aws iam delete-workload-identity-provider --workload-identity-provider-arn "$PROVIDER_ARN" --output json | jq -r '[.. | objects | .DeletionTaskId? // empty] | first')
  info "provider deletion started (task $task)"
  for i in $(seq 1 30); do
    s=$(aws iam get-workload-identity-provider-deletion-status --deletion-task-id "$task" --output json | jq -r '[.. | objects | .Status? // empty] | first')
    info "  status: $s"; [[ "$s" == SUCCEEDED || "$s" == FAILED ]] && break; sleep 10
  done
else info "no provider"; fi

step "IAM role"
if aws iam get-role --role-name "$ROLE" >/dev/null 2>&1; then
  for p in $(aws iam list-role-policies --role-name "$ROLE" --query PolicyNames --output text); do aws iam delete-role-policy --role-name "$ROLE" --policy-name "$p"; done
  aws iam delete-role --role-name "$ROLE" && info "deleted role $ROLE"
else info "no role"; fi

step "CloudTrail trail and buckets"
aws cloudtrail delete-trail --name "$TRAIL" >/dev/null 2>&1 && info "deleted trail $TRAIL" || info "no trail"
for b in "$SENSITIVE" "$DOCS" "$TRAILB"; do
  if aws s3api head-bucket --bucket "$b" >/dev/null 2>&1; then
    aws s3api delete-bucket-policy --bucket "$b" 2>/dev/null
    aws s3 rm "s3://$b" --recursive --quiet && aws s3api delete-bucket --bucket "$b" && info "deleted bucket $b"
  fi
done

step "Local files"
rm -rf "$OUT/tokens"
# Forget IDs of deleted resources, so the next run creates fresh ones. Keep the bucket suffix.
state_del 'PROVIDER_ARN|TEMPLATE_ARN|VPCE_ID|ASSOC_[a-z_]+'
info "kept $STATE and $OUT for evidence; delete them when you're done"

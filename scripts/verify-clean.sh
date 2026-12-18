#!/usr/bin/env bash
# Prove nothing from the lab is left. Prints each check; exits 1 if anything remains.
source "$(dirname "$0")/lib.sh"
left=0
check() {  # check <label> <output>
  if [[ -z "$2" || "$2" == "None" || "$2" == "0" ]]; then printf '   %-36s none ✓\n' "$1"
  else printf '   %-36s LEFT: %s\n' "$1" "$(tr '\n' ' ' <<<"$2")"; left=1; fi
}
step "Leftover lab resources"
check "EKS cluster"                "$(aws eks list-clusters --query "clusters[?@=='$CLUSTER']" --output text)"
check "CloudFormation stacks"      "$(aws cloudformation list-stacks --stack-status-filter CREATE_COMPLETE UPDATE_COMPLETE DELETE_FAILED ROLLBACK_COMPLETE --query "StackSummaries[?starts_with(StackName,'eksctl-$CLUSTER')].StackName" --output text)"
check "VPCs tagged for the cluster" "$(aws ec2 describe-vpcs --filters "Name=tag:alpha.eksctl.io/cluster-name,Values=$CLUSTER" --query 'Vpcs[].VpcId' --output text)"
check "EC2 instances"              "$(aws ec2 describe-instances --filters "Name=tag:eks:cluster-name,Values=$CLUSTER" "Name=instance-state-name,Values=pending,running,stopping,stopped" --query 'Reservations[].Instances[].InstanceId' --output text)"
check "EBS volumes"                "$(aws ec2 describe-volumes --filters "Name=tag:eks:cluster-name,Values=$CLUSTER" --query 'Volumes[].VolumeId' --output text)"
check "Load balancers"             "$(aws elbv2 describe-load-balancers --query "LoadBalancers[?contains(LoadBalancerName,'$CLUSTER')].LoadBalancerName" --output text)"
check "Workload identity providers" "$(aws iam list-workload-identity-providers --query "WorkloadIdentityProviders[?contains(Arn,'$PROVIDER')].Arn" --output text)"
check "IAM roles named awi-lab*/eksctl-awi-lab*" "$(aws iam list-roles --query "Roles[?starts_with(RoleName,'awi-lab') || starts_with(RoleName,'eksctl-$CLUSTER')].RoleName" --output text)"
check "CloudTrail trail"           "$(aws cloudtrail describe-trails --trail-name-list "$TRAIL" --query 'trailList[].Name' --output text 2>/dev/null)"
check "S3 buckets awi-lab-*"       "$(aws s3api list-buckets --query "Buckets[?starts_with(Name,'awi-lab-')].Name" --output text)"
check "S3 VPC endpoints (lab 7)"    "$(aws ec2 describe-vpc-endpoints --filters "Name=tag:project,Values=awi-lab" --query "VpcEndpoints[?State!='deleted'].VpcEndpointId" --output text)"
check "CloudWatch log groups"      "$(aws logs describe-log-groups --log-group-name-prefix "/aws/eks/$CLUSTER" --query 'logGroups[].logGroupName' --output text)"
exit $left

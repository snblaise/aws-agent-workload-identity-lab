#!/usr/bin/env bash
# Read-only checks before creating anything.
source "$(dirname "$0")/lib.sh"

step "Tools"
need_tools
info "$(aws --version)"
info "eksctl $(eksctl version)"
info "kubectl $(kubectl version --client -o json | jq -r .clientVersion.gitVersion)"

step "Account and region"
info "Caller: $(aws sts get-caller-identity --query Arn --output text)"
info "Region: $AWS_REGION"

step "Things that must not exist yet"
[[ -z "$(aws eks list-clusters --query "clusters[?@=='$CLUSTER']" --output text)" ]] && info "EKS cluster $CLUSTER: none ✓" || info "EKS cluster $CLUSTER: EXISTS"
n=$(aws iam list-workload-identity-providers --query "length(WorkloadIdentityProviders[?contains(Arn, '$PROVIDER')])" 2>/dev/null || echo 0)
info "Workload identity provider $PROVIDER: $n found"
aws iam get-role --role-name "$ROLE" >/dev/null 2>&1 && info "Role $ROLE: EXISTS" || info "Role $ROLE: none ✓"

step "Capacity"
info "VPCs in $AWS_REGION: $(aws ec2 describe-vpcs --query 'length(Vpcs)') (default quota 5; the lab adds 1)"
info "Pod Identity Agent add-on, newest: $(aws eks describe-addon-versions --addon-name eks-pod-identity-agent --query 'addons[0].addonVersions[0].addonVersion' --output text) (needs v1.5.0-eksbuild.3+)"

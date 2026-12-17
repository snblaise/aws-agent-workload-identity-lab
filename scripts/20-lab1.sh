#!/usr/bin/env bash
# Lab 1: three agents share one role. AWS can't tell them apart.
source "$(dirname "$0")/lib.sh"

step "Lab 1: three agents, one role"
info "Who does AWS think each agent is?"
for a in "${AGENTS[@]}"; do
  printf '   %-16s %s\n' "$a" "$(in_pod "$NS" "$a" 'aws sts get-caller-identity --query Arn --output text' | sed -E 's|/[^/]+$|/<session>|')"
done
echo
info "Can each agent read the payroll file?"
read_table "$NS" "$(sensitive_bucket)" payroll.csv "${AGENTS[@]}"
echo
info "Same role, same permissions. A policy can't allow one agent and block another."

#!/usr/bin/env bash
# Shared settings and helpers for the lab scripts. Source it; don't run it.
set -euo pipefail

: "${AWS_PROFILE:?Set AWS_PROFILE to the AWS CLI profile for the lab account}"
export AWS_REGION="${AWS_REGION:-us-east-1}"
export AWS_PAGER=""

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STATE="$ROOT/.lab-state"          # lab resource names and ARNs (git-ignored)
OUT="$ROOT/.out"                  # raw command output (git-ignored)
mkdir -p "$OUT"

CLUSTER=awi-lab
NS=agents
ROLE=awi-lab-agents-role
PROVIDER=awi-lab-provider
TEMPLATE=awi-lab-eks-agents
TRAIL=awi-lab-trail
TRUST_DOMAIN=agents.awi-lab.internal
PATH_PREFIX=lab
AUDIENCE=https://api.awi-lab.example
AGENTS=(research-agent payments-agent rogue-agent)
TAG_ARGS=(Key=purpose,Value=medium-lab Key=project,Value=awi-lab)

step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
info() { printf '   %s\n' "$*"; }
die()  { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

state_get() { [[ -f "$STATE" ]] && grep -E "^$1=" "$STATE" | tail -1 | cut -d= -f2- || true; }
state_del() { [[ -f "$STATE" ]] || return 0; grep -vE "^($1)=" "$STATE" > "$STATE.tmp" || true; mv "$STATE.tmp" "$STATE"; }
state_set() {
  touch "$STATE"
  grep -vE "^$1=" "$STATE" > "$STATE.tmp" || true
  echo "$1=$2" >> "$STATE.tmp" && mv "$STATE.tmp" "$STATE"
}

need_tools() {
  for t in aws kubectl eksctl jq python3; do command -v "$t" >/dev/null || die "$t is not installed"; done
  aws iam create-workload-identity-provider help >/dev/null 2>&1 ||
    die "Your AWS CLI has no workload identity commands. Install a release from 1 December 2026 or later."
}

account_id() { aws sts get-caller-identity --query Account --output text; }

# Random suffix for globally unique bucket names. Never the account ID.
suffix() {
  local s; s="$(state_get SUFFIX)"
  if [[ -z "$s" ]]; then s="$(openssl rand -hex 4)"; state_set SUFFIX "$s"; fi
  echo "$s"
}
sensitive_bucket() { echo "awi-lab-sensitive-$(suffix)"; }
docs_bucket()      { echo "awi-lab-docs-$(suffix)"; }
trail_bucket()     { echo "awi-lab-trail-$(suffix)"; }

# The SPIFFE ID the lab's template renders for a pod.
spiffe_id() { echo "spiffe://$TRUST_DOMAIN/$PATH_PREFIX/$AWS_REGION/eks/$CLUSTER/ns/$1/sa/$2"; }

# Run a shell command inside an agent's pod.
in_pod() { local ns=$1 agent=$2; shift 2; kubectl -n "$ns" exec "deploy/$agent" -- sh -c "$*"; }

# Turn an AWS CLI exit code and error output into ALLOWED, NO CREDENTIALS, DENIED or ERROR.
read_result() {  # read_result <exit-code> <output>
  if [[ "$1" == 0 ]]; then echo ALLOWED
  elif grep -q 'retrieving credentials' <<<"$2"; then echo "NO CREDENTIALS"
  elif grep -q -E 'AccessDenied|Forbidden|403' <<<"$2"; then echo DENIED
  else echo "ERROR: $(tr '\n' ' ' <<<"$2" | cut -c1-160)"
  fi
}

# s3api get-object, not "aws s3 cp": s3 cp can hang on an identity-policy Deny.
GET_OBJECT_OPTS="/dev/null --cli-connect-timeout 10 --cli-read-timeout 10"

# Try to read an S3 object from inside a pod with the pod's own credentials.
try_read() {
  local ns=$1 agent=$2 bucket=$3 key=$4 out rc=0
  out=$(in_pod "$ns" "$agent" "aws s3api get-object --bucket $bucket --key $key $GET_OBJECT_OPTS 2>&1 >/dev/null" 2>/dev/null) || rc=$?
  read_result "$rc" "$out"
}

# Can a pod still get a token for the outside API? Prints ISSUED, DENIED, NO CREDENTIALS or ERROR. The token is discarded.
try_token() {  # try_token <ns> <agent>
  local out rc=0
  out=$(in_pod "$1" "$2" "aws sts get-web-identity-token --token-type JWT_SVID --signing-algorithm RS256 --audience $AUDIENCE --duration-seconds 300 2>&1 >/dev/null" 2>/dev/null) || rc=$?
  [[ $rc == 0 ]] && echo ISSUED || read_result "$rc" "$out"
}

# Can a pod list a bucket? Prints ALLOWED, DENIED, NO CREDENTIALS or ERROR.
try_list() {  # try_list <ns> <agent> <bucket>
  local out rc=0
  out=$(in_pod "$1" "$2" "aws s3api list-objects-v2 --bucket $3 --max-items 1 --cli-connect-timeout 10 --cli-read-timeout 10 2>&1 >/dev/null" 2>/dev/null) || rc=$?
  read_result "$rc" "$out"
}

read_table() {  # read_table <ns> <bucket> <key> <agent...>
  local ns=$1 bucket=$2 key=$3; shift 3
  for a in "$@"; do
    local label=$a; [[ "$ns" != "$NS" ]] && label="$ns/$a"
    printf '   %-24s s3://%s/%s  →  %s\n' "$label" "$bucket" "$key" "$(try_read "$ns" "$a" "$bucket" "$key")"
  done
}

rollout() {  # restart deployments so pods pick up identity changes
  local ns=$1; shift
  for a in "$@"; do kubectl -n "$ns" rollout restart "deploy/$a" >/dev/null; done
  for a in "$@"; do kubectl -n "$ns" rollout status "deploy/$a" --timeout=180s >/dev/null; done
}

# Fill a policy template from policies/ with this lab's values.
render() {
  local acct; acct="$(state_get ACCOUNT)"; [[ -n "$acct" ]] || { acct="$(account_id)"; state_set ACCOUNT "$acct"; }
  sed -e "s|__ACCOUNT__|$acct|g" \
      -e "s|__REGION__|$AWS_REGION|g" \
      -e "s|__CLUSTER__|$CLUSTER|g" \
      -e "s|__NS__|$NS|g" \
      -e "s|__TRAIL__|$TRAIL|g" \
      -e "s|__SENSITIVE_BUCKET__|$(sensitive_bucket)|g" \
      -e "s|__DOCS_BUCKET__|$(docs_bucket)|g" \
      -e "s|__TRAIL_BUCKET__|$(trail_bucket)|g" \
      -e "s|__PROVIDER_ARN__|$(state_get PROVIDER_ARN)|g" \
      -e "s|__PAYMENTS_SPIFFE_ID__|$(spiffe_id "$NS" payments-agent)|g" \
      -e "s|__ROGUE_SPIFFE_ID__|$(spiffe_id "$NS" rogue-agent)|g" \
      -e "s|__VPCE_ID__|$(state_get VPCE_ID)|g" \
      "$ROOT/policies/$1"
}

#!/usr/bin/env bash
# Lab 6: an outside API verifies an agent's JWT-SVID. No API keys anywhere.
source "$(dirname "$0")/lib.sh"
TOK="$OUT/tokens"; mkdir -p "$TOK"; trap 'rm -rf "$TOK"' EXIT
VERIFY=(uv run --quiet --no-project --with 'pyjwt[crypto]==2.10.1' python3 "$ROOT/app/verify_jwt.py")

step "Lab 6: proving identity to an API outside AWS"
ISSUER=$(aws iam get-workload-identity-provider --workload-identity-provider-arn "$(state_get PROVIDER_ARN)" --output json | jq -r '[.. | objects | .OidcIssuerUri? // empty] | first')
[[ -n "$ISSUER" && "$ISSUER" != null ]] || die "provider has no OIDC issuer URI"
info "Issuer (published by AWS): $ISSUER"
PAY=$(spiffe_id "$NS" payments-agent)

token() {  # token <agent> <audience> <file>
  in_pod "$NS" "$1" "aws sts get-web-identity-token --token-type JWT_SVID --signing-algorithm RS256 --audience $2 --duration-seconds 300 --query WebIdentityToken --output text" > "$3"
}
token payments-agent "$AUDIENCE" "$TOK/pay"
token payments-agent https://other-api.example "$TOK/pay-other"
token research-agent "$AUDIENCE" "$TOK/research"
python3 - "$TOK/pay" "$TOK/tampered" <<'PY'
import base64, json, sys
h, p, s = open(sys.argv[1]).read().strip().split('.')
claims = json.loads(base64.urlsafe_b64decode(p + '=' * (-len(p) % 4)))
claims['sub'] = claims['sub'].replace('payments-agent', 'payments-agent-admin')
p2 = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b'=').decode()
open(sys.argv[2], 'w').write('.'.join([h, p2, s]))
PY

echo
info "The API accepts audience $AUDIENCE and only the subject $PAY"
check() {  # check <label> <file>
  printf '   %-38s ' "$1"
  "${VERIFY[@]}" --issuer "$ISSUER" --audience "$AUDIENCE" --allow-sub "$PAY" --token-file "$2" || true
}
check "payments-agent, right audience"     "$TOK/pay"
check "payments-agent, token for other API" "$TOK/pay-other"
check "research-agent, right audience"     "$TOK/research"
check "payments-agent, edited payload"     "$TOK/tampered"

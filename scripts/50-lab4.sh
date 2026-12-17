#!/usr/bin/env bash
# Lab 4: quarantine one compromised agent without touching the others.
source "$(dirname "$0")/lib.sh"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT

step "Lab 4: kill switch for one agent"
info "Before:"
read_table "$NS" "$(docs_bucket)" handbook.txt "${AGENTS[@]}"
render kill-switch.json > "$TMP/kill.json"
aws iam put-role-policy --role-name "$ROLE" --policy-name quarantine-rogue-agent --policy-document "file://$TMP/kill.json"
echo
info "Added to the shared role: Deny * when aws:OriginIdentity/Subject = $(spiffe_id "$NS" rogue-agent)"
sleep 15
echo
info "After:"
read_table "$NS" "$(docs_bucket)" handbook.txt "${AGENTS[@]}"
read_table "$NS" "$(sensitive_bucket)" payroll.csv payments-agent
echo
info "Can rogue-agent still get a token for an outside API?"
if in_pod "$NS" rogue-agent "aws sts get-web-identity-token --token-type JWT_SVID --signing-algorithm RS256 --audience $AUDIENCE --duration-seconds 60 >/dev/null 2>&1" 2>/dev/null; then r=YES; else r="NO (denied)"; fi
info "  $r"
info "No role change, no new credentials, no restarts: the Deny takes effect on the next request."

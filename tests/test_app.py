"""Unit tests for the lab's Python helpers. No AWS account needed."""
import base64
import gzip
import json
import os
import sys
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
import jwt_claim  # noqa: E402
import redact  # noqa: E402
import trail_report  # noqa: E402
import verify_jwt  # noqa: E402

ISSUER = "https://wie-0123456789ab.workloads.tokens.sts.global.api.aws"
AUD = "https://api.awi-lab.example"
PAY = "spiffe://agents.awi-lab.internal/lab/us-east-1/eks/awi-lab/ns/agents/sa/payments-agent"
RESEARCH = PAY.replace("payments-agent", "research-agent")


@pytest.fixture(scope="module")
def keypair():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key()))
    jwk.update({"kid": "k1", "alg": "RS256", "use": "sig"})
    return key, {"keys": [jwk]}


def make_token(key, **overrides):
    now = int(time.time())
    claims = {"sub": PAY, "aud": AUD, "iss": ISSUER, "iat": now, "exp": now + 300, "jti": "x"}
    claims.update(overrides)
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": "k1"})


def test_valid_token_is_accepted(keypair):
    key, jwks = keypair
    assert verify_jwt.verify(make_token(key), ISSUER, AUD, [PAY], jwks)["sub"] == PAY


@pytest.mark.parametrize("overrides, reason", [
    ({"aud": "https://other-api.example"}, "different audience"),
    ({"iss": "https://evil.example"}, "different issuer"),
    ({"exp": int(time.time()) - 60}, "expired"),
    ({"sub": RESEARCH}, "is not allowed"),
])
def test_bad_claims_are_rejected(keypair, overrides, reason):
    key, jwks = keypair
    with pytest.raises(verify_jwt.Rejected, match=reason):
        verify_jwt.verify(make_token(key, **overrides), ISSUER, AUD, [PAY], jwks)


def test_edited_payload_fails_signature(keypair):
    key, jwks = keypair
    h, p, s = make_token(key).split(".")
    claims = json.loads(base64.urlsafe_b64decode(p + "=="))
    claims["sub"] = PAY + "-admin"
    p2 = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    with pytest.raises(verify_jwt.Rejected, match="signature"):
        verify_jwt.verify(".".join([h, p2, s]), ISSUER, AUD, [PAY + "-admin"], jwks)


def test_token_signed_by_another_key_is_rejected(keypair):
    _, jwks = keypair
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(verify_jwt.Rejected, match="signature"):
        verify_jwt.verify(make_token(other), ISSUER, AUD, [PAY], jwks)


def test_unsigned_token_is_rejected(keypair):
    _, jwks = keypair
    unsigned = jwt.encode({"sub": PAY, "aud": AUD, "iss": ISSUER}, None, algorithm="none")
    with pytest.raises(verify_jwt.Rejected, match="not allowed"):
        verify_jwt.verify(unsigned, ISSUER, AUD, [PAY], jwks)


def test_unknown_key_id_is_rejected(keypair):
    key, jwks = keypair
    token = jwt.encode({"sub": PAY}, key, algorithm="RS256", headers={"kid": "nope"})
    with pytest.raises(verify_jwt.Rejected, match="signing key not found"):
        verify_jwt.verify(token, ISSUER, AUD, [PAY], jwks)


def test_discovery_must_name_the_same_issuer():
    docs = {ISSUER + "/.well-known/openid-configuration": {"issuer": "https://evil.example", "jwks_uri": "x"}}
    with pytest.raises(verify_jwt.Rejected, match="different issuer"):
        verify_jwt.discover_jwks(ISSUER, fetch=docs.__getitem__)


def test_discovery_returns_jwks():
    docs = {ISSUER + "/.well-known/openid-configuration": {"issuer": ISSUER, "jwks_uri": ISSUER + "/.well-known/jwks.json"},
            ISSUER + "/.well-known/jwks.json": {"keys": []}}
    assert verify_jwt.discover_jwks(ISSUER, fetch=docs.__getitem__) == {"keys": []}


def test_fetch_refuses_plain_http():
    with pytest.raises(verify_jwt.Rejected, match="non-HTTPS"):
        verify_jwt.fetch_json("http://example.com/x")


def test_jwt_claim_reads_sub_without_printing_token(keypair):
    key, _ = keypair
    assert jwt_claim.claim(make_token(key), "sub") == PAY
    assert jwt_claim.claim("not-a-token", "sub") == "<no token>"


def test_redact_masks_identifiers(keypair):
    key, _ = keypair
    # Assemble a fake key at run time so no key-shaped literal sits in the
    # source (secret scanners flag those even when they are made up).
    fake_key_id = "ASIA" + "X" * 16
    raw = (f"arn:aws:iam::444455556666:workload-identity-provider/awi-lab-provider "
           f"https://wie-7f3a91c2e40b.workloads.tokens.sts.global.api.aws "
           f"{fake_key_id} o-abcd123456 10.0.12.34 user/myadmin {make_token(key)}")
    out = redact.redact(raw, ["myadmin"])
    for secret in ("444455556666", "wie-7f3a91c2e40b", fake_key_id, "o-abcd123456", "10.0.12.34", "myadmin", "eyJ"):
        assert secret not in out
    assert "arn:aws:iam::111122223333:workload-identity-provider/awi-lab-provider" in out
    assert "<jwt redacted>" in out


def test_redact_masks_unique_ids_and_issuer_host():
    raw = ('"ProviderId": "AWPAQ7EXAMPLEPROVIDER1" role AROAQ7EXAMPLEROLEID12 '
           'https://q7exampleprovider1.workloads.tokens.sts.global.api.aws/bundle')
    out = redact.redact(raw)
    assert "Q7EXAMPLE" not in out and "q7example" not in out
    assert "AWPAEXAMPLEUNIQUEID" in out and "AROAEXAMPLEUNIQUEID" in out
    assert "https://exampleissuerid.workloads.tokens.sts.global.api.aws/bundle" in out


def test_redact_keeps_versions_and_spiffe_ids():
    text = f"v1.5.0-eksbuild.3 1.36 {PAY}"
    assert redact.redact(text) == text


def test_trail_report_reads_both_formats(tmp_path):
    rec = {"eventTime": "2026-12-17T10:00:00Z", "eventName": "GetObject",
           "userIdentity": {"onBehalfOf": {"subject": PAY}},
           "requestParameters": {"bucketName": "b", "key": "payroll.csv"}, "errorCode": "AccessDenied"}
    plain = {"eventTime": "2026-12-17T09:00:00Z", "eventName": "AssumeRole", "userIdentity": {},
             "requestParameters": {"roleArn": "arn:aws:iam::111122223333:role/awi-lab-agents-role"}}
    gz = tmp_path / "log.json.gz"
    with gzip.open(gz, "wt") as f:
        json.dump({"Records": [rec, {"eventName": "ListBuckets"}]}, f)
    lookup = tmp_path / "lookup.json"
    lookup.write_text(json.dumps({"Events": [{"CloudTrailEvent": json.dumps(plain)}]}))
    rows = trail_report.rows(trail_report.load_records(str(gz)) + trail_report.load_records(str(lookup)))
    assert [r["event"] for r in rows] == ["AssumeRole", "GetObject"]
    assert rows[0]["agent"] == "(no workload identity)" and rows[0]["target"] == "awi-lab-agents-role"
    assert rows[1]["agent"] == "agents/payments-agent" and rows[1]["result"] == "AccessDenied"


def test_trail_report_names_the_pod_on_refused_issuance():
    refused = {"eventTime": "2026-12-17T11:00:00Z", "eventName": "IssueWorkloadIdentityContext",
               "userIdentity": {"type": "AWSService"}, "errorCode": "AccessDenied",
               "requestParameters": {"targetRoleArn": "arn:aws:iam::111122223333:role/awi-lab-agents-role",
                                     "attestedFacts": {"aws:WorkloadAttestation/aws/eks/Namespace": "sandbox",
                                                       "aws:WorkloadAttestation/aws/eks/ServiceAccount": "payments-agent"}}}
    issued = dict(refused, errorCode=None, responseElements={"subject": PAY})
    rows = trail_report.rows([refused, issued])
    assert rows[0]["agent"] == "sandbox/payments-agent" and rows[0]["result"] == "AccessDenied"
    assert rows[0]["target"] == "awi-lab-agents-role"
    assert rows[1]["agent"] == "agents/payments-agent" and rows[1]["result"] == "OK"


def test_trail_report_shows_refused_pod_credentials():
    ev = {"eventTime": "2026-12-17T12:00:00Z", "eventName": "AssumeRoleForPodIdentity", "errorCode": "AccessDenied",
          "userIdentity": {"type": "AssumedRole"}, "requestParameters": {"clusterName": "awi-lab", "token": "HIDDEN"}}
    (row,) = trail_report.rows([ev])
    assert row["agent"] == "(a pod on awi-lab)" and row["result"] == "AccessDenied"


def test_api_block_list_rejects_a_valid_token(keypair):
    # AWS can't recall an issued token; the API has to refuse the subject itself.
    key, jwks = keypair
    with pytest.raises(verify_jwt.Rejected, match="this API blocks"):
        verify_jwt.verify(make_token(key), ISSUER, AUD, [PAY], jwks, denied_subjects=[PAY])
    assert verify_jwt.verify(make_token(key), ISSUER, AUD, [PAY], jwks, denied_subjects=[RESEARCH])["sub"] == PAY


def test_trail_report_shows_where_a_call_came_from():
    base = {"eventName": "GetObject", "eventTime": "2026-12-17T00:00:00Z",
            "userIdentity": {"onBehalfOf": {"subject": PAY}}, "requestParameters": {"key": "payroll.csv"}}
    via_endpoint = dict(base, vpcEndpointId="vpce-0example", sourceIPAddress="10.0.1.5")
    from_laptop = dict(base, sourceIPAddress="203.0.113.10", errorCode="AccessDenied")
    from_service = dict(base, sourceIPAddress="eks.amazonaws.com")
    got = [r["via"] for r in trail_report.rows([via_endpoint, from_laptop, from_service])]
    assert got == ["vpc endpoint", "public IP", "aws service"]


def test_redact_masks_network_resource_ids():
    out = redact.redact("endpoint vpce-0a1b2c3d4e5f60718 in vpc-0123abcd and rtb-89abcdef01234567")
    assert out == "endpoint vpce-0example0000000 in vpc-0example0000000 and rtb-0example0000000"


# --- usage_policy: rebuild the shared role from what each agent did ---------------
import usage_policy  # noqa: E402

ROLE = "awi-lab-agents-role"
SINCE = "2026-12-18T10:00:00Z"
PROVIDER = "arn:aws:iam::111122223333:workload-identity-provider/awi-lab-provider"


def ev(subject, name, source="s3.amazonaws.com", bucket=None, key=None, t="2026-12-18T10:05:00Z",
       role=ROLE, error=None):
    r = {"eventTime": t, "eventName": name, "eventSource": source,
         "userIdentity": {"arn": f"arn:aws:sts::111122223333:assumed-role/{role}/eks-awi-lab-x",
                          **({"onBehalfOf": {"subject": subject}} if subject else {})},
         "requestParameters": {k: v for k, v in (("bucketName", bucket), ("key", key)) if v}}
    if error:
        r["errorCode"] = error
    return r


def sample_records():
    return [
        ev(RESEARCH, "GetObject", bucket="docs", key="handbook.txt"),
        ev(PAY, "GetObject", bucket="sensitive", key="payroll.csv"),
        ev(PAY, "GetObject", bucket="docs", key="handbook.txt"),
        ev(PAY, "GetWebIdentityToken", source="sts.amazonaws.com"),
        ev(PAY, "AssumeRole", source="sts.amazonaws.com"),                       # plumbing, skipped
        ev(RESEARCH, "GetObject", bucket="sensitive", key="payroll.csv", error="AccessDenied"),  # denied
        ev(RESEARCH, "ListObjectsV2", bucket="sensitive", t="2026-12-18T09:59:59Z"),  # before --since
        ev(PAY, "PutObject", bucket="docs", key="x", role="some-other-role"),    # another role
        ev(None, "GetObject", bucket="docs", key="handbook.txt"),                # no workload identity
    ]


def test_usage_keeps_only_successful_calls_by_the_role_since_the_start():
    u = usage_policy.usage(sample_records(), SINCE, ROLE)
    assert dict(u[RESEARCH]) == {"s3:GetObject": {"arn:aws:s3:::docs/handbook.txt"}}
    assert dict(u[PAY]) == {"s3:GetObject": {"arn:aws:s3:::sensitive/payroll.csv", "arn:aws:s3:::docs/handbook.txt"},
                            "sts:GetWebIdentityToken": {"*"}}
    assert dict(u[""]) == {"s3:GetObject": {"arn:aws:s3:::docs/handbook.txt"}}


def test_union_policy_is_every_agent_combined():
    pol = usage_policy.union_policy(usage_policy.usage(sample_records(), SINCE, ROLE))
    by_action = {s["Action"]: s["Resource"] for s in pol["Statement"]}
    assert set(by_action["s3:GetObject"]) == {"arn:aws:s3:::docs/handbook.txt", "arn:aws:s3:::sensitive/payroll.csv"}
    assert by_action["sts:GetWebIdentityToken"] == "*"
    assert all("Condition" not in s for s in pol["Statement"])


def test_per_agent_policy_ties_each_statement_to_one_identity():
    pol = usage_policy.per_agent_policy(usage_policy.usage(sample_records(), SINCE, ROLE), PROVIDER)
    grants = {}
    for s in pol["Statement"]:
        subj = s["Condition"]["StringEquals"]["aws:OriginIdentity/Subject"]
        assert s["Condition"]["StringEquals"]["aws:OriginIdentity/Issuer"] == PROVIDER
        res = s["Resource"] if isinstance(s["Resource"], list) else [s["Resource"]]
        acts = s["Action"] if isinstance(s["Action"], list) else [s["Action"]]
        for a in acts:
            grants.setdefault(subj, {}).setdefault(a, set()).update(res)
    assert grants[RESEARCH] == {"s3:GetObject": {"arn:aws:s3:::docs/handbook.txt"}}
    assert grants[PAY]["sts:GetWebIdentityToken"] == {"*"}
    # GetObject never spills onto "*" just because the same agent also used an STS action
    assert "*" not in grants[PAY]["s3:GetObject"]
    assert "" not in grants  # no statement for calls without a workload identity


def test_require_reports_what_cloudtrail_has_not_delivered_yet():
    u = usage_policy.usage(sample_records(), SINCE, ROLE)
    assert usage_policy.missing(u, [PAY, f"sts:GetWebIdentityToken@{PAY}"]) == []
    assert usage_policy.missing(u, [f"sts:GetWebIdentityToken@{RESEARCH}"]) == [f"sts:GetWebIdentityToken@{RESEARCH}"]
    rogue = PAY.replace("payments-agent", "rogue-agent")
    assert usage_policy.missing(u, [rogue]) == [rogue]

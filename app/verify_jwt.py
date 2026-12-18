#!/usr/bin/env python3
"""Verify a JWT-SVID the way an API outside AWS would.

The API trusts the provider's issuer URL, nothing else. It downloads the
issuer's OpenID configuration and signing keys (JWKS), checks the signature,
issuer, audience and expiry, and then decides whether the subject (the
agent's SPIFFE ID) is allowed.

Usage:
  verify_jwt.py --issuer URL --audience AUD --allow-sub SPIFFE_ID [--deny-sub SPIFFE_ID] --token-file FILE

--deny-sub is the API's own block list. AWS can't recall a token it has
already issued, so an API that wants to cut an agent off before its tokens
expire has to refuse the subject itself.

Prints ACCEPTED or REJECTED with a reason, never the token. Exit code 0 when
accepted, 1 when rejected.
"""
import argparse
import json
import sys
import urllib.request
from typing import Callable, Dict, Iterable

import jwt  # PyJWT

ALLOWED_ALGORITHMS = ("RS256", "ES384")
REQUIRED_CLAIMS = ["sub", "aud", "iss", "exp", "iat"]


class Rejected(Exception):
    """The token must not be accepted."""


def fetch_json(url: str) -> Dict:
    if not url.startswith("https://"):
        raise Rejected(f"refusing non-HTTPS URL {url}")
    with urllib.request.urlopen(url, timeout=10) as resp:  # noqa: S310 (HTTPS only, checked above)
        return json.load(resp)


def discover_jwks(issuer: str, fetch: Callable[[str], Dict] = fetch_json) -> Dict:
    config = fetch(issuer.rstrip("/") + "/.well-known/openid-configuration")
    if config.get("issuer") != issuer:
        raise Rejected("discovery document names a different issuer")
    return fetch(config["jwks_uri"])


def verify(token: str, issuer: str, audience: str, allowed_subjects: Iterable[str], jwks: Dict,
           denied_subjects: Iterable[str] = ()) -> Dict:
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as e:
        raise Rejected(f"malformed token: {e}")
    alg = header.get("alg")
    if alg not in ALLOWED_ALGORITHMS:
        raise Rejected(f"algorithm {alg!r} not allowed")
    keys = [k for k in jwks.get("keys", []) if k.get("kid") == header.get("kid")]
    if not keys:
        raise Rejected("signing key not found in the issuer's JWKS")
    key = jwt.PyJWK(keys[0], algorithm=alg).key
    try:
        claims = jwt.decode(
            token, key, algorithms=[alg], audience=audience, issuer=issuer,
            options={"require": REQUIRED_CLAIMS},
        )
    except jwt.InvalidSignatureError:
        raise Rejected("signature does not match")
    except jwt.InvalidAudienceError:
        raise Rejected("token was issued for a different audience")
    except jwt.ExpiredSignatureError:
        raise Rejected("token has expired")
    except jwt.InvalidIssuerError:
        raise Rejected("token was issued by a different issuer")
    except jwt.PyJWTError as e:
        raise Rejected(f"invalid token: {e}")
    if claims["sub"] in set(denied_subjects):
        raise Rejected(f"valid token, but this API blocks {claims['sub']}")
    if claims["sub"] not in set(allowed_subjects):
        raise Rejected(f"valid token, but {claims['sub']} is not allowed")
    return claims


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--issuer", required=True)
    p.add_argument("--audience", required=True)
    p.add_argument("--allow-sub", action="append", required=True, help="allowed SPIFFE ID (repeatable)")
    p.add_argument("--deny-sub", action="append", default=[], help="blocked SPIFFE ID (repeatable)")
    p.add_argument("--token-file", required=True)
    a = p.parse_args(argv)
    token = open(a.token_file).read().strip()
    try:
        claims = verify(token, a.issuer, a.audience, a.allow_sub, discover_jwks(a.issuer), a.deny_sub)
    except Rejected as e:
        print(f"REJECTED: {e}")
        return 1
    print(f"ACCEPTED: {claims['sub']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

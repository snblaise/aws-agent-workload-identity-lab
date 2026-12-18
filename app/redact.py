#!/usr/bin/env python3
"""Mask account-identifying values in lab output before it is shared.

Reads stdin, writes stdout. Masks:
  - 12-digit AWS account IDs           -> 111122223333 (AWS's documentation example)
  - access key IDs (AKIA/ASIA...)      -> AKIAIOSFODNN7EXAMPLE
  - other IAM unique IDs (AROA, AIDA, AWPA for workload identity providers, ...)
                                       -> <prefix>EXAMPLEUNIQUEID (their middle encodes the account)
  - JWTs                               -> <jwt redacted>
  - OIDC issuer host IDs               -> exampleissuerid (https://<id>.workloads.tokens.sts.global.api.aws)
  - AWS Organizations IDs              -> o-exampleorgid
  - IPv4 addresses                     -> 203.0.113.10 (documentation range)
  - VPC, endpoint, subnet, route table, security group and instance IDs -> vpce-0example0000000 etc.
  - extra literal strings passed with --mask (e.g. an IAM user name)
"""
import argparse
import re
import sys

PATTERNS = [
    (re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}"), "<jwt redacted>"),
    (re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b"), "AKIAIOSFODNN7EXAMPLE"),
    (re.compile(r"\b(AROA|AIDA|AGPA|ANPA|ANVA|APKA|AIPA|AWPA|AWTA)[A-Z0-9]{12,}\b"), r"\1EXAMPLEUNIQUEID"),
    (re.compile(r"\b[a-z0-9-]{8,}(?=\.workloads\.tokens\.sts\.)"), "exampleissuerid"),
    (re.compile(r"(?<![0-9])[0-9]{12}(?![0-9])"), "111122223333"),
    (re.compile(r"\bwie-[a-z0-9]{6,}\b"), "wie-EXAMPLE"),
    (re.compile(r"\bo-[a-z0-9]{10,32}\b"), "o-exampleorgid"),
    (re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"), "203.0.113.10"),
    (re.compile(r"\b(vpce|vpc|subnet|rtb|sg|eni|i)-[0-9a-f]{8,17}\b"), r"\1-0example0000000"),
]


def redact(text: str, extra=()) -> str:
    for literal in extra:
        if literal:
            text = text.replace(literal, "redacted")
    for pattern, replacement in PATTERNS:
        text = pattern.sub(replacement, text)
    return text


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--mask", action="append", default=[], help="literal string to replace with 'redacted'")
    args = p.parse_args()
    sys.stdout.write(redact(sys.stdin.read(), args.mask))

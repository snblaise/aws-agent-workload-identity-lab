#!/usr/bin/env python3
"""Print one claim from a JWT read on stdin, without verifying it.

Used only to show which identity a pod received. Never prints the token.
"""
import base64
import json
import sys


def claim(token: str, name: str) -> str:
    parts = token.strip().split(".")
    if len(parts) != 3:
        return "<no token>"
    payload = parts[1] + "=" * (-len(parts[1]) % 4)
    return str(json.loads(base64.urlsafe_b64decode(payload)).get(name, "<missing>"))


if __name__ == "__main__":
    print(claim(sys.stdin.read(), sys.argv[1] if len(sys.argv) > 1 else "sub"))

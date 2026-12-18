#!/usr/bin/env python3
"""Summarize lab CloudTrail events: which agent identity did what.

Reads CloudTrail records from files given on the command line. Each file may be
a CloudTrail log file ({"Records": [...]}, optionally gzipped) or the JSON
output of `aws cloudtrail lookup-events` ({"Events": [{"CloudTrailEvent": "..."}]}).
"""
import gzip
import json
import sys
from typing import Dict, Iterable, List

INTERESTING = {"AssumeRole", "AssumeRoleForPodIdentity", "IssueWorkloadIdentityContext", "GetObject", "GetWebIdentityToken"}


def load_records(path: str) -> List[Dict]:
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt") as f:
        data = json.load(f)
    if "Records" in data:
        return data["Records"]
    return [json.loads(e["CloudTrailEvent"]) for e in data.get("Events", [])]


def short_subject(subject: str) -> str:
    # spiffe://domain/lab/us-east-1/eks/awi-lab/ns/agents/sa/payments-agent -> agents/payments-agent
    parts = subject.split("/")
    if "ns" in parts and "sa" in parts:
        return f"{parts[parts.index('ns') + 1]}/{parts[parts.index('sa') + 1]}"
    return subject


def network(r: Dict) -> str:
    """Where the call came from: the lab's VPC endpoint, an AWS service, or a public IP."""
    if r.get("vpcEndpointId"):
        return "vpc endpoint"
    src = r.get("sourceIPAddress") or ""
    if src.endswith(".amazonaws.com") or src == "AWS Internal":
        return "aws service"
    return "public IP" if src else ""


def rows(records: Iterable[Dict]) -> List[Dict]:
    out = []
    for r in records:
        name = r.get("eventName")
        if name not in INTERESTING:
            continue
        req = r.get("requestParameters") or {}
        resp = r.get("responseElements") or {}
        facts = req.get("attestedFacts") or {}
        subject = (((r.get("userIdentity") or {}).get("onBehalfOf") or {}).get("subject")
                   or resp.get("subject") or "")
        if subject:
            agent = short_subject(subject)
        elif facts:  # identity issuance: who asked, from the facts EKS proved
            agent = (f"{facts.get('aws:WorkloadAttestation/aws/eks/Namespace', '?')}/"
                     f"{facts.get('aws:WorkloadAttestation/aws/eks/ServiceAccount', '?')}")
        elif name == "AssumeRoleForPodIdentity":  # the node's agent asking for a pod; the pod isn't named
            agent = f"(a pod on {req.get('clusterName', '?')})"
        else:
            agent = "(no workload identity)"
        target = (req.get("key") or req.get("roleArn", "").split("/")[-1]
                  or req.get("targetRoleArn", "").split("/")[-1] or "")
        out.append({
            "time": r.get("eventTime", ""),
            "event": name,
            "agent": agent,
            "target": target,
            "via": network(r),
            "result": r.get("errorCode") or "OK",
        })
    return sorted(out, key=lambda x: x["time"])


def main(paths: List[str]) -> int:
    records = [rec for p in paths for rec in load_records(p)]
    table = rows(records)
    print(f"{'time (UTC)':<21} {'event':<29} {'agent identity':<26} {'object/role':<16} {'via':<13} result")
    for r in table:
        print(f"{r['time']:<21} {r['event']:<29} {r['agent']:<26} {r['target']:<16} {r['via']:<13} {r['result']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

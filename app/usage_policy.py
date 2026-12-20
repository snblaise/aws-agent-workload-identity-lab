#!/usr/bin/env python3
"""Build least-privilege role policies from what each agent actually did, per CloudTrail.

Usage:
  usage_policy.py --since 2026-12-18T10:00:00Z --role awi-lab-agents-role
                  [--issuer PROVIDER_ARN] [--require SUBJECT | --require ACTION@SUBJECT ...]
                  [--union-out FILE] [--per-agent-out FILE] [--summary] FILE...

Reads CloudTrail records (log files or `lookup-events` output, like trail_report.py),
keeps successful calls made by the role at or after --since, and writes:

  --union-out      one policy allowing everything any session of the role did. This is
                   what a role-level review of a shared role sees: every agent combined.
  --per-agent-out  one Allow statement per agent identity, conditioned on
                   aws:OriginIdentity/Subject (and aws:OriginIdentity/Issuer if --issuer is
                   given). Calls without a workload identity get no statement.

S3 object calls are scoped to the exact objects used. That is deliberately tight: an
object nobody touched during the observation is denied afterwards.

Exit code 2 when a --require'd subject (or ACTION@SUBJECT) has no calls yet, which
usually means CloudTrail is still delivering.
"""
import argparse
import json
import re
import sys
from collections import defaultdict
from typing import Dict, Iterable, List, Optional, Set

from trail_report import load_records, short_subject

# CloudTrail event names that don't match their IAM action name.
ACTION_FOR_EVENT = {
    ("s3", "ListObjects"): "s3:ListBucket",
    ("s3", "ListObjectsV2"): "s3:ListBucket",
    ("s3", "HeadObject"): "s3:GetObject",
    ("s3", "HeadBucket"): "s3:ListBucket",
}
# Pod Identity plumbing the role's trust policy already covers. Not permissions to grant.
SKIP = {"AssumeRole", "AssumeRoleForPodIdentity", "IssueWorkloadIdentityContext", "TagSession", "SetContext"}

Usage = Dict[str, Dict[str, Set[str]]]  # subject ("" = no workload identity) -> action -> resources


def action_of(rec: Dict) -> Optional[str]:
    name = rec.get("eventName", "")
    if name in SKIP:
        return None
    service = rec.get("eventSource", "").split(".")[0]
    return ACTION_FOR_EVENT.get((service, name), f"{service}:{name}")


def resource_of(rec: Dict) -> str:
    if rec.get("eventSource") == "s3.amazonaws.com":
        req = rec.get("requestParameters") or {}
        bucket, key = req.get("bucketName"), req.get("key")
        if bucket and key:
            return f"arn:aws:s3:::{bucket}/{key}"
        if bucket:
            return f"arn:aws:s3:::{bucket}"
    return "*"


def subject_of(rec: Dict) -> str:
    return (((rec.get("userIdentity") or {}).get("onBehalfOf") or {}).get("subject")) or ""


def made_by_role(rec: Dict, role: str) -> bool:
    ui = rec.get("userIdentity") or {}
    arn = ui.get("arn", "")
    issuer = (((ui.get("sessionContext") or {}).get("sessionIssuer")) or {}).get("userName", "")
    return f":assumed-role/{role}/" in arn or issuer == role


def usage(records: Iterable[Dict], since: str, role: str) -> Usage:
    out: Usage = defaultdict(lambda: defaultdict(set))
    for r in records:
        if r.get("errorCode") or r.get("eventTime", "") < since or not made_by_role(r, role):
            continue
        action = action_of(r)
        if action:
            out[subject_of(r)][action].add(resource_of(r))
    return out


def _statements(actions: Dict[str, Set[str]], sid: str, condition: Optional[Dict] = None) -> List[Dict]:
    # One statement per distinct resource list, so actions never spill onto each other's resources.
    by_resources: Dict[tuple, List[str]] = defaultdict(list)
    for action, resources in actions.items():
        by_resources[tuple(sorted(resources))].append(action)
    stmts = []
    for i, (resources, acts) in enumerate(sorted(by_resources.items(), key=lambda kv: sorted(kv[1]))):
        s = {"Sid": f"{sid}{i + 1}", "Effect": "Allow",
             "Action": sorted(acts) if len(acts) > 1 else acts[0],
             "Resource": list(resources) if len(resources) > 1 else resources[0]}
        if condition:
            s["Condition"] = condition
        stmts.append(s)
    return stmts


def union_policy(u: Usage) -> Dict:
    combined: Dict[str, Set[str]] = defaultdict(set)
    for actions in u.values():
        for action, resources in actions.items():
            combined[action] |= resources
    return {"Version": "2012-10-17", "Statement": _statements(combined, "UsedByAnySession")}


def sid_for(subject: str) -> str:
    agent = short_subject(subject).split("/")[-1]
    return "".join(w.capitalize() for w in re.split(r"[^A-Za-z0-9]+", agent) if w) or "Agent"


def per_agent_policy(u: Usage, issuer: Optional[str] = None) -> Dict:
    stmts = []
    for subject in sorted(s for s in u if s):
        cond = {"aws:OriginIdentity/Subject": subject}
        if issuer:
            cond["aws:OriginIdentity/Issuer"] = issuer
        stmts += _statements(u[subject], sid_for(subject), {"StringEquals": cond})
    return {"Version": "2012-10-17", "Statement": stmts}


def missing(u: Usage, required: Iterable[str]) -> List[str]:
    gaps = []
    for req in required:
        action, _, subject = req.rpartition("@") if "@" in req else ("", "", req)
        if subject not in u or (action and action not in u[subject]):
            gaps.append(req)
    return gaps


def summary(u: Usage) -> str:
    lines = []
    for subject in sorted(u, key=lambda s: (s == "", s)):
        who = short_subject(subject) if subject else "(no workload identity)"
        for i, (action, resources) in enumerate(sorted(u[subject].items())):
            res = ", ".join(r.replace("arn:aws:s3:::", "") for r in sorted(resources))
            lines.append(f"   {who if i == 0 else '':<24} {action:<26} {res}")
    return "\n".join(lines)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--since", required=True, help="ISO time, e.g. 2026-12-18T10:00:00Z")
    p.add_argument("--role", required=True, help="the shared role's name")
    p.add_argument("--issuer", help="workload identity provider ARN to pin in each statement")
    p.add_argument("--require", action="append", default=[], help="SUBJECT or ACTION@SUBJECT that must appear")
    p.add_argument("--union-out")
    p.add_argument("--per-agent-out")
    p.add_argument("--summary", action="store_true")
    p.add_argument("files", nargs="+")
    a = p.parse_args(argv)
    u = usage((r for f in a.files for r in load_records(f)), a.since, a.role)
    gaps = missing(u, a.require)
    if gaps:
        print("still waiting for: " + ", ".join(short_subject(g.split("@")[-1]) + (" " + g.split("@")[0] if "@" in g else "") for g in gaps))
        return 2
    if a.union_out:
        json.dump(union_policy(u), open(a.union_out, "w"), indent=2)
    if a.per_agent_out:
        json.dump(per_agent_policy(u, a.issuer), open(a.per_agent_out, "w"), indent=2)
    if a.summary:
        print(summary(u))
    return 0


if __name__ == "__main__":
    sys.exit(main())

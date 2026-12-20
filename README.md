# Same Role, Different Agents: AWS IAM Agent and Workload Identity Lab

A hands-on lab for **AWS IAM agent and workload identity** (preview, December 2026).
Three AI-agent stand-ins run on Amazon EKS and share **one IAM role**. The lab gives
each its own verifiable identity, then uses that identity to:

- let only one agent read a sensitive S3 bucket, without creating more roles
- quarantine a compromised agent while the others keep working
- refuse an identity to a look-alike pod that copies a real agent's setup
- prove an agent's identity to an API outside AWS, with no API keys

Everything runs from shell scripts. Every resource is created with a name starting
with `awi-lab` and deleted at the end.

> **Preview feature.** AWS may change names, commands and behavior before general
> availability. This lab was run on 17 December 2026 with AWS CLI 2.44.1, eksctl 0.234,
> kubectl 1.37, EKS 1.36 and Pod Identity Agent v1.5.0-eksbuild.3.

## How it works

```
Pod ──(proves: cluster, namespace, service account)──► AWS STS
                                                        │ checks the facts against
                                                        │ the template's attestation policy
                                                        ▼
  spiffe://agents.awi-lab.internal/lab/us-east-1/eks/awi-lab/ns/agents/sa/payments-agent
        │                                               │
  carried in the IAM role session                 signed JWT-SVID
  → policies and CloudTrail see it                → outside APIs verify it
```

| Concept | What it is | In this lab |
|---|---|---|
| Workload identity provider | Issues identities under a trust domain | `awi-lab-provider`, trust domain `agents.awi-lab.internal` |
| Template | Builds each name from attested facts | `lab/{region}/eks/{cluster}/ns/{namespace}/sa/{serviceAccount}` |
| Attestation policy | Which workloads may get an identity | Lab cluster only; lab 5 narrows it to namespace `agents` |
| `IssueWorkloadIdentityContext` | CloudTrail event for each identity issued, with the proven facts | Evidence report |
| `aws:OriginIdentity/Subject` | Condition key holding the agent's SPIFFE ID | Bucket policy (lab 3) and kill switch (lab 4) |
| `aws:OriginIdentity/Issuer` | Condition key holding the provider ARN | Matched together with the subject |
| `userIdentity.onBehalfOf` | CloudTrail field naming the agent | Evidence report |
| JWT-SVID | Short-lived signed token with the SPIFFE ID as `sub` | Verified by `app/verify_jwt.py` (lab 6) |

## Prerequisites

- An AWS account where you can create EKS clusters, IAM roles, S3 buckets and a CloudTrail trail
- AWS CLI **released on or after 1 December 2026** (the workload identity commands), eksctl, kubectl, jq, Python 3, [uv](https://docs.astral.sh/uv/)
- Cost: about **$0.20/hour** while the cluster runs (EKS control plane plus two t3.medium nodes, no NAT gateway). Delete it after each session.

## Run it

```bash
export AWS_PROFILE=<your-profile> AWS_REGION=us-east-1

scripts/00-preflight.sh   # read-only checks
scripts/10-create.sh      # buckets, trail, cluster, shared role, 3 agent pods (~20 min)
scripts/20-lab1.sh        # the problem: one role, three agents
scripts/30-lab2.sh        # provider + template, identity per agent
scripts/40-lab3.sh        # bucket policy on the agent's identity
scripts/50-lab4.sh        # kill switch for one agent
scripts/60-lab5.sh        # look-alike pod and the attestation policy
scripts/70-lab6.sh        # JWT-SVID verified by an outside API
scripts/75-lab7.sh        # stolen credentials replayed; kill switch vs. what was already issued
scripts/77-lab8.sh        # trim the shared role to what each agent did, per CloudTrail
scripts/80-evidence.sh    # CloudTrail: which agent did what (allow ~15 min)
scripts/99-cleanup.sh     # delete everything
scripts/verify-clean.sh   # prove nothing is left
```

To share output safely, pipe it through `python3 app/redact.py`. It masks account
IDs, access key IDs, JWTs, the OIDC issuer endpoint ID, organization IDs, IP addresses
and VPC resource IDs.

Lab 7 copies an agent's live session out of its pod to replay it, as an attacker with a
shell in the pod could. The copies stay in a private temporary folder that is deleted when
the script exits, and the script never prints them. It also adds an S3 gateway endpoint to
the cluster's VPC; `99-cleanup.sh` deletes it before the cluster.

Lab 8 records each agent's calls in CloudTrail and builds two role policies from them with
`app/usage_policy.py`: the union of everything the role did, and one Allow statement per
agent identity. It adds a fourth pod, `plain-agent`, on the same role without workload
identity, and reuses lab 5's look-alike. Both are deleted with the cluster.

## Tests

```bash
uv run --no-project --with 'pyjwt[crypto]==2.10.1' --with pytest python3 -m pytest -q tests
```

## What the lab showed

| Lab | Result |
|---|---|
| 1 | All three agents are the same `awi-lab-agents-role` session, and all can read `payroll.csv` |
| 2 | Each agent gets its own SPIFFE ID, e.g. `spiffe://agents.awi-lab.internal/lab/us-east-1/eks/awi-lab/ns/agents/sa/payments-agent` |
| 3 | A bucket policy on `aws:OriginIdentity/Subject` lets only payments-agent read payroll; the other agents **and the account admin** are denied |
| 4 | A Deny keyed to rogue-agent's identity blocks it everywhere, including `sts:GetWebIdentityToken`; the other agents keep working |
| 5 | A look-alike in namespace `sandbox` gets a different ID and is denied payroll; once the attestation policy requires namespace `agents`, it gets **no credentials at all** |
| 6 | The verifier accepts payments-agent's JWT-SVID and rejects a wrong audience, another agent's valid token and an edited payload |
| 7 | payments-agent's stolen session reads payroll from quarantined rogue-agent's pod **and** a laptop; `aws:SourceVpce` stops the laptop but not the pod in the same VPC. The kill switch denies sessions issued before it, but a token already given to an outside API is accepted until it expires (or the API blocks the subject). A Deny on `aws:TokenIssueTime` scoped to the agent's subject lets the restarted agent back in and keeps the stolen session out |
| 8 | With no bucket policy and no Deny, `app/usage_policy.py` rebuilt the role from each agent's CloudTrail calls. Trimmed to the **union**, unused permissions (ListBucket, an untouched file) were gone, but research-agent and rogue-agent could still read payroll and both outsiders still read the handbook. Trimmed to **one Allow statement per agent identity**, each agent could do only its own job; the lab 5 look-alike and a pod with no identity got nothing; a file no agent read during the observation broke |

## Things the documentation doesn't make obvious

As of the December 2026 preview:

- **The Pod Identity Agent add-on needs `{"workloadIdentity":{"enabled":true}}`**, not just
  v1.5.0-eksbuild.3. Without it, pods with workload identity hang in `ContainerCreating`
  with "driver name spiffe.csi.eks.amazonaws.com not found". `cluster/eksctl.yaml` sets it.
- **The role's trust policy needs `sts:SetContext`** next to `sts:AssumeRole` and
  `sts:TagSession`. The EKS CLI reference says credential requests fail without it.
- **Identity is applied when a pod starts.** Restart pods after enabling it.
- **A pod refused by the attestation policy gets no credentials**, with a misleading error:
  "EKS does not have permissions to assume the associated role."
- **CloudTrail records the refusal only as `AssumeRoleForPodIdentity` AccessDenied**
  (`eks-auth.amazonaws.com`), called by the node role, naming the cluster but not the pod.
  The lab found no failed `IssueWorkloadIdentityContext` event. Alert on the eks-auth denial.
- **A Deny on the identity also blocks administrators.** Requests without a workload identity
  have no `aws:OriginIdentity/Subject` key, and `StringNotEquals` matches a missing key.
- **Use one Deny statement per condition key.** Two keys in one `StringNotEquals` only deny
  when both differ.
- **`aws s3 cp` can hang on an identity-policy Deny.** The lab uses `aws s3api get-object`.
- **Create the Pod Identity association, then wait before starting the pod.** A pod started
  seconds after its association can come up with no credentials.
- **With the SPIFFE scheme you choose the trust domain.** Pick one without your account ID.
- **Inside the cluster, a replayed session looks exactly like the agent in CloudTrail**: same
  identity, access key ID, source address and client. Only a replay from outside the VPC
  stands out (different IP, no VPC endpoint).
- **A shared role's union is still everyone's permissions.** Trimming a shared role to what it
  was used for removes unused permissions but still lets one agent do another's job. Per-agent
  Allow statements on `aws:OriginIdentity/Subject` fix that, and fail closed for sessions with
  no identity or someone else's.
- **CloudTrail times have one-second resolution.** When you open an observation window, leave a
  gap of a few seconds, or a call made just before can land inside it.
- **The Pod Identity Agent hands a pod a cached session.** Copying the credentials twice gave
  the same session; a restarted pod got a new one.
- **The provider's `ProviderId` (`AWPA...`) and issuer hostname are account-specific.**
  `app/redact.py` masks both.

## License

MIT

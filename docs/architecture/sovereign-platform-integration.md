# aion-security — sovereign platform integration

Status: Proposed; documentation only.

README is title-only; proposed TechOps security engineering home for policy implementation guidance, threat models, isolation baselines, security tests and incident response. Sentinel supplies identity verification/security signals; Core owns authorization; Infra deploys controls; Agent OS/Compute enforce local restrictions. Avoid second identity provider or permission database. Security-sensitive operational details stay private.

Acceptance: threat model, least privilege, cross-tenant denial, egress restriction, revocation, dependency review, tamper-evident evidence and incident recovery drill. No automated quarantine until reviewed.

## Shared constraints
Proposal only, dependent on [master consolidation PR](https://github.com/Ceoloo/aion-docs/pull/116) and accepted ADR-002/003/016. Runtime is sole governed command ingress; Core owns authorization; Data owns canonical records. Server-derived tenant/actor, scoped permissions, explicit approval for governed side effects, stable correlation, reconciliation on ambiguous completion. Protected data never goes to public inference; external integrations default disabled for protected workloads. No credentials, private implementation details or customer data in public docs. No production activation authorized. Existing revenue proof remains independent. Tests below are required, not passed.

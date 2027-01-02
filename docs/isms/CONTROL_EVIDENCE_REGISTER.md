# STL ISO/IEC 27001:2022 Control Evidence Register — Working Draft

**Status:** Draft implementation tracker. This is not a Statement of Applicability, audit report, certification, or claim of compliance. Control applicability and evidence sufficiency require competent independent review.

| Control theme | STL implementation / evidence | Current state | Remaining evidence |
|---|---|---|---|
| Organizational information security policy | docs/isms/INFORMATION_SECURITY_POLICY_DRAFT.md | Draft only | Legal entity, accountable owner, management approval, communication and review record |
| Identity and access control | Tenant-scoped API keys, agent identities, approver credentials, delegation and revocation tests | Implemented in code; CI-tested | Formal access review, joiner/mover/leaver evidence, privileged access review |
| Authentication information | Keyed credential hashing for managed credentials; secrets returned once | Implemented in code | Rotation exercise, secure delivery and storage procedure, operational key custody |
| Cryptographic controls | AES-256-GCM tenant provider credential vault; external Ed25519 anchor verification | Code implemented; key not yet configured in staging | Configure KEK in secret manager, key custody/rotation/recovery evidence, independent crypto review |
| Logging and audit | Hash-chained PostgreSQL audit ledger, append-only protections, minimized execution metadata | Implemented; automated tests exist | Independent anchor live verification, retention/access review, restore verification |
| Monitoring and alerting | Health/readiness endpoints and staging process watchdog | Partial | Central alert routing, alert ownership, incident exercises, SLOs |
| Secure development lifecycle | Branch-based PRs, automated security and authorization checks | Implemented in workflow | Formal secure development policy, dependency review, release approval evidence |
| Change management | Reviewed commits and PR-based deployments | Partial | Named approvers, change records, emergency change procedure, release records |
| Backup and recovery | docs/operations/DISASTER_RECOVERY_RUNBOOK.md | Procedure drafted; restore not rehearsed | Provider-native PITR evidence, isolated restore rehearsal, measured RTO/RPO, reviewer sign-off |
| Supplier security | Render, Neon, model providers and external anchor dependencies identified | Partial | Supplier register, contractual review, data-flow review, subprocessor and availability review |
| Incident management | Draft requirements in ISMS foundation register | Not operationally evidenced | Incident response procedure, severity matrix, contacts, tabletop exercise and corrective actions |
| Information classification and privacy | Checkpoint payloads exclude prompts/action arguments; provider routing uses tenant-bound credentials | Partial | Data classification, retention schedule, deletion process, DPDP/GDPR legal review |

## Execution safety evidence

- Every authorized action reserves an idempotency tuple before adapter dispatch.
- A durable outbox record is created in the same transaction as the execution reservation.
- A worker lease has a fencing token and expiry.
- Expired pre-dispatch leases may be safely returned to pending.
- Expired dispatching leases are quarantined as uncertain; they are never blindly replayed.
- Adapter exceptions remain uncertain and duplicate attempts remain blocked.
- Terminal reconciliation requires a trusted provider-adapter evidence verifier and records a terminal result without scheduling a retry.
- The current registered adapter remains simulation-only. No real-world side effects are enabled.
- A dedicated background worker, provider-specific reconciliation adapters, and operational reconciliation evidence remain incomplete.

## Model-provider credential evidence

- Provider origins are fixed to the Groq and OpenAI API endpoints; tenant input cannot set arbitrary URLs.
- Provider keys are validated against the selected provider before storage.
- Secrets are encrypted with AES-256-GCM using tenant/credential/provider/model/key-version authenticated context.
- Only credential metadata is returned by the API; plaintext keys are never returned.
- The encryption key is external to the database and must be supplied through the deployment secret manager.
- The staging KEK has not yet been configured; therefore BYOK activation is not operationally verified.
- Key rotation/re-encryption and customer key recovery procedures remain to be implemented and tested.

## Evidence handling rules

1. Each evidence item must include owner, date, environment, commit or configuration version, result, reviewer, and retention location.
2. A passing CI test proves only the behavior covered by that test; it does not prove production operation or certification.
3. A written runbook is not evidence of a successful exercise.
4. A provider backup is not evidence of a successful restore.
5. A locally valid hash chain is not independent tamper resistance; signed external receipts and independent custody are required.
6. Any control not evidenced must remain marked partial, planned, or not verified.

## Management decisions required

- Confirm legal entity and final ISMS scope.
- Appoint ISMS owner, risk owners, incident lead, and control owners.
- Approve the information security policy and risk acceptance authority.
- Approve supplier list, data-flow boundaries, retention, and recovery objectives.
- Approve internal audit programme and certification route.

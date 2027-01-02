# STL ISMS Foundation Register — ISO/IEC 27001:2022

**Status:** Working implementation register; not an audit report and not evidence of certification.  
**Version:** 0.1  
**Applies to:** Sovereign Trust Layer (STL) product and the people, processes, repositories, cloud services, environments, and suppliers used to design, build, test, operate, and support it.  
**Approval state:** Draft — scope, legal entity, owners, risk ratings, and management approvals must be confirmed before formal ISMS adoption.

## 1. Certification objective

Prepare STL to establish and operate an Information Security Management System (ISMS) that can be independently assessed against ISO/IEC 27001:2022. Certification is only achieved after a competent certification body completes its audit and makes a positive certification decision.

This register is an engineering and governance starting point. It does not assert that STL currently conforms to every requirement or Annex A control.

## 2. Proposed ISMS scope (to be formally approved)

Design, development, testing, staging operation, deployment, and support of the STL AI-agent trust and control platform, including:
- API gateway, authorization and policy enforcement services;
- tenant, agent identity, delegated authority, approval, and execution-control functions;
- audit event storage, integrity verification, and external checkpoint integrations;
- source code, CI/CD workflows, build artifacts, deployment configuration, and secrets;
- staging and production cloud infrastructure and managed data services, when production scope is approved;
- personnel and suppliers with access to the above systems or information.

**Scope decisions still required:** legal entity and registered address; organizational boundaries; personnel/contractors; production architecture and regions; customer data categories; support processes; exclusions and their justification; supplier responsibility boundaries. Do not publish this as the final certificate scope until approved.

## 3. ISMS governance actions

| ID | Required activity | Minimum evidence | State |
|---|---|---|---|
| GOV-01 | Approve ISMS scope and boundaries | Signed scope statement | Not yet evidenced |
| GOV-02 | Assign accountable security/ISMS owner and deputies | Role assignment and authority | Not yet evidenced |
| GOV-03 | Approve information security policy | Versioned policy and approval record | Not yet evidenced |
| GOV-04 | Identify interested parties and obligations | Interested-party / legal requirements register | Not yet evidenced |
| GOV-05 | Define risk assessment method and acceptance criteria | Approved methodology | Not yet evidenced |
| GOV-06 | Complete risk assessment and treatment plan | Risk register and treatment approvals | Drafting required |
| GOV-07 | Produce Statement of Applicability (SoA) | Control-by-control applicability, justification, implementation status | Not yet evidenced |
| GOV-08 | Define security objectives and measures | Measurable objectives and owners | Not yet evidenced |
| GOV-09 | Operate incident, continuity, supplier, access, change, and vulnerability processes | Procedures and operating records | Partial technical controls; process evidence outstanding |
| GOV-10 | Conduct internal audit and management review | Audit programme, reports, minutes, actions | Not yet evidenced |

## 4. Initial product risk register

These are initial risk hypotheses based on the current architecture. They require owner review, likelihood/impact scoring using an approved method, and formal treatment decisions.

| ID | Risk scenario | Current known context | Required treatment / evidence |
|---|---|---|---|
| R-01 | An external action occurs but the gateway crashes before recording its outcome, leaving an ambiguous execution state. | Execution reservations now create a durable outbox record with lease fencing. Pre-dispatch expired leases can be requeued; dispatching expiries are quarantined as uncertain. Provider-evidence-gated terminal reconciliation is implemented as an internal primitive. A dedicated worker and provider-specific reconciliation adapters remain outstanding. | Keep real side effects disabled. Implement durable outbox, provider idempotency/reconciliation contract, leases/fencing, operator resolution, and crash-injection tests before enabling side effects. |
| R-02 | A tenant obtains execution metadata or authority belonging to another tenant. | Tenant-scoped execution status endpoint is now merged to staging; isolation tests exist. | Maintain negative cross-tenant tests for every tenant-facing endpoint and authorization path; retain CI and hosted test evidence. |
| R-03 | API keys or provider credentials are exposed through logs, source control, browser storage, or workflow output. | Tenant BYOK vault code uses AES-256-GCM, fixed Groq/OpenAI origins, provider key validation, metadata-only responses, and revocation. The deployment KEK is not yet configured in staging; key rotation and recovery are incomplete. | Secret inventory, least privilege, rotation/revocation procedures, log redaction tests, secret scanning, and encrypted tenant credential storage before customer BYOK. |
| R-04 | Unauthorized agent actions pass policy enforcement due to identity, purpose, delegation, or approval flaws. | Identity, purpose-bound authorization, delegated authority, and approval controls have automated tests. | Expand adversarial tests, independent code review, policy-change approvals, and regression evidence. |
| R-05 | Audit evidence is altered, incomplete, or unavailable during an incident or customer dispute. | Hash-chain/tamper detection, Ed25519 external receipt verification, OpenTimestamps, Rekor hash-only publication, and a privacy-minimized evidence verifier exist. A live independent anchor verification run, custody review, and isolated restore rehearsal remain outstanding. | Independent anchor verification, restore rehearsal, access separation, retention rules, and periodic integrity verification. |
| R-06 | Staging or production data is lost, exposed, or unavailable due to provider failure or misconfiguration. | Staging uses managed cloud services; production resilience and provider-side restore evidence are not yet approved as complete. | Data classification, backup/PITR policy, access controls, restore tests, region/provider dependency review, and documented RTO/RPO. |
| R-07 | A vulnerable dependency, build artifact, or deployment change compromises the gateway. | CI workflows and hosted tests are in use. | Dependency inventory, automated scanning, artifact provenance, protected release process, vulnerability SLAs, and deployment rollback tests. |
| R-08 | A supplier outage or supplier security incident affects STL or customer commitments. | Render, managed PostgreSQL, GitHub, model providers, and external audit-anchor services are dependencies. | Supplier register, due diligence, shared-responsibility matrix, incident contacts, exit/portability plan, and periodic review. |
| R-09 | A model provider receives data beyond the approved purpose or jurisdiction. | Tenant-level Groq/OpenAI BYOK routing is implemented in code for policy-approved chat. Jurisdiction/data-residency enforcement, customer data-flow approval, and a live staging BYOK smoke test remain outstanding. | Data-flow mapping, provider terms review, minimization, tenant policy, provider allowlist, and region/jurisdiction controls. |
| R-10 | Security incidents are not detected, escalated, investigated, or communicated consistently. | A complete operational incident-management evidence set has not been verified. | Incident response plan, severity matrix, on-call/escalation ownership, tabletop exercises, evidence preservation, and notification decision process. |

## 5. Evidence register structure

For each control or process, retain:
- unique evidence ID and control/process reference;
- artifact or system source and environment;
- evidence owner and reviewer;
- date/time, period covered, and collection method;
- integrity/provenance metadata where appropriate;
- access classification and retention period;
- exception, corrective action, and closure evidence.

Never store raw API keys, passwords, private signing keys, customer prompts, or unnecessary personal data in the evidence repository. Prefer redacted configuration exports, access-review records, test reports, and metadata.

## 6. Required operational policies and procedures

Create, approve, train, and operate at minimum:
1. Information security policy and objectives.
2. Asset and information classification/handling.
3. Identity, access control, privileged access, and periodic access reviews.
4. Secure development, code review, CI/CD, change and release management.
5. Vulnerability and patch management.
6. Cryptography and secrets management.
7. Logging, monitoring, audit retention, and time synchronization.
8. Incident response and evidence preservation.
9. Backup, restoration, business continuity, and disaster recovery.
10. Supplier and cloud-service security management.
11. Personnel onboarding/offboarding and confidentiality obligations.
12. Risk assessment, risk treatment, exceptions, internal audit, corrective action, and management review.

## 7. Initial Statement of Applicability (SoA) worklist

The SoA must evaluate all Annex A reference controls, record whether each is applicable, justify inclusion/exclusion, and state implementation status. Do not mark a control implemented merely because a related code feature exists. Organizational, physical, people, supplier, and operational controls need separate evidence.

## 8. Certification route and audit readiness

1. Approve the ISMS scope, governance, risk method, and policy set.
2. Complete risk assessment, treatment plan, and SoA.
3. Implement controls and operate them long enough to produce credible records.
4. Perform internal audit and management review; close nonconformities.
5. Select a certification body whose ISO/IEC 27001:2022 accreditation and relevant scope can be independently verified.
6. Complete Stage 1 and Stage 2 audits; close findings before certification decision.
7. Maintain the ISMS through surveillance and continual improvement.

## 9. Current known limitations — do not conceal these in an audit

- Real-world external side effects remain disabled; safe crash recovery/reconciliation is unfinished.
- Customer BYOK credential vaulting and full customer self-service onboarding are not yet complete.
- Independent external audit-anchor service and production restore rehearsal remain outstanding.
- Production architecture, legal entity, personnel responsibilities, data classification, retention, RTO/RPO, and supplier agreements need formal confirmation.
- No ISO/IEC 27001 certification or independent security certification is currently claimed by this document.

## 10. Review log

| Version | Date | Change |
|---|---|---|
| 0.1 | 2027-01-02 | Initial draft based on currently known STL architecture and open operational gaps. |



## 11. January 2, 2027 engineering update

- PR #81 merged: ambiguous adapter outcomes are preserved as uncertain and duplicate execution remains blocked.
- PR #83 proposes transactional outbox records, lease fencing, pre-dispatch recovery, uncertain quarantine, and evidence-bound terminal reconciliation.
- PR #83 proposes tenant-scoped AES-256-GCM BYOK storage and Groq/OpenAI routing behind the existing policy decision.
- PR #83 adds a privacy-minimized audit evidence report, restore rehearsal runbook, policy draft, and control evidence register.
- All PR #83 claims remain pending CI, staging migration, and operational verification. Do not promote the controls to fully operational until evidence is captured.

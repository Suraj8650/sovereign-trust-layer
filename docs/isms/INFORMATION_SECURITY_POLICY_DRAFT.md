# Information Security Policy — Working Draft

**Document owner:** To be appointed  
**Approver:** Legal entity management (approval required)  
**Version:** 0.1 — draft, not yet adopted  
**Review cycle:** At least annually and after material security changes

## Commitment

The organization will protect the confidentiality, integrity, and availability of information processed by Sovereign Trust Layer (STL), apply least privilege, assess risks, preserve security evidence, and continually improve its information security management system.

## Scope

The intended ISMS scope covers STL product engineering, source control, CI/CD, cloud environments, databases, credentials, audit evidence, suppliers, incident response, and personnel involved in design, development, deployment, and operation. Final legal entity, locations, interfaces, exclusions, and applicability require management approval.

## Mandatory controls

- Access is granted by named identity and least privilege; privileged access is reviewed and revoked when no longer required.
- Secrets are not committed to source control, logs, prompts, or audit payloads. Encryption keys are managed separately from encrypted data.
- Changes are reviewed, tested, traceable to commits, and deployed through controlled environments.
- Security incidents are recorded, triaged, contained, investigated, and reviewed for corrective action.
- Backups are monitored and restores are rehearsed in isolated environments.
- Suppliers and model providers are assessed for data handling, availability, security terms, and material changes.
- Security risks, control applicability, exceptions, and evidence are reviewed by management.

## Exceptions

Exceptions require a documented risk owner, rationale, compensating controls, expiry date, and approval. An exception does not override authorization enforcement or enable unsafe external actions.

## Adoption record

This draft is not an adopted corporate policy. Management must confirm the legal entity, scope, accountable owner, approval date, and review date before it can be used as formal ISMS evidence.

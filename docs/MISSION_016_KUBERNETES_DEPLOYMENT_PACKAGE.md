# Mission 016 — Kubernetes Deployment Package

## Delivered

- Helm chart for the Trust Gateway, OPA and customer control plane.
- Non-root gateway and control-plane container users (UID/GID 10001).
- Read-only root filesystems, dropped Linux capabilities, seccomp RuntimeDefault,
  disabled service-account token automount and explicit temporary volumes.
- Persistent gateway state PVC; chart refuses multiple gateway replicas because
  the current authorization/audit state uses local SQLite.
- Horizontally scalable control plane backed by external PostgreSQL.
- TLS ingress for API and customer console hostnames.
- Internal OPA service and bundled policy.
- NetworkPolicies for ingress, gateway, control plane and OPA.
- Optional control-plane HPA and PodDisruptionBudget.
- Secrets are referenced from pre-created Kubernetes Secrets; no secret values
  are stored in chart files.
- Runtime configuration forces HTTPS service URLs and Secure browser cookies.
- Helm lint and render validation are part of CI.

## Deployment boundary

The chart does not provision a cloud account, cluster, managed PostgreSQL,
secret manager, SMTP provider, OIDC tenant, Stripe account, DNS records or TLS
certificates. It is a Kubernetes deployment package, not a cloud deployment
that has already been applied.

The gateway is intentionally one replica while it uses local SQLite. The
customer control plane can scale with an external PostgreSQL database. This is
not a high-availability gateway architecture.

Ingress terminates TLS and forwards to in-cluster services over HTTP unless a
service mesh provides mTLS. Strict service-mesh mTLS is recommended. The
default egress CIDR is broad to allow OIDC, SMTP, Stripe and managed database
connections; narrow it or use CNI FQDN policies before production.

## Required operator work

1. Build and publish immutable gateway and control-plane images to a registry.
2. Create external PostgreSQL with TLS, backups and point-in-time recovery.
3. Create the gateway and control-plane Secrets described in the chart README,
   preferably from a secret manager.
4. Create the TLS secret and DNS records for API and console hosts.
5. Configure OIDC, SMTP sender authentication (SPF/DKIM/DMARC), Stripe test
   mode, usage ingestion and (for self-hosted mode) the signed license.
6. Configure network policies, ingress controller, storage class and mTLS.
7. Install the chart into a dedicated namespace.
8. Run end-to-end tests, restore drills, monitoring checks and an independent
   security review before serving customer traffic.

No cluster was contacted and no deployment was performed in this mission.

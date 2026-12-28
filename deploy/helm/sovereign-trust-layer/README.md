# Sovereign Trust Layer — Kubernetes Helm Chart

This chart deploys:
- FastAPI Trust Gateway (single replica with persistent local SQLite state)
- OPA policy decision service
- Customer Control Plane (horizontally scalable, external PostgreSQL)
- TLS ingress for the gateway API and customer console
- Kubernetes NetworkPolicies and hardened non-root pod settings

It does not create a cloud account, Kubernetes cluster, managed database,
SMTP account, OIDC tenant, Stripe account, DNS records, certificates or secret
manager. Those must be provisioned by the operator.

## Prerequisites

- Kubernetes 1.27+
- Helm 3.12+
- An ingress controller and a TLS certificate covering the API and console
  hostnames
- External PostgreSQL with TLS and tested backups/PITR
- Pre-created Kubernetes Secrets, preferably synchronized from a secret
  manager using External Secrets Operator or an equivalent
- A persistent volume provisioner for gateway SQLite/audit state
- OIDC, SMTP and (for SaaS) Stripe configuration
- For production service-to-service encryption, a service mesh with strict
  mTLS; the chart can pass mesh injection annotations through
  `serviceMesh.podAnnotations`

## Required secrets

Create `gateway-secrets` (or set `gateway.existingSecret`) with the gateway
runtime credentials, including:
- `MASTER_ADMIN_KEY`
- `GATEWAY_PROVISIONING_KEY`
- `USAGE_INGESTION_KEY`
- any required tenant bootstrap/configuration values
- `METRICS_BEARER_TOKEN` (high-entropy token shared by both services)
- for self-hosted mode: `LICENSE_TOKEN`, `LICENSE_PUBLIC_KEY_PEM`,
  `LICENSE_PUBLIC_KEY_ID`, `LICENSE_DEPLOYMENT_ID`

Create `control-plane-secrets` (or set `controlPlane.existingSecret`) with:
- `CONTROL_PLANE_DATABASE_URL` (TLS-enabled PostgreSQL URL)
- OIDC issuer, audience, JWKS URL, client ID/secret, authorization/token
  endpoints, redirect URI and session secret
- SMTP host, port, username, password, sender and HTTPS invitation accept URL
- `GATEWAY_PROVISIONING_KEY`, `GATEWAY_CREDENTIAL_ENCRYPTION_KEY`,
  `USAGE_INGESTION_KEY`
- SaaS mode: Stripe secret key, webhook secret, plan price IDs and HTTPS
  success/cancel/portal return URLs
- self-hosted mode: the same signed license values as the gateway

The gateway and control plane must use identical provisioning and usage
service credentials. Never put secret values in Helm values files or Git.

## Install

Set immutable image tags and hostnames in an operator-owned values file, then:

```bash
helm upgrade --install sovereign ./deploy/helm/sovereign-trust-layer \
  --namespace sovereign-trust --create-namespace \
  --values ./operator-values.yaml
```

The TLS secret referenced by `ingress.tls.secretName` must already exist.
DNS for both ingress hosts must resolve from clients and from workloads because
the gateway and control plane call each other through their HTTPS ingress
hostnames.

For SaaS set `deploymentMode: saas`. For customer-managed deployments set
`deploymentMode: self_hosted` and supply a valid offline license in both
Secrets.

## Important architecture limits

- The gateway must remain at one replica. Its authorization and audit state
  currently uses local SQLite; scaling it horizontally would break shared
  state and idempotency assumptions. The chart fails if gateway replicas are
  set above one.
- Gateway state is persisted on a PVC. Select encrypted storage, snapshots and
  restore testing; the chart does not configure backup schedules.
- The control plane can scale horizontally when backed by a properly operated
  external PostgreSQL service.
- The chart does not deploy PostgreSQL inside Kubernetes.
- Ingress TLS terminates at the ingress controller; backend service traffic is
  HTTP unless a service mesh or equivalent provides mTLS. Strict mTLS is
  recommended for production.
- The default NetworkPolicy egress CIDR is broad so OIDC, SMTP, Stripe and
  managed PostgreSQL can be reached. Narrow
  `networkPolicy.externalEgressCIDRs` to the provider endpoints/CIDRs or use
  CNI FQDN policies before production.
- This is a single-gateway pilot deployment package, not a high-availability
  or production certification claim.

## Validation

Run `helm lint` and `helm template` before deployment. Review the rendered
manifests, secret references, ingress TLS, storage class, egress CIDRs and
service mesh policy for the target cluster.


## Prometheus monitoring

Both services expose `/metrics`, protected by the `METRICS_BEARER_TOKEN`
environment value in their existing Secrets. The endpoint returns 404 unless a
valid Bearer token is supplied. Do not expose this endpoint without that
credential.

When using Prometheus Operator, create a Secret named
`sovereign-trust-metrics` in the monitoring namespace with key `token` set to
the same high-entropy token. Set
`monitoring.serviceMonitor.enabled=true` and
`monitoring.prometheusRule.enabled=true`. The chart creates ServiceMonitors
and alerts for usage metering failures, audit-chain verification failures,
invalid Stripe webhook signatures and elevated HTTP 5xx rates. Prometheus
Operator CRDs must already be installed.


See `docs/MISSION_017_OBSERVABILITY_AND_RECOVERY.md` and
`ops/BACKUP_RESTORE_RUNBOOK.md` for metrics, alerting and restore procedures.

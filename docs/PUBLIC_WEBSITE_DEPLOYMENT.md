# Public Website — Preview and Deployment

## Current artifact

The public product website is a static, responsive HTML page at `web/index.html`. It introduces the product, trust gateway concepts, SaaS and self-hosted deployment intentions, current prototype scope, and links to the source and architecture documentation.

It intentionally does not include fake signup, login, billing, customer dashboards, or API-key creation. Those features require a secure backend and are not implemented by a static page.

## Preview locally

From the repository root, run:

```bash
python -m http.server 8080 --directory web
```

Then open `http://localhost:8080`.

## Deploy as a static site

A static hosting provider can publish the `web` directory:

- Build command: none
- Publish directory: `web`
- No environment variables are required for this static preview.

Use a dedicated custom domain and HTTPS when one is acquired and configured. Do not add secrets to the static site or expose gateway master keys, tenant credentials, signing keys, or provider tokens in browser code.

## Before public launch

1. Choose and register the product domain.
2. Review company/product naming and trademark availability.
3. Add a real contact address and privacy/legal pages before collecting personal information.
4. Add analytics only with a documented privacy decision and consent where required.
5. Run accessibility, mobile, link, and security-header checks.
6. Keep marketing claims aligned with verified implementation status.

## Not yet implemented

- Customer registration and login
- Organization creation and membership management
- SaaS tenant provisioning
- Customer dashboard connected to live APIs
- Billing, subscription enforcement, and usage metering
- Self-hosted release downloads and signed license entitlements
- Contact form or waitlist data collection

These must be implemented server-side with secure identity, authorization, rate limits, audit logging, and data-retention rules before they are exposed publicly.

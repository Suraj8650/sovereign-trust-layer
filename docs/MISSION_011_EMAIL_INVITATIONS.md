# Mission 011 — Email Invitation Delivery

## Delivered

- Provider-neutral SMTP adapter for organization invitations.
- Implicit TLS for SMTP port 465; mandatory STARTTLS for other configured ports.
- Certificate validation uses the platform default SSL trust store.
- Authenticated SMTP configuration is required.
- Sender header CR/LF rejection, bounded timeout and HTTPS invitation URL validation.
- Email contains a seven-day one-time invitation link in the URL fragment.
- The invitation token is not returned by the API in SMTP mode.
- SMTP delivery failures revoke the pending invitation and write a failure
  security event; provider error details and invitation tokens are not returned
  to clients or logged by the adapter.
- Browser captures the invitation fragment for the current tab, requires
  successful OIDC login, submits the token, and removes it from tab storage.
- Manual token display remains available only in non-strict local development.
- Strict startup refuses to run unless SMTP delivery is selected and configured.

## Required environment

- `INVITATION_DELIVERY_MODE=smtp`
- `SMTP_HOST`
- `SMTP_PORT` (465 for implicit TLS or a STARTTLS endpoint such as 587)
- `SMTP_USERNAME`
- `SMTP_PASSWORD`
- `SMTP_FROM`
- `INVITATION_ACCEPT_URL` (HTTPS base URL of the customer console)
- Optional `SMTP_TIMEOUT_SECONDS` (bounded to 1–60 seconds)

The SMTP account and DNS sender authentication (SPF, DKIM and DMARC) are
operator responsibilities. No SMTP provider account or credentials are
committed or configured in this repository.

## Validation

Unit tests mock the SMTP client and validate STARTTLS, implicit TLS, message
content, configuration rejection and safe failure messages. They do not prove
delivery through a real provider; perform a controlled end-to-end mail test
after configuring the provider's credentials and sender domain.

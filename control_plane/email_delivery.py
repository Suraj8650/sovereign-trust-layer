"""SMTP invitation delivery with mandatory TLS and no token logging."""
import os
import smtplib
import ssl
from email.message import EmailMessage
from urllib.parse import quote, urlparse


class EmailDeliveryError(Exception):
    pass


def invitation_delivery_mode():
    return os.getenv("INVITATION_DELIVERY_MODE", "manual").strip().lower()


def smtp_configuration_ready():
    host = os.getenv("SMTP_HOST", "").strip()
    sender = os.getenv("SMTP_FROM", "").strip()
    accept_url = os.getenv("INVITATION_ACCEPT_URL", "").strip()
    username = os.getenv("SMTP_USERNAME", "")
    password = os.getenv("SMTP_PASSWORD", "")
    try:
        port = int(os.getenv("SMTP_PORT", "587"))
        timeout = float(os.getenv("SMTP_TIMEOUT_SECONDS", "10"))
    except ValueError:
        return False
    parsed = urlparse(accept_url)
    secure_url = parsed.scheme == "https" and bool(parsed.hostname)
    local_url = (
        os.getenv("SESSION_COOKIE_SECURE", "true").lower() == "false"
        and parsed.scheme == "http"
        and parsed.hostname in {"localhost", "127.0.0.1"}
    )
    return bool(
        host and 1 <= port <= 65535 and 1 <= timeout <= 60
        and sender and "\n" not in sender and "\r" not in sender
        and not parsed.query and not parsed.fragment
        and (secure_url or local_url) and username and password
    )


def send_invitation_email(recipient, organization_name, role, token):
    if not smtp_configuration_ready():
        raise EmailDeliveryError("Invitation email delivery is not configured.")
    host = os.environ["SMTP_HOST"].strip()
    port = int(os.getenv("SMTP_PORT", "587"))
    sender = os.environ["SMTP_FROM"].strip()
    username = os.environ["SMTP_USERNAME"]
    password = os.environ["SMTP_PASSWORD"]
    accept_url = os.environ["INVITATION_ACCEPT_URL"].rstrip("/")
    timeout = float(os.getenv("SMTP_TIMEOUT_SECONDS", "10"))
    context = ssl.create_default_context()
    try:
        safe_org_name = " ".join(str(organization_name).split())[:160]
        invitation_url = accept_url + "/#invite=" + quote(token, safe="")
        message = EmailMessage()
        message["From"] = sender
        message["To"] = recipient
        message["Subject"] = "Invitation to join " + safe_org_name
        message.set_content(
            "You have been invited to join " + safe_org_name + " as " + role + ".\n\n"
            "Accept this invitation by signing in with the invited email address:\n"
            + invitation_url + "\n\n"
            "This link expires in seven days and can be used once. "
            "If you were not expecting this invitation, you can ignore this email."
        )
        if port == 465:
            with smtplib.SMTP_SSL(host, port, timeout=timeout, context=context) as server:
                server.login(username, password)
                server.send_message(message)
        else:
            with smtplib.SMTP(host, port, timeout=timeout) as server:
                server.ehlo()
                server.starttls(context=context)
                server.ehlo()
                server.login(username, password)
                server.send_message(message)
    except (OSError, smtplib.SMTPException, ValueError) as exc:
        # Deliberately do not include SMTP response bodies or invitation tokens.
        raise EmailDeliveryError("Invitation email could not be delivered.") from exc


def send_support_invitation_email(recipient, organization_name, scopes, expires_at, token):
    if not smtp_configuration_ready():
        raise EmailDeliveryError("Support invitation email delivery is not configured.")
    host = os.environ["SMTP_HOST"].strip()
    port = int(os.getenv("SMTP_PORT", "587"))
    sender = os.environ["SMTP_FROM"].strip()
    username = os.environ["SMTP_USERNAME"]
    password = os.environ["SMTP_PASSWORD"]
    accept_url = os.environ["INVITATION_ACCEPT_URL"].rstrip("/")
    timeout = float(os.getenv("SMTP_TIMEOUT_SECONDS", "10"))
    context = ssl.create_default_context()
    try:
        safe_org_name = " ".join(str(organization_name).split())[:160]
        invitation_url = accept_url + "/#support=" + quote(token, safe="")
        scope_text = ", ".join(scopes)
        message = EmailMessage()
        message["From"] = sender
        message["To"] = recipient
        message["Subject"] = "Time-limited support access for " + safe_org_name
        message.set_content(
            "A customer administrator approved time-limited support access for "
            + safe_org_name + ".\\n\\n"
            "Approved read-only scopes: " + scope_text + ".\\n"
            "Access expires: " + expires_at + ".\\n\\n"
            "Accept this grant by signing in with the invited email address:\\n"
            + invitation_url + "\\n\\n"
            "This grant cannot change organization settings, permissions, agents "
            "or credentials. If you were not expecting this access, ignore this email."
        )
        if port == 465:
            with smtplib.SMTP_SSL(host, port, timeout=timeout, context=context) as server:
                server.login(username, password)
                server.send_message(message)
        else:
            with smtplib.SMTP(host, port, timeout=timeout) as server:
                server.ehlo()
                server.starttls(context=context)
                server.ehlo()
                server.login(username, password)
                server.send_message(message)
    except (OSError, smtplib.SMTPException, ValueError) as exc:
        raise EmailDeliveryError("Support invitation email could not be delivered.") from exc

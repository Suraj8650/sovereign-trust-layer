"""Minimal Stripe Checkout, Billing Portal and webhook signature adapter."""
import hashlib
import hmac
import time
from urllib.parse import urlparse

import httpx


STRIPE_API_BASE = "https://api.stripe.com/v1"


class StripeIntegrationError(Exception):
    pass


def verify_stripe_signature(payload: bytes, signature_header: str, secret: str, tolerance=300, now=None):
    if not secret or not signature_header or not isinstance(payload, bytes):
        return False
    timestamp = None
    signatures = []
    try:
        for item in signature_header.split(","):
            key, value = item.split("=", 1)
            if key == "t" and timestamp is None:
                timestamp = int(value)
            elif key == "v1":
                signatures.append(value)
    except (ValueError, TypeError):
        return False
    current_time = int(time.time() if now is None else now)
    if timestamp is None or not signatures or abs(current_time - timestamp) > tolerance:
        return False
    signed_payload = str(timestamp).encode("ascii") + b"." + payload
    expected = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expected, candidate) for candidate in signatures)


def stripe_request(method, path, secret_key, data=None, idempotency_key=None):
    if not secret_key or not secret_key.startswith(("sk_test_", "sk_live_", "rk_test_", "rk_live_")):
        raise StripeIntegrationError("Stripe server credential is not configured.")
    headers = {}
    if idempotency_key:
        headers["Idempotency-Key"] = idempotency_key
    try:
        with httpx.Client(timeout=httpx.Timeout(15.0, connect=5.0)) as client:
            response = client.request(
                method,
                STRIPE_API_BASE + path,
                auth=httpx.BasicAuth(secret_key, ""),
                data=data,
                headers=headers,
            )
            response.raise_for_status()
            result = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise StripeIntegrationError("Stripe billing service is unavailable or rejected the request.") from exc
    if not isinstance(result, dict):
        raise StripeIntegrationError("Stripe returned an invalid response.")
    return result


def validated_stripe_redirect(url, allowed_hosts):
    if not isinstance(url, str) or not url or len(url) > 2048:
        raise StripeIntegrationError("Stripe returned an unsafe redirect URL.")
    try:
        parsed = urlparse(url)
    except ValueError as exc:
        raise StripeIntegrationError("Stripe returned an unsafe redirect URL.") from exc
    if parsed.scheme != "https" or parsed.hostname not in allowed_hosts or parsed.username or parsed.password:
        raise StripeIntegrationError("Stripe returned an unsafe redirect URL.")
    return url

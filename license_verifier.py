"""Offline Ed25519 license verification. This module never contains signing keys."""
import base64
import json
import os
import time

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


class LicenseValidationError(Exception):
    pass


def _decode_segment(value):
    if not isinstance(value, str) or not value:
        raise LicenseValidationError("Malformed license token.")
    try:
        padded = value + ("=" * (-len(value) % 4))
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise LicenseValidationError("Malformed license token.") from exc


def verify_license_token(token, public_key_pem, expected_product="sovereign-trust-layer", now=None):
    if not isinstance(token, str) or len(token) > 32768 or token.count(".") != 2:
        raise LicenseValidationError("License token is missing or malformed.")
    if not isinstance(public_key_pem, str) or not public_key_pem.strip():
        raise LicenseValidationError("License verification public key is not configured.")
    header_part, payload_part, signature_part = token.split(".")
    try:
        header = json.loads(_decode_segment(header_part))
        claims = json.loads(_decode_segment(payload_part))
        signature = _decode_segment(signature_part)
        public_key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
    except (ValueError, TypeError, json.JSONDecodeError, UnicodeDecodeError, UnsupportedAlgorithm) as exc:
        raise LicenseValidationError("License token or public key is malformed.") from exc
    if not isinstance(public_key, Ed25519PublicKey):
        raise LicenseValidationError("License public key must be Ed25519.")
    if not isinstance(header, dict) or header.get("alg") != "EdDSA" or header.get("typ") != "STL-LICENSE":
        raise LicenseValidationError("Unsupported license signing algorithm.")
    expected_kid = os.getenv("LICENSE_PUBLIC_KEY_ID", "")
    if not expected_kid or header.get("kid") != expected_kid:
        raise LicenseValidationError("License signing key identifier is not trusted.")
    signing_input = (header_part + "." + payload_part).encode("ascii")
    try:
        public_key.verify(signature, signing_input)
    except InvalidSignature as exc:
        raise LicenseValidationError("License signature verification failed.") from exc
    if not isinstance(claims, dict):
        raise LicenseValidationError("License claims are malformed.")

    required_strings = ("iss", "license_id", "customer_id", "deployment_id", "product", "edition")
    if any(not isinstance(claims.get(key), str) or not claims[key] for key in required_strings):
        raise LicenseValidationError("License identity claims are incomplete.")
    if claims["iss"] != "Sovereign Trust Licensing":
        raise LicenseValidationError("License issuer is not trusted.")
    if claims["product"] != expected_product or claims["edition"] != "self_hosted":
        raise LicenseValidationError("License is not valid for this product edition.")
    expected_deployment = os.getenv("LICENSE_DEPLOYMENT_ID", "")
    if not expected_deployment or claims["deployment_id"] != expected_deployment:
        raise LicenseValidationError("License is bound to a different or unconfigured deployment.")

    issued_at = claims.get("iat")
    not_before = claims.get("nbf")
    expires_at = claims.get("exp")
    grace_until = claims.get("grace_until")
    if any(not isinstance(value, int) or isinstance(value, bool) for value in (issued_at, not_before, expires_at, grace_until)):
        raise LicenseValidationError("License time claims are invalid.")
    current_time = int(time.time() if now is None else now)
    if issued_at > current_time + 60 or not_before > current_time + 60:
        raise LicenseValidationError("License is not yet valid.")
    if expires_at <= issued_at or not_before < issued_at or grace_until < expires_at:
        raise LicenseValidationError("License expiry or grace period is invalid.")
    if grace_until - expires_at > 30 * 86400:
        raise LicenseValidationError("Offline grace period exceeds the maximum allowed duration.")

    features = claims.get("features")
    limits = claims.get("limits")
    if not isinstance(features, list) or not all(isinstance(item, str) and item for item in features):
        raise LicenseValidationError("License features are invalid.")
    if not isinstance(limits, dict) or any(
        not isinstance(value, int) or isinstance(value, bool) or value < 0
        for value in limits.values()
    ):
        raise LicenseValidationError("License limits are invalid.")

    if current_time <= expires_at:
        state = "active"
    elif current_time <= grace_until:
        state = "grace"
    else:
        state = "expired"

    return {
        "license_id": claims["license_id"],
        "customer_id": claims["customer_id"],
        "deployment_id": claims["deployment_id"],
        "product": claims["product"],
        "edition": claims["edition"],
        "issuer": claims["iss"],
        "issued_at": issued_at,
        "not_before": not_before,
        "expires_at": expires_at,
        "grace_until": grace_until,
        "features": features,
        "limits": limits,
        "status": state,
        "key_id": header.get("kid"),
    }


def load_runtime_license(deployment_mode=None):
    mode = deployment_mode or os.getenv("DEPLOYMENT_MODE", "saas").strip().lower()
    required = os.getenv("LICENSE_REQUIRED", "true").lower() == "true"
    if mode != "self_hosted" or not required:
        return None
    token = os.getenv("LICENSE_TOKEN", "")
    public_key_pem = os.getenv("LICENSE_PUBLIC_KEY_PEM", "")
    return verify_license_token(token, public_key_pem)


def require_license_feature(feature, allow_grace=True):
    mode = os.getenv("DEPLOYMENT_MODE", "saas").strip().lower()
    required = os.getenv("LICENSE_REQUIRED", "true").lower() == "true"
    if mode != "self_hosted" or not required:
        return None
    try:
        claims = load_runtime_license(mode)
    except LicenseValidationError as exc:
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="A valid self-hosted license is required.") from exc
    if claims["status"] == "expired" or (claims["status"] == "grace" and not allow_grace):
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="Self-hosted license renewal is required.")
    if feature not in claims["features"]:
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="This feature is not included in the self-hosted license.")
    return claims


def license_status():
    mode = os.getenv("DEPLOYMENT_MODE", "saas").strip().lower()
    required = os.getenv("LICENSE_REQUIRED", "true").lower() == "true"
    if mode != "self_hosted" or not required:
        return {"required": False, "status": "not_applicable"}
    claims = load_runtime_license(mode)
    return {"required": True, **claims}


def validate_license_startup():
    claims = load_runtime_license()
    if claims and claims["status"] == "expired":
        raise LicenseValidationError("Self-hosted license and offline grace period have expired.")
    return claims


def enforce_license_limit(limit_name, used, feature, allow_grace=False):
    claims = require_license_feature(feature, allow_grace=allow_grace)
    if claims is None:
        return None
    limit = claims["limits"].get(limit_name)
    if limit is None:
        from fastapi import HTTPException
        raise HTTPException(status_code=403, detail="This license does not define the required capacity limit.")
    if used >= limit:
        from fastapi import HTTPException
        raise HTTPException(status_code=429, detail="Self-hosted license capacity limit reached.")
    return limit

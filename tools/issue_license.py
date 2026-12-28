#!/usr/bin/env python3
"""Issue an offline Trust Gateway license using an externally held Ed25519 key.

Example:
  python tools/issue_license.py --private-key /secure/issuer-private.pem \
      --claims /secure/customer-claims.json --output license.json

Never place the signing private key in the product repository or customer image.
"""
import argparse
import base64
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def b64url(value):
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def main():
    parser = argparse.ArgumentParser(description="Issue a signed Sovereign Trust self-hosted license.")
    parser.add_argument("--private-key", required=True, help="Path to externally stored Ed25519 PEM private key")
    parser.add_argument("--claims", required=True, help="Path to JSON license claims")
    parser.add_argument("--output", required=True, help="Output license envelope JSON path")
    args = parser.parse_args()

    private_pem = Path(args.private_key).read_bytes()
    key = serialization.load_pem_private_key(private_pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit("Signing key must be Ed25519.")
    claims = json.loads(Path(args.claims).read_text(encoding="utf-8"))
    payload = json.dumps(claims, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    envelope = {"payload": b64url(payload), "signature": b64url(key.sign(payload))}
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(envelope, separators=(",", ":")) + "\n", encoding="utf-8")
    output.chmod(0o600)
    print(f"Signed license written to {output}")


if __name__ == "__main__":
    main()

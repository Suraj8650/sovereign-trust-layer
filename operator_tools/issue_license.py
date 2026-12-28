#!/usr/bin/env python3
"""Offline license issuer. Keep the Ed25519 private key outside the repository."""
import argparse
import base64
import json
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def encode(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def main():
    parser = argparse.ArgumentParser(description="Issue an offline Sovereign Trust license token.")
    parser.add_argument("--private-key", required=True, help="Path to vendor-held Ed25519 private PEM file.")
    parser.add_argument("--payload", required=True, help="Path to JSON license claims.")
    parser.add_argument("--key-id", required=True, help="Trusted key identifier configured on customer services.")
    parser.add_argument("--output", help="Output file; defaults to stdout.")
    args = parser.parse_args()

    private_key = serialization.load_pem_private_key(
        Path(args.private_key).read_bytes(), password=None
    )
    if not isinstance(private_key, Ed25519PrivateKey):
        raise SystemExit("The signing key must be Ed25519.")
    claims = json.loads(Path(args.payload).read_text(encoding="utf-8"))
    header = {"alg": "EdDSA", "typ": "STL-LICENSE", "kid": args.key_id}
    header_part = encode(json.dumps(header, sort_keys=True, separators=(",", ":")).encode())
    payload_part = encode(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode())
    signing_input = (header_part + "." + payload_part).encode("ascii")
    signature = encode(private_key.sign(signing_input))
    token = header_part + "." + payload_part + "." + signature
    if args.output:
        Path(args.output).write_text(token + "\n", encoding="utf-8")
    else:
        print(token)


if __name__ == "__main__":
    main()

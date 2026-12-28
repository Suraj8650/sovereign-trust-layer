#!/usr/bin/env python3
"""Offline license issuer. Keep the Ed25519 private key outside the repository."""
import argparse
import base64
import getpass
import json
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from license_verifier import verify_license_token


def encode(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def main():
    parser = argparse.ArgumentParser(description="Issue an offline Sovereign Trust license token.")
    parser.add_argument("--private-key", required=True, help="Path to vendor-held Ed25519 private PEM file.")
    parser.add_argument("--payload", required=True, help="Path to JSON license claims.")
    parser.add_argument("--key-id", required=True, help="Trusted key identifier configured on customer services.")
    parser.add_argument("--output", help="Output file; defaults to stdout.")
    args = parser.parse_args()

    passphrase = getpass.getpass("Private key passphrase: ").encode("utf-8")
    private_key = serialization.load_pem_private_key(
        Path(args.private_key).read_bytes(), password=passphrase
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
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    os.environ["LICENSE_PUBLIC_KEY_ID"] = args.key_id
    os.environ["LICENSE_DEPLOYMENT_ID"] = str(claims.get("deployment_id", ""))
    verify_license_token(token, public_pem)
    if args.output:
        Path(args.output).write_text(token + "\n", encoding="utf-8")
    else:
        print(token)


if __name__ == "__main__":
    main()

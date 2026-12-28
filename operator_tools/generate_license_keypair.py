#!/usr/bin/env python3
"""Generate a vendor-held Ed25519 license signing keypair offline."""
import argparse
import getpass
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def main():
    parser = argparse.ArgumentParser(description="Generate an offline Sovereign Trust license keypair.")
    parser.add_argument("--private-output", required=True)
    parser.add_argument("--public-output", required=True)
    args = parser.parse_args()
    private_path = Path(args.private_output)
    public_path = Path(args.public_output)
    if private_path.exists() or public_path.exists():
        raise SystemExit("Refusing to overwrite an existing key file.")
    passphrase = getpass.getpass("Private key passphrase (minimum 16 characters): ")
    confirmation = getpass.getpass("Confirm passphrase: ")
    if len(passphrase) < 16 or passphrase != confirmation:
        raise SystemExit("Passphrase is too short or does not match.")
    private_key = Ed25519PrivateKey.generate()
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(passphrase.encode("utf-8")),
    )
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    private_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.parent.mkdir(parents=True, exist_ok=True)
    private_path.write_bytes(private_bytes)
    os.chmod(private_path, 0o600)
    public_path.write_bytes(public_bytes)
    os.chmod(public_path, 0o644)
    print("Private signing key created. Keep it offline and never upload it to GitHub.")
    print("Public verification key created. Distribute this key to licensed deployments.")


if __name__ == "__main__":
    main()

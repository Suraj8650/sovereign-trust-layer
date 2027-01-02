"""Cryptographic boundary tests for tenant provider credential encryption."""
import base64\nimport unittest\nfrom unittest.mock import patch

from tenant_provider_credentials import (
    encrypt_provider_secret,
    decrypt_provider_secret,
)
from fastapi import HTTPException


class ProviderCredentialCryptoTests(unittest.TestCase):
    def setUp(self):
        self.key = bytes(range(32))
        self.tenant = "tenant-alpha"
        self.credential = "credential-123"
        self.provider = "groq"
        self.model = "llama-3.3-70b-versatile"

    def test_secret_round_trips_with_authenticated_context(self):
        nonce, ciphertext, version = encrypt_provider_secret(
            self.tenant, self.credential, self.provider, self.model,
            "synthetic-provider-secret", version="test-v1", key=self.key,
        )
        self.assertNotIn(b"synthetic-provider-secret", ciphertext)
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        clear = AESGCM(self.key).decrypt(
            nonce, ciphertext,
            "|".join((self.tenant, self.credential, self.provider,
                      self.model, version)).encode("utf-8"),
        )
        self.assertEqual(clear.decode("utf-8"), "synthetic-provider-secret")

    def test_ciphertext_is_bound_to_tenant_and_provider(self):
        nonce, ciphertext, version = encrypt_provider_secret(
            self.tenant, self.credential, self.provider, self.model,
            "synthetic-provider-secret", version="test-v1", key=self.key,
        )
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        wrong_aad = "|".join(("tenant-other", self.credential, self.provider,
                              self.model, version)).encode("utf-8")
        with self.assertRaises(Exception):
            AESGCM(self.key).decrypt(nonce, ciphertext, wrong_aad)

    def test_decryption_requires_correct_tenant_context_and_key_version(self):
        nonce, ciphertext, version = encrypt_provider_secret(
            self.tenant, self.credential, self.provider, self.model,
            "synthetic-provider-secret", version="test-v1", key=self.key,
        )
        env = {
            "STL_PROVIDER_CREDENTIAL_KEK": base64.b64encode(self.key).decode("ascii"),
            "STL_PROVIDER_CREDENTIAL_KEK_VERSION": "test-v1",
        }
        with patch.dict("os.environ", env):
            self.assertEqual(
                decrypt_provider_secret(
                    self.tenant, self.credential, self.provider, self.model,
                    nonce, ciphertext, version,
                ),
                "synthetic-provider-secret",
            )
            with self.assertRaises(HTTPException):
                decrypt_provider_secret(
                    "tenant-other", self.credential, self.provider, self.model,
                    nonce, ciphertext, version,
                )

    def test_nonce_is_unique_for_repeated_encryption(self):
        first = encrypt_provider_secret(
            self.tenant, self.credential, self.provider, self.model,
            "same-secret", version="test-v1", key=self.key,
        )
        second = encrypt_provider_secret(
            self.tenant, self.credential, self.provider, self.model,
            "same-secret", version="test-v1", key=self.key,
        )
        self.assertNotEqual(first[0], second[0])


if __name__ == "__main__":
    unittest.main()

import hashlib
import hmac
import unittest

from control_plane.billing import verify_stripe_signature, validated_stripe_redirect, StripeIntegrationError


class StripeWebhookSecurityTests(unittest.TestCase):
    def test_accepts_valid_signature_with_multiple_v1_candidates(self):
        payload = b'{"id":"evt_123","type":"checkout.session.completed"}'
        secret = "whsec_example_secret"
        timestamp = 1700000000
        signed = str(timestamp).encode("ascii") + b"." + payload
        signature = hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()
        header = "t=" + str(timestamp) + ",v1=" + ("0" * 64) + ",v1=" + signature
        self.assertTrue(verify_stripe_signature(payload, header, secret, now=timestamp))

    def test_rejects_invalid_or_stale_signatures(self):
        payload = b'{"id":"evt_123"}'
        secret = "whsec_example_secret"
        timestamp = 1700000000
        signed = str(timestamp).encode("ascii") + b"." + payload
        signature = hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()
        self.assertFalse(verify_stripe_signature(payload, "t=1700000000,v1=bad", secret, now=timestamp))
        self.assertFalse(verify_stripe_signature(payload, "t=1700000000,v1=" + signature, secret, now=timestamp + 301))
        self.assertFalse(verify_stripe_signature(payload, "malformed", secret, now=timestamp))
        self.assertFalse(verify_stripe_signature(payload, "t=1700000000,v1=" + signature, "", now=timestamp))

    def test_only_stripe_hosted_https_redirects_are_allowed(self):
        self.assertEqual(
            validated_stripe_redirect("https://checkout.stripe.com/c/pay/cs_test_123", {"checkout.stripe.com"}),
            "https://checkout.stripe.com/c/pay/cs_test_123",
        )
        with self.assertRaises(StripeIntegrationError):
            validated_stripe_redirect("http://checkout.stripe.com/c/pay/cs_test_123", {"checkout.stripe.com"})
        with self.assertRaises(StripeIntegrationError):
            validated_stripe_redirect("https://attacker.example/collect", {"checkout.stripe.com"})
        with self.assertRaises(StripeIntegrationError):
            validated_stripe_redirect("https://checkout.stripe.com@attacker.example/collect", {"checkout.stripe.com"})


if __name__ == "__main__":
    unittest.main()

import os
import unittest
from unittest.mock import patch

from control_plane.email_delivery import (
    EmailDeliveryError,
    send_invitation_email,
    smtp_configuration_ready,
    send_support_invitation_email,
)


SMTP_ENV = {
    "SMTP_HOST": "smtp.example.test",
    "SMTP_PORT": "587",
    "SMTP_USERNAME": "smtp-user",
    "SMTP_PASSWORD": "smtp-password",
    "SMTP_FROM": "no-reply@example.test",
    "INVITATION_ACCEPT_URL": "https://console.example.test",
    "INVITATION_DELIVERY_MODE": "smtp",
    "SESSION_COOKIE_SECURE": "true",
}


class InvitationEmailDeliveryTests(unittest.TestCase):
    def test_requires_tls_endpoint_and_authenticated_smtp_configuration(self):
        with patch.dict(os.environ, SMTP_ENV, clear=True):
            self.assertTrue(smtp_configuration_ready())
            os.environ["INVITATION_ACCEPT_URL"] = "http://console.example.test"
            self.assertFalse(smtp_configuration_ready())
            os.environ["INVITATION_ACCEPT_URL"] = "https://console.example.test"
            os.environ["SMTP_PASSWORD"] = ""
            self.assertFalse(smtp_configuration_ready())

    def test_uses_starttls_and_never_returns_token_in_message_headers(self):
        with patch.dict(os.environ, SMTP_ENV, clear=True):
            with patch("control_plane.email_delivery.smtplib.SMTP") as smtp:
                server = smtp.return_value.__enter__.return_value
                send_invitation_email(
                    "person@example.test", "Example Org", "member", "secret-one-time-token"
                )
                server.starttls.assert_called_once()
                server.login.assert_called_once_with("smtp-user", "smtp-password")
                message = server.send_message.call_args.args[0]
                self.assertEqual(message["To"], "person@example.test")
                self.assertNotIn("secret-one-time-token", message["Subject"])
                self.assertNotIn("secret-one-time-token", message["To"])
                self.assertIn("#invite=secret-one-time-token", message.get_content())

    def test_support_invitation_uses_tls_and_contains_only_approved_scopes(self):
        with patch.dict(os.environ, SMTP_ENV, clear=True):
            with patch("control_plane.email_delivery.smtplib.SMTP") as smtp:
                server = smtp.return_value.__enter__.return_value
                send_support_invitation_email(
                    "support@example.test", "Example Org",
                    ["read_health", "read_security_events"],
                    "2027-01-01T12:00:00+00:00", "support-one-time-token"
                )
                server.starttls.assert_called_once()
                message = server.send_message.call_args.args[0]
                self.assertIn("#support=support-one-time-token", message.get_content())
                self.assertIn("read_health, read_security_events", message.get_content())
                self.assertNotIn("support-one-time-token", message["Subject"])
                self.assertNotIn("support-one-time-token", message["To"])

    def test_uses_implicit_tls_on_port_465(self):
        env = {**SMTP_ENV, "SMTP_PORT": "465"}
        with patch.dict(os.environ, env, clear=True):
            with patch("control_plane.email_delivery.smtplib.SMTP_SSL") as smtp_ssl:
                server = smtp_ssl.return_value.__enter__.return_value
                send_invitation_email(
                    "person@example.test", "Example Org", "viewer", "token-465"
                )
                server.login.assert_called_once()
                server.send_message.assert_called_once()
                server.starttls.assert_not_called()

    def test_delivery_failure_does_not_disclose_provider_details(self):
        with patch.dict(os.environ, SMTP_ENV, clear=True):
            with patch("control_plane.email_delivery.smtplib.SMTP") as smtp:
                smtp.return_value.__enter__.return_value.send_message.side_effect = OSError("sensitive server response")
                with self.assertRaises(EmailDeliveryError) as caught:
                    send_invitation_email("person@example.test", "Org", "member", "secret")
                self.assertEqual(str(caught.exception), "Invitation email could not be delivered.")
                self.assertNotIn("sensitive server response", str(caught.exception))


if __name__ == "__main__":
    unittest.main()

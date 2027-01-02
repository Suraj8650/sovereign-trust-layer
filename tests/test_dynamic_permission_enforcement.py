"""Regression tests for authoritative, tenant-scoped permission resolution."""
import sqlite3
import unittest
from unittest.mock import patch

from fastapi import HTTPException

import action_authorization as authorization


class DynamicPermissionEnforcementTests(unittest.TestCase):
    def test_managed_tenant_uses_database_permissions(self):
        database_permissions = [{
            "tenant_id": "tenant-a",
            "agent_id": "agent-a",
            "action": "send_email",
            "resource": "invoice-1",
            "allow_high_risk": False,
        }]
        with patch.object(authorization, "tenant_is_managed", return_value=True), \
             patch.object(authorization, "get_action_permissions", return_value=database_permissions), \
             patch.object(authorization, "ACTION_PERMISSIONS", []):
            self.assertEqual(
                authorization.permissions_for_tenant("tenant-a"),
                database_permissions,
            )

    def test_managed_tenant_with_no_permissions_does_not_fall_back_to_environment(self):
        static_permission = {
            "tenant_id": "tenant-a",
            "agent_id": "agent-a",
            "action": "send_email",
            "resource": "*",
            "allow_high_risk": True,
        }
        with patch.object(authorization, "tenant_is_managed", return_value=True), \
             patch.object(authorization, "get_action_permissions", return_value=[]), \
             patch.object(authorization, "ACTION_PERMISSIONS", [static_permission]), \
             patch.object(authorization, "ALLOW_LEGACY_ENV_CREDENTIALS", True):
            self.assertEqual(
                authorization.permissions_for_tenant("tenant-a"),
                [],
            )

    def test_legacy_environment_permissions_are_scoped_to_legacy_tenant(self):
        tenant_a = {"tenant_id": "tenant-a", "agent_id": "agent-a", "action": "read", "resource": "*"}
        tenant_b = {"tenant_id": "tenant-b", "agent_id": "agent-b", "action": "write", "resource": "*"}
        with patch.object(authorization, "tenant_is_managed", return_value=False), \
             patch.object(authorization, "ACTION_PERMISSIONS", [tenant_a, tenant_b]), \
             patch.object(authorization, "ALLOW_LEGACY_ENV_CREDENTIALS", True):
            self.assertEqual(
                authorization.permissions_for_tenant("tenant-a"),
                [tenant_a],
            )

    def test_legacy_environment_permissions_are_disabled_by_default(self):
        tenant_a = {"tenant_id": "tenant-a", "agent_id": "agent-a", "action": "read", "resource": "*"}
        with patch.object(authorization, "tenant_is_managed", return_value=False), \
             patch.object(authorization, "ACTION_PERMISSIONS", [tenant_a]), \
             patch.object(authorization, "ALLOW_LEGACY_ENV_CREDENTIALS", False):
            self.assertEqual(
                authorization.permissions_for_tenant("tenant-a"),
                [],
            )

    def test_permission_database_errors_fail_closed(self):
        with patch.object(
            authorization,
            "tenant_is_managed",
            side_effect=sqlite3.OperationalError("database unavailable"),
        ), patch.object(authorization, "ALLOW_LEGACY_ENV_CREDENTIALS", True):
            with self.assertRaises(HTTPException) as raised:
                authorization.permissions_for_tenant("tenant-a")
        self.assertEqual(raised.exception.status_code, 503)


if __name__ == "__main__":
    unittest.main()

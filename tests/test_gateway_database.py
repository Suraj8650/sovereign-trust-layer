import unittest

from gateway_database import HybridRow, PostgresConnection, _POSTGRES_WRITE_LOCK


class FakeCursor:
    def __init__(self, rows=(), description=()):
        self.rows = list(rows)
        self.description = description
        self.rowcount = len(self.rows)

    def fetchone(self):
        return self.rows.pop(0) if self.rows else None

    def fetchall(self):
        rows, self.rows = self.rows, []
        return rows

    def __iter__(self):
        return iter(self.fetchall())


class FakeConnection:
    def __init__(self):
        self.calls = []
        self.cursor_result = FakeCursor()

    def execute(self, sql, params=()):
        self.calls.append((sql, params))
        if "SELECT value" in sql:
            return FakeCursor([(7,)], [type("Column", (), {"name": "value"})()])
        return FakeCursor()


class GatewayDatabaseCompatibilityTests(unittest.TestCase):
    def test_hybrid_row_supports_name_and_index_access(self):
        row = HybridRow(("identity_id", "agent_id"), (17, "agent-a"))
        self.assertEqual(row["identity_id"], 17)
        self.assertEqual(row[0], 17)
        self.assertEqual(row["agent_id"], "agent-a")
        self.assertEqual(dict(zip(row.keys(), row._values)), {
            "identity_id": 17, "agent_id": "agent-a"
        })

    def test_qmark_placeholders_are_translated(self):
        raw = FakeConnection()
        db = PostgresConnection(raw)
        cursor = db.execute(
            "SELECT value FROM sample WHERE tenant_id = ? AND status = ?",
            ("tenant-a", "active"),
        )
        self.assertEqual(raw.calls[-1], (
            "SELECT value FROM sample WHERE tenant_id = %s AND status = %s",
            ("tenant-a", "active"),
        ))
        self.assertEqual(cursor.fetchone()["value"], 7)

    def test_begin_immediate_uses_transaction_scoped_advisory_lock(self):
        raw = FakeConnection()
        db = PostgresConnection(raw)
        db.execute("BEGIN IMMEDIATE")
        self.assertEqual(raw.calls[-1], (
            "SELECT pg_advisory_xact_lock(%s)", (_POSTGRES_WRITE_LOCK,)
        ))


if __name__ == "__main__":
    unittest.main()

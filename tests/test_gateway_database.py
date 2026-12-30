import unittest

from gateway_database import (
    HybridRow,
    PostgresConnection,
    _POSTGRES_WRITE_LOCK,
    translate_qmark_placeholders,
)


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

    def test_question_marks_inside_sql_literals_and_identifiers_are_preserved(self):
        statement = """SELECT '?' AS literal, "question?" FROM sample WHERE id = ? AND note = 'it''s ?'"""
        self.assertEqual(
            translate_qmark_placeholders(statement),
            """SELECT '?' AS literal, "question?" FROM sample WHERE id = %s AND note = 'it''s ?'""",
        )

    def test_question_marks_inside_line_and_nested_block_comments_are_preserved(self):
        statement = "SELECT ? -- ignore ?\n/* outer ? /* inner ? */ still ? */ WHERE id = ?"
        self.assertEqual(
            translate_qmark_placeholders(statement),
            "SELECT %s -- ignore ?\n/* outer ? /* inner ? */ still ? */ WHERE id = %s",
        )

    def test_question_marks_inside_dollar_quoted_bodies_are_preserved(self):
        statement = "SELECT $$ ? $$, $body$ ? $body$, ?"
        self.assertEqual(
            translate_qmark_placeholders(statement),
            "SELECT $$ ? $$, $body$ ? $body$, %s",
        )

    def test_unterminated_block_comment_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "Unterminated SQL block comment"):
            translate_qmark_placeholders("SELECT 1 /* unfinished ?")

    def test_begin_immediate_uses_transaction_scoped_advisory_lock(self):
        raw = FakeConnection()
        db = PostgresConnection(raw)
        db.execute("BEGIN IMMEDIATE")
        self.assertEqual(raw.calls[-1], (
            "SELECT pg_advisory_xact_lock(%s)", (_POSTGRES_WRITE_LOCK,)
        ))


if __name__ == "__main__":
    unittest.main()

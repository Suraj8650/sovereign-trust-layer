"""Contract tests for keeping synchronous database work off the ASGI event loop."""
import ast
from pathlib import Path
import unittest


class EventLoopNonblockingContractTests(unittest.TestCase):
    def _function_nodes(self, path):
        tree = ast.parse(Path(path).read_text(encoding="utf-8"))
        return {
            node.name: node
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }

    def test_action_database_routes_are_sync_threadpool_handlers(self):
        functions = self._function_nodes("action_authorization.py")
        for name in (
            "authorize_action",
            "get_approval",
            "decide_approval",
            "execute_authorized_action",
            "evaluate_current_policy",
        ):
            self.assertIn(name, functions)
            self.assertIsInstance(functions[name], ast.FunctionDef, name)

    def test_chat_route_is_sync_because_it_writes_audit_storage(self):
        functions = self._function_nodes("main.py")
        self.assertIsInstance(functions["chat"], ast.FunctionDef)


if __name__ == "__main__":
    unittest.main()

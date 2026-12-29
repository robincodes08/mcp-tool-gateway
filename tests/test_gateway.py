import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "examples"))
from mcp_tool_gateway import Decision, Gateway, Policy, Tool  # noqa: E402
from demo import build  # noqa: E402


class TestGateway(unittest.TestCase):
    def setUp(self):
        self.gw = build()

    def test_allowed_read(self):
        r = self.gw.call("get_balance", {"customer_id": "cust_1"})
        self.assertEqual(r.decision, Decision.ALLOWED)
        self.assertEqual(r.output["balance"], 420.0)

    def test_unknown_tool_denied(self):
        r = self.gw.call("delete_account", {})
        self.assertEqual(r.decision, Decision.DENIED)

    def test_allowlist(self):
        gw = Gateway(Policy(allowed_tools={"get_balance"}))
        gw.register(Tool("other", "x", lambda a: 1))
        self.assertEqual(gw.call("other").decision, Decision.DENIED)

    def test_missing_required_arg(self):
        r = self.gw.call("get_balance", {})
        self.assertEqual(r.decision, Decision.DENIED)
        self.assertIn("missing", r.reason)

    def test_wrong_type(self):
        r = self.gw.call("get_balance", {"customer_id": 123})
        self.assertEqual(r.decision, Decision.DENIED)

    def test_bool_is_not_number(self):
        r = self.gw.call("issue_refund",
                         {"customer_id": "c", "amount": True}, approved=True)
        self.assertEqual(r.decision, Decision.DENIED)

    def test_unknown_arg_rejected(self):
        r = self.gw.call("get_balance",
                         {"customer_id": "cust_1", "admin": True})
        self.assertEqual(r.decision, Decision.DENIED)

    def test_sensitive_needs_approval(self):
        r = self.gw.call("issue_refund", {"customer_id": "c", "amount": 10})
        self.assertEqual(r.decision, Decision.NEEDS_APPROVAL)

    def test_sensitive_with_approval(self):
        r = self.gw.call("issue_refund", {"customer_id": "c", "amount": 10},
                         approved=True)
        self.assertEqual(r.decision, Decision.ALLOWED)

    def test_policy_rule_caps_refund(self):
        r = self.gw.call("issue_refund", {"customer_id": "c", "amount": 9999},
                         approved=True)
        self.assertEqual(r.decision, Decision.DENIED)
        self.assertIn("auto-limit", r.reason)

    def test_negative_amount_denied(self):
        r = self.gw.call("issue_refund", {"customer_id": "c", "amount": -5},
                         approved=True)
        self.assertEqual(r.decision, Decision.DENIED)

    def test_rate_limit(self):
        now = [0.0]
        gw = Gateway(clock=lambda: now[0])
        gw.register(Tool("ping", "x", lambda a: "pong",
                         max_calls_per_minute=2))
        self.assertEqual(gw.call("ping").decision, Decision.ALLOWED)
        self.assertEqual(gw.call("ping").decision, Decision.ALLOWED)
        self.assertEqual(gw.call("ping").decision, Decision.RATE_LIMITED)
        now[0] = 61.0
        self.assertEqual(gw.call("ping").decision, Decision.ALLOWED)

    def test_audit_chain_and_tamper_detection(self):
        self.gw.call("get_balance", {"customer_id": "cust_1"})
        self.gw.call("nope", {})
        self.assertTrue(self.gw.verify_audit_chain())
        self.gw.audit[0]["decision"] = "denied"
        self.assertFalse(self.gw.verify_audit_chain())

    def test_secrets_redacted_in_audit(self):
        gw = Gateway()
        gw.register(Tool("login", "x", lambda a: "ok",
                         {"password": {"type": "string", "required": True}}))
        gw.call("login", {"password": "hunter2"})
        self.assertEqual(gw.audit[-1]["args"]["password"], "***")

    def test_tool_exception_is_denied_not_crash(self):
        gw = Gateway()
        gw.register(Tool("boom", "x", lambda a: 1 / 0))
        r = gw.call("boom")
        self.assertEqual(r.decision, Decision.DENIED)
        self.assertIn("tool error", r.reason)

    def test_every_call_audited(self):
        for _ in range(3):
            self.gw.call("get_balance", {"customer_id": "cust_1"})
        self.assertEqual(len(self.gw.audit), 3)


if __name__ == "__main__":
    unittest.main()

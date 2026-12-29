"""Offline demo: fictional billing tools behind the gateway. No API key."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from mcp_tool_gateway import Gateway, Policy, Tool  # noqa: E402

LEDGER = {"cust_1": {"balance": 420.0, "currency": "INR"}}  # fictional


def refund_cap(tool, args):
    if tool == "issue_refund" and args.get("amount", 0) > 500:
        return "refund above auto-limit 500: escalate to a human"
    return None


def build() -> Gateway:
    gw = Gateway(Policy(rules=[refund_cap]))
    gw.register(Tool(
        "get_balance", "Read a fictional customer balance",
        lambda a: LEDGER[a["customer_id"]],
        {"customer_id": {"type": "string", "required": True}}))
    gw.register(Tool(
        "issue_refund", "Issue a fictional refund (sensitive)",
        lambda a: {"refunded": a["amount"], "to": a["customer_id"]},
        {"customer_id": {"type": "string", "required": True},
         "amount": {"type": "number", "required": True, "min": 0}},
        sensitive=True))
    return gw


if __name__ == "__main__":
    gw = build()
    calls = [
        ("get_balance", {"customer_id": "cust_1"}, False),
        ("issue_refund", {"customer_id": "cust_1", "amount": 199}, False),
        ("issue_refund", {"customer_id": "cust_1", "amount": 199}, True),
        ("issue_refund", {"customer_id": "cust_1", "amount": 5000}, True),
        ("delete_account", {"customer_id": "cust_1"}, True),
        ("get_balance", {"customer_id": 123}, False),
    ]
    for name, args, approved in calls:
        r = gw.call(name, args, approved=approved)
        print(f"{name:15} -> {r.decision.value:15} {r.reason} {r.output or ''}")
    print("\naudit chain valid:", gw.verify_audit_chain())
    print(json.dumps(gw.audit[-1], indent=2))

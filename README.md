# mcp-tool-gateway

**The model proposes a tool call. This gateway decides.**

A small, dependency-free policy layer that sits between an LLM agent
(MCP-style tool use) and the tools it can call — allowlist, argument
validation, business policy rules, human approval for sensitive tools,
per-tool rate limits, secret redaction, and a tamper-evident audit log.

Built by [Piyush Mishra](https://github.com/robincodes08), a GenAI engineer
working on production Claude/MCP agent workflows and RAG systems. This is a
portfolio/reference project: all data in the demo is fictional, and no
employer or client code or data is included.

## Why

Giving an agent tools is easy. Giving it tools *safely* in a customer
environment is the actual engineering: a refund tool needs a cap and a
human in the loop, arguments from a model are untrusted input, and when
something goes wrong you need an audit trail you can trust. This repo is
that layer, small enough to read in one sitting.

## Architecture

```mermaid
flowchart LR
    A[LLM agent] -->|proposes call| G{Gateway}
    G -->|1 allowlist| G
    G -->|2 arg schema| G
    G -->|3 policy rules| G
    G -->|4 approval if sensitive| H[Human]
    G -->|5 rate limit| G
    G -->|allowed| T[Tool handler]
    G --> L[(Hash-chained audit log)]
```

Every call — allowed, denied, rate-limited, or awaiting approval — is
written to the audit log with secrets redacted. Each entry hashes the
previous one, so editing history breaks `verify_audit_chain()`.

## Quickstart (offline, no API key)

```bash
python examples/demo.py
python -m unittest discover -s tests -v
```

Demo output:

```text
get_balance     -> allowed         executed for agent {'balance': 420.0, 'currency': 'INR'}
issue_refund    -> needs_approval  sensitive tool requires human approval
issue_refund    -> allowed         executed for agent {'refunded': 199, 'to': 'cust_1'}
issue_refund    -> denied          refund above auto-limit 500: escalate to a human
delete_account  -> denied          unknown tool: delete_account
get_balance     -> denied          argument customer_id must be string

audit chain valid: True
```

## Use it

```python
from mcp_tool_gateway import Gateway, Policy, Tool

gw = Gateway(Policy(rules=[my_business_rule]))
gw.register(Tool(
    "issue_refund", "Issue a refund",
    handler=refund_handler,
    arg_schema={"customer_id": {"type": "string", "required": True},
                "amount": {"type": "number", "required": True, "min": 0}},
    sensitive=True,                 # needs approved=True
    max_calls_per_minute=10,
))
result = gw.call("issue_refund", {"customer_id": "c1", "amount": 199},
                 approved=True)
```

## Design decisions

- **Agents propose, policy decides.** Money-moving decisions are checked
  by deterministic rules, never left to model judgement alone.
- **Model output is untrusted input.** Unknown tools, unknown arguments,
  wrong types (including `True` passed as a number) and out-of-range
  values are denied before any handler runs.
- **Approval is a state, not a prompt.** Sensitive tools return
  `needs_approval`; the caller re-submits with `approved=True` after a
  human decides. The gateway itself never asks the model.
- **Audit everything, redact secrets.** Denied calls are logged too —
  they are often the interesting ones. Password/token/OTP-shaped values
  never reach the log.
- **Zero dependencies.** Standard library only, so the policy layer adds
  no supply-chain surface and runs in any Python 3.10+ environment.

## Limitations (honest)

- In-memory state: rate-limit windows and the audit log do not survive a
  restart. Production would persist the log (append-only store) and share
  rate limits across replicas.
- Argument schema is a JSON-Schema-lite subset (type/required/min/max/enum),
  not full JSON Schema.
- No transport: this is the decision layer, not an MCP server. It is
  designed to wrap tool handlers behind whatever transport you use.
- Approval identity is a boolean flag here; production needs an
  authenticated approver recorded in the audit entry.

## Tests

16 unit tests cover allowlist, schema validation, policy rules, approval,
rate limiting (with an injected clock), audit-chain tamper detection,
redaction, and tool-failure handling. CI runs them on every push.

## License

MIT

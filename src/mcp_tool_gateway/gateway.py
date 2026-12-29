"""Policy-enforcing gateway between an LLM agent and its tools.

The model proposes a tool call; this gateway decides. Every call passes
allowlist, argument-schema, policy-rule, approval and rate-limit checks
before execution, and every decision lands in a tamper-evident audit log.
Standard library only, so it runs anywhere with no API key.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable


class Decision(str, Enum):
    ALLOWED = "allowed"
    DENIED = "denied"
    NEEDS_APPROVAL = "needs_approval"
    RATE_LIMITED = "rate_limited"


@dataclass
class Tool:
    name: str
    description: str
    handler: Callable[[dict], Any]
    # JSON-schema-lite: {arg: {"type": "string|number|integer|boolean",
    #                          "required": bool, "max": number, "enum": [...]}}
    arg_schema: dict = field(default_factory=dict)
    sensitive: bool = False          # requires human approval
    max_calls_per_minute: int = 60


@dataclass
class Policy:
    allowed_tools: set | None = None        # None = all registered tools
    # Extra rules: fn(tool_name, args) -> str | None  (deny reason or None)
    rules: list = field(default_factory=list)
    redact_keys: tuple = ("password", "token", "secret", "api_key", "otp")


@dataclass
class CallResult:
    decision: Decision
    tool: str
    output: Any = None
    reason: str = ""
    audit_id: str = ""


_TYPES = {"string": str, "number": (int, float), "integer": int, "boolean": bool}
_SECRET_RE = re.compile(r"(sk-[A-Za-z0-9]{8,}|\b\d{6}\b(?=.*otp))", re.I)


def _validate_args(tool: Tool, args: dict) -> str | None:
    for name, spec in tool.arg_schema.items():
        if name not in args:
            if spec.get("required"):
                return f"missing required argument: {name}"
            continue
        value = args[name]
        expected = _TYPES.get(spec.get("type", "string"))
        if expected and not isinstance(value, expected):
            return f"argument {name} must be {spec['type']}"
        if isinstance(value, bool) and spec.get("type") != "boolean":
            return f"argument {name} must be {spec['type']}"
        if "max" in spec and isinstance(value, (int, float)) and value > spec["max"]:
            return f"argument {name} exceeds max {spec['max']}"
        if "min" in spec and isinstance(value, (int, float)) and value < spec["min"]:
            return f"argument {name} below min {spec['min']}"
        if "enum" in spec and value not in spec["enum"]:
            return f"argument {name} not in allowed values"
    unknown = set(args) - set(tool.arg_schema)
    if unknown and tool.arg_schema:
        return f"unknown arguments: {sorted(unknown)}"
    return None


class Gateway:
    def __init__(self, policy: Policy | None = None, clock=time.monotonic):
        self.policy = policy or Policy()
        self.tools: dict[str, Tool] = {}
        self.audit: list[dict] = []
        self._calls: dict[str, list[float]] = {}
        self._clock = clock
        self._last_hash = "genesis"

    def register(self, tool: Tool) -> None:
        self.tools[tool.name] = tool

    # -- audit -----------------------------------------------------------
    def _redact(self, obj: Any) -> Any:
        if isinstance(obj, dict):
            return {k: ("***" if k.lower() in self.policy.redact_keys
                        else self._redact(v)) for k, v in obj.items()}
        if isinstance(obj, str):
            return _SECRET_RE.sub("***", obj)
        if isinstance(obj, list):
            return [self._redact(v) for v in obj]
        return obj

    def _log(self, tool: str, args: dict, decision: Decision, reason: str) -> str:
        entry = {"ts": round(time.time(), 3), "tool": tool,
                 "args": self._redact(args), "decision": decision.value,
                 "reason": reason, "prev": self._last_hash}
        digest = hashlib.sha256(
            json.dumps(entry, sort_keys=True, default=str).encode()).hexdigest()
        entry["hash"] = digest
        self._last_hash = digest
        self.audit.append(entry)
        return digest[:12]

    def verify_audit_chain(self) -> bool:
        prev = "genesis"
        for entry in self.audit:
            if entry["prev"] != prev:
                return False
            body = {k: v for k, v in entry.items() if k != "hash"}
            digest = hashlib.sha256(
                json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()
            if digest != entry["hash"]:
                return False
            prev = entry["hash"]
        return True

    # -- main entry --------------------------------------------------------
    def call(self, tool_name: str, args: dict | None = None,
             approved: bool = False, actor: str = "agent") -> CallResult:
        args = args or {}

        def finish(decision, reason="", output=None):
            audit_id = self._log(tool_name, args, decision, reason)
            return CallResult(decision, tool_name, output, reason, audit_id)

        tool = self.tools.get(tool_name)
        if tool is None:
            return finish(Decision.DENIED, f"unknown tool: {tool_name}")
        if self.policy.allowed_tools is not None and \
                tool_name not in self.policy.allowed_tools:
            return finish(Decision.DENIED, "tool not on allowlist")
        error = _validate_args(tool, args)
        if error:
            return finish(Decision.DENIED, error)
        for rule in self.policy.rules:
            reason = rule(tool_name, args)
            if reason:
                return finish(Decision.DENIED, reason)
        if tool.sensitive and not approved:
            return finish(Decision.NEEDS_APPROVAL,
                          "sensitive tool requires human approval")
        now = self._clock()
        window = [t for t in self._calls.get(tool_name, []) if now - t < 60]
        if len(window) >= tool.max_calls_per_minute:
            self._calls[tool_name] = window
            return finish(Decision.RATE_LIMITED,
                          f"over {tool.max_calls_per_minute} calls/minute")
        window.append(now)
        self._calls[tool_name] = window
        try:
            output = tool.handler(args)
        except Exception as exc:  # tool failure is data, not a crash
            return finish(Decision.DENIED, f"tool error: {exc}")
        return finish(Decision.ALLOWED, f"executed for {actor}", output)

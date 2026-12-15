"""ADAP play terminal (MOCK).

Stand-in for adap-gateway. It is not a product and it is not the Node gateway.
v1 trusts this local process. v2 will verify its seal.

The terminal is the authority gate. It decides whether this agent, acting for
this principal, may call this tool. On allow it signs a spec-shaped receipt,
injects the ``_adap`` extract, and forwards the call. On block it writes a
trace event and does not forward. Sluice never sees a call this process drops.
"""

from __future__ import annotations

import argparse
import json
import select
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from adap_receipt import (
    issuer_key_id,
    load_or_create_key,
    sha256_hex,
    sha256_prefixed,
    sign_receipt,
    utc_now,
    canonical_json,
)
from tool import SERVER_ID, TOOL_DEFINITION, TOOL_NAME

ISSUER = "adap-play-terminal-mock"
POLICY_NAME = "play-terminal-grants"
POLICY_VERSION = "0.1.0"

# In-memory grant table. Alice's writer may call gmail.send. Bob's writer may not.
GRANTS = frozenset({("user:alice", "writer", TOOL_NAME)})

POLICY_DOCUMENT = {
    "policyName": POLICY_NAME,
    "policyVersion": POLICY_VERSION,
    "grants": [
        {"principal_id": "user:alice", "agent_role": "writer", "tool": TOOL_NAME},
    ],
}


def _new_id(prefix: str) -> str:
    import secrets

    # 48 bits of time plus 80 bits of randomness, Crockford base32, 26 chars.
    alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    millis = int(time.time() * 1000) & ((1 << 48) - 1)
    value = (millis << 80) | (secrets.randbits(80))
    chars: list[str] = []
    for _ in range(26):
        chars.append(alphabet[value & 31])
        value >>= 5
    return prefix + "".join(reversed(chars))


def _prefixed(value: str) -> str:
    if value.startswith("sha256:"):
        return value
    return "sha256:" + value


def delegation_id(principal_id: str, agent_role: str) -> str:
    who = principal_id.split(":")[-1]
    return f"del_{who}_{agent_role}"


@dataclass
class TerminalResult:
    decision: str
    call_id: str
    receipt_id: str | None
    latency_us: int
    forward: str | None
    error_line: str | None
    receipt: dict[str, Any] | None
    trace: dict[str, Any]


class PlayTerminal:
    """MOCK authority gate. Signs receipts and injects ``_adap``."""

    def __init__(self, trace_dir: Path, key_path: Path | None = None) -> None:
        self.trace_dir = Path(trace_dir)
        self.trace_dir.mkdir(parents=True, exist_ok=True)
        self._private, self.public_spki = load_or_create_key(
            key_path or self.trace_dir / "mock-issuer.key"
        )
        self.policy_hash = sha256_hex(canonical_json(POLICY_DOCUMENT))
        self.tool_hash = sha256_prefixed(TOOL_DEFINITION)
        self._trace_path = self.trace_dir / "terminal.jsonl"
        self._receipt_path = self.trace_dir / "receipts.jsonl"
        (self.trace_dir / "mock-issuer.pub").write_text(self.public_spki + "\n")

    def handle(self, request: dict[str, Any], *, record: bool = True) -> TerminalResult:
        started = time.perf_counter_ns()
        method = request.get("method")
        if method != "tools/call":
            body = json.dumps(request, separators=(",", ":"))
            return TerminalResult(
                decision="forward",
                call_id="",
                receipt_id=None,
                latency_us=(time.perf_counter_ns() - started) // 1000,
                forward=body,
                error_line=None,
                receipt=None,
                trace={},
            )

        actor = request.get("_actor") if isinstance(request.get("_actor"), dict) else {}
        principal = actor.get("principal_id") if isinstance(actor.get("principal_id"), str) else ""
        agent_id = actor.get("agent_id") if isinstance(actor.get("agent_id"), str) else ""
        role = actor.get("agent_role") if isinstance(actor.get("agent_role"), str) else ""
        params = request.get("params") if isinstance(request.get("params"), dict) else {}
        tool = params.get("name") if isinstance(params.get("name"), str) else ""
        args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}

        allowed = bool(principal and agent_id and role and tool) and (
            (principal, role, tool) in GRANTS
        )
        decision = "allow" if allowed else "block"
        call_id = _new_id("call_")
        receipt_id = _new_id("rcpt_")
        did = delegation_id(principal or "unknown", role or "unknown")
        receipt = self._receipt(
            receipt_id=receipt_id,
            principal_id=principal or "unknown",
            agent_id=agent_id or "unknown",
            agent_role=role or "unknown",
            delegation=did,
            tool=tool or TOOL_NAME,
            args=args,
            allowed=allowed,
        )
        latency_us = (time.perf_counter_ns() - started) // 1000
        trace = {
            "source": "play-terminal-mock",
            "call_id": call_id,
            "receipt_id": receipt_id,
            "decision": decision,
            "latency_us": latency_us,
            "principal_id": principal or "unknown",
            "agent_id": agent_id or "unknown",
            "agent_role": role or "unknown",
            "tool": tool,
            "tool_definition_hash": self.tool_hash,
            "intent_hash": _prefixed(receipt["execution"]["intentHash"]),
            "policy_content_hash": _prefixed(receipt["policy"]["contentHash"]),
            "reason": receipt["decision"]["reason"],
            "ts": receipt["decidedAt"],
        }
        if record:
            self._append(self._trace_path, trace)
            self._append(self._receipt_path, receipt)

        if not allowed:
            reason = (
                "ADAP play terminal (MOCK) denied this call."
                if principal and role and tool
                else "ADAP play terminal (MOCK) denied this call: missing actor or tool."
            )
            error = {
                "jsonrpc": "2.0",
                "id": request.get("id"),
                "error": {
                    "code": -32001,
                    "message": reason,
                    "data": {
                        "gate": "terminal",
                        "decision": "block",
                        "call_id": call_id,
                        "receipt_id": receipt_id,
                    },
                },
            }
            return TerminalResult(
                decision="block",
                call_id=call_id,
                receipt_id=receipt_id,
                latency_us=latency_us,
                forward=None,
                error_line=json.dumps(error, separators=(",", ":")),
                receipt=receipt,
                trace=trace,
            )

        forwarded = {
            key: value for key, value in request.items() if key != "_actor"
        }
        forwarded["_adap"] = {
            "receipt_id": receipt_id,
            "principal_id": principal,
            "agent_id": agent_id,
            "agent_role": role,
            "actor_type": "non_human_agent",
            "delegation_chain": [agent_id],
            "tool_definition_hash": self.tool_hash,
            "intent_hash": _prefixed(receipt["execution"]["intentHash"]),
            "policy_content_hash": _prefixed(receipt["policy"]["contentHash"]),
            "call_id": call_id,
        }
        return TerminalResult(
            decision="allow",
            call_id=call_id,
            receipt_id=receipt_id,
            latency_us=latency_us,
            forward=json.dumps(forwarded, separators=(",", ":")),
            error_line=None,
            receipt=receipt,
            trace=trace,
        )

    def _receipt(
        self,
        *,
        receipt_id: str,
        principal_id: str,
        agent_id: str,
        agent_role: str,
        delegation: str,
        tool: str,
        args: dict[str, Any],
        allowed: bool,
    ) -> dict[str, Any]:
        tool_name = f"{SERVER_ID}.{tool}" if tool else f"{SERVER_ID}.{TOOL_NAME}"
        target = f"mcp/{SERVER_ID}/{tool}" if tool else f"mcp/{SERVER_ID}/{TOOL_NAME}"
        intent_body = {"arguments": args, "toolName": tool_name}
        delegation_body = {
            "agent_role": agent_role,
            "delegation_id": delegation,
            "principal_id": principal_id,
            "subject": agent_id,
            "tool": tool,
        }
        unsigned: dict[str, Any] = {
            "v": 1,
            "kind": "adap.receipt",
            "receiptId": receipt_id,
            "issuer": ISSUER,
            "issuerKeyId": issuer_key_id(self.public_spki),
            "decidedAt": utc_now(),
            "intent": {
                "toolName": tool_name,
                "argsHash": sha256_hex(canonical_json(args)),
                "argsRedacted": {key: "[redacted]" for key in args},
            },
            "identity": {
                "agentId": agent_id,
                "actorType": "non_human_agent",
                "agentRole": agent_role,
                "principalId": principal_id,
                "delegationChain": [agent_id],
            },
            "authority": {
                "principalId": principal_id,
                "chain": [
                    {
                        "delegationId": delegation,
                        "subject": agent_id,
                        "hash": sha256_hex(canonical_json(delegation_body)),
                    }
                ],
            },
            "policy": {
                "policyUri": f"{POLICY_NAME}@{POLICY_VERSION}",
                "policyName": POLICY_NAME,
                "policyVersion": POLICY_VERSION,
                "ruleId": "gmail_send_grant" if allowed else "grant_denied",
                "contentHash": self.policy_hash,
            },
            "decision": {
                "action": "ALLOW" if allowed else "BLOCK",
                "outcome": "allowed" if allowed else "rejected",
                "reason": (
                    "Grant table allows this principal's writer to call the tool."
                    if allowed
                    else "Grant table does not allow this principal's writer to call the tool."
                ),
                "alertSeverity": "LOW" if allowed else "MEDIUM",
                "matched": True,
                "failureMode": "NONE" if allowed else "RULE_VIOLATION",
            },
            "execution": {
                "targetSystem": target,
                "intentHash": sha256_hex(canonical_json(intent_body)),
                "executed": False,
                "toolDefinitionHash": self.tool_hash,
            },
            "extensions": {
                "mock": True,
                "implementation": ISSUER,
            },
            "integrity": {"contentHash": ""},
        }
        return sign_receipt(unsigned, self._private)

    @staticmethod
    def _append(path: Path, payload: dict[str, Any]) -> None:
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, separators=(",", ":")) + "\n")


def _read_response(stream: Any, timeout: float) -> str:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        ready, _, _ = select.select([stream], [], [], 0.2)
        if not ready:
            continue
        line = stream.readline()
        if line == "":
            raise EOFError("upstream closed stdout")
        text = line.strip()
        if not text:
            continue
        try:
            message = json.loads(text)
        except json.JSONDecodeError:
            continue
        if isinstance(message, dict) and ("result" in message or "error" in message):
            return text
    raise TimeoutError("timed out waiting for Sluice")


def serve(terminal: PlayTerminal, *, config: str, forward: bool) -> None:
    print(
        "ADAP play terminal (MOCK) — stand-in for adap-gateway, not a product. "
        "v1 trusts this local process. v2 will verify its seal.",
        file=sys.stderr,
        flush=True,
    )
    sluice = None
    if forward:
        import subprocess

        sluice = subprocess.Popen(
            [sys.executable, "-m", "sluice", "stdio", "--config", config, "--log-level", "warn"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
    try:
        for line in sys.stdin:
            text = line.strip()
            if not text:
                continue
            try:
                message = json.loads(text)
            except json.JSONDecodeError:
                print(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {"code": -32700, "message": "parse error"},
                        }
                    ),
                    flush=True,
                )
                continue
            if not isinstance(message, dict):
                continue
            result = terminal.handle(message)
            if result.decision == "block":
                print(result.error_line, flush=True)
                continue
            if not forward:
                print(result.forward, flush=True)
                continue
            assert sluice is not None and sluice.stdin is not None and sluice.stdout is not None
            sluice.stdin.write(result.forward + "\n")
            sluice.stdin.flush()
            print(_read_response(sluice.stdout, timeout=20), flush=True)
    finally:
        if sluice is not None and sluice.stdin is not None:
            sluice.stdin.close()
            try:
                sluice.wait(timeout=5)
            except Exception:
                sluice.kill()


def main() -> None:
    parser = argparse.ArgumentParser(description="ADAP play terminal (MOCK)")
    parser.add_argument("--config", default="sluice-config.yaml")
    parser.add_argument("--trace-dir", default="trace")
    parser.add_argument(
        "--no-forward",
        action="store_true",
        help="Decide and inject _adap, but do not spawn Sluice.",
    )
    args = parser.parse_args()
    terminal = PlayTerminal(trace_dir=Path(args.trace_dir))
    serve(terminal, config=args.config, forward=not args.no_forward)


if __name__ == "__main__":
    main()

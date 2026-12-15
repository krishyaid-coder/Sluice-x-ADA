"""Read the ``_adap`` receipt-extract off an MCP JSON-RPC request.

The block is optional. A missing or malformed block returns ``None`` and never
raises. Callers that have the feature switched off should not call this at all.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import structlog

log = structlog.get_logger()

_STRING_FIELDS = (
    "receipt_id",
    "principal_id",
    "agent_id",
    "agent_role",
    "actor_type",
    "tool_definition_hash",
    "intent_hash",
    "policy_content_hash",
    "call_id",
)


@dataclass(frozen=True)
class AdapContext:
    """The ten fields Sluice uses from an authority receipt-extract."""

    receipt_id: str
    principal_id: str
    agent_id: str
    agent_role: str
    actor_type: str
    delegation_chain: tuple[str, ...]
    tool_definition_hash: str
    intent_hash: str
    policy_content_hash: str
    call_id: str

    def to_audit(self, verified: bool | str) -> dict[str, Any]:
        """The audit sub-object. ``call_id`` is the join key with the gateway log."""

        return {
            "receipt_id": self.receipt_id,
            "principal_id": self.principal_id,
            "agent_id": self.agent_id,
            "agent_role": self.agent_role,
            "actor_type": self.actor_type,
            "tool_definition_hash": self.tool_definition_hash,
            "intent_hash": self.intent_hash,
            "policy_content_hash": self.policy_content_hash,
            "call_id": self.call_id,
            "verified": verified,
        }


def parse_adap_context(request: str | dict[str, Any] | None) -> AdapContext | None:
    """Pull ``_adap`` off a JSON-RPC request. Absent or unusable means ``None``."""

    try:
        if request is None:
            return None
        if isinstance(request, str):
            payload = json.loads(request)
        elif isinstance(request, dict):
            payload = request
        else:
            return None
        if not isinstance(payload, dict) or "_adap" not in payload:
            return None
        block = payload.get("_adap")
        if not isinstance(block, dict):
            log.warning("adap_context_malformed", reason="_adap is not an object")
            return None
        chain = block.get("delegation_chain")
        if not isinstance(chain, list) or any(not isinstance(item, str) for item in chain):
            log.warning("adap_context_malformed", reason="delegation_chain")
            return None
        fields: dict[str, str] = {}
        for key in _STRING_FIELDS:
            value = block.get(key)
            if not isinstance(value, str) or value == "":
                log.warning("adap_context_malformed", reason=key)
                return None
            fields[key] = value
        ctx = AdapContext(delegation_chain=tuple(chain), **fields)
        log.debug("adap_context_parsed", receipt_id=ctx.receipt_id, call_id=ctx.call_id)
        return ctx
    except json.JSONDecodeError:
        if isinstance(request, str) and "_adap" in request:
            log.warning("adap_context_malformed", reason="request body is not JSON")
        return None
    except Exception:
        log.warning("adap_context_malformed", reason="unreadable")
        return None

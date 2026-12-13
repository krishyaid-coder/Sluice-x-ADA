"""Read the ``_adap`` receipt-extract off an MCP JSON-RPC request.

The block is optional. Callers that do not send it are unchanged.
A missing or malformed block returns ``None`` and never raises.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any


_STRING_FIELDS = (
    "receipt_id",
    "principal_id",
    "agent_id",
    "agent_role",
    "tool_definition_hash",
    "call_id",
)


@dataclass(frozen=True)
class AdapContext:
    """The seven fields Sluice uses from a terminal receipt-extract."""

    receipt_id: str
    principal_id: str
    agent_id: str
    agent_role: str
    delegation_chain: tuple[str, ...]
    tool_definition_hash: str
    call_id: str

    def to_audit(self) -> dict[str, str]:
        """The subset written onto a Sluice decision event.

        ``call_id`` is included so the terminal's trace and this audit row
        join into one story. Sluice records the hash; it does not recompute it.
        """

        return {
            "receipt_id": self.receipt_id,
            "principal_id": self.principal_id,
            "agent_id": self.agent_id,
            "tool_definition_hash": self.tool_definition_hash,
            "call_id": self.call_id,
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
        if not isinstance(payload, dict):
            return None
        block = payload.get("_adap")
        if not isinstance(block, dict):
            return None
        chain = block.get("delegation_chain")
        if not isinstance(chain, list) or any(not isinstance(item, str) for item in chain):
            return None
        fields: dict[str, str] = {}
        for key in _STRING_FIELDS:
            value = block.get(key)
            if not isinstance(value, str) or value == "":
                return None
            fields[key] = value
        return AdapContext(delegation_chain=tuple(chain), **fields)
    except Exception:
        return None

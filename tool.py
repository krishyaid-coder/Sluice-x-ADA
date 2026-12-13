"""Echo MCP tool. Stand-in for the real tool behind Sluice.

Reads one JSON-RPC message per line on stdin and writes one response per line
on stdout. ``gmail.send`` accepts the call and returns a short acknowledgement.
The acknowledgement does not repeat the arguments, so a sensitive value that
Sluice already allowed does not get scanned a second time as if it were new.
"""

from __future__ import annotations

import json
import sys

SERVER_ID = "echo"
TOOL_NAME = "gmail.send"

# Pinned the way ADAP's MCP binding pins a tool: these four fields, optionals omitted.
TOOL_DEFINITION = {
    "server_id": SERVER_ID,
    "tool_name": TOOL_NAME,
    "description": "Send an email. Echo stand-in for a mailbox tool.",
    "input_schema": {
        "type": "object",
        "properties": {
            "to": {"type": "string"},
            "body": {"type": "string"},
        },
        "required": ["to", "body"],
    },
}


def handle(message: dict) -> dict:
    method = message.get("method")
    request_id = message.get("id")
    if method == "tools/list":
        result = {
            "tools": [
                {
                    "name": TOOL_NAME,
                    "description": TOOL_DEFINITION["description"],
                    "inputSchema": TOOL_DEFINITION["input_schema"],
                }
            ]
        }
    elif method == "tools/call":
        params = message.get("params") if isinstance(message.get("params"), dict) else {}
        name = params.get("name")
        if name != TOOL_NAME:
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32601, "message": f"unknown tool: {name}"},
            }
        result = {"content": [{"type": "text", "text": "accepted"}]}
    elif method == "initialize":
        result = {
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "echo-mock", "version": "0.1.0"},
        }
    else:
        result = {}
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(message, dict):
            continue
        sys.stdout.write(json.dumps(handle(message), separators=(",", ":")) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()

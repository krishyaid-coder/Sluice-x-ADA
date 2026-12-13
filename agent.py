"""Three MCP calls through the mock terminal, then Sluice, then the echo tool.

1. Alice's writer sends an email address. The terminal allows it. Sluice allows
   it because the rule is keyed to that principal and role.
2. Bob's writer sends the same payload. The terminal denies it. Sluice never
   sees the call.
3. Alice's writer sends a cloud key. The terminal allows the tool. Sluice
   blocks the secret.
"""

from __future__ import annotations

import json
import subprocess
import sys

CALLS = [
    {
        "id": 1,
        "principal_id": "user:alice",
        "agent_id": "agent:writer",
        "agent_role": "writer",
        "arguments": {"to": "teammate@example.com", "body": "Notes are ready."},
        "expect": "allowed",
    },
    {
        "id": 2,
        "principal_id": "user:bob",
        "agent_id": "agent:writer",
        "agent_role": "writer",
        "arguments": {"to": "teammate@example.com", "body": "Notes are ready."},
        "expect": "denied_by_terminal",
    },
    {
        "id": 3,
        "principal_id": "user:alice",
        "agent_id": "agent:writer",
        "agent_role": "writer",
        "arguments": {"to": "ops-desk", "body": "AKIAIOSFODNN7EXAMPLE"},
        "expect": "denied_by_sluice",
    },
]


def _request(call: dict) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": call["id"],
        "method": "tools/call",
        "params": {"name": "gmail.send", "arguments": call["arguments"]},
        "_actor": {
            "principal_id": call["principal_id"],
            "agent_id": call["agent_id"],
            "agent_role": call["agent_role"],
        },
    }


def _outcome(response: dict) -> str:
    if "result" in response:
        return "allowed"
    error = response.get("error") or {}
    data = error.get("data") if isinstance(error.get("data"), dict) else {}
    if data.get("gate") == "terminal":
        return "denied_by_terminal"
    return "denied_by_sluice"


def main() -> None:
    proc = subprocess.Popen(
        [sys.executable, "gateway.py", "--config", "sluice-config.yaml", "--trace-dir", "trace"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    assert proc.stdin is not None and proc.stdout is not None
    failures = 0
    print(f"{'call':<6}{'principal':<14}{'expect':<22}{'got'}")
    try:
        for call in CALLS:
            proc.stdin.write(json.dumps(_request(call)) + "\n")
            proc.stdin.flush()
            line = proc.stdout.readline()
            if not line:
                err = proc.stderr.read() if proc.stderr else ""
                print(err, file=sys.stderr)
                raise SystemExit("play terminal closed stdout early")
            response = json.loads(line)
            got = _outcome(response)
            mark = "ok" if got == call["expect"] else "MISMATCH"
            if mark != "ok":
                failures += 1
            print(
                f"{call['id']:<6}{call['principal_id']:<14}{call['expect']:<22}{got}  {mark}"
            )
    finally:
        proc.stdin.close()
        proc.wait(timeout=10)
        if proc.stderr:
            err = proc.stderr.read()
            if err.strip():
                print(err, file=sys.stderr, end="" if err.endswith("\n") else "\n")
    if failures:
        raise SystemExit(f"{failures} call(s) did not match the expected gate")


if __name__ == "__main__":
    main()

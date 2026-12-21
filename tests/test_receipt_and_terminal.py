from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import importlib.util

from adap_receipt import canonical_json, content_hash_of, verify_receipt
from gateway import PlayTerminal

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "tests" / "fixtures" / "adap-example-receipt.json"
PUBLISHED_HASH = "35a2f27d1d11b306fbbfa81d0345afe66db6c9087d760eec7f20644744f2511c"

_stitch_spec = importlib.util.spec_from_file_location(
    "adap_stitch", ROOT / "trace" / "stitch.py"
)
assert _stitch_spec is not None and _stitch_spec.loader is not None
_stitch = importlib.util.module_from_spec(_stitch_spec)
_stitch_spec.loader.exec_module(_stitch)
stitch = _stitch.stitch


def test_canonical_json_matches_published_receipt_hash():
    receipt = json.loads(EXAMPLE.read_text())
    assert content_hash_of(receipt) == PUBLISHED_HASH
    assert canonical_json({"10": 1, "2": 0, "9": 2, "a": 3}) == '{"10":1,"2":0,"9":2,"a":3}'


def _call(principal: str, tool: str = "gmail.send") -> dict:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool, "arguments": {"to": "a@b.co", "body": "hi"}},
        "_actor": {
            "principal_id": principal,
            "agent_id": "agent:writer",
            "agent_role": "writer",
        },
    }


def test_terminal_allow_block_and_signed_receipt(tmp_path: Path):
    terminal = PlayTerminal(trace_dir=tmp_path)
    allow = terminal.handle(_call("user:alice"))
    deny = terminal.handle(_call("user:bob"))
    other = terminal.handle(_call("user:alice", tool="slack.post"))

    assert allow.decision == "allow"
    assert deny.decision == "block"
    assert other.decision == "block"
    assert allow.forward is not None and '"_adap"' in allow.forward
    assert "_actor" not in allow.forward
    assert deny.forward is None
    assert allow.receipt is not None
    assert verify_receipt(allow.receipt, terminal.public_spki) == []
    assert verify_receipt(deny.receipt, terminal.public_spki) == []

    lines = (tmp_path / "receipts.jsonl").read_text().splitlines()
    assert len(lines) == 3
    logged = json.loads(lines[0])
    assert logged["signature"] == allow.receipt["signature"]


def test_stitch_joins_on_call_id(tmp_path: Path):
    terminal_path = tmp_path / "terminal.jsonl"
    audit_path = tmp_path / "audit.db"
    terminal_path.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "call_id": "call_a",
                        "receipt_id": "rcpt_a",
                        "decision": "allow",
                        "latency_us": 10,
                        "principal_id": "user:alice",
                        "agent_id": "agent:writer",
                        "agent_role": "writer",
                        "tool": "gmail.send",
                    }
                ),
                json.dumps(
                    {
                        "call_id": "call_b",
                        "receipt_id": "rcpt_b",
                        "decision": "block",
                        "latency_us": 4,
                        "principal_id": "user:bob",
                        "agent_id": "agent:writer",
                        "agent_role": "writer",
                        "tool": "gmail.send",
                    }
                ),
            ]
        )
        + "\n"
    )
    conn = sqlite3.connect(audit_path)
    conn.execute(
        "CREATE TABLE events (action TEXT, direction TEXT, rule TEXT, latency_us INTEGER, adap TEXT)"
    )
    conn.execute(
        "INSERT INTO events VALUES (?, ?, ?, ?, ?)",
        (
            "block",
            "request",
            "secrets.aws_access_key",
            20,
            json.dumps({"call_id": "call_a", "receipt_id": "rcpt_a"}),
        ),
    )
    conn.commit()
    conn.close()

    rows = stitch(terminal_path, audit_path)
    assert rows[0]["final_outcome"] == "blocked"
    assert rows[0]["authority_gate"]["decision"] == "ALLOW"
    assert rows[0]["adap_receipt_id"] == "rcpt_a"
    assert rows[0]["egress_gate"]["decision"] == "block"
    assert rows[0]["call_id"] == "call_a"
    assert rows[1]["final_outcome"] == "blocked"
    assert rows[1]["authority_gate"]["decision"] == "BLOCK"
    assert "egress_gate" not in rows[1]

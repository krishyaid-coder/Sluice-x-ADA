"""Join the mock terminal's trace with Sluice's audit on call_id.

One JSON object per call. The terminal's receipt is not rewritten when Sluice
blocks: Sluice's decision shows up only on this combined record.
"""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path


def _load_terminal(path: Path) -> list[dict]:
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def _load_sluice(path: Path) -> dict[str, list[dict]]:
    grouped: dict[str, list[dict]] = {}
    if not path.exists():
        return grouped
    conn = sqlite3.connect(path)
    try:
        columns = {row[1] for row in conn.execute("PRAGMA table_info(events)")}
        if "adap" not in columns:
            return grouped
        for action, direction, rule, latency, adap_raw in conn.execute(
            "SELECT action, direction, rule, latency_us, adap FROM events"
        ):
            if not adap_raw:
                continue
            adap = json.loads(adap_raw)
            call_id = adap.get("call_id")
            if not call_id:
                continue
            grouped.setdefault(call_id, []).append(
                {
                    "action": action,
                    "direction": direction,
                    "rule": rule,
                    "latency_us": latency,
                    "receipt_id": adap.get("receipt_id"),
                    "principal_id": adap.get("principal_id"),
                    "agent_id": adap.get("agent_id"),
                    "tool_definition_hash": adap.get("tool_definition_hash"),
                }
            )
    finally:
        conn.close()
    return grouped


def _pick_sluice(events: list[dict]) -> dict:
    for event in events:
        if event["action"] == "block":
            return event
    for event in events:
        if event["direction"] == "request":
            return event
    return events[0]


def stitch(terminal_path: Path, audit_path: Path) -> list[dict]:
    sluice = _load_sluice(audit_path)
    combined = []
    for row in _load_terminal(terminal_path):
        call_id = row.get("call_id")
        events = sluice.get(call_id or "", [])
        sluice_half = _pick_sluice(events) if events else None
        if row.get("decision") == "block":
            outcome = "denied_by_terminal"
        elif sluice_half and sluice_half["action"] == "block":
            outcome = "denied_by_sluice"
        elif sluice_half is None:
            outcome = "allowed_unobserved"
        else:
            outcome = "allowed"
        combined.append(
            {
                "call_id": call_id,
                "receipt_id": row.get("receipt_id"),
                "tool": row.get("tool"),
                "principal_id": row.get("principal_id"),
                "agent_id": row.get("agent_id"),
                "agent_role": row.get("agent_role"),
                "terminal": {
                    "decision": row.get("decision"),
                    "latency_us": row.get("latency_us"),
                },
                "sluice": (
                    None
                    if sluice_half is None
                    else {
                        "decision": sluice_half["action"],
                        "latency_us": sluice_half["latency_us"],
                        "rule": sluice_half["rule"],
                        "receipt_id": sluice_half["receipt_id"],
                    }
                ),
                "outcome": outcome,
            }
        )
    return combined


def main() -> None:
    root = Path(__file__).resolve().parent
    terminal_path = Path(sys.argv[1]) if len(sys.argv) > 1 else root / "terminal.jsonl"
    audit_path = Path(sys.argv[2]) if len(sys.argv) > 2 else root / "sluice-audit.db"
    out_path = Path(sys.argv[3]) if len(sys.argv) > 3 else root / "combined.jsonl"
    rows = stitch(terminal_path, audit_path)
    out_path.write_text(
        "".join(json.dumps(row, separators=(",", ":")) + "\n" for row in rows),
        encoding="utf-8",
    )
    print(f"{'call':<8}{'principal':<14}{'terminal':<10}{'sluice':<10}outcome")
    for index, row in enumerate(rows, start=1):
        sluice = row["sluice"]["decision"] if row["sluice"] else "-"
        print(
            f"{index:<8}{row['principal_id']:<14}{row['terminal']['decision']:<10}{sluice:<10}{row['outcome']}"
        )
    print(f"wrote {out_path}")


if __name__ == "__main__":
    main()

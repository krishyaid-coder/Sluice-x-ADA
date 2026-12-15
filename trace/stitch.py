"""Join the gateway trace with Sluice's audit on call_id.

One JSON object per call, in the shape frozen in docs/wire-contract-v1.md.
An authority BLOCK has no Sluice half.
"""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path


def _load_gateway(path: Path) -> list[dict]:
    if not path.exists():
        return []
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


def _ms(row: dict, *, us_key: str = "latency_us", ms_key: str = "latency_ms") -> float | None:
    millis = row.get(ms_key)
    if isinstance(millis, (int, float)):
        return float(millis)
    micros = row.get(us_key)
    if isinstance(micros, (int, float)):
        return float(micros) / 1000.0
    return None


def _authority_decision(value: object) -> str:
    if not isinstance(value, str):
        return "BLOCK"
    text = value.upper()
    if text in {"ALLOW", "BLOCK"}:
        return text
    return "BLOCK"


def _load_sluice(path: Path) -> dict[str, list[dict]]:
    grouped: dict[str, list[dict]] = {}
    if not path.exists():
        return grouped
    conn = sqlite3.connect(path)
    try:
        columns = {row[1] for row in conn.execute("PRAGMA table_info(events)")}
        if "adap" not in columns:
            return grouped
        detector_sql = "detectors" if "detectors" in columns else "NULL"
        query = (
            f"SELECT action, direction, rule, latency_us, adap, {detector_sql} FROM events"
        )
        for action, direction, rule, latency, adap_raw, detectors_raw in conn.execute(query):
            if not adap_raw:
                continue
            adap = json.loads(adap_raw)
            call_id = adap.get("call_id")
            if not call_id:
                continue
            try:
                detectors = json.loads(detectors_raw) if detectors_raw else []
            except json.JSONDecodeError:
                detectors = []
            grouped.setdefault(call_id, []).append(
                {
                    "action": action,
                    "direction": direction,
                    "rule": rule,
                    "latency_us": latency,
                    "detectors": detectors if isinstance(detectors, list) else [],
                    "verified": adap.get("verified"),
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


def stitch(gateway_path: Path, audit_path: Path) -> list[dict]:
    sluice = _load_sluice(audit_path)
    combined = []
    for row in _load_gateway(gateway_path):
        call_id = row.get("call_id")
        decision = _authority_decision(row.get("decision"))
        events = [] if decision == "BLOCK" else sluice.get(call_id or "", [])
        sluice_half = _pick_sluice(events) if events else None
        blocked = decision == "BLOCK" or (sluice_half is not None and sluice_half["action"] == "block")
        combined.append(
            {
                "call_id": call_id,
                "tool": row.get("tool"),
                "ts": row.get("ts"),
                "adap": {
                    "receipt_id": row.get("receipt_id"),
                    "principal_id": row.get("principal_id"),
                    "agent_id": row.get("agent_id"),
                    "decision": decision,
                    "reason": row.get("reason"),
                    "latency_ms": _ms(row),
                    "tool_definition_hash": row.get("tool_definition_hash"),
                    "policy_content_hash": row.get("policy_content_hash"),
                },
                "sluice": (
                    None
                    if sluice_half is None
                    else {
                        "decision": sluice_half["action"],
                        "reason": sluice_half["rule"],
                        "detectors_fired": sluice_half["detectors"],
                        "signature_verified": sluice_half["verified"] is True,
                        "latency_ms": _ms(sluice_half),
                    }
                ),
                "final": "blocked" if blocked else "allowed",
            }
        )
    return combined


def main() -> None:
    root = Path(__file__).resolve().parent
    gateway_path = Path(sys.argv[1]) if len(sys.argv) > 1 else root / "terminal.jsonl"
    audit_path = Path(sys.argv[2]) if len(sys.argv) > 2 else root / "sluice-audit.db"
    out_path = Path(sys.argv[3]) if len(sys.argv) > 3 else root / "combined.jsonl"
    rows = stitch(gateway_path, audit_path)
    out_path.write_text(
        "".join(json.dumps(row, separators=(",", ":")) + "\n" for row in rows),
        encoding="utf-8",
    )
    print(f"{'call':<8}{'principal':<14}{'adap':<8}{'sluice':<10}final")
    for index, row in enumerate(rows, start=1):
        principal = (row["adap"] or {}).get("principal_id") or ""
        sluice = row["sluice"]["decision"] if row["sluice"] else "-"
        print(f"{index:<8}{principal:<14}{row['adap']['decision']:<8}{sluice:<10}{row['final']}")
    print(f"wrote {out_path}")


if __name__ == "__main__":
    main()

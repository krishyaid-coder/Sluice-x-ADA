"""Join the gateway trace with Sluice's audit on call_id.

One JSON object per call in the shape frozen in docs/wire-contract-v1.md.
Each record has two gate blocks and a top-level final_outcome. On an
authority BLOCK the egress_gate block is omitted, because no data gate
ran. The adap_receipt_id and adap_receipt_hash on each record are extra
join keys so a downstream tool verifying the trace can cross-check both
halves without replaying the receipt verification.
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
                    "verify_reason": adap.get("verify_reason"),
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


def _authority_outcome(decision: str) -> str:
    return "allowed" if decision == "ALLOW" else "blocked"


def _egress_outcome(sluice_half: dict) -> str:
    action = sluice_half.get("action")
    if action == "block":
        return "blocked"
    if action in {"redact", "pseudonymize"}:
        return "redacted"
    if action == "flag":
        return "flagged"
    return "allowed"


def _authority_block(row: dict) -> dict:
    decision = _authority_decision(row.get("decision"))
    return {
        "decision": decision,
        "rule": row.get("rule") or row.get("reason"),
        "outcome": _authority_outcome(decision),
        "latency_ms": _ms(row),
        "authority_dispatched": bool(row.get("authority_dispatched", decision == "ALLOW")),
        "principal_id": row.get("principal_id"),
        "agent_id": row.get("agent_id"),
        "tool_definition_hash": row.get("tool_definition_hash"),
        "policy_content_hash": row.get("policy_content_hash"),
        "policy_uri": row.get("policy_uri"),
    }


def _egress_block(sluice_half: dict) -> dict:
    verified = sluice_half.get("verified")
    return {
        "decision": sluice_half["action"],
        "rule": sluice_half["rule"],
        "outcome": _egress_outcome(sluice_half),
        "latency_ms": _ms(sluice_half),
        "detectors_fired": sluice_half.get("detectors") or [],
        "signature_verified": verified is True,
        "verify_reason": sluice_half.get("verify_reason"),
    }


def _final_outcome(authority_decision: str, sluice_half: dict | None) -> str:
    if authority_decision != "ALLOW":
        return "blocked"
    if sluice_half is None:
        return "allowed"
    return _egress_outcome(sluice_half)


def stitch(gateway_path: Path, audit_path: Path) -> list[dict]:
    sluice = _load_sluice(audit_path)
    combined: list[dict] = []
    for row in _load_gateway(gateway_path):
        call_id = row.get("call_id")
        decision = _authority_decision(row.get("decision"))
        authority = _authority_block(row)
        events = [] if decision != "ALLOW" else sluice.get(call_id or "", [])
        sluice_half = _pick_sluice(events) if events else None
        record: dict = {
            "call_id": call_id,
            "adap_receipt_id": row.get("receipt_id"),
            "adap_receipt_hash": row.get("receipt_hash"),
            "tool": row.get("tool"),
            "ts": row.get("ts"),
            "authority_gate": authority,
            "final_outcome": _final_outcome(decision, sluice_half),
        }
        if decision == "ALLOW":
            record["egress_gate"] = _egress_block(sluice_half) if sluice_half else None
        combined.append(record)
    return combined


def main() -> None:
    root = Path(__file__).resolve().parent
    gateway_path = Path(sys.argv[1]) if len(sys.argv) > 1 else root / "gateway.jsonl"
    audit_path = Path(sys.argv[2]) if len(sys.argv) > 2 else root / "sluice-adap.db"
    out_path = Path(sys.argv[3]) if len(sys.argv) > 3 else root / "combined.jsonl"
    rows = stitch(gateway_path, audit_path)
    out_path.write_text(
        "".join(json.dumps(row, separators=(",", ":")) + "\n" for row in rows),
        encoding="utf-8",
    )
    header = f"{'call':<6}{'principal':<14}{'authority':<12}{'egress':<12}final"
    print(header)
    for index, row in enumerate(rows, start=1):
        authority = row["authority_gate"]
        principal = (authority.get("principal_id") or "")[:12]
        egress = row.get("egress_gate")
        egress_label = egress["decision"] if egress else "-"
        print(
            f"{index:<6}{principal:<14}{authority['decision']:<12}"
            f"{egress_label:<12}{row['final_outcome']}"
        )
    print(f"wrote {out_path}")


if __name__ == "__main__":
    main()

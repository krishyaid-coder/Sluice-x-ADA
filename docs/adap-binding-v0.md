# ADAP × Sluice binding v0

v1 trusts the local card terminal. v2 will verify its seal.

Sluice is the live data gate on calls the terminal has already let through. It stamps each of its own decisions with the terminal's receipt id, so the two audit logs read as one trace.

```
agent → terminal (authority gate) → Sluice (data gate) → tool
         drops the wrong actor       drops a sensitive payload
```

The play terminal in this repo is a mock. It stands in for ADAP's Node `adap-gateway`. It is spec-shaped and Ed25519-signed. It is not the product.

## The six decisions

1. **Where the receipt-extract rides.** Tucked into the MCP JSON-RPC request under `_adap`. It survives stdio. A tool that does not understand the key ignores it. Sluice's model drops it before the tool process sees the call.
2. **Does Sluice check the seal?** Not in v1. Both processes are local, and v1 trusts the terminal. v2 turns verification on.
3. **Full receipt or the useful bits?** The useful bits, inside `_adap`. The full signed receipt stays in the terminal's log (`trace/receipts.jsonl`).
4. **If Sluice blocks after the terminal allowed, does the receipt change?** No. The receipt stays as signed. Sluice's block shows up only in the combined trace.
5. **Who generates the call id?** The terminal. Sluice echoes it on its audit event so the two halves join.
6. **Does Sluice fingerprint the tool definition?** No. It records `tool_definition_hash` from `_adap`. One source of truth.

## The `_adap` block

Seven fields. Names are snake_case on the wire Sluice reads. The signed receipt keeps ADAP's camelCase.

```json
"_adap": {
  "receipt_id": "rcpt_01HXYZ...",
  "principal_id": "user:alice",
  "agent_id": "agent:writer",
  "agent_role": "writer",
  "delegation_chain": ["del_alice_writer"],
  "tool_definition_hash": "sha256:...",
  "call_id": "call_01HXYZ..."
}
```

| `_adap` field | Receipt field | Meaning |
| --- | --- | --- |
| `receipt_id` | `receiptId` | The signed receipt this extract came from |
| `principal_id` | `identity.principalId` | Who the agent is acting for |
| `agent_id` | `identity.agentId` | Which agent |
| `agent_role` | `identity.agentRole` | Role, used as a rule key |
| `delegation_chain` | `authority.chain[].delegationId` | Delegation ids, parent to child. The receipt's `identity.delegationChain` is the subjects, not these ids |
| `tool_definition_hash` | `execution.toolDefinitionHash` | `sha256:` plus 64 lowercase hex, the MCP tool pin. Sluice stores it and does not recompute it |
| `call_id` | — | Terminal-generated id. Not a receipt field. Sluice echoes it so the traces join |

The mock learns who is calling from `_actor` on the inbound request (`principal_id`, `agent_id`, `agent_role`). That field is local to this stand-in. The real gateway learns identity from the session. `_actor` is stripped before the call is forwarded. Sluice only ever sees `_adap`.

A missing or malformed `_adap` parses as nothing. The parser does not raise. Rules that do not mention identity keep working. A rule that sets `match.principal_id` or `match.agent_role` does not fire unless `_adap` carries that value, so an anonymous call cannot take an identity-scoped allow.

## What Sluice stores

Every decision event (allow or block) gains:

```json
"adap": {
  "receipt_id": "rcpt_01HXYZ...",
  "principal_id": "user:alice",
  "agent_id": "agent:writer",
  "tool_definition_hash": "sha256:...",
  "call_id": "call_01HXYZ..."
}
```

`adap` is null when the call had no `_adap`. `sluice report` prints `Receipt: rcpt_...` once per event that has one.

Rules gain two optional match fields. A rule without them is unchanged.

```yaml
match:
  principal_id: "user:alice"
  agent_role: "writer"
```

## Combined trace

`trace/stitch.py` joins `trace/terminal.jsonl` to Sluice's sqlite audit on `call_id`. One object per call:

```json
{
  "call_id": "call_...",
  "receipt_id": "rcpt_...",
  "tool": "gmail.send",
  "principal_id": "user:alice",
  "agent_id": "agent:writer",
  "agent_role": "writer",
  "terminal": {"decision": "allow", "latency_us": 0},
  "sluice": {"decision": "pass", "latency_us": 0, "rule": null, "receipt_id": "rcpt_..."},
  "outcome": "allowed"
}
```

`sluice` is null when the terminal blocked, because that call never reached the data gate. `outcome` is `allowed`, `denied_by_terminal`, or `denied_by_sluice`.

## v2, when the real gateway replaces the mock

Three things to lock before the swap:

1. This `_adap` shape.
2. Turning on receipt-seal verification inside Sluice.
3. This combined trace schema.

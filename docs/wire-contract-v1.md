# Sluice × ADAP wire contract, v1

This file is the contract both repositories implement. The Sluice copy is `sluice/docs/adap-contract-v1.md`. A future authority gate that speaks this shape plugs in without a Sluice change.

ADAP packages are pinned to **0.2.0**. Do not take behavior from the unreleased main line.

## Invariants

1. The hot path is network-free inside Sluice. The only network call Sluice makes is the upstream forward it already makes. ADAP verification, when enabled, is an in-process Ed25519 check.
2. Node stays out of Sluice. TypeScript lives in this harness. Sluice is Python. The contract between them is JSON on the request.
3. Postgres is a harness concern. It holds ADAP nonce state. Sluice does not connect to it.
4. `adap.enabled` defaults to false. Existing Sluice users are unchanged.
5. `adap.verify_signatures` is a separate switch. It defaults to false. This harness turns it on.
6. The contract is a wire shape, not a product.
7. `adap-core`, `adap-policy`, `adap-receipt`, `adap-gateway`, and `adap-store-postgres` are pinned to 0.2.0 exactly.
8. One call has one authority decision and one data decision. `call_id` is the only join key.

## What 0.2.0 actually exports

`createGatewayServer` in `adap-gateway@0.2.0` validates a config object and returns it. It does not listen, and it has no `onDecision` hook. `startGateway` is the production HTTPS server and requires Postgres, Vault, and TLS.

The harness gateway is a small MCP front that calls `runAuthorityPath` from `adap-core@0.2.0` (the same decision function the gateway uses). On `ALLOW` it mints `call_id`, injects `_adap`, and forwards to Sluice. On `BLOCK` it does not forward. Receipts are signed by that path. `unsafeDevAllowUnconfiguredChecks` is not set, so a conforming verifier can treat the signature as a real check.

## `_adap` (10 fields)

Rides on the MCP JSON-RPC request. A tool that does not understand it ignores it.

```json
{
  "_adap": {
    "receipt_id": "rcpt_01HXYZ",
    "principal_id": "user:alice",
    "agent_id": "agent:writer",
    "agent_role": "writer",
    "actor_type": "non_human_agent",
    "delegation_chain": ["agent:writer"],
    "tool_definition_hash": "sha256:...",
    "intent_hash": "sha256:...",
    "policy_content_hash": "sha256:...",
    "call_id": "call_01HXYZ"
  }
}
```

`delegation_chain` is subject ids, parent to child, copied from the receipt's `identity.delegationChain`. It is not a list of delegation ids. On the one-link demo grant the only subject is `agent:writer`. The principal stays in `principal_id`.

`tool_definition_hash`, `intent_hash`, and `policy_content_hash` are `sha256:` plus 64 hex. The receipt stores intent and policy hashes as bare hex. The gateway adds the prefix when it builds this block.

`call_id` is minted by the gateway. Sluice echoes it and does not mint another.

`agent_role` is the gateway's role label for the agent. The 0.2.0 receipt does not carry a separate role field.

## Verification envelope

The 10-field block is not enough to check a signature. The signature covers the full receipt. When the gateway forwards an `ALLOW`, it also sets `_adap_receipt` to that signed receipt. Sluice reads it only when `adap.verify_signatures` is true, then removes it before the body is forwarded. The receipt is not copied into the Sluice audit. The full receipt stays in the gateway log.

Absent `_adap_receipt` with verification on is a failed check (`missing_signature`).

## Sluice config

```yaml
adap:
  enabled: false
  verify_signatures: false
  public_key_path: /etc/sluice/adap-public.pem
  fail_closed_on_verify: false
```

If `verify_signatures` is true, the public key file must exist and parse as Ed25519 at startup. If it is false, the file is not read.

The key is the gateway signer's SPKI PEM, the same key that signs receipts. It is a local file, not a URL.

## Rules

Two optional match fields. A rule without them matches as it does today. A rule with them fires only when `_adap` is present and, if verification is on, the signature checked out.

```yaml
- detector: pii.email
  action: pass
  tool: gmail.send
  match:
    principal_id: "user:alice"
    agent_role: "writer"
```

## Audit sub-object

Null when `_adap` was absent or malformed. `call_id` is stored so the two logs join. `verified` is `true` only when the signature check passed, `false` when verification is off, and `"unverified"` when the check failed and `fail_closed_on_verify` is false. `verify_reason` is present only in that last case.

```json
{
  "receipt_id": "rcpt_01HXYZ",
  "principal_id": "user:alice",
  "agent_id": "agent:writer",
  "agent_role": "writer",
  "actor_type": "non_human_agent",
  "tool_definition_hash": "sha256:...",
  "intent_hash": "sha256:...",
  "policy_content_hash": "sha256:...",
  "call_id": "call_01HXYZ",
  "verified": true
}
```

## Unified trace

Durations, not per-gate timestamps. One wall-clock `ts`, from the gateway.

```json
{
  "call_id": "call_01HXYZ",
  "tool": "gmail.send",
  "ts": "2026-12-15T10:00:00.000Z",
  "adap": {
    "receipt_id": "rcpt_01HXYZ",
    "principal_id": "user:alice",
    "agent_id": "agent:writer",
    "decision": "ALLOW",
    "reason": "policy.ruleId=rw.email.send",
    "latency_ms": 2.1,
    "tool_definition_hash": "sha256:...",
    "policy_content_hash": "sha256:..."
  },
  "sluice": {
    "decision": "block",
    "reason": "egress:tainted-email-not-in-allowlist",
    "detectors_fired": ["pii.email"],
    "signature_verified": true,
    "latency_ms": 0.08
  },
  "final": "blocked"
}
```

`adap.decision` is `ALLOW` or `BLOCK`. `sluice.decision` is Sluice's action (`pass`, `block`, …). `final` is `allowed` or `blocked`. An authority `BLOCK` has `"sluice": null`.

## Failure behavior

| Situation | What Sluice does |
| --- | --- |
| `_adap` absent | No identity context. Rules without identity match still fire. Audit `adap` is null. |
| `_adap` malformed | Warn, treat as absent. |
| A required field is missing | Warn with the field name, treat as absent. |
| Verification off, block valid | `verified: false`. Identity rules apply. |
| Verification on, signature ok | `verified: true`. Identity rules apply. |
| Verification on, signature failed, fail-open | Warn, identity rules do not apply, `verified: "unverified"`. |
| Verification on, signature failed, fail-closed | Block. Audit keeps the receipt id. |
| Public key missing, verification on | Process refuses to start. |
| Public key missing, verification off | Start. The file is not read. |

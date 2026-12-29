Sluice sits behind an ADAP authority gate. The gate decides whether this agent may make the call. Sluice decides whether that allowed call carries something sensitive. Both leave an audit record, joined by `call_id`, `adap_receipt_id`, and `adap_receipt_hash`. The ADAP receipt is an authorization record. The tool outcome is written to the egress half of the trace, not to the receipt.

```mermaid
flowchart TD
  agent["1. Agent<br/>Holds the writer key. Signs one intent per call.<br/>Attaches the pre-signed delegation chain Alice to writer."]
  gateway["2. ADAP gateway (adap-core 0.2.0, runAuthorityPath)<br/>Verifies the signed intent and the chain.<br/>Looks up grants in Postgres via mayIssueRoot.<br/>Runs the policy. Mints a signed receipt."]
  pg[("adap_grants<br/>Postgres")]
  block2a["2a. Decision BLOCK<br/>Receipt is still signed.<br/>Gateway writes an authority audit row.<br/>Request never reaches Sluice."]
  forward["3. Gateway forwards on ALLOW only<br/>Body carries the ten-field _adap block and signed _adap_receipt.<br/>Header X-Sluice-Authority carries SLUICE_HOP_SECRET."]
  sgate["4. Sluice authority check<br/>Hop secret must match, else 403.<br/>Receipt signature must verify.<br/>decision.action must be ALLOW.<br/>Extract must match the receipt field for field."]
  sscan["5. Sluice egress scan<br/>Detectors: secrets, PII, prompt injection, supply chain, session taint.<br/>Identity-scoped rules can key off principal_id and agent_role."]
  eblock["5a. Sluice blocks<br/>Egress audit row with the detector that fired."]
  epass["5b. Sluice passes<br/>Egress audit row.<br/>Tool call goes through."]
  tool["6. MCP tool<br/>Mailbox, file store, payment, whatever."]
  stitch["7. Stitched audit trail<br/>Joins on call_id, adap_receipt_id, adap_receipt_hash.<br/>authority_gate, egress_gate omitted on authority BLOCK,<br/>final_outcome."]

  agent --> gateway
  gateway -. grants .-> pg
  gateway -->|BLOCK| block2a
  gateway -->|ALLOW| forward
  forward --> sgate
  sgate --> sscan
  sscan -->|block| eblock
  sscan -->|pass| epass
  epass --> tool
  block2a -. audit .-> stitch
  eblock -. audit .-> stitch
  epass -. audit .-> stitch
```

The v1 stack uses ADAP **0.2.0** (`runAuthorityPath` from `adap-core`, not the unreleased main line). `createGatewayServer` in that release does not listen, so `gateway/` is a small MCP front that signs a real receipt and forwards only on `ALLOW`. The contract is [docs/wire-contract-v1.md](docs/wire-contract-v1.md). Sluice verifies the receipt in-process when `adap.verify_signatures` is on. It does not call the network to do that.

The 30-second demo below still uses the local play terminal, which is a mock. It does not verify a seal. The compose stack and `gateway/` are the 0.2.0 path.

```
agent → play terminal (MOCK) → _adap on the call → Sluice → echo tool
```

The play terminal is a local stand-in for `adap-gateway`. It is spec-shaped and Ed25519-signed. It is not a product, and it is not Hardalion's Node gateway. Receipts it emits were checked with ADAP's `adap-receipt` verifier: structure, content hash, and signature all matched.

The binding is written down in [docs/adap-binding-v0.md](docs/adap-binding-v0.md). Sluice itself is the tree in `sluice/`, from [krishyaid-coder/sluice](https://github.com/krishyaid-coder/sluice), with the `_adap` reader added.

## 30-second demo

![Three calls: Alice allowed, Bob stopped by the terminal, Alice's key stopped by Sluice](docs/assets/demo.gif)

The clip is this demo, 17 seconds. [demo.mp4](docs/assets/demo.mp4) is the same recording.

```bash
./demo.sh
```

The script creates a virtualenv on first run, then sends three calls:

| Call | Who | Payload | Result |
| --- | --- | --- | --- |
| 1 | Alice's writer | an email address | terminal allows, Sluice allows |
| 2 | Bob's writer | the same email | terminal denies, Sluice never sees it |
| 3 | Alice's writer | a cloud access key | terminal allows, Sluice blocks |

`sluice report` prints one line per receipt: `Receipt: rcpt_... Principal: user:alice Agent: agent:writer Verified: no`. The mock leaves verification off. `trace/combined.jsonl` is one record per call, with both gates.

Alice is allowed to send an address because the rule is keyed to her principal and her role. The same rule file blocks that address for anyone else. Bob never reaches that rule in the demo, because the terminal drops him first. The unit test in `sluice/tests/test_adap.py` sends both principals through Sluice alone.

## 0.2.0 stack

Before anything else, bootstrap the identity material the agent and gateway need. One command, idempotent, safe to re-run.

```bash
./scripts/bootstrap.sh
```

The bootstrap installs the gateway's Node deps and runs `scripts/mint-fixtures.mjs`, which generates Ed25519 private keys for writer, alice, and bob, writes `fixtures/directory.json` of the public SPKI entries, and signs the alice-to-writer and bob-to-writer delegations once. The gateway holds none of these private keys at runtime. The agent process holds the writer key and signs each intent locally.

`docker compose up` then starts Postgres 16, Sluice, and the Node gateway. The gateway seeds the `adap_grants` table from `fixtures/grants.json` on first boot and reads from that table on every call after. Without Docker, the same path is `tests/test_v1_stack.py`, which starts both processes, sends the three calls, and writes `traces/clean.json`, `traces/authority-fail.json`, and `traces/data-fail.json`.

```bash
./scripts/bootstrap.sh
.venv/bin/python -m pytest tests/test_v1_stack.py
```

Sluice does not have a published host port in compose. The only path into it is through the gateway, which carries an `X-Sluice-Authority` header signed by the `SLUICE_HOP_SECRET` environment variable shared across both services. Set that env var explicitly in production.

## Bench

Three numbers, reported on their own, not a single combined ratio. The mock bench below is 10,000 allow-path calls in process in microseconds. The terminal column is the play terminal, so treat it as a lower bound on real gateway cost. Full write-up: [bench.md](bench.md).

The 0.2.0 bench is `python bench/run_bench.py`. It drives the Node gateway and reports each gate separately. Latest numbers: [bench/results-2026-12-15.md](bench/results-2026-12-15.md).

| Gate | p50 (µs) | p95 (µs) | p99 (µs) | max (µs) |
| --- | ---: | ---: | ---: | ---: |
| terminal (mock) | 274 | 322 | 390 | 2931 |
| Sluice | 94 | 108 | 127 | 503 |

Combined is client wall time on this specific harness, dominated by localhost HTTP and a single stdio echo tool. On the 0.2.0 stack it sits around 679 ms p50 and 1219 ms p99 across all profiles, which makes it a sanity check against regressions on the harness, not a Sluice-feature or gateway-feature cost claim. ADAP p99 is 2.1–3.1 ms. Sluice scan p99 is in the 256–264 ms range. Those two are the per-gate figures to track.

## Layout

| File | Role |
| --- | --- |
| `gateway/` | Node 22 front over `adap-core@0.2.0`. Verifies the signed intent and delegation the caller presents, runs the authority path, signs the receipt, injects `_adap`, forwards only on ALLOW |
| `agent_identity.py` | Python-side signer. Loads the writer key and produces a signed intent matching adap-core's legacy profile |
| `scripts/mint-fixtures.mjs` | One-shot identity mint. Produces `fixtures/writer-signing.pem`, `alice-signing.pem`, `bob-signing.pem`, `directory.json`, and the two signed delegations |
| `scripts/bootstrap.sh` | Idempotent setup wrapper around npm install and the mint |
| `fixtures/directory.json` | id → SPKI base64url. Loaded by the gateway for signature verification. No private keys inside |
| `fixtures/alice-to-writer.delegation.json` | Signed delegation alice→writer. Pre-minted. The agent attaches it to each alice call |
| `fixtures/bob-to-writer.delegation.json` | Signed delegation bob→writer. Pre-minted. ADAP rejects it at `mayIssueRoot` because no grant row names user:bob as issuer |
| `fixtures/grants.json` | Seed for the Postgres `adap_grants` table. Live state after boot lives in Postgres |
| `gateway.py` | Play terminal (MOCK) used by the short demo |
| `docker-compose.yaml` | Postgres 16, Sluice, and the gateway. Sluice has no published host port |
| `docs/wire-contract-v1.md` | The 10-field `_adap` block, the trace shape, and the authority-hop lock |
| `trace/stitch.py` | Joins the two audit halves on `call_id`, `adap_receipt_id`, and `adap_receipt_hash` |
| `bench/run_bench.py` | p50/p95/p99 for ADAP, Sluice scan, and combined wall time |
| `sluice/` | Sluice. `sluice/adap/` parses the block, checks the signature, enforces decision=ALLOW, binds the intent hash to the call, and gates on the authority hop header |

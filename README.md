Sluice sits behind an ADAP authority gate. The gate decides whether this agent may make the call. Sluice decides whether that allowed call carries something sensitive. Both leave an audit record, joined by `call_id`.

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

`docker compose up` starts Postgres 16, Sluice, and the Node gateway. Without Docker, the same path is `tests/test_v1_stack.py`, which starts both processes, sends the three calls, and writes `traces/clean.json`, `traces/authority-fail.json`, and `traces/data-fail.json`.

```bash
cd gateway && npm install && cd ..
.venv/bin/python -m pytest tests/test_v1_stack.py
```

## Bench

The mock bench below is 10,000 allow-path calls, in process, in microseconds. The terminal column is the play terminal, so treat it as a lower bound on real gateway cost. Full write-up: [bench.md](bench.md).

The 0.2.0 bench is `python bench/run_bench.py`. It drives the Node gateway and reports ADAP, Sluice, and combined. Latest numbers: [bench/results-2026-12-15.md](bench/results-2026-12-15.md).

| Gate | p50 (µs) | p95 (µs) | p99 (µs) | max (µs) |
| --- | ---: | ---: | ---: | ---: |
| terminal (mock) | 274 | 322 | 390 | 2931 |
| Sluice | 94 | 108 | 127 | 503 |
| combined | 368 | 428 | 512 | 3031 |

## Layout

| File | Role |
| --- | --- |
| `gateway/` | Node 22 front over `adap-core@0.2.0`. Signs the receipt, injects `_adap`, forwards only on ALLOW |
| `gateway.py` | Play terminal (MOCK) used by the short demo |
| `docker-compose.yaml` | Postgres 16, Sluice, and the gateway |
| `docs/wire-contract-v1.md` | The 10-field `_adap` block and the unified trace |
| `trace/stitch.py` | Joins the two audit halves on `call_id` |
| `bench/run_bench.py` | p50/p95/p99 for ADAP, Sluice, and the combined chain |
| `sluice/` | Sluice. `sluice/adap/` parses the block and checks the signature |

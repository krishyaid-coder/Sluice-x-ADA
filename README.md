v1 trusts the local card terminal. v2 will verify its seal.

Sluice sits in the live stream behind a mock ADAP terminal. The terminal decides whether this agent may make the call. Sluice decides whether that allowed call carries something sensitive. Both leave an audit record, joined by the terminal's receipt id.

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

`sluice report` prints `Receipt: rcpt_...` on the decisions that carried a receipt. `trace/combined.jsonl` is one record per call, with both gates.

Alice is allowed to send an address because the rule is keyed to her principal and her role. The same rule file blocks that address for anyone else. Bob never reaches that rule in the demo, because the terminal drops him first. The unit test in `sluice/tests/test_adap.py` sends both principals through Sluice alone.

## Bench

10,000 allow-path calls, in process. Microseconds. The terminal column is this mock, so treat it as a lower bound on real gateway cost. The Sluice column is the data gate. Full write-up: [bench.md](bench.md).

| Gate | p50 (µs) | p95 (µs) | p99 (µs) | max (µs) |
| --- | ---: | ---: | ---: | ---: |
| terminal (mock) | 274 | 322 | 390 | 2931 |
| Sluice | 94 | 108 | 127 | 503 |
| combined | 368 | 428 | 512 | 3031 |

## Layout

| File | Role |
| --- | --- |
| `gateway.py` | Play terminal (MOCK). Grant check, signed receipt, `_adap` injection |
| `adap_receipt.py` | RFC 8785 canonical JSON, SHA-256, Ed25519 receipt |
| `agent.py` | The three demo calls |
| `tool.py` | Echo tool |
| `sluice-config.yaml` | Identity-keyed data rules |
| `trace/stitch.py` | Joins the two audit halves on `call_id` |
| `bench/run_bench.py` | The 10,000-call bench |
| `sluice/` | Sluice, with `sluice/adap/context.py` and the rule/audit changes |

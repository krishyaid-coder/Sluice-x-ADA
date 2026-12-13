"""Time the mock terminal, Sluice, and the two in series.

10,000 allow-path calls. The terminal figure is this mock, a lower bound on
what adap-gateway itself will cost. The Sluice figure is the real data gate.
"""

from __future__ import annotations

import asyncio
import math
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from gateway import PlayTerminal  # noqa: E402
from sluice.config.loader import load_config  # noqa: E402
from sluice.config.schema import AuditConfig  # noqa: E402
from sluice.proxy.pipeline import Pipeline  # noqa: E402

N = 10_000
WARMUP = 100

REQUEST = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {
        "name": "gmail.send",
        "arguments": {"to": "teammate@example.com", "body": "Notes are ready."},
    },
    "_actor": {
        "principal_id": "user:alice",
        "agent_id": "agent:writer",
        "agent_role": "writer",
    },
}


def _percentile(samples: list[int], pct: float) -> int:
    ordered = sorted(samples)
    index = max(0, math.ceil(pct / 100 * len(ordered)) - 1)
    return ordered[min(index, len(ordered) - 1)]


def _row(name: str, samples: list[int]) -> dict[str, int | str]:
    return {
        "gate": name,
        "p50": _percentile(samples, 50),
        "p95": _percentile(samples, 95),
        "p99": _percentile(samples, 99),
        "max": max(samples),
    }


async def _run() -> list[dict[str, int | str]]:
    terminal = PlayTerminal(trace_dir=ROOT / "trace" / "bench")
    cfg = load_config(ROOT / "sluice-config.yaml")
    cfg = cfg.model_copy(update={"audit": AuditConfig(sink="stdout")})
    pipeline = Pipeline(cfg, audit=None)
    terminal_us: list[int] = []
    sluice_us: list[int] = []
    combined_us: list[int] = []

    async def once() -> tuple[int, int]:
        result = terminal.handle(REQUEST, record=False)
        if result.forward is None:
            raise RuntimeError("bench call was denied by the terminal")
        import time

        started = time.perf_counter_ns()
        body, violation = await pipeline.inspect_request(
            result.forward, session_id="bench", upstream="echo"
        )
        sluice = (time.perf_counter_ns() - started) // 1000
        if violation is not None and violation.action == "block":
            raise RuntimeError(f"bench call was blocked by Sluice: {violation.detail}")
        del body
        return result.latency_us, sluice

    for _ in range(WARMUP):
        await once()
    for _ in range(N):
        terminal_latency, sluice_latency = await once()
        terminal_us.append(terminal_latency)
        sluice_us.append(sluice_latency)
        combined_us.append(terminal_latency + sluice_latency)
    return [
        _row("terminal (mock)", terminal_us),
        _row("Sluice", sluice_us),
        _row("combined", combined_us),
    ]


def _markdown(rows: list[dict[str, int | str]]) -> str:
    lines = [
        "# Bench",
        "",
        "10,000 allow-path calls, in process, after 100 warmup calls. Times are microseconds of decision work: the mock terminal's grant check and Ed25519 receipt, then Sluice reading `_adap` and running its detectors and rules.",
        "",
        "The terminal number is from this mock, not ADAP's real gateway. Treat it as a lower bound on terminal cost. The Sluice numbers are the data gate itself.",
        "",
        "Process spawn, the pipe between the two, and the sqlite audit write are not in these figures.",
        "",
        "| Gate | p50 (µs) | p95 (µs) | p99 (µs) | max (µs) |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for row in rows:
        lines.append(
            f"| {row['gate']} | {row['p50']} | {row['p95']} | {row['p99']} | {row['max']} |"
        )
    lines.append("")
    return "\n".join(lines)


def main() -> None:
    rows = asyncio.run(_run())
    text = _markdown(rows)
    out = ROOT / "bench.md"
    out.write_text(text, encoding="utf-8")
    print(text)
    print(f"wrote {out}")


if __name__ == "__main__":
    main()

"""Bench the ADAP 0.2.0 gateway in front of Sluice.

10,000 calls, 70% clean, 20% data-fail, 10% authority-fail, 8 workers.
Wall time from the client. Three Sluice profiles. ADAP time is the gateway's
own latency_ms (the forward to Sluice is not inside it). Sluice time is the
audit row. Combined is the client wall clock.

Network RTT is localhost. The echo tool does not repeat the arguments.
"""

from __future__ import annotations

import json
import os
import platform
import random
import socket
import subprocess
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CALLS = 10_000
WORKERS = 8
SECRET = "AKIAIOSFODNN7EXAMPLE"


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _percentiles(samples: list[float]) -> dict[str, float]:
    if not samples:
        return {"p50": 0, "p95": 0, "p99": 0, "max": 0, "n": 0}
    ordered = sorted(samples)
    def pick(q: float) -> float:
        index = min(len(ordered) - 1, max(0, int(round(q * (len(ordered) - 1)))))
        return ordered[index]
    return {"p50": pick(0.50), "p95": pick(0.95), "p99": pick(0.99), "max": ordered[-1], "n": len(ordered)}


def _post(url: str, payload: dict) -> None:
    data = json.dumps(payload).encode()
    request = urllib.request.Request(url, data=data, headers={"content-type": "application/json"})
    with urllib.request.urlopen(request, timeout=30) as response:
        response.read()


def _payload(kind: str, rng: random.Random) -> tuple[str, dict]:
    size = rng.randint(200, 20_000)
    pad = "x" * size
    if kind == "authority":
        return "user:bob", {"to": "ops-desk", "body": pad}
    if kind == "data":
        return "user:alice", {"to": "ops-desk", "body": SECRET + pad}
    return "user:alice", {"to": "teammate@example.com", "body": "Notes are ready. " + pad}


def _config(port: int, audit: Path, mode: str) -> str:
    verify = "true" if mode == "verify" else "false"
    enabled = "false" if mode == "off" else "true"
    fail = "true" if mode == "verify" else "false"
    key = ROOT / "fixtures" / "adap-public.pem"
    text = (ROOT / "sluice-adap.yaml").read_text()
    text = text.replace("port: 8080", f"port: {port}")
    text = text.replace("path: trace/sluice-adap.db", f"path: '{audit}'")
    old = (
        "adap:\n"
        "  enabled: true\n"
        "  verify_signatures: true\n"
        "  public_key_path: fixtures/adap-public.pem\n"
        "  fail_closed_on_verify: true\n"
    )
    new = (
        "adap:\n"
        f"  enabled: {enabled}\n"
        f"  verify_signatures: {verify}\n"
        f"  public_key_path: '{key}'\n"
        f"  fail_closed_on_verify: {fail}\n"
    )
    if old not in text:
        raise RuntimeError("sluice-adap.yaml adap block was not where the bench expected")
    return text.replace(old, new)


def _run_mode(mode: str, count: int) -> dict[str, list[float]]:
    sluice_port = _free_port()
    gateway_port = _free_port()
    work = ROOT / "trace" / f"bench-{mode}"
    work.mkdir(parents=True, exist_ok=True)
    audit = work / "audit.db"
    if audit.exists():
        audit.unlink()
    gateway_log = work / "gateway.jsonl"
    if gateway_log.exists():
        gateway_log.unlink()
    config_path = work / "sluice.yaml"
    config_path.write_text(_config(sluice_port, audit, mode), encoding="utf-8")
    sluice = subprocess.Popen(
        [sys.executable, "-m", "sluice", "serve", "--config", str(config_path), "--host", "127.0.0.1", "--port", str(sluice_port)],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    gateway = subprocess.Popen(
        ["node", "--experimental-strip-types", "gateway/src/index.ts"],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env={
            **os.environ,
            "SLUICE_URL": f"http://127.0.0.1:{sluice_port}/",
            "GATEWAY_PORT": str(gateway_port),
            "TRACE_PATH": str(gateway_log),
            "ADAP_SIGNING_KEY": str(ROOT / "fixtures" / "demo-signing.pem"),
            "FIXTURES_DIR": str(ROOT / "fixtures"),
        },
    )
    url = f"http://127.0.0.1:{gateway_port}/"
    try:
        deadline = time.time() + 20
        while time.time() < deadline:
            if sluice.poll() is not None:
                raise RuntimeError(f"sluice exited {sluice.returncode}")
            try:
                with socket.create_connection(("127.0.0.1", sluice_port), 0.2):
                    break
            except OSError:
                time.sleep(0.05)
        else:
            raise RuntimeError("sluice did not listen")
        deadline = time.time() + 20
        while time.time() < deadline:
            if gateway.poll() is not None:
                raise RuntimeError(f"gateway exited {gateway.returncode}")
            try:
                with urllib.request.urlopen(url + "healthz", timeout=1) as response:
                    if response.status == 200:
                        break
            except Exception:
                time.sleep(0.1)
        else:
            raise RuntimeError("gateway did not start")

        rng = random.Random(0)
        kinds = ["clean"] * 70 + ["data"] * 20 + ["authority"] * 10
        jobs = []
        for index in range(count):
            kind = kinds[index % 100]
            principal, arguments = _payload(kind, rng)
            jobs.append((index, principal, arguments))

        def one(job: tuple[int, str, dict]) -> float:
            index, principal, arguments = job
            body = {
                "jsonrpc": "2.0",
                "id": index,
                "method": "tools/call",
                "params": {"name": "gmail.send", "arguments": arguments},
                "_actor": {
                    "principal_id": principal,
                    "agent_id": "agent:writer",
                    "agent_role": "writer",
                },
            }
            started = time.perf_counter()
            _post(url, body)
            return (time.perf_counter() - started) * 1000

        for job in jobs[:100]:
            one(job)
        gateway_skip = sum(1 for line in gateway_log.read_text(encoding="utf-8").splitlines() if line.strip())
        import sqlite3

        conn = sqlite3.connect(audit)
        try:
            row = conn.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()
            audit_skip = int(row[0]) if row else 0
        finally:
            conn.close()
        started = time.perf_counter()
        with ThreadPoolExecutor(max_workers=WORKERS) as pool:
            combined = list(pool.map(one, jobs))
        wall = time.perf_counter() - started
    finally:
        gateway.terminate()
        sluice.terminate()
        gateway.wait(timeout=5)
        sluice.wait(timeout=5)

    adap = []
    for line in gateway_log.read_text(encoding="utf-8").splitlines()[gateway_skip:]:
        if not line.strip():
            continue
        row = json.loads(line)
        if isinstance(row.get("latency_ms"), (int, float)):
            adap.append(float(row["latency_ms"]))
    sluice_ms = []
    if audit.exists():
        import sqlite3

        conn = sqlite3.connect(audit)
        try:
            for (latency,) in conn.execute(
                "SELECT latency_us FROM events WHERE direction = 'request' AND latency_us IS NOT NULL AND id > ?",
                (audit_skip,),
            ):
                sluice_ms.append(latency / 1000)
        finally:
            conn.close()
    return {"adap": adap, "sluice": sluice_ms, "combined": combined, "wall_s": wall}


def main() -> None:
    count = CALLS
    if len(sys.argv) > 1:
        count = int(sys.argv[1])
    modes = ("off", "on", "verify")
    labels = {
        "off": "adap.enabled false",
        "on": "adap.enabled true, verify_signatures false",
        "verify": "adap.enabled true, verify_signatures true",
    }
    results = {mode: _run_mode(mode, count) for mode in modes}
    lines = [
        f"# Bench {date.today().isoformat()}",
        "",
        f"{count} calls, 70/20/10 clean/data-fail/authority-fail, {WORKERS} workers.",
        f"Host: {platform.platform()} {platform.processor() or platform.machine()}.",
        "",
        "Combined is client wall time, including localhost HTTP. ADAP is the gateway's authority time and does not include the Sluice forward. Sluice is the audit latency of the data gate. Agent overhead and tool time are out of scope. The echo tool returns `accepted` without echoing arguments.",
        "",
    ]
    for mode in modes:
        lines.append(f"## {labels[mode]}")
        lines.append("")
        lines.append("| Gate | p50 (ms) | p95 (ms) | p99 (ms) | max (ms) | n |")
        lines.append("| --- | ---: | ---: | ---: | ---: | ---: |")
        for gate in ("adap", "sluice", "combined"):
            stats = _percentiles(results[mode][gate])
            lines.append(
                f"| {gate} | {stats['p50']:.3f} | {stats['p95']:.3f} | {stats['p99']:.3f} | {stats['max']:.3f} | {stats['n']} |"
            )
        lines.append("")
        lines.append(f"Wall clock for the measured calls: {results[mode]['wall_s']:.1f}s.")
        lines.append("")
    off_combined = _percentiles(results["off"]["combined"])
    verify_combined = _percentiles(results["verify"]["combined"])
    off_sluice = _percentiles(results["off"]["sluice"])
    if off_combined["p99"] > 0:
        feature = verify_combined["p99"] / off_combined["p99"]
        lines.append(
            f"Verified-chain combined p99 is {feature:.2f}x the adap.enabled false combined p99 on the same workload. The target is under 2x."
        )
    if off_sluice["p99"] > 0:
        mixed = verify_combined["p99"] / off_sluice["p99"]
        lines.append(
            f"Combined p99 is {mixed:.2f}x the Sluice audit p99. That ratio is not the feature cost. Combined is client wall time and includes localhost queueing in front of one stdio tool. The Sluice column is only the in-process scan. ADAP's own p99 is the adap row and stays separate."
        )
    lines.append("")
    out = ROOT / "bench" / f"results-{date.today().isoformat()}.md"
    out.write_text("\n".join(lines), encoding="utf-8")
    print(out.read_text())


if __name__ == "__main__":
    main()

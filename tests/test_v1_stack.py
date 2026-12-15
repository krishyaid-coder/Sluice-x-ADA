"""Three calls through the ADAP 0.2.0 gateway and Sluice.

Clean passes both gates. Authority-fail stops at the gateway. Data-fail passes
the gateway and is blocked by Sluice. Each unified trace is written under traces/.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import importlib.util

import pytest

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("adap_stitch", ROOT / "trace" / "stitch.py")
assert _spec is not None and _spec.loader is not None
_stitch = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_stitch)
stitch = _stitch.stitch


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _post(url: str, payload: dict) -> dict:
    data = json.dumps(payload).encode()
    request = urllib.request.Request(url, data=data, headers={"content-type": "application/json"})
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.loads(response.read().decode())


def _wait_port(port: int, proc: subprocess.Popen, label: str, err_path: Path) -> None:
    deadline = time.time() + 20
    while time.time() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"{label} exited\n{err_path.read_text(encoding='utf-8', errors='replace')}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"{label} did not listen on {port}\n{err_path.read_text(encoding='utf-8', errors='replace')}")


def _call(principal: str, arguments: dict, call_id: int) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": call_id,
        "method": "tools/call",
        "params": {"name": "gmail.send", "arguments": arguments},
        "_actor": {
            "principal_id": principal,
            "agent_id": "agent:writer",
            "agent_role": "writer",
        },
    }


@pytest.fixture
def stack(tmp_path: Path):
    node_modules = ROOT / "gateway" / "node_modules" / "adap-core"
    if not node_modules.exists():
        pytest.skip("gateway dependencies are not installed")
    sluice_port = _free_port()
    gateway_port = _free_port()
    audit = tmp_path / "audit.db"
    gateway_log = tmp_path / "gateway.jsonl"
    config = tmp_path / "sluice.yaml"
    key_path = ROOT / "fixtures" / "adap-public.pem"
    config.write_text(
        (ROOT / "sluice-adap.yaml")
        .read_text()
        .replace("port: 8080", f"port: {sluice_port}")
        .replace("path: trace/sluice-adap.db", f"path: '{audit}'")
        .replace("public_key_path: fixtures/adap-public.pem", f"public_key_path: '{key_path}'"),
        encoding="utf-8",
    )
    sluice_err = open(tmp_path / "sluice.err", "w", encoding="utf-8")
    gateway_err = open(tmp_path / "gateway.err", "w", encoding="utf-8")
    sluice = subprocess.Popen(
        [sys.executable, "-m", "sluice", "serve", "--config", str(config), "--host", "127.0.0.1", "--port", str(sluice_port)],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=sluice_err,
        text=True,
    )
    gateway = subprocess.Popen(
        ["node", "--experimental-strip-types", "gateway/src/index.ts"],
        cwd=ROOT,
        stdout=subprocess.DEVNULL,
        stderr=gateway_err,
        text=True,
        env={
            **os.environ,
            "SLUICE_URL": f"http://127.0.0.1:{sluice_port}/",
            "GATEWAY_PORT": str(gateway_port),
            "TRACE_PATH": str(gateway_log),
            "ADAP_SIGNING_KEY": str(ROOT / "fixtures" / "demo-signing.pem"),
            "FIXTURES_DIR": str(ROOT / "fixtures"),
        },
    )
    try:
        _wait_port(sluice_port, sluice, "sluice", tmp_path / "sluice.err")
        _wait_port(gateway_port, gateway, "gateway", tmp_path / "gateway.err")
        yield {
            "url": f"http://127.0.0.1:{gateway_port}/",
            "gateway_log": gateway_log,
            "audit": audit,
        }
    except Exception:
        gateway.kill()
        sluice.kill()
        raise
    finally:
        gateway.terminate()
        sluice.terminate()
        gateway.wait(timeout=5)
        sluice.wait(timeout=5)


def test_three_calls(stack):
    clean = _post(
        stack["url"],
        _call("user:alice", {"to": "teammate@example.com", "body": "Notes are ready."}, 1),
    )
    authority = _post(
        stack["url"],
        _call("user:bob", {"to": "teammate@example.com", "body": "Notes are ready."}, 2),
    )
    data = _post(
        stack["url"],
        _call("user:alice", {"to": "ops-desk", "body": "AKIAIOSFODNN7EXAMPLE"}, 3),
    )
    assert "result" in clean
    assert authority["error"]["data"]["gate"] == "adap"
    assert data["error"]["code"] == -32600

    rows = stitch(stack["gateway_log"], stack["audit"])
    by_principal = {}
    for row in rows:
        by_principal.setdefault(row["adap"]["principal_id"], []).append(row)
    alice = by_principal["user:alice"]
    assert alice[0]["adap"]["decision"] == "ALLOW"
    assert alice[0]["sluice"]["decision"] == "pass"
    assert alice[0]["sluice"]["signature_verified"] is True
    assert alice[0]["final"] == "allowed"
    assert alice[0]["call_id"] and alice[0]["call_id"] != alice[1]["call_id"]
    assert alice[1]["adap"]["decision"] == "ALLOW"
    assert alice[1]["sluice"]["decision"] == "block"
    assert alice[1]["final"] == "blocked"
    bob = by_principal["user:bob"][0]
    assert bob["adap"]["decision"] == "BLOCK"
    assert bob["sluice"] is None
    assert bob["final"] == "blocked"

    out = ROOT / "traces"
    out.mkdir(exist_ok=True)
    (out / "clean.json").write_text(json.dumps(alice[0], indent=2) + "\n", encoding="utf-8")
    (out / "authority-fail.json").write_text(json.dumps(bob, indent=2) + "\n", encoding="utf-8")
    (out / "data-fail.json").write_text(json.dumps(alice[1], indent=2) + "\n", encoding="utf-8")

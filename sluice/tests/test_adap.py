"""ADAP receipt-extract: parse it, key rules on it, stamp the audit with it."""

from __future__ import annotations

import json

import pytest

from sluice.adap.context import parse_adap_context
from sluice.audit.report import build_session_report
from sluice.audit.sqlite import SqliteAuditConfig, SqliteSink
from sluice.cli.report import format_human
from sluice.config.schema import (
    AuditConfig,
    DetectorToggle,
    DetectorsConfig,
    PolicyConfig,
    PolicyMatch,
    PolicyRule,
    SluiceConfig,
    SupplyChainDetectorConfig,
    TaintConfig,
    UpstreamConfig,
)
from sluice.proxy.pipeline import Pipeline

EMAIL = "teammate@example.com"


def _adap(principal: str) -> dict:
    return {
        "receipt_id": "rcpt_test",
        "principal_id": principal,
        "agent_id": "agent:writer",
        "agent_role": "writer",
        "delegation_chain": ["del_1", "del_2"],
        "tool_definition_hash": "sha256:" + "ab" * 32,
        "call_id": "call_test",
    }


def _request(principal: str | None, body: str = "hello") -> str:
    payload: dict = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "gmail.send",
            "arguments": {"to": EMAIL, "body": body},
        },
    }
    if principal is not None:
        payload["_adap"] = _adap(principal)
    return json.dumps(payload)


def _cfg(rules: list[PolicyRule]) -> SluiceConfig:
    return SluiceConfig(
        upstreams=[UpstreamConfig(name="echo", transport="http", url="http://127.0.0.1:9")],
        detectors=DetectorsConfig(
            tool_poisoning=DetectorToggle(enabled=False),
            prompt_injection=DetectorToggle(enabled=False),
            supply_chain=SupplyChainDetectorConfig(enabled=False),
        ),
        policy=PolicyConfig(rules=rules, default_action="pass"),
        taint=TaintConfig(enabled=False),
        audit=AuditConfig(sink="stdout"),
    )


def test_parse_adap_present():
    ctx = parse_adap_context(_request("user:alice"))
    assert ctx is not None
    assert ctx.principal_id == "user:alice"
    assert ctx.agent_role == "writer"
    assert ctx.delegation_chain == ("del_1", "del_2")
    assert ctx.call_id == "call_test"
    assert ctx.to_audit()["receipt_id"] == "rcpt_test"


def test_parse_adap_absent_never_raises():
    assert parse_adap_context(_request(None)) is None
    assert parse_adap_context("not json") is None
    assert parse_adap_context('{"_adap": "nope"}') is None
    assert parse_adap_context(None) is None


@pytest.mark.asyncio
async def test_alice_writer_email_allowed_bob_writer_blocked():
    cfg = _cfg(
        [
            PolicyRule(
                detector="pii.email",
                action="pass",
                tool="gmail.send",
                match=PolicyMatch(principal_id="user:alice", agent_role="writer"),
            ),
            PolicyRule(detector="pii.*", action="block", tool="gmail.send"),
        ]
    )
    pipe = Pipeline(cfg)
    _, alice = await pipe.inspect_request(_request("user:alice"), session_id="s", upstream="echo")
    _, bob = await pipe.inspect_request(_request("user:bob"), session_id="s", upstream="echo")
    assert alice is None or alice.action != "block"
    assert bob is not None
    assert bob.action == "block"


@pytest.mark.asyncio
async def test_rule_without_match_still_applies_to_everyone():
    cfg = _cfg([PolicyRule(detector="pii.*", action="block", tool="gmail.send")])
    pipe = Pipeline(cfg)
    _, alice = await pipe.inspect_request(_request("user:alice"), session_id="s", upstream="echo")
    _, anon = await pipe.inspect_request(_request(None), session_id="s", upstream="echo")
    assert alice is not None and alice.action == "block"
    assert anon is not None and anon.action == "block"


@pytest.mark.asyncio
async def test_audit_event_carries_receipt_or_null(tmp_path):
    sink = SqliteSink(SqliteAuditConfig(path=str(tmp_path / "audit.db")))
    cfg = _cfg(
        [
            PolicyRule(
                detector="pii.email",
                action="pass",
                tool="gmail.send",
                match=PolicyMatch(principal_id="user:alice", agent_role="writer"),
            ),
            PolicyRule(detector="pii.*", action="block", tool="gmail.send"),
        ]
    )
    pipe = Pipeline(cfg, audit=sink)
    await pipe.inspect_request(_request("user:alice"), session_id="sess-adap", upstream="echo")
    await pipe.inspect_request(_request(None), session_id="sess-adap", upstream="echo")
    events = await sink.events_for_session("sess-adap")
    await sink.close()

    assert events[0].adap is not None
    assert events[0].adap["receipt_id"] == "rcpt_test"
    assert events[0].adap["call_id"] == "call_test"
    assert events[0].adap["tool_definition_hash"].startswith("sha256:")
    assert events[1].adap is None
    dumped = json.loads(events[0].model_dump_json())
    assert dumped["adap"]["receipt_id"] == "rcpt_test"
    assert json.loads(events[1].model_dump_json())["adap"] is None

    report = build_session_report("sess-adap", events)
    text = format_human(report)
    assert "Receipt: rcpt_test" in text
    assert text.count("Receipt:") == 1

"""Decide what an ``_adap`` block means for this call, before rule matching."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

import structlog

from sluice.adap.context import AdapContext, parse_adap_context
from sluice.adap.verifier import load_public_key, verify_receipt
from sluice.config.schema import AdapConfig
from sluice.proxy.models import PolicyViolation

log = structlog.get_logger()


@dataclass(frozen=True)
class AdapBinding:
    """``match`` is what rules see. ``audit`` is what the row stores.

    On a fail-open signature failure, ``match`` is ``None`` and ``audit`` is
    still filled, with ``verified`` set to ``"unverified"``.
    """

    raw: str
    match: AdapContext | None
    audit: dict[str, Any] | None
    block: PolicyViolation | None


def resolve_adap_ingress(raw: str, cfg: AdapConfig) -> AdapBinding:
    """Parse and, when configured, verify. Never raises."""

    if not cfg.enabled:
        return AdapBinding(raw, None, None, None)

    try:
        payload = json.loads(raw)
    except json.JSONDecodeError:
        if "_adap" in raw:
            log.warning("adap_context_malformed", reason="request body is not JSON")
        return AdapBinding(raw, None, None, None)
    if not isinstance(payload, dict):
        return AdapBinding(raw, None, None, None)

    receipt = payload.pop("_adap_receipt", None)
    forwarded = json.dumps(payload, separators=(",", ":")) if receipt is not None else raw
    ctx = parse_adap_context(payload)
    if ctx is None:
        return AdapBinding(forwarded, None, None, None)

    if not cfg.verify_signatures:
        return AdapBinding(forwarded, ctx, ctx.to_audit(False), None)

    ok, reason = _verify(receipt, cfg)
    if ok:
        log.debug("adap_signature_verified", receipt_id=ctx.receipt_id)
        return AdapBinding(forwarded, ctx, ctx.to_audit(True), None)

    log.warning("adap_signature_failed", receipt_id=ctx.receipt_id, reason=reason)
    audit = ctx.to_audit("unverified")
    audit["verify_reason"] = reason
    if cfg.fail_closed_on_verify:
        log.warning("adap_fail_closed_block", receipt_id=ctx.receipt_id, reason=reason)
        return AdapBinding(
            forwarded,
            None,
            audit,
            PolicyViolation(
                rule="adap.signature",
                detail=f"ADAP receipt signature check failed ({reason}).",
                action="block",
            ),
        )
    return AdapBinding(forwarded, None, audit, None)


def _verify(receipt: object, cfg: AdapConfig) -> tuple[bool, str]:
    if not isinstance(receipt, dict):
        return False, "missing_signature"
    signature = receipt.get("signature")
    if not isinstance(signature, str):
        return False, "missing_signature"
    issuer = receipt.get("issuerKeyId")
    issuer_id = issuer if isinstance(issuer, str) else None
    if not cfg.public_key_path:
        return False, "missing_signature"
    try:
        key = load_public_key(cfg.public_key_path)
    except ValueError:
        return False, "wrong_key"
    return verify_receipt(receipt, signature, issuer_id, key)

"""Produce a signed intent on the Python side using adap-core's legacy profile.

The legacy profile is Ed25519 over the RFC 8785 canonical JSON of the
intent payload, with the signature returned as base64url (no padding).
adap-core verifies the result with the same canonicalization, so an
intent signed here is indistinguishable on the wire from one signed by
the TypeScript ``signIntent`` helper.

Only intents are signed here. Delegations are produced once by
``scripts/mint-fixtures.mjs`` and shipped as fixtures. The gateway holds
no private keys for principals and does not sign on their behalf.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from secrets import token_hex
from typing import Any

import rfc8785
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


@dataclass(frozen=True)
class Signer:
    identity_id: str
    private_key: Ed25519PrivateKey
    kid: str


def _spki_base64url(private_key: Ed25519PrivateKey) -> str:
    spki = private_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.urlsafe_b64encode(spki).rstrip(b"=").decode("ascii")


def _kid_for(spki_b64url: str) -> str:
    digest = hashlib.sha256(spki_b64url.encode("ascii")).hexdigest()[:32]
    return f"ed25519:{digest}"


def load_signer(pem_path: Path, identity_id: str) -> Signer:
    data = Path(pem_path).read_bytes()
    key = serialization.load_pem_private_key(data, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(f"{pem_path} is not an Ed25519 private key")
    return Signer(identity_id=identity_id, private_key=key, kid=_kid_for(_spki_base64url(key)))


def canonical(value: Any) -> bytes:
    raw = rfc8785.dumps(value)
    return raw if isinstance(raw, bytes) else raw.encode("utf-8")


def _base64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def sign_intent(
    signer: Signer,
    *,
    action: str,
    target: str,
    delegation_ids: list[str],
    parameters: dict[str, Any],
    audience: str,
    validity_seconds: int = 600,
) -> dict[str, Any]:
    """Sign an IntentPayload with the actor's key, legacy profile.

    Returns the flat ``SignedIntent`` shape adap-core 0.2.0 accepts, matching
    the TypeScript ``signIntent`` output for a ``profile: 'legacy'`` call.
    """

    from datetime import UTC, datetime, timedelta

    now = datetime.now(UTC)
    payload = {
        "intent_id": f"int_{token_hex(8)}",
        "actor": signer.identity_id,
        "delegation_chain": list(delegation_ids),
        "action": action,
        "target": target,
        "parameters": parameters,
        "nonce": token_hex(16),
        "issued_at": now.isoformat().replace("+00:00", "Z"),
        "expires_at": (now + timedelta(seconds=validity_seconds)).isoformat().replace("+00:00", "Z"),
        "aud": audience,
    }
    signature = signer.private_key.sign(canonical(payload))
    return {**payload, "signature": _base64url(signature)}


def load_delegation(path: Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))

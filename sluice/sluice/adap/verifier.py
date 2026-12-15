"""Ed25519 check of an ADAP receipt.

The signature covers the RFC 8785 encoding of the receipt with ``signature``
removed. The public key is loaded once and cached. This module does not
touch the network.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

_CACHE: dict[str, Ed25519PublicKey] = {}


def load_public_key(path: str | Path) -> Ed25519PublicKey:
    """Load an Ed25519 SPKI PEM. Raises ``ValueError`` if the file is unusable."""

    resolved = Path(path).expanduser()
    key_path = str(resolved)
    cached = _CACHE.get(key_path)
    if cached is not None:
        return cached
    try:
        raw = resolved.read_bytes()
        loaded = serialization.load_pem_public_key(raw)
    except Exception as exc:
        raise ValueError(f"adap public key file is not readable: {resolved}") from exc
    if not isinstance(loaded, Ed25519PublicKey):
        raise ValueError(f"adap public key is not Ed25519: {resolved}")
    _CACHE[key_path] = loaded
    return loaded


def public_key_fingerprint(public_key: Ed25519PublicKey) -> str:
    """``ed25519:`` plus the first 32 hex of sha256(SPKI base64url text).

    Matches ``publicKeyFingerprint`` in adap-core 0.2.0.
    """

    der = public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    spki = _b64url(der)
    digest = hashlib.sha256(spki.encode("utf-8")).hexdigest()[:32]
    return f"ed25519:{digest}"


def verify_receipt(
    receipt_body: dict,
    signature: str,
    issuer_key_id: str | None,
    public_key: Ed25519PublicKey,
) -> tuple[bool, str]:
    """Return ``(ok, reason)``. ``reason`` is ``ok`` or a short failure name."""

    if not isinstance(signature, str) or signature == "":
        return False, "missing_signature"
    if issuer_key_id and issuer_key_id != public_key_fingerprint(public_key):
        return False, "wrong_key"
    unsigned = {key: value for key, value in receipt_body.items() if key != "signature"}
    try:
        canonical = rfc8785.dumps(unsigned)
    except Exception:
        return False, "bad_signature"
    if isinstance(canonical, str):
        payload = canonical.encode("utf-8")
    else:
        payload = canonical
    try:
        raw_sig = bytes.fromhex(signature)
    except ValueError:
        return False, "bad_signature"
    try:
        public_key.verify(raw_sig, payload)
    except InvalidSignature:
        return False, "bad_signature"
    return True, "ok"


def _b64url(data: bytes) -> str:
    import base64

    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")

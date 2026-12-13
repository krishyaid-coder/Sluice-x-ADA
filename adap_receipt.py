"""Spec-shaped Authorization Receipts for the mock play terminal.

Reference profile from ADAP v0.1: RFC 8785 canonical JSON, SHA-256, Ed25519.
The signature covers the unsigned receipt with ``integrity.contentHash`` filled in.
The content hash is SHA-256 of that same document with ``contentHash`` set to ``""``
and the signature removed.

This module is the mock terminal's signer. It is not adap-gateway.
"""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

_DANGEROUS_KEYS = frozenset({"__proto__", "constructor", "prototype"})


class CanonicalJsonError(ValueError):
    pass


def canonical_json(value: Any) -> str:
    """RFC 8785 encoding for the values this terminal emits.

    Object keys sort by UTF-16 code unit. Strings follow JSON.stringify escaping,
    including U+2028 and U+2029. Integers are decimal. Booleans and null are
    lowercase literals.
    """

    return _serialize(value)


def _serialize(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, list):
        return "[" + ",".join(_serialize(item) for item in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value.keys(), key=lambda key: str(key).encode("utf-16-be"))
        parts: list[str] = []
        for key in keys:
            if not isinstance(key, str):
                raise CanonicalJsonError("canonical JSON object keys must be strings")
            if key in _DANGEROUS_KEYS:
                raise CanonicalJsonError(f"canonical JSON rejects dangerous key: {key}")
            parts.append(_string(key) + ":" + _serialize(value[key]))
        return "{" + ",".join(parts) + "}"
    raise CanonicalJsonError(f"canonical JSON rejects {type(value).__name__}")


def _string(value: str) -> str:
    encoded = json.dumps(value, ensure_ascii=False)
    return encoded.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_prefixed(value: Any) -> str:
    return "sha256:" + sha256_hex(canonical_json(value))


def content_hash_of(unsigned: dict[str, Any]) -> str:
    body = dict(unsigned)
    body.pop("signature", None)
    integrity = dict(body.get("integrity") or {})
    integrity["contentHash"] = ""
    body["integrity"] = integrity
    return sha256_hex(canonical_json(body))


def issuer_key_id(public_spki_b64url: str) -> str:
    """Same fingerprint adap-gateway stamps: sha256 of the SPKI base64url text, 32 hex."""

    digest = hashlib.sha256(public_spki_b64url.encode("utf-8")).hexdigest()
    return "ed25519:" + digest[:32]


def load_or_create_key(path: Path) -> tuple[Ed25519PrivateKey, str]:
    """Load a raw Ed25519 private key, or create one. Returns the key and SPKI base64url."""

    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        raw = bytes.fromhex(path.read_text().strip())
        private = Ed25519PrivateKey.from_private_bytes(raw)
    else:
        private = Ed25519PrivateKey.generate()
        path.write_text(private.private_bytes_raw().hex() + "\n")
        try:
            path.chmod(0o600)
        except OSError:
            pass
    public = private.public_key()
    spki = public.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    spki_b64 = base64.urlsafe_b64encode(spki).rstrip(b"=").decode("ascii")
    path.with_suffix(".pub").write_text(spki_b64 + "\n")
    return private, spki_b64


def utc_now() -> str:
    now = datetime.now(UTC)
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"


def sign_receipt(unsigned: dict[str, Any], private: Ed25519PrivateKey) -> dict[str, Any]:
    """Fill the content hash and Ed25519 signature. ``unsigned`` must not include ``signature``."""

    body = dict(unsigned)
    body.pop("signature", None)
    digest = content_hash_of(body)
    integrity = dict(body.get("integrity") or {})
    integrity["contentHash"] = digest
    body["integrity"] = integrity
    message = canonical_json(body).encode("utf-8")
    body["signature"] = private.sign(message).hex()
    return body


def verify_receipt(receipt: dict[str, Any], public_spki_b64url: str) -> list[str]:
    """Local check: content hash and Ed25519. Empty list means both matched."""

    errors: list[str] = []
    if receipt.get("v") != 1 or receipt.get("kind") != "adap.receipt":
        errors.append("v/kind")
    unsigned = {key: value for key, value in receipt.items() if key != "signature"}
    expected = content_hash_of(unsigned)
    actual = (receipt.get("integrity") or {}).get("contentHash")
    if actual != expected:
        errors.append("content_hash")
    signature = receipt.get("signature")
    if not isinstance(signature, str):
        errors.append("signature_missing")
        return errors
    try:
        der = base64.urlsafe_b64decode(public_spki_b64url + "=" * (-len(public_spki_b64url) % 4))
        public = serialization.load_der_public_key(der)
        public.verify(bytes.fromhex(signature), canonical_json(unsigned).encode("utf-8"))
    except Exception:
        errors.append("signature")
    return errors

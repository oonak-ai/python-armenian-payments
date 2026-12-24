"""OpenWay WAY4 CGI 3.5.3 P_SIGN MAC signing and timing-safe verification."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Any, Literal

from .._http import timing_safe_equal

Way4MacAlgorithm = Literal["sha1", "sha256", "sha512"]
Way4KeyFormat = Literal["auto", "hex", "raw"]

AUTH_REQUEST_FIELDS: tuple[str, ...] = (
    "AMOUNT",
    "CURRENCY",
    "ORDER",
    "DESC",
    "MERCH_NAME",
    "MERCH_URL",
    "MERCHANT",
    "TERMINAL",
    "EMAIL",
    "TRTYPE",
    "COUNTRY",
    "MERCH_GMT",
    "TIMESTAMP",
    "NONCE",
    "BACKREF",
)

COMPLETION_REQUEST_FIELDS: tuple[str, ...] = (
    "ORDER",
    "AMOUNT",
    "CURRENCY",
    "RRN",
    "INT_REF",
    "TRTYPE",
    "TERMINAL",
    "TIMESTAMP",
    "NONCE",
)

RESPONSE_FIELDS: tuple[str, ...] = (
    "TERMINAL",
    "TRTYPE",
    "ORDER",
    "AMOUNT",
    "CURRENCY",
    "ACTION",
    "RC",
    "APPROVAL",
    "RRN",
    "INT_REF",
    "TIMESTAMP",
    "NONCE",
)

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_UPPER_HEX_RE = re.compile(r"^[0-9A-F]+$")
_ALGO_STRIP_RE = re.compile(r"hmac[_-]|-")


def normalize_algorithm(algorithm: str) -> Way4MacAlgorithm:
    """Normalize MAC algorithm strings (`sha1`, `hmac-sha256`, `SHA-512`, etc.)."""
    algo = _ALGO_STRIP_RE.sub("", algorithm.strip().lower())
    if algo == "sha1":
        return "sha1"
    if algo == "sha256":
        return "sha256"
    if algo == "sha512":
        return "sha512"
    raise ValueError(
        f'Unsupported ACBA WAY4 MAC algorithm "{algorithm}". '
        'Expected "sha1", "sha256", or "sha512".'
    )


def _hashlib_digest(algo: Way4MacAlgorithm) -> Any:
    if algo == "sha256":
        return hashlib.sha256
    if algo == "sha512":
        return hashlib.sha512
    return hashlib.sha1


def _is_hex_string(value: str) -> bool:
    return len(value) > 0 and len(value) % 2 == 0 and bool(_HEX_RE.match(value))


def build_mac_source(fields: Mapping[str, Any], field_order: Sequence[str]) -> str:
    """Build length-prefixed WAY4 MAC source string using UTF-8 byte lengths."""
    parts: list[str] = []
    for key in field_order:
        val = fields.get(key)
        if val is None:
            parts.append("-")
            continue
        text = str(val)
        if text == "":
            parts.append("-")
            continue
        byte_len = len(text.encode("utf-8"))
        parts.append(f"{byte_len}{text}")
    return "".join(parts)


def resolve_key_bytes(secret: str, key_format: Way4KeyFormat = "auto") -> bytes:
    """Resolve the secret key bytes according to `auto`, `hex`, or `raw` format."""
    trimmed = secret.strip()
    if not trimmed:
        raise ValueError("ACBA WAY4 secret key must not be empty.")
    fmt = key_format.strip().lower()
    if fmt == "raw":
        return trimmed.encode("utf-8")
    if fmt == "hex":
        if not _is_hex_string(trimmed):
            raise ValueError(
                'ACBA WAY4 secret key is not valid even-length hex for key_format="hex".'
            )
        return bytes.fromhex(trimmed)
    if fmt == "auto":
        if len(trimmed) >= 28 and _is_hex_string(trimmed):
            return bytes.fromhex(trimmed)
        return trimmed.encode("utf-8")
    raise ValueError(
        f'Unsupported ACBA WAY4 secret_key_format "{key_format}". Expected "auto", "hex", or "raw".'
    )


def sign_mac(
    mac_source: str,
    secret: str,
    algorithm: str = "sha1",
    key_format: Way4KeyFormat = "auto",
) -> str:
    """Compute an uppercase hexadecimal HMAC `P_SIGN`."""
    if not secret.strip():
        raise ValueError("ACBA WAY4 secret key must not be empty when signing.")
    algo = normalize_algorithm(algorithm)
    key_bytes = resolve_key_bytes(secret, key_format)
    digest = hmac.new(key_bytes, mac_source.encode("utf-8"), _hashlib_digest(algo)).hexdigest()
    return digest.upper()


def sign_fields(
    fields: Mapping[str, Any],
    field_order: Sequence[str],
    secret: str,
    algorithm: str = "sha1",
    key_format: Way4KeyFormat = "auto",
) -> str:
    """Build MAC source for `field_order` and compute uppercase HMAC `P_SIGN`."""
    return sign_mac(build_mac_source(fields, field_order), secret, algorithm, key_format)


def verify_fields(
    fields: Mapping[str, Any],
    field_order: Sequence[str],
    received: str,
    secret: str,
    algorithm: str = "sha1",
    key_format: Way4KeyFormat = "auto",
) -> bool:
    """Timing-safe `P_SIGN` verification. Always rejects empty secrets or malformed hex."""
    if not secret.strip():
        return False
    normalized = received.strip().upper()
    if not normalized or not _UPPER_HEX_RE.match(normalized):
        return False
    expected = sign_fields(fields, field_order, secret, algorithm, key_format)
    return timing_safe_equal(expected, normalized)


def generate_nonce(num_bytes: int = 16) -> str:
    """Generate a cryptographically random uppercase hex nonce (8..32 bytes)."""
    clamped = max(8, min(32, int(num_bytes)))
    return secrets.token_hex(clamped).upper()


def utc_timestamp(dt: datetime | None = None) -> str:
    """Format a UTC timestamp as `YYYYMMDDHHMMSS`."""
    target = datetime.now(timezone.utc) if dt is None else dt.astimezone(timezone.utc)
    return target.strftime("%Y%m%d%H%M%S")

"""Recursive redaction of gateway secrets, tokens, signatures, and PII for safe logging."""

from __future__ import annotations

import re
from typing import Any

REDACTED_PLACEHOLDER = "[REDACTED]"

_SENSITIVE_KEY_NEEDLES: tuple[str, ...] = (
    "secret",
    "password",
    "passwd",
    "merchantpass",
    "token",
    "p_sign",
    "psign",
    "checksum",
    "security_code",
    "signature",
    "ap_sig",
    "shop_key",
    "mac_key",
    "clientid",
    "client_id",
    "opaque",
    "m_info",
    "authorization",
    "bearer",
    "pan",
    "card",
    "cvv",
    "cvc",
    "email",
    "buyer",
    "payer_account",
    "expiration",
    "expiry",
    "username",
    "api_key",
    "apikey",
    "phone",
)

_INSPECTABLE_CONTAINERS: frozenset[str] = frozenset({"cardauthinfo", "card_auth_info"})

_AUTH_HEADER_RE = re.compile(r"\b(Bearer|Basic)\s+\S+", re.IGNORECASE)
_QUERY_SECRET_RE = re.compile(
    r"(ap_sig|p_sign|password|secret|token|checksum|opaque)=[^&\s#]+",
    re.IGNORECASE,
)


def is_sensitive_key(key: str) -> bool:
    """Return True if a dictionary key name indicates secret or PII data."""
    lower = key.strip().lower()
    return any(needle in lower for needle in _SENSITIVE_KEY_NEEDLES)


def redact_string(value: str) -> str:
    """Mask Bearer/Basic credentials and sensitive query parameters in a string."""
    redacted = _AUTH_HEADER_RE.sub(rf"\1 {REDACTED_PLACEHOLDER}", value)
    return _QUERY_SECRET_RE.sub(rf"\1={REDACTED_PLACEHOLDER}", redacted)


def redact_payload(data: Any) -> Any:
    """Recursively redact sensitive keys and credential-bearing values for logs/telemetry."""
    if isinstance(data, dict):
        sanitized: dict[str, Any] = {}
        for key, value in data.items():
            key_str = str(key)
            lower = key_str.strip().lower()
            if isinstance(value, dict) and lower in _INSPECTABLE_CONTAINERS:
                sanitized[key_str] = redact_payload(value)
            elif is_sensitive_key(key_str):
                sanitized[key_str] = REDACTED_PLACEHOLDER
            else:
                sanitized[key_str] = redact_payload(value)
        return sanitized
    if isinstance(data, list):
        return [redact_payload(item) for item in data]
    if isinstance(data, tuple):
        return [redact_payload(item) for item in data]
    if isinstance(data, str):
        return redact_string(data)
    return data

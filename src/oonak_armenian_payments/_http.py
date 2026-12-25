"""Internal HTTP, URL validation, and cryptographic helpers."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

import httpx

from .exceptions import GatewayConfigurationError
from .redactor import redact_string

USER_AGENT = "OonaTools-Python-ArmenianPayments/1.0.3"
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_WHITESPACE_RE = re.compile(r"[\r\n\t]+")


def timing_safe_equal(a: str, b: str) -> bool:
    """Constant-time ASCII/UTF-8 string comparison."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def utf8_to_base64(value: str) -> str:
    """Encode a UTF-8 string to standard Base64."""
    return base64.b64encode(value.encode("utf-8")).decode("ascii")


def hmac_sha256_hex(message: str, secret: str) -> str:
    """Compute lowercase hexadecimal HMAC-SHA256."""
    return hmac.new(
        secret.encode("utf-8"),
        message.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def md5_hex(message: str) -> str:
    """Compute lowercase hexadecimal MD5 (required by Idram & Telcell wire protocols)."""
    return hashlib.md5(message.encode("utf-8"), usedforsecurity=False).hexdigest()


def normalize_https_base_url(url: str, label: str) -> str:
    """Validate and normalize a strict HTTPS gateway URL (no userinfo/query/fragment/backslash)."""
    if _CONTROL_CHARS_RE.search(url):
        raise GatewayConfigurationError(f"{label} base URL contains invalid control characters.")
    trimmed = url.strip().rstrip("/")
    if not trimmed or "\\" in trimmed:
        raise GatewayConfigurationError(f'{label} base URL is not a valid URL: "{url}".')
    parsed = urlparse(trimmed)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise GatewayConfigurationError(
            f'{label} base URL must use HTTPS (got "{parsed.scheme or url}").'
        )
    if (
        parsed.username is not None
        or parsed.password is not None
        or "@" in trimmed
        or parsed.query != ""
        or parsed.fragment != ""
        or "?" in trimmed
        or "#" in trimmed
    ):
        raise GatewayConfigurationError(
            f"{label} base URL must not contain userinfo, query parameters, or fragments."
        )
    return trimmed


def is_safe_https_redirect_url(url: str) -> bool:
    """Return True iff `url` is a clean HTTPS URL without userinfo, backslash, or control chars."""
    if _CONTROL_CHARS_RE.search(url):
        return False
    trimmed = url.strip()
    if not trimmed or "\\" in trimmed:
        return False
    parsed = urlparse(trimmed)
    return (
        parsed.scheme.lower() == "https"
        and bool(parsed.hostname)
        and parsed.username is None
        and parsed.password is None
        and "@" not in parsed.netloc
    )


def append_query_params(base_url: str, params: dict[str, str]) -> str:
    """Append or overwrite query string parameters on a URL cleanly."""
    parsed = urlparse(base_url)
    existing = dict(parse_qsl(parsed.query, keep_blank_values=True))
    existing.update(params)
    return urlunparse(parsed._replace(query=urlencode(existing)))


def clean_description(value: str | None, max_length: int) -> str:
    """Collapse newlines/tabs and clamp length for gateway description fields."""
    return _WHITESPACE_RE.sub(" ", value or "").strip()[:max_length]


def clamp_timeout(timeout: float) -> float:
    return max(1.0, min(120.0, float(timeout)))


def read_str(obj: dict[str, Any], *keys: str) -> str:
    """Read the first non-empty string or finite number among `keys`."""
    for key in keys:
        val = obj.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
        if isinstance(val, (int, float)) and not isinstance(val, bool):
            return str(val)
    return ""


@dataclass(frozen=True)
class HttpJsonResult:
    ok: bool
    http_status: int
    data: dict[str, Any]
    error: str = ""


@dataclass(frozen=True)
class HttpTextResult:
    ok: bool
    http_status: int
    text: str
    error: str = ""


def _decode_json_response(
    status_code: int,
    raw_text: str,
    gateway_label: str,
) -> HttpJsonResult:
    decoded: Any = None
    if raw_text.strip():
        try:
            decoded = json.loads(raw_text)
        except (ValueError, TypeError):
            decoded = None
    if status_code < 200 or status_code >= 300 or not isinstance(decoded, dict):
        return HttpJsonResult(
            ok=False,
            http_status=status_code,
            data={},
            error=f"Unexpected {gateway_label} response (HTTP {status_code}).",
        )
    return HttpJsonResult(ok=True, http_status=status_code, data=decoded)


def request_json(
    client: httpx.Client,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    content: str | bytes | None = None,
    timeout: float = 30.0,
    gateway_label: str,
) -> HttpJsonResult:
    merged_headers = {
        "Accept": "application/json, text/plain, */*",
        "User-Agent": USER_AGENT,
        **(headers or {}),
    }
    try:
        resp = client.request(
            method,
            url,
            headers=merged_headers,
            content=content,
            timeout=clamp_timeout(timeout),
            follow_redirects=False,
        )
    except httpx.HTTPError as exc:
        return HttpJsonResult(
            ok=False,
            http_status=0,
            data={},
            error=f"Could not connect to {gateway_label}: {redact_string(str(exc))}",
        )
    return _decode_json_response(resp.status_code, resp.text, gateway_label)


async def async_request_json(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    content: str | bytes | None = None,
    timeout: float = 30.0,
    gateway_label: str,
) -> HttpJsonResult:
    merged_headers = {
        "Accept": "application/json, text/plain, */*",
        "User-Agent": USER_AGENT,
        **(headers or {}),
    }
    try:
        resp = await client.request(
            method,
            url,
            headers=merged_headers,
            content=content,
            timeout=clamp_timeout(timeout),
            follow_redirects=False,
        )
    except httpx.HTTPError as exc:
        return HttpJsonResult(
            ok=False,
            http_status=0,
            data={},
            error=f"Could not connect to {gateway_label}: {redact_string(str(exc))}",
        )
    return _decode_json_response(resp.status_code, resp.text, gateway_label)


def request_text(
    client: httpx.Client,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    data: dict[str, str] | None = None,
    timeout: float = 30.0,
    gateway_label: str,
) -> HttpTextResult:
    merged_headers = {"User-Agent": USER_AGENT, **(headers or {})}
    try:
        resp = client.request(
            method,
            url,
            headers=merged_headers,
            data=data,
            timeout=clamp_timeout(timeout),
            follow_redirects=False,
        )
    except httpx.HTTPError as exc:
        return HttpTextResult(
            ok=False,
            http_status=0,
            text="",
            error=f"Could not connect to {gateway_label}: {redact_string(str(exc))}",
        )
    return HttpTextResult(ok=True, http_status=resp.status_code, text=resp.text)


async def async_request_text(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    data: dict[str, str] | None = None,
    timeout: float = 30.0,
    gateway_label: str,
) -> HttpTextResult:
    merged_headers = {"User-Agent": USER_AGENT, **(headers or {})}
    try:
        resp = await client.request(
            method,
            url,
            headers=merged_headers,
            data=data,
            timeout=clamp_timeout(timeout),
            follow_redirects=False,
        )
    except httpx.HTTPError as exc:
        return HttpTextResult(
            ok=False,
            http_status=0,
            text="",
            error=f"Could not connect to {gateway_label}: {redact_string(str(exc))}",
        )
    return HttpTextResult(ok=True, http_status=resp.status_code, text=resp.text)

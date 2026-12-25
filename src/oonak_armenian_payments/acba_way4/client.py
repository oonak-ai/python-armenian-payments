"""ACBA Bank WAY4 CGI 3.5.3 checkout builder, callback verifier, and capture/reversal client."""

from __future__ import annotations

import html
import json
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import parse_qsl

import httpx

from .._http import (
    async_request_text,
    clamp_timeout,
    normalize_https_base_url,
    request_text,
    timing_safe_equal,
    utf8_to_base64,
)
from ..currency import format_decimal, is_supported_currency, normalize_currency
from ..redactor import REDACTED_PLACEHOLDER
from ..types import (
    FormPostCheckoutResult,
    GatewayEnvironment,
    PaymentStatusResult,
    PaymentTransactionStatus,
    make_failed_status,
)
from .errors import format_way4_message
from .signer import (
    AUTH_REQUEST_FIELDS,
    COMPLETION_REQUEST_FIELDS,
    RESPONSE_FIELDS,
    Way4KeyFormat,
    generate_nonce,
    sign_fields,
    utc_timestamp,
    verify_fields,
)

DEFAULT_TEST_URL = "https://mpi-test.acba.am:8443/cgi-bin/cgi_link"
DEFAULT_LIVE_URL = "https://mpi.acba.am/cgi-bin/cgi_link"
SUPPORTED_CURRENCIES: tuple[str, ...] = ("AMD", "USD", "EUR", "RUB")

TRTYPE_PREAUTH: Literal["0"] = "0"
TRTYPE_SALE: Literal["1"] = "1"
TRTYPE_COMPLETION: Literal["21"] = "21"
TRTYPE_REVERSAL: Literal["24"] = "24"

Way4TransactionMode = Literal["sale", "preauth"]

ALLOWED_M_INFO_KEYS: tuple[str, ...] = (
    "browserLanguage",
    "browserColorDepth",
    "browserScreenHeight",
    "browserScreenWidth",
    "browserTZ",
    "browserUserAgent",
    "browserIP",
    "browserAcceptHeader",
    "browserJavaEnabled",
    "browserJavascriptEnabled",
    "billAddrCity",
    "billAddrCountry",
    "billAddrLine1",
    "billAddrLine2",
    "billAddrPostCode",
    "billAddrState",
    "shipAddrCity",
    "shipAddrCountry",
    "shipAddrLine1",
    "shipAddrLine2",
    "shipAddrPostCode",
    "shipAddrState",
)

_NON_ASCII_PRINTABLE_RE = re.compile(r"[^\x20-\x7E]")
_WHITESPACE_RE = re.compile(r"\s+")
_NON_DIGIT_RE = re.compile(r"\D+")
_INPUT_TAG_RE = re.compile(r"<input\b[^>]*>", re.IGNORECASE)
_NAME_ATTR_RE = re.compile(r"""\bname=["']([^"']+)["']""", re.IGNORECASE)
_VALUE_ATTR_RE = re.compile(r"""\bvalue=["']([^"']*)["']""", re.IGNORECASE)


@dataclass(frozen=True)
class AcbaWay4Config:
    """Configuration for ACBA Bank WAY4 CGI 3.5.3 gateway (redacts secret_key in repr)."""

    merchant_id: str
    terminal_id: str
    secret_key: str
    environment: GatewayEnvironment = "test"
    gateway_url: str | None = None
    mac_algorithm: str = "sha1"
    secret_key_format: Way4KeyFormat = "auto"  # noqa: S105
    transaction_mode: Way4TransactionMode = "sale"
    merchant_name: str = ""
    merchant_url: str = ""
    notification_email: str = ""
    country_code: str = "AM"
    merch_gmt: str = "+4"
    send_m_info: bool = True
    timeout: float = 30.0

    def resolved_gateway_url(self) -> str:
        if self.gateway_url is not None and (
            self.gateway_url.strip() != ""
            or any(ord(c) < 32 or ord(c) == 127 for c in self.gateway_url)
        ):
            return normalize_https_base_url(self.gateway_url, "ACBA WAY4")
        return DEFAULT_LIVE_URL if self.environment == "live" else DEFAULT_TEST_URL

    def __repr__(self) -> str:
        masked = REDACTED_PLACEHOLDER if self.secret_key.strip() else ""
        return (
            f"AcbaWay4Config(merchant_id={self.merchant_id!r}, "
            f"terminal_id={self.terminal_id!r}, secret_key={masked!r}, "
            f"environment={self.environment!r}, mac_algorithm={self.mac_algorithm!r})"
        )


@dataclass(frozen=True)
class AcbaWay4CheckoutInput:
    """Checkout parameters for building a signed ACBA WAY4 HTML POST form."""

    order_id: str | int
    amount: float
    currency: str
    return_url: str
    description: str | None = None
    merchant_name: str | None = None
    merchant_url: str | None = None
    language: str | None = None
    extra: Mapping[str, Any] | None = None
    timestamp: str | None = None
    nonce: str | None = None


def _truncate_ascii_safe(value: str, max_len: int) -> str:
    cleaned = _WHITESPACE_RE.sub(" ", _NON_ASCII_PRINTABLE_RE.sub(" ", value)).strip()
    return cleaned[:max_len]


def _map_language(language: str) -> str:
    lower = language.strip().lower()[:2]
    if lower in ("hy", "am"):
        return "hy"
    if lower == "ru":
        return "ru"
    return "en"


def _build_m_info(extra: Mapping[str, Any] | None) -> str:
    if not extra:
        return ""
    info: dict[str, Any] = {}
    for key in ALLOWED_M_INFO_KEYS:
        val = extra.get(key)
        if val is None:
            continue
        if isinstance(val, bool):
            info[key] = val
        else:
            text = str(val).strip()
            if text:
                info[key] = text
    if not info:
        return ""
    encoded = utf8_to_base64(json.dumps(info, ensure_ascii=False, separators=(",", ":")))
    return encoded if len(encoded) <= 35000 else ""


def parse_backoffice_response_body(body: str) -> dict[str, str]:
    """Parse ACBA WAY4 CGI HTML `<input>` form or query/newline key=value response."""
    trimmed = body.strip()
    if not trimmed:
        return {}

    result: dict[str, str] = {}
    if "<input" in trimmed.lower():
        for tag in _INPUT_TAG_RE.findall(trimmed):
            nm = _NAME_ATTR_RE.search(tag)
            if not nm:
                continue
            name = html.unescape(nm.group(1)).strip().upper()
            vm = _VALUE_ATTR_RE.search(tag)
            value = html.unescape(vm.group(1)).strip() if vm else ""
            if name:
                result[name] = value
        if result:
            return result

    normalized = trimmed.replace("\r\n", "&").replace("\r", "&").replace("\n", "&")
    for key, val in parse_qsl(normalized, keep_blank_values=True):
        upper_key = key.strip().upper()
        if upper_key:
            result[upper_key] = val.strip()
    return result


def build_checkout_form(
    config: AcbaWay4Config,
    checkout: AcbaWay4CheckoutInput,
) -> FormPostCheckoutResult:
    """Build a signed ACBA WAY4 HTML POST form payload (`form_action` + `form_fields`)."""
    merchant_id = config.merchant_id.strip()
    terminal_id = config.terminal_id.strip()
    secret_key = config.secret_key.strip()

    if not merchant_id or not terminal_id or not secret_key:
        return FormPostCheckoutResult(
            ok=False,
            code="NOT_CONFIGURED",
            message="ACBA Bank WAY4 credentials are incomplete for the selected environment.",
        )

    if len(merchant_id) > 15 or len(terminal_id) > 8:
        return FormPostCheckoutResult(
            ok=False,
            code="INVALID_CONFIGURATION",
            message="ACBA Bank WAY4 merchant_id must be <= 15 chars and terminal_id <= 8 chars.",
        )

    gateway_url = config.resolved_gateway_url()

    if not is_supported_currency(checkout.currency, SUPPORTED_CURRENCIES):
        return FormPostCheckoutResult(
            ok=False,
            code="UNSUPPORTED_CURRENCY",
            message=f"Currency {checkout.currency} is not supported by ACBA Bank WAY4.",
        )

    if (
        isinstance(checkout.amount, bool)
        or not math.isfinite(checkout.amount)
        or checkout.amount <= 0
    ):
        return FormPostCheckoutResult(
            ok=False,
            code="INVALID_AMOUNT",
            message="Payment amount must be greater than zero.",
        )

    formatted_amount = format_decimal(checkout.amount, 2)
    if len(formatted_amount) > 12:
        return FormPostCheckoutResult(
            ok=False,
            code="INVALID_AMOUNT",
            message="Payment amount exceeds ACBA WAY4 12-character AMOUNT limit.",
        )

    if isinstance(checkout.order_id, bool):
        return FormPostCheckoutResult(
            ok=False,
            code="INVALID_ORDER_ID",
            message="ACBA WAY4 order_id must contain digits and cannot be a boolean.",
        )

    order_num = _NON_DIGIT_RE.sub("", str(checkout.order_id))
    if not order_num:
        return FormPostCheckoutResult(
            ok=False,
            code="INVALID_ORDER_ID",
            message="ACBA WAY4 order_id must contain at least one digit.",
        )
    if len(order_num) > 32:
        return FormPostCheckoutResult(
            ok=False,
            code="INVALID_ORDER_ID",
            message="ACBA WAY4 order_id must not exceed 32 digits.",
        )
    if len(order_num) < 6:
        order_num = order_num.zfill(6)

    trtype: Literal["0", "1"] = (
        TRTYPE_PREAUTH if config.transaction_mode == "preauth" else TRTYPE_SALE
    )
    currency_alpha = normalize_currency(checkout.currency) or ""
    merch_name = config.merchant_name.strip() or (checkout.merchant_name or "")
    merch_url = config.merchant_url.strip() or (checkout.merchant_url or "")

    signed_fields: dict[str, str] = {
        "AMOUNT": formatted_amount,
        "CURRENCY": currency_alpha[:3],
        "ORDER": order_num,
        "DESC": _truncate_ascii_safe(checkout.description or f"Order {order_num}", 50),
        "MERCH_NAME": _truncate_ascii_safe(merch_name, 50),
        "MERCH_URL": merch_url.strip()[:250],
        "MERCHANT": merchant_id,
        "TERMINAL": terminal_id,
        "EMAIL": config.notification_email.strip()[:80],
        "TRTYPE": trtype,
        "COUNTRY": config.country_code.strip().upper()[:2],
        "MERCH_GMT": config.merch_gmt.strip()[:5],
        "TIMESTAMP": checkout.timestamp if checkout.timestamp is not None else utc_timestamp(),
        "NONCE": checkout.nonce if checkout.nonce is not None else generate_nonce(16),
        "BACKREF": checkout.return_url.strip()[:250],
    }

    p_sign = sign_fields(
        signed_fields,
        AUTH_REQUEST_FIELDS,
        secret_key,
        config.mac_algorithm,
        config.secret_key_format,
    )

    form_fields: dict[str, str] = {k: v for k, v in signed_fields.items() if v != ""}
    form_fields["P_SIGN"] = p_sign

    if config.send_m_info:
        m_info = _build_m_info(checkout.extra)
        if m_info:
            form_fields["M_INFO"] = m_info

    if checkout.language and checkout.language.strip():
        form_fields["LANG"] = _map_language(checkout.language)

    return FormPostCheckoutResult(
        ok=True,
        form_action=gateway_url,
        form_fields=form_fields,
        gateway_order_id=order_num,
        trtype=trtype,
    )


def _map_gateway_response(data: dict[str, str], *, verified: bool) -> PaymentStatusResult:
    action = data.get("ACTION", "").strip()
    rc = data.get("RC", "").strip()
    trtype = data.get("TRTYPE", "").strip()

    raw_currency = data.get("CURRENCY", "").strip()
    currency = normalize_currency(raw_currency) if raw_currency else None
    if raw_currency and currency is None:
        return make_failed_status(
            status=PaymentTransactionStatus.REJECTED,
            gateway_order_id=data.get("ORDER", ""),
            message=f'Unknown currency "{raw_currency}" in ACBA WAY4 response.',
            raw=dict(data),
        )

    if action == "0" and rc in ("", "00", "0"):
        if trtype in (TRTYPE_SALE, TRTYPE_COMPLETION):
            status = PaymentTransactionStatus.COMPLETED
        elif trtype == TRTYPE_PREAUTH:
            status = PaymentTransactionStatus.AUTHORIZED
        elif trtype == TRTYPE_REVERSAL:
            status = PaymentTransactionStatus.REFUNDED
        else:
            return make_failed_status(
                status=PaymentTransactionStatus.REJECTED,
                gateway_order_id=data.get("ORDER", ""),
                trtype=trtype,
                action_code=action,
                response_code=rc,
                message=f'Unexpected or missing TRTYPE "{trtype}" in ACBA WAY4 response.',
                raw=dict(data),
            )
    else:
        status = PaymentTransactionStatus.FAILED

    card_masked = ""
    for key in ("MASKED_CARD", "CARD", "PAN"):
        if data.get(key):
            card_masked = data[key]
            break

    amount: float | None = None
    raw_amount = data.get("AMOUNT", "")
    if raw_amount:
        try:
            parsed_amt = float(raw_amount)
            if math.isfinite(parsed_amt):
                amount = parsed_amt
        except ValueError:
            amount = None

    return PaymentStatusResult(
        verified=verified,
        status=status,
        gateway_order_id=data.get("ORDER", ""),
        payment_id=data.get("INT_REF", "") or data.get("RRN", ""),
        rrn=data.get("RRN", ""),
        int_ref=data.get("INT_REF", ""),
        approval_code=data.get("APPROVAL", ""),
        trtype=trtype,
        action_code=action,
        response_code=rc,
        amount=amount,
        currency=currency,
        card_masked=card_masked,
        message=format_way4_message(action, rc),
        http_reply="OK",
        http_status=200,
        raw=dict(data),
    )


def verify_callback(
    config: AcbaWay4Config,
    payload: Mapping[str, Any],
) -> PaymentStatusResult:
    """Verify an inbound ACBA WAY4 HTTP/BACKREF callback (`TERMINAL` + `P_SIGN`)."""
    data: dict[str, str] = {}
    for key, value in payload.items():
        if isinstance(value, (str, int, float, bool)):
            data[str(key).strip().upper()] = str(value).strip()

    terminal_id = config.terminal_id.strip()
    secret_key = config.secret_key.strip()

    if not terminal_id or not secret_key:
        return make_failed_status(
            status=PaymentTransactionStatus.REJECTED,
            gateway_order_id=data.get("ORDER", ""),
            message="ACBA Bank WAY4 credentials are not configured.",
            raw=data,
        )

    if not data.get("ORDER") or "ACTION" not in data:
        return make_failed_status(
            status=PaymentTransactionStatus.REJECTED,
            gateway_order_id=data.get("ORDER", ""),
            message="Missing required WAY4 callback parameters (ORDER / ACTION).",
            raw=data,
        )

    if not timing_safe_equal(terminal_id, data.get("TERMINAL", "")):
        return make_failed_status(
            status=PaymentTransactionStatus.REJECTED,
            gateway_order_id=data.get("ORDER", ""),
            message="Terminal ID mismatch in ACBA WAY4 response.",
            raw=data,
        )

    received_sign = data.get("P_SIGN", "")
    valid = verify_fields(
        data,
        RESPONSE_FIELDS,
        received_sign,
        secret_key,
        config.mac_algorithm,
        config.secret_key_format,
    )
    if not valid:
        return make_failed_status(
            status=PaymentTransactionStatus.REJECTED,
            gateway_order_id=data.get("ORDER", ""),
            message="Invalid ACBA WAY4 cryptographic signature (P_SIGN).",
            raw=data,
        )

    return _map_gateway_response(data, verified=True)


def _prepare_backoffice_fields(
    config: AcbaWay4Config,
    trtype: str,
    *,
    gateway_order_id: str,
    amount: float,
    currency: str,
    rrn: str,
    int_ref: str,
    timestamp: str | None = None,
    nonce: str | None = None,
) -> tuple[dict[str, str] | None, PaymentStatusResult | None]:
    merchant_id = config.merchant_id.strip()
    terminal_id = config.terminal_id.strip()
    secret_key = config.secret_key.strip()

    if not merchant_id or not terminal_id or not secret_key:
        return None, make_failed_status(
            trtype=trtype,
            message="ACBA Bank WAY4 credentials are not configured.",
        )

    if isinstance(amount, bool) or not math.isfinite(amount) or amount <= 0:
        return None, make_failed_status(
            trtype=trtype,
            message="Transaction amount must be greater than zero.",
        )

    norm_currency = normalize_currency(currency)
    if norm_currency is None or norm_currency not in SUPPORTED_CURRENCIES:
        return None, make_failed_status(
            trtype=trtype,
            message=f'Unsupported currency "{currency}" for ACBA WAY4 backoffice operation.',
        )

    order = gateway_order_id.strip()
    cleaned_rrn = rrn.strip()
    cleaned_int_ref = int_ref.strip()
    if not order or not cleaned_rrn or not cleaned_int_ref:
        return None, make_failed_status(
            trtype=trtype,
            message="Cannot complete/reverse transaction: missing ORDER, RRN, or INT_REF.",
        )

    fields: dict[str, str] = {
        "ORDER": order,
        "AMOUNT": format_decimal(amount, 2),
        "CURRENCY": norm_currency[:3],
        "RRN": cleaned_rrn,
        "INT_REF": cleaned_int_ref,
        "TRTYPE": trtype,
        "TERMINAL": terminal_id,
        "TIMESTAMP": timestamp if timestamp is not None else utc_timestamp(),
        "NONCE": nonce if nonce is not None else generate_nonce(16),
    }
    fields["P_SIGN"] = sign_fields(
        fields,
        COMPLETION_REQUEST_FIELDS,
        secret_key,
        config.mac_algorithm,
        config.secret_key_format,
    )
    return fields, None


def _verify_backoffice_response(
    config: AcbaWay4Config,
    sent_fields: dict[str, str],
    http_status: int,
    body: str,
) -> PaymentStatusResult:
    trtype = sent_fields["TRTYPE"]
    order = sent_fields["ORDER"]
    terminal_id = config.terminal_id.strip()
    secret_key = config.secret_key.strip()

    parsed = parse_backoffice_response_body(body)
    if not parsed or "ACTION" not in parsed:
        return make_failed_status(
            trtype=trtype,
            message=f"Unexpected response from ACBA WAY4 gateway (HTTP {http_status}).",
            raw={"http_code": http_status, "body": body[:1000]},
        )

    if not parsed.get("TERMINAL") or not timing_safe_equal(terminal_id, parsed["TERMINAL"]):
        return make_failed_status(
            status=PaymentTransactionStatus.REJECTED,
            trtype=trtype,
            message="Terminal ID mismatch in ACBA WAY4 backoffice response.",
            raw=parsed,
        )

    if not parsed.get("ORDER") or not timing_safe_equal(order, parsed["ORDER"]):
        return make_failed_status(
            status=PaymentTransactionStatus.REJECTED,
            trtype=trtype,
            message="ORDER mismatch in ACBA WAY4 backoffice response.",
            raw=parsed,
        )

    if not parsed.get("TRTYPE") or not timing_safe_equal(trtype, parsed["TRTYPE"]):
        return make_failed_status(
            status=PaymentTransactionStatus.REJECTED,
            trtype=trtype,
            message="TRTYPE mismatch in ACBA WAY4 backoffice response.",
            raw=parsed,
        )

    if not parsed.get("NONCE") or not timing_safe_equal(
        sent_fields["NONCE"].upper(), parsed["NONCE"].upper()
    ):
        return make_failed_status(
            status=PaymentTransactionStatus.REJECTED,
            trtype=trtype,
            message="NONCE mismatch in ACBA WAY4 backoffice response.",
            raw=parsed,
        )

    received_sign = parsed.get("P_SIGN", "")
    if not received_sign:
        return make_failed_status(
            status=PaymentTransactionStatus.REJECTED,
            trtype=trtype,
            message="Missing P_SIGN signature in ACBA WAY4 backoffice response.",
            raw=parsed,
        )

    if not verify_fields(
        parsed,
        RESPONSE_FIELDS,
        received_sign,
        secret_key,
        config.mac_algorithm,
        config.secret_key_format,
    ):
        return make_failed_status(
            status=PaymentTransactionStatus.REJECTED,
            trtype=trtype,
            message="Invalid P_SIGN signature in ACBA WAY4 backoffice response.",
            raw=parsed,
        )

    return _map_gateway_response(parsed, verified=True)


class AcbaWay4Client:
    """Synchronous ACBA Bank WAY4 CGI 3.5.3 client (checkout, callback, capture, refund)."""

    def __init__(
        self,
        config: AcbaWay4Config,
        *,
        http_client: httpx.Client | None = None,
    ) -> None:
        self._config = config
        self._owns_client = http_client is None
        self._client = http_client or httpx.Client(
            timeout=clamp_timeout(config.timeout),
            verify=True,
            follow_redirects=False,
        )

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> AcbaWay4Client:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def build_checkout_form(self, checkout: AcbaWay4CheckoutInput) -> FormPostCheckoutResult:
        return build_checkout_form(self._config, checkout)

    def verify_callback(self, payload: Mapping[str, Any]) -> PaymentStatusResult:
        return verify_callback(self._config, payload)

    def capture(
        self,
        *,
        gateway_order_id: str,
        amount: float,
        currency: str,
        rrn: str,
        int_ref: str,
        timestamp: str | None = None,
        nonce: str | None = None,
    ) -> PaymentStatusResult:
        """Capture a pre-authorized payment (`TRTYPE=21`)."""
        return self._send_backoffice(
            TRTYPE_COMPLETION,
            gateway_order_id=gateway_order_id,
            amount=amount,
            currency=currency,
            rrn=rrn,
            int_ref=int_ref,
            timestamp=timestamp,
            nonce=nonce,
        )

    def refund(
        self,
        *,
        gateway_order_id: str,
        amount: float,
        currency: str,
        rrn: str,
        int_ref: str,
        timestamp: str | None = None,
        nonce: str | None = None,
    ) -> PaymentStatusResult:
        """Reverse/refund a payment (`TRTYPE=24`)."""
        return self._send_backoffice(
            TRTYPE_REVERSAL,
            gateway_order_id=gateway_order_id,
            amount=amount,
            currency=currency,
            rrn=rrn,
            int_ref=int_ref,
            timestamp=timestamp,
            nonce=nonce,
        )

    def _send_backoffice(
        self,
        trtype: str,
        *,
        gateway_order_id: str,
        amount: float,
        currency: str,
        rrn: str,
        int_ref: str,
        timestamp: str | None = None,
        nonce: str | None = None,
    ) -> PaymentStatusResult:
        fields, err = _prepare_backoffice_fields(
            self._config,
            trtype,
            gateway_order_id=gateway_order_id,
            amount=amount,
            currency=currency,
            rrn=rrn,
            int_ref=int_ref,
            timestamp=timestamp,
            nonce=nonce,
        )
        if err is not None or fields is None:
            return err or make_failed_status(trtype=trtype, message="Invalid backoffice request.")

        resp = request_text(
            self._client,
            "POST",
            self._config.resolved_gateway_url(),
            data=fields,
            timeout=self._config.timeout,
            gateway_label="ACBA WAY4",
        )
        if not resp.ok:
            return make_failed_status(trtype=trtype, message=resp.error)

        return _verify_backoffice_response(self._config, fields, resp.http_status, resp.text)

    def __repr__(self) -> str:
        return f"AcbaWay4Client(config={self._config!r})"


class AsyncAcbaWay4Client:
    """Asynchronous ACBA Bank WAY4 CGI 3.5.3 client (FastAPI / asyncio)."""

    def __init__(
        self,
        config: AcbaWay4Config,
        *,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._config = config
        self._owns_client = http_client is None
        self._client = http_client or httpx.AsyncClient(
            timeout=clamp_timeout(config.timeout),
            verify=True,
            follow_redirects=False,
        )

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def __aenter__(self) -> AsyncAcbaWay4Client:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()

    def build_checkout_form(self, checkout: AcbaWay4CheckoutInput) -> FormPostCheckoutResult:
        return build_checkout_form(self._config, checkout)

    def verify_callback(self, payload: Mapping[str, Any]) -> PaymentStatusResult:
        return verify_callback(self._config, payload)

    async def capture(
        self,
        *,
        gateway_order_id: str,
        amount: float,
        currency: str,
        rrn: str,
        int_ref: str,
        timestamp: str | None = None,
        nonce: str | None = None,
    ) -> PaymentStatusResult:
        """Capture a pre-authorized payment (`TRTYPE=21`)."""
        return await self._send_backoffice(
            TRTYPE_COMPLETION,
            gateway_order_id=gateway_order_id,
            amount=amount,
            currency=currency,
            rrn=rrn,
            int_ref=int_ref,
            timestamp=timestamp,
            nonce=nonce,
        )

    async def refund(
        self,
        *,
        gateway_order_id: str,
        amount: float,
        currency: str,
        rrn: str,
        int_ref: str,
        timestamp: str | None = None,
        nonce: str | None = None,
    ) -> PaymentStatusResult:
        """Reverse/refund a payment (`TRTYPE=24`)."""
        return await self._send_backoffice(
            TRTYPE_REVERSAL,
            gateway_order_id=gateway_order_id,
            amount=amount,
            currency=currency,
            rrn=rrn,
            int_ref=int_ref,
            timestamp=timestamp,
            nonce=nonce,
        )

    async def _send_backoffice(
        self,
        trtype: str,
        *,
        gateway_order_id: str,
        amount: float,
        currency: str,
        rrn: str,
        int_ref: str,
        timestamp: str | None = None,
        nonce: str | None = None,
    ) -> PaymentStatusResult:
        fields, err = _prepare_backoffice_fields(
            self._config,
            trtype,
            gateway_order_id=gateway_order_id,
            amount=amount,
            currency=currency,
            rrn=rrn,
            int_ref=int_ref,
            timestamp=timestamp,
            nonce=nonce,
        )
        if err is not None or fields is None:
            return err or make_failed_status(trtype=trtype, message="Invalid backoffice request.")

        resp = await async_request_text(
            self._client,
            "POST",
            self._config.resolved_gateway_url(),
            data=fields,
            timeout=self._config.timeout,
            gateway_label="ACBA WAY4",
        )
        if not resp.ok:
            return make_failed_status(trtype=trtype, message=resp.error)

        return _verify_backoffice_response(self._config, fields, resp.http_status, resp.text)

    def __repr__(self) -> str:
        return f"AsyncAcbaWay4Client(config={self._config!r})"

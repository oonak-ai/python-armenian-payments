"""Telcell Wallet WEB v1 PostInvoice form checkout and callback verification."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

from ._http import (
    clean_description,
    md5_hex,
    normalize_https_base_url,
    timing_safe_equal,
    utf8_to_base64,
)
from .currency import AMD_SYMBOL, format_decimal, normalize_currency
from .redactor import REDACTED_PLACEHOLDER
from .types import (
    FormPostCheckoutResult,
    PaymentStatusResult,
    PaymentTransactionStatus,
    make_failed_status,
)

TELCELL_DEFAULT_URL = "https://telcellmoney.am/invoices"
TELCELL_CURRENCY_SYMBOL = AMD_SYMBOL
TELCELL_SUPPORTED_CURRENCIES: tuple[str, ...] = ("AMD",)

_MD5_LOWER_RE = re.compile(r"^[0-9a-f]{32}$")

_ALLOWED_TELCELL_FIELDS: tuple[str, ...] = (
    "invoice",
    "issuer_id",
    "payment_id",
    "buyer",
    "currency",
    "sum",
    "time",
    "status",
    "checksum",
)


@dataclass(frozen=True)
class TelcellConfig:
    """Configuration for Telcell Wallet (redacts shop_key in repr)."""

    issuer: str
    shop_key: str
    valid_days: int = 1
    gateway_url: str | None = None

    def __repr__(self) -> str:
        masked = REDACTED_PLACEHOLDER if self.shop_key.strip() else ""
        return f"TelcellConfig(issuer={self.issuer!r}, shop_key={masked!r})"


@dataclass(frozen=True)
class TelcellCheckoutInput:
    """Input parameters for Telcell Wallet `PostInvoice` checkout form."""

    issuer_id: str | int
    amount: float
    currency: str = "AMD"
    description: str | None = None
    language: str | None = None
    valid_days: int | None = None


def _map_telcell_language(lang: str | None) -> str:
    short = (lang or "en").strip().lower()[:2]
    if short in ("hy", "am"):
        return "am"
    if short == "ru":
        return "ru"
    return "en"


def compute_telcell_request_code(
    *,
    shop_key: str,
    issuer: str,
    currency: str,
    price: str,
    product_base64: str,
    issuer_id_base64: str,
    valid_days: str,
) -> str:
    """Compute lowercase 32-char MD5 `security_code` for Telcell `PostInvoice`."""
    cleaned_key = shop_key.strip()
    if not cleaned_key:
        raise ValueError("Telcell shop_key must not be empty.")
    return md5_hex(
        cleaned_key
        + issuer.strip()
        + currency
        + price
        + product_base64
        + issuer_id_base64
        + valid_days
    )


def compute_telcell_callback_checksum(
    *,
    shop_key: str,
    invoice: str,
    issuer_id: str,
    payment_id: str,
    currency: str,
    sum_amount: str,
    time_str: str,
    status: str,
) -> str:
    """Compute lowercase 32-char MD5 `checksum` for Telcell callback verification."""
    cleaned_key = shop_key.strip()
    if not cleaned_key:
        raise ValueError("Telcell shop_key must not be empty.")
    return md5_hex(
        cleaned_key + invoice + issuer_id + payment_id + currency + sum_amount + time_str + status
    )


def verify_telcell_callback_checksum(
    payload: Mapping[str, Any],
    shop_key: str,
) -> bool:
    """Timing-safe verification of incoming Telcell callback `checksum`."""
    cleaned_key = shop_key.strip()
    if not cleaned_key:
        return False
    raw_received = payload.get("checksum")
    received = raw_received.strip().lower() if isinstance(raw_received, str) else ""
    if not received or not _MD5_LOWER_RE.match(received):
        return False

    def _raw_str(key: str) -> str:
        val = payload.get(key)
        return "" if val is None else str(val)

    expected = compute_telcell_callback_checksum(
        shop_key=cleaned_key,
        invoice=_raw_str("invoice"),
        issuer_id=_raw_str("issuer_id"),
        payment_id=_raw_str("payment_id"),
        currency=_raw_str("currency"),
        sum_amount=_raw_str("sum"),
        time_str=_raw_str("time"),
        status=_raw_str("status"),
    )
    return timing_safe_equal(expected.lower(), received)


def build_telcell_checkout_form(
    config: TelcellConfig,
    checkout: TelcellCheckoutInput,
) -> FormPostCheckoutResult:
    """Build a signed Telcell Wallet `PostInvoice` HTML POST form payload."""
    issuer = config.issuer.strip()
    shop_key = config.shop_key.strip()
    if not issuer or not shop_key:
        return FormPostCheckoutResult(
            ok=False,
            code="NOT_CONFIGURED",
            message="Telcell Wallet credentials (issuer and shop_key) are required.",
        )

    currency = normalize_currency(checkout.currency)
    if currency != "AMD":
        return FormPostCheckoutResult(
            ok=False,
            code="UNSUPPORTED_CURRENCY",
            message=f'Telcell Wallet only supports AMD currency (received "{checkout.currency}").',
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

    gateway_url = normalize_https_base_url(config.gateway_url or TELCELL_DEFAULT_URL, "Telcell")
    issuer_id_raw = str(checkout.issuer_id).strip()
    price = (
        str(int(checkout.amount))
        if float(checkout.amount).is_integer()
        else format_decimal(checkout.amount, 2)
    )
    product_b64 = utf8_to_base64(
        clean_description(checkout.description or f"Order #{issuer_id_raw}", 200)
    )
    issuer_id_b64 = utf8_to_base64(issuer_id_raw)
    valid_days = str(
        max(
            1,
            min(
                30,
                int(checkout.valid_days if checkout.valid_days is not None else config.valid_days),
            ),
        )
    )
    lang = _map_telcell_language(checkout.language)

    security_code = compute_telcell_request_code(
        shop_key=shop_key,
        issuer=issuer,
        currency=TELCELL_CURRENCY_SYMBOL,
        price=price,
        product_base64=product_b64,
        issuer_id_base64=issuer_id_b64,
        valid_days=valid_days,
    )

    return FormPostCheckoutResult(
        ok=True,
        form_action=gateway_url,
        gateway_order_id=issuer_id_raw,
        form_fields={
            "action": "PostInvoice",
            "issuer": issuer,
            "currency": TELCELL_CURRENCY_SYMBOL,
            "price": price,
            "product": product_b64,
            "issuer_id": issuer_id_b64,
            "valid_days": valid_days,
            "lang": lang,
            "security_code": security_code,
        },
    )


def _pick_telcell_fields(payload: Mapping[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for key in _ALLOWED_TELCELL_FIELDS:
        val = payload.get(key)
        if isinstance(val, (str, int, float, bool)):
            out[key] = str(val).strip()
    return out


def verify_telcell_callback(
    config: TelcellConfig,
    payload: Mapping[str, Any],
    *,
    context: Literal["callback", "return"] = "callback",
) -> PaymentStatusResult:
    """Verify a Telcell Wallet server callback or handle an unsigned browser return."""
    issuer = config.issuer.strip()
    shop_key = config.shop_key.strip()
    safe_raw = _pick_telcell_fields(payload)

    if not issuer or not shop_key:
        return make_failed_status(
            status=PaymentTransactionStatus.REJECTED,
            message="Telcell Wallet credentials are not configured.",
            raw=safe_raw,
        )

    if context == "return" and not safe_raw.get("checksum"):
        return PaymentStatusResult(
            verified=False,
            status=PaymentTransactionStatus.PENDING,
            gateway_order_id=safe_raw.get("issuer_id", ""),
            message="Waiting for Telcell Wallet payment confirmation.",
            http_reply="OK",
            http_status=200,
            raw=safe_raw,
        )

    for field_name in ("invoice", "issuer_id", "status", "checksum"):
        if not safe_raw.get(field_name):
            return make_failed_status(
                status=PaymentTransactionStatus.REJECTED,
                message=f"Missing required Telcell callback field: {field_name}.",
                raw=safe_raw,
            )

    invoice = safe_raw["invoice"]
    issuer_id = safe_raw["issuer_id"]

    if not verify_telcell_callback_checksum(payload, shop_key):
        return make_failed_status(
            status=PaymentTransactionStatus.REJECTED,
            gateway_order_id=issuer_id,
            payment_id=invoice,
            message="Invalid Telcell callback checksum.",
            raw=safe_raw,
        )

    raw_status = safe_raw["status"].upper()
    payment_id = safe_raw.get("payment_id", "")
    buyer = safe_raw.get("buyer", "")
    raw_sum = safe_raw.get("sum", "").replace(" ", "").replace(",", ".")
    sum_val: float | None = None
    if raw_sum:
        try:
            parsed = float(raw_sum)
            if math.isfinite(parsed):
                sum_val = parsed
        except ValueError:
            sum_val = None

    raw_currency = safe_raw.get("currency", "")
    upper_curr = raw_currency.upper()
    if upper_curr in ("051", "AMD") or raw_currency == TELCELL_CURRENCY_SYMBOL:
        currency: str | None = "AMD"
    elif upper_curr:
        currency = upper_curr
    else:
        currency = None

    if raw_status == "PAID":
        if sum_val is None or sum_val <= 0:
            return make_failed_status(
                status=PaymentTransactionStatus.REJECTED,
                gateway_order_id=issuer_id,
                payment_id=invoice,
                message="Telcell PAID callback is missing a valid payment amount (sum).",
                raw=safe_raw,
            )
        status = PaymentTransactionStatus.COMPLETED
        message = f"Telcell invoice #{invoice} paid (Payment ID: {payment_id})."
    elif raw_status == "NEW":
        status = PaymentTransactionStatus.PENDING
        message = f"Telcell invoice #{invoice} created and awaiting payment."
    else:
        status = PaymentTransactionStatus.FAILED
        message = f"Telcell invoice #{invoice} status: {raw_status}."

    return PaymentStatusResult(
        verified=True,
        status=status,
        gateway_order_id=issuer_id,
        payment_id=invoice,
        rrn=payment_id,
        response_code=raw_status,
        amount=sum_val,
        currency=currency,
        card_masked=f"Telcell {buyer}" if buyer else "",
        message=message,
        http_reply="OK",
        http_status=200,
        raw=safe_raw,
    )

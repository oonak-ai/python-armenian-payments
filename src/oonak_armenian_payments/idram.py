"""Idram Wallet & Rocket Line hosted form checkout and RESULT_URL verification."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal

from ._http import clean_description, md5_hex, normalize_https_base_url, timing_safe_equal
from .currency import format_decimal, normalize_currency
from .redactor import REDACTED_PLACEHOLDER
from .types import (
    FormPostCheckoutResult,
    PaymentStatusResult,
    PaymentTransactionStatus,
    make_failed_status,
)

IDRAM_DEFAULT_URL = "https://banking.idram.am/Payment/GetPayment"
IDRAM_SUPPORTED_CURRENCIES: tuple[str, ...] = ("AMD",)

_MD5_UPPER_RE = re.compile(r"^[0-9A-F]{32}$")

_ALLOWED_IDRAM_FIELDS: tuple[str, ...] = (
    "EDP_PRECHECK",
    "EDP_BILL_NO",
    "EDP_REC_ACCOUNT",
    "EDP_PAYER_ACCOUNT",
    "EDP_AMOUNT",
    "EDP_TRANS_ID",
    "EDP_TRANS_DATE",
    "EDP_CHECKSUM",
    "status",
)


@dataclass(frozen=True)
class IdramConfig:
    """Configuration for Idram & Rocket Line (redacts secret_key in repr)."""

    rec_account: str
    secret_key: str
    email: str = ""
    gateway_url: str | None = None

    def __repr__(self) -> str:
        secret = REDACTED_PLACEHOLDER if self.secret_key.strip() else ""
        return f"IdramConfig(rec_account={self.rec_account!r}, secret_key={secret!r})"


@dataclass(frozen=True)
class IdramCheckoutInput:
    """Checkout parameters for Idram hosted HTML POST form."""

    bill_no: str | int
    amount: float
    currency: str = "AMD"
    description: str | None = None
    language: str | None = None
    extra_fields: Mapping[str, str | int] | None = None


def _map_idram_language(lang: str | None) -> str:
    short = (lang or "en").strip().lower()[:2]
    if short in ("hy", "am"):
        return "AM"
    if short == "ru":
        return "RU"
    return "EN"


def compute_idram_checksum(
    *,
    rec_account: str,
    amount: str,
    secret_key: str,
    bill_no: str,
    payer_account: str,
    trans_id: str,
    trans_date: str,
) -> str:
    """Compute uppercase 32-char MD5 `EDP_CHECKSUM` per Idram Merchant API spec."""
    if not rec_account.strip() or not secret_key.strip():
        raise ValueError("Idram rec_account and secret_key must not be empty.")
    source = ":".join(
        [
            rec_account.strip(),
            amount,
            secret_key.strip(),
            bill_no,
            payer_account,
            trans_id,
            trans_date,
        ]
    )
    return md5_hex(source).upper()


def verify_idram_checksum(
    payload: Mapping[str, Any],
    rec_account: str,
    secret_key: str,
) -> bool:
    """Timing-safe verification of incoming Idram `EDP_CHECKSUM` (rejects empty secrets)."""
    cleaned_account = rec_account.strip()
    cleaned_secret = secret_key.strip()
    if not cleaned_account or not cleaned_secret:
        return False
    raw_received = payload.get("EDP_CHECKSUM")
    received = raw_received.strip().upper() if isinstance(raw_received, str) else ""
    if not received or not _MD5_UPPER_RE.match(received):
        return False

    def _raw_str(key: str) -> str:
        val = payload.get(key)
        return "" if val is None else str(val)

    expected = compute_idram_checksum(
        rec_account=cleaned_account,
        amount=_raw_str("EDP_AMOUNT"),
        secret_key=cleaned_secret,
        bill_no=_raw_str("EDP_BILL_NO"),
        payer_account=_raw_str("EDP_PAYER_ACCOUNT"),
        trans_id=_raw_str("EDP_TRANS_ID"),
        trans_date=_raw_str("EDP_TRANS_DATE"),
    )
    return timing_safe_equal(expected, received)


def build_idram_checkout_form(
    config: IdramConfig,
    checkout: IdramCheckoutInput,
) -> FormPostCheckoutResult:
    """Build an Idram / Rocket Line hosted HTML POST checkout form payload."""
    rec_account = config.rec_account.strip()
    secret_key = config.secret_key.strip()
    if not rec_account or not secret_key:
        return FormPostCheckoutResult(
            ok=False,
            code="NOT_CONFIGURED",
            message="Idram credentials (rec_account and secret_key) are required.",
        )

    currency = normalize_currency(checkout.currency)
    if currency != "AMD":
        return FormPostCheckoutResult(
            ok=False,
            code="UNSUPPORTED_CURRENCY",
            message=f'Idram only supports AMD currency (received "{checkout.currency}").',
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

    gateway_url = normalize_https_base_url(config.gateway_url or IDRAM_DEFAULT_URL, "Idram")
    bill_no = str(checkout.bill_no).strip()
    fields: dict[str, str] = {
        "EDP_LANGUAGE": _map_idram_language(checkout.language),
        "EDP_REC_ACCOUNT": rec_account,
        "EDP_DESCRIPTION": clean_description(checkout.description or f"Order #{bill_no}", 200),
        "EDP_AMOUNT": format_decimal(checkout.amount, 2),
        "EDP_BILL_NO": bill_no,
    }
    if config.email.strip():
        fields["EDP_EMAIL"] = config.email.strip()

    if checkout.extra_fields:
        for key, val in checkout.extra_fields.items():
            cleaned_key = str(key).strip()
            if cleaned_key and not cleaned_key.upper().startswith("EDP_"):
                fields[cleaned_key] = str(val)

    return FormPostCheckoutResult(
        ok=True,
        form_action=gateway_url,
        form_fields=fields,
        gateway_order_id=bill_no,
    )


def _pick_idram_fields(payload: Mapping[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for key in _ALLOWED_IDRAM_FIELDS:
        val = payload.get(key)
        if isinstance(val, (str, int, float, bool)):
            out[key] = str(val).strip()
    return out


def verify_idram_callback(
    config: IdramConfig,
    payload: Mapping[str, Any],
    *,
    context: Literal["callback", "return"] = "callback",
) -> PaymentStatusResult:
    """Verify an Idram RESULT_URL callback (`precheck` or signed confirmation) or browser return."""
    rec_account = config.rec_account.strip()
    secret_key = config.secret_key.strip()
    safe_raw = _pick_idram_fields(payload)

    if not rec_account or not secret_key:
        return make_failed_status(
            status=PaymentTransactionStatus.REJECTED,
            message="Idram credentials are not configured.",
            raw=safe_raw,
        )

    if context == "return":
        bill_no = safe_raw.get("EDP_BILL_NO", "")
        if safe_raw.get("status", "").lower() == "fail":
            return make_failed_status(
                status=PaymentTransactionStatus.FAILED,
                gateway_order_id=bill_no,
                message="Idram payment was cancelled or declined.",
                raw=safe_raw,
            )
        return PaymentStatusResult(
            verified=False,
            status=PaymentTransactionStatus.PENDING,
            gateway_order_id=bill_no,
            currency="AMD",
            message="Waiting for Idram server payment confirmation.",
            http_reply="OK",
            http_status=200,
            raw=safe_raw,
        )

    # Step (a): Preliminary order authenticity check (EDP_PRECHECK=YES)
    if safe_raw.get("EDP_PRECHECK", "").upper() == "YES":
        bill_no = safe_raw.get("EDP_BILL_NO", "")
        recv_account = safe_raw.get("EDP_REC_ACCOUNT", "")
        amount_raw = safe_raw.get("EDP_AMOUNT", "")
        try:
            parsed_amount = float(amount_raw)
        except ValueError:
            parsed_amount = math.nan

        if (
            not bill_no
            or not recv_account
            or not amount_raw
            or not math.isfinite(parsed_amount)
            or parsed_amount <= 0
        ):
            return make_failed_status(
                status=PaymentTransactionStatus.REJECTED,
                message="Incomplete Idram EDP_PRECHECK parameters.",
                raw=safe_raw,
            )

        if not timing_safe_equal(rec_account, recv_account):
            return make_failed_status(
                status=PaymentTransactionStatus.REJECTED,
                gateway_order_id=bill_no,
                message="Idram EDP_REC_ACCOUNT mismatch.",
                raw=safe_raw,
            )

        return PaymentStatusResult(
            verified=True,
            status=PaymentTransactionStatus.PRECHECK,
            gateway_order_id=bill_no,
            response_code="PRECHECK",
            amount=parsed_amount,
            currency="AMD",
            message="Idram pre-check validated.",
            http_reply="OK",
            http_status=200,
            raw=safe_raw,
        )

    # Step (b): Signed payment confirmation
    required = (
        "EDP_BILL_NO",
        "EDP_REC_ACCOUNT",
        "EDP_PAYER_ACCOUNT",
        "EDP_AMOUNT",
        "EDP_TRANS_ID",
        "EDP_TRANS_DATE",
        "EDP_CHECKSUM",
    )
    for field_name in required:
        if not safe_raw.get(field_name):
            return make_failed_status(
                status=PaymentTransactionStatus.REJECTED,
                message=f"Missing required Idram confirmation field: {field_name}.",
                raw=safe_raw,
            )

    bill_no = safe_raw["EDP_BILL_NO"]
    if not timing_safe_equal(rec_account, safe_raw["EDP_REC_ACCOUNT"]):
        return make_failed_status(
            status=PaymentTransactionStatus.REJECTED,
            gateway_order_id=bill_no,
            message="Idram EDP_REC_ACCOUNT mismatch.",
            raw=safe_raw,
        )

    if not verify_idram_checksum(payload, rec_account, secret_key):
        return make_failed_status(
            status=PaymentTransactionStatus.REJECTED,
            gateway_order_id=bill_no,
            message="Invalid Idram EDP_CHECKSUM signature.",
            raw=safe_raw,
        )

    try:
        parsed_amount = float(safe_raw["EDP_AMOUNT"])
    except ValueError:
        parsed_amount = math.nan
    if not math.isfinite(parsed_amount) or parsed_amount <= 0:
        return make_failed_status(
            status=PaymentTransactionStatus.REJECTED,
            gateway_order_id=bill_no,
            message="Invalid Idram EDP_AMOUNT value.",
            raw=safe_raw,
        )

    payer_account = safe_raw["EDP_PAYER_ACCOUNT"]
    trans_id = safe_raw["EDP_TRANS_ID"]
    return PaymentStatusResult(
        verified=True,
        status=PaymentTransactionStatus.COMPLETED,
        gateway_order_id=bill_no,
        payment_id=payer_account,
        rrn=trans_id,
        response_code="00",
        amount=parsed_amount,
        currency="AMD",
        card_masked=f"Idram #{payer_account}",
        message=f"Idram payment confirmed (Trans ID: {trans_id}).",
        http_reply="OK",
        http_status=200,
        raw=safe_raw,
    )

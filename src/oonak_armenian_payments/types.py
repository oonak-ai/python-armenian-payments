"""Shared payment enums and immutable result models across all 9 Armenian gateways."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Literal

GatewayEnvironment = Literal["test", "live"]
GatewayLanguage = Literal["hy", "en", "ru"]


class PaymentTransactionStatus(str, Enum):
    """Normalized transaction status across all Armenian payment gateways."""

    COMPLETED = "completed"
    AUTHORIZED = "authorized"
    PENDING = "pending"
    PRECHECK = "precheck"
    REFUNDED = "refunded"
    FAILED = "failed"
    REJECTED = "rejected"

    def is_settlement(self) -> bool:
        """Return True when funds are captured/completed or pre-authorized."""
        return self in (
            PaymentTransactionStatus.COMPLETED,
            PaymentTransactionStatus.AUTHORIZED,
        )


@dataclass(frozen=True)
class PaymentStatusResult:
    """Normalized result for callbacks, status queries, captures, reversals, and refunds."""

    verified: bool
    status: PaymentTransactionStatus
    gateway_order_id: str = ""
    payment_id: str = ""
    rrn: str = ""
    int_ref: str = ""
    approval_code: str = ""
    trtype: str = ""
    action_code: str = ""
    response_code: str = ""
    amount: float | None = None
    currency: str | None = None
    card_masked: str = ""
    message: str = ""
    http_reply: str = "OK"
    http_status: int = 200
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class RedirectCheckoutResult:
    """Result of server-initiated checkout (Ameriabank, Inecobank, ArCa IPay, FastShift)."""

    ok: bool
    redirect_url: str = ""
    gateway_order_id: str = ""
    payment_id: str = ""
    trtype: Literal["0", "1"] | None = None
    opaque: str = ""
    code: str = ""
    message: str = ""
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class FormPostCheckoutResult:
    """Result of signed HTML POST form checkout (ACBA WAY4, Idram, Telcell)."""

    ok: bool
    form_action: str = ""
    form_fields: dict[str, str] = field(default_factory=dict)
    gateway_order_id: str = ""
    trtype: Literal["0", "1"] | None = None
    code: str = ""
    message: str = ""


def make_failed_status(
    *,
    message: str,
    status: PaymentTransactionStatus = PaymentTransactionStatus.FAILED,
    gateway_order_id: str = "",
    payment_id: str = "",
    rrn: str = "",
    int_ref: str = "",
    approval_code: str = "",
    trtype: str = "",
    action_code: str = "",
    response_code: str = "",
    amount: float | None = None,
    currency: str | None = None,
    card_masked: str = "",
    http_reply: str = "ERROR",
    http_status: int = 400,
    raw: dict[str, Any] | None = None,
) -> PaymentStatusResult:
    return PaymentStatusResult(
        verified=False,
        status=status,
        gateway_order_id=gateway_order_id,
        payment_id=payment_id,
        rrn=rrn,
        int_ref=int_ref,
        approval_code=approval_code,
        trtype=trtype,
        action_code=action_code,
        response_code=response_code,
        amount=amount,
        currency=currency,
        card_masked=card_masked,
        message=message,
        http_reply=http_reply,
        http_status=http_status,
        raw={} if raw is None else raw,
    )

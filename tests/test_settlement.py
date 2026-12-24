"""Tests for fail-closed settlement verification."""

from __future__ import annotations

import math

import pytest

from oonak_armenian_payments import (
    PaymentStatusResult,
    PaymentTransactionStatus,
    SettlementVerificationError,
    assert_valid_settlement,
    settlement_failure_reason,
    verify_settlement,
)


def _settled(**overrides: object) -> PaymentStatusResult:
    defaults: dict[str, object] = {
        "verified": True,
        "status": PaymentTransactionStatus.COMPLETED,
        "amount": 15000.0,
        "currency": "AMD",
    }
    defaults.update(overrides)
    return PaymentStatusResult(**defaults)  # type: ignore[arg-type]


def test_settlement_verifier_accepts_completed_and_authorized() -> None:
    assert verify_settlement(_settled(), 15000.0, "AMD") is True
    assert (
        verify_settlement(_settled(status=PaymentTransactionStatus.AUTHORIZED), 15000.0, "051")
        is True
    )
    assert verify_settlement(_settled(amount=15000.01), 15000.0, "AMD") is True
    assert_valid_settlement(_settled(), 15000.0, "AMD")


def test_settlement_verifier_fails_closed_on_every_violation() -> None:
    assert settlement_failure_reason(_settled(verified=False), 15000.0, "AMD") is not None
    assert (
        settlement_failure_reason(_settled(status=PaymentTransactionStatus.PENDING), 15000.0, "AMD")
        is not None
    )
    assert settlement_failure_reason(_settled(amount=None), 15000.0, "AMD") is not None
    assert settlement_failure_reason(_settled(amount=0.0), 15000.0, "AMD") is not None
    assert settlement_failure_reason(_settled(amount=math.nan), 15000.0, "AMD") is not None
    assert settlement_failure_reason(_settled(amount=14999.0), 15000.0, "AMD") is not None
    assert settlement_failure_reason(_settled(currency=None), 15000.0, "AMD") is not None
    assert settlement_failure_reason(_settled(currency="USD"), 15000.0, "AMD") is not None
    assert settlement_failure_reason(_settled(currency="AMD"), 15000.0, "UNKNOWN") is not None
    assert settlement_failure_reason(_settled(), 15000.0, "AMD", tolerance=-1.0) is not None

    with pytest.raises(SettlementVerificationError):
        assert_valid_settlement(_settled(amount=100.0), 15000.0, "AMD")

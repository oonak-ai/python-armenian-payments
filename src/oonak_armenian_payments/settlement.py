"""Fail-closed settlement verifier checking amount, currency, and verification status."""

from __future__ import annotations

import math

from .currency import normalize_currency
from .exceptions import SettlementVerificationError
from .types import PaymentStatusResult

DEFAULT_SETTLEMENT_TOLERANCE = 0.01


def settlement_failure_reason(
    result: PaymentStatusResult,
    expected_amount: float,
    expected_currency: str,
    *,
    tolerance: float = DEFAULT_SETTLEMENT_TOLERANCE,
) -> str | None:
    """Return a failure reason string if settlement checks fail, or ``None`` if valid.

    Security invariant: ALWAYS fails closed when ``result.verified`` is False,
    status is not ``COMPLETED``/``AUTHORIZED``, amount is missing/non-positive/non-finite
    or outside ``tolerance``, or either currency is unknown/mismatched.
    """
    if not result.verified:
        return "Transaction result is not cryptographically or server-verified."

    if not result.status.is_settlement():
        return f'Transaction status "{result.status.value}" is not a settled payment status.'

    if result.amount is None or isinstance(result.amount, bool):
        return "Transaction result is missing a settled amount (fail closed)."

    if isinstance(expected_amount, bool) or isinstance(tolerance, bool):
        return "Transaction amount and tolerance must be numeric (not boolean)."

    if not math.isfinite(result.amount) or not math.isfinite(expected_amount):
        return "Transaction amount is not a finite number."

    if result.amount <= 0 or expected_amount <= 0:
        return "Transaction amount must be greater than zero."

    if not math.isfinite(tolerance) or tolerance < 0:
        return "Settlement tolerance must be a non-negative finite number."

    if round(abs(result.amount - expected_amount), 6) > round(tolerance, 6):
        return (
            f"Settled amount {result.amount:.2f} does not match "
            f"expected amount {expected_amount:.2f} (tolerance {tolerance:.2f})."
        )

    normalized_expected = normalize_currency(expected_currency)
    if normalized_expected is None:
        return f'Expected currency "{expected_currency}" is unknown or unsupported.'

    if not result.currency:
        return "Transaction result is missing a currency code (fail closed)."

    normalized_actual = normalize_currency(result.currency)
    if normalized_actual is None:
        return f'Settled currency "{result.currency}" is unknown or unsupported.'

    if normalized_actual != normalized_expected:
        return (
            f'Settled currency "{normalized_actual}" does not match '
            f'expected currency "{normalized_expected}".'
        )

    return None


def verify_settlement(
    result: PaymentStatusResult,
    expected_amount: float,
    expected_currency: str,
    *,
    tolerance: float = DEFAULT_SETTLEMENT_TOLERANCE,
) -> bool:
    """Return True if and only if the settlement passes all fail-closed checks."""
    return (
        settlement_failure_reason(result, expected_amount, expected_currency, tolerance=tolerance)
        is None
    )


def assert_valid_settlement(
    result: PaymentStatusResult,
    expected_amount: float,
    expected_currency: str,
    *,
    tolerance: float = DEFAULT_SETTLEMENT_TOLERANCE,
) -> None:
    """Raise :class:`SettlementVerificationError` if any settlement invariant fails."""
    reason = settlement_failure_reason(
        result, expected_amount, expected_currency, tolerance=tolerance
    )
    if reason is not None:
        raise SettlementVerificationError(reason)

"""Exception hierarchy for oonak-armenian-payments."""

from __future__ import annotations


class ArmenianPaymentsError(Exception):
    """Base exception for Armenian payment gateway operations."""


class GatewayConfigurationError(ArmenianPaymentsError):
    """Raised when a gateway URL or configuration invariant is invalid."""


class SettlementVerificationError(ArmenianPaymentsError):
    """Raised when a payment settlement fails amount, currency, or verification checks."""

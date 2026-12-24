"""ISO 4217 currency and minor-unit helpers shared across Armenian payment gateways.

Security invariant: unknown currencies ALWAYS fail closed (return ``None``) and
are NEVER silently mapped to AMD or any fallback currency.
"""

from __future__ import annotations

import math
from collections.abc import Iterable
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from typing import Literal

CurrencyAlpha = Literal["AMD", "USD", "EUR", "RUB"]

ISO_NUMERIC: dict[CurrencyAlpha, str] = {
    "AMD": "051",
    "USD": "840",
    "EUR": "978",
    "RUB": "643",
}

AMD_SYMBOL = "֏"

_ZERO_DECIMAL_CURRENCIES: frozenset[str] = frozenset({"JPY", "KRW", "VND"})

_NUMERIC_TO_ALPHA: dict[str, CurrencyAlpha] = {
    "051": "AMD",
    "840": "USD",
    "978": "EUR",
    "643": "RUB",
}


def _to_decimal(value: int | float | str | Decimal) -> Decimal | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, Decimal):
        return value if value.is_finite() else None
    if isinstance(value, int):
        return Decimal(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            return None
        return Decimal(str(value))
    stripped = value.strip()
    if not stripped:
        return None
    try:
        dec = Decimal(stripped)
        return dec if dec.is_finite() else None
    except InvalidOperation:
        return None


def to_numeric_currency(alpha3: str) -> str | None:
    """Convert ISO 4217 alpha-3 code to numeric-3 code. Fails closed (None) if unknown."""
    code = alpha3.strip().upper()
    if code == "AMD":
        return ISO_NUMERIC["AMD"]
    if code == "USD":
        return ISO_NUMERIC["USD"]
    if code == "EUR":
        return ISO_NUMERIC["EUR"]
    if code == "RUB":
        return ISO_NUMERIC["RUB"]
    return None


def to_alpha_currency(code: str) -> CurrencyAlpha | None:
    """Convert ISO 4217 numeric-3 (e.g. '051' / '51'), '֏', or alpha-3 to canonical alpha-3."""
    trimmed = code.strip()
    if not trimmed:
        return None
    if trimmed == AMD_SYMBOL:
        return "AMD"

    upper = trimmed.upper()
    if upper == "AMD":
        return "AMD"
    if upper == "USD":
        return "USD"
    if upper == "EUR":
        return "EUR"
    if upper == "RUB":
        return "RUB"

    if trimmed.isdigit():
        return _NUMERIC_TO_ALPHA.get(trimmed.zfill(3))

    return None


def normalize_currency(currency: str) -> CurrencyAlpha | None:
    """Alias for :func:`to_alpha_currency`."""
    return to_alpha_currency(currency)


def currency_decimals(currency: str, *, zero_decimal: bool = False) -> int | None:
    """Return decimal precision (0 or 2) for a known currency, or None if unknown."""
    alpha = normalize_currency(currency)
    if alpha is None:
        return None
    if zero_decimal or alpha in _ZERO_DECIMAL_CURRENCIES:
        return 0
    return 2


def to_minor_units(
    amount: int | float | str | Decimal,
    currency: str = "AMD",
    *,
    zero_decimal: bool = False,
) -> int | None:
    """Convert major units to integer minor units (e.g. 1500.50 -> 150050). Fails closed."""
    decimals = currency_decimals(currency, zero_decimal=zero_decimal)
    if decimals is None:
        return None
    dec = _to_decimal(amount)
    if dec is None:
        return None
    multiplier = Decimal(1) if decimals == 0 else Decimal(10) ** decimals
    rounded = (dec * multiplier).quantize(Decimal("1"), rounding=ROUND_HALF_UP)
    return int(rounded)


def from_minor_units(
    minor_amount: int | float | str | Decimal,
    currency: str = "AMD",
    *,
    zero_decimal: bool = False,
) -> float | None:
    """Convert minor units back to major units. Fails closed on unknown currency or NaN."""
    decimals = currency_decimals(currency, zero_decimal=zero_decimal)
    if decimals is None:
        return None
    dec = _to_decimal(minor_amount)
    if dec is None:
        return None
    rounded_int = dec.quantize(Decimal("1"), rounding=ROUND_HALF_UP)
    if decimals == 0:
        res = float(rounded_int)
        return 0.0 if res == 0 else res
    factor = Decimal(10) ** decimals
    major = (rounded_int / factor).quantize(Decimal(f"1.{'0' * decimals}"), rounding=ROUND_HALF_UP)
    res = float(major)
    return 0.0 if res == 0 else res


def format_decimal(amount: int | float | str | Decimal, decimals: int = 2) -> str:
    """Format major-unit amount with dot decimal separator and no thousands grouping."""
    precision = max(0, int(decimals))
    dec = _to_decimal(amount)
    quant = Decimal("1") if precision == 0 else Decimal(f"1.{'0' * precision}")
    if dec is None:
        return str(Decimal(0).quantize(quant))
    rounded = dec.quantize(quant, rounding=ROUND_HALF_UP)
    if rounded == 0:
        rounded = Decimal(0).quantize(quant)
    return f"{rounded:f}"


def is_supported_currency(currency: str, supported: Iterable[str]) -> bool:
    """Check whether a currency is known and present in a gateway's supported list."""
    alpha = normalize_currency(currency)
    if alpha is None:
        return False
    return any(c.strip().upper() == alpha for c in supported)

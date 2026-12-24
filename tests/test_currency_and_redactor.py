"""Tests for fail-closed currency helpers and payload secret redactor."""

from __future__ import annotations

import math

from oonak_armenian_payments import (
    AMD_SYMBOL,
    REDACTED_PLACEHOLDER,
    currency_decimals,
    format_decimal,
    from_minor_units,
    is_supported_currency,
    normalize_currency,
    redact_payload,
    redact_string,
    to_alpha_currency,
    to_minor_units,
    to_numeric_currency,
)


def test_currency_conversions_fail_closed() -> None:
    assert to_numeric_currency("AMD") == "051"
    assert to_numeric_currency("usd") == "840"
    assert to_numeric_currency("EUR") == "978"
    assert to_numeric_currency("RUB") == "643"
    assert to_numeric_currency("GBP") is None
    assert to_numeric_currency("") is None

    assert to_alpha_currency("051") == "AMD"
    assert to_alpha_currency("51") == "AMD"
    assert to_alpha_currency(AMD_SYMBOL) == "AMD"
    assert to_alpha_currency("840") == "USD"
    assert to_alpha_currency("999") is None
    assert normalize_currency("BTC") is None

    assert currency_decimals("AMD") == 2
    assert currency_decimals("AMD", zero_decimal=True) == 0
    assert currency_decimals("UNKNOWN") is None


def test_minor_unit_and_decimal_helpers() -> None:
    assert to_minor_units(1500.50, "AMD") == 150050
    assert to_minor_units("10.005", "USD") == 1001
    assert to_minor_units(1500, "AMD", zero_decimal=True) == 1500
    assert to_minor_units(math.nan, "AMD") is None
    assert to_minor_units(100, "XXX") is None

    assert from_minor_units(150050, "AMD") == 1500.5
    assert from_minor_units(1500, "AMD", zero_decimal=True) == 1500.0
    assert from_minor_units(100, "XXX") is None

    assert format_decimal(1500.5, 2) == "1500.50"
    assert format_decimal("10.005", 2) == "10.01"
    assert format_decimal(-0.0, 2) == "0.00"
    assert format_decimal(math.nan, 2) == "0.00"

    assert is_supported_currency("051", ("AMD", "USD")) is True
    assert is_supported_currency("EUR", ("AMD", "USD")) is False
    assert is_supported_currency("ZZZ", ("AMD", "USD")) is False


def test_payload_and_string_redactor() -> None:
    raw = {
        "ORDER": "000042",
        "P_SIGN": "DEADBEEF",
        "merchantpass": "secret123",
        "Password": "pw",
        "cardAuthInfo": {"pan": "411111******1111", "approvalCode": "123456"},
        "note": "Authorization: Bearer tok_abc123&p_sign=XYZ&checksum=AAA",
    }
    redacted = redact_payload(raw)
    assert redacted["ORDER"] == "000042"
    assert redacted["P_SIGN"] == REDACTED_PLACEHOLDER
    assert redacted["merchantpass"] == REDACTED_PLACEHOLDER
    assert redacted["Password"] == REDACTED_PLACEHOLDER
    assert redacted["cardAuthInfo"]["pan"] == REDACTED_PLACEHOLDER
    assert redacted["cardAuthInfo"]["approvalCode"] == "123456"
    assert "tok_abc123" not in redacted["note"]
    assert "XYZ" not in redacted["note"]
    assert "AAA" not in redacted["note"]

    assert "my_token" not in redact_string("Basic my_token")

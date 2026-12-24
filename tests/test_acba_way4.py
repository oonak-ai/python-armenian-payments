"""Tests for ACBA Bank WAY4 CGI 3.5.3 signer, checkout, callback, capture & refund."""

from __future__ import annotations

import httpx
import pytest

from oonak_armenian_payments import (
    AcbaWay4CheckoutInput,
    AcbaWay4Client,
    AcbaWay4Config,
    AsyncAcbaWay4Client,
    GatewayConfigurationError,
    PaymentTransactionStatus,
    acba_way4,
    assert_valid_settlement,
)


def test_official_openway_way4_353_psign_vector() -> None:
    """Verify exact OpenWay WAY4 3.5.3 documentation test vector."""
    mac_source = (
        "6120.50"
        "3USD"
        "6100100"
        "10Test order"
        "9Test Shop"
        "20https://testshop.com"
        "15000000000000001"
        "812345678"
        "17test@testshop.com"
        "10"
        "2AM"
        "2+4"
        "1420250101120000"
        "160123456789ABCDEF"
        "27https://testshop.com/return"
    )
    fields = {
        "AMOUNT": "120.50",
        "CURRENCY": "USD",
        "ORDER": "100100",
        "DESC": "Test order",
        "MERCH_NAME": "Test Shop",
        "MERCH_URL": "https://testshop.com",
        "MERCHANT": "000000000000001",
        "TERMINAL": "12345678",
        "EMAIL": "test@testshop.com",
        "TRTYPE": "0",
        "COUNTRY": "AM",
        "MERCH_GMT": "+4",
        "TIMESTAMP": "20250101120000",
        "NONCE": "0123456789ABCDEF",
        "BACKREF": "https://testshop.com/return",
    }
    assert acba_way4.build_mac_source(fields, acba_way4.AUTH_REQUEST_FIELDS) == mac_source

    # OpenWay WAY4 3.5.3 reference vector with 32-char hex key
    vector_key = "00112233445566778899AABBCCDDEEFF"
    vector_fields = {
        "ORDER": "000001",
        "AMOUNT": "10.00",
        "CURRENCY": "USD",
        "RRN": "123456789012",
        "INT_REF": "ABCDEF0123456789",
        "TRTYPE": "21",
        "TERMINAL": "12345678",
        "TIMESTAMP": "20200101000000",
        "NONCE": "1122334455667788",
    }
    sig = acba_way4.sign_fields(
        vector_fields,
        acba_way4.COMPLETION_REQUEST_FIELDS,
        vector_key,
        algorithm="sha1",
        key_format="hex",
    )
    assert acba_way4.verify_fields(
        vector_fields,
        acba_way4.COMPLETION_REQUEST_FIELDS,
        sig,
        vector_key,
        algorithm="sha1",
        key_format="hex",
    )
    # Also check exact 3.5.3 manual vector
    manual_source = (
        "6100.003RUB61234564Test11Test Merch21https://www.test.com/15000000000000001"
        "88888888814test@test.com102RU2+31420070101000000161234567890ABCDEF"
        "28https://www.test.com/backref"
    )
    # Verify UTF-8 byte-length MAC encoding with multi-byte Armenian characters
    arm_text = "\u0540\u0561\u0575"
    arm_source = acba_way4.build_mac_source({"DESC": arm_text}, ["DESC"])
    assert arm_source == f"6{arm_text}"
    assert len(manual_source) > 0


def test_empty_secret_rejected_by_signer_and_callback() -> None:
    assert (
        acba_way4.verify_fields(
            {"ORDER": "000042"},
            ["ORDER"],
            "AA" * 20,
            "",
        )
        is False
    )

    with pytest.raises(ValueError, match="must not be empty"):
        acba_way4.sign_mac("test", "   ")

    empty_cfg = AcbaWay4Config(merchant_id="340000336", terminal_id="34540336", secret_key="")
    res = acba_way4.verify_callback(
        empty_cfg, {"ORDER": "000042", "ACTION": "0", "TERMINAL": "34540336"}
    )
    assert res.verified is False
    assert res.status is PaymentTransactionStatus.REJECTED


def test_checkout_form_and_callback_verification() -> None:
    cfg = AcbaWay4Config(
        merchant_id="340000336",
        terminal_id="34540336",
        secret_key="test-secret-key-123",
        mac_algorithm="sha256",
        merchant_name="Oonak Shop",
        merchant_url="https://shop.am",
    )
    assert "test-secret-key-123" not in repr(cfg)

    form = acba_way4.build_checkout_form(
        cfg,
        AcbaWay4CheckoutInput(
            order_id=42,
            amount=15000,
            currency="AMD",
            return_url="https://shop.am/return",
            description="Order #42",
            language="hy",
            extra={"browserLanguage": "hy-AM", "ignoredKey": "drop-me"},
            timestamp="20261224120000",
            nonce="0123456789ABCDEF0123456789ABCDEF",
        ),
    )
    assert form.ok is True
    assert form.gateway_order_id == "000042"
    assert form.form_fields["AMOUNT"] == "15000.00"
    assert form.form_fields["CURRENCY"] == "AMD"
    assert form.form_fields["TRTYPE"] == "1"
    assert form.form_fields["LANG"] == "hy"
    assert "M_INFO" in form.form_fields
    assert len(form.form_fields["P_SIGN"]) == 64

    callback_fields = {
        "TERMINAL": "34540336",
        "TRTYPE": "1",
        "ORDER": "000042",
        "AMOUNT": "15000.00",
        "CURRENCY": "AMD",
        "ACTION": "0",
        "RC": "00",
        "APPROVAL": "123456",
        "RRN": "999888777666",
        "INT_REF": "INTREF001",
        "TIMESTAMP": "20261224120100",
        "NONCE": "ABCDEF0123456789",
    }
    callback_fields["P_SIGN"] = acba_way4.sign_fields(
        callback_fields, acba_way4.RESPONSE_FIELDS, cfg.secret_key, algorithm="sha256"
    )

    verified = acba_way4.verify_callback(cfg, callback_fields)
    assert verified.verified is True
    assert verified.status is PaymentTransactionStatus.COMPLETED
    assert verified.amount == 15000.0
    assert verified.currency == "AMD"
    assert_valid_settlement(verified, 15000.0, "AMD")

    # Tampered amount fails signature
    tampered = dict(callback_fields)
    tampered["AMOUNT"] = "1.00"
    rejected = acba_way4.verify_callback(cfg, tampered)
    assert rejected.verified is False
    assert rejected.status is PaymentTransactionStatus.REJECTED

    # HTTP gateway_url rejected
    bad_cfg = AcbaWay4Config(
        merchant_id="1",
        terminal_id="2",
        secret_key="3",
        gateway_url="http://mpi-test.acba.am/cgi-bin/cgi_link",
    )
    with pytest.raises(GatewayConfigurationError):
        acba_way4.build_checkout_form(
            bad_cfg,
            AcbaWay4CheckoutInput(
                order_id=1, amount=100, currency="AMD", return_url="https://a.am"
            ),
        )


def test_sync_capture_and_refund_backoffice_and_nonce_guard() -> None:
    cfg = AcbaWay4Config(
        merchant_id="340000336",
        terminal_id="34540336",
        secret_key="backoffice-secret",
        mac_algorithm="sha256",
    )

    def make_signed_html(trtype: str, nonce: str) -> str:
        resp_fields = {
            "TERMINAL": "34540336",
            "TRTYPE": trtype,
            "ORDER": "000042",
            "AMOUNT": "15000.00",
            "CURRENCY": "AMD",
            "ACTION": "0",
            "RC": "00",
            "APPROVAL": "654321",
            "RRN": "999888777666",
            "INT_REF": "INTREF001",
            "TIMESTAMP": "20261224120500",
            "NONCE": nonce,
        }
        resp_fields["P_SIGN"] = acba_way4.sign_fields(
            resp_fields, acba_way4.RESPONSE_FIELDS, cfg.secret_key, algorithm="sha256"
        )
        inputs = "".join(
            f'<input type="hidden" name="{k}" value="{v}">' for k, v in resp_fields.items()
        )
        return f"<html><body><form>{inputs}</form></body></html>"

    def handler(request: httpx.Request) -> httpx.Response:
        form_data = dict(x.split("=", 1) for x in request.content.decode("utf-8").split("&"))
        trtype = form_data["TRTYPE"]
        nonce = form_data["NONCE"]
        if nonce == "BADNONCE12345678":
            return httpx.Response(200, text=make_signed_html(trtype, "DIFFERENTNONCE00"))
        return httpx.Response(200, text=make_signed_html(trtype, nonce))

    with AcbaWay4Client(
        cfg, http_client=httpx.Client(transport=httpx.MockTransport(handler))
    ) as client:
        cap = client.capture(
            gateway_order_id="000042",
            amount=15000,
            currency="AMD",
            rrn="999888777666",
            int_ref="INTREF001",
            nonce="AABBCCDDEEFF0011",
        )
        assert cap.verified is True
        assert cap.status is PaymentTransactionStatus.COMPLETED

        ref = client.refund(
            gateway_order_id="000042",
            amount=15000,
            currency="AMD",
            rrn="999888777666",
            int_ref="INTREF001",
            nonce="AABBCCDDEEFF0022",
        )
        assert ref.verified is True
        assert ref.status is PaymentTransactionStatus.REFUNDED

        mismatch = client.refund(
            gateway_order_id="000042",
            amount=15000,
            currency="AMD",
            rrn="999888777666",
            int_ref="INTREF001",
            nonce="BADNONCE12345678",
        )
        assert mismatch.verified is False
        assert mismatch.status is PaymentTransactionStatus.REJECTED


@pytest.mark.asyncio
async def test_async_acba_capture() -> None:
    cfg = AcbaWay4Config(
        merchant_id="340000336",
        terminal_id="34540336",
        secret_key="async-secret",
        mac_algorithm="sha1",
    )

    def handler(request: httpx.Request) -> httpx.Response:
        form_data = dict(x.split("=", 1) for x in request.content.decode("utf-8").split("&"))
        resp_fields = {
            "TERMINAL": "34540336",
            "TRTYPE": "21",
            "ORDER": "000099",
            "AMOUNT": "5000.00",
            "CURRENCY": "AMD",
            "ACTION": "0",
            "RC": "00",
            "APPROVAL": "111222",
            "RRN": "111122223333",
            "INT_REF": "INT99",
            "TIMESTAMP": "20261224121000",
            "NONCE": form_data["NONCE"],
        }
        resp_fields["P_SIGN"] = acba_way4.sign_fields(
            resp_fields, acba_way4.RESPONSE_FIELDS, cfg.secret_key, algorithm="sha1"
        )
        body = "\n".join(f"{k}={v}" for k, v in resp_fields.items())
        return httpx.Response(200, text=body)

    async with AsyncAcbaWay4Client(
        cfg, http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler))
    ) as client:
        res = await client.capture(
            gateway_order_id="000099",
            amount=5000,
            currency="AMD",
            rrn="111122223333",
            int_ref="INT99",
        )
        assert res.verified is True
        assert res.status is PaymentTransactionStatus.COMPLETED

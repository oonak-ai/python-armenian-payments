"""Tests for Idram, Telcell Wallet, and FastShift Wallet (sync & async)."""

from __future__ import annotations

import httpx
import pytest

from oonak_armenian_payments import (
    AMD_SYMBOL,
    AsyncFastshiftClient,
    FastshiftClient,
    FastshiftConfig,
    FastshiftRegisterOrderInput,
    IdramCheckoutInput,
    IdramConfig,
    PaymentTransactionStatus,
    TelcellCheckoutInput,
    TelcellConfig,
    assert_valid_settlement,
    build_idram_checkout_form,
    build_telcell_checkout_form,
    compute_idram_checksum,
    compute_telcell_callback_checksum,
    verify_idram_callback,
    verify_telcell_callback,
)


def test_idram_checkout_precheck_confirmation_and_security() -> None:
    cfg = IdramConfig(rec_account="100000114", secret_key="idram-secret")
    assert "idram-secret" not in repr(cfg)

    form = build_idram_checkout_form(
        cfg,
        IdramCheckoutInput(
            bill_no="ORD-77",
            amount=5000,
            language="hy",
            extra_fields={"order": 77, "EDP_HACK": "no"},
        ),
    )
    assert form.ok is True
    assert form.form_fields["EDP_LANGUAGE"] == "AM"
    assert form.form_fields["EDP_AMOUNT"] == "5000.00"
    assert form.form_fields["order"] == "77"
    assert "EDP_HACK" not in form.form_fields

    # Non-AMD fails closed
    bad_curr = build_idram_checkout_form(
        cfg, IdramCheckoutInput(bill_no="1", amount=100, currency="USD")
    )
    assert bad_curr.ok is False
    assert bad_curr.code == "UNSUPPORTED_CURRENCY"

    # Precheck
    precheck = verify_idram_callback(
        cfg,
        {
            "EDP_PRECHECK": "YES",
            "EDP_BILL_NO": "ORD-77",
            "EDP_REC_ACCOUNT": "100000114",
            "EDP_AMOUNT": "5000.00",
        },
    )
    assert precheck.verified is True
    assert precheck.status is PaymentTransactionStatus.PRECHECK
    assert precheck.http_reply == "OK"

    # Signed confirmation
    checksum = compute_idram_checksum(
        rec_account="100000114",
        amount="5000.00",
        secret_key="idram-secret",
        bill_no="ORD-77",
        payer_account="200000222",
        trans_id="TX-900",
        trans_date="24/12/2026",
    )
    confirmed = verify_idram_callback(
        cfg,
        {
            "EDP_BILL_NO": "ORD-77",
            "EDP_REC_ACCOUNT": "100000114",
            "EDP_PAYER_ACCOUNT": "200000222",
            "EDP_AMOUNT": "5000.00",
            "EDP_TRANS_ID": "TX-900",
            "EDP_TRANS_DATE": "24/12/2026",
            "EDP_CHECKSUM": checksum,
        },
    )
    assert confirmed.verified is True
    assert confirmed.status is PaymentTransactionStatus.COMPLETED
    assert_valid_settlement(confirmed, 5000.0, "AMD")

    # Tampered checksum rejected
    tampered = verify_idram_callback(
        cfg,
        {
            "EDP_BILL_NO": "ORD-77",
            "EDP_REC_ACCOUNT": "100000114",
            "EDP_PAYER_ACCOUNT": "200000222",
            "EDP_AMOUNT": "5000.00",
            "EDP_TRANS_ID": "TX-900",
            "EDP_TRANS_DATE": "24/12/2026",
            "EDP_CHECKSUM": "A" * 32,
        },
    )
    assert tampered.verified is False
    assert tampered.status is PaymentTransactionStatus.REJECTED

    # Browser return stays pending (never verified)
    ret = verify_idram_callback(cfg, {"EDP_BILL_NO": "ORD-77"}, context="return")
    assert ret.verified is False
    assert ret.status is PaymentTransactionStatus.PENDING


def test_telcell_checkout_and_callbacks() -> None:
    cfg = TelcellConfig(issuer="shop@oonak.ai", shop_key="telcell-secret")
    assert "telcell-secret" not in repr(cfg)

    form = build_telcell_checkout_form(
        cfg,
        TelcellCheckoutInput(
            issuer_id="ORD-88", amount=7500, description="Order #88", language="hy"
        ),
    )
    assert form.ok is True
    assert form.form_fields["action"] == "PostInvoice"
    assert form.form_fields["currency"] == AMD_SYMBOL
    assert form.form_fields["price"] == "7500"
    assert len(form.form_fields["security_code"]) == 32

    checksum = compute_telcell_callback_checksum(
        shop_key="telcell-secret",
        invoice="INV-88",
        issuer_id="ORD-88",
        payment_id="TC-555",
        currency=AMD_SYMBOL,
        sum_amount="7500",
        time_str="2026-12-24 12:00:00",
        status="PAID",
    )
    paid = verify_telcell_callback(
        cfg,
        {
            "invoice": "INV-88",
            "issuer_id": "ORD-88",
            "payment_id": "TC-555",
            "buyer": "099111222",
            "currency": AMD_SYMBOL,
            "sum": "7500",
            "time": "2026-12-24 12:00:00",
            "status": "PAID",
            "checksum": checksum,
        },
    )
    assert paid.verified is True
    assert paid.status is PaymentTransactionStatus.COMPLETED
    assert_valid_settlement(paid, 7500.0, "AMD")

    # Tampered checksum rejected
    bad = verify_telcell_callback(
        cfg,
        {"invoice": "INV-88", "issuer_id": "ORD-88", "status": "PAID", "checksum": "0" * 32},
    )
    assert bad.verified is False
    assert bad.status is PaymentTransactionStatus.REJECTED


def test_fastshift_sync_and_order_number_mismatch() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers.get("Authorization") == "Bearer fs-secret-token"
        if request.url.path.endswith("/vpos/order/register"):
            return httpx.Response(
                200,
                json={
                    "status": "OK",
                    "data": {
                        "redirect_url": "https://fastshift.am/pay/abc",
                        "order": {"order_number": "uuid-order-1"},
                    },
                },
            )
        if request.url.path.endswith("/status/uuid-order-1"):
            return httpx.Response(
                200,
                json={
                    "status": "OK",
                    "data": {
                        "order": {
                            "order_number": "uuid-order-1",
                            "status": "completed",
                            "amount": 4000,
                            "currency": "AMD",
                            "id": "FS-TX-1",
                        }
                    },
                },
            )
        return httpx.Response(
            200,
            json={
                "status": "OK",
                "data": {
                    "order": {
                        "order_number": "DIFFERENT-UUID",
                        "status": "completed",
                        "amount": 4000,
                    }
                },
            },
        )

    cfg = FastshiftConfig(bearer_token="fs-secret-token")
    assert "fs-secret-token" not in repr(cfg)

    with FastshiftClient(
        cfg, http_client=httpx.Client(transport=httpx.MockTransport(handler))
    ) as client:
        reg = client.register_order(
            FastshiftRegisterOrderInput(
                amount=4000,
                callback_url="https://shop.am/fs/return",
                order_number="uuid-order-1",
            )
        )
        assert reg.ok is True
        assert reg.redirect_url == "https://fastshift.am/pay/abc"

        status = client.verify_callback({"order_number": "uuid-order-1"})
        assert status.verified is True
        assert status.status is PaymentTransactionStatus.COMPLETED
        assert_valid_settlement(status, 4000.0, "AMD")

        mismatch = client.get_order_status("uuid-order-2")
        assert mismatch.verified is False
        assert mismatch.status is PaymentTransactionStatus.REJECTED


@pytest.mark.asyncio
async def test_fastshift_async() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/vpos/order/register"):
            return httpx.Response(
                200,
                json={"status": "OK", "data": {"redirect_url": "https://fastshift.am/pay/async"}},
            )
        return httpx.Response(
            200,
            json={
                "status": "OK",
                "data": {"order": {"order_number": "uuid-async", "status": "paid", "amount": 1200}},
            },
        )

    async with AsyncFastshiftClient(
        FastshiftConfig(bearer_token="fs-async-tok"),
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    ) as client:
        reg = await client.register_order(
            FastshiftRegisterOrderInput(
                amount=1200, callback_url="https://shop.am/cb", order_number="uuid-async"
            )
        )
        assert reg.ok is True
        res = await client.verify_callback({"order_number": "uuid-async"})
        assert res.verified is True
        assert_valid_settlement(res, 1200.0, "AMD")

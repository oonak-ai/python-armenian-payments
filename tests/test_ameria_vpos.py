"""Tests for Ameriabank vPOS 3.1 (sync & async)."""

from __future__ import annotations

import json

import httpx
import pytest

from oonak_armenian_payments import (
    AmeriaInitPaymentInput,
    AmeriaVposClient,
    AmeriaVposConfig,
    AsyncAmeriaVposClient,
    GatewayConfigurationError,
    PaymentTransactionStatus,
    assert_valid_settlement,
    build_ameria_opaque,
    verify_ameria_opaque,
)


def _ameria_handler(secret: str) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        body = json.loads(request.content.decode("utf-8"))
        if path.endswith("/InitPayment"):
            return httpx.Response(
                200,
                json={"ResponseCode": 1, "PaymentID": "PAY-AMERIA-001", "ResponseMessage": "OK"},
            )
        if path.endswith("/GetPaymentDetails"):
            pid = body["PaymentID"]
            opaque = (
                "42:2842001:tampered00000000"
                if pid == "PAY-TAMPERED"
                else build_ameria_opaque(42, 2842001, secret)
            )
            return httpx.Response(
                200,
                json={
                    "ResponseCode": "00",
                    "OrderStatus": 2,
                    "PaymentState": "payment_deposited",
                    "OrderID": 2842001,
                    "Amount": 15000,
                    "ApprovedAmount": 15000,
                    "Currency": "051",
                    "CardNumber": "411111******1111",
                    "ApprovalCode": "APP001",
                    "rrn": "RRN001",
                    "Opaque": opaque,
                },
            )
        if (
            path.endswith("/ConfirmPayment")
            or path.endswith("/CancelPayment")
            or path.endswith("/RefundPayment")
        ):
            return httpx.Response(200, json={"ResponseCode": "00", "ResponseMessage": "Success"})
        return httpx.Response(404)

    return httpx.MockTransport(handler)


def test_ameria_sync_full_lifecycle_and_opaque_tamper() -> None:
    cfg = AmeriaVposConfig(
        client_id="client-uuid",
        username="merchant_user",
        password="ameria-password-secret",
        test_order_id_offset=2800000,
    )
    assert "ameria-password-secret" not in repr(cfg)

    with AmeriaVposClient(
        cfg, http_client=httpx.Client(transport=_ameria_handler(cfg.password))
    ) as client:
        init = client.init_payment(
            AmeriaInitPaymentInput(
                order_id=42,
                amount=15000,
                currency="AMD",
                return_url="https://shop.am/return",
                language="hy",
            )
        )
        assert init.ok is True
        assert "Payments/Pay?id=PAY-AMERIA-001&lang=am" in init.redirect_url
        assert verify_ameria_opaque(init.opaque, cfg.password) is True
        assert verify_ameria_opaque(init.opaque, "") is False

        status = client.verify_callback({"paymentID": "PAY-AMERIA-001", "orderID": "2842001"})
        assert status.verified is True
        assert status.status is PaymentTransactionStatus.COMPLETED
        assert_valid_settlement(status, 15000, "AMD")

        tampered = client.verify_callback({"paymentID": "PAY-TAMPERED"})
        assert tampered.verified is False
        assert tampered.status is PaymentTransactionStatus.REJECTED

        assert client.confirm_payment("PAY-AMERIA-001", 15000).verified is True
        assert client.cancel_payment("PAY-AMERIA-001").verified is True
        assert client.refund_payment("PAY-AMERIA-001", 5000).verified is True

    with pytest.raises(GatewayConfigurationError):
        AmeriaVposClient(
            AmeriaVposConfig(
                client_id="c",
                username="u",
                password="p",
                base_url="http://servicestest.ameriabank.am/VPOS",
            )
        )


@pytest.mark.asyncio
async def test_ameria_async_lifecycle() -> None:
    cfg = AmeriaVposConfig(client_id="cid", username="u", password="p-secret")
    async with AsyncAmeriaVposClient(
        cfg, http_client=httpx.AsyncClient(transport=_ameria_handler(cfg.password))
    ) as client:
        init = await client.init_payment(
            AmeriaInitPaymentInput(
                order_id=42,
                amount=15000,
                currency="AMD",
                return_url="https://shop.am/return",
            )
        )
        assert init.ok is True
        res = await client.verify_callback({"paymentID": "PAY-AMERIA-001"})
        assert res.verified is True
        assert res.status is PaymentTransactionStatus.COMPLETED

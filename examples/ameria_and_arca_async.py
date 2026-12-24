"""Async Ameriabank vPOS 3.1 + ArCa / BPC IPay (AraratBank) multi-currency example.

Runs completely offline using httpx.MockTransport.
"""

from __future__ import annotations

import asyncio
import json
from urllib.parse import parse_qsl

import httpx

from oonak_armenian_payments import (
    AmeriaInitPaymentInput,
    AmeriaVposConfig,
    ArcaIpayConfig,
    ArcaRegisterOrderInput,
    ArcaTerminalCredentials,
    AsyncAmeriaVposClient,
    AsyncArcaIpayClient,
    PaymentTransactionStatus,
    assert_valid_settlement,
)


async def run_ameria_demo() -> None:
    saved_opaque: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        path = request.url.path

        if path.endswith("/InitPayment"):
            saved_opaque["value"] = body["Opaque"]
            return httpx.Response(
                200,
                json={"PaymentID": "AMERIA-PID-9001", "ResponseCode": 1, "ResponseMessage": "OK"},
            )
        if path.endswith("/GetPaymentDetails"):
            return httpx.Response(
                200,
                json={
                    "ResponseCode": "00",
                    "PaymentState": "payment_approved",
                    "OrderStatus": 1,  # pre-authorized
                    "Amount": 25000,
                    "Currency": "051",
                    "OrderID": 2800042,
                    "Opaque": saved_opaque["value"],
                    "CardNumber": "411111**1111",
                    "rrn": "123456789012",
                },
            )
        if path.endswith("/ConfirmPayment"):
            return httpx.Response(200, json={"ResponseCode": "00", "ResponseMessage": "OK"})
        if path.endswith("/RefundPayment"):
            return httpx.Response(200, json={"ResponseCode": "00", "ResponseMessage": "OK"})
        return httpx.Response(404)

    cfg = AmeriaVposConfig(
        environment="test",
        client_id="ameria-client-id",
        username="ameria-user",
        password="ameria-password",
        test_order_id_offset=2800000,
    )

    async with (
        httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client,
        AsyncAmeriaVposClient(cfg, http_client=http_client) as ameria,
    ):
        init = await ameria.init_payment(
            AmeriaInitPaymentInput(
                order_id=42,
                amount=25000,
                currency="AMD",
                return_url="https://shop.am/payments/ameria/return",
                language="hy",
            )
        )
        assert init.ok and init.payment_id == "AMERIA-PID-9001"
        print("Ameria redirect URL:", init.redirect_url)

        status = await ameria.verify_callback({"paymentID": init.payment_id, "orderID": "2800042"})
        assert_valid_settlement(status, expected_amount=25000, expected_currency="AMD")
        assert status.status is PaymentTransactionStatus.AUTHORIZED
        print("Ameria verified pre-auth:", status.status.value, "card=", status.card_masked)

        confirmed = await ameria.confirm_payment(status.payment_id, 25000, currency="AMD")
        assert confirmed.verified and confirmed.status is PaymentTransactionStatus.COMPLETED

        refunded = await ameria.refund_payment(status.payment_id, 5000, currency="AMD")
        assert refunded.verified and refunded.status is PaymentTransactionStatus.REFUNDED
        print("Ameria capture + partial refund OK")


async def run_arca_multicurrency_demo() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        form = dict(parse_qsl(request.content.decode("utf-8")))
        path = request.url.path

        if path.endswith("/register.do"):
            # Verify the USD terminal credentials were automatically selected
            assert form["userName"] == "ararat_usd_user"
            assert form["currency"] == "840"
            assert form["amount"] == "4999"  # $49.99 in minor units
            return httpx.Response(
                200,
                json={
                    "orderId": "ARCA-ORDER-USD-1",
                    "formUrl": "https://ipaytest.arca.am:8445/payment/merchants/rbs/payment_en.html?mdOrder=ARCA-ORDER-USD-1",
                },
            )
        if path.endswith("/getOrderStatusExtended.do"):
            return httpx.Response(
                200,
                json={
                    "errorCode": "0",
                    "orderStatus": 2,  # deposited
                    "orderNumber": "ORD-USD-77",
                    "amount": 4999,
                    "currency": "840",
                    "authRefNum": "998877665544",
                },
            )
        return httpx.Response(404)

    cfg = ArcaIpayConfig(
        bank="araratbank",
        environment="test",
        username="ararat_amd_user",
        password="ararat_amd_password",
        currency_credentials={
            "USD": ArcaTerminalCredentials(
                username="ararat_usd_user",
                password="ararat_usd_password",
            ),
        },
        force_3ds2=True,
    )

    async with (
        httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http_client,
        AsyncArcaIpayClient(cfg, http_client=http_client) as ararat,
    ):
        checkout = await ararat.register_order(
            ArcaRegisterOrderInput(
                order_number="ORD-USD-77",
                amount=49.99,
                currency="USD",
                return_url="https://shop.am/payments/ararat/return",
                language="en",
            )
        )
        assert checkout.ok
        print("AraratBank USD redirect URL:", checkout.redirect_url)

        status = await ararat.verify_callback({"orderId": checkout.payment_id}, currency="USD")
        assert_valid_settlement(status, expected_amount=49.99, expected_currency="USD")
        assert status.status is PaymentTransactionStatus.COMPLETED
        print("AraratBank USD settlement verified:", status.amount, status.currency)


async def main() -> None:
    await run_ameria_demo()
    print("-" * 60)
    await run_arca_multicurrency_demo()


if __name__ == "__main__":
    asyncio.run(main())

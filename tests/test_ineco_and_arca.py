"""Tests for Inecobank PG v1.3 and ArCa / BPC IPay (AraratBank, Converse, AEB)."""

from __future__ import annotations

import json
from urllib.parse import parse_qs

import httpx
import pytest

from oonak_armenian_payments import (
    ArcaIpayClient,
    ArcaIpayConfig,
    ArcaRegisterOrderInput,
    ArcaTerminalCredentials,
    AsyncArcaIpayClient,
    AsyncInecoClient,
    InecoClient,
    InecoConfig,
    InecoRegisterOrderInput,
    PaymentTransactionStatus,
    assert_valid_settlement,
)


def test_ineco_sync_json_and_form_modes() -> None:
    seen: list[dict[str, object]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        ct = request.headers.get("Content-Type", "")
        raw = request.content.decode("utf-8")
        body = (
            {k: v[0] for k, v in parse_qs(raw).items()}
            if "form-urlencoded" in ct
            else json.loads(raw)
        )
        seen.append({"path": request.url.path, "ct": ct, "body": body})

        if request.url.path.endswith("/register.do") or request.url.path.endswith(
            "/registerPreAuth.do"
        ):
            return httpx.Response(
                200,
                json={
                    "errorCode": 0,
                    "orderId": "INECO-UUID-1",
                    "formUrl": "https://pg.inecoecom.am/pay/1",
                },
            )
        if request.url.path.endswith("/getOrderStatusExtended.do"):
            return httpx.Response(
                200,
                json={
                    "errorCode": "0",
                    "orderStatus": 2,
                    "orderNumber": "ORD-42",
                    "currency": "051",
                    "amount": 1500000,
                    "authRefNum": "RRN-INECO",
                    "cardAuthInfo": {"pan": "540000**0001", "approvalCode": "A123"},
                },
            )
        return httpx.Response(200, json={"errorCode": "0"})

    cfg = InecoConfig(username="ineco_u", password="ineco_secret", request_format="json")
    assert "ineco_secret" not in repr(cfg)

    with InecoClient(
        cfg, http_client=httpx.Client(transport=httpx.MockTransport(handler))
    ) as client:
        reg = client.register_order(
            InecoRegisterOrderInput(
                order_number="ORD-42",
                amount=15000,
                currency="AMD",
                return_url="https://shop.am/ineco/return",
            )
        )
        assert reg.ok is True
        assert reg.payment_id == "INECO-UUID-1"
        assert reg.trtype == "1"

        status = client.verify_callback({"orderId": "INECO-UUID-1"})
        assert status.verified is True
        assert status.status is PaymentTransactionStatus.COMPLETED
        assert_valid_settlement(status, 15000, "AMD")

        assert client.deposit("INECO-UUID-1", 15000).verified is True
        assert client.reverse("INECO-UUID-1").verified is True
        assert client.refund("INECO-UUID-1", 5000).verified is True

    form_cfg = InecoConfig(
        username="ineco_u",
        password="ineco_secret",
        transaction_mode="preauth",
        request_format="form",
    )
    with InecoClient(
        form_cfg, http_client=httpx.Client(transport=httpx.MockTransport(handler))
    ) as form_client:
        reg2 = form_client.register_order(
            InecoRegisterOrderInput(
                order_number="ORD-43",
                amount=2000,
                currency="AMD",
                return_url="https://shop.am/ineco/return",
            )
        )
        assert reg2.ok is True
        assert reg2.trtype == "0"
    assert str(seen[-1]["path"]).endswith("/registerPreAuth.do")
    assert "form-urlencoded" in str(seen[-1]["ct"])


@pytest.mark.asyncio
async def test_ineco_async_register_and_status() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/register.do"):
            return httpx.Response(
                200,
                json={
                    "errorCode": 0,
                    "orderId": "INECO-A1",
                    "formUrl": "https://pg.inecoecom.am/pay/a1",
                },
            )
        return httpx.Response(
            200,
            json={
                "errorCode": "0",
                "orderStatus": 1,
                "orderNumber": "ORD-A1",
                "currency": "840",
                "amount": 2500,
            },
        )

    async with AsyncInecoClient(
        InecoConfig(username="u", password="p"),
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    ) as client:
        reg = await client.register_order(
            InecoRegisterOrderInput(
                order_number="ORD-A1", amount=25, currency="USD", return_url="https://a.am"
            )
        )
        assert reg.ok is True
        status = await client.get_order_status(order_id="INECO-A1")
        assert status.status is PaymentTransactionStatus.AUTHORIZED
        assert_valid_settlement(status, 25.0, "USD")


def test_arca_ipay_multi_currency_and_force_3ds2() -> None:
    captured_params: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        parsed = {k: v[0] for k, v in parse_qs(request.content.decode("utf-8")).items()}
        captured_params.append(parsed)
        if request.url.path.endswith("/register.do"):
            return httpx.Response(
                200,
                json={
                    "errorCode": 0,
                    "orderId": "ARCA-ORDER-1",
                    "formUrl": "https://ipay.arca.am/pay/1",
                },
            )
        if request.url.path.endswith("/getOrderStatusExtended.do"):
            return httpx.Response(
                200,
                json={
                    "errorCode": "0",
                    "orderStatus": 2,
                    "orderNumber": "ARB-100",
                    "currency": "840",
                    "paymentAmountInfo": {"depositedAmount": 9950},
                },
            )
        return httpx.Response(200, json={"errorCode": "0"})

    cfg = ArcaIpayConfig(
        bank="araratbank",
        username="amd_user",
        password="amd_password",
        currency_credentials={
            "USD": ArcaTerminalCredentials(username="usd_user", password="usd_password")
        },
        force_3ds2=True,
    )
    assert "amd_password" not in repr(cfg)

    with ArcaIpayClient(
        cfg, http_client=httpx.Client(transport=httpx.MockTransport(handler))
    ) as client:
        reg = client.register_order(
            ArcaRegisterOrderInput(
                order_number="ARB-100",
                amount=99.50,
                currency="USD",
                return_url="https://shop.am/ararat/return",
            )
        )
        assert reg.ok is True
        assert captured_params[0]["userName"] == "usd_user"
        assert captured_params[0]["currency"] == "840"
        assert captured_params[0]["amount"] == "9950"
        assert json.loads(captured_params[0]["jsonParams"]) == {"FORCE_3DS2": "true"}

        status = client.verify_callback({"orderId": "ARCA-ORDER-1"}, currency="USD")
        assert status.verified is True
        assert status.status is PaymentTransactionStatus.COMPLETED
        assert_valid_settlement(status, 99.50, "USD")

        assert client.deposit("ARCA-ORDER-1", 99.50, currency="USD").verified is True
        assert client.refund("ARCA-ORDER-1", 10.0, currency="USD").verified is True


@pytest.mark.asyncio
async def test_arca_async_conversebank() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"errorCode": 0, "orderId": "CB-1", "formUrl": "https://ipay.arca.am/pay/cb1"},
        )

    async with AsyncArcaIpayClient(
        ArcaIpayConfig(bank="conversebank", username="cb_u", password="cb_p"),
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    ) as client:
        reg = await client.register_order(
            ArcaRegisterOrderInput(
                order_number="CB-ORDER-1",
                amount=5000,
                currency="AMD",
                return_url="https://shop.am/converse/return",
            )
        )
        assert reg.ok is True
        assert reg.payment_id == "CB-1"


def test_non_https_redirect_url_is_rejected() -> None:
    def bad_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"errorCode": 0, "orderId": "BAD-1", "formUrl": "javascript:alert(1)"},
        )

    with InecoClient(
        InecoConfig(username="u", password="p"),
        http_client=httpx.Client(transport=httpx.MockTransport(bad_handler)),
    ) as client:
        res = client.register_order(
            InecoRegisterOrderInput(
                order_number="ORD-BAD",
                amount=1000,
                currency="AMD",
                return_url="https://shop.am/return",
            )
        )
        assert res.ok is False
        assert res.code == "INVALID_REDIRECT_URL"

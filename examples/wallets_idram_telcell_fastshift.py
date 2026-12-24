"""Armenian E-Wallets demo: Idram 2-step RESULT_URL, Telcell Wallet, and FastShift.

Runs offline using real MD5 signatures and httpx.MockTransport.
"""

from __future__ import annotations

import json

import httpx

from oonak_armenian_payments import (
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


def demo_idram() -> None:
    cfg = IdramConfig(rec_account="100000114", secret_key="idram-secret-key")
    form = build_idram_checkout_form(
        cfg,
        IdramCheckoutInput(bill_no="ORD-501", amount=5000, description="Order #501", language="hy"),
    )
    assert form.ok

    # Step 1: Idram sends EDP_PRECHECK=YES before charging the wallet
    precheck = verify_idram_callback(
        cfg,
        {
            "EDP_PRECHECK": "YES",
            "EDP_BILL_NO": "ORD-501",
            "EDP_REC_ACCOUNT": "100000114",
            "EDP_AMOUNT": "5000.00",
        },
    )
    assert precheck.verified and precheck.status is PaymentTransactionStatus.PRECHECK
    assert precheck.http_reply == "OK" and precheck.http_status == 200

    # Step 2: Idram sends the signed payment confirmation
    checksum = compute_idram_checksum(
        rec_account="100000114",
        amount="5000.00",
        secret_key=cfg.secret_key,
        bill_no="ORD-501",
        payer_account="200000999",
        trans_id="IDRAM-TX-777",
        trans_date="24/12/2026",
    )
    paid = verify_idram_callback(
        cfg,
        {
            "EDP_BILL_NO": "ORD-501",
            "EDP_REC_ACCOUNT": "100000114",
            "EDP_PAYER_ACCOUNT": "200000999",
            "EDP_AMOUNT": "5000.00",
            "EDP_TRANS_ID": "IDRAM-TX-777",
            "EDP_TRANS_DATE": "24/12/2026",
            "EDP_CHECKSUM": checksum,
        },
    )
    assert_valid_settlement(paid, expected_amount=5000, expected_currency="AMD")
    print(f"Idram OK: precheck={precheck.http_reply}, trans_id={paid.payment_id}")


def demo_telcell() -> None:
    cfg = TelcellConfig(issuer="my_shop", shop_key="telcell-shop-key", valid_days=1)
    form = build_telcell_checkout_form(
        cfg,
        TelcellCheckoutInput(issuer_id="ORD-601", amount=7500, description="Order #601"),
    )
    assert form.ok

    cb_payload = {
        "invoice": "TC-INV-99",
        "issuer_id": "ORD-601",
        "payment_id": "TC-PAY-88",
        "currency": "֏",
        "sum": "7500",
        "time": "2026-12-24 21:00:00",
        "status": "PAID",
    }
    cb_payload["checksum"] = compute_telcell_callback_checksum(
        shop_key=cfg.shop_key,
        invoice=cb_payload["invoice"],
        issuer_id=cb_payload["issuer_id"],
        payment_id=cb_payload["payment_id"],
        currency=cb_payload["currency"],
        sum_amount=cb_payload["sum"],
        time_str=cb_payload["time"],
        status=cb_payload["status"],
    )
    paid = verify_telcell_callback(cfg, cb_payload)
    assert_valid_settlement(paid, expected_amount=7500, expected_currency="AMD")
    print(f"Telcell OK: payment_id={paid.payment_id}, amount={paid.amount} {paid.currency}")


def demo_fastshift() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/vpos/order/register"):
            body = json.loads(request.content.decode("utf-8"))
            order_num = body["order_number"]
            return httpx.Response(
                200,
                json={
                    "status": "OK",
                    "data": {
                        "redirect_url": f"https://test-merchants.fastshift.am/pay/{order_num}",
                        "order": {"order_number": order_num},
                    },
                },
            )
        if "/vpos/order/status/" in request.url.path:
            order_num = request.url.path.rsplit("/", 1)[-1]
            return httpx.Response(
                200,
                json={
                    "status": "OK",
                    "data": {
                        "order": {
                            "id": "FS-TX-301",
                            "order_number": order_num,
                            "status": "completed",
                            "amount": 9000,
                            "currency": "AMD",
                        }
                    },
                },
            )
        return httpx.Response(404)

    with (
        httpx.Client(transport=httpx.MockTransport(handler)) as http_client,
        FastshiftClient(
            FastshiftConfig(bearer_token="fastshift-demo-token", environment="test"),
            http_client=http_client,
        ) as fastshift,
    ):
        checkout = fastshift.register_order(
            FastshiftRegisterOrderInput(
                amount=9000,
                callback_url="https://shop.am/payments/fastshift/return",
                description="Order #701",
            )
        )
        assert checkout.ok
        status = fastshift.verify_callback({"order_number": checkout.gateway_order_id})
        assert_valid_settlement(status, expected_amount=9000, expected_currency="AMD")
        print(f"FastShift OK: order_number={status.gateway_order_id}, tx={status.payment_id}")


def main() -> None:
    demo_idram()
    demo_telcell()
    demo_fastshift()


if __name__ == "__main__":
    main()

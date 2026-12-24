"""FastAPI multi-gateway checkout & webhook router pattern.

Demonstrates:
- Rendering a safe, HTML-escaped auto-submit form for Form POST gateways (ACBA, Idram, Telcell)
- Fail-closed settlement verification (`assert_valid_settlement`)
- Safe structured logging (`redact_payload`)

When FastAPI is installed, run with:
    uvicorn examples.fastapi_checkout_and_webhooks:create_app --factory --reload

When executed directly (`python examples/fastapi_checkout_and_webhooks.py`), runs an
offline self-test of the form renderer and Idram/ACBA callback handlers.
"""

from __future__ import annotations

import html
import os
from typing import Any

from oonak_armenian_payments import (
    AcbaWay4CheckoutInput,
    AcbaWay4Config,
    FormPostCheckoutResult,
    IdramConfig,
    PaymentTransactionStatus,
    SettlementVerificationError,
    assert_valid_settlement,
    build_acba_checkout_form,
    compute_idram_checksum,
    redact_payload,
    verify_acba_callback,
    verify_idram_callback,
)


def render_auto_submit_form_html(checkout: FormPostCheckoutResult) -> str:
    """Render an escaped HTML page that immediately POSTs signed fields to the bank."""
    if not checkout.ok:
        raise ValueError(checkout.message or "Checkout form build failed.")

    inputs = "\n".join(
        f'    <input type="hidden" name="{html.escape(k, quote=True)}" '
        f'value="{html.escape(str(v), quote=True)}" />'
        for k, v in checkout.form_fields.items()
    )
    action = html.escape(checkout.form_action, quote=True)
    return (
        "<!doctype html>\n"
        '<html lang="en"><body>\n'
        f'  <form id="pay" method="POST" action="{action}">\n'
        f"{inputs}\n"
        '    <noscript><button type="submit">Continue to payment</button></noscript>\n'
        "  </form>\n"
        '  <script>document.getElementById("pay").submit();</script>\n'
        "</body></html>\n"
    )


def create_app() -> Any:
    """Create a FastAPI app with ACBA WAY4 checkout + Idram RESULT_URL webhook endpoints."""
    from fastapi import FastAPI, HTTPException, Request
    from fastapi.responses import HTMLResponse, PlainTextResponse

    acba_cfg = AcbaWay4Config(
        environment="test",
        merchant_id=os.environ.get("ACBA_MERCHANT_ID", ""),
        terminal_id=os.environ.get("ACBA_TERMINAL_ID", ""),
        secret_key=os.environ.get("ACBA_SECRET_KEY", ""),
        mac_algorithm="sha256",
        merchant_name="Oonak Shop",
        merchant_url="https://shop.am",
    )
    idram_cfg = IdramConfig(
        rec_account=os.environ.get("IDRAM_REC_ACCOUNT", ""),
        secret_key=os.environ.get("IDRAM_SECRET_KEY", ""),
    )

    # Replace with your database lookup in production
    orders: dict[str, tuple[float, str]] = {"42": (15000.0, "AMD")}
    app = FastAPI(title="Armenian Payments Demo")

    @app.get("/checkout/acba/{order_id}", response_class=HTMLResponse)
    async def start_acba_checkout(order_id: int):
        expected = orders.get(str(order_id))
        if expected is None:
            raise HTTPException(status_code=404, detail="Order not found")
        amount, currency = expected
        form = build_acba_checkout_form(
            acba_cfg,
            AcbaWay4CheckoutInput(
                order_id=order_id,
                amount=amount,
                currency=currency,
                description=f"Order #{order_id}",
                return_url="https://shop.am/webhooks/acba",
                language="hy",
            ),
        )
        return HTMLResponse(render_auto_submit_form_html(form))

    @app.post("/webhooks/acba", response_class=PlainTextResponse)
    async def acba_webhook(request: Request):
        payload = dict(await request.form())
        status = verify_acba_callback(acba_cfg, payload)
        order_key = status.gateway_order_id.lstrip("0") or "0"
        expected = orders.get(order_key)
        if expected is None:
            return PlainTextResponse("ORDER_NOT_FOUND", status_code=404)
        try:
            assert_valid_settlement(
                status,
                expected_amount=expected[0],
                expected_currency=expected[1],
            )
        except SettlementVerificationError:
            _ = redact_payload(payload)  # safe to send to your structured logger
            return PlainTextResponse("INVALID", status_code=400)
        return PlainTextResponse(status.http_reply, status_code=status.http_status)

    @app.post("/webhooks/idram", response_class=PlainTextResponse)
    async def idram_webhook(request: Request):
        payload = dict(await request.form())
        status = verify_idram_callback(idram_cfg, payload)
        expected = orders.get(status.gateway_order_id)
        if expected is None or not status.verified:
            return PlainTextResponse("ERROR", status_code=400)

        if status.status is PaymentTransactionStatus.PRECHECK:
            if status.amount is None or abs(status.amount - expected[0]) > 0.01:
                return PlainTextResponse("AMOUNT_MISMATCH", status_code=400)
            return PlainTextResponse(status.http_reply, status_code=status.http_status)

        try:
            assert_valid_settlement(
                status,
                expected_amount=expected[0],
                expected_currency=expected[1],
            )
        except SettlementVerificationError:
            return PlainTextResponse("ERROR", status_code=400)
        return PlainTextResponse(status.http_reply, status_code=status.http_status)

    return app


def _offline_self_test() -> None:
    acba_cfg = AcbaWay4Config(
        environment="test",
        merchant_id="340000336",
        terminal_id="34540336",
        secret_key="00112233445566778899AABBCCDDEEFF",
        mac_algorithm="sha256",
        merchant_name="Oonak Shop",
        merchant_url="https://shop.am",
    )
    form = build_acba_checkout_form(
        acba_cfg,
        AcbaWay4CheckoutInput(
            order_id=42,
            amount=15000,
            currency="AMD",
            description="Order #42",
            return_url="https://shop.am/webhooks/acba",
        ),
    )
    page = render_auto_submit_form_html(form)
    assert 'name="P_SIGN"' in page
    assert 'action="https://mpi-test.acba.am:8443/cgi-bin/cgi_link"' in page

    idram_cfg = IdramConfig(rec_account="100000114", secret_key="secret")
    checksum = compute_idram_checksum(
        rec_account="100000114",
        amount="15000.00",
        secret_key="secret",
        bill_no="42",
        payer_account="200000999",
        trans_id="TX-42",
        trans_date="24/12/2026",
    )
    idram_payload = {
        "EDP_BILL_NO": "42",
        "EDP_REC_ACCOUNT": "100000114",
        "EDP_PAYER_ACCOUNT": "200000999",
        "EDP_AMOUNT": "15000.00",
        "EDP_TRANS_ID": "TX-42",
        "EDP_TRANS_DATE": "24/12/2026",
        "EDP_CHECKSUM": checksum,
    }
    res = verify_idram_callback(idram_cfg, idram_payload)
    assert_valid_settlement(res, expected_amount=15000, expected_currency="AMD")
    safe = redact_payload(idram_payload)
    assert safe["EDP_CHECKSUM"] == "[REDACTED]"
    print(
        "FastAPI helpers self-test OK: form HTML length =",
        len(page),
        "| redacted checksum =",
        safe["EDP_CHECKSUM"],
    )


if __name__ == "__main__":
    _offline_self_test()

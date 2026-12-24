"""ACBA Bank WAY4 CGI 3.5.3 full lifecycle: Pre-Auth -> Callback -> Capture -> Refund.

Runs offline using real HMAC-SHA256 P_SIGN signatures and httpx.MockTransport.
"""

from __future__ import annotations

from urllib.parse import parse_qsl, urlencode

import httpx

from oonak_armenian_payments import (
    AcbaWay4CheckoutInput,
    AcbaWay4Client,
    AcbaWay4Config,
    PaymentTransactionStatus,
    assert_valid_settlement,
    redact_payload,
)
from oonak_armenian_payments.acba_way4 import (
    RESPONSE_FIELDS,
    TRTYPE_COMPLETION,
    TRTYPE_PREAUTH,
    TRTYPE_REVERSAL,
    sign_fields,
    utc_timestamp,
)


def _sign_way4_response(
    config: AcbaWay4Config,
    *,
    trtype: str,
    order: str,
    amount: str,
    currency: str,
    rrn: str,
    int_ref: str,
    nonce: str,
) -> dict[str, str]:
    fields: dict[str, str] = {
        "TERMINAL": config.terminal_id,
        "TRTYPE": trtype,
        "ORDER": order,
        "AMOUNT": amount,
        "CURRENCY": currency,
        "ACTION": "0",
        "RC": "00",
        "APPROVAL": "A12345",
        "RRN": rrn,
        "INT_REF": int_ref,
        "TIMESTAMP": utc_timestamp(),
        "NONCE": nonce,
        "CARD": "411111******1111",
    }
    fields["P_SIGN"] = sign_fields(
        fields,
        RESPONSE_FIELDS,
        config.secret_key,
        config.mac_algorithm,
        config.secret_key_format,
    )
    return fields


def main() -> None:
    config = AcbaWay4Config(
        environment="test",
        merchant_id="340000336",
        terminal_id="34540336",
        secret_key="00112233445566778899AABBCCDDEEFF",
        mac_algorithm="sha256",
        transaction_mode="preauth",
        merchant_name="Oonak Demo Shop",
        merchant_url="https://shop.am",
    )

    def backoffice_handler(request: httpx.Request) -> httpx.Response:
        posted = dict(parse_qsl(request.content.decode("utf-8")))
        signed_reply = _sign_way4_response(
            config,
            trtype=posted["TRTYPE"],
            order=posted["ORDER"],
            amount=posted["AMOUNT"],
            currency=posted["CURRENCY"],
            rrn=posted["RRN"],
            int_ref=posted["INT_REF"],
            nonce=posted["NONCE"],
        )
        return httpx.Response(200, text=urlencode(signed_reply))

    with (
        httpx.Client(transport=httpx.MockTransport(backoffice_handler)) as http_client,
        AcbaWay4Client(config, http_client=http_client) as acba,
    ):
        # 1. Build signed Pre-Auth (TRTYPE=0) HTML form POST
        form = acba.build_checkout_form(
            AcbaWay4CheckoutInput(
                order_id=42,
                amount=15000,
                currency="AMD",
                description="Order #42 (Pre-Auth)",
                return_url="https://shop.am/payments/acba/callback",
                language="hy",
                extra={"browserLanguage": "hy-AM", "browserColorDepth": "24"},
            )
        )
        assert form.ok and form.trtype == TRTYPE_PREAUTH
        print("1. Checkout form:", form.form_action, "ORDER=", form.gateway_order_id)

        # 2. Verify signed callback from ACBA WAY4
        callback_post = _sign_way4_response(
            config,
            trtype=TRTYPE_PREAUTH,
            order=form.gateway_order_id,
            amount="15000.00",
            currency="AMD",
            rrn="635812345678",
            int_ref="ABCDEF1234567890",
            nonce=form.form_fields["NONCE"],
        )
        auth_status = acba.verify_callback(callback_post)
        assert_valid_settlement(auth_status, expected_amount=15000, expected_currency="AMD")
        assert auth_status.status is PaymentTransactionStatus.AUTHORIZED
        print("2. Callback verified (pre-auth):", redact_payload(callback_post)["P_SIGN"])

        # 3. Capture the pre-authorized hold (TRTYPE=21)
        captured = acba.capture(
            gateway_order_id=auth_status.gateway_order_id,
            amount=15000,
            currency="AMD",
            rrn=auth_status.rrn,
            int_ref=auth_status.int_ref,
        )
        assert captured.verified and captured.trtype == TRTYPE_COMPLETION
        assert captured.status is PaymentTransactionStatus.COMPLETED
        print(
            "3. Captured (TRTYPE=21):",
            captured.status.value,
            "approval=",
            captured.approval_code,
        )

        # 4. Refund / reverse (TRTYPE=24)
        refunded = acba.refund(
            gateway_order_id=auth_status.gateway_order_id,
            amount=15000,
            currency="AMD",
            rrn=auth_status.rrn,
            int_ref=auth_status.int_ref,
        )
        assert refunded.verified and refunded.trtype == TRTYPE_REVERSAL
        assert refunded.status is PaymentTransactionStatus.REFUNDED
        print("4. Refunded (TRTYPE=24):", refunded.status.value)


if __name__ == "__main__":
    main()

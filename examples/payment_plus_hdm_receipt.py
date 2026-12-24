"""End-to-end Armenian e-commerce flow: Payment verification -> HDM.TAX e-HDM receipt.

Pairs `oonak-armenian-payments` with `oonak-hdm-tax` (optional dependency):
1. Verify signed ACBA WAY4 callback.
2. Enforce fail-closed `assert_valid_settlement`.
3. Issue an Armenian SRC electronic fiscal receipt via `oonak-hdm-tax`.
"""

from __future__ import annotations

from oonak_armenian_payments import (
    AcbaWay4CheckoutInput,
    AcbaWay4Config,
    assert_valid_settlement,
    build_acba_checkout_form,
    verify_acba_callback,
)
from oonak_armenian_payments.acba_way4 import (
    RESPONSE_FIELDS,
    TRTYPE_SALE,
    sign_fields,
    utc_timestamp,
)


def main() -> None:
    try:
        from oonak_hdm_tax import (
            FakeHdmTaxClient,
            ReceiptItem,
            ReceiptRequest,
            make_unique_code,
        )
    except ImportError as exc:
        raise SystemExit(
            "Install `oonak-hdm-tax` to run this combined example: pip install oonak-hdm-tax"
        ) from exc

    order_id = 42
    total_amd = 15000.0

    # 1. Start ACBA WAY4 checkout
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
            order_id=order_id,
            amount=total_amd,
            currency="AMD",
            description=f"Order #{order_id}",
            return_url="https://shop.am/payments/acba/callback",
        ),
    )
    assert form.ok

    # 2. Verify signed ACBA callback & enforce fail-closed settlement invariants
    callback_fields: dict[str, str] = {
        "TERMINAL": acba_cfg.terminal_id,
        "TRTYPE": TRTYPE_SALE,
        "ORDER": form.gateway_order_id,
        "AMOUNT": "15000.00",
        "CURRENCY": "AMD",
        "ACTION": "0",
        "RC": "00",
        "APPROVAL": "B98765",
        "RRN": "635800000042",
        "INT_REF": "1122334455667788",
        "TIMESTAMP": utc_timestamp(),
        "NONCE": form.form_fields["NONCE"],
    }
    callback_fields["P_SIGN"] = sign_fields(
        callback_fields,
        RESPONSE_FIELDS,
        acba_cfg.secret_key,
        acba_cfg.mac_algorithm,
        acba_cfg.secret_key_format,
    )

    payment = verify_acba_callback(acba_cfg, callback_fields)
    assert_valid_settlement(payment, expected_amount=total_amd, expected_currency="AMD")
    print(f"Payment settled: ORDER={payment.gateway_order_id} RRN={payment.rrn}")

    # 3. Issue e-HDM fiscal receipt for the settled card payment
    # Replace FakeHdmTaxClient with HdmTaxClient(environment="live", tokens=...) in production
    hdm = FakeHdmTaxClient()
    receipt = hdm.print_receipt(
        ReceiptRequest(
            unique_code=make_unique_code(f"ORD{order_id}"),
            card_amount=total_amd,
            items=(
                ReceiptItem(
                    adg_code="6205",
                    good_code="SKU-42",
                    good_name="Cotton Shirt",
                    quantity=1,
                    price=total_amd,
                ),
            ),
        )
    )
    assert receipt.success
    print(
        f"Fiscal receipt printed: receipt_number={receipt.receipt_number} "
        f"fiscal_code={receipt.fiscal_code}"
    )


if __name__ == "__main__":
    main()

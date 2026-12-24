# `oonak-armenian-payments`

[![PyPI version](https://img.shields.io/pypi/v/oonak-armenian-payments.svg)](https://pypi.org/project/oonak-armenian-payments/)
[![Python versions](https://img.shields.io/pypi/pyversions/oonak-armenian-payments.svg)](https://pypi.org/project/oonak-armenian-payments/)
[![Typing: PEP 561](https://img.shields.io/badge/typing-typed-blue.svg)](https://peps.python.org/pep-0561/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](./LICENSE)
[![CI](https://github.com/oonak-ai/python-armenian-payments/actions/workflows/ci.yml/badge.svg)](https://github.com/oonak-ai/python-armenian-payments/actions/workflows/ci.yml)

Typed **synchronous and asynchronous** Python SDK for **all 9 Armenian payment gateways** — built for **FastAPI**, **Django**, **Flask**, Celery workers, and Python 3.10+ backends.

- **PyPI:** [pypi.org/project/oonak-armenian-payments](https://pypi.org/project/oonak-armenian-payments/)
- **Hub:** [oonatools.oonak.ai/tools/python-armenian-payments](https://oonatools.oonak.ai/tools/python-armenian-payments)
- **Examples:** [`examples/`](./examples/)
- **Fiscal Receipts Partner SDK:** [`oonak-hdm-tax`](https://pypi.org/project/oonak-hdm-tax/)
- **Support:** `hello@oonak.ai` · [oonatools.oonak.ai/contact](https://oonatools.oonak.ai/contact/)
- **License:** MIT (`Oonak / Future Systems LLC`)

## Table of Contents

- [Supported Gateways](#supported-gateways)
- [Installation](#installation)
- [Security Best Practices](#security-best-practices)
- [Gateway Guides](#gateway-guides)
  - [1. ACBA Bank (WAY4 CGI 3.5.3)](#1-acba-bank-way4-cgi-353)
  - [2. Ameriabank (vPOS 3.1)](#2-ameriabank-vpos-31)
  - [3. Inecobank (PG v1.3)](#3-inecobank-pg-v13)
  - [4. ArCa / BPC IPay (AraratBank, Converse Bank, ArmEconomBank)](#4-arca--bpc-ipay-araratbank-converse-bank-armeconombank)
  - [5. Idram & Rocket Line](#5-idram--rocket-line)
  - [6. Telcell Wallet](#6-telcell-wallet)
  - [7. FastShift Wallet](#7-fastshift-wallet)
- [Currency Helpers, Settlement Guard & Safe Logging](#currency-helpers-settlement-guard--safe-logging)
- [Pairing with `oonak-hdm-tax` (Payment -> Fiscal Receipt)](#pairing-with-oonak-hdm-tax-payment---fiscal-receipt)
- [Runnable Examples](#runnable-examples)
- [Development](#development)

## Supported Gateways

| Gateway | Protocol | Checkout Flow | Currencies | Pre-Auth / Capture | Reverse / Refund | Status API |
|---|---|---|---|---|---|---|
| **ACBA Bank** | WAY4 CGI 3.5.3 (`P_SIGN` HMAC + 3DS2 `M_INFO`) | Signed HTML Form POST | `AMD`, `USD`, `EUR`, `RUB` | Yes (`TRTYPE=0` / `21`) | Yes (`TRTYPE=24`) | Callback |
| **Ameriabank** | vPOS 3.1 REST + HMAC `Opaque` | Redirect URL | `AMD`, `USD`, `EUR`, `RUB` | Yes (`ConfirmPayment`) | Yes (`Cancel` / `Refund`) | `GetPaymentDetails` |
| **Inecobank** | Payment Gateway v1.3 (JSON or form) | Redirect URL | `AMD`, `USD`, `EUR`, `RUB` | Yes (`deposit`) | Yes (`reverse` / `refund`) | `getOrderStatusExtended` |
| **AraratBank** | ArCa / BPC IPay 1.55.1.0 + `FORCE_3DS2` | Redirect URL | `AMD`, `USD`, `EUR`, `RUB` | Yes (`deposit`) | Yes (`reverse` / `refund`) | `getOrderStatusExtended` |
| **Converse Bank** | ArCa / BPC IPay 1.55.1.0 + `FORCE_3DS2` | Redirect URL | `AMD`, `USD`, `EUR`, `RUB` | Yes (`deposit`) | Yes (`reverse` / `refund`) | `getOrderStatusExtended` |
| **ArmEconomBank** | ArCa / BPC IPay 1.55.1.0 + `FORCE_3DS2` | Redirect URL | `AMD`, `USD`, `EUR`, `RUB` | Yes (`deposit`) | Yes (`reverse` / `refund`) | `getOrderStatusExtended` |
| **Idram & Rocket Line** | Hosted Form + 2-step `RESULT_URL` MD5 | Signed HTML Form POST | `AMD` | — | — | 2-step callback |
| **Telcell Wallet** | WEB v1 `PostInvoice` + MD5 checksum | Signed HTML Form POST | `AMD` | — | — | Callback |
| **FastShift Wallet** | Merchant Bearer REST (UUID v4) | Redirect URL | `AMD` | — | — | `GET /vpos/order/status` |

## Installation

```bash
pip install oonak-armenian-payments
```

Requires **Python 3.10+**. Runtime dependency: `httpx`.

## Security Best Practices

1. **Always call `assert_valid_settlement(result, expected_amount=..., expected_currency=...)` before fulfilling an order.**
   It fails closed if `result.verified` is `False`, status is not `COMPLETED`/`AUTHORIZED`, amount is missing/non-positive/mismatched beyond tolerance, or currency is unknown/mismatched.
2. **Never trust unsigned browser redirect URLs alone.**
   For Ameriabank, Inecobank, ArCa IPay, and FastShift, `verify_callback()` automatically performs an authoritative server-to-server status query against the bank. For Idram, fulfill orders **only** on the signed server-to-server `RESULT_URL` POST — never on `SUCCESS_URL`.
3. **Never log raw gateway payloads.**
   Wrap request/response dicts with `redact_payload(...)` before logging — secrets (`P_SIGN`, passwords, bearer tokens, checksums, PANs) are automatically replaced with `[REDACTED]`.
4. **TLS & URL safety are enforced by default.**
   All HTTP clients use `verify=True` with redirects disabled, and gateway/redirect URLs must be valid `https://` URLs.

## Gateway Guides

### 1. ACBA Bank (WAY4 CGI 3.5.3)

Supports Sale (`TRTYPE=1`), Pre-Auth (`TRTYPE=0`), Capture (`TRTYPE=21`), Reversal/Refund (`TRTYPE=24`), EMV 3DS2 `M_INFO`, and `HMAC-SHA1`/`SHA256`/`SHA512` `P_SIGN` signatures. Both `AcbaWay4Client` (sync) and `AsyncAcbaWay4Client` (async) are provided.

```python
import os
from oonak_armenian_payments import (
    AcbaWay4CheckoutInput,
    AcbaWay4Client,
    AcbaWay4Config,
    assert_valid_settlement,
)

config = AcbaWay4Config(
    environment="test",  # switch to "live" in production
    merchant_id=os.environ["ACBA_MERCHANT_ID"],
    terminal_id=os.environ["ACBA_TERMINAL_ID"],
    secret_key=os.environ["ACBA_SECRET_KEY"],
    mac_algorithm="sha256",          # "sha1" | "sha256" | "sha512"
    transaction_mode="sale",         # or "preauth" for 2-step capture
    merchant_name="Oonak Shop",
    merchant_url="https://shop.am",
    notification_email="orders@shop.am",
)

with AcbaWay4Client(config) as acba:
    # 1. Build signed HTML form POST
    form = acba.build_checkout_form(
        AcbaWay4CheckoutInput(
            order_id=42,
            amount=15000,
            currency="AMD",
            description="Order #42",
            return_url="https://shop.am/payments/acba/callback",
            language="hy",
            extra={"browserLanguage": "hy-AM", "browserColorDepth": "24"},
        )
    )
    assert form.ok, form.message
    # Render HTML form POSTing form.form_fields to form.form_action

    # 2. On callback POST from ACBA:
    status = acba.verify_callback(request_form_data)
    assert_valid_settlement(status, expected_amount=15000, expected_currency="AMD")

    # 3. Capture a pre-auth (TRTYPE=21) or refund/reverse (TRTYPE=24):
    # captured = acba.capture(
    #     gateway_order_id=status.gateway_order_id,
    #     amount=15000, currency="AMD", rrn=status.rrn, int_ref=status.int_ref,
    # )
    # refunded = acba.refund(
    #     gateway_order_id=status.gateway_order_id,
    #     amount=15000, currency="AMD", rrn=status.rrn, int_ref=status.int_ref,
    # )
```

### 2. Ameriabank (vPOS 3.1)

Provides `AmeriaVposClient` (sync) and `AsyncAmeriaVposClient` (async) with HMAC-SHA256 `Opaque` order binding and authoritative `GetPaymentDetails` verification:

```python
import os
from oonak_armenian_payments import (
    AmeriaInitPaymentInput,
    AmeriaVposConfig,
    AsyncAmeriaVposClient,
    assert_valid_settlement,
)

config = AmeriaVposConfig(
    environment="test",
    client_id=os.environ["AMERIA_CLIENT_ID"],
    username=os.environ["AMERIA_USERNAME"],
    password=os.environ["AMERIA_PASSWORD"],
    test_order_id_offset=2800000,  # bank-assigned test range
)

async def ameria_flow(order_id: int, amount: float, callback_params: dict[str, str]):
    async with AsyncAmeriaVposClient(config) as ameria:
        # 1. Start checkout
        init = await ameria.init_payment(
            AmeriaInitPaymentInput(
                order_id=order_id,
                amount=amount,
                currency="AMD",
                return_url="https://shop.am/payments/ameria/return",
                language="hy",
            )
        )
        assert init.ok, init.message
        # Redirect customer to init.redirect_url

        # 2. On return URL, verify server-to-server via GetPaymentDetails
        status = await ameria.verify_callback(callback_params)
        assert_valid_settlement(status, expected_amount=amount, expected_currency="AMD")

        # 3. Backoffice lifecycle:
        # await ameria.confirm_payment(status.payment_id, amount)   # pre-auth capture
        # await ameria.cancel_payment(status.payment_id)            # void within 72h
        # await ameria.refund_payment(status.payment_id, amount)    # refund after settlement
```

### 3. Inecobank (PG v1.3)

Supports both JSON (default) and form-urlencoded request modes, one-phase sales, two-phase pre-auth, capture (`deposit`), `reverse`, and `refund`:

```python
from oonak_armenian_payments import (
    InecoClient,
    InecoConfig,
    InecoRegisterOrderInput,
    assert_valid_settlement,
)

with InecoClient(
    InecoConfig(
        username="merchant_api",
        password="secret",
        transaction_mode="sale",   # or "preauth"
        request_format="json",     # "json" | "form"
    )
) as ineco:
    checkout = ineco.register_order(
        InecoRegisterOrderInput(
            order_number="ORD-1001",
            amount=12000,
            currency="AMD",
            return_url="https://shop.am/payments/ineco/return",
            language="hy",
        )
    )
    # On return:
    status = ineco.verify_callback(query_params)
    assert_valid_settlement(status, expected_amount=12000, expected_currency="AMD")
```

### 4. ArCa / BPC IPay (AraratBank, Converse Bank, ArmEconomBank)

Set `bank="araratbank"`, `"conversebank"`, or `"armeconombank"`, and optionally supply separate per-currency merchant credentials via `currency_credentials`:

```python
from oonak_armenian_payments import (
    ArcaIpayClient,
    ArcaIpayConfig,
    ArcaRegisterOrderInput,
    ArcaTerminalCredentials,
    assert_valid_settlement,
)

config = ArcaIpayConfig(
    bank="araratbank",  # "araratbank" | "conversebank" | "armeconombank"
    environment="live",
    username="ararat_amd_user",
    password="ararat_amd_password",
    currency_credentials={
        "USD": ArcaTerminalCredentials(username="ararat_usd_user", password="ararat_usd_password"),
        "EUR": ArcaTerminalCredentials(username="ararat_eur_user", password="ararat_eur_password"),
    },
    force_3ds2=True,
)

with ArcaIpayClient(config) as bank:
    checkout = bank.register_order(
        ArcaRegisterOrderInput(
            order_number="ORD-2001",
            amount=25000,
            currency="AMD",
            return_url="https://shop.am/payments/ararat/return",
        )
    )
    # On return:
    status = bank.verify_callback(query_params, currency="AMD")
    assert_valid_settlement(status, expected_amount=25000, expected_currency="AMD")
```

### 5. Idram & Rocket Line

Idram posts **twice** to your `RESULT_URL`: first with `EDP_PRECHECK=YES` (verify order & amount and reply plain-text `OK`), and second with the signed `EDP_CHECKSUM` payment confirmation:

```python
from oonak_armenian_payments import (
    IdramCheckoutInput,
    IdramConfig,
    PaymentTransactionStatus,
    assert_valid_settlement,
    build_idram_checkout_form,
    verify_idram_callback,
)

idram_cfg = IdramConfig(rec_account="100000114", secret_key="idram-secret")

# 1. Build HTML POST form
form = build_idram_checkout_form(
    idram_cfg,
    IdramCheckoutInput(bill_no="ORD-42", amount=5000, description="Order #42", language="hy"),
)

# 2. Handle RESULT_URL POST (both PRECHECK and final payment confirmation)
def handle_idram_result(post_form_data: dict[str, str]):
    result = verify_idram_callback(idram_cfg, post_form_data)
    if result.status is PaymentTransactionStatus.PRECHECK and result.verified:
        # Check that order ORD-42 exists, is unpaid, and expects result.amount == 5000 AMD
        return PlainTextResponse(result.http_reply, status_code=result.http_status)  # "OK", 200

    if result.status is PaymentTransactionStatus.COMPLETED:
        assert_valid_settlement(result, expected_amount=5000, expected_currency="AMD")
        mark_order_paid(result.gateway_order_id, trans_id=result.rrn)
        return PlainTextResponse(result.http_reply, status_code=result.http_status)  # "OK", 200
```

### 6. Telcell Wallet

```python
from oonak_armenian_payments import (
    TelcellCheckoutInput,
    TelcellConfig,
    assert_valid_settlement,
    build_telcell_checkout_form,
    verify_telcell_callback,
)

telcell_cfg = TelcellConfig(issuer="shop_issuer_id", shop_key="telcell-shop-key", valid_days=1)

form = build_telcell_checkout_form(
    telcell_cfg,
    TelcellCheckoutInput(issuer_id="ORD-42", amount=7500, description="Order #42", language="hy"),
)

# On Telcell callback POST:
status = verify_telcell_callback(telcell_cfg, post_form_data)
assert_valid_settlement(status, expected_amount=7500, expected_currency="AMD")
```

### 7. FastShift Wallet

```python
from oonak_armenian_payments import (
    FastshiftClient,
    FastshiftConfig,
    FastshiftRegisterOrderInput,
    assert_valid_settlement,
)

with FastshiftClient(FastshiftConfig(bearer_token="...", environment="test")) as fastshift:
    checkout = fastshift.register_order(
        FastshiftRegisterOrderInput(
            amount=9000,
            callback_url="https://shop.am/payments/fastshift/return",
            description="Order #42",
        )
    )
    # Persist checkout.gateway_order_id (UUID v4), then redirect customer to checkout.redirect_url.
    # On callback / return:
    status = fastshift.verify_callback(query_params)
    assert_valid_settlement(status, expected_amount=9000, expected_currency="AMD")
```

## Currency Helpers, Settlement Guard & Safe Logging

```python
from oonak_armenian_payments import (
    from_minor_units,
    normalize_currency,
    redact_payload,
    to_minor_units,
    to_numeric_currency,
    verify_settlement,
)

assert normalize_currency("051") == "AMD"
assert to_numeric_currency("AMD") == "051"
assert to_minor_units(15000.50, "AMD") == 1500050
assert from_minor_units(1500050, "AMD") == 15000.5

# Safe structured logging — masks P_SIGN, passwords, tokens, checksums, and PANs
safe_log = redact_payload({"P_SIGN": "ABCDEF", "Password": "secret", "ORDER": "000042"})
# -> {"P_SIGN": "[REDACTED]", "Password": "[REDACTED]", "ORDER": "000042"}
```

## Pairing with `oonak-hdm-tax` (Payment -> Fiscal Receipt)

In Armenia, online card and wallet sales require issuing an electronic fiscal receipt (e-HDM). Both Oonak Python SDKs are designed to work together cleanly — see [`examples/payment_plus_hdm_receipt.py`](./examples/payment_plus_hdm_receipt.py) for a complete runnable flow:

1. Verify the payment callback with `oonak-armenian-payments`.
2. Enforce `assert_valid_settlement(status, expected_amount=..., expected_currency="AMD")`.
3. Issue the SRC fiscal receipt via `oonak-hdm-tax` (`card_amount=order.total_amd`).

## Runnable Examples

All examples in [`examples/`](./examples/) run offline out of the box using real signed payloads and `httpx.MockTransport` — zero credentials needed:

| Example | What it demonstrates |
|---|---|
| [`examples/acba_way4_full_lifecycle.py`](./examples/acba_way4_full_lifecycle.py) | ACBA WAY4 Sale & Pre-Auth Form POST, signed callback + `assert_valid_settlement`, Capture (`TRTYPE=21`), Refund (`TRTYPE=24`) |
| [`examples/ameria_and_arca_async.py`](./examples/ameria_and_arca_async.py) | Async Ameriabank vPOS 3.1 + ArCa / BPC IPay (`araratbank`, `conversebank`, `armeconombank`) multi-currency checkout, verification & capture/refund |
| [`examples/wallets_idram_telcell_fastshift.py`](./examples/wallets_idram_telcell_fastshift.py) | Idram 2-step `PRECHECK` + confirmation, Telcell signed callback, and FastShift UUID registration + status check |
| [`examples/fastapi_checkout_and_webhooks.py`](./examples/fastapi_checkout_and_webhooks.py) | Multi-gateway FastAPI router pattern with HTML auto-submit helper, `assert_valid_settlement`, and `redact_payload` logging |
| [`examples/payment_plus_hdm_receipt.py`](./examples/payment_plus_hdm_receipt.py) | End-to-end Armenian commerce flow pairing `oonak-armenian-payments` + `oonak-hdm-tax` |

## Development

```bash
pip install -e ".[dev]"
ruff check src tests examples
mypy src
pytest -v
```

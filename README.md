# `oonak-armenian-payments`

Typed **synchronous and asynchronous** Python SDK for **all 9 Armenian payment gateways**:

- **Bank Card Gateways:**
  - **ACBA Bank** (WAY4 CGI 3.5.3 — Sale, Pre-Auth, Capture `TRTYPE=21`, Reversal/Refund `TRTYPE=24`, EMV 3DS2 `M_INFO`, HMAC-SHA1/SHA256/SHA512 `P_SIGN`)
  - **Ameriabank** (vPOS 3.1 — `InitPayment`, `GetPaymentDetails`, `ConfirmPayment`, `CancelPayment`, `RefundPayment`, HMAC `Opaque`)
  - **Inecobank** (PG v1.3 — `register.do`, `registerPreAuth.do`, `getOrderStatusExtended.do`, `deposit.do`, `reverse.do`, `refund.do`, JSON & form modes)
  - **ArCa / BPC IPay** — **AraratBank**, **Converse Bank**, **ArmEconomBank** (multi-currency terminals, `FORCE_3DS2`, Sale, Pre-Auth, Capture, Reverse, Refund)
- **E-Wallets & BNPL:**
  - **Idram & Rocket Line** (two-step `EDP_PRECHECK=YES` + signed `EDP_CHECKSUM` confirmation)
  - **Telcell Wallet** (WEB v1 `PostInvoice` + MD5 `security_code` & callback `checksum`)
  - **FastShift Wallet** (Bearer REST `/vpos/order/register` + `/vpos/order/status/{order_number}`)
- **Security & Utilities:**
  - Fail-closed ISO 4217 currency & minor-unit helpers (`AMD`, `USD`, `EUR`, `RUB`)
  - `assert_valid_settlement` / `verify_settlement` (enforces cryptographic verification, settled state, amount tolerance, and currency match before fulfilling an order)
  - `redact_payload` for safe logging with automatic secret & card/PII redaction
  - Strict TLS verification (`verify=True`) and HTTPS-only gateway URL enforcement

Built for **FastAPI**, **Django**, **Flask**, Celery, and Python 3.10+ backends.

- PyPI: [pypi.org/project/oonak-armenian-payments](https://pypi.org/project/oonak-armenian-payments/)
- Hub: [oonatools.oonak.ai/tools/python-armenian-payments](https://oonatools.oonak.ai/tools/python-armenian-payments)
- Support: `hello@oonak.ai` · [oonatools.oonak.ai/contact](https://oonatools.oonak.ai/contact/)
- License: MIT (`Oonak / Future Systems LLC`)

## Installation

```bash
pip install oonak-armenian-payments
```

## Quick Start

### 1. ACBA Bank (WAY4 CGI 3.5.3)

```python
import os
from oonak_armenian_payments import (
    AcbaWay4CheckoutInput,
    AcbaWay4Client,
    AcbaWay4Config,
    assert_valid_settlement,
)

config = AcbaWay4Config(
    environment="test",  # or "live"
    merchant_id=os.environ["ACBA_MERCHANT_ID"],
    terminal_id=os.environ["ACBA_TERMINAL_ID"],
    secret_key=os.environ["ACBA_SECRET_KEY"],
    mac_algorithm="sha256",
    merchant_name="Oonak Shop",
    merchant_url="https://shop.am",
)

with AcbaWay4Client(config) as acba:
    form = acba.build_checkout_form(
        AcbaWay4CheckoutInput(
            order_id=42,
            amount=15000,
            currency="AMD",
            description="Order #42",
            return_url="https://shop.am/payments/acba/callback",
            language="hy",
        )
    )
    # Render HTML form POSTing form.form_fields to form.form_action

    # On callback:
    result = acba.verify_callback(request_form_data)
    assert_valid_settlement(result, expected_amount=15000, expected_currency="AMD")
```

### 2. Ameriabank (vPOS 3.1 — Async FastAPI Example)

```python
import os
from oonak_armenian_payments import (
    AmeriaInitPaymentInput,
    AmeriaVposConfig,
    AsyncAmeriaVposClient,
    assert_valid_settlement,
)

async def start_ameria_checkout(order_id: int, amount: float) -> str:
    async with AsyncAmeriaVposClient(
        AmeriaVposConfig(
            environment="test",
            client_id=os.environ["AMERIA_CLIENT_ID"],
            username=os.environ["AMERIA_USERNAME"],
            password=os.environ["AMERIA_PASSWORD"],
            test_order_id_offset=2800000,
        )
    ) as ameria:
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
        return init.redirect_url
```

### 3. Inecobank & ArCa / BPC IPay (AraratBank, Converse Bank, ArmEconomBank)

```python
from oonak_armenian_payments import (
    ArcaIpayClient,
    ArcaIpayConfig,
    ArcaRegisterOrderInput,
    InecoClient,
    InecoConfig,
    InecoRegisterOrderInput,
)

# AraratBank / Converse Bank / ArmEconomBank (set bank="araratbank" | "conversebank" | "armeconombank")
with ArcaIpayClient(
    ArcaIpayConfig(bank="araratbank", environment="live", username="...", password="...")
) as ararat:
    checkout = ararat.register_order(
        ArcaRegisterOrderInput(
            order_number="ORD-1001",
            amount=12000,
            currency="AMD",
            return_url="https://shop.am/payments/ararat/return",
        )
    )
```

### 4. Idram, Telcell Wallet & FastShift

```python
from oonak_armenian_payments import (
    IdramCheckoutInput,
    IdramConfig,
    TelcellCheckoutInput,
    TelcellConfig,
    build_idram_checkout_form,
    build_telcell_checkout_form,
    verify_idram_callback,
    verify_telcell_callback,
)

idram_cfg = IdramConfig(rec_account="100000114", secret_key="...")
idram_form = build_idram_checkout_form(idram_cfg, IdramCheckoutInput(bill_no="42", amount=5000))
# On RESULT_URL POST:
idram_status = verify_idram_callback(idram_cfg, post_data)
# Return plain-text idram_status.http_reply ("OK") with HTTP idram_status.http_status
```

## Development

```bash
pip install -e ".[dev]"
ruff check src tests
mypy src
pytest -v
```

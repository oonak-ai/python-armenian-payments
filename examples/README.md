# `oonak-armenian-payments` Examples

Every example runs cleanly offline using real cryptographic signatures and `httpx.MockTransport` — no bank credentials required.

## Run Locally

```bash
pip install oonak-armenian-payments

python examples/acba_way4_full_lifecycle.py
python examples/ameria_and_arca_async.py
python examples/wallets_idram_telcell_fastshift.py
python examples/fastapi_checkout_and_webhooks.py
```

For the combined payment + e-HDM fiscal receipt example, also install `oonak-hdm-tax`:

```bash
pip install oonak-hdm-tax
python examples/payment_plus_hdm_receipt.py
```

## Included Examples

1. **[`acba_way4_full_lifecycle.py`](./acba_way4_full_lifecycle.py)** — ACBA Bank WAY4 CGI 3.5.3 Pre-Auth checkout (`TRTYPE=0`), signed callback verification, `assert_valid_settlement`, Capture (`TRTYPE=21`), and Refund (`TRTYPE=24`).
2. **[`ameria_and_arca_async.py`](./ameria_and_arca_async.py)** — Async Ameriabank vPOS 3.1 (`InitPayment`, `verify_callback`, `confirm_payment`, `refund_payment`) and multi-currency ArCa / BPC IPay (`araratbank`, `conversebank`, `armeconombank`).
3. **[`wallets_idram_telcell_fastshift.py`](./wallets_idram_telcell_fastshift.py)** — Complete Idram 2-step `EDP_PRECHECK` + signed confirmation, Telcell `PostInvoice` + callback verification, and FastShift Bearer REST checkout + status lookup.
4. **[`fastapi_checkout_and_webhooks.py`](./fastapi_checkout_and_webhooks.py)** — FastAPI multi-gateway checkout & webhook router pattern with HTML auto-submit form rendering, `assert_valid_settlement`, and `redact_payload` logging.
5. **[`payment_plus_hdm_receipt.py`](./payment_plus_hdm_receipt.py)** — End-to-end Armenian e-commerce flow combining `oonak-armenian-payments` with `oonak-hdm-tax`.

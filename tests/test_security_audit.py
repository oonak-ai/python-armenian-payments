"""Adversarial security and regression tests for oonak-armenian-payments."""

from __future__ import annotations

from urllib.parse import parse_qsl, urlencode

import httpx
import pytest

from oonak_armenian_payments import (
    AcbaWay4CheckoutInput,
    AcbaWay4Client,
    AcbaWay4Config,
    AmeriaInitPaymentInput,
    AmeriaVposClient,
    AmeriaVposConfig,
    ArcaIpayClient,
    ArcaIpayConfig,
    ArcaRegisterOrderInput,
    FastshiftClient,
    FastshiftConfig,
    FastshiftRegisterOrderInput,
    GatewayConfigurationError,
    InecoClient,
    InecoConfig,
    InecoRegisterOrderInput,
    PaymentStatusResult,
    PaymentTransactionStatus,
    build_ameria_opaque,
    compute_idram_checksum,
    compute_telcell_callback_checksum,
    compute_telcell_request_code,
    parse_arca_order_status,
    parse_ineco_order_status,
    redact_string,
    verify_acba_callback,
    verify_ameria_opaque,
    verify_idram_checksum,
    verify_settlement,
    verify_telcell_callback_checksum,
)
from oonak_armenian_payments._http import is_safe_https_redirect_url, normalize_https_base_url
from oonak_armenian_payments.acba_way4 import (
    RESPONSE_FIELDS,
    normalize_algorithm,
    resolve_key_bytes,
    sign_fields,
    utc_timestamp,
)


def _acba_cfg() -> AcbaWay4Config:
    return AcbaWay4Config(
        environment="test",
        merchant_id="340000336",
        terminal_id="34540336",
        secret_key="00112233445566778899AABBCCDDEEFF",
        mac_algorithm="sha256",
        merchant_name="Oonak",
        merchant_url="https://shop.am",
    )


def test_acba_backoffice_fails_closed_when_nonce_missing() -> None:
    cfg = _acba_cfg()

    def handler(request: httpx.Request) -> httpx.Response:
        posted = dict(parse_qsl(request.content.decode("utf-8")))
        reply = {
            "TERMINAL": cfg.terminal_id,
            "TRTYPE": posted["TRTYPE"],
            "ORDER": posted["ORDER"],
            "AMOUNT": posted["AMOUNT"],
            "CURRENCY": posted["CURRENCY"],
            "ACTION": "0",
            "RC": "00",
            "APPROVAL": "A1",
            "RRN": posted["RRN"],
            "INT_REF": posted["INT_REF"],
            "TIMESTAMP": utc_timestamp(),
            "NONCE": "",  # missing NONCE must fail closed
        }
        reply["P_SIGN"] = sign_fields(reply, RESPONSE_FIELDS, cfg.secret_key, cfg.mac_algorithm)
        return httpx.Response(200, text=urlencode(reply))

    with (
        httpx.Client(transport=httpx.MockTransport(handler)) as http,
        AcbaWay4Client(cfg, http_client=http) as acba,
    ):
        res = acba.capture(
            gateway_order_id="000042",
            amount=1000,
            currency="AMD",
            rrn="123456789012",
            int_ref="ABCDEF123456",
        )
        assert res.verified is False
        assert res.status is PaymentTransactionStatus.REJECTED


@pytest.mark.parametrize("bad_trtype", ["", "99"])
def test_acba_callback_fails_closed_on_unknown_or_missing_trtype(bad_trtype: str) -> None:
    cfg = _acba_cfg()
    payload = {
        "TERMINAL": cfg.terminal_id,
        "TRTYPE": bad_trtype,
        "ORDER": "000042",
        "AMOUNT": "1000.00",
        "CURRENCY": "AMD",
        "ACTION": "0",
        "RC": "00",
        "APPROVAL": "A123",
        "RRN": "123456789012",
        "INT_REF": "ABCDEF",
        "TIMESTAMP": utc_timestamp(),
        "NONCE": "AABBCCDDEEFF0011",
    }
    payload["P_SIGN"] = sign_fields(payload, RESPONSE_FIELDS, cfg.secret_key, cfg.mac_algorithm)
    res = verify_acba_callback(cfg, payload)
    assert res.verified is False
    assert res.status is PaymentTransactionStatus.REJECTED


def test_acba_checkout_rejects_oversized_amount_and_bad_order_id_or_terminal() -> None:
    cfg = _acba_cfg()
    with AcbaWay4Client(cfg) as acba:
        huge = acba.build_checkout_form(
            AcbaWay4CheckoutInput(
                order_id=42,
                amount=1234567890.50,  # 13 chars -> must NOT silently truncate
                currency="AMD",
                return_url="https://shop.am/cb",
            )
        )
        assert huge.ok is False and huge.code == "INVALID_AMOUNT"

        for bad_oid in ("ORD-ABC", "", True):
            res = acba.build_checkout_form(
                AcbaWay4CheckoutInput(
                    order_id=bad_oid,  # type: ignore[arg-type]
                    amount=1000,
                    currency="AMD",
                    return_url="https://shop.am/cb",
                )
            )
            assert res.ok is False and res.code == "INVALID_ORDER_ID"

    bad_cfg = AcbaWay4Config(
        merchant_id="340000336",
        terminal_id="123456789",  # > 8 chars
        secret_key="00112233445566778899AABBCCDDEEFF",
    )
    with AcbaWay4Client(bad_cfg) as acba_bad:
        res = acba_bad.build_checkout_form(
            AcbaWay4CheckoutInput(
                order_id=42, amount=1000, currency="AMD", return_url="https://shop.am/cb"
            )
        )
        assert res.ok is False and res.code == "INVALID_CONFIGURATION"


def test_acba_signer_rejects_unknown_algorithm_and_bad_hex_format() -> None:
    with pytest.raises(ValueError):
        normalize_algorithm("sha384")
    with pytest.raises(ValueError):
        normalize_algorithm("sha_256")
    with pytest.raises(ValueError):
        resolve_key_bytes("not-hex!", key_format="hex")
    with pytest.raises(ValueError):
        resolve_key_bytes("   ", key_format="auto")
    with pytest.raises(ValueError):
        resolve_key_bytes("secret", key_format="unknown")  # type: ignore[arg-type]


def test_settlement_rejects_booleans() -> None:
    valid_res = PaymentStatusResult(
        verified=True,
        status=PaymentTransactionStatus.COMPLETED,
        amount=1.0,
        currency="AMD",
    )
    assert verify_settlement(valid_res, True, "AMD") is False  # type: ignore[arg-type]
    assert verify_settlement(valid_res, 1.0, "AMD", tolerance=True) is False  # type: ignore[arg-type]

    bool_amt_res = PaymentStatusResult(
        verified=True,
        status=PaymentTransactionStatus.COMPLETED,
        amount=True,  # type: ignore[arg-type]
        currency="AMD",
    )
    assert verify_settlement(bool_amt_res, 1.0, "AMD") is False


def test_redirect_url_validator_rejects_userinfo_and_control_chars() -> None:
    assert is_safe_https_redirect_url("https://mpi.acba.am/pay?id=1") is True
    assert is_safe_https_redirect_url("https://user:pass@mpi.acba.am/pay") is False
    assert is_safe_https_redirect_url("https://user@mpi.acba.am/pay") is False
    assert is_safe_https_redirect_url("https://mpi.acba.am/pay\tfoo") is False
    assert is_safe_https_redirect_url("http://mpi.acba.am/pay") is False


def test_empty_and_whitespace_secrets_rejected_across_all_gateways() -> None:
    with pytest.raises(ValueError):
        build_ameria_opaque(1, 1001, "   ")
    assert verify_ameria_opaque("1:1001:abcdef0123456789", "   ") is False

    with pytest.raises(ValueError):
        compute_idram_checksum(
            rec_account="100000114",
            amount="100.00",
            secret_key="   ",
            bill_no="1",
            payer_account="2",
            trans_id="3",
            trans_date="24/12/2026",
        )
    assert verify_idram_checksum({"EDP_CHECKSUM": "A" * 32}, "100000114", "   ") is False

    with pytest.raises(ValueError):
        compute_telcell_request_code(
            shop_key="  ",
            issuer="shop",
            currency="֏",
            price="100",
            product_base64="YQ==",
            issuer_id_base64="MQ==",
            valid_days="1",
        )
    with pytest.raises(ValueError):
        compute_telcell_callback_checksum(
            shop_key="",
            invoice="1",
            issuer_id="1",
            payment_id="1",
            currency="֏",
            sum_amount="100",
            time_str="2026",
            status="PAID",
        )
    assert verify_telcell_callback_checksum({"checksum": "a" * 32}, "   ") is False

    # Whitespace-only passwords rejected as NOT_CONFIGURED
    with AmeriaVposClient(
        AmeriaVposConfig(client_id="cid", username="u", password="   ")
    ) as ameria:
        res = ameria.init_payment(
            AmeriaInitPaymentInput(order_id=1, amount=100, currency="AMD", return_url="https://a.am")
        )
        assert res.ok is False and res.code == "NOT_CONFIGURED"

    with InecoClient(InecoConfig(username="u", password="   ")) as ineco:
        res = ineco.register_order(
            InecoRegisterOrderInput(
                order_number="1", amount=100, currency="AMD", return_url="https://a.am"
            )
        )
        assert res.ok is False and res.code == "NOT_CONFIGURED"

    with ArcaIpayClient(ArcaIpayConfig(bank="araratbank", username="u", password="   ")) as arca:
        res = arca.register_order(
            ArcaRegisterOrderInput(
                order_number="1", amount=100, currency="AMD", return_url="https://a.am"
            )
        )
        assert res.ok is False and res.code == "NOT_CONFIGURED"


def test_fastshift_rejects_fractional_amount_rounding_to_zero() -> None:
    with FastshiftClient(FastshiftConfig(bearer_token="tok")) as fs:
        res = fs.register_order(
            FastshiftRegisterOrderInput(amount=0.4, callback_url="https://shop.am/cb")
        )
        assert res.ok is False and res.code == "INVALID_AMOUNT"


def test_arca_ipay_sends_text_plain_accept_header_to_avoid_http_406() -> None:
    seen_accept = ""

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal seen_accept
        seen_accept = request.headers.get("Accept", "")
        return httpx.Response(200, json={"errorCode": "5", "errorMessage": "Access denied"})

    with (
        httpx.Client(transport=httpx.MockTransport(handler)) as http,
        ArcaIpayClient(
            ArcaIpayConfig(bank="araratbank", username="u", password="p"),
            http_client=http,
        ) as client,
    ):
        res = client.get_order_status(order_id="1")
        assert res.response_code == "5"
        assert "text/plain" in seen_accept and "*/*" in seen_accept


def test_arca_and_ineco_fail_closed_when_error_code_missing_or_empty() -> None:
    for payload in ({"orderStatus": 2, "amount": 10000}, {"errorCode": "", "orderStatus": 2}):
        arca_res = parse_arca_order_status(payload, "arca-1")
        assert arca_res.verified is False
        assert arca_res.status is PaymentTransactionStatus.FAILED

        ineco_res = parse_ineco_order_status(payload, "ineco-1")
        assert ineco_res.verified is False
        assert ineco_res.status is PaymentTransactionStatus.FAILED


def test_fastshift_rejects_invalid_order_numbers_and_bearer_token_control_chars() -> None:
    with pytest.raises(GatewayConfigurationError):
        FastshiftClient(FastshiftConfig(bearer_token="tok\r\nX-Inject: 1"))
    with pytest.raises(GatewayConfigurationError):
        FastshiftClient(FastshiftConfig(bearer_token="tok\t"))

    with FastshiftClient(FastshiftConfig(bearer_token="valid-tok")) as fs:
        for bad_order in (".", "..", "../admin", "a/b", "a\\b", "ord\n1", "ord\x7f1"):
            reg = fs.register_order(
                FastshiftRegisterOrderInput(
                    amount=1000,
                    callback_url="https://shop.am/cb",
                    order_number=bad_order,
                )
            )
            assert reg.ok is False and reg.code == "INVALID_ORDER_NUMBER"

            st = fs.get_order_status(bad_order)
            assert st.verified is False and st.status is PaymentTransactionStatus.REJECTED

            cb = fs.verify_callback({"order_number": bad_order})
            assert cb.verified is False and cb.status is PaymentTransactionStatus.REJECTED


def test_acba_rejects_oversized_order_id_instead_of_truncation() -> None:
    cfg = _acba_cfg()
    with AcbaWay4Client(cfg) as acba:
        res = acba.build_checkout_form(
            AcbaWay4CheckoutInput(
                order_id="1" * 33,
                amount=1000,
                currency="AMD",
                return_url="https://shop.am/cb",
            )
        )
        assert res.ok is False and res.code == "INVALID_ORDER_ID"


def test_normalize_https_base_url_rejects_query_fragment_backslash_and_control_chars() -> None:
    for bad_url in (
        "https://bank.am/api?foo=1",
        "https://bank.am/api#frag",
        r"https://bank.am\api",
        "https://bank.am/api\n",
        "https://bank.am/api\t",
        "https://@bank.am/api",
    ):
        with pytest.raises(GatewayConfigurationError):
            normalize_https_base_url(bad_url, "Test")


def test_expanded_redactor_masks_userinfo_headers_json_and_query_secrets() -> None:
    sample = (
        "https://alice:hunter2@bank.am/api?api_key=ak_1&access_token=at_2 "
        'X-Api-Token: hdm_tok_99 {"password": "pw_secret", "client_secret": "cs_99"}'
    )
    redacted = redact_string(sample)
    for leaked in ("alice", "hunter2", "ak_1", "at_2", "hdm_tok_99", "pw_secret", "cs_99"):
        assert leaked not in redacted

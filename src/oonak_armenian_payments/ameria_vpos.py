"""Ameriabank vPOS 3.1 REST API client (sync & async)."""

from __future__ import annotations

import json
import math
import time
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

import httpx

from ._http import (
    HttpJsonResult,
    append_query_params,
    async_request_json,
    clamp_timeout,
    clean_description,
    hmac_sha256_hex,
    normalize_https_base_url,
    request_json,
    timing_safe_equal,
)
from .currency import CurrencyAlpha, normalize_currency, to_numeric_currency
from .redactor import REDACTED_PLACEHOLDER
from .types import (
    GatewayEnvironment,
    PaymentStatusResult,
    PaymentTransactionStatus,
    RedirectCheckoutResult,
    make_failed_status,
)

AMERIA_DEFAULT_TEST_URL = "https://servicestest.ameriabank.am/VPOS"
AMERIA_DEFAULT_LIVE_URL = "https://services.ameriabank.am/VPOS"
AMERIA_SUPPORTED_CURRENCIES: tuple[CurrencyAlpha, ...] = ("AMD", "USD", "EUR", "RUB")

_ORDER_STATUS_LABELS: dict[int, str] = {
    0: "Order registered, not paid",
    1: "Pre-authorized (amount held)",
    2: "Payment deposited (completed)",
    3: "Authorization reversed / cancelled",
    4: "Refunded",
    5: "Authorization initiated (ACS / 3DS)",
    6: "Authorization declined",
}


@dataclass(frozen=True)
class AmeriaVposConfig:
    """Configuration for Ameriabank vPOS 3.1 REST API (redacts password in repr)."""

    client_id: str
    username: str
    password: str
    environment: GatewayEnvironment = "test"
    base_url: str | None = None
    test_order_id_offset: int = 0
    session_timeout_sec: int = 1200
    timeout: float = 30.0

    def __repr__(self) -> str:
        pwd = REDACTED_PLACEHOLDER if self.password else ""
        return (
            f"AmeriaVposConfig(client_id={self.client_id!r}, username={self.username!r}, "
            f"password={pwd!r}, environment={self.environment!r})"
        )


@dataclass(frozen=True)
class AmeriaInitPaymentInput:
    """Input parameters for `InitPayment`."""

    order_id: int
    amount: float
    currency: str
    return_url: str
    description: str | None = None
    language: str | None = None
    vpos_order_id: int | None = None
    opaque: str | None = None
    timeout_sec: int | None = None


def _map_ameria_language(lang: str | None) -> str:
    short = (lang or "en").strip().lower()[:2]
    if short in ("hy", "am"):
        return "am"
    if short == "ru":
        return "ru"
    return "en"


def build_vpos_order_id(
    order_id: int,
    *,
    environment: GatewayEnvironment = "test",
    test_order_id_offset: int = 0,
    now_sec: int | None = None,
) -> int:
    """Generate a 32-bit signed positive integer OrderID compliant with Ameriabank vPOS."""
    base_order = max(1, abs(int(order_id)))
    offset = max(0, int(test_order_id_offset)) if environment == "test" else 0
    ts = int(time.time()) if now_sec is None else int(now_sec)

    if offset > 0:
        attempt_suffix = abs(ts) % 900
        candidate = offset + ((base_order * 1000 + attempt_suffix) % 90000)
        return min(2147483640, max(1, candidate))

    suffix = abs(ts) % 1000
    candidate = base_order * 1000 + suffix
    if candidate > 2147483640:
        candidate = (base_order % 2000000) * 1000 + suffix
    return max(1, candidate)


def build_ameria_opaque(order_id: int, vpos_order_id: int, secret: str) -> str:
    """Build an HMAC-SHA256 authenticated `Opaque` binding merchant order_id to vPOS OrderID."""
    if not secret.strip():
        raise ValueError("Ameriabank Opaque signing secret must not be empty.")
    payload = f"{int(order_id)}:{int(vpos_order_id)}"
    sig = hmac_sha256_hex(payload, secret)[:16]
    return f"{payload}:{sig}"


def verify_ameria_opaque(opaque: str, secret: str) -> bool:
    """Timing-safe verification of an Ameriabank HMAC `Opaque` token."""
    if not secret.strip():
        return False
    parts = opaque.split(":")
    if len(parts) != 3:
        return False
    try:
        order_id = int(parts[0])
        vpos_order_id = int(parts[1])
    except ValueError:
        return False
    expected = build_ameria_opaque(order_id, vpos_order_id, secret)
    return timing_safe_equal(expected, opaque)


def _to_finite_float(val: Any) -> float | None:
    if isinstance(val, bool) or val is None:
        return None
    try:
        num = float(val)
        return num if math.isfinite(num) else None
    except (ValueError, TypeError):
        return None


def parse_ameria_payment_details(
    data: Mapping[str, Any],
    payment_id: str,
    fallback_order_id: str = "",
) -> PaymentStatusResult:
    """Parse an Ameriabank `GetPaymentDetails` JSON response into a normalized status."""
    rc_raw = data.get("ResponseCode")
    rc = str(rc_raw).strip() if rc_raw is not None else ""

    raw_status = _to_finite_float(data.get("OrderStatus"))
    order_status = int(raw_status) if raw_status is not None else -1

    state_raw = data.get("PaymentState")
    state_str = state_raw.strip().lower() if isinstance(state_raw, str) else ""

    oid_raw = data.get("OrderID")
    gw_order_id = (
        str(oid_raw).strip() if oid_raw is not None and str(oid_raw).strip() else fallback_order_id
    )

    rrn = (
        data["rrn"]
        if isinstance(data.get("rrn"), str)
        else data["RRN"]
        if isinstance(data.get("RRN"), str)
        else ""
    )
    approval_code = data["ApprovalCode"] if isinstance(data.get("ApprovalCode"), str) else ""
    card_masked = data["CardNumber"] if isinstance(data.get("CardNumber"), str) else ""
    action_raw = data.get("ActionCode")
    action_code = str(action_raw) if action_raw is not None else ""

    approved_amt = _to_finite_float(data.get("ApprovedAmount"))
    regular_amt = _to_finite_float(data.get("Amount"))
    if approved_amt is not None and approved_amt > 0:
        amount: float | None = round(approved_amt, 2)
    elif regular_amt is not None:
        amount = round(regular_amt, 2)
    else:
        amount = None

    curr_raw = data.get("Currency")
    currency = normalize_currency(str(curr_raw)) if curr_raw is not None else None
    desc = data["TrxnDescription"].strip() if isinstance(data.get("TrxnDescription"), str) else ""

    if order_status < 0 and not state_str:
        return make_failed_status(
            gateway_order_id=gw_order_id,
            payment_id=payment_id,
            response_code=rc,
            message=desc or "Ameriabank GetPaymentDetails returned an incomplete status response.",
            raw=dict(data),
        )

    if order_status == 2 or state_str == "payment_deposited":
        status = (
            PaymentTransactionStatus.COMPLETED
            if rc in ("00", "")
            else PaymentTransactionStatus.FAILED
        )
    elif order_status == 1 or state_str == "payment_approved":
        status = (
            PaymentTransactionStatus.AUTHORIZED
            if rc in ("00", "")
            else PaymentTransactionStatus.FAILED
        )
    elif order_status == 4 or state_str == "payment_refunded":
        status = PaymentTransactionStatus.REFUNDED
    elif order_status in (0, 5) or state_str in ("payment_started", "payment_autoauthorized"):
        status = PaymentTransactionStatus.PENDING
    else:
        status = PaymentTransactionStatus.FAILED

    label = desc or _ORDER_STATUS_LABELS.get(order_status, f"OrderStatus {order_status}")
    message = f"[{rc}] {label}" if rc else label

    return PaymentStatusResult(
        verified=True,
        status=status,
        gateway_order_id=gw_order_id,
        payment_id=payment_id,
        rrn=rrn,
        approval_code=approval_code,
        action_code=action_code,
        response_code=rc,
        amount=amount,
        currency=currency,
        card_masked=card_masked,
        message=message,
        http_reply="OK",
        http_status=200,
        raw=dict(data),
    )


class _BaseAmeriaClient:
    def __init__(self, config: AmeriaVposConfig) -> None:
        default_url = (
            AMERIA_DEFAULT_LIVE_URL if config.environment == "live" else AMERIA_DEFAULT_TEST_URL
        )
        self._base_url = normalize_https_base_url(config.base_url or default_url, "Ameriabank vPOS")
        self._client_id = config.client_id.strip()
        self._username = config.username.strip()
        self._password = config.password
        self._environment = config.environment
        self._test_order_id_offset = config.test_order_id_offset
        self._session_timeout_sec = max(60, min(1200, int(config.session_timeout_sec)))
        self._timeout = clamp_timeout(config.timeout)

    def _is_configured(self) -> bool:
        return bool(self._client_id and self._username and self._password.strip())

    def _prepare_init_payload(
        self,
        checkout: AmeriaInitPaymentInput,
    ) -> tuple[dict[str, Any] | None, int, str, RedirectCheckoutResult | None]:
        if not self._is_configured():
            return (
                None,
                0,
                "",
                RedirectCheckoutResult(
                    ok=False,
                    code="NOT_CONFIGURED",
                    message=(
                        "Ameriabank vPOS credentials (client_id, username, password) "
                        "are incomplete."
                    ),
                ),
            )

        alpha = normalize_currency(checkout.currency)
        currency_iso = to_numeric_currency(alpha) if alpha else None
        if not currency_iso:
            return (
                None,
                0,
                "",
                RedirectCheckoutResult(
                    ok=False,
                    code="UNSUPPORTED_CURRENCY",
                    message=f'Currency "{checkout.currency}" is not supported by Ameriabank vPOS.',
                ),
            )

        if (
            isinstance(checkout.amount, bool)
            or not math.isfinite(checkout.amount)
            or checkout.amount <= 0
        ):
            return (
                None,
                0,
                "",
                RedirectCheckoutResult(
                    ok=False,
                    code="INVALID_AMOUNT",
                    message="Payment amount must be greater than zero.",
                ),
            )

        vpos_order_id = (
            int(checkout.vpos_order_id)
            if checkout.vpos_order_id is not None
            else build_vpos_order_id(
                checkout.order_id,
                environment=self._environment,
                test_order_id_offset=self._test_order_id_offset,
            )
        )
        opaque = (
            checkout.opaque
            if checkout.opaque is not None
            else build_ameria_opaque(checkout.order_id, vpos_order_id, self._password)
        )
        timeout_sec = max(
            60,
            min(1200, int(checkout.timeout_sec or self._session_timeout_sec)),
        )
        body: dict[str, Any] = {
            "ClientID": self._client_id,
            "Username": self._username,
            "Password": self._password,
            "Currency": currency_iso,
            "Description": clean_description(
                checkout.description or f"Order #{checkout.order_id}", 250
            ),
            "OrderID": vpos_order_id,
            "Amount": round(checkout.amount, 2),
            "BackURL": checkout.return_url,
            "Opaque": opaque,
            "Timeout": timeout_sec,
        }
        return body, vpos_order_id, opaque, None

    def _parse_init_response(
        self,
        resp: HttpJsonResult,
        vpos_order_id: int,
        opaque: str,
        language: str | None,
    ) -> RedirectCheckoutResult:
        if not resp.ok:
            return RedirectCheckoutResult(ok=False, code="HTTP_ERROR", message=resp.error)

        data = resp.data
        rc_float = _to_finite_float(data.get("ResponseCode"))
        response_code = int(rc_float) if rc_float is not None else -1
        payment_id = data["PaymentID"].strip() if isinstance(data.get("PaymentID"), str) else ""
        response_msg = (
            data["ResponseMessage"].strip() if isinstance(data.get("ResponseMessage"), str) else ""
        )

        if response_code != 1 or not payment_id:
            msg = (
                f"Ameriabank InitPayment failed (code {response_code}): {response_msg}"
                if response_msg
                else f"Ameriabank InitPayment failed with response code {response_code}."
            )
            return RedirectCheckoutResult(
                ok=False,
                code=str(response_code),
                message=msg,
                raw=data,
            )

        redirect_url = append_query_params(
            f"{self._base_url}/Payments/Pay",
            {"id": payment_id, "lang": _map_ameria_language(language)},
        )
        return RedirectCheckoutResult(
            ok=True,
            redirect_url=redirect_url,
            gateway_order_id=str(vpos_order_id),
            payment_id=payment_id,
            opaque=opaque,
            raw=data,
        )

    def _parse_details_response(
        self,
        resp: HttpJsonResult,
        cleaned_id: str,
        fallback_order_id: str,
        *,
        verify_opaque: bool,
    ) -> PaymentStatusResult:
        if not resp.ok:
            return make_failed_status(
                gateway_order_id=fallback_order_id,
                payment_id=cleaned_id,
                message=resp.error,
            )

        data_opaque = ""
        if isinstance(resp.data.get("Opaque"), str):
            data_opaque = resp.data["Opaque"].strip()
        elif isinstance(resp.data.get("opaque"), str):
            data_opaque = resp.data["opaque"].strip()

        if verify_opaque and data_opaque and not verify_ameria_opaque(data_opaque, self._password):
            return make_failed_status(
                status=PaymentTransactionStatus.REJECTED,
                gateway_order_id=fallback_order_id,
                payment_id=cleaned_id,
                message="Invalid Ameriabank Opaque verification token in payment details.",
                raw=resp.data,
            )

        return parse_ameria_payment_details(resp.data, cleaned_id, fallback_order_id)

    def _extract_callback_ids(self, payload: Mapping[str, Any]) -> tuple[str, str]:
        payment_id = ""
        for key in ("paymentID", "PaymentID", "paymentid"):
            val = payload.get(key)
            if isinstance(val, str) and val.strip():
                payment_id = val.strip()
                break
        order_id = ""
        for key in ("orderID", "OrderID"):
            val = payload.get(key)
            if val is not None and str(val).strip():
                order_id = str(val).strip()
                break
        return payment_id, order_id

    def _parse_action_response(
        self,
        resp: HttpJsonResult,
        *,
        cleaned_id: str,
        gateway_order_id: str,
        amount: float | None,
        currency: str | None,
        success_status: PaymentTransactionStatus,
        ok_message: str,
        fail_prefix: str,
    ) -> PaymentStatusResult:
        if not resp.ok:
            return make_failed_status(
                gateway_order_id=gateway_order_id,
                payment_id=cleaned_id,
                message=resp.error,
            )

        rc_raw = resp.data.get("ResponseCode")
        rc = str(rc_raw).strip() if rc_raw is not None else ""
        msg = (
            resp.data["ResponseMessage"].strip()
            if isinstance(resp.data.get("ResponseMessage"), str)
            else ""
        )
        approved = rc == "00"
        return PaymentStatusResult(
            verified=approved,
            status=success_status if approved else PaymentTransactionStatus.FAILED,
            gateway_order_id=gateway_order_id,
            payment_id=cleaned_id,
            response_code=rc,
            amount=round(amount, 2) if amount is not None else None,
            currency=currency,
            message=f"[{rc}] {msg}"
            if msg
            else (ok_message if approved else f"{fail_prefix} ({rc})."),
            http_reply="OK" if approved else "ERROR",
            http_status=200 if approved else 400,
            raw=resp.data,
        )

    def __repr__(self) -> str:
        return (
            f"{self.__class__.__name__}(base_url={self._base_url!r}, "
            f"username={self._username!r}, password={REDACTED_PLACEHOLDER!r})"
        )


class AmeriaVposClient(_BaseAmeriaClient):
    """Synchronous Ameriabank vPOS 3.1 REST API client."""

    def __init__(
        self,
        config: AmeriaVposConfig,
        *,
        http_client: httpx.Client | None = None,
    ) -> None:
        super().__init__(config)
        self._owns_client = http_client is None
        self._client = http_client or httpx.Client(
            timeout=self._timeout,
            verify=True,
            follow_redirects=False,
        )

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def __enter__(self) -> AmeriaVposClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _post_json(self, path: str, body: dict[str, Any]) -> HttpJsonResult:
        return request_json(
            self._client,
            "POST",
            f"{self._base_url}{path}",
            headers={"Content-Type": "application/json; charset=UTF-8"},
            content=json.dumps(body),
            timeout=self._timeout,
            gateway_label="Ameriabank vPOS",
        )

    def init_payment(self, checkout: AmeriaInitPaymentInput) -> RedirectCheckoutResult:
        body, vpos_order_id, opaque, err = self._prepare_init_payload(checkout)
        if err is not None or body is None:
            return err or RedirectCheckoutResult(ok=False, code="INVALID", message="Invalid input.")
        resp = self._post_json("/api/VPOS/InitPayment", body)
        return self._parse_init_response(resp, vpos_order_id, opaque, checkout.language)

    def get_payment_details(
        self,
        payment_id: str,
        fallback_order_id: str = "",
        *,
        verify_opaque: bool = True,
    ) -> PaymentStatusResult:
        cleaned_id = payment_id.strip()
        if not self._is_configured():
            return make_failed_status(
                status=PaymentTransactionStatus.REJECTED,
                payment_id=cleaned_id,
                gateway_order_id=fallback_order_id,
                message="Ameriabank vPOS credentials are incomplete.",
            )
        if not cleaned_id:
            return make_failed_status(
                status=PaymentTransactionStatus.REJECTED,
                gateway_order_id=fallback_order_id,
                message="Missing Ameriabank PaymentID for status lookup.",
            )
        resp = self._post_json(
            "/api/VPOS/GetPaymentDetails",
            {"PaymentID": cleaned_id, "Username": self._username, "Password": self._password},
        )
        return self._parse_details_response(
            resp, cleaned_id, fallback_order_id, verify_opaque=verify_opaque
        )

    def verify_callback(
        self,
        payload: Mapping[str, Any],
        *,
        verify_opaque: bool = True,
    ) -> PaymentStatusResult:
        payment_id, order_id = self._extract_callback_ids(payload)
        if not payment_id:
            return make_failed_status(
                status=PaymentTransactionStatus.REJECTED,
                gateway_order_id=order_id,
                message="Missing Ameriabank paymentID in callback payload.",
            )
        return self.get_payment_details(payment_id, order_id, verify_opaque=verify_opaque)

    def confirm_payment(
        self,
        payment_id: str,
        amount: float,
        *,
        gateway_order_id: str = "",
        currency: str | None = None,
    ) -> PaymentStatusResult:
        cleaned_id = payment_id.strip()
        if (
            not self._is_configured()
            or not cleaned_id
            or isinstance(amount, bool)
            or not math.isfinite(amount)
            or amount <= 0
        ):
            return make_failed_status(
                gateway_order_id=gateway_order_id,
                payment_id=cleaned_id,
                message="Invalid credentials, PaymentID, or capture amount.",
            )
        resp = self._post_json(
            "/api/VPOS/ConfirmPayment",
            {
                "PaymentID": cleaned_id,
                "Username": self._username,
                "Password": self._password,
                "Amount": round(amount, 2),
            },
        )
        return self._parse_action_response(
            resp,
            cleaned_id=cleaned_id,
            gateway_order_id=gateway_order_id,
            amount=amount,
            currency=currency,
            success_status=PaymentTransactionStatus.COMPLETED,
            ok_message="Payment confirmed.",
            fail_prefix="ConfirmPayment failed",
        )

    def cancel_payment(
        self,
        payment_id: str,
        *,
        gateway_order_id: str = "",
        amount: float | None = None,
        currency: str | None = None,
    ) -> PaymentStatusResult:
        cleaned_id = payment_id.strip()
        if not self._is_configured() or not cleaned_id:
            return make_failed_status(
                gateway_order_id=gateway_order_id,
                payment_id=cleaned_id,
                message="Invalid credentials or PaymentID for CancelPayment.",
            )
        resp = self._post_json(
            "/api/VPOS/CancelPayment",
            {"PaymentID": cleaned_id, "Username": self._username, "Password": self._password},
        )
        return self._parse_action_response(
            resp,
            cleaned_id=cleaned_id,
            gateway_order_id=gateway_order_id,
            amount=amount,
            currency=currency,
            success_status=PaymentTransactionStatus.REFUNDED,
            ok_message="Payment cancelled.",
            fail_prefix="CancelPayment failed",
        )

    def refund_payment(
        self,
        payment_id: str,
        amount: float,
        *,
        gateway_order_id: str = "",
        currency: str | None = None,
    ) -> PaymentStatusResult:
        cleaned_id = payment_id.strip()
        if (
            not self._is_configured()
            or not cleaned_id
            or isinstance(amount, bool)
            or not math.isfinite(amount)
            or amount <= 0
        ):
            return make_failed_status(
                gateway_order_id=gateway_order_id,
                payment_id=cleaned_id,
                message="Invalid credentials, PaymentID, or refund amount.",
            )
        resp = self._post_json(
            "/api/VPOS/RefundPayment",
            {
                "PaymentID": cleaned_id,
                "Username": self._username,
                "Password": self._password,
                "Amount": round(amount, 2),
            },
        )
        return self._parse_action_response(
            resp,
            cleaned_id=cleaned_id,
            gateway_order_id=gateway_order_id,
            amount=amount,
            currency=currency,
            success_status=PaymentTransactionStatus.REFUNDED,
            ok_message="Refund completed.",
            fail_prefix="RefundPayment failed",
        )


class AsyncAmeriaVposClient(_BaseAmeriaClient):
    """Asynchronous Ameriabank vPOS 3.1 REST API client."""

    def __init__(
        self,
        config: AmeriaVposConfig,
        *,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        super().__init__(config)
        self._owns_client = http_client is None
        self._client = http_client or httpx.AsyncClient(
            timeout=self._timeout,
            verify=True,
            follow_redirects=False,
        )

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def __aenter__(self) -> AsyncAmeriaVposClient:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()

    async def _post_json(self, path: str, body: dict[str, Any]) -> HttpJsonResult:
        return await async_request_json(
            self._client,
            "POST",
            f"{self._base_url}{path}",
            headers={"Content-Type": "application/json; charset=UTF-8"},
            content=json.dumps(body),
            timeout=self._timeout,
            gateway_label="Ameriabank vPOS",
        )

    async def init_payment(self, checkout: AmeriaInitPaymentInput) -> RedirectCheckoutResult:
        body, vpos_order_id, opaque, err = self._prepare_init_payload(checkout)
        if err is not None or body is None:
            return err or RedirectCheckoutResult(ok=False, code="INVALID", message="Invalid input.")
        resp = await self._post_json("/api/VPOS/InitPayment", body)
        return self._parse_init_response(resp, vpos_order_id, opaque, checkout.language)

    async def get_payment_details(
        self,
        payment_id: str,
        fallback_order_id: str = "",
        *,
        verify_opaque: bool = True,
    ) -> PaymentStatusResult:
        cleaned_id = payment_id.strip()
        if not self._is_configured():
            return make_failed_status(
                status=PaymentTransactionStatus.REJECTED,
                payment_id=cleaned_id,
                gateway_order_id=fallback_order_id,
                message="Ameriabank vPOS credentials are incomplete.",
            )
        if not cleaned_id:
            return make_failed_status(
                status=PaymentTransactionStatus.REJECTED,
                gateway_order_id=fallback_order_id,
                message="Missing Ameriabank PaymentID for status lookup.",
            )
        resp = await self._post_json(
            "/api/VPOS/GetPaymentDetails",
            {"PaymentID": cleaned_id, "Username": self._username, "Password": self._password},
        )
        return self._parse_details_response(
            resp, cleaned_id, fallback_order_id, verify_opaque=verify_opaque
        )

    async def verify_callback(
        self,
        payload: Mapping[str, Any],
        *,
        verify_opaque: bool = True,
    ) -> PaymentStatusResult:
        payment_id, order_id = self._extract_callback_ids(payload)
        if not payment_id:
            return make_failed_status(
                status=PaymentTransactionStatus.REJECTED,
                gateway_order_id=order_id,
                message="Missing Ameriabank paymentID in callback payload.",
            )
        return await self.get_payment_details(payment_id, order_id, verify_opaque=verify_opaque)

    async def confirm_payment(
        self,
        payment_id: str,
        amount: float,
        *,
        gateway_order_id: str = "",
        currency: str | None = None,
    ) -> PaymentStatusResult:
        cleaned_id = payment_id.strip()
        if (
            not self._is_configured()
            or not cleaned_id
            or isinstance(amount, bool)
            or not math.isfinite(amount)
            or amount <= 0
        ):
            return make_failed_status(
                gateway_order_id=gateway_order_id,
                payment_id=cleaned_id,
                message="Invalid credentials, PaymentID, or capture amount.",
            )
        resp = await self._post_json(
            "/api/VPOS/ConfirmPayment",
            {
                "PaymentID": cleaned_id,
                "Username": self._username,
                "Password": self._password,
                "Amount": round(amount, 2),
            },
        )
        return self._parse_action_response(
            resp,
            cleaned_id=cleaned_id,
            gateway_order_id=gateway_order_id,
            amount=amount,
            currency=currency,
            success_status=PaymentTransactionStatus.COMPLETED,
            ok_message="Payment confirmed.",
            fail_prefix="ConfirmPayment failed",
        )

    async def cancel_payment(
        self,
        payment_id: str,
        *,
        gateway_order_id: str = "",
        amount: float | None = None,
        currency: str | None = None,
    ) -> PaymentStatusResult:
        cleaned_id = payment_id.strip()
        if not self._is_configured() or not cleaned_id:
            return make_failed_status(
                gateway_order_id=gateway_order_id,
                payment_id=cleaned_id,
                message="Invalid credentials or PaymentID for CancelPayment.",
            )
        resp = await self._post_json(
            "/api/VPOS/CancelPayment",
            {"PaymentID": cleaned_id, "Username": self._username, "Password": self._password},
        )
        return self._parse_action_response(
            resp,
            cleaned_id=cleaned_id,
            gateway_order_id=gateway_order_id,
            amount=amount,
            currency=currency,
            success_status=PaymentTransactionStatus.REFUNDED,
            ok_message="Payment cancelled.",
            fail_prefix="CancelPayment failed",
        )

    async def refund_payment(
        self,
        payment_id: str,
        amount: float,
        *,
        gateway_order_id: str = "",
        currency: str | None = None,
    ) -> PaymentStatusResult:
        cleaned_id = payment_id.strip()
        if (
            not self._is_configured()
            or not cleaned_id
            or isinstance(amount, bool)
            or not math.isfinite(amount)
            or amount <= 0
        ):
            return make_failed_status(
                gateway_order_id=gateway_order_id,
                payment_id=cleaned_id,
                message="Invalid credentials, PaymentID, or refund amount.",
            )
        resp = await self._post_json(
            "/api/VPOS/RefundPayment",
            {
                "PaymentID": cleaned_id,
                "Username": self._username,
                "Password": self._password,
                "Amount": round(amount, 2),
            },
        )
        return self._parse_action_response(
            resp,
            cleaned_id=cleaned_id,
            gateway_order_id=gateway_order_id,
            amount=amount,
            currency=currency,
            success_status=PaymentTransactionStatus.REFUNDED,
            ok_message="Refund completed.",
            fail_prefix="RefundPayment failed",
        )

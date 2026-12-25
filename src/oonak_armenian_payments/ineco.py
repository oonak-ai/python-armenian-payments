"""Inecobank Payment Gateway v1.3 REST API client (sync & async)."""

from __future__ import annotations

import json
import math
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import urlencode

import httpx

from ._http import (
    HttpJsonResult,
    async_request_json,
    clamp_timeout,
    clean_description,
    is_safe_https_redirect_url,
    normalize_https_base_url,
    read_str,
    request_json,
)
from .currency import CurrencyAlpha, normalize_currency, to_minor_units, to_numeric_currency
from .redactor import REDACTED_PLACEHOLDER
from .types import (
    PaymentStatusResult,
    PaymentTransactionStatus,
    RedirectCheckoutResult,
    make_failed_status,
)

INECO_DEFAULT_BASE_URL = "https://pg.inecoecom.am/payment/rest"
INECO_SUPPORTED_CURRENCIES: tuple[CurrencyAlpha, ...] = ("AMD", "USD", "EUR", "RUB")

_INECO_STATUS_LABELS: dict[int, str] = {
    0: "Order registered, not paid",
    1: "Pre-authorized (amount held)",
    2: "Deposited (completed)",
    3: "Authorization reversed",
    4: "Refunded",
    5: "Authorization initiated via ACS",
    6: "Authorization declined",
}


@dataclass(frozen=True)
class InecoConfig:
    """Configuration for Inecobank Payment Gateway v1.3 (redacts password in repr)."""

    username: str
    password: str
    base_url: str | None = None
    transaction_mode: Literal["sale", "preauth"] = "sale"
    request_format: Literal["json", "form"] = "json"
    session_timeout_sec: int = 1200
    timeout: float = 30.0

    def __repr__(self) -> str:
        pwd = REDACTED_PLACEHOLDER if self.password else ""
        return (
            f"InecoConfig(username={self.username!r}, password={pwd!r}, "
            f"transaction_mode={self.transaction_mode!r}, request_format={self.request_format!r})"
        )


@dataclass(frozen=True)
class InecoRegisterOrderInput:
    """Input parameters for `register.do` / `registerPreAuth.do`."""

    order_number: str | int
    amount: float
    currency: str
    return_url: str
    description: str | None = None
    language: str | None = None
    email: str | None = None
    transaction_mode: Literal["sale", "preauth"] | None = None
    session_timeout_sec: int | None = None


def _map_ineco_language(lang: str | None) -> str:
    short = (lang or "en").strip().lower()[:2]
    if short in ("hy", "am"):
        return "hy"
    if short == "ru":
        return "ru"
    return "en"


def _to_finite_float(val: Any) -> float | None:
    if isinstance(val, bool) or val is None:
        return None
    try:
        num = float(val)
        return num if math.isfinite(num) else None
    except (ValueError, TypeError):
        return None


def parse_ineco_order_status(
    data: Mapping[str, Any],
    pg_order_id: str,
    fallback_order_number: str = "",
) -> PaymentStatusResult:
    """Parse an Inecobank `getOrderStatusExtended.do` JSON response."""
    raw_dict = dict(data)
    ec = read_str(raw_dict, "errorCode", "ErrorCode")
    em = read_str(raw_dict, "errorMessage", "ErrorMessage")
    raw_order_status = raw_dict.get("orderStatus")
    if raw_order_status is None:
        raw_order_status = raw_dict.get("OrderStatus")
    os_float = _to_finite_float(raw_order_status)
    order_status = int(os_float) if os_float is not None else -1

    action_code = read_str(raw_dict, "actionCode")
    action_desc = read_str(raw_dict, "actionCodeDescription")
    order_number = read_str(raw_dict, "orderNumber") or fallback_order_number
    rrn = read_str(raw_dict, "authRefNum")

    card_info_raw = raw_dict.get("cardAuthInfo") or raw_dict.get("cardAuthinfo")
    card_info = card_info_raw if isinstance(card_info_raw, dict) else {}
    card_masked = read_str(card_info, "pan", "maskedPan")
    approval_code = read_str(card_info, "approvalCode")

    amount_info_raw = raw_dict.get("paymentAmountInfo")
    amount_info = amount_info_raw if isinstance(amount_info_raw, dict) else {}

    raw_amount: Any = None
    dep_amt = _to_finite_float(amount_info.get("depositedAmount"))
    app_amt = _to_finite_float(amount_info.get("approvedAmount"))
    if order_status == 2 and dep_amt is not None and dep_amt > 0:
        raw_amount = dep_amt
    elif order_status == 1 and app_amt is not None and app_amt > 0:
        raw_amount = app_amt
    elif raw_dict.get("amount") is not None:
        raw_amount = raw_dict.get("amount")

    parsed_minor = _to_finite_float(raw_amount)
    amount = round(parsed_minor / 100.0, 2) if parsed_minor is not None else None
    curr_raw = raw_dict.get("currency")
    currency = normalize_currency(str(curr_raw)) if curr_raw is not None else None

    if ec != "0":
        return make_failed_status(
            gateway_order_id=order_number,
            payment_id=pg_order_id,
            action_code=action_code,
            response_code=ec,
            message=(
                em or action_desc or "Inecobank status response did not include an errorCode field."
                if not ec
                else em or action_desc or f"Inecobank error code {ec}."
            ),
            raw=raw_dict,
        )

    if order_status < 0:
        return make_failed_status(
            gateway_order_id=order_number,
            payment_id=pg_order_id,
            message="Inecobank status response did not include an orderStatus field.",
            raw=raw_dict,
        )

    if order_status == 2:
        status = PaymentTransactionStatus.COMPLETED
    elif order_status == 1:
        status = PaymentTransactionStatus.AUTHORIZED
    elif order_status == 4:
        status = PaymentTransactionStatus.REFUNDED
    elif order_status in (0, 5):
        status = PaymentTransactionStatus.PENDING
    else:
        status = PaymentTransactionStatus.FAILED

    label = em or _INECO_STATUS_LABELS.get(order_status, f"OrderStatus {order_status}")
    message = f"{label} ({action_desc})" if action_desc else label

    return PaymentStatusResult(
        verified=True,
        status=status,
        gateway_order_id=order_number,
        payment_id=pg_order_id,
        rrn=rrn,
        approval_code=approval_code,
        action_code=action_code,
        response_code=str(order_status),
        amount=amount,
        currency=currency,
        card_masked=card_masked,
        message=message,
        http_reply="OK",
        http_status=200,
        raw=raw_dict,
    )


class _BaseInecoClient:
    def __init__(self, config: InecoConfig) -> None:
        self._base_url = normalize_https_base_url(
            config.base_url or INECO_DEFAULT_BASE_URL, "Inecobank"
        )
        self._username = config.username.strip()
        self._password = config.password
        self._transaction_mode = config.transaction_mode
        self._request_format = config.request_format
        self._session_timeout_sec = max(60, min(7200, int(config.session_timeout_sec)))
        self._timeout = clamp_timeout(config.timeout)

    def _is_configured(self) -> bool:
        return bool(self._username and self._password.strip())

    def _encode_post(self, params: dict[str, str | int]) -> tuple[dict[str, str], str]:
        if self._request_format == "form":
            return (
                {"Content-Type": "application/x-www-form-urlencoded; charset=UTF-8"},
                urlencode({k: str(v) for k, v in params.items()}),
            )
        return (
            {"Content-Type": "application/json; charset=UTF-8"},
            json.dumps(params),
        )

    def _prepare_register(
        self,
        checkout: InecoRegisterOrderInput,
    ) -> tuple[str, dict[str, str | int] | None, str, bool, RedirectCheckoutResult | None]:
        if not self._is_configured():
            return (
                "",
                None,
                "",
                False,
                RedirectCheckoutResult(
                    ok=False,
                    code="NOT_CONFIGURED",
                    message="Inecobank credentials (username and password) are incomplete.",
                ),
            )

        alpha = normalize_currency(checkout.currency)
        currency_iso = to_numeric_currency(alpha) if alpha else None
        if not currency_iso or alpha is None:
            return (
                "",
                None,
                "",
                False,
                RedirectCheckoutResult(
                    ok=False,
                    code="UNSUPPORTED_CURRENCY",
                    message=f'Currency "{checkout.currency}" is not supported by Inecobank.',
                ),
            )

        minor_amount = to_minor_units(checkout.amount, alpha)
        if minor_amount is None or minor_amount <= 0:
            return (
                "",
                None,
                "",
                False,
                RedirectCheckoutResult(
                    ok=False,
                    code="INVALID_AMOUNT",
                    message="Payment amount must be greater than zero.",
                ),
            )

        mode = checkout.transaction_mode or self._transaction_mode
        is_preauth = mode == "preauth"
        raw_order_num = str(checkout.order_number).strip()
        order_number = raw_order_num[-24:] if len(raw_order_num) > 24 else raw_order_num
        timeout = max(60, min(7200, int(checkout.session_timeout_sec or self._session_timeout_sec)))

        body: dict[str, str | int] = {
            "userName": self._username,
            "password": self._password,
            "orderNumber": order_number,
            "amount": str(minor_amount),
            "currency": currency_iso,
            "returnUrl": checkout.return_url,
            "description": clean_description(checkout.description or f"Order #{order_number}", 250),
            "language": _map_ineco_language(checkout.language),
            "pageView": "DESKTOP",
            "sessionTimeoutSecs": str(timeout),
        }
        if checkout.email and checkout.email.strip():
            body["email"] = checkout.email.strip()

        endpoint = "/registerPreAuth.do" if is_preauth else "/register.do"
        return endpoint, body, order_number, is_preauth, None

    def _parse_register_response(
        self,
        resp: HttpJsonResult,
        order_number: str,
        *,
        is_preauth: bool,
    ) -> RedirectCheckoutResult:
        if not resp.ok:
            return RedirectCheckoutResult(ok=False, code="HTTP_ERROR", message=resp.error)

        data = resp.data
        has_ec = (
            ("errorCode" in data and data["errorCode"] is not None)
            or ("ErrorCode" in data and data["ErrorCode"] is not None)
        )
        ec_str = read_str(data, "errorCode", "ErrorCode")
        error_message = read_str(data, "errorMessage", "ErrorMessage")
        pg_order_id = read_str(data, "orderId")
        form_url = read_str(data, "formUrl")

        if (has_ec and ec_str != "0") or not pg_order_id or not form_url:
            ec_label = ec_str or "missing"
            return RedirectCheckoutResult(
                ok=False,
                code=ec_str or "REGISTER_FAILED",
                message=(
                    f"Inecobank registration failed: "
                    f"{error_message or f'errorCode {ec_label}'}"
                ),
                raw=data,
            )

        if not is_safe_https_redirect_url(form_url):
            return RedirectCheckoutResult(
                ok=False,
                code="INVALID_REDIRECT_URL",
                message="Inecobank returned a non-HTTPS or invalid formUrl.",
                raw=data,
            )

        return RedirectCheckoutResult(
            ok=True,
            redirect_url=form_url,
            gateway_order_id=order_number,
            payment_id=pg_order_id,
            trtype="0" if is_preauth else "1",
            raw=data,
        )

    def _parse_simple_action(
        self,
        resp: HttpJsonResult,
        *,
        pg_order_id: str,
        gateway_order_id: str,
        amount: float | None,
        currency: str | None,
        success_status: PaymentTransactionStatus,
        ok_msg: str,
        fail_label: str,
    ) -> PaymentStatusResult:
        if not resp.ok:
            return make_failed_status(
                gateway_order_id=gateway_order_id,
                payment_id=pg_order_id,
                message=resp.error,
            )
        ec = read_str(resp.data, "errorCode", "ErrorCode")
        em = read_str(resp.data, "errorMessage", "ErrorMessage")
        approved = ec == "0"
        return PaymentStatusResult(
            verified=approved,
            status=success_status if approved else PaymentTransactionStatus.FAILED,
            gateway_order_id=gateway_order_id,
            payment_id=pg_order_id,
            response_code=ec,
            amount=round(amount, 2) if amount is not None else None,
            currency=normalize_currency(currency) if currency else None,
            message=em or (ok_msg if approved else f"Inecobank {fail_label} failed ({ec})."),
            http_reply="OK" if approved else "ERROR",
            http_status=200 if approved else 400,
            raw=resp.data,
        )

    def __repr__(self) -> str:
        return (
            f"{self.__class__.__name__}(base_url={self._base_url!r}, "
            f"username={self._username!r}, password={REDACTED_PLACEHOLDER!r})"
        )


class InecoClient(_BaseInecoClient):
    """Synchronous Inecobank Payment Gateway v1.3 REST API client."""

    def __init__(
        self,
        config: InecoConfig,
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

    def __enter__(self) -> InecoClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _post(self, endpoint: str, params: dict[str, str | int]) -> HttpJsonResult:
        headers, body = self._encode_post(params)
        return request_json(
            self._client,
            "POST",
            f"{self._base_url}{endpoint}",
            headers=headers,
            content=body,
            timeout=self._timeout,
            gateway_label="Inecobank",
        )

    def register_order(self, checkout: InecoRegisterOrderInput) -> RedirectCheckoutResult:
        endpoint, body, order_number, is_preauth, err = self._prepare_register(checkout)
        if err is not None or body is None:
            return err or RedirectCheckoutResult(ok=False, code="INVALID", message="Invalid input.")
        resp = self._post(endpoint, body)
        return self._parse_register_response(resp, order_number, is_preauth=is_preauth)

    def get_order_status(
        self,
        *,
        order_id: str = "",
        order_number: str = "",
    ) -> PaymentStatusResult:
        pg_order_id = order_id.strip()
        cleaned_num = order_number.strip()
        if not self._is_configured():
            return make_failed_status(
                status=PaymentTransactionStatus.REJECTED,
                message="Inecobank credentials are incomplete.",
            )
        if not pg_order_id and not cleaned_num:
            return make_failed_status(
                status=PaymentTransactionStatus.REJECTED,
                message="Missing Inecobank order_id or order_number for status lookup.",
            )
        body: dict[str, str | int] = {"userName": self._username, "password": self._password}
        if pg_order_id:
            body["orderId"] = pg_order_id
        else:
            body["orderNumber"] = cleaned_num
        resp = self._post("/getOrderStatusExtended.do", body)
        if not resp.ok:
            return make_failed_status(
                gateway_order_id=cleaned_num,
                payment_id=pg_order_id,
                message=resp.error,
            )
        return parse_ineco_order_status(resp.data, pg_order_id, cleaned_num)

    def verify_callback(self, payload: Mapping[str, Any]) -> PaymentStatusResult:
        raw = dict(payload)
        pg_order_id = read_str(raw, "orderId", "mdOrder", "orderid", "OrderId")
        order_number = read_str(raw, "orderNumber", "ordernumber")
        return self.get_order_status(order_id=pg_order_id, order_number=order_number)

    def deposit(
        self,
        order_id: str,
        amount: float,
        *,
        gateway_order_id: str = "",
        currency: str = "AMD",
    ) -> PaymentStatusResult:
        pg_order_id = order_id.strip()
        minor = to_minor_units(amount, currency)
        if not self._is_configured() or not pg_order_id or minor is None or minor <= 0:
            return make_failed_status(
                gateway_order_id=gateway_order_id,
                payment_id=pg_order_id,
                message="Invalid Inecobank credentials, order_id, or deposit amount.",
            )
        resp = self._post(
            "/deposit.do",
            {
                "userName": self._username,
                "password": self._password,
                "orderId": pg_order_id,
                "amount": str(minor),
            },
        )
        return self._parse_simple_action(
            resp,
            pg_order_id=pg_order_id,
            gateway_order_id=gateway_order_id,
            amount=amount,
            currency=currency,
            success_status=PaymentTransactionStatus.COMPLETED,
            ok_msg="Pre-authorization deposited.",
            fail_label="deposit",
        )

    def reverse(
        self,
        order_id: str,
        *,
        amount: float | None = None,
        gateway_order_id: str = "",
        currency: str = "AMD",
    ) -> PaymentStatusResult:
        return self._reverse_or_refund("/reverse.do", order_id, amount, gateway_order_id, currency)

    def refund(
        self,
        order_id: str,
        amount: float,
        *,
        gateway_order_id: str = "",
        currency: str = "AMD",
    ) -> PaymentStatusResult:
        return self._reverse_or_refund("/refund.do", order_id, amount, gateway_order_id, currency)

    def _reverse_or_refund(
        self,
        endpoint: str,
        order_id: str,
        amount: float | None,
        gateway_order_id: str,
        currency: str,
    ) -> PaymentStatusResult:
        pg_order_id = order_id.strip()
        if not self._is_configured() or not pg_order_id:
            return make_failed_status(
                gateway_order_id=gateway_order_id,
                payment_id=pg_order_id,
                message=f"Invalid Inecobank credentials or order_id for {endpoint}.",
            )
        body: dict[str, str | int] = {
            "userName": self._username,
            "password": self._password,
            "orderId": pg_order_id,
        }
        if amount is not None:
            minor = to_minor_units(amount, currency)
            if minor is None or minor <= 0:
                return make_failed_status(
                    gateway_order_id=gateway_order_id,
                    payment_id=pg_order_id,
                    message="Refund/reversal amount must be greater than zero.",
                )
            body["amount"] = str(minor)
        elif endpoint == "/refund.do":
            return make_failed_status(
                gateway_order_id=gateway_order_id,
                payment_id=pg_order_id,
                message="Refund amount is required for /refund.do.",
            )
        resp = self._post(endpoint, body)
        return self._parse_simple_action(
            resp,
            pg_order_id=pg_order_id,
            gateway_order_id=gateway_order_id,
            amount=amount,
            currency=currency,
            success_status=PaymentTransactionStatus.REFUNDED,
            ok_msg="Operation succeeded.",
            fail_label=endpoint,
        )


class AsyncInecoClient(_BaseInecoClient):
    """Asynchronous Inecobank Payment Gateway v1.3 REST API client."""

    def __init__(
        self,
        config: InecoConfig,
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

    async def __aenter__(self) -> AsyncInecoClient:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()

    async def _post(self, endpoint: str, params: dict[str, str | int]) -> HttpJsonResult:
        headers, body = self._encode_post(params)
        return await async_request_json(
            self._client,
            "POST",
            f"{self._base_url}{endpoint}",
            headers=headers,
            content=body,
            timeout=self._timeout,
            gateway_label="Inecobank",
        )

    async def register_order(self, checkout: InecoRegisterOrderInput) -> RedirectCheckoutResult:
        endpoint, body, order_number, is_preauth, err = self._prepare_register(checkout)
        if err is not None or body is None:
            return err or RedirectCheckoutResult(ok=False, code="INVALID", message="Invalid input.")
        resp = await self._post(endpoint, body)
        return self._parse_register_response(resp, order_number, is_preauth=is_preauth)

    async def get_order_status(
        self,
        *,
        order_id: str = "",
        order_number: str = "",
    ) -> PaymentStatusResult:
        pg_order_id = order_id.strip()
        cleaned_num = order_number.strip()
        if not self._is_configured():
            return make_failed_status(
                status=PaymentTransactionStatus.REJECTED,
                message="Inecobank credentials are incomplete.",
            )
        if not pg_order_id and not cleaned_num:
            return make_failed_status(
                status=PaymentTransactionStatus.REJECTED,
                message="Missing Inecobank order_id or order_number for status lookup.",
            )
        body: dict[str, str | int] = {"userName": self._username, "password": self._password}
        if pg_order_id:
            body["orderId"] = pg_order_id
        else:
            body["orderNumber"] = cleaned_num
        resp = await self._post("/getOrderStatusExtended.do", body)
        if not resp.ok:
            return make_failed_status(
                gateway_order_id=cleaned_num,
                payment_id=pg_order_id,
                message=resp.error,
            )
        return parse_ineco_order_status(resp.data, pg_order_id, cleaned_num)

    async def verify_callback(self, payload: Mapping[str, Any]) -> PaymentStatusResult:
        raw = dict(payload)
        pg_order_id = read_str(raw, "orderId", "mdOrder", "orderid", "OrderId")
        order_number = read_str(raw, "orderNumber", "ordernumber")
        return await self.get_order_status(order_id=pg_order_id, order_number=order_number)

    async def deposit(
        self,
        order_id: str,
        amount: float,
        *,
        gateway_order_id: str = "",
        currency: str = "AMD",
    ) -> PaymentStatusResult:
        pg_order_id = order_id.strip()
        minor = to_minor_units(amount, currency)
        if not self._is_configured() or not pg_order_id or minor is None or minor <= 0:
            return make_failed_status(
                gateway_order_id=gateway_order_id,
                payment_id=pg_order_id,
                message="Invalid Inecobank credentials, order_id, or deposit amount.",
            )
        resp = await self._post(
            "/deposit.do",
            {
                "userName": self._username,
                "password": self._password,
                "orderId": pg_order_id,
                "amount": str(minor),
            },
        )
        return self._parse_simple_action(
            resp,
            pg_order_id=pg_order_id,
            gateway_order_id=gateway_order_id,
            amount=amount,
            currency=currency,
            success_status=PaymentTransactionStatus.COMPLETED,
            ok_msg="Pre-authorization deposited.",
            fail_label="deposit",
        )

    async def reverse(
        self,
        order_id: str,
        *,
        amount: float | None = None,
        gateway_order_id: str = "",
        currency: str = "AMD",
    ) -> PaymentStatusResult:
        return await self._reverse_or_refund(
            "/reverse.do", order_id, amount, gateway_order_id, currency
        )

    async def refund(
        self,
        order_id: str,
        amount: float,
        *,
        gateway_order_id: str = "",
        currency: str = "AMD",
    ) -> PaymentStatusResult:
        return await self._reverse_or_refund(
            "/refund.do", order_id, amount, gateway_order_id, currency
        )

    async def _reverse_or_refund(
        self,
        endpoint: str,
        order_id: str,
        amount: float | None,
        gateway_order_id: str,
        currency: str,
    ) -> PaymentStatusResult:
        pg_order_id = order_id.strip()
        if not self._is_configured() or not pg_order_id:
            return make_failed_status(
                gateway_order_id=gateway_order_id,
                payment_id=pg_order_id,
                message=f"Invalid Inecobank credentials or order_id for {endpoint}.",
            )
        body: dict[str, str | int] = {
            "userName": self._username,
            "password": self._password,
            "orderId": pg_order_id,
        }
        if amount is not None:
            minor = to_minor_units(amount, currency)
            if minor is None or minor <= 0:
                return make_failed_status(
                    gateway_order_id=gateway_order_id,
                    payment_id=pg_order_id,
                    message="Refund/reversal amount must be greater than zero.",
                )
            body["amount"] = str(minor)
        elif endpoint == "/refund.do":
            return make_failed_status(
                gateway_order_id=gateway_order_id,
                payment_id=pg_order_id,
                message="Refund amount is required for /refund.do.",
            )
        resp = await self._post(endpoint, body)
        return self._parse_simple_action(
            resp,
            pg_order_id=pg_order_id,
            gateway_order_id=gateway_order_id,
            amount=amount,
            currency=currency,
            success_status=PaymentTransactionStatus.REFUNDED,
            ok_msg="Operation succeeded.",
            fail_label=endpoint,
        )

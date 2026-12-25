"""FastShift Wallet Merchant REST API client (sync & async)."""

from __future__ import annotations

import json
import math
import re
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

import httpx

from ._http import (
    HttpJsonResult,
    async_request_json,
    clamp_timeout,
    clean_description,
    is_safe_https_redirect_url,
    normalize_https_base_url,
    request_json,
    timing_safe_equal,
)
from .currency import normalize_currency
from .exceptions import GatewayConfigurationError
from .redactor import REDACTED_PLACEHOLDER
from .types import (
    GatewayEnvironment,
    PaymentStatusResult,
    PaymentTransactionStatus,
    RedirectCheckoutResult,
    make_failed_status,
)

FASTSHIFT_DEFAULT_TEST_URL = "https://test-merchants.fastshift.am/api/en"
FASTSHIFT_DEFAULT_LIVE_URL = "https://merchants.fastshift.am/api/en"
FASTSHIFT_SUPPORTED_CURRENCIES: tuple[str, ...] = ("AMD",)


@dataclass(frozen=True)
class FastshiftConfig:
    """Configuration for FastShift Merchant REST API (redacts bearer_token in repr)."""

    bearer_token: str
    environment: GatewayEnvironment = "test"
    base_url: str | None = None
    timeout: float = 30.0

    def __repr__(self) -> str:
        tok = REDACTED_PLACEHOLDER if self.bearer_token.strip() else ""
        return f"FastshiftConfig(environment={self.environment!r}, bearer_token={tok!r})"


@dataclass(frozen=True)
class FastshiftRegisterOrderInput:
    """Input parameters for `POST /vpos/order/register`."""

    amount: float
    callback_url: str
    currency: str = "AMD"
    description: str | None = None
    order_number: str | None = None


def generate_fastshift_order_number() -> str:
    """Generate an RFC 4122 UUID v4 `order_number` for FastShift Merchant API."""
    return str(uuid.uuid4())


def parse_fastshift_status_response(
    data: Mapping[str, Any],
    expected_order_number: str,
) -> PaymentStatusResult:
    """Parse a FastShift `/vpos/order/status/{order_number}` JSON response."""
    raw_dict = dict(data)
    api_status = (
        raw_dict["status"].strip().upper() if isinstance(raw_dict.get("status"), str) else ""
    )
    data_obj = raw_dict["data"] if isinstance(raw_dict.get("data"), dict) else {}
    order_data = data_obj["order"] if isinstance(data_obj.get("order"), dict) else data_obj

    state = (
        order_data["status"].strip().lower() if isinstance(order_data.get("status"), str) else ""
    )

    amount: float | None = None
    raw_amt = order_data.get("amount")
    if raw_amt is not None and not isinstance(raw_amt, bool):
        amt_str = str(raw_amt).strip().replace(" ", "").replace(",", ".")
        if amt_str:
            try:
                parsed_amt = float(amt_str)
                if math.isfinite(parsed_amt):
                    amount = parsed_amt
            except ValueError:
                amount = None

    tx_id = ""
    if order_data.get("id") is not None:
        tx_id = str(order_data["id"])
    elif order_data.get("transaction_id") is not None:
        tx_id = str(order_data["transaction_id"])

    raw_curr = (
        order_data["currency"].strip().upper()
        if isinstance(order_data.get("currency"), str) and order_data["currency"].strip()
        else "AMD"
    )
    currency = "AMD" if raw_curr == "051" else raw_curr

    if api_status != "OK":
        if "errors" in raw_dict and raw_dict["errors"] is not None:
            err_detail = json.dumps(raw_dict["errors"])
        elif isinstance(raw_dict.get("message"), str):
            err_detail = raw_dict["message"]
        else:
            err_detail = "API error"
        return make_failed_status(
            gateway_order_id=expected_order_number,
            payment_id=expected_order_number,
            response_code=api_status,
            message=f"FastShift status check failed: {err_detail}",
            raw=raw_dict,
        )

    returned_num = order_data.get("order_number")
    if (
        isinstance(returned_num, str)
        and returned_num.strip()
        and not timing_safe_equal(expected_order_number, returned_num.strip())
    ):
        return make_failed_status(
            status=PaymentTransactionStatus.REJECTED,
            gateway_order_id=expected_order_number,
            payment_id=expected_order_number,
            message="FastShift order_number mismatch in status response.",
            raw=raw_dict,
        )

    if not state:
        return make_failed_status(
            gateway_order_id=expected_order_number,
            payment_id=expected_order_number,
            message="FastShift status response did not include an order status.",
            raw=raw_dict,
        )

    if state in ("completed", "paid", "success", "succeeded"):
        status = PaymentTransactionStatus.COMPLETED
        message = f"FastShift payment completed (Order: {expected_order_number})."
    elif state in ("pending", "new", "created", "processing"):
        status = PaymentTransactionStatus.PENDING
        message = f"FastShift payment status is {state}."
    else:
        status = PaymentTransactionStatus.FAILED
        message = f"FastShift payment did not complete (status: {state})."

    return PaymentStatusResult(
        verified=True,
        status=status,
        gateway_order_id=expected_order_number,
        payment_id=expected_order_number,
        rrn=tx_id,
        response_code=state,
        amount=amount,
        currency=currency,
        message=message,
        http_reply="OK",
        http_status=200,
        raw=raw_dict,
    )


_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")


def _is_safe_fastshift_order_number(value: str) -> bool:
    if _CONTROL_CHARS_RE.search(value):
        return False
    cleaned = value.strip()
    if not cleaned:
        return False
    return "." not in cleaned and "/" not in cleaned and "\\" not in cleaned


class _BaseFastshiftClient:
    def __init__(self, config: FastshiftConfig) -> None:
        if _CONTROL_CHARS_RE.search(config.bearer_token):
            raise GatewayConfigurationError(
                "FastShift bearer_token contains invalid control characters."
            )
        default_url = (
            FASTSHIFT_DEFAULT_LIVE_URL
            if config.environment == "live"
            else FASTSHIFT_DEFAULT_TEST_URL
        )
        self._base_url = normalize_https_base_url(config.base_url or default_url, "FastShift")
        self._bearer_token = config.bearer_token.strip()
        self._timeout = clamp_timeout(config.timeout)

    def _prepare_register(
        self,
        checkout: FastshiftRegisterOrderInput,
    ) -> tuple[dict[str, Any] | None, str, RedirectCheckoutResult | None]:
        if not self._bearer_token:
            return (
                None,
                "",
                RedirectCheckoutResult(
                    ok=False,
                    code="NOT_CONFIGURED",
                    message="FastShift bearer_token is required.",
                ),
            )

        currency = normalize_currency(checkout.currency)
        if currency != "AMD":
            return (
                None,
                "",
                RedirectCheckoutResult(
                    ok=False,
                    code="UNSUPPORTED_CURRENCY",
                    message=(
                        f'FastShift only supports AMD currency (received "{checkout.currency}").'
                    ),
                ),
            )

        if (
            isinstance(checkout.amount, bool)
            or not math.isfinite(checkout.amount)
            or checkout.amount <= 0
            or round(checkout.amount) <= 0
        ):
            return (
                None,
                "",
                RedirectCheckoutResult(
                    ok=False,
                    code="INVALID_AMOUNT",
                    message="Payment amount must round to at least 1 AMD.",
                ),
            )

        if checkout.order_number is not None:
            if _CONTROL_CHARS_RE.search(checkout.order_number):
                return (
                    None,
                    "",
                    RedirectCheckoutResult(
                        ok=False,
                        code="INVALID_ORDER_NUMBER",
                        message="FastShift order_number contains invalid control characters.",
                    ),
                )
            trimmed_order = checkout.order_number.strip()
            if trimmed_order:
                if not _is_safe_fastshift_order_number(checkout.order_number):
                    return (
                        None,
                        "",
                        RedirectCheckoutResult(
                            ok=False,
                            code="INVALID_ORDER_NUMBER",
                            message=(
                                'FastShift order_number must not contain ".", "..", "/", "\\", '
                                "or control characters."
                            ),
                        ),
                    )
                order_number = trimmed_order
            else:
                order_number = generate_fastshift_order_number()
        else:
            order_number = generate_fastshift_order_number()
        body = {
            "order_number": order_number,
            "amount": round(checkout.amount),
            "description": clean_description(checkout.description or f"Order {order_number}", 200),
            "callback_url": checkout.callback_url,
        }
        return body, order_number, None

    def _parse_register_response(
        self,
        resp: HttpJsonResult,
        order_number: str,
    ) -> RedirectCheckoutResult:
        if not resp.ok:
            return RedirectCheckoutResult(ok=False, code="HTTP_ERROR", message=resp.error)

        data = resp.data
        api_status = data["status"].strip().upper() if isinstance(data.get("status"), str) else ""
        inner = data["data"] if isinstance(data.get("data"), dict) else {}
        redirect_url = (
            inner["redirect_url"].strip() if isinstance(inner.get("redirect_url"), str) else ""
        )
        order_obj = inner["order"] if isinstance(inner.get("order"), dict) else {}
        returned_num = (
            order_obj["order_number"].strip()
            if isinstance(order_obj.get("order_number"), str) and order_obj["order_number"].strip()
            else order_number
        )

        if api_status != "OK" or not redirect_url:
            if "errors" in data and data["errors"] is not None:
                err_detail = json.dumps(data["errors"])
            elif isinstance(data.get("message"), str):
                err_detail = data["message"]
            else:
                err_detail = "Unknown error"
            return RedirectCheckoutResult(
                ok=False,
                code="REGISTER_FAILED",
                message=f"FastShift order registration failed: {err_detail}",
                raw=data,
            )

        if not is_safe_https_redirect_url(redirect_url):
            return RedirectCheckoutResult(
                ok=False,
                code="INVALID_REDIRECT_URL",
                message="FastShift returned a non-HTTPS or invalid redirect_url.",
                raw=data,
            )

        return RedirectCheckoutResult(
            ok=True,
            redirect_url=redirect_url,
            gateway_order_id=returned_num,
            payment_id=returned_num,
            raw=data,
        )

    def __repr__(self) -> str:
        return (
            f"{self.__class__.__name__}(base_url={self._base_url!r}, "
            f"bearer_token={REDACTED_PLACEHOLDER!r})"
        )


class FastshiftClient(_BaseFastshiftClient):
    """Synchronous FastShift Wallet Merchant REST API client."""

    def __init__(
        self,
        config: FastshiftConfig,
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

    def __enter__(self) -> FastshiftClient:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def register_order(self, checkout: FastshiftRegisterOrderInput) -> RedirectCheckoutResult:
        body, order_number, err = self._prepare_register(checkout)
        if err is not None or body is None:
            return err or RedirectCheckoutResult(ok=False, code="INVALID", message="Invalid input.")
        resp = request_json(
            self._client,
            "POST",
            f"{self._base_url}/vpos/order/register",
            headers={
                "Content-Type": "application/json; charset=UTF-8",
                "Authorization": f"Bearer {self._bearer_token}",
            },
            content=json.dumps(body),
            timeout=self._timeout,
            gateway_label="FastShift",
        )
        return self._parse_register_response(resp, order_number)

    def get_order_status(self, order_number: str) -> PaymentStatusResult:
        if _CONTROL_CHARS_RE.search(order_number):
            return make_failed_status(
                status=PaymentTransactionStatus.REJECTED,
                message="Invalid FastShift order_number containing control characters.",
            )
        cleaned = order_number.strip()
        if not self._bearer_token:
            return make_failed_status(
                status=PaymentTransactionStatus.REJECTED,
                gateway_order_id=cleaned,
                message="FastShift bearer_token is required.",
            )
        if not cleaned:
            return make_failed_status(
                status=PaymentTransactionStatus.REJECTED,
                message="Missing FastShift order_number for status lookup.",
            )
        if not _is_safe_fastshift_order_number(order_number):
            return make_failed_status(
                status=PaymentTransactionStatus.REJECTED,
                gateway_order_id=cleaned,
                message="Invalid FastShift order_number containing unsafe characters.",
            )
        resp = request_json(
            self._client,
            "GET",
            f"{self._base_url}/vpos/order/status/{quote(cleaned, safe='')}",
            headers={"Authorization": f"Bearer {self._bearer_token}"},
            timeout=self._timeout,
            gateway_label="FastShift",
        )
        if not resp.ok:
            return make_failed_status(
                gateway_order_id=cleaned,
                payment_id=cleaned,
                message=resp.error,
            )
        return parse_fastshift_status_response(resp.data, cleaned)

    def verify_callback(self, payload: Mapping[str, Any]) -> PaymentStatusResult:
        raw_order = payload["order_number"] if isinstance(payload.get("order_number"), str) else ""
        if not raw_order.strip() and not _CONTROL_CHARS_RE.search(raw_order):
            return make_failed_status(
                status=PaymentTransactionStatus.REJECTED,
                message="Missing FastShift order_number in callback payload.",
            )
        return self.get_order_status(raw_order)


class AsyncFastshiftClient(_BaseFastshiftClient):
    """Asynchronous FastShift Wallet Merchant REST API client."""

    def __init__(
        self,
        config: FastshiftConfig,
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

    async def __aenter__(self) -> AsyncFastshiftClient:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()

    async def register_order(self, checkout: FastshiftRegisterOrderInput) -> RedirectCheckoutResult:
        body, order_number, err = self._prepare_register(checkout)
        if err is not None or body is None:
            return err or RedirectCheckoutResult(ok=False, code="INVALID", message="Invalid input.")
        resp = await async_request_json(
            self._client,
            "POST",
            f"{self._base_url}/vpos/order/register",
            headers={
                "Content-Type": "application/json; charset=UTF-8",
                "Authorization": f"Bearer {self._bearer_token}",
            },
            content=json.dumps(body),
            timeout=self._timeout,
            gateway_label="FastShift",
        )
        return self._parse_register_response(resp, order_number)

    async def get_order_status(self, order_number: str) -> PaymentStatusResult:
        if _CONTROL_CHARS_RE.search(order_number):
            return make_failed_status(
                status=PaymentTransactionStatus.REJECTED,
                message="Invalid FastShift order_number containing control characters.",
            )
        cleaned = order_number.strip()
        if not self._bearer_token:
            return make_failed_status(
                status=PaymentTransactionStatus.REJECTED,
                gateway_order_id=cleaned,
                message="FastShift bearer_token is required.",
            )
        if not cleaned:
            return make_failed_status(
                status=PaymentTransactionStatus.REJECTED,
                message="Missing FastShift order_number for status lookup.",
            )
        if not _is_safe_fastshift_order_number(order_number):
            return make_failed_status(
                status=PaymentTransactionStatus.REJECTED,
                gateway_order_id=cleaned,
                message="Invalid FastShift order_number containing unsafe characters.",
            )
        resp = await async_request_json(
            self._client,
            "GET",
            f"{self._base_url}/vpos/order/status/{quote(cleaned, safe='')}",
            headers={"Authorization": f"Bearer {self._bearer_token}"},
            timeout=self._timeout,
            gateway_label="FastShift",
        )
        if not resp.ok:
            return make_failed_status(
                gateway_order_id=cleaned,
                payment_id=cleaned,
                message=resp.error,
            )
        return parse_fastshift_status_response(resp.data, cleaned)

    async def verify_callback(self, payload: Mapping[str, Any]) -> PaymentStatusResult:
        raw_order = payload["order_number"] if isinstance(payload.get("order_number"), str) else ""
        if not raw_order.strip() and not _CONTROL_CHARS_RE.search(raw_order):
            return make_failed_status(
                status=PaymentTransactionStatus.REJECTED,
                message="Missing FastShift order_number in callback payload.",
            )
        return await self.get_order_status(raw_order)

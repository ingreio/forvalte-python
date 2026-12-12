"""Thin Forvalte API client over stdlib urllib. Unknown response fields pass through as dicts."""
from __future__ import annotations

import asyncio
import json
import urllib.error
import urllib.request
import uuid
from typing import Any
from urllib.parse import quote


class ForvalteError(Exception):
    """An API refusal (status > 0) or a network failure (status 0, code "network_error")."""

    def __init__(self, status: int, code: str, message: str, request_id: str = "", next_action: str | None = None):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message
        self.request_id, self.next_action = request_id, next_action

    @property
    def retryable(self) -> bool:
        return self.status in (0, 503) or self.next_action == "retry"


class _Transport:
    def __init__(self, base_url: str, api_key: str, user_token: str | None, timeout: float):
        self.base = base_url.rstrip("/")
        self.api_key, self.user_token, self.timeout = api_key, user_token, timeout

    def send(self, method: str, path: str, body: Any = None, *, auth: bool = True, idem: bool | str = False) -> Any:
        headers = {"Accept": "application/json"}
        if auth:
            headers["Authorization"] = f"Bearer {self.api_key}"
            if self.user_token:
                headers["X-Forvalte-User-Token"] = self.user_token
        if idem:
            headers["Idempotency-Key"] = idem if isinstance(idem, str) else str(uuid.uuid4())
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as res:
                text = res.read().decode()
                return json.loads(text) if text else None
        except urllib.error.HTTPError as res:
            with res:
                text = res.read().decode(errors="replace")
            status, req_id = res.code, res.headers.get("X-Request-Id", "")
        except (OSError, ValueError) as e:  # URLError, timeouts, bad JSON on a 2xx
            raise ForvalteError(0, "network_error", str(e), "", "retry") from e
        try:
            err = json.loads(text).get("error") or {}
        except (ValueError, AttributeError):
            err = {}
        raise ForvalteError(
            status, err.get("code") or f"http_{status}", err.get("message") or text or f"HTTP {status}",
            err.get("requestId") or req_id, err.get("nextAction") or ("retry" if status == 503 else None),
        )


def _c(customer_id: str, suffix: str = "") -> str:
    return f"/v1/customers/{quote(customer_id, safe='')}{suffix}"


def _a(app: str, suffix: str) -> str:
    return f"/v1/apps/{quote(app, safe='')}{suffix}"


def _license_fields(expires_at: str | None, capacity: int | None, label: str | None) -> dict:
    return {k: v for k, v in {"expiresAt": expires_at, "capacity": capacity, "label": label}.items() if v is not None}


class ForvalteClient:
    """Synchronous client. The API key selects the app and environment for customer routes.

    ``api_key`` is a server key (``fvt_sec_...``) or, with ``user_token``, a publishable key (``fvt_pub_...``).
    """

    def __init__(self, base_url: str, api_key: str, *, user_token: str | None = None, timeout: float = 30.0):
        self._t = _Transport(base_url, api_key, user_token, timeout)

    def offerings(self) -> dict:
        return self._t.send("GET", "/v1/offerings")

    def identify(self, customer_id: str, *, name: str | None = None, email: str | None = None) -> dict:
        body = {k: v for k, v in (("name", name), ("email", email)) if v is not None}
        return self._t.send("PUT", _c(customer_id), body)

    def get_entitlement(self, customer_id: str) -> dict:
        return self._t.send("GET", _c(customer_id, "/entitlement"))

    def create_checkout(self, customer_id: str, offering_id: str, *, quantity: int | None = None,
                        email: str | None = None, provider: str | None = None) -> dict:
        body: dict[str, Any] = {"offeringId": offering_id}
        if quantity is not None:
            body["quantity"] = quantity
        if email is not None:
            body["email"] = email
        if provider is not None:
            body["provider"] = provider
        return self._t.send("POST", _c(customer_id, "/checkout"), body, idem=True)

    def create_portal(self, customer_id: str) -> dict:
        return self._t.send("POST", _c(customer_id, "/portal"), {}, idem=True)

    def exchange_license(self, app: str, evidence: dict, *, label: str | None = None) -> dict:
        """Public route: the store's signed purchase is the proof, so no API key is sent."""
        body: dict[str, Any] = {"evidence": evidence}
        if label is not None:
            body["label"] = label
        return self._t.send("POST", _a(app, "/licenses/exchange"), body, auth=False)

    def issue_direct_license(self, plan_id: str, *, customer_id: str | None = None, expires_at: str | None = None,
                             capacity: int | None = None, label: str | None = None, idempotency_key: str | None = None) -> dict:
        body = {"planId": plan_id, **_license_fields(expires_at, capacity, label)}
        if customer_id is not None:
            body["customerId"] = customer_id
        return self._t.send("POST", "/v1/licenses", body, idem=idempotency_key or True)

    def extend_license(self, license_id: str, *, expires_at: str | None = None, capacity: int | None = None,
                       label: str | None = None) -> dict:
        return self._t.send("PATCH", f"/v1/licenses/{quote(license_id, safe='')}", _license_fields(expires_at, capacity, label))

    def revoke_license(self, license_id: str) -> dict:
        return self._t.send("DELETE", f"/v1/licenses/{quote(license_id, safe='')}")


class AsyncForvalteClient:
    """Async wrapper: runs each ForvalteClient call in a worker thread."""

    def __init__(self, base_url: str, api_key: str, *, user_token: str | None = None, timeout: float = 30.0):
        self._sync = ForvalteClient(base_url, api_key, user_token=user_token, timeout=timeout)

    async def offerings(self) -> dict:
        return await asyncio.to_thread(self._sync.offerings)

    async def identify(self, customer_id: str, *, name: str | None = None, email: str | None = None) -> dict:
        return await asyncio.to_thread(self._sync.identify, customer_id, name=name, email=email)

    async def get_entitlement(self, customer_id: str) -> dict:
        return await asyncio.to_thread(self._sync.get_entitlement, customer_id)

    async def create_checkout(self, customer_id: str, offering_id: str, *, quantity: int | None = None,
                              email: str | None = None, provider: str | None = None) -> dict:
        return await asyncio.to_thread(self._sync.create_checkout, customer_id, offering_id,
                                       quantity=quantity, email=email, provider=provider)

    async def create_portal(self, customer_id: str) -> dict:
        return await asyncio.to_thread(self._sync.create_portal, customer_id)

    async def exchange_license(self, app: str, evidence: dict, *, label: str | None = None) -> dict:
        return await asyncio.to_thread(self._sync.exchange_license, app, evidence, label=label)

    async def issue_direct_license(self, plan_id: str, *, customer_id: str | None = None, expires_at: str | None = None,
                                   capacity: int | None = None, label: str | None = None, idempotency_key: str | None = None) -> dict:
        return await asyncio.to_thread(self._sync.issue_direct_license, plan_id, customer_id=customer_id,
                                       expires_at=expires_at, capacity=capacity, label=label, idempotency_key=idempotency_key)

    async def extend_license(self, license_id: str, *, expires_at: str | None = None, capacity: int | None = None,
                             label: str | None = None) -> dict:
        return await asyncio.to_thread(self._sync.extend_license, license_id, expires_at=expires_at, capacity=capacity, label=label)

    async def revoke_license(self, license_id: str) -> dict:
        return await asyncio.to_thread(self._sync.revoke_license, license_id)

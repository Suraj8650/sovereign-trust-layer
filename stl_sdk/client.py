"""Fail-closed synchronous client for STL authorization and execution APIs.

The SDK never approves a request and never retries an execution automatically.
"""
from __future__ import annotations

from typing import Any, Mapping
from urllib.parse import urlparse
import secrets

import httpx


class STLAPIError(RuntimeError):
    def __init__(self, message: str, status_code: int | None = None):
        super().__init__(message)
        self.status_code = status_code


class STLAuthorizationDenied(STLAPIError):
    pass


class STLApprovalRequired(STLAPIError):
    def __init__(self, authorization_id: str | None, approval_id: str | None):
        super().__init__("Human approval is required; the SDK will not self-approve.", 409)
        self.authorization_id = authorization_id
        self.approval_id = approval_id


class STLClient:
    """Small API client. Keep credentials in a secret manager/environment."""

    def __init__(
        self,
        base_url: str,
        tenant_api_key: str,
        agent_id: str,
        agent_api_key: str,
        *,
        timeout: float = 10.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        parsed = urlparse(base_url.rstrip("/"))
        loopback = parsed.hostname in {"localhost", "127.0.0.1", "::1"}
        if not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("base_url must be an absolute URL without embedded credentials, query, or fragment")
        if parsed.scheme != "https" and not (loopback and parsed.scheme == "http"):
            raise ValueError("STL requires HTTPS except for loopback development")
        if not tenant_api_key or not agent_id or not agent_api_key:
            raise ValueError("tenant and agent credentials plus agent_id are required")
        if timeout <= 0:
            raise ValueError("timeout must be positive")
        self.base_url = base_url.rstrip("/")
        self._headers = {"X-API-Key": tenant_api_key, "X-Agent-Key": agent_api_key}
        self.agent_id = agent_id
        self._client = httpx.Client(timeout=timeout, follow_redirects=False, transport=transport)

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "STLClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def authorize(
        self,
        *,
        action: str,
        resource: str,
        jurisdiction: str,
        risk_level: str,
        context: str = "",
        action_arguments: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "agent_id": self.agent_id,
            "action": action,
            "resource": resource,
            "jurisdiction": jurisdiction,
            "risk_level": risk_level,
            "context": context,
        }
        if action_arguments is not None:
            payload["action_arguments"] = dict(action_arguments)
        response = self._request("POST", "/v1/authorize", json=payload)
        decision = response.get("decision")
        if decision == "deny":
            raise STLAuthorizationDenied("STL denied this action.", 403)
        if decision == "require_approval":
            raise STLApprovalRequired(response.get("authorization_id"), response.get("approval_id"))
        if decision != "allow" or not response.get("authorization_id"):
            raise STLAPIError("STL returned an invalid or incomplete authorization response.")
        return response

    def execute(
        self,
        authorization_id: str,
        *,
        action_arguments: Mapping[str, Any] | None = None,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        if not authorization_id or "/" in authorization_id:
            raise ValueError("authorization_id is invalid")
        key = idempotency_key or secrets.token_urlsafe(24)
        if not key.strip() or len(key) > 200:
            raise ValueError("idempotency_key must contain 1–200 characters")
        payload = {"action_arguments": dict(action_arguments or {})}
        # No automatic retries: callers must consciously reuse the same key if
        # they need to resolve an ambiguous network outcome.
        return self._request(
            "POST",
            "/v1/execute/" + authorization_id,
            json=payload,
            headers={"Idempotency-Key": key},
        )

    def _request(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        headers = {**self._headers, **kwargs.pop("headers", {})}
        try:
            response = self._client.request(
                method, self.base_url + path, headers=headers, **kwargs
            )
            response.raise_for_status()
            value = response.json()
            if not isinstance(value, dict):
                raise STLAPIError("STL returned a non-object response.", response.status_code)
            return value
        except httpx.HTTPStatusError as exc:
            raise STLAPIError(
                "STL request failed with HTTP " + str(exc.response.status_code),
                exc.response.status_code,
            ) from exc
        except (httpx.TimeoutException, httpx.NetworkError) as exc:
            raise STLAPIError("STL gateway could not be reached; execution outcome may be unknown.") from exc
        except ValueError as exc:
            if isinstance(exc, STLAPIError):
                raise
            raise STLAPIError("STL returned invalid JSON.") from exc

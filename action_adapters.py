"""Fail-closed action adapter contracts for the Sovereign Trust Gateway.

Only the simulation adapter is registered by default. Real-world adapters must
be explicitly implemented, tenant-scoped, idempotent, and backed by a secure
credential provider before they are registered.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Protocol


class AdapterExecutionError(RuntimeError):
    """Raised when an action has no safe adapter or an adapter fails."""


@dataclass(frozen=True)
class ActionExecutionContext:
    tenant_id: str
    agent_id: str
    execution_id: str
    action: str
    resource: str
    jurisdiction: str
    risk_level: str
    action_arguments: Mapping[str, Any]
    idempotency_key: str
    request_digest: str


class ActionAdapter(Protocol):
    def execute(self, context: ActionExecutionContext) -> dict[str, Any]:
        """Execute one previously authorized action."""


class SimulationEmailAdapter:
    """Safe default: records an accepted simulation and sends no email."""

    def execute(self, context: ActionExecutionContext) -> dict[str, Any]:
        if context.action != "send_email":
            raise AdapterExecutionError("unsupported_action")
        return {
            "mode": "simulation",
            "action": context.action,
            "accepted": True,
            "side_effect_performed": False,
            "message": "Simulation completed. No email was sent.",
        }


class AdapterRegistry:
    """Explicit action-to-adapter registry; unknown actions fail closed."""

    def __init__(self) -> None:
        self._adapters: dict[str, ActionAdapter] = {}

    def register(self, action: str, adapter: ActionAdapter) -> None:
        if not isinstance(action, str) or not action.strip():
            raise ValueError("Action name must be non-empty")
        if action in self._adapters:
            raise ValueError("An adapter is already registered for this action")
        if not callable(getattr(adapter, "execute", None)):
            raise TypeError("Adapter must provide execute(context)")
        self._adapters[action] = adapter

    def get(self, action: str) -> ActionAdapter:
        try:
            return self._adapters[action]
        except KeyError as exc:
            raise AdapterExecutionError("adapter_not_configured") from exc

    def registered_actions(self) -> tuple[str, ...]:
        return tuple(sorted(self._adapters))


def build_default_registry() -> AdapterRegistry:
    registry = AdapterRegistry()
    registry.register("send_email", SimulationEmailAdapter())
    return registry


ACTION_ADAPTERS = build_default_registry()


def get_action_adapter(action: str) -> ActionAdapter:
    return ACTION_ADAPTERS.get(action)

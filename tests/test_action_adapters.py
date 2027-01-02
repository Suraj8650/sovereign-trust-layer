import pytest

from action_adapters import (
    ActionExecutionContext,
    AdapterExecutionError,
    AdapterRegistry,
    SimulationEmailAdapter,
    build_default_registry,
)


def context(action="send_email"):
    return ActionExecutionContext(
        tenant_id="tenant-a",
        agent_id="agent-a",
        execution_id="execution-a",
        action=action,
        resource="email:alice@example.test",
        jurisdiction="IN-DPDP",
        risk_level="low",
        action_arguments={"recipient": "alice@example.test"},
        idempotency_key="stable-operation-001",
        request_digest="digest",
    )


def test_default_registry_is_simulation_only():
    registry = build_default_registry()
    assert registry.registered_actions() == ("send_email",)
    result = registry.get("send_email").execute(context())
    assert result["mode"] == "simulation"
    assert result["accepted"] is True
    assert result["side_effect_performed"] is False
    assert "No email was sent" in result["message"]


def test_unknown_action_fails_closed():
    registry = build_default_registry()
    with pytest.raises(AdapterExecutionError):
        registry.get("transfer_funds")


def test_adapter_registry_rejects_duplicate_action():
    registry = AdapterRegistry()
    registry.register("send_email", SimulationEmailAdapter())
    with pytest.raises(ValueError):
        registry.register("send_email", SimulationEmailAdapter())


def test_adapter_registry_requires_execute_contract():
    registry = AdapterRegistry()
    with pytest.raises(TypeError):
        registry.register("send_email", object())


def test_simulation_adapter_rejects_action_mismatch():
    with pytest.raises(AdapterExecutionError):
        SimulationEmailAdapter().execute(context(action="delete_database"))

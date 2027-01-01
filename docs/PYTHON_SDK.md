# STL Python SDK (alpha)

The repository contains an installable Python distribution for the Sovereign Trust Layer gateway. It provides an API client for agent authorization and execution; it does not replace gateway policy enforcement.

## Install from source

The package is not yet published to PyPI. Install from the staging branch:

```bash
python -m pip install "sovereign-trust-layer-sdk @ git+https://github.com/Suraj8650/sovereign-trust-layer.git@mission-021-render-staging-infrastructure"
```

For local development and SDK tests:

```bash
python -m pip install -e ".[test]"
python -m pytest -q tests/test_stl_sdk.py
```

## Configure credentials

Supply credentials through a runtime secret manager or environment. Never place tenant or agent credentials in source control, logs, notebooks, or client-side browser code.

```bash
export STL_URL="https://<your-stl-gateway>"
export STL_TENANT_API_KEY="<tenant-api-key>"
export STL_AGENT_ID="<registered-agent-id>"
export STL_AGENT_API_KEY="<agent-api-key>"
```

## Authorize, then execute

```python
import os
from stl_sdk import STLClient, STLApprovalRequired, STLAuthorizationDenied

arguments = {"record_id": "customer-record-123", "operation": "read"}

with STLClient(
    base_url=os.environ["STL_URL"],
    tenant_api_key=os.environ["STL_TENANT_API_KEY"],
    agent_id=os.environ["STL_AGENT_ID"],
    agent_api_key=os.environ["STL_AGENT_API_KEY"],
) as stl:
    try:
        authorization = stl.authorize(
            action="records.read",
            resource="record:customer-record-123",
            jurisdiction="IN-DPDP",
            risk_level="low",
            action_arguments=arguments,
        )
    except STLApprovalRequired as pending:
        # Stop. A separately authenticated human approval workflow is required.
        print("Approval required:", pending.approval_id)
    except STLAuthorizationDenied:
        print("Action denied by STL")
    else:
        result = stl.execute(
            authorization["authorization_id"],
            action_arguments=arguments,
            idempotency_key="caller-generated-stable-operation-id",
        )
        print(result)
```

The action and arguments supplied to `execute` must match the request that was authorized. The gateway independently verifies the canonical argument digest, agent identity, tenant, current policy, approval state, expiry, revocation and idempotency before it reserves execution.

## Safety properties

- HTTPS is mandatory except for localhost/loopback development.
- Redirects are not followed.
- Credentials are sent only to the configured gateway origin.
- Approval-required and denied decisions stop the SDK flow; the SDK never self-approves.
- Execution calls are never automatically retried. For an ambiguous network outcome, reconcile with the same idempotency key; do not create a new key.
- Authorization identifiers are validated as UUIDs before they are placed in an execution URL.
- Gateway authorization remains authoritative. The SDK cannot override policy or approval decisions.

## Release status and gateway boundary

This is an alpha source distribution, not a published PyPI release and not an independently audited package. SDK CI runs contract and safety tests, but hosted SDK-to-gateway integration still needs verification.

**Important:** the current gateway action executor is simulation-only. A successful execution response currently records a simulated result and does not perform a real external tool side effect. Do not use this release to send real email, move money, modify production records, or trigger other consequential external actions. Real tool adapters, per-tenant connector credentials, adapter-specific idempotency and operational controls are required before those workflows can be enabled.
# STL Python SDK (preview)

The repository now includes a lightweight synchronous Python client in `stl_sdk/`. It is a preview integration surface, not a separately published PyPI package.

## Install dependencies

```bash
pip install -r requirements.txt
```

## Authorize, then execute

```python
import os
from stl_sdk import STLClient, STLApprovalRequired, STLAuthorizationDenied

with STLClient(
    base_url=os.environ["STL_URL"],
    tenant_api_key=os.environ["STL_TENANT_API_KEY"],
    agent_id=os.environ["STL_AGENT_ID"],
    agent_api_key=os.environ["STL_AGENT_API_KEY"],
) as stl:
    try:
        authorization = stl.authorize(
            action="send_email",
            resource="email:alice@example.test",
            jurisdiction="IN-DPDP",
            risk_level="low",
            action_arguments={"subject": "Hello", "body": "Synthetic demo"},
        )
    except STLApprovalRequired as pending:
        print("Human approval required:", pending.approval_id)
        # Stop here. A separate trusted human workflow must approve.
    except STLAuthorizationDenied:
        print("Action denied")
    else:
        result = stl.execute(
            authorization["authorization_id"],
            action_arguments={"subject": "Hello", "body": "Synthetic demo"},
        )
        print(result)
```

## Safety contract

- HTTPS is required except for localhost development.
- Credentials are accepted at runtime and must be held in a secret manager; never commit them.
- The SDK does not approve requests or execute when approval is required.
- The SDK does not automatically retry execution. If a network outcome is ambiguous, resolve it using the same caller-controlled idempotency key; do not mint a new key blindly.
- The gateway remains the authority for identity, policy, approval, expiry, revocation and execution decisions.
- The gateway's current demo executor may be simulation-only. A successful SDK call is not evidence that a real external side effect occurred.

## Preview limitations

This SDK is source-distributed in the repository and has not yet been published, versioned or independently audited as a package. API compatibility follows the gateway version deployed by the customer.

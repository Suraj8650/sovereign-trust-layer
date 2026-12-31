# MCP demo integration

The isolated MCP email sandbox example is in
[examples/mcp-email-sandbox](examples/mcp-email-sandbox/README.md).

It connects an MCP tool adapter to the gateway's action authorization,
approval and execution APIs, then writes only to a local synthetic mailbox.
No SMTP provider or real recipient is contacted. See the example README for
setup, agent registration, allow/deny/approval/revocation and replay steps.

The gateway executor still reports simulation mode; the adapter performs the
synthetic mailbox write only after the gateway's execution endpoint succeeds.
This is a controlled integration demonstration, not production email delivery.

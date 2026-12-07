# MCP Security documentation

Security and Authorization support for the Model Context Protocol (MCP) in Spring AI.

## Reference

| Version          | Spring AI    | Documentation              |
|------------------|--------------|----------------------------|
| 0.2.0 (upcoming) | 2.1.x        | [0.2.0](0.2.0/README.md)   |
| 0.1.15 (current) | 2.0.x, 2.1.x | [0.1.15](0.1.15/README.md) |
| 0.0.6            | 1.1.x        | [0.0.6](0.0.6/README.md)   |

Current version (0.1.15), by module:

- [MCP Server Security](0.1.15/mcp-server.md): secure MCP servers with OAuth 2.0 or API keys.
- [MCP Client Security](0.1.15/mcp-client.md): OAuth 2.0 for MCP clients, with Dynamic Client
  Registration (DCR) and Client ID Metadata Documents (CIMD).
- [Authorization Server](0.1.15/authorization-server.md): add MCP support to Spring Authorization Server.
- [Integrations](0.1.15/README.md#integrations): Cursor, Claude Code, MCP inspector.

## Guides

- [Migration guide](migration.md): upgrading from 0.1.15 to 0.2.0.

## Samples

See [samples](../samples/README.md) for runnable examples.

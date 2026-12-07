# MCP Security

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Java Version](https://img.shields.io/badge/Java-17%2B-orange)](https://www.oracle.com/java/technologies/javase/jdk17-archive-downloads.html)

Security and Authorization support for Model Context Protocol in Spring AI.

This repository provides
[Authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) support for
Spring AI integrations with the Model Context Protocol (MCP). It covers both MCP Clients, MCP Servers, and Spring
Authorization Server.

The project enables developers to:

- Secure MCP servers with OAuth 2.0 authentication
- Configure MCP clients with OAuth 2.0 authorization flows
- Set up authorization servers specifically designed for MCP workflows
- Implement fine-grained access control for MCP tools and resources

## Compatibility

| `mcp-security`   | Spring AI    | Documentation                   |
|------------------|--------------|---------------------------------|
| 0.2.0 (upcoming) | 2.1.x        | [0.2.0](docs/0.2.0/README.md)   |
| 0.1.15 (current) | 2.0.x, 2.1.x | [0.1.15](docs/0.1.15/README.md) |
| 0.0.6            | 1.1.x        | [0.0.6](docs/0.0.6/README.md)   |

## Modules

- `mcp-server-security`, `mcp-server-security-spring-boot`: OAuth 2.0 and API-key security for MCP servers.
- `mcp-client-security`, `mcp-client-security-spring-boot`: OAuth 2.0 authorization for MCP clients.
- `mcp-authorization-server`, `mcp-authorization-server-spring-boot`: MCP support for Spring Authorization Server.

## Documentation

- [Documentation](docs/README.md): setup and usage of each module, for each version.
- [Migration guide](docs/migration.md): upgrading from 0.1.15 to 0.2.0.

## Samples

The `samples` directory contains samples for these libraries.
A [README.md](samples/README.md) contains instructions for running those samples.

A special directory is `samples/integration-tests`, which contains integration tests for all the submodules in this
project.

## Contributing

Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening an issue or a pull request. We only accept pull requests
for issues assigned to their author, and we do not accept issues or pull requests driven only by an AI agent.

## License

This project is licensed under the Apache License 2.0 - see the [LICENSE](LICENSE) file for details.

---

**Note:** This is a community-driven project and is not officially endorsed by Spring AI or the MCP project.

# MCP Security 0.2.0

> 0.2.0 is not released yet. For the current version, see [0.1.15](../0.1.15/README.md). To upgrade, see the
> [migration guide](../migration.md).

Versions 0.2.x of `mcp-security` require Spring AI 2.1.x.

## Documentation

- [MCP Server Security](mcp-server.md)
- [MCP Client Security](mcp-client.md)
- [Authorization Server](authorization-server.md)

## Overview

This repository provides
[Authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) support for
Spring AI integrations with the Model Context Protocol (MCP). It covers both MCP Clients, MCP Servers, and Spring
Authorization Server.

The project enables developers to:

- Secure MCP servers with OAuth 2.0 authentication
- Configure MCP clients with OAuth 2.0 authorization flows
- Set up authorization servers specifically designed for MCP workflows
- Implement fine-grained access control for MCP tools and resources

## Integrations

This is a work-in-progress, but with `mcp-server-security`, and a supporting `mcp-authorization-server`, you should be
able to integrate with Cursor, Claude Code, and the MCP inspector.

Note: if you use the MCP Inspector you may need to turn off CSRF and CORS protection.

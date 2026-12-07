# MCP Security 0.0.6

Security and Authorization support for Model Context Protocol in Spring AI.

> ⚠️ This project only works with Spring AI's 1.1.x branch.

## Documentation

- [MCP Server Security](mcp-server.md)
- [MCP Client Security](mcp-client.md)
- [Authorization Server](authorization-server.md)

## Overview

This repository provides
[Authorization](https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization) support for
Spring AI integrations with the Model Context Protocol (MCP). It covers both MCP Clients, MCP Servers, and Spring
Authorization Server.

The project enables developers to:

- Secure MCP servers with OAuth 2.0 authentication
- Configure MCP clients with OAuth 2.0 authorization flows
- Set up authorization servers specifically designed for MCP workflows
- Implement fine-grained access control for MCP tools and resources

## Samples

The `samples` directory contains samples for these libraries.
A [README.md](https://github.com/spring-ai-community/mcp-security/tree/v0.0.6/samples) contains instructions for running
those samples.

A special directory is `samples/integration-tests`, which contains integration tests for all the submodules in this
project.

## Integrations

This is a work-in-progress, but with `mcp-server-security`, and a supporting `mcp-authorization-server`, you should be
able to integrate with Cursor, Claude Code, and the MCP inspector.

Note: if you use the MCP Inspector you may need to turn off CSRF and CORS protection.

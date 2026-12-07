# Contributing to MCP Security

Thank you for your interest in contributing to MCP Security!
This document outlines how to contribute to this project.

## Before you start

> [!IMPORTANT]
> **The most useful contribution is a good issue.** We only accept pull requests for issues that a maintainer has
> assigned to their author. We make no guarantees for unsolicited pull requests: they may be closed without review.

### Why issues rather than pull requests

Reviewing a pull request properly takes time. When an issue is well described, it is usually quicker for a maintainer
to write a fix that fits the codebase than to review and reshape someone else's.

What we can't produce ourselves is your context: what you were doing, what you expected, a minimal reproduction, and
the versions of `mcp-security`, Spring AI and Spring Boot you use. That is what a good issue carries, so that is what
we ask for first.

### How pull requests get in

A pull request from someone outside the maintainer team is considered when both of these hold:

1. Its description links an open issue in this repository with `Fixes #123` (or `Closes`, `Resolves`).
2. A maintainer has assigned that issue to you.

Whether to assign an issue, and to whom, is a maintainer call, and it depends on our capacity at the time as much as
on the change itself. Comments that only ask to be assigned don't factor into it, so please skip those. What does help
is engaging with the issue itself: confirming the reproduction, asking about the intended behavior, or briefly
describing the approach you'd take. If you reported the issue and would like to fix it yourself, say so in the issue.

This applies to small fixes like typos too; for those, an issue pointing at the problem is all we need.

## AI agents

**We do not accept issues or pull requests driven only by an AI agent.** Every contribution needs a human behind it,
with a specific use-case or problem.

You may use AI tools, but you remain accountable for what you submit: read it, understand it, and be ready to discuss
it yourself. Describe your own use case, not general considerations an agent found by scanning the code. There is
little value for maintainers in chatting with someone else's agent over GitHub: we can run our own agents locally.

Contributions and comments from GitHub accounts controlled by autonomous AI bots are forbidden.

## Reporting issues

Please create an issue in the repository if you discover a bug or would like to propose an enhancement. Bug reports
should have a reproducer in the form of a code sample or a repository attached that the maintainers can work with to
address the problem.

## Making changes

Once an issue is assigned to you:

1. Fork the repository and create a branch from `main`.
2. Make your changes. Add or update tests, and update the [documentation](docs/README.md) when behavior changes.
3. Format the code, then run the tests (requires Java 17+):

```bash
./mvnw spring-javaformat:apply
./mvnw test
```

4. Sign off your commits with the [Developer Certificate of Origin](https://developercertificate.org/):
   `git commit -s`. Prefix commit messages with the module they touch, e.g. `mcp-client: ...`, `mcp-server: ...`,
   `authorization-server: ...`, or `all: ...`.
5. Submit a pull request to `main` that links the assigned issue. CI runs `mvn verify` on every pull request.
6. For any follow-up work, please add new commits instead of force-pushing. This allows the reviewer to focus on
   incremental changes instead of having to restart the review process.

## License

By contributing, you agree that your contributions will be licensed under the Apache License 2.0.

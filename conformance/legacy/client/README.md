# Legacy MCP client conformance

A conformance client for the authorization part of MCP 2025-11-25 ("legacy" protocol), built on the MCP Java SDK's
`HttpClientStreamableHttpTransport` and `mcp-client-security`. It is a Spring Boot web application, started once per
scenario by the [MCP conformance suite](https://github.com/modelcontextprotocol/conformance).

Ported from the MCP Java SDK's `conformance-tests/client-spring-http-client`.

- `DefaultConfiguration`: authorization code scenarios. An HTTP client that keeps cookies and follows redirects visits
  the web application, which calls the MCP server as a signed-in user. The OAuth2 client is registered ahead of time in
  `auth/pre-registration`, with CIMD in `auth/basic-cimd`, and with Dynamic Client Registration otherwise.
- `ClientCredentialsConfiguration`: `auth/client-credentials-basic`, with the client credentials grant and no user.

## Running

Requires Node.js. From the root of the repository, build and run all scenarios, one by one:

```bash
./mvnw clean verify -Pconformance -DskipTests -pl conformance/legacy/client -am
```

Once built, run scenarios without building again:

```bash
# All scenarios
./mvnw exec:exec@conformance -pl conformance/legacy/client

# Some scenarios
./mvnw exec:exec@conformance -pl conformance/legacy/client -Dscenario=auth/metadata-default
./mvnw exec:exec@conformance -pl conformance/legacy/client -Dscenario="auth/basic-cimd auth/scope-step-up"
```

The build fails when a scenario fails. The output of each scenario is in `target/conformance`.

## Results

All 26 scenarios pass.

Required for 2025-11-25:

```
auth/metadata-default
auth/metadata-var1
auth/metadata-var2
auth/metadata-var3
auth/basic-cimd
auth/scope-from-www-authenticate
auth/scope-from-scopes-supported
auth/scope-omitted-when-undefined
auth/scope-step-up
auth/scope-retry-limit
auth/token-endpoint-auth-basic
auth/token-endpoint-auth-post
auth/token-endpoint-auth-none
auth/pre-registration
```

Extension, not part of the 2025-11-25 spec:

```
auth/client-credentials-basic
```

Introduced in 2026-07-28. They are not required for 2025-11-25, but `mcp-client-security` supports them with both
protocols:

```
auth/resource-mismatch
auth/offline-access-scope
auth/offline-access-not-supported
auth/authorization-server-migration
auth/iss-supported
auth/iss-not-advertised
auth/iss-supported-missing
auth/iss-wrong-issuer
auth/iss-unexpected
auth/iss-normalized
auth/metadata-issuer-mismatch
```

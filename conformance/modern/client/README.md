# Modern MCP client conformance

A conformance client for the authorization part of MCP 2026-07-28 ("modern" protocol), built on the modern synchronous MCP client
(`io.modelcontextprotocol.modern.client`) and the OAuth2 hooks of `mcp-client-security`
(`org.springaicommunity.mcp.security.client.sync.oauth2.http.client.modern`). It is a Spring Boot web application,
started once per scenario by the [MCP conformance suite](https://github.com/modelcontextprotocol/conformance).

The OAuth2 support comes from the auto-configuration in `mcp-client-security-spring-boot`. The configuration classes only
add what is specific to a scenario:

- `DefaultConfiguration`: authorization code scenarios. An HTTP client that keeps cookies and follows redirects visits
  the web application, which calls the MCP server as a signed-in user. The OAuth2 client is registered ahead of time in
  `auth/pre-registration`. Otherwise, it is registered with CIMD when the authorization server supports it, and with
  Dynamic Client Registration when it does not.
- `ClientCredentialsConfiguration`: `auth/client-credentials-*`, with the client credentials grant and no user.
- `JwtBearerConfiguration`: `auth/wif-jwt-bearer` and `auth/enterprise-managed-authorization`, with the `jwt-bearer`
  grant.

## Running

Requires Node.js. From the root of the repository, build and run all scenarios, one by one:

```bash
./mvnw clean verify -Pconformance -DskipTests -pl conformance/modern/client -am
```

Once built, run scenarios without building again:

```bash
# All scenarios
./mvnw exec:exec@conformance -pl conformance/modern/client

# Some scenarios
./mvnw exec:exec@conformance -pl conformance/modern/client -Dscenario=auth/metadata-default
./mvnw exec:exec@conformance -pl conformance/modern/client -Dscenario="auth/basic-cimd auth/scope-step-up"
```

The build fails when a scenario fails. The output of each scenario is in `target/conformance`.

## Results

29 of the suite's 31 authorization scenarios pass, and run by default. Scenarios without authorization are not covered:
they test the MCP Java SDK, not `mcp-client-security`.

Required for 2026-07-28:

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

Extensions, not part of the 2026-07-28 spec:

```
auth/client-credentials-basic
auth/client-credentials-jwt
auth/enterprise-managed-authorization
auth/wif-jwt-bearer
```

Not run by default, because they fail: DPoP is not implemented.

```
auth/dpop
auth/dpop-nonce
```

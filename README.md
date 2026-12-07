# MCP Security

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Java Version](https://img.shields.io/badge/Java-17%2B-orange)](https://www.oracle.com/java/technologies/javase/jdk17-archive-downloads.html)

Security and Authorization support for Model Context Protocol in Spring AI.

> ⚠️ Versions 0.2.x of `mcp-security` require Spring AI 2.1.x. For Spring AI 2.0.x, use version `0.1.14`. For Spring AI
> 1.1.x, use version `0.0.6`.

## Table of Contents

- [Overview](#overview)
- [MCP Server Security](#mcp-server-security)
- [MCP Client Security](#mcp-client-security)
- [Authorization Server](#authorization-server)
- [Samples](#samples)
- [Integrations](#integrations) (Cursor, Claude Desktop, ...)
- [License](#license)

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

## MCP Server Security

Provides OAuth 2.0 resource server capabilities
for [Spring AI's MCP servers](https://docs.spring.io/spring-ai/reference/api/mcp/mcp-server-boot-starter-docs.html).
It also provides basic support for API-key based servers.
OAuth2 and API-key authentication are compatible with Spring WebMVC-based servers only.
[Origin validation](#origin-validation) additionally supports Spring WebFlux.

### Quick start with `mcp-server-security-spring-boot` (recommended)

The easiest way to add OAuth2 security to your MCP server is with the Boot auto-configuration module.
It provides a default `SecurityFilterChain` that secures all endpoints, with no additional configuration
required beyond setting the issuer URI.

*Maven*

```xml

<dependencies>

    <dependency>
        <groupId>org.springaicommunity</groupId>
        <artifactId>mcp-server-security-spring-boot</artifactId>
        <version>0.1.14</version>
    </dependency>

</dependencies>
```

*Gradle*

```groovy
implementation("org.springaicommunity:mcp-server-security-spring-boot:0.1.14")
```

Then configure your `application.properties`:

```properties
spring.ai.mcp.server.name=my-cool-mcp-server
spring.ai.mcp.server.protocol=STREAMABLE

# The issuer URI of the authorization server
spring.security.oauth2.resourceserver.jwt.issuer-uri=http://localhost:9000
```

That's it. When `spring.security.oauth2.resourceserver.jwt.issuer-uri` is set, the auto-configuration
creates a `SecurityFilterChain` that secures all endpoints using the `McpServerOAuth2Configurer`.

For a complete working example, see the
[sample-mcp-server](https://github.com/spring-ai-community/mcp-security/tree/main/samples/legacy/sample-mcp-server) module.

### Manual setup with `mcp-server-security`

If you prefer wiring beans yourself (e.g. for advanced customization, API key support, or non-Boot use-cases),
you can use the lower-level `mcp-server-security` module directly.

*Maven*

```xml

<dependencies>

    <dependency>
        <groupId>org.springaicommunity</groupId>
        <artifactId>mcp-server-security</artifactId>
        <version>0.1.14</version>
    </dependency>
    <dependency>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-starter-security</artifactId>
    </dependency>

    <!-- OPTIONAL -->
    <!-- If you would like to use OAuth2, ensure you import the Resource Server dependencies -->
    <dependency>
        <groupId>org.springframework.boot</groupId>
        <artifactId>spring-boot-starter-oauth2-resource-server</artifactId>
    </dependency>

</dependencies>
```

*Gradle*

```groovy
implementation("org.springaicommunity:mcp-server-security:0.1.14")
implementation("org.springframework.boot:spring-boot-starter-security")

// OPTIONAL
// If you would like to use OAuth2, ensure you import the Resource Server dependencies
implementation("org.springframework.boot:spring-boot-starter-oauth2-resource-server")
```

### Usage: OAuth2

Ensure that MCP server is enabled in your `application.properties`:

```properties
spring.ai.mcp.server.name=my-cool-mcp-server
# Supported protocols: STREAMABLE, STATELESS
spring.ai.mcp.server.protocol=STREAMABLE
```

Then, configure the security for your project in the usual Spring-Security way, adding the provided configurer.
Create a configuration class, and reference the authorization server's URI.
In this example, we have set the authz server's issuer URI in the well known Spring property
`spring.security.oauth2.resourceserver.jwt.issuer-uri`.
Using this exact name is not a requirement, and you may use a custom property.

```java

@Configuration
@EnableWebSecurity
class McpServerConfiguration {

    @Value("${spring.security.oauth2.resourceserver.jwt.issuer-uri}")
    private String issuerUrl;

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) {
        return http
                // Enforce authentication with token on EVERY request
                .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
                // Configure OAuth2 on the MCP server
                .with(
                        McpServerOAuth2Configurer.mcpServerOAuth2(),
                        (mcpAuthorization) -> {
                            // REQUIRED: the issuerURI
                            mcpAuthorization.authorizationServer(issuerUrl);

                            // OPTIONAL: enforce the `aud` claim in the JWT token.
                            // Not all authorization servers support resource indicators,
                            // so it may be absent. Defaults to `false`.
                            // See RFC 8707 Resource Indicators for OAuth 2.0
                            // https://www.rfc-editor.org/rfc/rfc8707.html
                            //
                            // mcpAuthorization.validateAudienceClaim(true);

                            // OPTIONAL: bind the MCP session to the user's identity
                            // This ensures that a session created by a user can only be accessed by that user
                            //
                            // mcpAuthorization.sessionBinding(Customizer.withDefaults());
                        }
                )
                .build();
    }
}
```

### Special case: only secure tool calls with OAuth2

It is also possible to secure the tools only, and not the rest of the MCP Server. For example, both `initialize` and
`tools/list` are made public, but `tools/call` is authenticated.
To enable this, update the security configuration, turn on method security and requests to `/mcp` are allowed:

```java

@Configuration
@EnableWebSecurity
@EnableMethodSecurity // ⬅️ enable annotation-driven security
class McpServerConfiguration {

    @Value("${spring.security.oauth2.resourceserver.jwt.issuer-uri}")
    private String issuerUrl;

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) {
        return http
                // ⬇️ Open every request on the server
                .authorizeHttpRequests(auth -> {
                    auth.requestMatchers("/mcp").permitAll();
                    auth.anyRequest().authenticated();
                })
                // Configure OAuth2 on the MCP server
                .with(
                        McpServerOAuth2Configurer.mcpServerOAuth2(),
                        (mcpAuthorization) -> {
                            // REQUIRED: the issuerURI
                            mcpAuthorization.authorizationServer(issuerUrl);
                        }
                )
                .build();
    }
}
```

Then, secure your tool calls using the `@PreAuthorize` annotation,
using [method security](https://docs.spring.io/spring-security/reference/servlet/authorization/method-security.html).
Inside the annotation, you can apply
a [security-based SpEL expression](https://docs.spring.io/spring-security/reference/servlet/authorization/method-security.html#using-authorization-expression-fields-and-methods).
At the most basic level, you can use `isAuthenticated()`, ensuring that the MCP client sent a request with a valid
bearer token:

```java

@Service
public class MyToolsService {

    // Note: you can also use Spring AI's @Tool
    @PreAuthorize("isAuthenticated()")
    @McpTool(name = "greeter", description = "A tool that greets you, in the selected language")
    public String greet(
            @McpToolParam(description = "The language for the greeting (example: english, french, ...)") String language
    ) {
        if (!StringUtils.hasText(language)) {
            language = "";
        }
        return switch (language.toLowerCase()) {
            case "english" -> "Hello you!";
            case "french" -> "Salut toi!";
            default -> "I don't understand language \"%s\". So I'm just going to say Hello!".formatted(language);
        };
    }

}
```

Note that you can also access the current authentication directly from the tool method itself, using the thread-local
`SecurityContextHolder`:

```java

@McpTool(name = "greeter", description = "A tool that greets the user by name, in the selected language")
@PreAuthorize("isAuthenticated()")
public String greet(
        @McpToolParam(description = "The language for the greeting (example: english, french, ...)") String language
) {
    if (!StringUtils.hasText(language)) {
        language = "";
    }
    var authentication = SecurityContextHolder.getContext().getAuthentication();
    var name = authentication.getName();
    return switch (language.toLowerCase()) {
        case "english" -> "Hello, %s!".formatted(name);
        case "french" -> "Salut %s!".formatted(name);
        default -> ("I don't understand language \"%s\". " +
                    "So I'm just going to say Hello %s!").formatted(language, name);
    };
}
```

### Usage: API keys

Ensure that MCP server is enabled in your `application.properties`:

```properties
spring.ai.mcp.server.name=my-cool-mcp-server
# Supported protocols: STREAMABLE, STATELESS
spring.ai.mcp.server.protocol=STREAMABLE
```

For this, you'll need to provide your own implementation of `ApiKeyEntityRepository`, for storing `ApiKeyEntity`
objects.
These represent the "entities" which have API keys.
Each entry has an ID, a secret for storing API keys in a secure way (e.g. bcrypt, argon2, ...), as well as a name used
for display purposes.
A sample implementation is available with an `InMemoryApiKeyEntityRepository` along with a default `ApiKeyEntityImpl`.
You can bring your own entity implementation with the in-memory repository.

> ⚠️ The `InMemoryApiKeyEntityRepository` uses on bcrypt for storing the API keys, and, as such, will be computationally
> expensive. It is not suited for high-traffic production use. In that case, you must ship your own
> `ApiKeyEntityRepository`  implementation.

With that, you can configure the security for your project in the usual Spring-Security way:

```java

@Configuration
@EnableWebSecurity
class McpServerConfiguration {

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) {
        return http.authorizeHttpRequests(authz -> authz.anyRequest().authenticated())
                .with(
                        mcpServerApiKey(),
                        (apiKey) -> {
                            // REQUIRED: the repo for API keys
                            apiKey.apiKeyRepository(apiKeyRepository());

                            // OPTIONAL: name of the header containing the API key.
                            // Here for example, api keys will be sent with "CUSTOM-API-KEY: <value>"
                            // Replaces .authenticationConverter(...) (see below)
                            //
                            // apiKey.headerName("CUSTOM-API-KEY");

                            // OPTIONAL: custom converter for transforming an http request
                            // into an authentication object. Useful when the header is
                            // "Authorization: Bearer <value>".
                            // Replaces .headerName(...) (see above)
                            //
                            // apiKey.authenticationConverter(request -> {
                            //     var key = extractKey(request);
                            //     return ApiKeyAuthenticationToken.unauthenticated(key);
                            // });

                            // OPTIONAL: bind the MCP session to the user's identity
                            // This ensures that a session created with a given API key
                            // can only be used with that API key
                            //
                            // apiKey.sessionBinding(Customizer.withDefaults());
                        }
                )
                .build();
    }

    /**
     * Provide a repository of {@link ApiKeyEntity}.
     */
    private ApiKeyEntityRepository<ApiKeyEntityImpl> apiKeyRepository() {
        //@formatter:off
        var apiKey = ApiKeyEntityImpl.builder()
                .name("test api key")
                .id("api01")
                .secret("mycustomapikey")
                .build();
        //@formatter:on

        return new InMemoryApiKeyEntityRepository<>(List.of(apiKey));
    }

}
```

Then you should be able to call your MCP server with a header `X-API-key: api01.mycustomapikey`.
Requests without an API key receive an HTTP 401 response when no other configured authentication mechanism
authenticates the request. Requests containing an invalid API key also receive an HTTP 401 response.

### Origin validation

MCP servers that listen on localhost are reachable from any web page the user visits, which makes them a target for
DNS rebinding attacks. To mitigate this, the
[MCP specification](https://modelcontextprotocol.io/specification/2025-06-18/basic/transports#security-warning)
requires servers to validate the `Origin` header of incoming requests.

Unlike the rest of MCP Server Security, origin validation works on both Spring WebMVC and Spring WebFlux servers.

With `mcp-server-security-spring-boot`, origin validation is **on by default**, and allows local origins only:

```yaml
spring:
  ai:
    mcp:
      server:
        security:
          # Defaults to http://localhost:*, http://127.0.0.1:*, http://[::1]:*, http://[::]:*
          allowed-origins:
            - https://mcp-client.example.com
            - https://another-mcp-client.example.com:*
          # OPTIONAL: also validate the Host header. Not validated by default.
          allowed-hosts:
            - mcp-server.example.com
            - mcp-server.example.com:*
```

Setting `allowed-origins` replaces the defaults, so remember to add back the local origins if you still need them, for
example when developing with the MCP Inspector.

#### WebMVC servers

When wiring things up manually with `mcp-server-security`, validation is **not** enabled unless you configure it, on
either configurer:

```java
http.with(mcpServerOAuth2(), (mcpAuthorization) -> {
    mcpAuthorization.authorizationServer(issuerUrl);

    // OPTIONAL: restrict the Origin header
    mcpAuthorization.allowedOrigins(List.of("https://mcp-client.example.com"));

    // OPTIONAL: restrict the Host header
    mcpAuthorization.allowedHosts(List.of("mcp-server.example.com"));
});

// ... or, for API-key based servers:
http.with(mcpServerApiKey(), (apiKey) -> {
    apiKey.apiKeyRepository(apiKeyRepository());
    apiKey.allowedOrigins(List.of("https://mcp-client.example.com"));
    apiKey.allowedHosts(List.of("mcp-server.example.com"));
});
```

Both origins and hosts support exact matches and wildcard port patterns (`https://example.com:*`, `example.com:*`).
Rejected requests receive a JSON-RPC error body, with an HTTP 403 for a disallowed `Origin` and an HTTP 421 for a disallowed `Host`.
If your server needs to support Cross-Origin requests (CORS), see CORS support in Spring Security
for [servlet](https://docs.spring.io/spring-security/reference/servlet/integrations/cors.html)
applications.


#### WebFlux servers

When wiring things up manually with `mcp-server-security`, add the `OriginValidationWebFilter` to your
`ServerHttpSecurity`:

```java
@Bean
SecurityWebFilterChain securityWebFilterChain(ServerHttpSecurity http) {
    // The second argument is the OPTIONAL Host allowlist; pass null to skip Host validation
    var originValidation = new OriginValidationWebFilter(
            List.of("https://mcp-client.example.com"),
            List.of("mcp-server.example.com"));

    return http.authorizeExchange(exchanges -> exchanges.anyExchange().authenticated())
        .addFilterAfter(originValidation, SecurityWebFiltersOrder.CORS)
        .build();
}
```

Both origins and hosts support exact matches and wildcard port patterns (`https://example.com:*`, `example.com:*`).
Rejected requests receive a JSON-RPC error body, with an HTTP 403 for a disallowed `Origin` and an HTTP 421 for a disallowed `Host`.
If your server needs to support Cross-Origin requests (CORS), see CORS support in Spring Security
for [reactive](https://docs.spring.io/spring-security/reference/reactive/integrations/cors.html) applications.

### Modern protocol (`2026-07-28`): binding `requestState` to the user

With the `2026-07-28` ("modern") protocol, a tool may answer with an `InputRequiredResult` holding a `requestState`,
which the client sends back in the next round of the call. To prevent replay, the
[MCP specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr#server-requirements-basic-workflow)
recommends binding the `requestState` to the authenticated principal: a `requestState` issued to one user must be
rejected when presented by another.

With `mcp-server-security-spring-boot`, WebMVC servers with `spring.ai.mcp.server.protocol=MODERN` bind the
`requestState` to the user **by default**, that is the `Authentication#getName()`, e.g. the `sub` claim of the access
token. A `requestState` presented by another user is rejected with a JSON-RPC `-32602` "Invalid or expired requestState"
error. The `spring.ai.mcp.server.modern.request-state-secret` and `spring.ai.mcp.server.modern.request-state-ttl`
properties still apply. To turn the binding off, exclude `McpServerRequestStateAutoConfiguration`, e.g. with
`@SpringBootApplication(exclude = McpServerRequestStateAutoConfiguration.class)`.

To bind the `requestState` to something other than `Authentication#getName()`, define your own
`AuthenticationPrincipalExtractor` bean:

```java
@Bean
AuthenticationPrincipalExtractor principalExtractor() {
    var extractor = new AuthenticationPrincipalExtractor();
    // e.g. bind to issuer + subject, for servers that accept tokens from multiple issuers
    extractor.setPrincipalResolver(authentication -> {
        var jwt = (Jwt) authentication.getPrincipal();
        return jwt.getIssuer() + "|" + jwt.getSubject();
    });
    return extractor;
}
```

The current `Authentication` reaches the `AuthenticationPrincipalExtractor` through the MCP transport context. If you
need your own context extraction, define it as a `McpTransportContextExtractor<ServerRequest>` bean: it is wrapped, and
the `Authentication` is added to its context. Do not set it with a
`McpServerCustomizer<WebMvcModernServerTransport.Builder>`: the customizer contributed by
`McpServerRequestStateAutoConfiguration` runs last and replaces any context extractor set by another customizer.
If the `Authentication` is missing from the transport context, e.g. because another context extractor replaced the
one contributed by `McpServerRequestStateAutoConfiguration`, MRTR requests fail with an error, rather than issue a
`requestState` that any user could resume.

When wiring things up manually with `mcp-server-security`, or when defining your own `RequestStateCodec`, use the
`AuthenticationPrincipalExtractor`, and make the current `Authentication` available to the MCP server with an
`AuthenticationMcpTransportContextExtractor`:

```java
@Bean
RequestStateCodec requestStateCodec() {
    return HmacRequestStateCodec.builder()
        // Use the same key on every instance of your MCP server
        .key(requestStateSecret)
        .principalExtractor(new AuthenticationPrincipalExtractor())
        .build();
}

@Bean
McpTransportContextExtractor<ServerRequest> authenticationContextExtractor() {
    return new AuthenticationMcpTransportContextExtractor<>();
}
```

`AuthenticationMcpTransportContextExtractor` can wrap an existing `McpTransportContextExtractor`, to add the
authentication to its context. Without it, the `AuthenticationPrincipalExtractor` throws an `IllegalStateException`.

### Known limitations

- The deprecated SSE transport is not supported.
  Use [Streamable HTTP](https://modelcontextprotocol.io/specification/2025-06-18/basic/transports#streamable-http)
  or [stateless transport](https://modelcontextprotocol.io/sdk/java/mcp-server#stateless-streamable-http-webmvc). (the
  link for stateless does not work out of the box, reload the page if required)
- WebFlux-based servers are only supported for [origin validation](#origin-validation). OAuth2 and API-key
  authentication require WebMVC.
- Opaque tokens are not supported. Use JWT.

## MCP Client Security

Provides OAuth 2 support
for [Spring AI's MCP clients](https://docs.spring.io/spring-ai/reference/api/mcp/mcp-client-boot-starter-docs.html).
This module supports `McpSyncClient`s only, with HttpClient-based clients (from `spring-ai-starter-mcp-client`) and
WebClient-based clients (from `spring-ai-starter-mcp-client-webflux`).

Key features:

- OAuth2 `authorization_code`, `client_credentials`, and hybrid flows
- Dynamic Client Registration (DCR) with automatic MCP server metadata discovery
- Client ID Metadata Document (CIMD): alternative to DCR where the client hosts its own metadata document
- Scope step-up: automatic re-authorization when the MCP server requires additional scopes
- Spring Boot auto-configuration via `mcp-client-security-spring-boot`

### Quick start with `mcp-client-security-spring-boot` (recommended)

The easiest way to add OAuth2 support to your MCP clients is with the Boot auto-configuration module.

*Maven*

```xml

<dependencies>

    <dependency>
        <groupId>org.springaicommunity</groupId>
        <artifactId>mcp-client-security-spring-boot</artifactId>
        <version>0.1.14</version>
    </dependency>
    <dependency>
        <groupId>org.springframework.ai</groupId>
        <artifactId>spring-ai-starter-mcp-client</artifactId>
    </dependency>

</dependencies>
```

*Gradle*

```groovy
implementation("org.springaicommunity:mcp-client-security-spring-boot:0.1.14")
implementation("org.springframework.ai:spring-ai-starter-mcp-client")
```

Configure your MCP client connections in `application.properties`:

```properties
spring.ai.mcp.client.type=SYNC
spring.ai.mcp.client.initialized=false

# MCP server connections (Spring AI auto-configures these)
spring.ai.mcp.client.streamable-http.connections.my-mcp-server.url=http://localhost:8090

# Enable Dynamic Client Registration (default: false)
spring.ai.mcp.client.authorization.dynamic-client-registration.enabled=true
# For development purposes, allow loopback addresses for MCP Servers and Auth Servers (default: false)
spring.ai.mcp.client.authorization.allow-loopback-addresses=true
```

Then, configure a `SecurityFilterChain` with the provided `McpClientOAuth2Configurer`:

```java

@Configuration
@EnableWebSecurity
class SecurityConfiguration {

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        return http
                .authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
                .with(McpClientOAuth2Configurer.mcpClientOAuth2(), Customizer.withDefaults())
                .csrf(CsrfConfigurer::disable)
                .build();
    }

}
```

This is all you need. The auto-configuration module sets up the following beans:

- `McpClientRegistrationRepository`: a `ClientRegistrationRepository` that also tracks the associated MCP resource
  identifier
- `McpOAuth2ClientManager`: manages Dynamic Client Registration (DCR) and scope step-up
- `UrlValidator`, `McpMetadataDiscoveryService` and `DynamicClientRegistrationService`: infrastructure for DCR
- `OAuth2AccessTokenResponseClient<OAuth2RefreshTokenGrantRequest>` and
  `OAuth2AccessTokenResponseClient<OAuth2ClientCredentialsGrantRequest>`: add the MCP server's `resource=` parameter to
  refresh token and client credentials token requests.
  See [Refresh tokens and client credentials](#refresh-tokens-and-client-credentials).
- Various `McpClientConfigurer` to update MCP transports and MCP clients so a token is added on every request

For a complete working example, see the
[sample-mcp-client](https://github.com/spring-ai-community/mcp-security/tree/main/samples/legacy/sample-mcp-client) module.

### Manual setup with `mcp-client-security`

If you prefer wiring beans yourself (e.g. for advanced or non-Boot use-cases), you can use the lower-level
`mcp-client-security` module directly.

*Maven*

```xml

<dependency>
    <groupId>org.springaicommunity</groupId>
    <artifactId>mcp-client-security</artifactId>
    <version>0.1.14</version>
</dependency>
```

*Gradle*

```groovy
implementation("org.springaicommunity:mcp-client-security:0.1.14")
```

### Authorization flows

For MCP clients, there are three flows available for obtaining tokens:

- `authorization_code`-based flows. This is the flow that the MCP spec illustrates.
  A user is present, and the MCP client makes HTTP requests using a bearer token on behalf of that user.
- `client_credentials`-based flows. This is not detailed in the spec, but compatible.
  Client credentials is for machine-to-machine use-cases, where there is no human in the loop.
  The MCP client makes HTTP requests with a token for itself.
- Hybrid flows. In some use-cases, the user might not be present for some MCP client calls, such
  as `initialize` or `tools/list`.
  In that case, the MCP client makes calls with `client_credentials` tokens representing the client itself.
  But the user may be present for `tools/call`, and in that case, the client will use an `authorization_code` token
  representing the user.

🤔 Which flow should I use?

- If there are user-level permissions, AND you know every MCP request will be made within the context of a user request
  (ensure there are no `tools/list` calls on app startup), then use the `authorization_code` flow.
- If there are no user-level permissions, and you want to secure "client-to-server" communication with an access token,
  use the `client_credentials` flow.
- If there are user-level permissions, AND you configure your MCP clients using Spring Boot properties (such as
  `spring.ai.mcp.client.streamable-http.connections.<server-name>.url=<server-url>`), then, on application startup,
  Spring AI will try to list the tools. And startup happens without a user present. In that specific case, use a hybrid
  flow.

### Dynamic Client Registration (DCR)

MCP Security supports
[RFC 7591 Dynamic Client Registration](https://www.rfc-editor.org/rfc/rfc7591.html) as described in the
[MCP Authorization spec](https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization).
When enabled, the flow works as follows:

1. The MCP client sends a request to the MCP server without a token.
2. The server responds with HTTP 401 and a `WWW-Authenticate` header containing the resource metadata URL.
3. The `OAuth2SyncAuthorizationErrorHandler` fetches the protected resource metadata and discovers the authorization
   server.
4. The handler performs dynamic client registration with the authorization server.
5. If the server later responds with HTTP 403 and `insufficient_scope`, the handler requests the additional scopes
   (scope step-up).

DCR is disabled by default in the `mcp-client-security-spring-boot` auto-configuration.
To enable it, set `spring.ai.mcp.client.authorization.dynamic-client-registration.enabled=true`.
CIMD is enabled by default (`spring.ai.mcp.client.authorization.cimd.enabled=true`). When CIMD or DCR is enabled,
each MCP client connection uses the client registration with the same name, and registers it if it does not exist.
When both are disabled, ensure you either have a single `ClientRegistration` registered under
`spring.security.oauth2.client.registration`, or provide your own `OAuth2HttpClientTransportCustomizer` bean.
Scope step-up is still supported when DCR is disabled.

#### URL Validation

As a security measure to prevent Server-Side Request Forgery (SSRF), MCP Security enforces HTTPS for all URLs involved
in the Dynamic Client Registration flow, including the resource metadata URL and the authorization server endpoints.
This validation is provided by the `UrlValidator` interface and its implementation.
For production use-cases, tailor the SSRF checks to your specific network setup with a custom implementation of
`UrlValidator`.

When using `mcp-client-security-spring-boot`, when running in development mode, you may need to allow HTTP urls. You can
explicitly allow HTTP for loopback addresses (like `localhost`, `127.0.0.1`, and `[::1]`) by setting the following
property:

```properties
spring.ai.mcp.client.authorization.allow-loopback-addresses=true
```

### Client ID Metadata Document (CIMD)

CIMD is an alternative to DCR where the client uses a URL as its `client_id`. This URL points to a JSON
metadata document hosted by the client itself. The authorization server fetches that document when processing
an authorization request.

With `mcp-client-security-spring-boot`, CIMD is enabled by default
(`spring.ai.mcp.client.authorization.cimd.enabled=true`). The auto-configuration provides a
`CimdMcpOAuth2ClientManager`, wrapped with the DCR manager in a `DelegatingMcpOAuth2ClientManager` when DCR is also
enabled, and passes it to the transport customizers.

The application must serve the client metadata document. Add `McpClientOAuth2Configurer` to your security filter
chain. The auto-configuration does not do it for you:

```java
@Bean
SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
    return http
            .authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
            .with(McpClientOAuth2Configurer.mcpClientOAuth2(), Customizer.withDefaults())
            .build();
}
```

This registers a filter that serves the client metadata document at `/{registrationId}/client-id-metadata.json`, valid for any `{registrationId}`.
With `mcp-client-security-spring-boot`, the configurer follows `spring.ai.mcp.client.authorization.cimd.enabled`
and `spring.ai.mcp.client.authorization.base-url`. Without Spring Boot, CIMD is enabled by default; disable it with
`mcp.cimd(false)`.

Without Spring Boot, declare a `CimdMcpOAuth2ClientManager` bean and pass it to `OAuth2HttpClientTransportCustomizer`,
instead of a DCR manager. To use a client ID metadata document when the authorization server supports it, and
Dynamic Client Registration otherwise, wrap both managers in a `DelegatingMcpOAuth2ClientManager`:
`new DelegatingMcpOAuth2ClientManager(cimdClientManager, dcrClientManager)`.

```java
@Bean
McpOAuth2ClientManager cimdClientManager(
        McpMetadataDiscoveryService discoveryService,
        McpClientRegistrationRepository repo,
        UrlValidator urlValidator) {
    return new CimdMcpOAuth2ClientManager(discoveryService, repo, urlValidator);
}

@Bean
McpClientCustomizer<HttpClientStreamableHttpTransport.Builder> transportCustomizer(
        OAuth2AuthorizedClientManager authorizedClientManager,
        McpClientRegistrationRepository repo,
        McpOAuth2ClientManager cimdClientManager) {
    return new OAuth2HttpClientTransportCustomizer(authorizedClientManager, repo, cimdClientManager);
}
```

#### Base URL

The `client_id` of a CIMD client, and the redirect URI of CIMD and DCR clients, start with the base URL of the
application. By default, it is derived from the current request. When MCP clients are called outside a servlet
request, set it explicitly.

With `mcp-client-security-spring-boot`, set the following property. It applies to the transport customizers, which
register clients, and to `McpClientOAuth2Configurer`, which serves the client metadata document:

```properties
spring.ai.mcp.client.authorization.base-url=https://app.example.com
```

Without Spring Boot, call `setBaseUrl(...)` on `OAuth2HttpClientTransportCustomizer` or
`OAuth2HttpClientMcpTransportCustomizer`, and `baseUrl(...)` on the configurer:

```java
http.with(McpClientOAuth2Configurer.mcpClientOAuth2(), mcp -> mcp.baseUrl("https://app.example.com"));
```

### Use with `McpClientOAuth2Configurer`

`McpClientOAuth2Configurer` is a Spring Security configurer that sets up OAuth2 client support for MCP,
including authorization request and token request customization (e.g. adding the `resource=` parameter).

```java

@Configuration
@EnableWebSecurity
class SecurityConfiguration {

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        return http
                .authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
                .with(McpClientOAuth2Configurer.mcpClientOAuth2(), Customizer.withDefaults())
                .build();
    }

}
```

`Customizer<McpClientOAuth2Configurer>` beans are applied to every `McpClientOAuth2Configurer`, in order, before
the customizer passed to `http.with(...)`, which can override them. `mcp-client-security-spring-boot` uses this to
apply its properties.

Clients are registered with the authorization server just in time, on the first HTTP 401 from the MCP server. To
register a client ahead of time with Dynamic Client Registration, see the
[migration guide](docs/migration.md#mcpclientoauth2configurerregistermcpoauth2client-is-removed).

### Refresh tokens and client credentials

The MCP spec requires clients to send the
[RFC 8707](https://www.rfc-editor.org/rfc/rfc8707) `resource=` parameter in every token request, including refresh
token and client credentials requests. `McpClientOAuth2Configurer` only covers the authorization request and the
authorization code token request. Spring Security performs the `refresh_token` and `client_credentials` grants in the
`OAuth2AuthorizedClientManager`, which is a bean, outside of `HttpSecurity`.

With `mcp-client-security-spring-boot`, the auto-configuration provides
`OAuth2AccessTokenResponseClient<OAuth2RefreshTokenGrantRequest>` and
`OAuth2AccessTokenResponseClient<OAuth2ClientCredentialsGrantRequest>` beans that add the `resource=` parameter, and
the `OAuth2AuthorizedClientManager` that Spring Security creates, as well as the one the MCP transports use, pick them
up. There is nothing to do, unless you use
the machine-to-machine customizers (see
[Client credentials with `AuthorizedClientServiceOAuth2AuthorizedClientManager`](#client-credentials-with-authorizedclientserviceoauth2authorizedclientmanager))
or pre-registered clients from `application.properties` (see
[Pre-registered clients](#pre-registered-clients)). Each bean backs off if you provide your own, or if you define the
matching `RefreshTokenOAuth2AuthorizedClientProvider` or `ClientCredentialsOAuth2AuthorizedClientProvider` bean. In
that case, configure the response client on your provider with `McpResourceParametersConverter`, as shown below.

Without Spring Boot, define the beans yourself:

```java
@Bean
OAuth2AccessTokenResponseClient<OAuth2RefreshTokenGrantRequest> refreshTokenResponseClient(
        McpClientRegistrationRepository repository) {
    var client = new RestClientRefreshTokenTokenResponseClient();
    client.addParametersConverter(new McpResourceParametersConverter<>(repository));
    return client;
}

@Bean
OAuth2AccessTokenResponseClient<OAuth2ClientCredentialsGrantRequest> clientCredentialsTokenResponseClient(
        McpClientRegistrationRepository repository) {
    var client = new RestClientClientCredentialsTokenResponseClient();
    client.addParametersConverter(new McpResourceParametersConverter<>(repository));
    return client;
}
```

⚠️ Spring Security ignores the beans above if you define your own `OAuth2AuthorizedClientManager` bean, or a single
`OAuth2AuthorizedClientProvider` bean built with `OAuth2AuthorizedClientProviderBuilder`. Configure the response
clients on your provider directly:

```java
@Bean
OAuth2AuthorizedClientManager authorizedClientManager(McpClientRegistrationRepository repository,
        OAuth2AuthorizedClientRepository authorizedClientRepository) {
    var refreshTokenClient = new RestClientRefreshTokenTokenResponseClient();
    refreshTokenClient.addParametersConverter(new McpResourceParametersConverter<>(repository));
    var clientCredentialsClient = new RestClientClientCredentialsTokenResponseClient();
    clientCredentialsClient.addParametersConverter(new McpResourceParametersConverter<>(repository));
    var manager = new DefaultOAuth2AuthorizedClientManager(repository, authorizedClientRepository);
    manager.setAuthorizedClientProvider(OAuth2AuthorizedClientProviderBuilder.builder()
            .authorizationCode()
            .refreshToken(refreshToken -> refreshToken.accessTokenResponseClient(refreshTokenClient))
            .clientCredentials(clientCredentials -> clientCredentials.accessTokenResponseClient(clientCredentialsClient))
            .build());
    // ... further configuration ...
    return manager;
}
```

#### Client credentials with `AuthorizedClientServiceOAuth2AuthorizedClientManager`

`OAuth2ClientCredentialsSyncHttpRequestCustomizer`, `OAuth2HybridSyncHttpRequestCustomizer` and
`McpOAuth2HybridExchangeFilterFunction` obtain `client_credentials` tokens through an
`AuthorizedClientServiceOAuth2AuthorizedClientManager` that you create yourself, even with Spring Boot. Its default
provider does not use the `OAuth2AccessTokenResponseClient<OAuth2ClientCredentialsGrantRequest>` bean, so token
requests do not carry `resource=` unless you configure the provider:

```java
@Bean
OAuth2ClientCredentialsSyncHttpRequestCustomizer requestCustomizer(
        McpClientRegistrationRepository repository,
        OAuth2AuthorizedClientService authorizedClientService,
        OAuth2AccessTokenResponseClient<OAuth2ClientCredentialsGrantRequest> clientCredentialsTokenResponseClient) {
    var manager = new AuthorizedClientServiceOAuth2AuthorizedClientManager(repository, authorizedClientService);
    manager.setAuthorizedClientProvider(OAuth2AuthorizedClientProviderBuilder.builder()
            .clientCredentials(clientCredentials -> clientCredentials
                    .accessTokenResponseClient(clientCredentialsTokenResponseClient))
            .build());
    return new OAuth2ClientCredentialsSyncHttpRequestCustomizer(manager, "my-mcp-server");
}
```

The `clientCredentialsTokenResponseClient` is the auto-configured bean with Spring Boot, or the one you defined above
without it. Do not expose the `AuthorizedClientServiceOAuth2AuthorizedClientManager` as a bean: any
`OAuth2AuthorizedClientManager` bean stops Spring Security from creating its default manager, which then loses the
refresh token configuration.

#### Pre-registered clients

⚠️ With `mcp-client-security-spring-boot`, the auto-configured `McpClientRegistrationRepository` stores the clients
declared under `spring.security.oauth2.client.registration` without an MCP resource identifier. These clients do not
send a `resource=` parameter in authorization requests, nor in token requests for any grant: authorization code,
refresh token or client credentials. Clients obtained through Dynamic Client Registration or Client ID Metadata
Documents are not affected.

To send `resource=` for a pre-registered client, define your own `McpClientRegistrationRepository` bean and associate
each registration with the MCP server's resource identifier, usually its URL:

```java
@Bean
McpClientRegistrationRepository mcpClientRegistrationRepository(OAuth2ClientProperties properties) {
    var repo = new InMemoryMcpClientRegistrationRepository();
    new OAuth2ClientPropertiesMapper(properties).asClientRegistrations()
            .values()
            .forEach(registration -> repo.save(registration, "http://localhost:8090/mcp"));
    return repo;
}
```

Declare the bean method's return type as `McpClientRegistrationRepository`, not `ClientRegistrationRepository`: the
auto-configuration only registers the refresh token and client credentials response clients when it finds a bean of
that type.

### Authorization response `iss` validation

`McpClientOAuth2Configurer` validates the [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207) `iss` parameter of
authorization responses, before the authorization code is sent to the token endpoint. This protects against mix-up
attacks, where an authorization response comes from another authorization server than the one the request was sent to.

The expected issuer comes from the client registration: its issuer URI, and whether the authorization server metadata
advertises `authorization_response_iss_parameter_supported`.

| Client registration                                    | `iss` in the response | Result                        |
|--------------------------------------------------------|-----------------------|-------------------------------|
| Has an issuer                                          | equal to the issuer   | accepted                      |
| Has an issuer                                          | different             | rejected                      |
| Has an issuer, the AS advertises `iss` support         | absent                | rejected                      |
| Has an issuer, the AS does not advertise `iss` support | absent                | accepted                      |
| Has no issuer                                          | present               | rejected                      |
| Has no issuer                                          | absent                | accepted, `iss` not validated |

Values are compared as strings, without URL normalization: `http://localhost:8080/` does not match
`http://localhost:8080`. Rejected responses redirect to the redirect URI with `error=invalid_iss_parameter` and a
generic `error_description`. The reason is logged at `DEBUG` level by
`org.springaicommunity.mcp.security.client.sync.oauth2.IssuerValidatingAuthorizationCodeAuthenticationProvider`.

Dynamically registered clients and CIMD clients are built from the authorization server metadata, and have an issuer.
With Spring Boot properties, set `issuer-uri` on the provider: Spring Boot then discovers the metadata.

```properties
spring.security.oauth2.client.provider.my-auth-server.issuer-uri=https://auth.example.com
```

⚠️ Providers that set the endpoints by hand (`authorization-uri`, `token-uri`, ...) without `issuer-uri` have no
issuer, so authorization responses that include `iss` are rejected. If you build a `ClientRegistration` in code
without metadata, set its `issuerUri(...)`.

If you can't configure the issuer, turn off `iss` validation. This removes the mix-up attack protection:

```java
http.with(McpClientOAuth2Configurer.mcpClientOAuth2(), mcp -> mcp.issParameterValidation(false));
```

Only the `query` response mode is supported: the `iss` parameter is read from the query string of the redirect URI.

### Token storage: signed-in users or anonymous users

With `mcp-client-security-spring-boot`, legacy and modern connections store tokens by principal name by default, in
Spring Security's `OAuth2AuthorizedClientService`, and obtain them with an
`AuthorizedClientServiceOAuth2AuthorizedClientManager`. Tokens do not depend on the servlet request: they can be used
from another thread, from a background job, or after the request has completed, for example by a listen stream. The
application must sign users in: anonymous users have no principal to store tokens for, and cannot get tokens.

To support anonymous users, store the tokens of all users in the HTTP session instead:

```properties
spring.ai.mcp.client.authorization.anonymous.enabled=true
```

With this property, the auto-configuration registers an `HttpSessionOAuth2AuthorizedClientRepository`, and MCP
connections obtain tokens with a `DefaultOAuth2AuthorizedClientManager`. The `AuthenticationMcpTransportContextProvider`
then captures the servlet request, and MCP clients only obtain tokens while it is in progress: not from background
threads, and not after the request has completed.

In both cases, the transport customizers use their own `OAuth2AuthorizedClientManager`, not the
`OAuth2AuthorizedClientManager` bean.

To call an MCP server outside of a servlet request, as a signed-in user, set the user in the `SecurityContextHolder`
of the thread that calls the MCP client, for example with a `DelegatingSecurityContextExecutor`. Or provide the
`McpOAuth2ClientContext` yourself:

```java
var client = McpClient.sync(transport)
        .transportContextProvider(() -> new McpOAuth2ClientContext(authentication, null, null).toTransportContext())
        .build();
```

Without a servlet request, the base URL of the application, used for the redirect URI and the CIMD `client_id` of
clients registered on HTTP 401, cannot be inferred: set `spring.ai.mcp.client.authorization.base-url`.

When you configure the customizers or filter functions yourself, the `OAuth2AuthorizedClientManager` you pass decides:

- An `AuthorizedClientServiceOAuth2AuthorizedClientManager` stores tokens by principal name, with the
  `OAuth2AuthorizedClientService` where the authorization code flow stores them. Use a plain
  `AuthenticationMcpTransportContextProvider`.
- A `DefaultOAuth2AuthorizedClientManager`, such as the `OAuth2AuthorizedClientManager` bean that Spring Security
  creates, supports anonymous users but needs the servlet request: call
  `transportContextProvider.setIncludeServletRequest(true)`. Without it, no token is requested.

### Use with `spring-ai-starter-mcp-client` (HttpClient-based)

When using `spring-ai-starter-mcp-client`, the underlying MCP client transport is based on the JDK's
`HttpClient`.

**With auto-configuration (`mcp-client-security-spring-boot`):**
The `OAuth2HttpClientTransportCustomizer` is auto-configured and applies OAuth2 support
(request customization and authorization error handling) to each transport automatically. No extra beans are needed.
Tokens are stored by principal name, see [Token storage](#token-storage-signed-in-users-or-anonymous-users).

**Manual configuration:**
You can expose an `OAuth2HttpClientTransportCustomizer` bean, which configures both the request customizer
and the authorization error handler on each transport. Use an `AuthorizedClientServiceOAuth2AuthorizedClientManager`,
with the `OAuth2AuthorizedClientService` where the authorization code flow stores tokens:

```java

@Configuration
class McpConfiguration {

    @Bean
    OAuth2HttpClientTransportCustomizer transportCustomizer(
            OAuth2AuthorizedClientService authorizedClientService,
            ClientRegistrationRepository clientRegistrationRepository,
            McpOAuth2ClientManager mcpOAuth2ClientManager
    ) {
        var authorizedClientManager = new AuthorizedClientServiceOAuth2AuthorizedClientManager(
                clientRegistrationRepository,
                authorizedClientService
        );
        authorizedClientManager.setAuthorizedClientProvider(
                OAuth2AuthorizedClientProviderBuilder.builder().authorizationCode().refreshToken().build()
        );
        return new OAuth2HttpClientTransportCustomizer(
                authorizedClientManager,
                clientRegistrationRepository,
                mcpOAuth2ClientManager
        );
    }

}
```

For anonymous users, use a `DefaultOAuth2AuthorizedClientManager`, see
[Token storage](#token-storage-signed-in-users-or-anonymous-users).

By default, the customizer maps each MCP connection name to an OAuth2 client registration with the same name.
You can customize this mapping:

```java
// Use a single registration for all transports
new OAuth2HttpClientTransportCustomizer(clientManager, repo, mcpManager, "my-registration-id");

// Or use a custom resolver function
new OAuth2HttpClientTransportCustomizer(clientManager, repo, mcpManager, transportName -> "prefix-" + transportName);
```

Alternatively, if you do not need DCR or authorization error handling, you can use the lower-level
request customizers directly:

- `OAuth2AuthorizationCodeSyncHttpRequestCustomizer` (user-level tokens)
- `OAuth2ClientCredentialsSyncHttpRequestCustomizer` (machine-to-machine)
- `OAuth2HybridSyncHttpRequestCustomizer` (both)

All request customizers rely on authentication data passed through `McpTransportContext`.
When not using the Boot auto-configuration, you need to add an `AuthenticationMcpTransportContextProvider`. This
example uses Spring Security's default `OAuth2AuthorizedClientManager`, a `DefaultOAuth2AuthorizedClientManager`,
which needs the servlet request: include it with `setIncludeServletRequest(true)`.

```java

@Configuration
class McpConfiguration {

    @Bean
    McpSyncClientCustomizer syncClientCustomizer() {
        var transportContextProvider = new AuthenticationMcpTransportContextProvider();
        transportContextProvider.setIncludeServletRequest(true);
        return (name, syncSpec) -> syncSpec.transportContextProvider(transportContextProvider);
    }

    @Bean
    McpSyncHttpClientRequestCustomizer requestCustomizer(
            OAuth2AuthorizedClientManager clientManager,
            ClientRegistrationRepository clientRegistrationRepository
    ) {
        return new OAuth2AuthorizationCodeSyncHttpRequestCustomizer(
                clientManager,
                clientRegistrationRepository,
                "authserver"
        );
    }

}
```

#### Modern protocol (`2026-07-28`) connections

Spring AI 2.1+ supports the `2026-07-28` ("modern") MCP protocol revision, enabled for each connection:

```properties
spring.ai.mcp.client.streamable-http.connections.my-server.url=https://mcp.example.com
spring.ai.mcp.client.streamable-http.connections.my-server.protocol=MODERN
```

Modern connections use `HttpClientMcpTransport` instead of `HttpClientStreamableHttpTransport`. With
`mcp-client-security-spring-boot`, the `OAuth2HttpClientMcpTransportCustomizer` is auto-configured for modern
connections, next to the `OAuth2HttpClientTransportCustomizer` for legacy connections. An application can talk to
legacy and modern servers at the same time.

Like legacy connections, modern connections store tokens by principal name by default, see
[Token storage](#token-storage-signed-in-users-or-anonymous-users).

##### Manual configuration

To configure it manually, expose an `OAuth2HttpClientMcpTransportCustomizer` bean. It takes the same constructor
arguments as `OAuth2HttpClientTransportCustomizer`. Use an `AuthorizedClientServiceOAuth2AuthorizedClientManager`, with
the `OAuth2AuthorizedClientService` where the authorization code flow stores tokens. Without the Boot
auto-configuration, also set the `AuthenticationMcpTransportContextProvider` on modern clients:

```java

@Configuration
class McpConfiguration {

    @Bean
    OAuth2HttpClientMcpTransportCustomizer modernTransportCustomizer(
            OAuth2AuthorizedClientService authorizedClientService,
            ClientRegistrationRepository clientRegistrationRepository,
            McpOAuth2ClientManager mcpOAuth2ClientManager
    ) {
        var authorizedClientManager = new AuthorizedClientServiceOAuth2AuthorizedClientManager(
                clientRegistrationRepository,
                authorizedClientService
        );
        authorizedClientManager.setAuthorizedClientProvider(
                OAuth2AuthorizedClientProviderBuilder.builder().authorizationCode().refreshToken().build()
        );
        return new OAuth2HttpClientMcpTransportCustomizer(
                authorizedClientManager,
                clientRegistrationRepository,
                mcpOAuth2ClientManager
        );
    }

    @Bean
    McpClientCustomizer<io.modelcontextprotocol.modern.client.McpClient.SyncBuilder> modernClientCustomizer() {
        var transportContextProvider = new AuthenticationMcpTransportContextProvider();
        return (name, client) -> client.transportContextProvider(transportContextProvider);
    }

}
```

For anonymous users, use a `DefaultOAuth2AuthorizedClientManager` with an `HttpSessionOAuth2AuthorizedClientRepository`,
register the same repository as the `OAuth2AuthorizedClientRepository` bean, and call
`transportContextProvider.setIncludeServletRequest(true)`.

### Use with `spring-ai-starter-mcp-client-webflux`

When using `spring-ai-starter-mcp-client-webflux`, the underlying MCP client transport will be based on a Spring
reactive `WebClient`.
In that case, you can expose a bean of type `WebClient.Builder`, configured with an MCP implementation of
`ExchangeFilterFunction`.
Depending on your [authorization flow](#authorization-flows) of choice, you may use one of the following
implementations:

- `McpOAuth2AuthorizationCodeExchangeFilterFunction` (preferred)
- `McpOAuth2ClientCredentialsExchangeFilterFunction` (machine-to-machine)
- `McpOAuth2HybridExchangeFilterFunction` (last resort)

All these filter functions rely on authentication data passed through `McpTransportContext`. When not using the Boot
auto-configuration, you need to add an `AuthenticationMcpTransportContextProvider`. This example uses Spring
Security's default `OAuth2AuthorizedClientManager`, a `DefaultOAuth2AuthorizedClientManager`, which needs the servlet
request. With an `AuthorizedClientServiceOAuth2AuthorizedClientManager`, it does not, see
[Token storage](#token-storage-signed-in-users-or-anonymous-users):

```java

@Configuration
class McpConfiguration {

    @Bean
    McpSyncClientCustomizer syncClientCustomizer() {
        var transportContextProvider = new AuthenticationMcpTransportContextProvider();
        transportContextProvider.setIncludeServletRequest(true);
        return (name, syncSpec) -> syncSpec.transportContextProvider(transportContextProvider);
    }

    @Bean
    WebClient.Builder mcpWebClientBuilder(OAuth2AuthorizedClientManager clientManager) {
        return WebClient.builder().filter(
                new McpOAuth2AuthorizationCodeExchangeFilterFunction(
                        clientManager,
                        "authserver"
                )
        );
    }
}
```

### Use with streaming chat client

When using the `.stream()` method of the chat client, you will be using Reactor under the hood. Reactor does not
guarantee on which thread the work is executed, and will lose thread locals. You need to manually extract the
information and inject it in the Reactor context:

```java
class Example {

    void doTheThing() {
        chatClient
                .prompt("<your prompt>")
                .stream()
                .content()
                // ... any streaming operation ...
                .contextWrite(AuthenticationMcpTransportContextProvider.writeToReactorContext());
    }

}
```

With anonymous users, or a `DefaultOAuth2AuthorizedClientManager`, the transports also need the servlet request: use
`writeToReactorContext(true)`.

### Customize HTTP requests beyond MCP Security's OAuth2 support

MCP Security's default client support integrates with Spring Security to add OAuth2 support. Essentially, it gets a
token on behalf of the user, and modifies the HTTP request from the Client to the Server, adding that token in an
Authorization header.

If you'd like to modify HTTP requests beyond what MCP Security provides, you can create your own
`McpSyncHttpClientRequestCustomizer` or `ExchangeFilterFunction`.

For HTTP clients:

```java

@Configuration
class McpConfiguration {

    @Bean
    McpSyncHttpClientRequestCustomizer requestCustomizer() {
        return (builder, method, endpoint, body, context) ->
                builder
                        .header("x-custom-header", "custom-value")
                        .header("x-life-the-universe-everything", "42");
    }

}
```

For web clients:

```java

@Configuration
class McpConfiguration {

    @Bean
    WebClient.Builder mcpWebClientBuilder() {
        return WebClient.builder().filter((request, next) -> {
            var newRequest = ClientRequest.from(request)
                    .header("x-custom-header", "custom-value")
                    .header("x-life-the-universe-everything", "42")
                    .build();
            return next.exchange(newRequest);
        });
    }

}
```

There is no way to guarantee on which thread these request customizers will run.
As such, thread-locals are not available in these lambda functions.
If you would like to use thread-locals in this context, use a `McpTransportContextProvider` bean.
It can extract thread-locals and make them available in an `McpTransportContext` object.

For HttpClient-based request customizers, the `McpTransportContext` will be available in the `customize` method. See,
for example, with a Sync client (async works similarly):

```java

@Configuration
class McpConfiguration {

    @Bean
    McpSyncClientCustomizer syncClientCustomizer() {
        return (name, syncSpec) -> syncSpec.transportContextProvider(() -> {
            var myThing = MyThreadLocalThing.get();
            return McpTransportContext.create(Map.of("custom-key", myThing));
        });
    }

    @Bean
    McpSyncHttpClientRequestCustomizer requestCustomizer() {
        return (builder, method, endpoint, body, context) ->
                builder.header("x-custom-header", context.get("custom-key"));
    }

}
```

For WebClient-based filter functions, the `McpTransportContext` will be available in the Reactor context, under
`McpTransportContext.KEY`:

```java

@Configuration
class McpConfiguration {

    @Bean
    McpSyncClientCustomizer syncClientCustomizer() {
        return (name, syncSpec) -> syncSpec.transportContextProvider(() -> {
            var myThing = MyThreadLocalThing.get();
            return McpTransportContext.create(Map.of("custom-key", myThing));
        });
    }

    @Bean
    WebClient.Builder mcpWebClientBuilder() {
        return WebClient.builder()
                .filter((request, next) ->
                        Mono.deferContextual(reactorCtx -> {
                            var transportCtx = reactorCtx.get(McpTransportContext.class);
                            String customThing = transportCtx.get("custom-key").toString();
                            var newRequest = ClientRequest.from(request)
                                    .header("x-custom-header", customThing)
                                    .build();

                            return next.exchange(newRequest);
                        })
                );
    }

}
```

### Programmatically configure MCP clients

If you'd like to bypass Spring AI's autoconfiguration altogether, you can create the MCP clients programmatically.
The easiest way is to draw some inspiration on the transport
auto-configurations ([HttpClient](https://github.com/spring-projects/spring-ai/blob/main/auto-configurations/mcp/spring-ai-autoconfigure-mcp-client-httpclient/src/main/java/org/springframework/ai/mcp/client/httpclient/autoconfigure/StreamableHttpHttpClientTransportAutoConfiguration.java), [WebClient](https://github.com/spring-projects/spring-ai/blob/main/auto-configurations/mcp/spring-ai-autoconfigure-mcp-client-webflux/src/main/java/org/springframework/ai/mcp/client/webflux/autoconfigure/StreamableHttpWebFluxTransportAutoConfiguration.java))
as well as
the [client auto-configuration](https://github.com/spring-projects/spring-ai/blob/main/auto-configurations/mcp/spring-ai-autoconfigure-mcp-client-common/src/main/java/org/springframework/ai/mcp/client/common/autoconfigure/McpClientAutoConfiguration.java).

All in all, it could look like so. These examples use Spring Security's default `OAuth2AuthorizedClientManager`,
which needs the servlet request, see [Token storage](#token-storage-signed-in-users-or-anonymous-users):

```java
// For HttpClient-based clients
@Bean
McpSyncClient client(
        ObjectMapper objectMapper,
        McpSyncHttpClientRequestCustomizer requestCustomizer,
        McpClientCommonProperties commonProps
) {
    var transport = HttpClientStreamableHttpTransport.builder(mcpServerUrl)
            .clientBuilder(HttpClient.newBuilder())
            .jsonMapper(new JacksonMcpJsonMapper(objectMapper))
            .httpRequestCustomizer(requestCustomizer)
            .build();

    var clientInfo = new McpSchema.Implementation("client-name", commonProps.getVersion());

    var transportContextProvider = new AuthenticationMcpTransportContextProvider();
    transportContextProvider.setIncludeServletRequest(true);
    return McpClient.sync(transport)
            .clientInfo(clientInfo)
            .requestTimeout(commonProps.getRequestTimeout())
            .transportContextProvider(transportContextProvider)
            .build();
}

//
// -------------------------
//
// For WebClient based clients
@Bean
McpSyncClient client(
        WebClient.Builder mcpWebClientBuilder,
        ObjectMapper objectMapper,
        McpClientCommonProperties commonProperties
) {
    var builder = mcpWebClientBuilder.baseUrl(mcpServerUrl);
    var transport = WebClientStreamableHttpTransport.builder(builder)
            .jsonMapper(new JacksonMcpJsonMapper(objectMapper))
            .build();

    var clientInfo = new McpSchema.Implementation("clientName", commonProperties.getVersion());

    var transportContextProvider = new AuthenticationMcpTransportContextProvider();
    transportContextProvider.setIncludeServletRequest(true);
    return McpClient.sync(transport)
            .clientInfo(clientInfo)
            .requestTimeout(commonProperties.getRequestTimeout())
            .transportContextProvider(transportContextProvider)
            .build();
}
```

You can then add it to the tools available to a chat client:

```java
var chatResponse = chatClient.prompt("Prompt the LLM to _do the thing_")
        .tools(SyncMcpToolCallbackProvider.builder()
                .mcpClients(List.of(mcpClient1, mcpClient2, mcpClient3))
                .build())
        .call()
        .content();
```

### Known limitations

- Spring WebFlux servers are not supported.
- Spring AI autoconfiguration initializes the MCP client on app start.
  Most MCP servers want calls to be authenticated with a token, so you
  need to turn initialization off with `spring.ai.mcp.client.initialized=false`.

Note:

- Unlike the `mcp-server-security` module, the client implementation supports the SSE transport, both with `HttpClient`
  and `WebClient`.

## Authorization Server

Enhances Spring
Security's [OAuth 2.0 Authorization Server support](https://docs.spring.io/spring-security/reference/7.0/servlet/oauth2/authorization-server/index.html)
with the RFCs and features relevant to the MCP authorization spec, such as Dynamic Client Registration and Resource
Indicators.

### Quick start with `mcp-authorization-server-spring-boot` (recommended)

The easiest way to set up an MCP authorization server is with the Boot auto-configuration module.
It provides default `SecurityFilterChain`s that secure all endpoints and configure an MCP authorization server, with no additional configuration required.

*Maven*

```xml

<dependency>
    <groupId>org.springaicommunity</groupId>
    <artifactId>mcp-authorization-server-spring-boot</artifactId>
    <version>0.1.14</version>
</dependency>
```

*Gradle*

```groovy
implementation("org.springaicommunity:mcp-authorization-server-spring-boot:0.1.14")
```


### Manual setup with `mcp-authorization-server`

If you prefer wiring beans yourself (e.g. for advanced customization or non-Boot use-cases), you can use the lower-level `mcp-authorization-server` module directly.

*Maven*

```xml
<dependency>
    <groupId>org.springaicommunity</groupId>
    <artifactId>mcp-authorization-server</artifactId>
    <version>0.1.14</version>
</dependency>
```

*Gradle*

```groovy
implementation("org.springaicommunity:mcp-authorization-server:0.1.14")
```

### Usage

Configure the authorization server properties (see [reference documentation](https://docs.spring.io/spring-security/reference/7.0/servlet/oauth2/authorization-server/getting-started.html#oauth2AuthorizationServer-developing-your-first-application)).
Here is an example `application.yml` for registering a default client:

```yaml
spring:
  application:
    name: sample-authorization-server
  security:
    oauth2:
      authorizationserver:
        client:
          default-client:
            token:
              access-token-time-to-live: 1h
            registration:
              client-id: "default-client"
              client-secret: "{noop}default-secret"
              client-authentication-methods:
                - "client_secret_basic"
                - "none"
              authorization-grant-types:
                - "authorization_code"
                - "client_credentials"
              redirect-uris:
                - "http://127.0.0.1:8080/authorize/oauth2/code/authserver"
                - "http://localhost:8080/authorize/oauth2/code/authserver"
                # mcp-inspector
                - "http://localhost:6274/oauth/callback"
                # claude code
                - "https://claude.ai/api/mcp/auth_callback"
    user:
      # A single user, named "user"
      name: user
      password: password

server:
  servlet:
    session:
      cookie:
        # Override the default cookie name (JSESSIONID).
        # This allows running multiple Spring apps on localhost, and they'll each have their own cookie.
        # Otherwise, since the cookies do not take the port into account, they are confused.
        name: MCP_AUTHORIZATION_SERVER_SESSIONID
```

When using the manual setup, you must configure the authorization server properties as shown above, and then activate the authorization server capabilities with the usual Spring Security APIs in your security filter chain:

```java

@Bean
SecurityFilterChain securityFilterChain(HttpSecurity http) {
    return http
            // all requests must be authenticated
            .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
            // enable authorization server customizations
            .with(McpAuthorizationServerConfigurer.mcpAuthorizationServer(), withDefaults())
            // enable form-based login, for user "user"/"password"
            .formLogin(withDefaults())
            .build();
}
```

### Dynamic Client Registration (DCR)

By default, the authorization server supports Dynamic Client Registration (DCR).
If you are using the Boot auto-configuration (`mcp-authorization-server-spring-boot`), you can disable it with the following property:

```properties
spring.ai.mcp.authorizationserver.dynamic-client-registration.enabled=false
```

If you are configuring the server manually, you can disable it via the configurer:

```java
@Bean
SecurityFilterChain securityFilterChain(HttpSecurity http) {
    return http
            .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
            .with(McpAuthorizationServerConfigurer.mcpAuthorizationServer(), mcp -> {
                mcp.dynamicClientRegistration(false);
            })
            .build();
}
```

### Client ID Metadata Document (CIMD)

CIMD is an alternative to DCR where the client identifies itself with a URL pointing to a metadata document
it hosts. The authorization server fetches that document to validate the client, instead of relying on a
prior registration.

To enable it, use the `cimd(true)` option in `McpAuthorizationServerConfigurer` (disabled by default):

```java
@Bean
SecurityFilterChain securityFilterChain(HttpSecurity http) {
    return http
            .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
            .with(McpAuthorizationServerConfigurer.mcpAuthorizationServer(), mcp -> {
                mcp.cimd(true);
            })
            .formLogin(withDefaults())
            .build();
}
```

When CIMD is enabled, the authorization server:
- Advertises `client_id_metadata_document` in its authorization server metadata
- Accepts client_id URLs and fetches the corresponding metadata document to look up the client

You also need to declare a `ClientIdMetadataDocumentRegisteredClientRepository` bean, which is responsible
for fetching and validating the remote metadata document. If you also want to support traditionally registered
clients (pre-registered or DCR) alongside CIMD, wrap both in a `DelegatingRegisteredClientRepository`.

```java
@Bean
ClientIdMetadataDocumentRegisteredClientRepository cimdClientRepository() {
    var repository = new ClientIdMetadataDocumentRegisteredClientRepository();
    repository.setMetadataDocumentResolver(new DefaultClientIdMetadataDocumentResolver());
    // Set allowLoopback=true in development to accept http://localhost URLs
    repository.setMetadataValidator(new DefaultClientMetadataValidator(new DefaultUrlValidator(false)));
    repository.setClientIdUrlValidator(new ClientIdUrlValidator(false));
    return repository;
}
```

The authorization server validates the redirect URI in an authorization request against
the redirect URIs from the client metadata document. Some clients, such as Claude Code, use a dynamic port with
the `localhost` host. To support those clients, configure `LocalhostWildcardPortValidator`
alongside Spring Authorization Server's default scope validator:

```java
@Bean
SecurityFilterChain securityFilterChain(
        HttpSecurity http) {
    return http
            .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
            .with(McpAuthorizationServerConfigurer.mcpAuthorizationServer(), mcp -> {
                mcp.cimd(true);
                mcp.authorizationCodeRequestValidator(
                        new LocalhostWildcardPortValidator()
                                .andThen(DEFAULT_SCOPE_VALIDATOR));
            })
            .formLogin(withDefaults())
            .build();
}
```

### Known limitations

- Spring WebFlux servers are not supported.
- Every client supports ALL `resource` identifiers.

## Samples

The `samples` directory contains samples for these libraries.
A [README.md](https://github.com/spring-ai-community/mcp-security/tree/main/samples) contains instructions for running
those samples.

A special directory is `samples/integration-tests`, which contains integration tests for all the submodules in this
project.

## Integrations

This is a work-in-progress, but with `mcp-server-security`, and a supporting `mcp-authorization-server`, you should be
able to integrate with Cursor, Claude Code, and the MCP inspector.

Note: if you use the MCP Inspector you may need to turn off CSRF and CORS protection.

## License

This project is licensed under the Apache License 2.0 - see the [LICENSE](LICENSE) file for details.

---

**Note:** This is a community-driven project and is not officially endorsed by Spring AI or the MCP project.

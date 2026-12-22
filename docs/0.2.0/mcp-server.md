# MCP Server Security

Part of the [MCP Security 0.2.0 documentation](README.md).

Provides OAuth 2.0 resource server capabilities
for [Spring AI's MCP servers](https://docs.spring.io/spring-ai/reference/api/mcp/mcp-server-boot-starter-docs.html).
It also provides basic support for API-key based servers.
OAuth2 and API-key authentication are compatible with Spring WebMVC-based servers only.
[Origin validation](#origin-validation) additionally supports Spring WebFlux.

## Quick start with `mcp-server-security-spring-boot` (recommended)

The easiest way to add OAuth2 security to your MCP server is with the Boot auto-configuration module.
It provides a default `SecurityFilterChain` that secures all endpoints, with no additional configuration
required beyond setting the issuer URI.

*Maven*

```xml

<dependencies>

    <dependency>
        <groupId>org.springaicommunity</groupId>
        <artifactId>mcp-server-security-spring-boot</artifactId>
        <version>0.2.0</version>
    </dependency>

</dependencies>
```

*Gradle*

```groovy
implementation("org.springaicommunity:mcp-server-security-spring-boot:0.2.0")
```

Then configure your `application.properties`:

```properties
spring.ai.mcp.server.name=my-cool-mcp-server
spring.ai.mcp.server.protocol=STREAMABLE

# The issuer URI of the authorization server
spring.security.oauth2.resourceserver.jwt.issuer-uri=http://localhost:9000

# RECOMMENDED: the public URL of the MCP server, see "Audience validation" below.
# It does not turn on audience validation.
spring.ai.mcp.server.security.resource-identifier=https://mcp.example.com/mcp
```

That's it. When `spring.security.oauth2.resourceserver.jwt.issuer-uri` is set, the auto-configuration
creates a `SecurityFilterChain` that secures all endpoints using the `McpServerOAuth2Configurer`.

To customize the configurer, declare `Customizer<McpServerOAuth2Configurer>` beans. They are applied in order, after
the properties, and can override them:

```java
@Bean
Customizer<McpServerOAuth2Configurer> mcpServerOAuth2Customizer() {
    return mcp -> mcp.validateAudienceClaim(true);
}
```

For a complete working example, see the
[sample-mcp-server](https://github.com/spring-ai-community/mcp-security/tree/main/samples/legacy/sample-mcp-server) module.

### When you define your own `SecurityFilterChain`

The auto-configuration backs off as soon as the application defines a `SecurityFilterChain` bean, for example for its
own login page. It then does not secure the MCP server, and neither the `spring.ai.mcp.server.security.*` properties
nor `Customizer<McpServerOAuth2Configurer>` beans are used: origin validation is off. Apply `McpServerOAuth2Configurer` in your own chain, see
[Usage: OAuth2](#usage-oauth2), and configure origin validation on the configurer, see [WebMVC servers](#webmvc-servers).

This only applies to WebMVC servers. On WebFlux, origin validation applies to every `SecurityWebFilterChain`, including
yours. [Binding `requestState` to the user](#modern-protocol-2026-07-28-binding-requeststate-to-the-user) does not
depend on the filter chain either.

## Manual setup with `mcp-server-security`

If you prefer wiring beans yourself (e.g. for advanced customization, API key support, or non-Boot use-cases),
you can use the lower-level `mcp-server-security` module directly.

*Maven*

```xml

<dependencies>

    <dependency>
        <groupId>org.springaicommunity</groupId>
        <artifactId>mcp-server-security</artifactId>
        <version>0.2.0</version>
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
implementation("org.springaicommunity:mcp-server-security:0.2.0")
implementation("org.springframework.boot:spring-boot-starter-security")

// OPTIONAL
// If you would like to use OAuth2, ensure you import the Resource Server dependencies
implementation("org.springframework.boot:spring-boot-starter-oauth2-resource-server")
```

## Usage: OAuth2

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

                            // RECOMMENDED: the public URL of the MCP server.
                            // Defaults to the `/mcp` path on the host of the request.
                            // See "Audience validation" below
                            //
                            // mcpAuthorization.resource(ResourceIdentifier.uri("https://mcp.example.com/mcp"));

                            // OPTIONAL: enforce the `aud` claim in the JWT token.
                            // Not all authorization servers support resource indicators,
                            // so it may be absent. Defaults to `false`.
                            // See RFC 8707 Resource Indicators for OAuth 2.0
                            // https://www.rfc-editor.org/rfc/rfc8707.html
                            //
                            // mcpAuthorization.validateAudienceClaim(true);

                            // OPTIONAL: bind the MCP session to the user's identity
                            // This ensures that a session created by a user can only be accessed by that user
                            // Requests with a token without a "sub" claim are rejected, see "Session binding" below
                            //
                            // mcpAuthorization.sessionBinding(Customizer.withDefaults());
                        }
                )
                .build();
    }
}
```

### Audience validation

With `validateAudienceClaim(true)`, the MCP server only accepts tokens whose `aud` claim contains its resource
identifier, the [RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707) resource indicator, as required by the
[MCP specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization#token-audience-binding-and-validation).
This prevents another MCP server that uses the same authorization server from replaying its tokens to yours.

The resource identifier is the public URL of your MCP server. Set it with `ResourceIdentifier.uri(...)`. It is compared
as-is with the `aud` claim, so write it percent-encoded, e.g. `https://mcp.example.com/caf%C3%A9`, not
`https://mcp.example.com/café`. The application fails to start otherwise. The same applies to
`ResourceIdentifier.path(...)`.

```java
mcpAuthorization.resource(ResourceIdentifier.uri("https://mcp.example.com/mcp"))
        .validateAudienceClaim(true);
```

With `mcp-server-security-spring-boot`, set the `spring.ai.mcp.server.security.resource-identifier` property instead.
It only applies to the auto-configured `SecurityFilterChain`. It does not turn on audience validation: also call
`validateAudienceClaim(true)` in a `Customizer<McpServerOAuth2Configurer>` bean.

It is also used for the `resource` of the protected resource metadata, and for the `resource_metadata` URL in the
`WWW-Authenticate` header. The root metadata URL, `/.well-known/oauth-protected-resource`, returns `404`: it would
describe `https://mcp.example.com`, not your MCP server.

When the application has a context path, the `resource_metadata` URL keeps it in front of the well-known path if the
path of the resource identifier starts with the context path. For example, with context path `/api`:

| Resource identifier                | `resource_metadata` URL                                              |
|------------------------------------|----------------------------------------------------------------------|
| `https://mcp.example.com/api/mcp`  | `https://mcp.example.com/api/.well-known/oauth-protected-resource/mcp` |
| `https://mcp.example.com/mcp`, behind a proxy that adds `/api` | `https://mcp.example.com/.well-known/oauth-protected-resource/mcp` |

This does not work when a proxy adds a context path that is also the first segment of the public path, e.g. context
path `/mcp` and resource identifier `https://mcp.example.com/mcp`.

With several `SecurityFilterChain`s, only the one that matches `/.well-known/**` serves the protected resource metadata.
With `ResourceIdentifier.uri(...)`, that chain uses its own resource identifier for every metadata URL.

By default, the resource identifier is `ResourceIdentifier.path("/mcp")`: the scheme, host and port come from the
request, from the `Host` header, or from the `X-Forwarded-*` headers when forwarded headers are enabled. Clients choose
these headers, so with `validateAudienceClaim(true)`, a client can send a token issued for
`https://other-server.example.com/mcp` with `Host: other-server.example.com`, and the server accepts it. Only use
`ResourceIdentifier.path(...)` with audience validation when the MCP server can only be reached through a proxy that
sets the `Host` and `X-Forwarded-*` headers.

When forwarded headers are enabled, the context path comes from the `X-Forwarded-Prefix` header, and it must be
percent-encoded, e.g. `/my%20api`, not `/my api`. Otherwise, unauthenticated requests fail with HTTP `500` instead of
`401`, because the `resource_metadata` URL of the `WWW-Authenticate` header cannot be built.

### Session binding

With `sessionBinding(...)`, every authenticated request must have a session binding ID. By default, it is the name of
the authentication: the `sub` claim of the token, or the ID of the API key. Authenticated requests without an ID get an
HTTP 403 response.

This applies to all authenticated requests that go through the `SecurityFilterChain`, not only to requests that use an
MCP session. It includes MCP requests without a session, and any other endpoint secured by the same filter chain. To
exclude other endpoints, secure them with a separate `SecurityFilterChain`.

Some authorization servers issue tokens without a `sub` claim, for example with the `client_credentials` grant. To accept
these tokens, set a resolver that returns another stable identifier:

```java
mcpAuthorization.sessionBinding(binding -> binding.sessionBindingIdResolver(request -> {
    var authentication = SecurityContextHolder.getContext().getAuthentication();
    if (authentication instanceof JwtAuthenticationToken jwt && !StringUtils.hasText(jwt.getName())) {
        var clientId = jwt.getToken().getClaimAsString("client_id");
        // The prefix avoids collisions between client IDs and user IDs
        return StringUtils.hasText(clientId) ? "client:" + clientId : null;
    }
    if (authentication == null || authentication instanceof AnonymousAuthenticationToken) {
        return null;
    }
    return authentication.getName();
}));
```

Requests that are not authenticated do not need an ID, and the sessions they create are not bound. They cannot use a
session that is bound to a user.

#### Session binding repository

Session bindings are stored in an `McpSessionBindingRepository`, separately from the sessions, which the MCP transport
manages. By default, it is an `InMemoryMcpSessionBindingRepository`:

- Bindings are kept in local memory. They are not shared between instances, and are lost on restart.
- There is no limit on the number of bindings.
- A binding is removed when its session receives no request for 48 hours. Change this with `setSessionTimeout(...)`.

To use your own implementation, for example backed by a database, expose it as a bean, or call
`binding.sessionBindingRepository(...)`. When `findSessionBindingId` returns `null`, the session is considered not bound.

#### Align the session timeouts

**A binding must outlive its session.** If the binding is removed first, the session is no longer bound, and any
authenticated user who has the session ID can use it. Configure the MCP transport to evict idle sessions, and keep the
timeout of the session binding repository at least twice as long: transports check for idle sessions periodically, so a
session can stay for up to twice its idle timeout.

The Spring AI WebMVC transport **does not evict idle sessions by default**. Set `sessionIdleTimeout` with a customizer:

```java
@Bean
McpServerCustomizer<WebMvcStreamableServerTransportProvider.Builder> sessionIdleTimeoutCustomizer() {
    return transport -> transport.sessionIdleTimeout(Duration.ofMinutes(30));
}
```

If you set `spring.ai.mcp.server.streamable-http.keep-alive-interval`, the idle timeout must be longer than that interval.

The default 48 hours for bindings works with this configuration. To use another value, expose the repository as a bean:

```java
@Bean
McpSessionBindingRepository mcpSessionBindingRepository() {
    var repository = new InMemoryMcpSessionBindingRepository();
    repository.setSessionTimeout(Duration.ofHours(2));
    return repository;
}
```

The MCP Java SDK's `HttpServletStreamableServerTransportProvider` evicts idle sessions every 30 minutes by default, see
`sessionSweepInterval(...)`. It keeps sessions that have an open stream, even when they receive no requests. Make sure
that the timeout of the repository is longer than the time a client can keep a stream open without sending a request.

## Special case: only secure tool calls with OAuth2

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

## Usage: API keys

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

## Origin validation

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

On WebMVC, these properties are only used by the auto-configured filter chain. With your own `SecurityFilterChain`,
configure origin validation on the configurer, see
[When you define your own `SecurityFilterChain`](#when-you-define-your-own-securityfilterchain).

### WebMVC servers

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


### WebFlux servers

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

## Modern protocol (`2026-07-28`): binding `requestState` to the user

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

## Known limitations

- The deprecated SSE transport is not supported.
  Use [Streamable HTTP](https://modelcontextprotocol.io/specification/2025-06-18/basic/transports#streamable-http)
  or [stateless transport](https://modelcontextprotocol.io/sdk/java/mcp-server#stateless-streamable-http-webmvc). (the
  link for stateless does not work out of the box, reload the page if required)
- WebFlux-based servers are only supported for [origin validation](#origin-validation). OAuth2 and API-key
  authentication require WebMVC.
- Opaque tokens are not supported. Use JWT.

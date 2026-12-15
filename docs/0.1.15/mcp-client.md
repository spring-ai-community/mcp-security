# MCP Client Security

Part of the [MCP Security 0.1.15 documentation](README.md).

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

## Quick start with `mcp-client-security-spring-boot` (recommended)

The easiest way to add OAuth2 support to your MCP clients is with the Boot auto-configuration module.

*Maven*

```xml

<dependencies>

    <dependency>
        <groupId>org.springaicommunity</groupId>
        <artifactId>mcp-client-security-spring-boot</artifactId>
        <version>0.1.15</version>
    </dependency>
    <dependency>
        <groupId>org.springframework.ai</groupId>
        <artifactId>spring-ai-starter-mcp-client</artifactId>
    </dependency>

</dependencies>
```

*Gradle*

```groovy
implementation("org.springaicommunity:mcp-client-security-spring-boot:0.1.15")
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
spring.ai.mcp.client.authorization.dynamic-client-registration.allow-loopback-addresses=true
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
- Various `McpClientConfigurer` to update MCP transports and MCP clients so a token is added on every request

For a complete working example, see the
[sample-mcp-client](https://github.com/spring-ai-community/mcp-security/tree/v0.1.15/samples/sample-mcp-client) module.

## Manual setup with `mcp-client-security`

If you prefer wiring beans yourself (e.g. for advanced or non-Boot use-cases), you can use the lower-level
`mcp-client-security` module directly.

*Maven*

```xml

<dependency>
    <groupId>org.springaicommunity</groupId>
    <artifactId>mcp-client-security</artifactId>
    <version>0.1.15</version>
</dependency>
```

*Gradle*

```groovy
implementation("org.springaicommunity:mcp-client-security:0.1.15")
```

## Authorization flows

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

## Dynamic Client Registration (DCR)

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
When disabled, ensure you either have a single `ClientRegistration` registered under
`spring.security.oauth2.client.registration`, or provide your own `OAuth2HttpClientTransportCustomizer` bean.
Scope step-up is still supported when DCR is disabled.

### URL Validation

As a security measure to prevent Server-Side Request Forgery (SSRF), MCP Security enforces HTTPS for all URLs involved
in the Dynamic Client Registration flow, including the resource metadata URL and the authorization server endpoints.
This validation is provided by the `UrlValidator` interface and its implementation.
For production use-cases, tailor the SSRF checks to your specific network setup with a custom implementation of
`UrlValidator`.

When using `mcp-client-security-spring-boot`, when running in development mode, you may need to allow HTTP urls. You can
explicitly allow HTTP for loopback addresses (like `localhost`, `127.0.0.1`, and `[::1]`) by setting the following
property:

```properties
spring.ai.mcp.client.authorization.dynamic-client-registration.allow-loopback-addresses=true
```

## Client ID Metadata Document (CIMD)

CIMD is an alternative to DCR where the client uses a URL as its `client_id`. This URL points to a JSON
metadata document hosted by the client itself. The authorization server fetches that document when processing
an authorization request.
There is no auto-configuration support for CIMD, so you need to manually declare a filter chain, and add the supporting
beans explicilty.


Add `McpClientOAuth2Configurer` to your security filter chain with CIMD enabled (this is the default):

```java
@Bean
SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
    return http
            .authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
            .with(new McpClientOAuth2Configurer(), mcp -> mcp.cimd(true))
            .build();
}
```

This registers a filter that serves the client metadata document at `/{registrationId}/client-id-metadata.json`, valid for any `{registrationId}`.

Then declare a `DefaultMcpOAuth2CimdClientManager` bean and use `OAuth2CimdHttpClientTransportCustomizer`
instead of the DCR variant:

```java
@Bean
McpOAuth2CimdClientManager cimdClientManager(
        McpMetadataDiscoveryService discoveryService,
        McpClientRegistrationRepository repo,
        UrlValidator urlValidator) {
    return new DefaultMcpOAuth2CimdClientManager(discoveryService, repo, urlValidator);
}

@Bean
McpClientCustomizer<HttpClientStreamableHttpTransport.Builder> transportCustomizer(
        OAuth2AuthorizedClientManager authorizedClientManager,
        McpClientRegistrationRepository repo,
        McpOAuth2CimdClientManager cimdClientManager) {
    return new OAuth2CimdHttpClientTransportCustomizer(authorizedClientManager, repo, cimdClientManager);
}
```

## Use with `McpClientOAuth2Configurer`

`McpClientOAuth2Configurer` is a Spring Security configurer that sets up OAuth2 client support for MCP,
including authorization request and token request customization (e.g. adding the `resource=` parameter).

You can also use it to pre-register OAuth2 clients for specific MCP servers:

```java

@Configuration
@EnableWebSecurity
class SecurityConfiguration {

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        return http
                .authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
                .with(McpClientOAuth2Configurer.mcpClientOAuth2(), mcpOAuth2 -> {
                    // Pre-register an OAuth2 client for a specific MCP server
                    mcpOAuth2.registerMcpOAuth2Client("my-mcp-server", "http://localhost:8090/mcp");
                    // Optionally set the base URL for redirect URIs
                    // mcpOAuth2.baseUrl("http://localhost:8080");
                })
                .build();
    }

}
```

## Use with `spring-ai-starter-mcp-client` (HttpClient-based)

When using `spring-ai-starter-mcp-client`, the underlying MCP client transport is based on the JDK's
`HttpClient`.

**With auto-configuration (`mcp-client-security-spring-boot`):**
The `OAuth2HttpClientTransportCustomizer` is auto-configured and applies OAuth2 support
(request customization and authorization error handling) to each transport automatically. No extra beans are needed.

**Manual configuration:**
You can expose an `OAuth2HttpClientTransportCustomizer` bean, which configures both the request customizer
and the authorization error handler on each transport:

```java

@Configuration
class McpConfiguration {

    @Bean
    OAuth2HttpClientTransportCustomizer transportCustomizer(
            OAuth2AuthorizedClientManager clientManager,
            ClientRegistrationRepository clientRegistrationRepository,
            McpOAuth2ClientManager mcpOAuth2ClientManager
    ) {
        return new OAuth2HttpClientTransportCustomizer(
                clientManager,
                clientRegistrationRepository,
                mcpOAuth2ClientManager
        );
    }

}
```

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
When not using the Boot auto-configuration, you need to add an `AuthenticationMcpTransportContextProvider`:

```java

@Configuration
class McpConfiguration {

    @Bean
    McpClientCustomizer<McpClient.SyncSpec> syncClientCustomizer() {
        return (name, syncSpec) ->
                syncSpec.transportContextProvider(
                        new AuthenticationMcpTransportContextProvider()
                );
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

## Use with `spring-ai-starter-mcp-client-webflux`

When using `spring-ai-starter-mcp-client-webflux`, the underlying MCP client transport will be based on a Spring
reactive `WebClient`.
In that case, you can expose a bean of type `WebClient.Builder`, configured with an MCP implementation of
`ExchangeFilterFunction`.
Depending on your [authorization flow](#authorization-flows) of choice, you may use one of the following
implementations:

- `McpOAuth2AuthorizationCodeExchangeFilterFunction` (preferred)
- `McpOAuth2ClientCredentialsExchangeFilterFunction` (machine-to-machine)
- `McpOAuth2HybridExchangeFilterFunction` (last resort)

All these filter functions rely on authentication data passed through `McpTransportContext`.
When not using the Boot auto-configuration, you need to add an `AuthenticationMcpTransportContextProvider`:

```java

@Configuration
class McpConfiguration {

    @Bean
    McpClientCustomizer<McpClient.SyncSpec> syncClientCustomizer() {
        return (name, syncSpec) ->
                syncSpec.transportContextProvider(
                        new AuthenticationMcpTransportContextProvider()
                );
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

## Use with streaming chat client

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

## Customize HTTP requests beyond MCP Security's OAuth2 support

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
    McpClientCustomizer<McpClient.SyncSpec> syncClientCustomizer() {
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
    McpClientCustomizer<McpClient.SyncSpec> syncClientCustomizer() {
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

## Programmatically configure MCP clients

If you'd like to bypass Spring AI's autoconfiguration altogether, you can create the MCP clients programmatically.
The easiest way is to draw some inspiration on the transport
auto-configurations ([HttpClient](https://github.com/spring-projects/spring-ai/blob/main/auto-configurations/mcp/spring-ai-autoconfigure-mcp-client-httpclient/src/main/java/org/springframework/ai/mcp/client/httpclient/autoconfigure/StreamableHttpHttpClientTransportAutoConfiguration.java), [WebClient](https://github.com/spring-projects/spring-ai/blob/main/auto-configurations/mcp/spring-ai-autoconfigure-mcp-client-webflux/src/main/java/org/springframework/ai/mcp/client/webflux/autoconfigure/StreamableHttpWebFluxTransportAutoConfiguration.java))
as well as
the [client auto-configuration](https://github.com/spring-projects/spring-ai/blob/main/auto-configurations/mcp/spring-ai-autoconfigure-mcp-client-common/src/main/java/org/springframework/ai/mcp/client/common/autoconfigure/McpClientAutoConfiguration.java).

All in all, it could look like so:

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

    return McpClient.sync(transport)
            .clientInfo(clientInfo)
            .requestTimeout(commonProps.getRequestTimeout())
            .transportContextProvider(new AuthenticationMcpTransportContextProvider())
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

    return McpClient.sync(transport)
            .clientInfo(clientInfo)
            .requestTimeout(commonProperties.getRequestTimeout())
            .transportContextProvider(new AuthenticationMcpTransportContextProvider())
            .build();
}
```

You can then add it to the tools available to a chat client:

```java
var chatResponse = chatClient.prompt("Prompt the LLM to _do the thing_")
        .toolCallbacks(new SyncMcpToolCallbackProvider(mcpClient1, mcpClient2, mcpClient3))
        .call()
        .content();
```

## Known limitations

- Spring WebFlux servers are not supported.
- Spring AI autoconfiguration initializes the MCP client on app start.
  Most MCP servers want calls to be authenticated with a token, so you
  need to turn initialization off with `spring.ai.mcp.client.initialized=false`.

Note:

- Unlike the `mcp-server-security` module, the client implementation supports the SSE transport, both with `HttpClient`
  and `WebClient`.

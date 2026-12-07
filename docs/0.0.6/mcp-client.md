# MCP Client Security

Part of the [MCP Security 0.0.6 documentation](README.md).

Provides OAuth 2 support
for [Spring AI's MCP clients](https://docs.spring.io/spring-ai/reference/api/mcp/mcp-client-boot-starter-docs.html),
with both HttpClient-based clients (from `spring-ai-starter-mcp-client`) and
WebClient-based clients (from `spring-ai-starter-mcp-client-webflux`).
This module supports `McpSyncClient`s only.

## Add to your project

*Maven*

```xml

<dependency>
    <groupId>org.springaicommunity</groupId>
    <artifactId>mcp-client-security</artifactId>
    <version>0.0.6</version>
</dependency>
```

*Gradle*

```groovy
implementation("org.springaicommunity:mcp-client-security:0.0.6")
```

## Authorization flows

For our MCP clients, there are three flows available for obtaining tokens:

- `authorization_code`-based flows. This is the flow that the MCP spec illustrates.
  A user is present, and the MCP client makes HTTP requests using a bearer token on behalf of that user.
- `client_credentials`-based flows. This is not detailed in the spec, but compatible.
  Client credentials is for machine-to-machine use-cases, where there is no human is in the loop.
  The MCP clients makes HTTP request with a token for itself.
- Hybrid flows. In some use-cases, the user might not be present for some MCP client calls, such
  as `initialize` or `tools/list`.
  In that case, the MCP client makes calls with `client_credentials` tokens representing the client itself.
  But the user may be present for `tools/call`, and in that case, the client will use an `authorization_code` token
  representing the user.

🤔 Which flow should I use?

- If there are user-level permission, AND you know every MCP request will be made within the context of a user request
  (ensure there are no `tools/list` calls on app startup), then use the `authorization_code` flow, with either
  `OAuth2AuthorizationCodeSyncHttpRequestCustomizer` or `McpOAuth2AuthorizationCodeExchangeFilterFunction`.
- If there are no user-level permissions, and you want to secure "client-to-server" communication with an access token,
  use the `client_credentials` flow, with either `OAuth2ClientCredentialsSyncHttpRequestCustomizer` or
  `McpOAuth2ClientCredentialsExchangeFilterFunction`.
- If there are user-level permission, AND you configure your MCP clients using Spring Boot properties (such as
  `spring.ai.mcp.client.streamable-http.connections.<server-name>.url=<server-url>`), then, on application startup,
  Spring AI will try to list the tools. And startup happens without a user present. In that specific case, use a hybrid
  flow, with either `OAuth2HybridSyncHttpRequestCustomizer` or `McpOAuth2HybridExchangeFilterFunction`.

## Setup for all use-cases

In every case, you need to activate Spring Security's OAuth2 client support.
Add the following properties to your `application.properties` file.
Depending on the flow you chose (see above), you may need one or both client registrations:

```properties
# Ensure MCP clients are sync
spring.ai.mcp.client.type=SYNC
# Ensure that you do not initialize the clients on startup
spring.ai.mcp.client.initialized=false
#
#
# For obtaining tokens for calling the tool
# When using the hybrid flow or authorization_code flow, this registers a client
# called "authserver". If using client_credentials, do not include this:
spring.security.oauth2.client.registration.authserver.client-id=<THE CLIENT ID>
spring.security.oauth2.client.registration.authserver.client-secret=<THE CLIENT SECRET>
spring.security.oauth2.client.registration.authserver.authorization-grant-type=authorization_code
spring.security.oauth2.client.registration.authserver.provider=authserver
#
# When using the hybrid flow or client_credentials flow, this registers a client
# called "authserver-client-credentials". If using authorization_code, do not include this:
spring.security.oauth2.client.registration.authserver-client-credentials.client-id=<THE CLIENT ID>
spring.security.oauth2.client.registration.authserver-client-credentials.client-secret=<THE CLIENT SECRET>
spring.security.oauth2.client.registration.authserver-client-credentials.authorization-grant-type=client_credentials
spring.security.oauth2.client.registration.authserver-client-credentials.provider=authserver
#
# Both clients above rely on the authorization server, specified by its issuer URI:
spring.security.oauth2.client.provider.authserver.issuer-uri=<THE ISSUER URI OF YOUR AUTH SERVER>
```

Then, create a configuration class, activating the OAuth2 client capabilities with a `SecurityFilterChain`.

```java

@Configuration
@EnableWebSecurity
class SecurityConfiguration {

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        return http
                // in this example, the client app has no security on its endpoints
                .authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
                // turn on OAuth2 support
                .oauth2Client(Customizer.withDefaults())
                .build();
    }

}
```

If you already have a filter chain configured, ensure that `.oauth2Client(...)` is on.

## Use with `spring-ai-starter-mcp-client`

When using `spring-ai-starter-mcp-client`, the underlying MCP client transport will be based on the JDK's
`HttpClient`.
In that case, you can expose a bean of type `McpSyncHttpClientRequestCustomizer`.
Depending on your [authorization flow](#authorization-flows) of choice, you may use one of the following
implementations:

- `OAuth2AuthorizationCodeSyncHttpRequestCustomizer` (preferred)
- `OAuth2ClientCredentialsSyncHttpRequestCustomizer` (machine-to-machine)
- `OAuth2HybridSyncHttpRequestCustomizer` (last resort)

All these request customizers rely on request and authentication data.
That data is passed through
`McpTransportContext` ([MCP docs](https://modelcontextprotocol.io/sdk/java/mcp-client#adding-context-information)).
To make that information available, you also need to add an `AuthenticationMcpTransportContextProvider` to your MCP Sync
Client.
Tying it all together, taking `OAuth2AuthorizationCodeSyncHttpRequestCustomizer` as an example:

```java

@Configuration
class McpConfiguration {

    @Bean
    McpSyncClientCustomizer syncClientCustomizer() {
        return (name, syncSpec) ->
                syncSpec.transportContextProvider(
                        new AuthenticationMcpTransportContextProvider()
                );
    }

    @Bean
    McpSyncHttpClientRequestCustomizer requestCustomizer(
            OAuth2AuthorizedClientManager clientManager
    ) {
        // The clientRegistration name, "authserver",
        // must match the name in application.properties
        return new OAuth2AuthorizationCodeSyncHttpRequestCustomizer(
                clientManager,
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

All these request customizers rely on request and authentication data.
That data is passed through
`McpTransportContext` ([MCP docs](https://modelcontextprotocol.io/sdk/java/mcp-client#adding-context-information)).
To make that information available, you also need to add an `AuthenticationMcpTransportContextProvider` to your MCP Sync
Client.
Tying it all together, taking `McpOAuth2AuthorizationCodeExchangeFilterFunction` as an example:

```java

@Configuration
class McpConfiguration {

    @Bean
    McpSyncClientCustomizer syncClientCustomizer() {
        return (name, syncSpec) ->
                syncSpec.transportContextProvider(
                        new AuthenticationMcpTransportContextProvider()
                );
    }

    @Bean
    WebClient.Builder mcpWebClientBuilder(OAuth2AuthorizedClientManager clientManager) {
        // The clientRegistration name, "authserver", must match the name in application.properties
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

If you'd like to modify HTTP requests beyond what MCP Security provide, you can create your own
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

## Programmatically configure MCP clients

If you'd like to use Spring AI's autoconfiguration altogether, you can create the MCP clients programmatically.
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
- Spring AI autoconfiguration initializes the MCP client app start.
  Most MCP servers want calls to be authenticated with a token, so you
  need to turn initialization off with `spring.ai.mcp.client.initialized=false`.

Note:

- Unlike the `mcp-server-security` module, the client implementation supports the SSE transport, both with `HttpClient`
  and `WebClient`.

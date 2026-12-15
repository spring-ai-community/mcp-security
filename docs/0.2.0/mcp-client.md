# MCP Client Security

Part of the [MCP Security 0.2.0 documentation](README.md).

Provides OAuth 2 support
for [Spring AI's MCP clients](https://docs.spring.io/spring-ai/reference/api/mcp/mcp-client-boot-starter-docs.html).
This module supports `McpSyncClient`s only, with HttpClient-based clients (from `spring-ai-starter-mcp-client`) and
WebClient-based clients (from `spring-ai-starter-mcp-client-webflux`).

Key features:

- OAuth2 `authorization_code` and `client_credentials` flows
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
        <version>0.2.0</version>
    </dependency>
    <dependency>
        <groupId>org.springframework.ai</groupId>
        <artifactId>spring-ai-starter-mcp-client</artifactId>
    </dependency>

</dependencies>
```

*Gradle*

```groovy
implementation("org.springaicommunity:mcp-client-security-spring-boot:0.2.0")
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
- `UrlValidator`, `ProtectedResourceValidator`, `McpMetadataDiscoveryService` and `DynamicClientRegistrationService`:
  infrastructure for DCR. See [Protected Resource Metadata validation](#protected-resource-metadata-validation).
- `RefreshTokenOAuth2AuthorizedClientProvider` and
  `OAuth2AccessTokenResponseClient<OAuth2ClientCredentialsGrantRequest>`: add the MCP server's `resource=` parameter to
  refresh token and client credentials token requests.
  See [Refresh tokens and client credentials](#refresh-tokens-and-client-credentials).
- Various `McpClientConfigurer` to update MCP transports and MCP clients so a token is added on every request

MCP clients obtain tokens for authenticated users only, not for anonymous users, and only during a servlet request
that goes through a filter chain configured with `McpClientOAuth2Configurer`. Background threads can reuse those
tokens. See [Users and token storage](#users-and-token-storage).

For a complete working example, see the
[sample-mcp-client](https://github.com/spring-ai-community/mcp-security/tree/main/samples/legacy/sample-mcp-client) module.

## Manual setup with `mcp-client-security`

If you prefer wiring beans yourself (e.g. for advanced or non-Boot use-cases), you can use the lower-level
`mcp-client-security` module directly.

*Maven*

```xml

<dependency>
    <groupId>org.springaicommunity</groupId>
    <artifactId>mcp-client-security</artifactId>
    <version>0.2.0</version>
</dependency>
```

*Gradle*

```groovy
implementation("org.springaicommunity:mcp-client-security:0.2.0")
```

## Authorization flows

For MCP clients, there are two flows available for obtaining tokens:

- `authorization_code`-based flows. This is the flow that the MCP spec illustrates.
  A user is present, and the MCP client makes HTTP requests using a bearer token on behalf of that user.
- `client_credentials`-based flows. This is not detailed in the spec, but compatible.
  Client credentials is for machine-to-machine use-cases, where there is no human in the loop.
  The MCP client makes HTTP requests with a token for itself.

🤔 Which flow should I use?

- If there are user-level permissions, AND you know every MCP request will be made within the context of a user request
  (ensure there are no `tools/list` calls on app startup), then use the `authorization_code` flow.
- If there are no user-level permissions, and you want to secure "client-to-server" communication with an access token,
  use the `client_credentials` flow.
- If there are user-level permissions, AND you configure your MCP clients using Spring Boot properties (such as
  `spring.ai.mcp.client.streamable-http.connections.<server-name>.url=<server-url>`), then, on application startup,
  Spring AI will try to initialize the clients, without a user present. Turn this off with
  `spring.ai.mcp.client.initialized=false`, and use the `authorization_code` flow.

## Users and token storage

With the `authorization_code` flow, MCP clients obtain tokens for the user in the security context, when the MCP
request is made. This applies to every protocol version, legacy (`2025-11-25` and earlier) and modern
(`2026-07-28`), with `HttpClient` and `WebClient` transports.

- `AuthenticationMcpTransportContextProvider` captures the current `Authentication` and, during a servlet request,
  the base URL of the request, in an `McpOAuth2ClientContext` record. It does not capture the servlet request.
- When there is no user, or the user is anonymous, nothing is captured. `authorization_code` customizers and filters
  send the request without a token. A resulting HTTP 401 reaches the
  caller: no client is registered, and the user is not redirected to the authorization server. Anonymous users all
  share the same principal name, so they would share the same tokens.
- Tokens are stored by principal name, in the `OAuth2AuthorizedClientService`, through an
  `McpOAuth2AuthorizedClientManager`.

`McpOAuth2AuthorizedClientManager` supports the `authorization_code` and `refresh_token` grants. It delegates to
Spring Security's `AuthorizedClientServiceOAuth2AuthorizedClientManager`.

With `mcp-client-security-spring-boot`, the auto-configuration creates an `McpOAuth2AuthorizedClientManager` for the
MCP transports. It does not use your `OAuth2AuthorizedClientManager` bean.

After the user authorizes, `McpClientOAuth2Configurer` stores the token with the `OAuth2AuthorizedClientRepository`
bean. Spring Boot's auto-configuration provides an
`AuthenticatedPrincipalOAuth2AuthorizedClientRepository` backed by the `OAuth2AuthorizedClientService`. If you define
your own repository bean, it must store tokens in that same service. Otherwise, MCP clients do not find the token, and
the user is redirected to the authorization server again and again.

Without the Boot auto-configuration, create it yourself, and pass it to the customizers and filters:

```java
var clientManager = new McpOAuth2AuthorizedClientManager(clientRegistrationRepository, authorizedClientService,
        refreshTokenProvider);
```

The `refreshTokenProvider` is a `RefreshTokenOAuth2AuthorizedClientProvider` that adds the `resource=` parameter to
refresh token requests, see [Refresh tokens and client credentials](#refresh-tokens-and-client-credentials). It is
optional: without it, use the two-argument constructor, and tokens are not refreshed. Do not expose the manager as a bean: any `OAuth2AuthorizedClientManager` bean replaces the
one Spring Security creates for the rest of the application.

⚠️ Do not use Spring Security's default `OAuth2AuthorizedClientManager`, a `DefaultOAuth2AuthorizedClientManager`: it
only works during the servlet request, and MCP transports send requests on other threads. The customizers and filters
reject it when they are created.

### Obtaining tokens requires a servlet request

A user gets a new `authorization_code` token only when the MCP request is made during an HTTP servlet request that
goes through a `SecurityFilterChain` configured with `McpClientOAuth2Configurer.mcpClientOAuth2()` (see
[Use with `McpClientOAuth2Configurer`](#use-with-mcpclientoauth2configurer)). When there is no token, or it needs
more scopes, or its refresh token is rejected, the MCP client throws a `ClientAuthorizationRequiredException`. The
filter chain catches it and redirects the user's browser to the authorization server, then stores the token when the
browser comes back.

Once a principal has a token, the MCP client can reuse it outside a servlet request, for example on a background
thread, as long as the user is in the security context when the MCP request is made (see Spring Security's
`DelegatingSecurityContextExecutor`, or [Use with streaming chat client](#use-with-streaming-chat-client)). Expired
access tokens are refreshed there too, with the `refresh_token` grant. But if the user must authorize again, there is
no browser to redirect: the `ClientAuthorizationRequiredException` is thrown to the caller, and the MCP request
fails. Have the user make one MCP request in a servlet request first, for example by listing tools on a page they
visit.

### Anonymous users (demos only)

MCP clients do not obtain `authorization_code` tokens for anonymous users. For demos, where users do not log in, you
can log each visitor in as a new user, saved in the HTTP session like a regular login, with a filter that runs before
Spring Security's `AnonymousAuthenticationFilter`:

```java
class DemoUserFilter extends OncePerRequestFilter {

    private final SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder
        .getContextHolderStrategy();

    private final SecurityContextRepository securityContextRepository = new HttpSessionSecurityContextRepository();

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (this.securityContextHolderStrategy.getContext().getAuthentication() == null) {
            var context = this.securityContextHolderStrategy.createEmptyContext();
            context.setAuthentication(new DemoUserAuthenticationToken("demo-user-" + UUID.randomUUID()));
            this.securityContextHolderStrategy.setContext(context);
            this.securityContextRepository.saveContext(context, request, response);
        }
        chain.doFilter(request, response);
    }

    /**
     * A demo user, authenticated with no credentials.
     */
    static final class DemoUserAuthenticationToken extends AbstractAuthenticationToken {

        private final String username;

        DemoUserAuthenticationToken(String username) {
            super(AuthorityUtils.createAuthorityList("ROLE_USER"));
            this.username = username;
            setAuthenticated(true);
        }

        @Override
        public Object getCredentials() {
            return "";
        }

        @Override
        public Object getPrincipal() {
            return this.username;
        }

    }

}
```

```java
http.addFilterBefore(new DemoUserFilter(), AnonymousAuthenticationFilter.class);
```

⚠️ This user is not anonymous: every visitor passes `authenticated()` authorization rules. Tokens stay in the
`OAuth2AuthorizedClientService` after the session ends, and do not follow the user if they log in later. Do not use
this in production. The [samples](https://github.com/spring-ai-community/mcp-security/tree/main/samples) use this filter.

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
CIMD is enabled by default (`spring.ai.mcp.client.authorization.cimd.enabled=true`). When CIMD or DCR is enabled,
each MCP client connection uses the client registration with the same name, and registers it if it does not exist.
When both are disabled, ensure you either have a single `ClientRegistration` registered under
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
spring.ai.mcp.client.authorization.allow-loopback-addresses=true
```

### Protected Resource Metadata validation

`McpMetadataDiscoveryService` tries the Protected Resource Metadata URLs in order: the `resource_metadata` URL from the
`WWW-Authenticate` challenge, the well-known URL with the MCP server path, then the well-known URL at the root. It uses
the first document it finds, and fails when that document does not pass the `ProtectedResourceValidator`.

The default, `ExactProtectedResourceValidator`, follows
[RFC 9728 §3.3](https://datatracker.ietf.org/doc/html/rfc9728#section-3.3): the `resource` must be the MCP server URL,
or its origin for the root well-known URL. Values are compared as strings. To accept other values, for example a
`resource` that is a prefix of the MCP server URL, provide your own `ProtectedResourceValidator` bean. It receives
the MCP server URL, the metadata URL, how that URL was obtained (`ResourceMetadataSource`) and the document.

## Client ID Metadata Document (CIMD)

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
        McpClientRegistrationRepository repo,
        OAuth2AuthorizedClientService authorizedClientService,
        ObjectProvider<RefreshTokenOAuth2AuthorizedClientProvider> refreshTokenProvider,
        McpOAuth2ClientManager cimdClientManager) {
    var clientManager = new McpOAuth2AuthorizedClientManager(repo, authorizedClientService,
            refreshTokenProvider.getIfAvailable(RefreshTokenOAuth2AuthorizedClientProvider::new));
    return new OAuth2HttpClientTransportCustomizer(clientManager, repo, cimdClientManager);
}
```

### Base URL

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

## Use with `McpClientOAuth2Configurer`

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

This filter chain must handle the HTTP requests during which users get their tokens: it redirects them to the
authorization server and handles the callback. See
[Obtaining tokens requires a servlet request](#obtaining-tokens-requires-a-servlet-request).

`Customizer<McpClientOAuth2Configurer>` beans are applied to every `McpClientOAuth2Configurer`, in order, before
the customizer passed to `http.with(...)`, which can override them. `mcp-client-security-spring-boot` uses this to
apply its properties.

Clients are registered with the authorization server just in time, on the first HTTP 401 from the MCP server. To
register a client ahead of time with Dynamic Client Registration, see the
[migration guide](../migration.md#mcpclientoauth2configurerregistermcpoauth2client-is-removed).

## Refresh tokens and client credentials

The MCP spec requires clients to send the
[RFC 8707](https://www.rfc-editor.org/rfc/rfc8707) `resource=` parameter in every token request, including refresh
token and client credentials requests. `McpClientOAuth2Configurer` only covers the authorization request and the
authorization code token request. Spring Security performs the `refresh_token` and `client_credentials` grants in the
`OAuth2AuthorizedClientManager`, which is a bean, outside of `HttpSecurity`.

With `mcp-client-security-spring-boot`, the auto-configuration provides a
`RefreshTokenOAuth2AuthorizedClientProvider` bean and an
`OAuth2AccessTokenResponseClient<OAuth2ClientCredentialsGrantRequest>` bean that add the `resource=` parameter, and
the `OAuth2AuthorizedClientManager` that Spring Security creates picks them up. The `McpOAuth2AuthorizedClientManager`
of the MCP transports (see [Users and token storage](#users-and-token-storage)) uses the refresh token provider. There
is nothing to do, unless you use the machine-to-machine customizers (see
[Client credentials with `AuthorizedClientServiceOAuth2AuthorizedClientManager`](#client-credentials-with-authorizedclientserviceoauth2authorizedclientmanager))
or pre-registered clients from `application.properties` (see
[Pre-registered clients](#pre-registered-clients)).

The refresh token provider uses your `OAuth2AccessTokenResponseClient<OAuth2RefreshTokenGrantRequest>` bean if you
define one. It backs off if you define any `OAuth2AuthorizedClientProvider` bean, and the client credentials response
client backs off if you define your own, or a `ClientCredentialsOAuth2AuthorizedClientProvider` bean. In that case,
configure the response client on your provider with `McpResourceParametersConverter`, as shown below. The MCP
transports pass the `OAuth2AuthorizedClientProvider` bean to the `McpOAuth2AuthorizedClientManager`, by default the
refresh token provider. If your bean is not a `RefreshTokenOAuth2AuthorizedClientProvider`, MCP tokens might not be
refreshed, and refresh token requests might not include the `resource=` parameter: the auto-configuration logs this at
`DEBUG` level. If there are multiple `OAuth2AuthorizedClientProvider` beans, the application fails to start: define a
single `DelegatingOAuth2AuthorizedClientProvider` bean instead, or mark one as `@Primary`. If there is no
`OAuth2AuthorizedClientProvider` bean, MCP tokens are not refreshed. This happens when you define your own
`ClientRegistrationRepository` bean that is not an `McpClientRegistrationRepository`: the auto-configuration does not
create the refresh token provider. Define a `RefreshTokenOAuth2AuthorizedClientProvider` bean to refresh tokens.

Without Spring Boot, define the beans yourself:

```java
@Bean
RefreshTokenOAuth2AuthorizedClientProvider refreshTokenProvider(McpClientRegistrationRepository repository) {
    var client = new RestClientRefreshTokenTokenResponseClient();
    client.addParametersConverter(new McpResourceParametersConverter<>(repository));
    var provider = new RefreshTokenOAuth2AuthorizedClientProvider();
    provider.setAccessTokenResponseClient(client);
    return provider;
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

### Client credentials with `AuthorizedClientServiceOAuth2AuthorizedClientManager`

`OAuth2ClientCredentialsSyncHttpRequestCustomizer` obtains `client_credentials` tokens through an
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

### Pre-registered clients

With `mcp-client-security-spring-boot`, when CIMD and DCR are disabled and there is a single registration under
`spring.security.oauth2.client.registration`, every MCP connection uses it. A `client_credentials` registration
obtains the client's own token, shared by all users, also without a logged-in user. It uses your
`ClientCredentialsOAuth2AuthorizedClientProvider` bean, if you define one. Other registrations obtain a token for the
logged-in user.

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
auto-configuration only registers the refresh token provider and the client credentials response client when it
finds a bean of that type.

## Authorization response `iss` validation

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

## Authorization loops

When the user authorizes but the MCP request still requires authorization, for example because the token is not
stored where the MCP client looks for it, the user would be redirected to the authorization server again and again.
`McpClientOAuth2Configurer` stops after 3 authorizations of the same client registration, each within 60 seconds of
the previous one. The next attempt fails with an `OAuth2AuthorizationException`, and the user gets an HTTP 500 error.
Scope step-ups, when the MCP server answers with an `insufficient_scope` error and new scopes are added to the client
registration, are not counted.
Every request that needs authorization counts, even when several are sent in parallel: a page that calls 3 MCP-backed
endpoints at once, before the user has authorized, uses up the 3 attempts.
Change the limit with:

```java
http.with(McpClientOAuth2Configurer.mcpClientOAuth2(), mcp -> mcp.maxAuthorizationAttempts(5));
```

Remove the limit with `mcp.maxAuthorizationAttempts(null)`. The attempts are then not counted, and nothing is stored in
the session.

Change the window with an `ObjectPostProcessor`:

```java
http.with(McpClientOAuth2Configurer.mcpClientOAuth2(), mcp -> mcp
    .withObjectPostProcessor(new ObjectPostProcessor<AuthorizationAttemptsFilter>() {
        @Override
        public <O extends AuthorizationAttemptsFilter> O postProcess(O filter) {
            filter.setWindow(Duration.ofMinutes(5));
            return filter;
        }
    }));
```

The number of attempts is stored in the HTTP session. With Spring Session and the default JDK serialization, nothing
needs to be configured. When sessions are serialized to JSON with Spring Security's `SecurityJacksonModules`, allow
the attempts type in the `BasicPolymorphicTypeValidator.Builder`, with
`allowIfSubType(AuthorizationAttemptsFilter.class.getName())`. Otherwise, the session cannot be read back.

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
            ClientRegistrationRepository clientRegistrationRepository,
            OAuth2AuthorizedClientService authorizedClientService,
            ObjectProvider<RefreshTokenOAuth2AuthorizedClientProvider> refreshTokenProvider,
            McpOAuth2ClientManager mcpOAuth2ClientManager
    ) {
        var clientManager = new McpOAuth2AuthorizedClientManager(clientRegistrationRepository,
                authorizedClientService, refreshTokenProvider.getIfAvailable(RefreshTokenOAuth2AuthorizedClientProvider::new));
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
            ClientRegistrationRepository clientRegistrationRepository,
            OAuth2AuthorizedClientService authorizedClientService,
            ObjectProvider<RefreshTokenOAuth2AuthorizedClientProvider> refreshTokenProvider
    ) {
        var clientManager = new McpOAuth2AuthorizedClientManager(clientRegistrationRepository,
                authorizedClientService, refreshTokenProvider.getIfAvailable(RefreshTokenOAuth2AuthorizedClientProvider::new));
        return new OAuth2AuthorizationCodeSyncHttpRequestCustomizer(
                clientManager,
                clientRegistrationRepository,
                "authserver"
        );
    }

}
```

### Modern protocol (`2026-07-28`) connections

Spring AI 2.1+ supports the `2026-07-28` ("modern") MCP protocol revision, enabled for each connection:

```properties
spring.ai.mcp.client.streamable-http.connections.my-server.url=https://mcp.example.com
spring.ai.mcp.client.streamable-http.connections.my-server.protocol=MODERN
```

Modern connections use `HttpClientMcpTransport` instead of `HttpClientStreamableHttpTransport`. With
`mcp-client-security-spring-boot`, the `OAuth2HttpClientMcpTransportCustomizer` is auto-configured for modern
connections, next to the `OAuth2HttpClientTransportCustomizer` for legacy connections. An application can talk to
legacy and modern servers at the same time.

To configure it manually, expose an `OAuth2HttpClientMcpTransportCustomizer` bean. It takes the same constructor
arguments as `OAuth2HttpClientTransportCustomizer`. Without the Boot auto-configuration, also set the
`AuthenticationMcpTransportContextProvider` on modern clients:

```java

@Configuration
class McpConfiguration {

    @Bean
    OAuth2HttpClientMcpTransportCustomizer modernTransportCustomizer(
            ClientRegistrationRepository clientRegistrationRepository,
            OAuth2AuthorizedClientService authorizedClientService,
            ObjectProvider<RefreshTokenOAuth2AuthorizedClientProvider> refreshTokenProvider,
            McpOAuth2ClientManager mcpOAuth2ClientManager
    ) {
        var clientManager = new McpOAuth2AuthorizedClientManager(clientRegistrationRepository,
                authorizedClientService, refreshTokenProvider.getIfAvailable(RefreshTokenOAuth2AuthorizedClientProvider::new));
        return new OAuth2HttpClientMcpTransportCustomizer(
                clientManager,
                clientRegistrationRepository,
                mcpOAuth2ClientManager
        );
    }

    @Bean
    McpClientCustomizer<io.modelcontextprotocol.modern.client.McpClient.SyncBuilder> modernClientCustomizer() {
        return (name, client) -> client.transportContextProvider(new AuthenticationMcpTransportContextProvider());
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
    WebClient.Builder mcpWebClientBuilder(
            ClientRegistrationRepository clientRegistrationRepository,
            OAuth2AuthorizedClientService authorizedClientService,
            ObjectProvider<RefreshTokenOAuth2AuthorizedClientProvider> refreshTokenProvider
    ) {
        var clientManager = new McpOAuth2AuthorizedClientManager(clientRegistrationRepository,
                authorizedClientService, refreshTokenProvider.getIfAvailable(RefreshTokenOAuth2AuthorizedClientProvider::new));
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
        .tools(SyncMcpToolCallbackProvider.builder()
                .mcpClients(List.of(mcpClient1, mcpClient2, mcpClient3))
                .build())
        .call()
        .content();
```

## Known limitations

- Spring WebFlux servers are not supported.
- Users get `authorization_code` tokens only during a servlet request handled by a filter chain configured with
  `McpClientOAuth2Configurer`. Background threads can only reuse existing tokens. See
  [Obtaining tokens requires a servlet request](#obtaining-tokens-requires-a-servlet-request).
- Spring AI autoconfiguration initializes the MCP client on app start.
  Most MCP servers want calls to be authenticated with a token, so you
  need to turn initialization off with `spring.ai.mcp.client.initialized=false`.

Note:

- Unlike the `mcp-server-security` module, the client implementation supports the SSE transport, both with `HttpClient`
  and `WebClient`.

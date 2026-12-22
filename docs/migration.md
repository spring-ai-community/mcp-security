# Migration guide

## 0.1.15 -> 0.2.0

### Spring AI 2.1

0.2.0 requires Spring AI 2.1.x. Spring AI 2.0.x is no longer supported: stay on 0.1.15 with Spring AI 2.0.x.

### Properties

| 0.1.15                                                                          | 0.2.0                                                      |
|---------------------------------------------------------------------------------|------------------------------------------------------------|
| `spring.ai.mcp.client.authorization.dynamic-client-registration.allow-loopback-addresses` | `spring.ai.mcp.client.authorization.allow-loopback-addresses` |
| -                                                                               | `spring.ai.mcp.client.authorization.cimd.enabled` (default `true`) |
| -                                                                               | `spring.ai.mcp.client.authorization.base-url` (default: from the request) |
| -                                                                               | `spring.ai.mcp.server.security.resource-identifier` (default: from the request) |
| -                                                                               | `spring.ai.mcp.authorizationserver.cimd.enabled` (default `false`) |
| -                                                                               | `spring.ai.mcp.authorizationserver.cimd.allow-loopback-addresses` (default `false`) |

### Tokens are obtained for authenticated users only, and stored by principal name

This applies to every protocol version, legacy and modern, with `HttpClient` and `WebClient` transports. See
[Users and token storage](0.2.0/mcp-client.md#users-and-token-storage).

- **Anonymous users no longer get `authorization_code` tokens.** In 0.1.15, they got tokens stored in the HTTP
  session. Now, `authorization_code` customizers and filters send the request without a token. Make users
  log in. For demos, the docs show a filter that gives each session its own user.
- **The servlet request is no longer captured.** `AuthenticationMcpTransportContextProvider` stores an
  `McpOAuth2ClientContext(authentication, baseUrl)` in the `McpTransportContext`, under `McpOAuth2ClientContext.KEY`,
  only when there is an authenticated user. `AUTHENTICATION_KEY`, `REQUEST_ATTRIBUTES_KEY`, `getAuthentication(...)`
  and `getRequestAttributes(...)` are removed: use `McpOAuth2ClientContext.from(context)`.
- **The servlet request is no longer passed to the `OAuth2AuthorizedClientManager`.** Spring Security's default
  `DefaultOAuth2AuthorizedClientManager` needs it, so the customizers and filters now reject it when they are
  created. If you pass an `OAuth2AuthorizedClientManager` to the customizers or filters yourself, use the new
  `McpOAuth2AuthorizedClientManager`, which stores tokens by principal name in the `OAuth2AuthorizedClientService`.
- **With `mcp-client-security-spring-boot`, your `OAuth2AuthorizedClientManager` bean is no longer used** by the MCP
  transports. They use an `McpOAuth2AuthorizedClientManager`, which reads and stores tokens in the
  `OAuth2AuthorizedClientService`. If you define an `OAuth2AuthorizedClientRepository` bean, such as an
  `HttpSessionOAuth2AuthorizedClientRepository`, replace it with an
  `AuthenticatedPrincipalOAuth2AuthorizedClientRepository` backed by that service, or remove it.
- **With `mcp-client-security-spring-boot`, multiple `OAuth2AuthorizedClientProvider` beans make the application fail
  to start**, with a `NoUniqueBeanDefinitionException`. The MCP transports refresh tokens with a single provider bean.
  If you define, for example, both a `RefreshTokenOAuth2AuthorizedClientProvider` and a
  `ClientCredentialsOAuth2AuthorizedClientProvider` bean, mark the refresh token provider as `@Primary`, or define a
  single `DelegatingOAuth2AuthorizedClientProvider` bean instead. Spring Security's default
  `OAuth2AuthorizedClientManager` still uses all the provider beans. See
  [Refresh tokens and client credentials](0.2.0/mcp-client.md#refresh-tokens-and-client-credentials).

### Authorization server: consent is required for clients that request no scopes

In 0.1.15, `mcp-authorization-server` skipped the consent page when the authorization request had no scopes, or only
`openid`. Now, clients that require consent, which includes all DCR and CIMD clients, always get a consent page. A
remembered consent is only reused for the same redirect endpoint, so users approve existing clients once more after the
upgrade. See [Consent](0.2.0/authorization-server.md#consent).

The consent page is served at `/oauth2/consent`. If you define your own `SecurityFilterChain` with a security matcher
built from `OAuth2AuthorizationServerConfigurer#getEndpointsMatcher()`, use
`McpAuthorizationServerConfigurer#getEndpointsMatcher()` instead. Otherwise, the consent page is not found and users
cannot approve clients:

```java
.with(McpAuthorizationServerConfigurer.mcpAuthorizationServer(), mcp -> http.securityMatcher(
        new OrRequestMatcher(mcp.getEndpointsMatcher(),
                PathPatternRequestMatcher.withDefaults().matcher("/.well-known/openid-configuration"))))
```

If you use your own consent page, set it with `McpAuthorizationServerConfigurer#consentPage(String)` instead of
`authorizationEndpoint.consentPage(...)`, and post `consent_approved=true`
(`McpConsentPageFilter.CONSENT_APPROVED_PARAMETER`) when the user approves. See
[Custom consent page](0.2.0/authorization-server.md#custom-consent-page).

### Authorization server: limits when fetching client metadata documents

`new DefaultClientIdMetadataDocumentResolver()` now rejects documents larger than 5 kilobytes, the maximum recommended by
the CIMD specification, and times out after 5 seconds. It always uses the JDK HTTP client. To change this, pass your own
`RestClient`, with a `MaxResponseSizeInterceptor`.

### MCP server: session binding requires an ID

This only applies if you turned on `sessionBinding(...)`, which is off by default. Authenticated requests without a
session binding ID, for example with a token that has no `sub` claim, now get an HTTP 403 response. This applies to every
endpoint secured by the same `SecurityFilterChain`, including requests that do not use an MCP session. To accept these
tokens, set a `sessionBindingIdResolver(...)`. See [Session binding](0.2.0/mcp-server.md#session-binding).

### Hybrid flows are removed

`OAuth2HybridSyncHttpRequestCustomizer` and `McpOAuth2HybridExchangeFilterFunction` are removed. Use
`OAuth2AuthorizationCodeSyncHttpRequestCustomizer` or `McpOAuth2AuthorizationCodeExchangeFilterFunction`, and make sure
no MCP request is made without a user. With Spring Boot, turn off client initialization on startup with
`spring.ai.mcp.client.initialized=false`.

### Client ID Metadata Documents (CIMD) are on by default

With `mcp-client-security-spring-boot`, each MCP connection now uses the client registration named after the
connection, and creates it with CIMD if it does not exist. In 0.1.15, a single registration under
`spring.security.oauth2.client.registration` was used for all connections.

To keep the 0.1.15 behavior, either name your registration after the connection, or turn CIMD off:

```properties
spring.ai.mcp.client.authorization.cimd.enabled=false
```

When both CIMD and DCR are enabled, CIMD is tried first, then DCR.

### Renamed classes

All classes are in `org.springaicommunity.mcp.security.client.sync.oauth2`.

| 0.1.15                                                     | 0.2.0                                                   |
|------------------------------------------------------------|---------------------------------------------------------|
| `http.client.OAuth2DcrHttpClientTransportCustomizer`       | `http.client.OAuth2HttpClientTransportCustomizer`       |
| `http.client.OAuth2CimdHttpClientTransportCustomizer`      | `http.client.OAuth2HttpClientTransportCustomizer`       |
| `http.client.OAuth2DcrSyncAuthorizationErrorHandler`       | `http.client.OAuth2SyncAuthorizationErrorHandler`       |
| `http.client.OAuth2CimdSyncAuthorizationErrorHandler`      | `http.client.OAuth2SyncAuthorizationErrorHandler`       |
| `registration.McpOAuth2DcrClientManager`                   | `registration.McpOAuth2ClientManager`                   |
| `registration.cimd.McpOAuth2CimdClientManager`             | `registration.McpOAuth2ClientManager`                   |
| `registration.DefaultMcpOAuth2DcrClientManager`            | `registration.dcr.DcrMcpOAuth2ClientManager`            |
| `registration.cimd.DefaultMcpOAuth2CimdClientManager`      | `registration.cimd.CimdMcpOAuth2ClientManager`          |
| `registration.ScopeStepUpMcpOAuth2DcrClientManager`        | `registration.ScopeStepUpMcpOAuth2ClientManager`        |
| `registration.DynamicClientRegistrationService`            | `registration.dcr.DynamicClientRegistrationService`     |
| `registration.DynamicClientRegistrationRequest`            | `registration.dcr.DynamicClientRegistrationRequest`     |
| `registration.DynamicClientRegistrationResponse`           | `registration.dcr.DynamicClientRegistrationResponse`    |
| `registration.cimd.ClientAlreadyExistsException`           | `registration.ClientAlreadyExistsException`             |

Most constructors take the same arguments, with the renamed types. The exceptions:

| 0.1.15                                                                                                 | 0.2.0                                                                                                                                      |
|--------------------------------------------------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------|
| `new OAuth2DcrSyncAuthorizationErrorHandler(manager, registrationId, mcpServerUrl)`                    | `new OAuth2SyncAuthorizationErrorHandler(manager, registrationId)`: the MCP server URL is taken from the request                           |
| `new OAuth2DcrSyncAuthorizationErrorHandler(manager, registrationId, mcpServerUrl, registrationRequest)` | `new OAuth2SyncAuthorizationErrorHandler(manager, registrationId)`, and `DcrMcpOAuth2ClientManager#setRegistrationRequestCustomizer(...)` |
| `DefaultMcpOAuth2CimdClientManager#setClientRegistrationCustomizer(Function<ClientRegistration, ClientRegistration>)` | `CimdMcpOAuth2ClientManager#setClientRegistrationCustomizer(Customizer<ClientRegistration.Builder>)`                                       |

`DcrMcpOAuth2ClientManager` also has a `setClientRegistrationCustomizer(Customizer<ClientRegistration.Builder>)`.

`setFallbackBaseUrl(...)` is replaced by `setBaseUrl(...)`, which takes precedence over the servlet request.
`setFallbackBaseUrl` was only used when there was no servlet request; `setBaseUrl` is always used when set, for the
redirect URI and the CIMD `client_id`. Do not rename the call if you set it to a URL that only works for background
calls, such as `http://localhost:8080`: requests made by users would then use it too. Set it to the public URL of the
application, or do not set it.

`OAuth2SyncAuthorizationErrorHandler` has no default base URL, where `OAuth2DcrSyncAuthorizationErrorHandler`
used `http://localhost:8080` when there was no servlet request. If the MCP client is called outside of a servlet
request, set `spring.ai.mcp.client.authorization.base-url`, or call `setBaseUrl(...)` on the transport customizer or
the handler.

To use both CIMD and DCR, wrap them: `new DelegatingMcpOAuth2ClientManager(cimdClientManager, dcrClientManager)`.

### `McpOAuth2ClientManager` methods

If you implement or call the client manager directly:

| 0.1.15                                                           | 0.2.0                                                                 |
|------------------------------------------------------------------|-----------------------------------------------------------------------|
| `McpOAuth2CimdClientManager#createClient(...)`                   | `McpOAuth2ClientManager#registerClient(...)`                          |
| `McpOAuth2CimdClientManager#updateClient(...)`                   | `McpOAuth2ClientManager#updateScopes(...)`                            |
| `McpOAuth2DcrClientManager#updateMcpClient(...)`                 | `McpOAuth2ClientManager#updateScopes(...)`                            |
| `McpOAuth2DcrClientManager#registerMcpClient(id, url, request)`  | `DcrMcpOAuth2ClientManager#registerClient(id, url, request)`          |
| `McpOAuth2DcrClientManager#registerMcpClient(id, url, header, request)` | `McpOAuth2ClientManager#registerClient(id, url, header, baseUrl)` |

`registerClient` now throws `ClientAlreadyExistsException` when the client exists, and
`ClientRegistrationNotSupportedException` (`CimdNotSupportedException`, `DcrNotSupportedException`) when the
authorization server does not support that registration method.

`DynamicClientRegistrationService#register` now throws the checked `DcrNotSupportedException` when the authorization
server has no `registration_endpoint`, instead of `IllegalStateException`. Callers must catch or declare it.

### `McpClientRegistrationRepository`

Custom implementations must implement `save(ClientRegistration, String resourceId)`, which replaces an existing
registration. `addClientRegistration` is deprecated.

### `McpClientOAuth2Configurer#registerMcpOAuth2Client` is removed

`registerMcpOAuth2Client` and `urlValidator` are removed from `McpClientOAuth2Configurer`. `baseUrl(...)` is kept, but
it now sets the base URL of the CIMD client metadata document, see [Base URL](0.2.0/mcp-client.md#base-url). You usually do
not need to register clients ahead of time: the transport customizers register the client just in time, with CIMD or
DCR, on the first HTTP 401 from the MCP server.

To register a client with Dynamic Client Registration ahead of time, call `DcrMcpOAuth2ClientManager#registerClient`
on startup, if the client does not exist yet:

```java
@Bean
ApplicationRunner registerMcpClient(McpClientRegistrationRepository repository,
        McpMetadataDiscoveryService discoveryService, UrlValidator urlValidator) {
    var clientManager = new DcrMcpOAuth2ClientManager(repository,
            new DynamicClientRegistrationService(urlValidator), discoveryService, urlValidator);
    return args -> {
        if (repository.findByRegistrationId("my-mcp-server") == null) {
            clientManager.registerClient("my-mcp-server", "http://localhost:8090/mcp",
                    DynamicClientRegistrationRequest.authorizationCode(
                            "http://localhost:8080/authorize/oauth2/code/my-mcp-server"));
        }
    };
}
```

The registration ID, here `my-mcp-server`, must match the one the transport customizer uses: with
`mcp-client-security-spring-boot`, the name of the MCP connection. The redirect URI replaces the former
`baseUrl(...)`, and the `UrlValidator` passed to the client manager replaces `urlValidator(...)`. With
`mcp-client-security-spring-boot`, the `UrlValidator` and `McpMetadataDiscoveryService` beans are auto-configured.

### `McpMetadataDiscoveryService#getProtectedResourceMetadata(String, Collection<String>)` is removed

It accepted the first document whose `resource` was a string prefix of the MCP server URL. Use `getMcpMetadata(...)`,
which validates the document with a `ProtectedResourceValidator`, see
[Protected Resource Metadata validation](0.2.0/mcp-client.md#protected-resource-metadata-validation). To fetch a
document from a known URL, call `getProtectedResourceMetadata(String)`: it does not validate the document, so validate it
before using it.

### `McpServerOAuth2Configurer#resourcePath` is replaced with `resource(ResourceIdentifier)`

The `ResourceIdentifier` constructor is removed, use its static factories. Replace `resourcePath("/mcp")` with
`resource(ResourceIdentifier.path("/mcp"))`. The path must be percent-encoded, e.g. `/caf%C3%A9`, not `/café`, and must not end with `/`. With `validateAudienceClaim(true)`, use
`resource(ResourceIdentifier.uri("https://mcp.example.com/mcp"))` instead: with a path, the expected audience is built
from the `Host` and `X-Forwarded-*` headers of the request. See
[Audience validation](0.2.0/mcp-server.md#audience-validation).

### The root protected resource metadata returns `404`

In 0.1.15, the MCP server served protected resource metadata at the root, `/.well-known/oauth-protected-resource`,
with the origin of the server as `resource`. Now, it returns `404`, unless the resource identifier is the origin. MCP
clients use the `resource_metadata` URL from the `WWW-Authenticate` header first, e.g.
`/.well-known/oauth-protected-resource/mcp`, so they are not affected.

### New: modern protocol (`2026-07-28`)

Nothing to migrate. With Spring AI 2.1+, connections with
`spring.ai.mcp.client.streamable-http.connections.<name>.protocol=MODERN` are secured automatically, through
`OAuth2HttpClientMcpTransportCustomizer`. See the README for manual setup.

On the server side, with `mcp-server-security-spring-boot`, WebMVC servers with
`spring.ai.mcp.server.protocol=MODERN` bind the multi round-trip `requestState` to the authenticated user. If you
define your own `RequestStateCodec` bean, use `AuthenticationPrincipalExtractor` to keep that binding. See the README.

# Migration guide

## 0.1.14 -> 0.2.0

### Spring AI 2.1

0.2.0 requires Spring AI 2.1.x. Spring AI 2.0.x is no longer supported: stay on 0.1.14 with Spring AI 2.0.x.

### Properties

| 0.1.14                                                                          | 0.2.0                                                      |
|---------------------------------------------------------------------------------|------------------------------------------------------------|
| `spring.ai.mcp.client.authorization.dynamic-client-registration.allow-loopback-addresses` | `spring.ai.mcp.client.authorization.allow-loopback-addresses` |
| -                                                                               | `spring.ai.mcp.client.authorization.cimd.enabled` (default `true`) |
| -                                                                               | `spring.ai.mcp.client.authorization.base-url` (default: from the request) |
| -                                                                               | `spring.ai.mcp.client.authorization.anonymous.enabled` (default `false`) |

### Client ID Metadata Documents (CIMD) are on by default

With `mcp-client-security-spring-boot`, each MCP connection now uses the client registration named after the
connection, and creates it with CIMD if it does not exist. In 0.1.14, a single registration under
`spring.security.oauth2.client.registration` was used for all connections.

To keep the 0.1.14 behavior, either name your registration after the connection, or turn CIMD off:

```properties
spring.ai.mcp.client.authorization.cimd.enabled=false
```

When both CIMD and DCR are enabled, CIMD is tried first, then DCR.

### Tokens are stored by principal name

With `mcp-client-security-spring-boot`, MCP transports now store tokens by principal name, in the
`OAuth2AuthorizedClientService`, and obtain them with an `AuthorizedClientServiceOAuth2AuthorizedClientManager`. In
0.1.14, they used the `OAuth2AuthorizedClientManager` bean, which needs the servlet request. Tokens can now be used
outside of servlet requests, for example from a background job, but anonymous users can no longer get tokens. The
auto-configured transport customizers no longer use your `OAuth2AuthorizedClientManager` bean.

If your application does not sign users in, store the tokens in the HTTP session:

```properties
spring.ai.mcp.client.authorization.anonymous.enabled=true
```

Tokens are then only obtained during a servlet request, as in 0.1.14. See
[Token storage](../README.md#token-storage-signed-in-users-or-anonymous-users).

### Renamed classes

All classes are in `org.springaicommunity.mcp.security.client.sync.oauth2`.

| 0.1.14                                                     | 0.2.0                                                   |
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

| 0.1.14                                                                                                 | 0.2.0                                                                                                                                      |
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

| 0.1.14                                                           | 0.2.0                                                                 |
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

### `AuthenticationMcpTransportContextProvider` and `McpOAuth2ClientContext`

`AuthenticationMcpTransportContextProvider` now stores a single `McpOAuth2ClientContext` in the `McpTransportContext`,
under `McpOAuth2ClientContext.KEY`: the `Authentication`, the base URL of the servlet request, and the servlet request
and response, as attributes for the `OAuth2AuthorizedClientManager`. `AUTHENTICATION_KEY` and `REQUEST_ATTRIBUTES_KEY`
are removed. If you read them in your own customizers, use `McpOAuth2ClientContext.from(transportContext)`.

By default, the provider no longer captures the servlet request, and ignores anonymous users. The Boot
auto-configuration only captures it with `spring.ai.mcp.client.authorization.anonymous.enabled=true`. If you create
the provider yourself, and pass Spring Security's default `OAuth2AuthorizedClientManager`, a
`DefaultOAuth2AuthorizedClientManager`, to the request customizers or the `WebClient` exchange filter functions,
include the servlet request:

```java
var transportContextProvider = new AuthenticationMcpTransportContextProvider();
transportContextProvider.setIncludeServletRequest(true);
```

Likewise, `writeToReactorContext()` no longer captures the servlet request. With a
`DefaultOAuth2AuthorizedClientManager`, use `writeToReactorContext(true)`.

Without the servlet request, the request customizers, `McpOAuth2AuthorizationCodeExchangeFilterFunction` and the
hybrid variants do not request `authorization_code` tokens with a `DefaultOAuth2AuthorizedClientManager`. With any
other manager, for example an `AuthorizedClientServiceOAuth2AuthorizedClientManager`, they do.

### `McpClientRegistrationRepository`

Custom implementations must implement `save(ClientRegistration, String resourceId)`, which replaces an existing
registration. `addClientRegistration` is deprecated.

### `McpClientOAuth2Configurer#registerMcpOAuth2Client` is removed

`registerMcpOAuth2Client` and `urlValidator` are removed from `McpClientOAuth2Configurer`. `baseUrl(...)` is kept, but
it now sets the base URL of the CIMD client metadata document, see [Base URL](../README.md#base-url). You usually do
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

### New: modern protocol (`2026-07-28`)

Nothing to migrate. With Spring AI 2.1+, connections with
`spring.ai.mcp.client.streamable-http.connections.<name>.protocol=MODERN` are secured automatically, through
`OAuth2HttpClientMcpTransportCustomizer`. See the README for manual setup.

Like legacy connections, modern connections store tokens by principal name, see
[Tokens are stored by principal name](#tokens-are-stored-by-principal-name).

On the server side, with `mcp-server-security-spring-boot`, WebMVC servers with
`spring.ai.mcp.server.protocol=MODERN` bind the multi round-trip `requestState` to the authenticated user. If you
define your own `RequestStateCodec` bean, use `AuthenticationPrincipalExtractor` to keep that binding. See the README.

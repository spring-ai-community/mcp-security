# Authorization Server

Part of the [MCP Security 0.2.0 documentation](README.md).

Enhances Spring
Security's [OAuth 2.0 Authorization Server support](https://docs.spring.io/spring-security/reference/7.0/servlet/oauth2/authorization-server/index.html)
with the RFCs and features relevant to the MCP authorization spec, such as Dynamic Client Registration and Resource
Indicators.

## Quick start with `mcp-authorization-server-spring-boot` (recommended)

The easiest way to set up an MCP authorization server is with the Boot auto-configuration module.
It provides default `SecurityFilterChain`s that secure all endpoints and configure an MCP authorization server, with no additional configuration required.

*Maven*

```xml

<dependency>
    <groupId>org.springaicommunity</groupId>
    <artifactId>mcp-authorization-server-spring-boot</artifactId>
    <version>0.2.0</version>
</dependency>
```

*Gradle*

```groovy
implementation("org.springaicommunity:mcp-authorization-server-spring-boot:0.2.0")
```

### When you define your own `SecurityFilterChain`

The auto-configuration backs off as soon as the application defines a `SecurityFilterChain` bean, for example for its
own login page. Its filter chains are gone, and the following are not used:

- The `spring.ai.mcp.authorizationserver.*` properties.
- `Customizer<McpAuthorizationServerConfigurer>` and `Customizer<ClientIdMetadataDocumentRegisteredClientRepository>`
  beans.
- Its `RegisteredClientRepository`. Spring Boot creates one only when clients are configured under
  `spring.security.oauth2.authorizationserver.client`. Otherwise, define your own.

Apply `McpAuthorizationServerConfigurer` in your own chain. Next to other chains, give it a security matcher and a
higher priority:

```java
@Bean
@Order(Ordered.HIGHEST_PRECEDENCE)
SecurityFilterChain authorizationServerSecurityFilterChain(HttpSecurity http) {
    var browserRequests = new MediaTypeRequestMatcher(MediaType.TEXT_HTML);
    browserRequests.setIgnoredMediaTypes(Set.of(MediaType.ALL));
    return http
            .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
            .with(McpAuthorizationServerConfigurer.mcpAuthorizationServer(), mcp -> http.securityMatcher(
                    // Authorization server endpoints, consent page and its stylesheet
                    new OrRequestMatcher(mcp.getEndpointsMatcher(),
                            PathPatternRequestMatcher.withDefaults().matcher("/.well-known/openid-configuration"))))
            // Send browsers to the login page of the other chain
            .exceptionHandling(exceptions -> exceptions.defaultAuthenticationEntryPointFor(
                    new LoginUrlAuthenticationEntryPoint("/login"), browserRequests))
            .build();
}

@Bean
SecurityFilterChain applicationSecurityFilterChain(HttpSecurity http) {
    return http
            .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
            .formLogin(withDefaults())
            .build();
}
```


## Manual setup with `mcp-authorization-server`

If you prefer wiring beans yourself (e.g. for advanced customization or non-Boot use-cases), you can use the lower-level `mcp-authorization-server` module directly.

*Maven*

```xml
<dependency>
    <groupId>org.springaicommunity</groupId>
    <artifactId>mcp-authorization-server</artifactId>
    <version>0.2.0</version>
</dependency>
```

*Gradle*

```groovy
implementation("org.springaicommunity:mcp-authorization-server:0.2.0")
```

## Usage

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

## Dynamic Client Registration (DCR)

By default, the authorization server supports Dynamic Client Registration (DCR).
Registration is open: anyone can register a client without authenticating, and every client is saved to the
`RegisteredClientRepository`.

> ⚠️ The Boot auto-configuration stores clients in Spring's `InMemoryRegisteredClientRepository`, which is meant for
> development and testing only. Clients are lost on restart, are not shared between instances, and are never removed,
> so memory use grows with every registration. In production, declare your own `RegisteredClientRepository` bean,
> for example a `JdbcRegisteredClientRepository`, and rate-limit the registration endpoint (`/oauth2/register`).

If you are using the Boot auto-configuration (`mcp-authorization-server-spring-boot`) without your own
`SecurityFilterChain`, you can disable it with the following property:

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

## Client ID Metadata Document (CIMD)

CIMD is an alternative to DCR where the client identifies itself with a URL pointing to a metadata document
it hosts. The authorization server fetches that document to validate the client, instead of relying on a
prior registration.

It is disabled by default. If you are using the Boot auto-configuration (`mcp-authorization-server-spring-boot`)
without your own `SecurityFilterChain`, enable it with the following property:

```properties
spring.ai.mcp.authorizationserver.cimd.enabled=true
# For development purposes, allow http://localhost client ID URLs (default: false)
# spring.ai.mcp.authorizationserver.cimd.allow-loopback-addresses=true
```

The auto-configuration then creates a `RegisteredClientRepository` that supports CIMD, next to DCR (when enabled) and
the clients configured under `spring.security.oauth2.authorizationserver.client`. When fetching metadata documents, it
only connects to external IP addresses, does not follow redirects, times out after 5 seconds, and rejects documents
larger than 5 kilobytes. Loopback redirect URIs, such as `http://localhost:8080/callback`, are always accepted, because
native apps use them. If you declare your own `RegisteredClientRepository` bean, it is used instead, and must support
CIMD, as shown below. To change how CIMD clients are resolved without replacing it, declare a
`Customizer<ClientIdMetadataDocumentRegisteredClientRepository>` bean.

If you are configuring the server manually, use the `cimd(true)` option in `McpAuthorizationServerConfigurer`:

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
- Advertises `client_id_metadata_document_supported` in its authorization server metadata
- Accepts client_id URLs and fetches the corresponding metadata document to look up the client

Without the auto-configured repository, you also need to declare a `ClientIdMetadataDocumentRegisteredClientRepository` bean, which is responsible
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

> [!WARNING]
> **Server-side request forgery (SSRF).** With CIMD enabled, the authorization server fetches `client_id`
> URLs sent by unauthenticated clients. When you declare the repository yourself, the default components only enforce HTTPS: `ClientIdUrlValidator`
> does not restrict hosts or IP addresses, and `new DefaultClientIdMetadataDocumentResolver()` uses a default
> `RestClient`. In production, you are expected to:
> - Restrict which hosts can be reached. Prefer checking resolved IP addresses in the HTTP client (reject
>   loopback, private, link-local and other reserved ranges), or route requests through an egress proxy. A
>   custom `UrlValidator` alone does not protect against DNS rebinding.
> - Configure timeouts, disable redirects, and limit the response size. Only the default `RestClient` does
>   this, with 5-second timeouts and a 5-kilobyte limit: when you pass your own, configure them yourself, and add a
>   `MaxResponseSizeInterceptor`.
>
> See [MCP Security Best Practices: SSRF](https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices#server-side-request-forgery-ssrf).

To configure the HTTP client, pass a `RestClient` to `DefaultClientIdMetadataDocumentResolver`. It must
register the `OAuth2ClientRegistrationHttpMessageConverter`:

```java
var httpClient = HttpClient.newBuilder()
        .followRedirects(HttpClient.Redirect.NEVER)
        .connectTimeout(Duration.ofSeconds(5))
        .build();
var requestFactory = new JdkClientHttpRequestFactory(httpClient);
requestFactory.setReadTimeout(Duration.ofSeconds(5));
var restClient = RestClient.builder()
        .requestFactory(requestFactory)
        .requestInterceptor(new MaxResponseSizeInterceptor()) // 5 kilobytes
        .configureMessageConverters(converters -> converters
                .addCustomConverter(new OAuth2ClientRegistrationHttpMessageConverter()))
        .build();
repository.setMetadataDocumentResolver(new DefaultClientIdMetadataDocumentResolver(restClient));
```

> [!WARNING]
> **CIMD clients choose their own scopes.** The repository registers the clients with all the `scope` values from their
> metadata document, and `DEFAULT_SCOPE_VALIDATOR` only checks requests against those values. By default, user consent is
> the only protection against a client asking for a sensitive scope. DCR, in contrast, rejects registrations with scopes.

To restrict the scopes with the Boot auto-configuration, customize its CIMD repository. Either ignore the scopes that are
not allowed, with a registered client converter. The client is accepted, but requests for the other scopes fail with
`invalid_scope`:

```java
@Bean
Customizer<ClientIdMetadataDocumentRegisteredClientRepository> cimdRepositoryCustomizer() {
    var allowedScopes = Set.of("mcp:read", "mcp:write");
    var defaultConverter = new OAuth2ClientRegistrationRegisteredClientConverter();
    return repository -> repository.setRegisteredClientConverter(
            metadata -> RegisteredClient.from(defaultConverter.convert(metadata))
                    .scopes(scopes -> scopes.retainAll(allowedScopes))
                    .build());
}
```

Or reject clients that list any other scope, with a metadata validator:

```java
@Bean
Customizer<ClientIdMetadataDocumentRegisteredClientRepository> cimdRepositoryCustomizer() {
    var allowedScopes = Set.of("mcp:read", "mcp:write");
    var defaultValidator = new DefaultClientMetadataValidator(
            // Accept loopback redirect URIs, used by native apps
            new DefaultUrlValidator(true));
    return repository -> repository.setMetadataValidator((clientId, metadata) -> {
        defaultValidator.validate(clientId, metadata);
        if (metadata.getScopes() != null && !allowedScopes.containsAll(metadata.getScopes())) {
            throw new InvalidClientMetadataException(clientId, OAuth2ClientMetadataClaimNames.SCOPE);
        }
    });
}
```

Both keep the protections of the auto-configured HTTP client. Calling `setMetadataDocumentResolver` or
`setClientIdUrlValidator` in a customizer replaces them. Customizers do not apply when you declare the repository
yourself, or define your own `SecurityFilterChain`: call the same setters on your repository instead, otherwise the scopes
are not restricted.

The repository looks up clients before the user logs in, so anyone can make the authorization server fetch a
document from a URL of their choice. It caches resolved clients in memory, keeping up to 1000 clients by default
(change it with `setCacheMaxSize`). For public deployments, consider:
- Restricting which hosts may serve client metadata documents (see the SSRF warning above).
- Rate-limiting every endpoint that accepts a `client_id`: `/oauth2/authorize`, `/oauth2/token`, `/oauth2/par`,
  `/oauth2/revoke`, `/oauth2/introspect` and the consent page (`/oauth2/consent`).
- Providing your own `RegisteredClientRepository`, for example with a shared cache, if you have many clients or run
  several instances.

The authorization server validates the redirect URI in an authorization request against
the redirect URIs from the client metadata document. Some clients, such as Claude Code, use a dynamic port with
the `localhost` host. `CimdRedirectUriValidator` supports those clients: it accepts any port for the `localhost`
redirect URIs of CIMD clients, and applies Spring Authorization Server's default rules to all other clients. The Boot
auto-configuration uses it when CIMD is enabled. In your own `SecurityFilterChain`, configure it alongside the default
scope validator:

```java
@Bean
SecurityFilterChain securityFilterChain(
        HttpSecurity http) {
    return http
            .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
            .with(McpAuthorizationServerConfigurer.mcpAuthorizationServer(), mcp -> {
                mcp.cimd(true);
                mcp.authorizationCodeRequestValidator(
                        new CimdRedirectUriValidator()
                                .andThen(DEFAULT_SCOPE_VALIDATOR));
            })
            .formLogin(withDefaults())
            .build();
}
```

Setting your own validator replaces the default one. To add rules, with the Boot auto-configuration for example, combine
it with `CimdRedirectUriValidator` and `DEFAULT_SCOPE_VALIDATOR`. Without `DEFAULT_SCOPE_VALIDATOR`, clients can request
scopes they are not registered for:

```java
@Bean
Customizer<McpAuthorizationServerConfigurer> mcpCustomizer() {
    return mcp -> mcp.authorizationCodeRequestValidator(
            new CimdRedirectUriValidator()
                    .andThen(DEFAULT_SCOPE_VALIDATOR)
                    .andThen(myValidator));
}
```

`CimdRedirectUriValidator` recognizes the clients created by `ClientIdMetadataDocumentRegisteredClientRepository`. If you
write your own CIMD repository, set `ClientIdMetadataDocumentRegisteredClientRepository.CIMD_CLIENT_SETTING` to `true` in
the `ClientSettings` of its clients. To accept any `localhost` port for all clients, use `LocalhostWildcardPortValidator`
instead.

## Consent

Clients that require consent (`ClientSettings#isRequireAuthorizationConsent()`), which includes all clients
registered with DCR or CIMD, get a consent page before the authorization server issues a code, even if they request
no scopes, or only `openid`. The page shows the client name, the host the user will be redirected to, the target
`resource`, and the requested scopes.

The authorization server remembers the consent, for the approved scopes and the redirect endpoint: the scheme, host,
port and path of the redirect URI, ignoring the query and the port of loopback redirects.
It asks again when a client requests new scopes, or redirects to another endpoint.
If the user cancels, the client receives an `access_denied` error, and the consent the user granted before is kept.

Scopes are remembered per client, not per redirect endpoint. Once the user approves a client for a second endpoint,
that client can request the scopes approved for the first endpoint with the second one, without asking again. The
consent page for the second endpoint lists them as already granted.

These rules replace Spring Authorization Server's: `McpAuthorizationServerConfigurer` sets the
`authorizationConsentRequired` predicate of `OAuth2AuthorizationCodeRequestAuthenticationProvider`, and the
`authorizationConsentCustomizer` of `OAuth2AuthorizationConsentAuthenticationProvider`. If you set your own, for
example with `authorizationEndpoint(e -> e.authenticationProviders(...))`, they are replaced without warning.

The consent page is served at `/oauth2/consent`, and uses Spring Security's `/default-ui.css` stylesheet. If your
filter chain has a security matcher, use `McpAuthorizationServerConfigurer#getEndpointsMatcher()`, which includes
both, see [When you define your own `SecurityFilterChain`](#when-you-define-your-own-securityfilterchain).

### Custom consent page

To use your own consent page, set its URI with `McpAuthorizationServerConfigurer#consentPage`:

```java
@Bean
Customizer<McpAuthorizationServerConfigurer> mcpConsentPage() {
    return mcp -> mcp.consentPage("/my-consent");
}
```

The default consent page and its stylesheet are then not served, and `getEndpointsMatcher()` does not match them. It
does not match your page either: serve it from another filter chain, or add it to the security matcher.

Use `consentPage(String)`, not `authorizationEndpoint(e -> e.consentPage(...))` on the underlying
`OAuth2AuthorizationServerConfigurer`. Otherwise, the default consent page is still served at `/oauth2/consent`, and
takes precedence over your own page if it uses the same URI.

The authorization server redirects the user to your page with `client_id`, `scope` and `state` query parameters. Your
page posts the user's decision to the authorization endpoint that received the request (`/oauth2/authorize`, or the
issuer's endpoint when multiple issuers are allowed), with `client_id`, `state` and the approved `scope` values. When
the user approves, it must also post `consent_approved=true` (`McpConsentPageFilter.CONSENT_APPROVED_PARAMETER`).
Otherwise, the authorization request is denied.

If the request includes the `openid` scope, post `scope=openid` when the user approves, even though the user has
nothing to approve for it.
Otherwise, when no other scope is approved, the client does not get an ID token, and the user is asked for consent
again on every request.

Show the host the user will be redirected to, especially for CIMD clients: the MCP specification requires it. Look
up the authorization with `OAuth2AuthorizationService#findByToken(state, new OAuth2TokenType("state"))`, and read the
redirect URI from its `OAuth2AuthorizationRequest` attribute.

The rules for when consent is required and how it is remembered apply to custom pages too, and cannot be changed.

## Known limitations

- Spring WebFlux servers are not supported.
- Every client supports ALL `resource` identifiers.

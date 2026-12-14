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
- `Customizer<McpAuthorizationServerConfigurer>` beans.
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
            .with(McpAuthorizationServerConfigurer.mcpAuthorizationServer(), mcp -> mcp
                    // Set the matcher here, so that it includes the DCR endpoint
                    .authorizationServer(authorizationServer -> http.securityMatcher(new OrRequestMatcher(
                            authorizationServer.getEndpointsMatcher(),
                            PathPatternRequestMatcher.withDefaults().matcher("/.well-known/openid-configuration")))))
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

## Known limitations

- Spring WebFlux servers are not supported.
- Every client supports ALL `resource` identifiers.

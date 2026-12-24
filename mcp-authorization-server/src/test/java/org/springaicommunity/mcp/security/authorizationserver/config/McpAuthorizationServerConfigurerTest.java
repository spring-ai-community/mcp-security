package org.springaicommunity.mcp.security.authorizationserver.config;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import tools.jackson.databind.json.JsonMapper;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.security.config.annotation.web.configurers.CsrfConfigurer;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientRegistrationAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientRegistrationAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.InMemoryRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.junit.jupiter.SpringExtension;
import org.springframework.test.context.web.WebAppConfiguration;
import org.springframework.test.web.servlet.assertj.MockMvcTester;
import org.springframework.test.web.servlet.assertj.MvcTestResult;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.util.UriComponentsBuilder;
import org.springframework.web.util.UriUtils;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springaicommunity.mcp.security.authorizationserver.config.McpAuthorizationServerConfigurer.mcpAuthorizationServer;
import static org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationValidator.DEFAULT_SCOPE_VALIDATOR;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientRegistrationAuthenticationValidator.DEFAULT_REDIRECT_URI_VALIDATOR;

@ExtendWith(SpringExtension.class)
@ContextConfiguration
@WebAppConfiguration
class McpAuthorizationServerConfigurerTest {

	@Autowired
	WebApplicationContext wac;

	private MockMvcTester mvc;

	@BeforeEach
	void setUp() {
		this.mvc = MockMvcTester.from(wac,
				builder -> builder.apply(SecurityMockMvcConfigurers.springSecurity()).build());
	}

	@Test
	void wellKnownOpenIdConfigurationReturns404InsteadOfRedirect() {
		var resp = this.mvc.get().uri("/.well-known/openid-configuration");
		assertThat(resp).hasStatus(HttpStatus.NOT_FOUND);
	}

	@Test
	void anyRequestRedirectsToLogin() {
		var resp = this.mvc.get()
			.uri("/some-protected-endpoint")
			.accept(org.springframework.http.MediaType.TEXT_HTML)
			.exchange();
		assertThat(resp).hasStatus(HttpStatus.FOUND);
		assertThat(resp.getResponse().getHeader("Location")).endsWith("/login");
	}

	@Test
	void metadataHasRegistrationAndCimd() {
		var resp = this.mvc.get()
			.uri("/.well-known/oauth-authorization-server")
			.contentType(MediaType.APPLICATION_JSON)
			.exchange();
		assertThat(resp).bodyJson()
			.hasPathSatisfying("$.registration_endpoint",
					v -> assertThat(v).isEqualTo("http://localhost/oauth2/register"))
			.hasPathSatisfying("$.client_id_metadata_document_supported", v -> assertThat(v).asBoolean().isTrue());
	}

	@Test
	void dcrEndpointIsOpen() {
		var dcrRequest = """
				{
					"redirect_uris": ["https://example.com/oauth2/callback"]
				}""";
		var resp = registerClient(dcrRequest);
		assertThat(resp.getResponse().getStatus()).isEqualTo(201);
	}

	@Test
	void stackingAuthzServerCustomizers() {
		var authzServerCustomizerCalled = wac.getBean("authzServerCustomizationCount", AtomicInteger.class);

		assertThat(authzServerCustomizerCalled.get()).isEqualTo(2);
	}

	@Test
	void tokenIsCustomized() {
		var resp = this.mvc.post()
			.uri("/oauth2/token")
			.contentType(MediaType.APPLICATION_FORM_URLENCODED)
			.content("grant_type=client_credentials")
			.headers(h -> h.setBasicAuth("test-client", "test-secret"))
			.exchange();

		assertThat(resp).hasStatus(HttpStatus.OK);
		var mapper = JsonMapper.builder().build();
		var response = mapper.readValue(resp.getResponse().getContentAsByteArray(), Map.class);
		var accessToken = response.get("access_token");
		assertThat(accessToken).isNotNull();

		var token = accessToken.toString();
		var encodedPayload = token.split("\\.")[1];
		var decoded = Base64.getUrlDecoder().decode(encodedPayload);
		var thingy = mapper.readValue(decoded, Map.class);

		assertThat(thingy).containsEntry("one", "one").containsEntry("two", "two");
	}

	@Test
	void dynamicClientRegistrationSucceeds() {
		var resp = registerClient("""
				{
					"redirect_uris": ["https://example.com/callback"],
					"scope": "test.read test.write"
				}
				""");
		assertThat(resp).hasStatus(HttpStatus.CREATED);
	}

	@Test
	void dynamicClientRegistrationAppliesRegisteredClientCustomizer() {
		var resp = registerClient("""
				{
					"redirect_uris": ["https://example.com/callback"]
				}
				""");
		assertThat(resp).hasStatus(HttpStatus.CREATED);
		var mapper = JsonMapper.builder().build();
		var body = mapper.readValue(resp.getResponse().getContentAsByteArray(), Map.class);
		var clientId = Objects.requireNonNull(body.get("client_id")).toString();

		var repository = this.wac.getBean(RegisteredClientRepository.class);
		var registeredClient = repository.findByClientId(clientId);
		assertThat(registeredClient).isNotNull();
		assertThat(registeredClient.getTokenSettings().getAccessTokenTimeToLive()).isEqualTo(Duration.ofHours(2));
		assertThat(registeredClient.getTokenSettings().getRefreshTokenTimeToLive()).isEqualTo(Duration.ofDays(7));
		assertThat(registeredClient.getTokenSettings().isReuseRefreshTokens()).isFalse();
		assertThat(registeredClient.getScopes()).contains("test.custom");
	}

	@Test
	void dynamicClientRegistrationIgnoresEmptyScope() {
		var emptyScope = """
				{
					"redirect_uris": ["https://example.com/callback"],
					"scope": ""
				}
				""";
		var nullScope = """
				{
					"redirect_uris": ["https://example.com/callback"],
					"scope": null
				}
				""";
		assertThat(registerClient(emptyScope)).hasStatus(HttpStatus.CREATED);
		assertThat(registerClient(nullScope)).hasStatus(HttpStatus.CREATED);
	}

	@Test
	void dynamicClientRegistrationFailsValidation() {
		var invalidRedirectUri = """
				{
					"redirect_uris": ["https://example.com/callback#invalid-fragment"]
				}
				""";
		var invalidScope = """
				{
					"redirect_uris": ["https://example.com/callback"],
					"scope": "admin.scope"
				}
				""";
		assertThat(registerClient(invalidRedirectUri)).hasStatus(HttpStatus.BAD_REQUEST)
			.bodyJson()
			.extractingPath("error")
			.isEqualTo("invalid_redirect_uri");
		assertThat(registerClient(invalidScope)).hasStatus(HttpStatus.BAD_REQUEST)
			.bodyJson()
			.extractingPath("error")
			.isEqualTo("invalid_scope");
	}

	// gh-134
	@Test
	void localhostWildcardValidator() {
		var resp = authorizeRequest("http://localhost:9999/callback");

		assertThat(resp).hasStatus(HttpStatus.FOUND);
		assertThat(resp.getResponse().getHeader("Location")).endsWith("/login");
	}

	// gh-134
	@Test
	void customValidator() {
		// Port 1337 is allowed by wildcard but forbidden by a custom validator, so it's
		// rejected
		var resp = authorizeRequest("https://localhost:1337/callback/callback");

		assertThat(resp).hasStatus(HttpStatus.BAD_REQUEST)
			.hasErrorMessage("[invalid_request] OAuth 2.0 Parameter: redirect_uri");
	}

	@Test
	void zeroScopeDynamicClientRequiresConsent() {
		var client = registerDynamicClient("https://client.example/callback");

		var resp = authorize(client.clientId(), "https://client.example/callback", null);

		assertThat(resp).hasStatus(HttpStatus.FOUND);
		var location = resp.getResponse().getRedirectedUrl();
		assertThat(location).startsWith("http://localhost/oauth2/consent?").contains("client_id=" + client.clientId());
	}

	@Test
	void consentPageDisplaysClientAndRedirectHost() throws Exception {
		var client = registerDynamicClient("https://client.example/callback", "<b>Evil</b> client");
		var consentPage = consentPage(client.clientId(), "https://client.example/callback", "test.read");

		assertThat(consentPage).hasStatusOk();
		var html = consentPage.getResponse().getContentAsString();
		assertThat(html).contains("&lt;b&gt;Evil&lt;/b&gt; client")
			.doesNotContain("<b>Evil</b>")
			.contains("<strong id=\"redirect-host\">client.example</strong>")
			.contains("<code>http://localhost:8090/mcp</code>")
			.contains("name=\"scope\" value=\"test.read\"")
			.contains("<input name=\"consent_approved\" type=\"hidden\" value=\"true\" />")
			.contains("<link href=\"/default-ui.css\" rel=\"stylesheet\" />")
			.contains("action=\"/oauth2/authorize\"")
			.doesNotContain("loopback-warning");
	}

	@Test
	void consentPageStylesheetIsServed() {
		var resp = this.mvc.get().uri("/default-ui.css").exchange();

		assertThat(resp).hasStatusOk().hasContentTypeCompatibleWith("text/css");
	}

	@Test
	void consentPageWarnsAboutLoopbackRedirect() throws Exception {
		var client = registerDynamicClient("http://127.0.0.1:1234/callback");
		var consentPage = consentPage(client.clientId(), "http://127.0.0.1:1234/callback", null);

		assertThat(consentPage).hasStatusOk();
		assertThat(consentPage.getResponse().getContentAsString()).contains("loopback-warning");
	}

	@Test
	void consentPageRejectsOtherUser() {
		var client = registerDynamicClient("https://client.example/callback");
		var state = consentState(authorize(client.clientId(), "https://client.example/callback", null));

		var resp = this.mvc.get()
			.uri("/oauth2/consent")
			.queryParam("client_id", client.clientId())
			.queryParam("state", state)
			.with(user("other-user"))
			.exchange();

		assertThat(resp).hasStatus(HttpStatus.BAD_REQUEST);
	}

	@Test
	void consentPageRequiresLogin() {
		var resp = this.mvc.get()
			.uri("/oauth2/consent")
			.queryParam("client_id", "any")
			.queryParam("state", "any")
			.accept(MediaType.TEXT_HTML)
			.exchange();

		assertThat(resp).hasStatus(HttpStatus.FOUND);
		assertThat(resp.getResponse().getRedirectedUrl()).endsWith("/login");
	}

	@Test
	void consentPageRejectsUnknownState() {
		var client = registerDynamicClient("https://client.example/callback");

		var resp = this.mvc.get()
			.uri("/oauth2/consent")
			.queryParam("client_id", client.clientId())
			.queryParam("state", "unknown")
			.with(user("user"))
			.exchange();

		assertThat(resp).hasStatus(HttpStatus.BAD_REQUEST);
	}

	@Test
	void approvingZeroScopesIssuesCode() {
		var client = registerDynamicClient("https://client.example/callback");
		var state = consentState(authorize(client.clientId(), "https://client.example/callback", null));

		var resp = submitConsent(client.clientId(), state, true);

		assertThat(resp).hasStatus(HttpStatus.FOUND);
		assertThat(resp.getResponse().getRedirectedUrl()).startsWith("https://client.example/callback?code=");
	}

	@Test
	void cancellingZeroScopesDenies() {
		var client = registerDynamicClient("https://client.example/callback");
		var state = consentState(authorize(client.clientId(), "https://client.example/callback", null));

		var resp = submitConsent(client.clientId(), state, false);

		assertThat(resp).hasStatus(HttpStatus.FOUND);
		assertThat(resp.getResponse().getRedirectedUrl()).startsWith("https://client.example/callback")
			.contains("error=access_denied")
			.doesNotContain("code=");
	}

	@Test
	void rememberedConsentIsReusedForSameRedirectEndpoint() {
		var client = registerDynamicClient("https://client.example/callback");
		approve(client.clientId(), "https://client.example/callback", null);

		var resp = authorize(client.clientId(), "https://client.example/callback", null);

		assertThat(resp).hasStatus(HttpStatus.FOUND);
		assertThat(resp.getResponse().getRedirectedUrl()).startsWith("https://client.example/callback?code=");
	}

	@Test
	void rememberedConsentIsNotReusedForOtherRedirectHost() {
		var client = registerDynamicClient(List.of("https://client.example/callback", "https://other.example/callback"),
				"two origins");
		approve(client.clientId(), "https://client.example/callback", "test.read");

		var resp = authorize(client.clientId(), "https://other.example/callback", "test.read");

		assertThat(resp).hasStatus(HttpStatus.FOUND);
		assertThat(resp.getResponse().getRedirectedUrl()).startsWith("http://localhost/oauth2/consent?");
	}

	@Test
	void rememberedConsentIsNotReusedForOtherPath() {
		var client = registerDynamicClient(
				List.of("https://client.example/alice/callback", "https://client.example/bob/callback"), "two paths");
		approve(client.clientId(), "https://client.example/alice/callback", "test.read");

		var resp = authorize(client.clientId(), "https://client.example/bob/callback", "test.read");

		assertThat(resp).hasStatus(HttpStatus.FOUND);
		assertThat(resp.getResponse().getRedirectedUrl()).startsWith("http://localhost/oauth2/consent?");
	}

	@Test
	void rememberedConsentIsReusedForOtherLoopbackPort() {
		var client = registerDynamicClient("http://127.0.0.1:1234/callback");
		approve(client.clientId(), "http://127.0.0.1:1234/callback", null);

		var resp = authorize(client.clientId(), "http://127.0.0.1:5678/callback", null);

		assertThat(resp).hasStatus(HttpStatus.FOUND);
		assertThat(resp.getResponse().getRedirectedUrl()).startsWith("http://127.0.0.1:5678/callback?code=");
	}

	@Test
	void rememberedConsentIsNotReusedForOtherPort() {
		var client = registerDynamicClient(
				List.of("https://client.example:8443/callback", "https://client.example:9443/callback"), "two ports");
		approve(client.clientId(), "https://client.example:8443/callback", "test.read");

		var resp = authorize(client.clientId(), "https://client.example:9443/callback", "test.read");

		assertThat(resp).hasStatus(HttpStatus.FOUND);
		assertThat(resp.getResponse().getRedirectedUrl()).startsWith("http://localhost/oauth2/consent?");
	}

	@Test
	void rememberedConsentIsNotReusedForOtherHostWithUnderscore() {
		var client = registerDynamicClient(
				List.of("https://legit_app.example/callback", "https://evil_host.example/callback"),
				"underscore hosts");
		approve(client.clientId(), "https://legit_app.example/callback", "test.read");

		var resp = authorize(client.clientId(), "https://evil_host.example/callback", "test.read");

		assertThat(resp).hasStatus(HttpStatus.FOUND);
		assertThat(resp.getResponse().getRedirectedUrl()).startsWith("http://localhost/oauth2/consent?");
	}

	@Test
	void cancellingWithPreviouslyGrantedScopesDenies() {
		var client = registerDynamicClient(List.of("https://client.example/callback", "https://other.example/callback"),
				"two origins");
		approve(client.clientId(), "https://client.example/callback", "test.read");
		var state = consentState(authorize(client.clientId(), "https://other.example/callback", "test.read"));

		var resp = submitConsent(client.clientId(), state, false);

		assertThat(resp).hasStatus(HttpStatus.FOUND);
		assertThat(resp.getResponse().getRedirectedUrl()).startsWith("https://other.example/callback")
			.contains("error=access_denied")
			.doesNotContain("code=");
	}

	@Test
	void cancellingKeepsStoredConsent() {
		var client = registerDynamicClient(List.of("https://client.example/callback", "https://other.example/callback"),
				"two origins");
		approve(client.clientId(), "https://client.example/callback", "test.read");
		var state = consentState(authorize(client.clientId(), "https://other.example/callback", "test.read"));
		submitConsent(client.clientId(), state, false);

		var resp = authorize(client.clientId(), "https://client.example/callback", "test.read");

		assertThat(resp).hasStatus(HttpStatus.FOUND);
		assertThat(resp.getResponse().getRedirectedUrl()).startsWith("https://client.example/callback?code=");
	}

	@Test
	void cancelledRequestCannotBeApproved() {
		var client = registerDynamicClient("https://client.example/callback");
		var state = consentState(authorize(client.clientId(), "https://client.example/callback", null));
		submitConsent(client.clientId(), state, false);

		var resp = submitConsent(client.clientId(), state, true);

		assertThat(resp).hasStatus(HttpStatus.BAD_REQUEST);
	}

	@Test
	void clientNotRequiringConsentSkipsConsent() {
		var resp = this.mvc.get()
			.uri("/oauth2/authorize")
			.queryParam("response_type", "code")
			.queryParam("client_id", "trusted-client")
			.queryParam("redirect_uri", "https://trusted.example/callback")
			.queryParam("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
			.queryParam("code_challenge_method", "S256")
			.with(user("user"))
			.exchange();

		assertThat(resp).hasStatus(HttpStatus.FOUND);
		assertThat(resp.getResponse().getRedirectedUrl()).startsWith("https://trusted.example/callback?code=");
	}

	private void approve(String clientId, String redirectUri, @Nullable String scope) {
		var state = consentState(authorize(clientId, redirectUri, scope));
		var resp = this.mvc.post()
			.uri("/oauth2/authorize")
			.contentType(MediaType.APPLICATION_FORM_URLENCODED)
			.param("client_id", clientId)
			.param("state", state)
			.param("consent_approved", "true");
		if (scope != null) {
			resp.param("scope", scope);
		}
		assertThat(resp.with(user("user")).exchange()).hasStatus(HttpStatus.FOUND)
			.redirectedUrl()
			.startsWith(redirectUri + "?code=");
	}

	private MvcTestResult consentPage(String clientId, String redirectUri, @Nullable String scope) {
		var location = authorize(clientId, redirectUri, scope).getResponse().getRedirectedUrl();
		assertThat(location).isNotNull();
		return this.mvc.get().uri(URI.create(location)).with(user("user")).exchange();
	}

	private MvcTestResult submitConsent(String clientId, String state, boolean approve) {
		var request = this.mvc.post()
			.uri("/oauth2/authorize")
			.contentType(MediaType.APPLICATION_FORM_URLENCODED)
			.param("client_id", clientId)
			.param("state", state);
		if (approve) {
			request.param("consent_approved", "true");
		}
		return request.with(user("user")).exchange();
	}

	private static String consentState(MvcTestResult authorizeResponse) {
		var location = Objects.requireNonNull(authorizeResponse.getResponse().getRedirectedUrl());
		assertThat(location).startsWith("http://localhost/oauth2/consent?");
		var state = UriComponentsBuilder.fromUriString(location).build().getQueryParams().getFirst("state");
		assertThat(state).isNotNull();
		return UriUtils.decode(state, StandardCharsets.UTF_8);
	}

	private MvcTestResult authorize(String clientId, String redirectUri, @Nullable String scope) {
		var request = this.mvc.get()
			.uri("/oauth2/authorize")
			.queryParam("response_type", "code")
			.queryParam("client_id", clientId)
			.queryParam("redirect_uri", redirectUri)
			.queryParam("resource", "http://localhost:8090/mcp")
			.queryParam("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
			.queryParam("code_challenge_method", "S256");
		if (scope != null) {
			request.queryParam("scope", scope);
		}
		return request.with(user("user")).exchange();
	}

	private RegisteredDynamicClient registerDynamicClient(String redirectUri) {
		return registerDynamicClient(List.of(redirectUri), "dynamic client");
	}

	private RegisteredDynamicClient registerDynamicClient(String redirectUri, String clientName) {
		return registerDynamicClient(List.of(redirectUri), clientName);
	}

	private RegisteredDynamicClient registerDynamicClient(List<String> redirectUris, String clientName) {
		var mapper = JsonMapper.builder().build();
		var registration = mapper.writeValueAsString(Map.of("redirect_uris", redirectUris, "client_name", clientName,
				"scope", "test.read", "grant_types", List.of("authorization_code")));
		var resp = registerClient(registration);
		assertThat(resp).hasStatus(HttpStatus.CREATED);
		var body = mapper.readValue(resp.getResponse().getContentAsByteArray(), Map.class);
		return new RegisteredDynamicClient(String.valueOf(body.get("client_id")));
	}

	record RegisteredDynamicClient(String clientId) {
	}

	private MvcTestResult authorizeRequest(String redirectUri) {
		var request = this.mvc.get()
			.uri("/oauth2/authorize")
			.queryParam("response_type", "code")
			.queryParam("client_id", "localhost-client")
			.queryParam("redirect_uri", redirectUri)
			.queryParam("scope", "test.scope")
			.queryParam("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
			.queryParam("code_challenge_method", "S256");
		return request.accept(MediaType.TEXT_HTML).exchange();
	}

	private MvcTestResult registerClient(String clientRegistration) {
		return this.mvc.post()
			.uri("/oauth2/register")
			.contentType(MediaType.APPLICATION_JSON)
			.content(clientRegistration)
			.exchange();
	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebMvc
	@EnableWebSecurity
	static class TestConfig {

		private static final Consumer<OAuth2ClientRegistrationAuthenticationContext> clientRegistrationValidator = DEFAULT_REDIRECT_URI_VALIDATOR
			.andThen(ctx -> {
				OAuth2ClientRegistrationAuthenticationToken registration = ctx.getAuthentication();
				var scopes = registration.getClientRegistration().getScopes();
				if (scopes != null && scopes.stream().anyMatch(s -> !s.startsWith("test."))) {
					throw new OAuth2AuthenticationException(
							new OAuth2Error(OAuth2ErrorCodes.INVALID_SCOPE, "Scopes must start with 'test.'",
									"https://datatracker.ietf.org/doc/html/rfc7591#section-3.2.2"));
				}
			});

		private static final Consumer<OAuth2AuthorizationCodeRequestAuthenticationContext> forbiddenValidator = ctx -> {
			OAuth2AuthorizationCodeRequestAuthenticationToken authorizationRequest = ctx.getAuthentication();
			if ("https://localhost:1337/callback".equals(authorizationRequest.getRedirectUri())) {
				OAuth2AuthorizationCodeRequestAuthenticationToken updatedReq = new OAuth2AuthorizationCodeRequestAuthenticationToken(
						authorizationRequest.getAuthorizationUri(), authorizationRequest.getClientId(),
						(Authentication) authorizationRequest.getPrincipal(),
						// set redirect to null so that we don't redirect
						null, authorizationRequest.getState(), authorizationRequest.getScopes(),
						authorizationRequest.getAdditionalParameters());

				throw new OAuth2AuthorizationCodeRequestAuthenticationException(
						new OAuth2Error(OAuth2ErrorCodes.INVALID_REQUEST, OAuth2ParameterNames.REQUEST_URI, null),
						updatedReq);
			}
		};

		@Bean
		AtomicInteger authzServerCustomizationCount() {
			return new AtomicInteger(0);
		}

		@Bean
		SecurityFilterChain filterChain(HttpSecurity http, AtomicInteger authzServerCustomizationCount) {
			http.authorizeHttpRequests(authz -> authz.anyRequest().authenticated())
				.formLogin(Customizer.withDefaults())
				.csrf(CsrfConfigurer::disable)
				.with(mcpAuthorizationServer(), mcpAuthzServer -> {
					mcpAuthzServer.dynamicClientRegistration(true);
					mcpAuthzServer.authorizationServer(authzServer -> authzServerCustomizationCount.incrementAndGet());
					mcpAuthzServer.authorizationServer(authzServer -> {
						// usually provided as a Boot bean from properties
						authzServer.authorizationServerSettings(AuthorizationServerSettings.builder().build());
					});
					mcpAuthzServer.authorizationServer(authzServer -> authzServerCustomizationCount.incrementAndGet());
					mcpAuthzServer.cimd(true);
					mcpAuthzServer.dynamicClientRegistrationValidator(clientRegistrationValidator);
					mcpAuthzServer.registeredClientCustomizer(client -> client.tokenSettings(TokenSettings.builder()
						.accessTokenTimeToLive(Duration.ofHours(2))
						.refreshTokenTimeToLive(Duration.ofDays(7))
						.reuseRefreshTokens(false)
						.build()));
					mcpAuthzServer.registeredClientCustomizer(client -> client.scope("test.custom"));
					mcpAuthzServer.authorizationCodeRequestValidator(
							new LocalhostWildcardPortValidator().andThen(forbiddenValidator)
								.andThen(DEFAULT_SCOPE_VALIDATOR));
				});
			return http.build();
		}

		@Bean
		UserDetailsService userDetailsService() {
			UserDetails user = User.withDefaultPasswordEncoder()
				.username("user")
				.password("password")
				.roles("USER")
				.build();
			return new InMemoryUserDetailsManager(user);
		}

		@Bean
		RegisteredClientRepository registeredClientRepository() {
			RegisteredClient registeredClient = RegisteredClient.withId(UUID.randomUUID().toString())
				.clientId("test-client")
				.clientSecret("{noop}test-secret")
				.clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
				.authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
				.scope("test.scope")
				.build();
			RegisteredClient localhostClient = RegisteredClient.withId(UUID.randomUUID().toString())
				.clientId("localhost-client")
				.clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
				.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
				.redirectUri("http://localhost:8080/callback")
				.scope("test.scope")
				.build();
			RegisteredClient trustedClient = RegisteredClient.withId(UUID.randomUUID().toString())
				.clientId("trusted-client")
				.clientSecret("{noop}trusted-secret")
				.clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
				.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
				.redirectUri("https://trusted.example/callback")
				.clientSettings(ClientSettings.builder().requireAuthorizationConsent(false).build())
				.build();
			return new InMemoryRegisteredClientRepository(registeredClient, localhostClient, trustedClient);
		}

		@Bean
		public JWKSource<SecurityContext> jwkSource() {
			KeyPair keyPair = generateRsaKey();
			RSAPublicKey publicKey = (RSAPublicKey) keyPair.getPublic();
			RSAPrivateKey privateKey = (RSAPrivateKey) keyPair.getPrivate();
			RSAKey rsaKey = new RSAKey.Builder(publicKey).privateKey(privateKey)
				.keyID(UUID.randomUUID().toString())
				.build();
			JWKSet jwkSet = new JWKSet(rsaKey);
			return new ImmutableJWKSet<>(jwkSet);
		}

		@Bean
		public JwtDecoder jwtDecoder(JWKSource<SecurityContext> jwkSource) {
			return OAuth2AuthorizationServerConfiguration.jwtDecoder(jwkSource);
		}

		private static KeyPair generateRsaKey() {
			KeyPair keyPair;
			try {
				KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
				keyPairGenerator.initialize(2048);
				keyPair = keyPairGenerator.generateKeyPair();
			}
			catch (Exception ex) {
				throw new IllegalStateException(ex);
			}
			return keyPair;
		}

		@Bean
		OAuth2TokenCustomizer<JwtEncodingContext> firstCustomizer() {
			return jwt -> jwt.getClaims().claim("one", "one");
		}

		@Bean
		OAuth2TokenCustomizer<JwtEncodingContext> secondCustomizer() {
			return jwt -> jwt.getClaims().claim("two", "two");

		}

	}

}

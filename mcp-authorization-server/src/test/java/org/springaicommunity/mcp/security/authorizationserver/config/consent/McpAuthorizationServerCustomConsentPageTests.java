package org.springaicommunity.mcp.security.authorizationserver.config.consent;

import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Objects;
import java.util.UUID;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springaicommunity.mcp.security.authorizationserver.config.McpAuthorizationServerConfigurer;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.authorization.client.InMemoryRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.junit.jupiter.SpringExtension;
import org.springframework.test.context.web.WebAppConfiguration;
import org.springframework.test.web.servlet.assertj.MockMvcTester;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;
import org.springframework.web.util.UriComponentsBuilder;
import org.springframework.web.util.UriUtils;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springaicommunity.mcp.security.authorizationserver.config.McpAuthorizationServerConfigurer.mcpAuthorizationServer;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;

/**
 * The authorization server chain only matches
 * {@link McpAuthorizationServerConfigurer#getEndpointsMatcher()}, and the application
 * chain matches everything else.
 */
@ExtendWith(SpringExtension.class)
@ContextConfiguration
@WebAppConfiguration
class McpAuthorizationServerCustomConsentPageTests {

	@Autowired
	WebApplicationContext wac;

	private MockMvcTester mvc;

	@BeforeEach
	void setUp() {
		this.mvc = MockMvcTester.from(this.wac,
				builder -> builder.apply(SecurityMockMvcConfigurers.springSecurity()).build());
	}

	@Test
	void authorizationRedirectsToCustomConsentPage() {
		var consentPageUrl = authorize();

		assertThat(consentPageUrl).startsWith("http://localhost/my-consent?");
	}

	@Test
	void approvingFromCustomConsentPageIssuesCode() {
		var state = UriComponentsBuilder.fromUriString(authorize()).build().getQueryParams().getFirst("state");

		var approve = this.mvc.post()
			.uri("/oauth2/authorize")
			.contentType(MediaType.APPLICATION_FORM_URLENCODED)
			.param("client_id", "public-client")
			.param("state", UriUtils.decode(Objects.requireNonNull(state), StandardCharsets.UTF_8))
			.param(McpConsentPageFilter.CONSENT_APPROVED_PARAMETER, "true")
			.with(user("user"))
			.exchange();

		assertThat(approve).hasStatus(HttpStatus.FOUND)
			.redirectedUrl()
			.startsWith("https://client.example/callback?code=");
	}

	@Test
	void defaultConsentPageIsNotServed() {
		var resp = this.mvc.get().uri("/oauth2/consent").with(user("user")).exchange();

		// Handled by the application chain, which has no such page
		assertThat(resp).hasStatus(HttpStatus.NOT_FOUND);
	}

	@Test
	void stylesheetIsNotServed() {
		var resp = this.mvc.get().uri("/default-ui.css").exchange();

		// Handled by the application chain, which requires authentication
		assertThat(resp).hasStatus(HttpStatus.UNAUTHORIZED);
	}

	private String authorize() {
		var authorize = this.mvc.get()
			.uri("/oauth2/authorize")
			.queryParam("response_type", "code")
			.queryParam("client_id", "public-client")
			.queryParam("redirect_uri", "https://client.example/callback")
			.queryParam("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
			.queryParam("code_challenge_method", "S256")
			.with(user("user"))
			.exchange();
		return Objects.requireNonNull(authorize.getResponse().getRedirectedUrl());
	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebMvc
	@EnableWebSecurity
	static class TestConfig {

		@Bean
		@Order(Ordered.HIGHEST_PRECEDENCE)
		SecurityFilterChain authorizationServerFilterChain(HttpSecurity http) {
			return http.authorizeHttpRequests(authz -> authz.anyRequest().authenticated())
				.with(mcpAuthorizationServer(), mcp -> {
					http.securityMatcher(mcp.getEndpointsMatcher());
					mcp.consentPage("/my-consent");
					mcp.authorizationServer(authzServer -> authzServer
						.authorizationServerSettings(AuthorizationServerSettings.builder().build()));
				})
				.build();
		}

		/**
		 * Uses HTTP Basic, so that it does not serve the default stylesheet itself.
		 */
		@Bean
		SecurityFilterChain applicationFilterChain(HttpSecurity http) {
			return http.authorizeHttpRequests(authz -> authz.anyRequest().authenticated())
				.httpBasic(Customizer.withDefaults())
				.build();
		}

		@Bean
		RegisteredClientRepository registeredClientRepository() {
			return new InMemoryRegisteredClientRepository(RegisteredClient.withId(UUID.randomUUID().toString())
				.clientId("public-client")
				.clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
				.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
				.redirectUri("https://client.example/callback")
				.build());
		}

		@Bean
		JWKSource<SecurityContext> jwkSource() throws Exception {
			var generator = KeyPairGenerator.getInstance("RSA");
			generator.initialize(2048);
			var keyPair = generator.generateKeyPair();
			var rsaKey = new RSAKey.Builder((RSAPublicKey) keyPair.getPublic())
				.privateKey((RSAPrivateKey) keyPair.getPrivate())
				.keyID(UUID.randomUUID().toString())
				.build();
			return new ImmutableJWKSet<>(new JWKSet(rsaKey));
		}

		@Bean
		JwtDecoder jwtDecoder(JWKSource<SecurityContext> jwkSource) {
			return OAuth2AuthorizationServerConfiguration.jwtDecoder(jwkSource);
		}

	}

}

package org.springaicommunity.mcp.security.server.config;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springaicommunity.mcp.security.server.oauth2.authentication.BearerResourceMetadataTokenAuthenticationEntryPoint;
import org.springaicommunity.mcp.security.server.oauth2.jwt.AudienceValidationJwtDecoder;
import org.springaicommunity.mcp.security.server.oauth2.metadata.ProtectedResourceMetadataPathFilter;
import org.springaicommunity.mcp.security.server.oauth2.metadata.ResourceIdentifier;
import org.springaicommunity.mcp.security.server.session.InMemoryMcpSessionBindingRepository;
import org.springaicommunity.mcp.security.server.session.McpSessionFilter;
import org.springaicommunity.mcp.security.server.web.OriginValidationFilter;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.ObjectPostProcessor;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.context.junit.jupiter.SpringExtension;
import org.springframework.test.context.web.WebAppConfiguration;
import org.springframework.test.web.servlet.assertj.MockMvcTester;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;
import org.springframework.web.servlet.function.RouterFunction;
import org.springframework.web.servlet.function.RouterFunctions;
import org.springframework.web.servlet.function.ServerResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.springaicommunity.mcp.security.server.config.McpServerOAuth2Configurer.mcpServerOAuth2;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;

@ExtendWith(SpringExtension.class)
@ContextConfiguration
@WebAppConfiguration
class McpServerOAuth2ConfigurerTest {

	private static final String ISSUER = "https://issuer.example.com";

	private static final String RESOURCE_URI = "https://mcp.example.com/uri/mcp";

	@Autowired
	WebApplicationContext wac;

	private MockMvcTester mvc;

	@BeforeEach
	void setUp() {
		this.mvc = MockMvcTester.from(this.wac, builder -> builder.apply(springSecurity()).build());
	}

	@Test
	void postProcessors(@Autowired @Qualifier("allComponentsRecorder") PostProcessorRecorder recorder) {
		assertThat(recorder.getPostProcessedClasses()).containsExactlyInAnyOrder(
				BearerResourceMetadataTokenAuthenticationEntryPoint.class, ProtectedResourceMetadataPathFilter.class,
				AudienceValidationJwtDecoder.class, OriginValidationFilter.class, McpSessionFilter.class,
				InMemoryMcpSessionBindingRepository.class);
	}

	@Test
	void postProcessorsDefaultJwtDecoder(
			@Autowired @Qualifier("defaultDecoderRecorder") PostProcessorRecorder recorder) {
		assertThat(recorder.getPostProcessedClasses()).containsExactlyInAnyOrder(
				BearerResourceMetadataTokenAuthenticationEntryPoint.class, ProtectedResourceMetadataPathFilter.class,
				NimbusJwtDecoder.class);
	}

	@Test
	void postProcessedObjectIsUsed() {
		var resp = this.mvc.get().uri("/decorated/mcp").exchange();

		assertThat(resp).hasStatus(HttpStatus.UNAUTHORIZED).hasHeader("X-Post-Processed", "true");
	}

	@Test
	void resourceUriWhenTokenAudienceMatchesRequestHostThenUnauthorized() {
		var resp = this.mvc.get()
			.uri("http://attacker.example.com/uri/mcp")
			.header("Authorization", "Bearer attacker-token")
			.exchange();

		assertThat(resp).hasStatus(HttpStatus.UNAUTHORIZED);
		assertThat(resp.getResponse().getHeader("WWW-Authenticate")).contains("The aud claim is not valid");
	}

	@Test
	void resourceUriWhenTokenAudienceMatchesUriThenOk() {
		var resp = this.mvc.get()
			.uri("http://attacker.example.com/uri/mcp")
			.header("Authorization", "Bearer mcp-token")
			.exchange();

		assertThat(resp).hasStatus(HttpStatus.OK);
	}

	@Test
	void resourceUriThenResourceMetadataUsesUri() {
		var resp = this.mvc.get().uri("http://attacker.example.com/uri/mcp").exchange();

		assertThat(resp).hasStatus(HttpStatus.UNAUTHORIZED)
			.hasHeader("WWW-Authenticate",
					"Bearer resource_metadata=\"https://mcp.example.com/.well-known/oauth-protected-resource/uri/mcp\"");
	}

	@Test
	void resourceUriThenProtectedResourceMetadataUsesUri() {
		var resp = this.mvc.get()
			.uri("http://attacker.example.com/.well-known/oauth-protected-resource/uri/mcp")
			.exchange();

		assertThat(resp).hasStatus(HttpStatus.OK).bodyJson().extractingPath("$.resource").isEqualTo(RESOURCE_URI);
	}

	@Test
	void rootProtectedResourceMetadataThenNotFound() {
		var resp = this.mvc.get().uri("http://attacker.example.com/.well-known/oauth-protected-resource").exchange();

		assertThat(resp).hasStatus(HttpStatus.NOT_FOUND);
	}

	@Test
	void otherProtectedResourceMetadataThenNotFound() {
		var resp = this.mvc.get()
			.uri("http://attacker.example.com/.well-known/oauth-protected-resource/other")
			.exchange();

		assertThat(resp).hasStatus(HttpStatus.NOT_FOUND);
	}

	@Configuration(proxyBeanMethods = false)
	@EnableWebMvc
	@EnableWebSecurity
	static class TestConfig {

		@Bean
		PostProcessorRecorder allComponentsRecorder() {
			return new PostProcessorRecorder();
		}

		@Bean
		PostProcessorRecorder defaultDecoderRecorder() {
			return new PostProcessorRecorder();
		}

		@Bean
		SecurityFilterChain allComponentsFilterChain(HttpSecurity http,
				@Qualifier("allComponentsRecorder") PostProcessorRecorder recorder) {
			return http.securityMatcher("/all/**")
				.authorizeHttpRequests(authz -> authz.anyRequest().authenticated())
				.with(mcpServerOAuth2(), mcp -> {
					mcp.authorizationServer(ISSUER);
					// supplied by the application: not post-processed
					mcp.jwtDecoder(mock(JwtDecoder.class));
					mcp.validateAudienceClaim(true);
					mcp.allowedOrigins(List.of("https://allowed.example.com"));
					mcp.sessionBinding(Customizer.withDefaults());
					mcp.withObjectPostProcessor(recorder.getPostProcessor());
				})
				.build();
		}

		@Bean(destroyMethod = "close")
		IssuerServer issuerServer() throws IOException, JOSEException {
			return new IssuerServer();
		}

		@Bean
		SecurityFilterChain defaultDecoderFilterChain(HttpSecurity http, IssuerServer issuerServer,
				@Qualifier("defaultDecoderRecorder") PostProcessorRecorder recorder) {
			return http.securityMatcher("/default/**")
				.authorizeHttpRequests(authz -> authz.anyRequest().authenticated())
				.with(mcpServerOAuth2(), mcp -> {
					mcp.authorizationServer(issuerServer.getUrl());
					mcp.withObjectPostProcessor(recorder.getPostProcessor());
				})
				.build();
		}

		@Bean
		SecurityFilterChain decoratedFilterChain(HttpSecurity http) {
			return http.securityMatcher("/decorated/**")
				.authorizeHttpRequests(authz -> authz.anyRequest().authenticated())
				.with(mcpServerOAuth2(), mcp -> {
					mcp.authorizationServer(ISSUER);
					mcp.jwtDecoder(mock(JwtDecoder.class));
					mcp.withObjectPostProcessor(new ObjectPostProcessor<AuthenticationEntryPoint>() {
						@Override
						@SuppressWarnings("unchecked")
						public <O extends AuthenticationEntryPoint> O postProcess(O entryPoint) {
							AuthenticationEntryPoint decorated = (request, response, exception) -> {
								response.setHeader("X-Post-Processed", "true");
								entryPoint.commence(request, response, exception);
							};
							return (O) decorated;
						}
					});
				})
				.build();
		}

		@Bean
		SecurityFilterChain resourceUriFilterChain(HttpSecurity http) {
			return http.securityMatcher("/uri/**", "/.well-known/**")
				.authorizeHttpRequests(authz -> authz.anyRequest().authenticated())
				.with(mcpServerOAuth2(), mcp -> {
					mcp.authorizationServer(ISSUER);
					// "mcp-token" is issued for this server, any other token for
					// attacker.example.com
					mcp.jwtDecoder(token -> Jwt.withTokenValue(token)
						.header("alg", "none")
						.subject("user")
						.audience(List
							.of(token.equals("mcp-token") ? RESOURCE_URI : "http://attacker.example.com/uri/mcp"))
						.build());
					mcp.resource(ResourceIdentifier.uri(RESOURCE_URI));
					mcp.validateAudienceClaim(true);
				})
				.build();
		}

		@Bean
		RouterFunction<?> routerFunction() {
			return RouterFunctions.route(req -> true, req -> ServerResponse.ok().body("ok"));
		}

	}

	/**
	 * Serves the OpenID configuration and the JWK set, which the default
	 * {@link JwtDecoder} fetches when it is created.
	 */
	static class IssuerServer implements AutoCloseable {

		private final HttpServer server;

		IssuerServer() throws IOException, JOSEException {
			var jwkSet = new JWKSet(new RSAKeyGenerator(2048).generate().toPublicJWK()).toString();
			this.server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
			this.server.createContext("/.well-known/openid-configuration", exchange -> respond(exchange, """
					{"issuer": "%s", "jwks_uri": "%s/jwks"}""".formatted(getUrl(), getUrl())));
			this.server.createContext("/jwks", exchange -> respond(exchange, jwkSet));
			this.server.start();
		}

		String getUrl() {
			return "http://127.0.0.1:" + this.server.getAddress().getPort();
		}

		@Override
		public void close() {
			this.server.stop(0);
		}

		private static void respond(HttpExchange exchange, String json) throws IOException {
			var body = json.getBytes(StandardCharsets.UTF_8);
			exchange.getResponseHeaders().add("Content-Type", "application/json");
			exchange.sendResponseHeaders(200, body.length);
			exchange.getResponseBody().write(body);
			exchange.close();
		}

	}

}

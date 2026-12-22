/*
 * Copyright 2026-2026 the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.springaicommunity.mcp.security.authorizationserver.boot;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

import com.sun.net.httpserver.HttpServer;
import jakarta.servlet.Filter;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;

import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration;
import org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration;
import org.springframework.boot.security.oauth2.server.authorization.autoconfigure.servlet.OAuth2AuthorizationServerAutoConfiguration;
import org.springframework.boot.security.oauth2.server.authorization.autoconfigure.servlet.OAuth2AuthorizationServerJwtAutoConfiguration;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.client.metadata.ClientIdMetadataDocumentRegisteredClientRepository;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.client.metadata.ClientMetadataValidator;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.client.metadata.InvalidClientMetadataException;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.server.authorization.OAuth2ClientRegistration;
import org.springframework.security.oauth2.server.authorization.client.InMemoryRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.converter.OAuth2ClientRegistrationRegisteredClientConverter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.context.WebApplicationContext;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import org.springaicommunity.mcp.security.authorizationserver.config.McpAuthorizationServerConfigurer;

/**
 * @author Daniel Garnier-Moiroux
 */
class McpAuthorizationServerAutoConfigurationTests {

	private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(SecurityAutoConfiguration.class,
				ServletWebSecurityAutoConfiguration.class, OAuth2AuthorizationServerAutoConfiguration.class,
				OAuth2AuthorizationServerJwtAutoConfiguration.class, McpAuthorizationServerAutoConfiguration.class));

	@Test
	void createFilterChain() {
		this.contextRunner.run((context) -> {
			assertThat(context).getBeanNames(SecurityFilterChain.class)
				.hasSize(2)
				.containsExactly("authorizationServerSecurityFilterChain", "defaultSecurityFilterChain");
		});
	}

	@Test
	void filterChainMatchesConsentPage() {
		this.contextRunner.run((context) -> {
			var chain = context.getBean("authorizationServerSecurityFilterChain", SecurityFilterChain.class);
			assertThat(chain.matches(new MockHttpServletRequest("GET", "/oauth2/authorize"))).isTrue();
			assertThat(chain.matches(new MockHttpServletRequest("GET", "/oauth2/consent"))).isTrue();
			assertThat(chain.matches(new MockHttpServletRequest("GET", "/default-ui.css"))).isTrue();
			assertThat(chain.matches(new MockHttpServletRequest("GET", "/login"))).isFalse();
		});
	}

	@Test
	void userDefinedFilterChain() {
		this.contextRunner.withUserConfiguration(CustomSecurityConfiguration.class).run((context) -> {
			assertThat(context).hasSingleBean(SecurityFilterChain.class);
			assertThat(context).hasBean("customSecurityFilterChain");
			assertThat(context).doesNotHaveBean("authorizationServerSecurityFilterChain");
			assertThat(context).doesNotHaveBean("defaultSecurityFilterChain");
		});
	}

	@Test
	void noRegisteredClient() {
		this.contextRunner.run((context) -> {
			assertThat(context).hasSingleBean(RegisteredClientRepository.class);
			RegisteredClientRepository repository = context.getBean(RegisteredClientRepository.class);
			assertThat(repository).isInstanceOf(InMemoryRegisteredClientRepository.class);
			assertThat(repository.findByClientId("default")).isNotNull();
		});
	}

	@Test
	void registeredClientProperties() {
		this.contextRunner.withPropertyValues(
				"spring.security.oauth2.authorizationserver.client.test-client.registration.client-id=my-client",
				"spring.security.oauth2.authorizationserver.client.test-client.registration.client-secret={noop}secret",
				"spring.security.oauth2.authorizationserver.client.test-client.registration.client-authentication-methods=client_secret_basic",
				"spring.security.oauth2.authorizationserver.client.test-client.registration.authorization-grant-types=client_credentials")
			.run((context) -> {
				assertThat(context).hasSingleBean(RegisteredClientRepository.class);
				RegisteredClientRepository repository = context.getBean(RegisteredClientRepository.class);
				assertThat(repository.findByClientId("my-client")).isNotNull();
				assertThat(repository.findByClientId("default")).isNull();
			});
	}

	@Test
	void useDefaultDcrRegisteredClientRepository() {
		this.contextRunner.withUserConfiguration(CustomRegisteredClientRepositoryConfiguration.class).run((context) -> {
			assertThat(context).hasSingleBean(RegisteredClientRepository.class);
			RegisteredClientRepository repository = context.getBean(RegisteredClientRepository.class);
			assertThat(repository.findByClientId("custom-client")).isNotNull();
			assertThat(repository.findByClientId("default")).isNull();
		});
	}

	@Test
	void dynamicClientRegistrationDisabled() {
		this.contextRunner
			.withPropertyValues("spring.ai.mcp.authorizationserver.dynamic-client-registration.enabled=false")
			.run((context) -> {
				assertThat(context).hasFailed()
					.getFailure()
					.hasMessageContaining(
							"No qualifying bean of type 'org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository'");
			});
	}

	@Test
	void dynamicClientRegistrationDisabledWithRegistrations() {
		this.contextRunner.withPropertyValues(
				"spring.ai.mcp.authorizationserver.dynamic-client-registration.enabled=false",
				"spring.security.oauth2.authorizationserver.client.test-client.registration.client-id=my-client",
				"spring.security.oauth2.authorizationserver.client.test-client.registration.client-secret={noop}secret",
				"spring.security.oauth2.authorizationserver.client.test-client.registration.client-authentication-methods=client_secret_basic",
				"spring.security.oauth2.authorizationserver.client.test-client.registration.authorization-grant-types=client_credentials")
			.run((context) -> {
				RegisteredClientRepository repository = context.getBean(RegisteredClientRepository.class);
				assertThat(repository.findByClientId("my-client")).isNotNull();
				assertThat(repository.findByClientId("default")).isNull();
			});
	}

	@Test
	void dynamicClientRegistrationDisabledWithCustomRepository() {
		this.contextRunner.withUserConfiguration(CustomRegisteredClientRepositoryConfiguration.class)
			.withPropertyValues("spring.ai.mcp.authorizationserver.dynamic-client-registration.enabled=false")
			.run((context) -> {
				assertThat(context).hasNotFailed();
			});
	}

	@Test
	void cimdDisabledByDefault() {
		this.contextRunner.run((context) -> {
			assertThat(authorizationServerMetadata(context)).doesNotContain("client_id_metadata_document_supported");
			assertThat(context.getBean(RegisteredClientRepository.class)
				.findByClientId("http://client.example.com/client.json")).isNull();
		});
	}

	@Test
	void cimdEnabled() {
		this.contextRunner.withPropertyValues("spring.ai.mcp.authorizationserver.cimd.enabled=true").run((context) -> {
			assertThat(authorizationServerMetadata(context)).contains("\"client_id_metadata_document_supported\":true");
			assertThat(context).hasSingleBean(RegisteredClientRepository.class);
			RegisteredClientRepository repository = context.getBean(RegisteredClientRepository.class);
			assertThatThrownBy(() -> repository.findByClientId("http://localhost/client.json"))
				.hasMessageContaining("must have HTTPS scheme");
			// DCR is still supported
			RegisteredClient client = RegisteredClient.withId("dcr")
				.clientId("dcr-client")
				.authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
				.build();
			repository.save(client);
			assertThat(repository.findByClientId("dcr-client")).isEqualTo(client);
		});
	}

	@Test
	void cimdRejectsInternalAddresses() {
		this.contextRunner.withPropertyValues("spring.ai.mcp.authorizationserver.cimd.enabled=true").run((context) -> {
			RegisteredClientRepository repository = context.getBean(RegisteredClientRepository.class);
			assertThatThrownBy(() -> repository.findByClientId("https://127.0.0.1:1/client.json"))
				.hasStackTraceContaining("FilteredHostException");
		});
	}

	@Test
	void cimdAllowsLoopbackRedirectUris() {
		this.contextRunner
			.withPropertyValues("spring.ai.mcp.authorizationserver.cimd.enabled=true",
					"spring.ai.mcp.authorizationserver.dynamic-client-registration.enabled=false")
			.run((context) -> {
				// The metadata document cannot be served from a loopback address here
				var validator = (ClientMetadataValidator) Objects.requireNonNull(ReflectionTestUtils
					.getField(context.getBean(RegisteredClientRepository.class), "metadataValidator"));
				String clientId = "https://client.example.com/client.json";
				assertThatNoException().isThrownBy(
						() -> validator.validate(clientId, clientMetadata(clientId, "http://localhost:8080/callback")));
				assertThatThrownBy(() -> validator.validate(clientId,
						clientMetadata(clientId, "http://client.example.com/callback")))
					.isInstanceOf(InvalidClientMetadataException.class);
			});
	}

	@Test
	void cimdKeepsLocalhostPortForOtherClients() {
		this.contextRunner.withPropertyValues("spring.ai.mcp.authorizationserver.cimd.enabled=true",
				"spring.security.oauth2.authorizationserver.client.test-client.registration.client-id=my-client",
				"spring.security.oauth2.authorizationserver.client.test-client.registration.client-secret={noop}secret",
				"spring.security.oauth2.authorizationserver.client.test-client.registration.client-authentication-methods=client_secret_basic",
				"spring.security.oauth2.authorizationserver.client.test-client.registration.authorization-grant-types=authorization_code",
				"spring.security.oauth2.authorizationserver.client.test-client.registration.redirect-uris=http://localhost:8080/callback")
			.run((context) -> {
				// Valid request: redirect to the login page
				assertThat(authorize(context, "my-client", "http://localhost:8080/callback")).isEqualTo(302);
				assertThat(authorize(context, "my-client", "http://localhost:54321/callback")).isEqualTo(400);
			});
	}

	private static int authorize(WebApplicationContext context, String clientId, String redirectUri) throws Exception {
		var request = new MockHttpServletRequest("GET", "/oauth2/authorize");
		request.addHeader("Accept", "text/html");
		var parameters = Map.of("response_type", "code", "client_id", clientId, "redirect_uri", redirectUri,
				"code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", "code_challenge_method", "S256");
		parameters.forEach(request::addParameter);
		// The authorization endpoint only reads parameters present in the query string
		request.setQueryString(parameters.entrySet()
			.stream()
			.map((entry) -> entry.getKey() + "=" + entry.getValue())
			.collect(Collectors.joining("&")));
		var response = new MockHttpServletResponse();
		context.getBean("springSecurityFilterChain", Filter.class).doFilter(request, response, new MockFilterChain());
		if (response.getStatus() == 302) {
			assertThat(response.getRedirectedUrl()).endsWith("/login");
		}
		return response.getStatus();
	}

	private static OAuth2ClientRegistration clientMetadata(String clientId, String redirectUri) {
		return OAuth2ClientRegistration.builder().clientId(clientId).redirectUri(redirectUri).build();
	}

	@Test
	void cimdAllowLoopbackAddresses() throws IOException {
		HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
		String clientId = "http://127.0.0.1:%s/client.json".formatted(server.getAddress().getPort());
		server.createContext("/client.json", (exchange) -> {
			byte[] body = """
					{
						"client_id": "%s",
						"client_name": "test",
						"redirect_uris": ["http://localhost:8080/callback"],
						"grant_types": ["authorization_code"],
						"token_endpoint_auth_method": "none"
					}""".formatted(clientId).getBytes(StandardCharsets.UTF_8);
			exchange.getResponseHeaders().add("Content-Type", "application/json");
			exchange.sendResponseHeaders(200, body.length);
			exchange.getResponseBody().write(body);
			exchange.close();
		});
		server.start();
		try {
			this.contextRunner
				.withPropertyValues("spring.ai.mcp.authorizationserver.cimd.enabled=true",
						"spring.ai.mcp.authorizationserver.cimd.allow-loopback-addresses=true")
				.run((context) -> {
					RegisteredClient client = context.getBean(RegisteredClientRepository.class)
						.findByClientId(clientId);
					assertThat(client).isNotNull();
					assertThat(client.getRedirectUris()).containsExactly("http://localhost:8080/callback");
					// Any localhost port is allowed
					assertThat(authorize(context, clientId, "http://localhost:54321/callback")).isEqualTo(302);
					assertThat(authorize(context, clientId, "http://localhost:54321/other")).isEqualTo(400);
				});
		}
		finally {
			server.stop(0);
		}
	}

	@Test
	void cimdLimitsResponseSize() throws IOException {
		HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
		server.createContext("/client.json", (exchange) -> {
			byte[] body = "{\"client_name\": \"%s\"}".formatted("a".repeat(5 * 1024)).getBytes(StandardCharsets.UTF_8);
			exchange.getResponseHeaders().add("Content-Type", "application/json");
			exchange.sendResponseHeaders(200, body.length);
			exchange.getResponseBody().write(body);
			exchange.close();
		});
		server.start();
		try {
			String clientId = "http://127.0.0.1:%s/client.json".formatted(server.getAddress().getPort());
			this.contextRunner
				.withPropertyValues("spring.ai.mcp.authorizationserver.cimd.enabled=true",
						"spring.ai.mcp.authorizationserver.cimd.allow-loopback-addresses=true")
				.run((context) -> assertThatThrownBy(
						() -> context.getBean(RegisteredClientRepository.class).findByClientId(clientId))
					.hasStackTraceContaining("Response body is larger than 5120 bytes"));
		}
		finally {
			server.stop(0);
		}
	}

	@Test
	void cimdCustomizer() throws IOException {
		HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
		String clientId = "http://127.0.0.1:%s/client.json".formatted(server.getAddress().getPort());
		server.createContext("/client.json", (exchange) -> {
			byte[] body = """
					{
						"client_id": "%s",
						"redirect_uris": ["http://localhost:8080/callback"],
						"token_endpoint_auth_method": "none",
						"scope": "mcp:read admin"
					}""".formatted(clientId).getBytes(StandardCharsets.UTF_8);
			exchange.getResponseHeaders().add("Content-Type", "application/json");
			exchange.sendResponseHeaders(200, body.length);
			exchange.getResponseBody().write(body);
			exchange.close();
		});
		server.start();
		try {
			this.contextRunner.withUserConfiguration(CimdCustomizerConfiguration.class)
				.withPropertyValues("spring.ai.mcp.authorizationserver.cimd.enabled=true",
						"spring.ai.mcp.authorizationserver.cimd.allow-loopback-addresses=true")
				.run((context) -> {
					RegisteredClient client = context.getBean(RegisteredClientRepository.class)
						.findByClientId(clientId);
					assertThat(client).isNotNull();
					assertThat(client.getScopes()).containsExactly("mcp:read");
				});
		}
		finally {
			server.stop(0);
		}
	}

	@Test
	void cimdCustomizerKeepsAddressFilter() {
		this.contextRunner.withUserConfiguration(CimdCustomizerConfiguration.class)
			.withPropertyValues("spring.ai.mcp.authorizationserver.cimd.enabled=true")
			.run((context) -> {
				RegisteredClientRepository repository = context.getBean(RegisteredClientRepository.class);
				assertThatThrownBy(() -> repository.findByClientId("https://127.0.0.1:1/client.json"))
					.hasStackTraceContaining("FilteredHostException");
			});
	}

	@Test
	void cimdEnabledDynamicClientRegistrationDisabled() {
		this.contextRunner
			.withPropertyValues("spring.ai.mcp.authorizationserver.cimd.enabled=true",
					"spring.ai.mcp.authorizationserver.dynamic-client-registration.enabled=false")
			.run((context) -> {
				assertThat(context).hasNotFailed();
				assertThat(context.getBean(RegisteredClientRepository.class).findByClientId("default")).isNull();
			});
	}

	@Test
	void cimdEnabledWithRegistrations() {
		var runner = this.contextRunner.withPropertyValues("spring.ai.mcp.authorizationserver.cimd.enabled=true",
				"spring.security.oauth2.authorizationserver.client.test-client.registration.client-id=my-client",
				"spring.security.oauth2.authorizationserver.client.test-client.registration.client-secret={noop}secret",
				"spring.security.oauth2.authorizationserver.client.test-client.registration.client-authentication-methods=client_secret_basic",
				"spring.security.oauth2.authorizationserver.client.test-client.registration.authorization-grant-types=client_credentials");
		runner
			.run((context) -> assertThat(context.getBean(RegisteredClientRepository.class).findByClientId("my-client"))
				.isNotNull());
		runner.withPropertyValues("spring.ai.mcp.authorizationserver.dynamic-client-registration.enabled=false")
			.run((context) -> assertThat(context.getBean(RegisteredClientRepository.class).findByClientId("my-client"))
				.isNotNull());
	}

	@Test
	void cimdEnabledWithCustomRepository() {
		this.contextRunner.withUserConfiguration(CustomRegisteredClientRepositoryConfiguration.class)
			.withPropertyValues("spring.ai.mcp.authorizationserver.cimd.enabled=true")
			.run((context) -> {
				assertThat(context).hasSingleBean(RegisteredClientRepository.class);
				assertThat(context).hasBean("registeredClientRepository");
			});
	}

	private static String authorizationServerMetadata(WebApplicationContext context) throws Exception {
		var request = new MockHttpServletRequest("GET", "/.well-known/oauth-authorization-server");
		var response = new MockHttpServletResponse();
		context.getBean("springSecurityFilterChain", Filter.class).doFilter(request, response, new MockFilterChain());
		return response.getContentAsString();
	}

	@Test
	void customizerIsApplied() {
		this.contextRunner.withUserConfiguration(CustomizerConfiguration.class).run((context) -> {
			Customizer<?> customizer = context.getBean(Customizer.class);
			verify(customizer).customize(any());
		});
	}

	@Test
	void dynamicClientRegistrationTokenSettingsProperties() {
		this.contextRunner
			.withPropertyValues(
					"spring.ai.mcp.authorizationserver.dynamic-client-registration.token.access-token-time-to-live=2h",
					"spring.ai.mcp.authorizationserver.dynamic-client-registration.token.refresh-token-time-to-live=7d",
					"spring.ai.mcp.authorizationserver.dynamic-client-registration.token.reuse-refresh-tokens=false")
			.run((context) -> {
				var filter = context.getBean("springSecurityFilterChain", Filter.class);
				var request = new MockHttpServletRequest("POST", "/oauth2/register");
				request.setContentType(MediaType.APPLICATION_JSON_VALUE);
				request.setContent("""
						{
							"redirect_uris": ["https://example.com/callback"]
						}
						""".getBytes(StandardCharsets.UTF_8));
				var response = new MockHttpServletResponse();
				filter.doFilter(request, response, new MockFilterChain());
				assertThat(response.getStatus()).isEqualTo(HttpStatus.CREATED.value());

				var body = JsonMapper.builder().build().readValue(response.getContentAsByteArray(), Map.class);
				var clientId = Objects.requireNonNull(body.get("client_id")).toString();
				var repository = context.getBean(RegisteredClientRepository.class);
				var registeredClient = repository.findByClientId(clientId);
				assertThat(registeredClient).isNotNull();
				assertThat(registeredClient.getTokenSettings().getAccessTokenTimeToLive())
					.isEqualTo(Duration.ofHours(2));
				assertThat(registeredClient.getTokenSettings().getRefreshTokenTimeToLive())
					.isEqualTo(Duration.ofDays(7));
				assertThat(registeredClient.getTokenSettings().isReuseRefreshTokens()).isFalse();
			});
	}

	@Configuration(proxyBeanMethods = false)
	static class CustomizerConfiguration {

		@Bean
		@SuppressWarnings("unchecked")
		Customizer<McpAuthorizationServerConfigurer> mcpCustomizer() {
			return mock(Customizer.class);
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class CimdCustomizerConfiguration {

		@Bean
		Customizer<ClientIdMetadataDocumentRegisteredClientRepository> cimdRepositoryCustomizer() {
			var defaultConverter = new OAuth2ClientRegistrationRegisteredClientConverter();
			return (repository) -> repository
				.setRegisteredClientConverter((metadata) -> RegisteredClient.from(defaultConverter.convert(metadata))
					.scopes((scopes) -> scopes.retainAll(Set.of("mcp:read", "mcp:write")))
					.build());
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class CustomSecurityConfiguration {

		@Bean
		SecurityFilterChain customSecurityFilterChain(HttpSecurity http) throws Exception {
			return http.authorizeHttpRequests(auth -> auth.anyRequest().authenticated()).build();
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class CustomRegisteredClientRepositoryConfiguration {

		@Bean
		RegisteredClientRepository registeredClientRepository() {
			RegisteredClient client = RegisteredClient.withId("custom")
				.clientId("custom-client")
				.authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
				.build();
			return new InMemoryRegisteredClientRepository(client);
		}

	}

}

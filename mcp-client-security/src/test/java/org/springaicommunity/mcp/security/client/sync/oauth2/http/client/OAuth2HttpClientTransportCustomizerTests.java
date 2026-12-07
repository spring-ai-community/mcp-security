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

package org.springaicommunity.mcp.security.client.sync.oauth2.http.client;

import java.lang.reflect.Field;
import java.net.URI;
import java.net.http.HttpHeaders;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;

import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import io.modelcontextprotocol.client.transport.HttpRequestSnapshot;
import io.modelcontextprotocol.client.transport.customizer.McpHttpClientTransportAuthorizationErrorHandler;
import io.modelcontextprotocol.client.transport.customizer.McpSyncHttpClientRequestCustomizer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springaicommunity.mcp.security.client.sync.McpOAuth2ClientContext;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpOAuth2ClientManager;
import reactor.core.publisher.Mono;

import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.oauth2.client.ClientAuthorizationRequiredException;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.util.ReflectionUtils;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * @author Daniel Garnier-Moiroux
 */
class OAuth2HttpClientTransportCustomizerTests {

	private final OAuth2AuthorizedClientManager authorizedClientManager = mock(OAuth2AuthorizedClientManager.class);

	private final ClientRegistrationRepository clientRegistrationRepository = mock(ClientRegistrationRepository.class);

	private final McpOAuth2ClientManager mcpOAuth2ClientManager = mock(McpOAuth2ClientManager.class);

	@Test
	void constructorRejectsEmptyDefaultRegistrationId() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> new OAuth2HttpClientTransportCustomizer(authorizedClientManager,
					clientRegistrationRepository, mcpOAuth2ClientManager, ""));
	}

	@Nested
	class Customize {

		@Test
		@DisplayName("Sets httpRequestCustomizer and authorizationErrorHandler on the builder")
		void setsCustomizerAndErrorHandler() {
			var customizer = new OAuth2HttpClientTransportCustomizer(authorizedClientManager,
					clientRegistrationRepository, mcpOAuth2ClientManager);
			var builder = HttpClientStreamableHttpTransport.builder("https://mcp.example.com");

			customizer.customize("my-server", builder);

			assertThat(getBuilderField(builder, "httpRequestCustomizers", List.class)).isNotEmpty();
			assertThat(getBuilderField(builder, "authorizationErrorHandler",
					McpHttpClientTransportAuthorizationErrorHandler.class))
				.isNotSameAs(McpHttpClientTransportAuthorizationErrorHandler.NOOP);
		}

		@Test
		@DisplayName("Keeps the request customizers already registered on the builder")
		void keepsExistingRequestCustomizers() {
			var customizer = new OAuth2HttpClientTransportCustomizer(authorizedClientManager,
					clientRegistrationRepository, mcpOAuth2ClientManager);
			McpSyncHttpClientRequestCustomizer existing = (builder, method, endpoint, body, context) -> {
			};
			var builder = HttpClientStreamableHttpTransport.builder("https://mcp.example.com")
				.addHttpRequestCustomizer(existing);

			customizer.customize("my-server", builder);

			assertThat(getBuilderField(builder, "httpRequestCustomizers", List.class)).hasSize(2);
		}

		@Test
		@DisplayName("With default registration ID, applies to all transports")
		void defaultRegistrationId() {
			var customizer = new OAuth2HttpClientTransportCustomizer(authorizedClientManager,
					clientRegistrationRepository, mcpOAuth2ClientManager, "authserver");
			var builder1 = HttpClientStreamableHttpTransport.builder("https://mcp1.example.com");
			var builder2 = HttpClientStreamableHttpTransport.builder("https://mcp2.example.com");

			customizer.customize("server-one", builder1);
			customizer.customize("server-two", builder2);

			assertThat(getBuilderField(builder1, "httpRequestCustomizers", List.class)).isNotEmpty();
			assertThat(getBuilderField(builder1, "authorizationErrorHandler",
					McpHttpClientTransportAuthorizationErrorHandler.class))
				.isNotSameAs(McpHttpClientTransportAuthorizationErrorHandler.NOOP);
			assertThat(getBuilderField(builder2, "httpRequestCustomizers", List.class)).isNotEmpty();
			assertThat(getBuilderField(builder2, "authorizationErrorHandler",
					McpHttpClientTransportAuthorizationErrorHandler.class))
				.isNotSameAs(McpHttpClientTransportAuthorizationErrorHandler.NOOP);
		}

		@Test
		@DisplayName("With resolver function, uses resolved registration ID")
		void resolverFunction() {
			var mapping = Map.of("server-one", "reg-one");
			var customizer = new OAuth2HttpClientTransportCustomizer(authorizedClientManager,
					clientRegistrationRepository, mcpOAuth2ClientManager, mapping::get);
			var builder1 = HttpClientStreamableHttpTransport.builder("https://mcp.example.com");
			var builder2 = HttpClientStreamableHttpTransport.builder("https://mcp.example.com");

			customizer.customize("server-one", builder1);
			customizer.customize("server-three", builder2);

			assertThat(getBuilderField(builder1, "httpRequestCustomizers", List.class)).isNotEmpty();
			assertThat(getBuilderField(builder1, "authorizationErrorHandler",
					McpHttpClientTransportAuthorizationErrorHandler.class))
				.isNotSameAs(McpHttpClientTransportAuthorizationErrorHandler.NOOP);
			assertThat(getBuilderField(builder2, "httpRequestCustomizers", List.class)).isEmpty();
			assertThat(getBuilderField(builder2, "authorizationErrorHandler",
					McpHttpClientTransportAuthorizationErrorHandler.class))
				.isSameAs(McpHttpClientTransportAuthorizationErrorHandler.NOOP);
		}

		@Test
		@DisplayName("With a base URL, the error handler registers clients with it")
		void baseUrl() throws Exception {
			var customizer = new OAuth2HttpClientTransportCustomizer(authorizedClientManager,
					clientRegistrationRepository, mcpOAuth2ClientManager);
			customizer.setBaseUrl("https://public.example.com/app");
			var builder = HttpClientStreamableHttpTransport.builder("https://mcp.example.com");

			customizer.customize("my-server", builder);

			var errorHandler = getBuilderField(builder, "authorizationErrorHandler",
					McpHttpClientTransportAuthorizationErrorHandler.class);
			var wwwAuthenticate = "Bearer resource_metadata=\"https://mcp.example.com/.well-known/oauth-protected-resource\"";
			var request = new HttpRequestSnapshot(URI.create("https://mcp.example.com/mcp"), "POST",
					HttpHeaders.of(Map.of(), (k, v) -> true));
			var response = mock(HttpResponse.ResponseInfo.class);
			when(response.statusCode()).thenReturn(401);
			when(response.headers())
				.thenReturn(HttpHeaders.of(Map.of("WWW-Authenticate", List.of(wwwAuthenticate)), (k, v) -> true));

			var context = new McpOAuth2ClientContext(new TestingAuthenticationToken("user", "password", "ROLE_USER"),
					null, null)
				.toTransportContext();

			assertThatExceptionOfType(ClientAuthorizationRequiredException.class)
				.isThrownBy(() -> Mono.from(errorHandler.handle(request, response, context)).block());
			verify(mcpOAuth2ClientManager).registerClient("my-server", "https://mcp.example.com/mcp", wwwAuthenticate,
					"https://public.example.com/app");
		}

	}

	private static <T> T getBuilderField(HttpClientStreamableHttpTransport.Builder builder, String fieldName,
			Class<T> type) {
		Field field = ReflectionUtils.findField(builder.getClass(), fieldName);
		assertThat(field).isNotNull();
		ReflectionUtils.makeAccessible(field);
		var result = type.cast(ReflectionUtils.getField(field, builder));
		assertThat(result).isNotNull();
		return result;
	}

}

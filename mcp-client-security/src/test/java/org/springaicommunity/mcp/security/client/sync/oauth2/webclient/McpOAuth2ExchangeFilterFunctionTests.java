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

package org.springaicommunity.mcp.security.client.sync.oauth2.webclient;

import java.net.URI;
import java.util.function.Function;

import io.modelcontextprotocol.common.McpTransportContext;
import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springaicommunity.mcp.security.client.sync.McpOAuth2ClientContext;
import reactor.core.publisher.Mono;
import reactor.util.context.Context;

import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.AuthorizedClientServiceOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository;
import org.springframework.web.reactive.function.client.ClientRequest;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.Mockito.mock;

/**
 * Tests for {@link McpOAuth2AuthorizationCodeExchangeFilterFunction} and
 * {@link McpOAuth2HybridExchangeFilterFunction}.
 *
 * @author Daniel Garnier-Moiroux
 */
class McpOAuth2ExchangeFilterFunctionTests {

	private static final Authentication USER = new TestingAuthenticationToken("user", "password");

	private static final ClientRequest REQUEST = ClientRequest
		.create(HttpMethod.POST, URI.create("https://mcp.example.com"))
		.build();

	private static final McpTransportContext USER_CONTEXT = new McpOAuth2ClientContext(USER, "https://app.example.com")
		.toTransportContext();

	@Nested
	class AuthorizationCode {

		private final McpOAuth2AuthorizationCodeExchangeFilterFunction filter = new McpOAuth2AuthorizationCodeExchangeFilterFunction(
				mock(OAuth2AuthorizedClientManager.class), "registration");

		@Test
		@DisplayName("Adds the authentication, not the servlet request, to the request attributes")
		void authentication() {
			var updated = updateRequest(this.filter::updateRequestWithMcpTransportContext, USER_CONTEXT);

			assertThat(updated).isNotNull();
			assertThat(updated.attributes()).containsEntry(Authentication.class.getName(), USER)
				.doesNotContainKey(HttpServletRequest.class.getName());
		}

		@Test
		@DisplayName("Does not request a token without authenticated user")
		void noUser() {
			assertThat(updateRequest(this.filter::updateRequestWithMcpTransportContext, McpTransportContext.EMPTY))
				.isNull();
		}

		@Test
		@DisplayName("Rejects DefaultOAuth2AuthorizedClientManager, which requires the servlet request")
		void rejectsDefaultManager() {
			var defaultManager = new DefaultOAuth2AuthorizedClientManager(mock(ClientRegistrationRepository.class),
					new HttpSessionOAuth2AuthorizedClientRepository());

			assertThatIllegalArgumentException()
				.isThrownBy(() -> new McpOAuth2AuthorizationCodeExchangeFilterFunction(defaultManager, "registration"))
				.withMessageContaining("McpOAuth2AuthorizedClientManager");
		}

	}

	@Nested
	class Hybrid {

		private final McpOAuth2HybridExchangeFilterFunction filter = new McpOAuth2HybridExchangeFilterFunction(
				mock(OAuth2AuthorizedClientManager.class),
				mock(AuthorizedClientServiceOAuth2AuthorizedClientManager.class), "authcode", "clientcreds");

		@Test
		@DisplayName("Adds the authentication, not the servlet request, to the request attributes")
		void authentication() {
			var updated = updateRequest(this.filter::updateRequestWithMcpTransportContext, USER_CONTEXT);

			assertThat(updated).isNotNull();
			assertThat(updated.attributes()).containsEntry(Authentication.class.getName(), USER)
				.doesNotContainKey(HttpServletRequest.class.getName());
		}

		@Test
		@DisplayName("Falls back to client_credentials without authenticated user")
		void noUser() {
			assertThat(updateRequest(this.filter::updateRequestWithMcpTransportContext, McpTransportContext.EMPTY))
				.isNull();
		}

		@Test
		@DisplayName("Rejects DefaultOAuth2AuthorizedClientManager, which requires the servlet request")
		void rejectsDefaultManager() {
			var defaultManager = new DefaultOAuth2AuthorizedClientManager(mock(ClientRegistrationRepository.class),
					new HttpSessionOAuth2AuthorizedClientRepository());

			assertThatIllegalArgumentException()
				.isThrownBy(() -> new McpOAuth2HybridExchangeFilterFunction(defaultManager,
						mock(AuthorizedClientServiceOAuth2AuthorizedClientManager.class), "authcode", "clientcreds"))
				.withMessageContaining("McpOAuth2AuthorizedClientManager");
		}

	}

	private static @Nullable ClientRequest updateRequest(Function<ClientRequest, Mono<ClientRequest>> update,
			McpTransportContext context) {
		return update.apply(REQUEST).contextWrite(Context.of(McpTransportContext.KEY, context)).block();
	}

}

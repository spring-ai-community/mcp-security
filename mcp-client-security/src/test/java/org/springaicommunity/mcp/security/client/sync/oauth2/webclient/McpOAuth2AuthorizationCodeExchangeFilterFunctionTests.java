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
import java.util.Map;

import io.modelcontextprotocol.common.McpTransportContext;
import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springaicommunity.mcp.security.client.sync.McpOAuth2ClientContext;
import reactor.util.context.Context;

import org.springframework.http.HttpMethod;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.AuthorizedClientServiceOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.web.reactive.function.client.ClientRequest;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/**
 * Tests for {@link McpOAuth2AuthorizationCodeExchangeFilterFunction}.
 *
 * @author Daniel Garnier-Moiroux
 */
class McpOAuth2AuthorizationCodeExchangeFilterFunctionTests {

	private static final Authentication AUTHENTICATION = new TestingAuthenticationToken("user", "password");

	private final ClientRequest request = ClientRequest.create(HttpMethod.POST, URI.create("https://mcp.example.com"))
		.build();

	@Test
	@DisplayName("Adds the authentication and the servlet request to the request attributes")
	void withServletRequest() {
		var servletRequest = new MockHttpServletRequest();
		var context = new McpOAuth2ClientContext(AUTHENTICATION, null,
				Map.of(HttpServletRequest.class.getName(), servletRequest))
			.toTransportContext();

		var updated = updateRequest(filter(defaultManager()), context);

		assertThat(updated).isNotNull();
		assertThat(updated.attributes()).containsEntry(Authentication.class.getName(), AUTHENTICATION)
			.containsEntry(HttpServletRequest.class.getName(), servletRequest);
	}

	@Test
	@DisplayName("Adds the authentication without servlet request, for managers that store tokens by principal")
	void withoutServletRequest() {
		var context = new McpOAuth2ClientContext(AUTHENTICATION, null, null).toTransportContext();

		var updated = updateRequest(filter(serviceManager()), context);

		assertThat(updated).isNotNull();
		assertThat(updated.attributes()).containsEntry(Authentication.class.getName(), AUTHENTICATION)
			.doesNotContainKey(HttpServletRequest.class.getName());
	}

	@Test
	@DisplayName("Does not request a token without servlet request, with a DefaultOAuth2AuthorizedClientManager")
	void withoutServletRequestDefaultManager() {
		var context = new McpOAuth2ClientContext(AUTHENTICATION, null, null).toTransportContext();

		assertThat(updateRequest(filter(defaultManager()), context)).isNull();
	}

	@Test
	@DisplayName("Does not request a token without authentication")
	void withoutAuthentication() {
		var context = new McpOAuth2ClientContext(null, "https://app.example.com", null).toTransportContext();

		assertThat(updateRequest(filter(serviceManager()), context)).isNull();
		assertThat(updateRequest(filter(serviceManager()), McpTransportContext.EMPTY)).isNull();
	}

	private @Nullable ClientRequest updateRequest(McpOAuth2AuthorizationCodeExchangeFilterFunction filter,
			McpTransportContext context) {
		return filter.updateRequestWithMcpTransportContext(this.request)
			.contextWrite(Context.of(McpTransportContext.KEY, context))
			.block();
	}

	private static McpOAuth2AuthorizationCodeExchangeFilterFunction filter(OAuth2AuthorizedClientManager manager) {
		return new McpOAuth2AuthorizationCodeExchangeFilterFunction(manager, "test-registration");
	}

	private static OAuth2AuthorizedClientManager defaultManager() {
		return new DefaultOAuth2AuthorizedClientManager(mock(ClientRegistrationRepository.class),
				mock(OAuth2AuthorizedClientRepository.class));
	}

	private static OAuth2AuthorizedClientManager serviceManager() {
		return new AuthorizedClientServiceOAuth2AuthorizedClientManager(mock(ClientRegistrationRepository.class),
				mock(OAuth2AuthorizedClientService.class));
	}

}

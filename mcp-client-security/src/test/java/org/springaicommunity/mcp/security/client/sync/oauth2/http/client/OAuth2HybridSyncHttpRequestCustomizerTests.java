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

import java.time.Instant;
import java.util.Map;

import io.modelcontextprotocol.common.McpTransportContext;
import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springaicommunity.mcp.security.client.sync.McpOAuth2ClientContext;

import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.AuthorizedClientServiceOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizeRequest;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link OAuth2HybridSyncHttpRequestCustomizer}.
 *
 * @author Daniel Garnier-Moiroux
 */
@SuppressWarnings("deprecation")
class OAuth2HybridSyncHttpRequestCustomizerTests {

	private static final Authentication AUTHENTICATION = new TestingAuthenticationToken("user", "password");

	private final AuthorizedClientServiceOAuth2AuthorizedClientManager serviceManager = mock(
			AuthorizedClientServiceOAuth2AuthorizedClientManager.class);

	@Test
	@DisplayName("Uses authorization_code with the servlet request")
	void authorizationCodeWithServletRequest() {
		var manager = mock(DefaultOAuth2AuthorizedClientManager.class);
		when(manager.authorize(any())).thenReturn(authorizedClient("authcode", "user-token"));
		var servletRequest = new MockHttpServletRequest();
		var context = new McpOAuth2ClientContext(AUTHENTICATION, null,
				Map.of(HttpServletRequest.class.getName(), servletRequest))
			.toTransportContext();

		var token = customizer(manager).getAccessToken(context);

		assertThat(token.getTokenValue()).isEqualTo("user-token");
		var captor = ArgumentCaptor.forClass(OAuth2AuthorizeRequest.class);
		verify(manager).authorize(captor.capture());
		assertThat(captor.getValue().getPrincipal()).isSameAs(AUTHENTICATION);
		assertThat(captor.getValue().<HttpServletRequest>getAttribute(HttpServletRequest.class.getName()))
			.isSameAs(servletRequest);
		verifyNoInteractions(this.serviceManager);
	}

	@Test
	@DisplayName("Uses authorization_code without servlet request, for managers that store tokens by principal")
	void authorizationCodeWithoutServletRequest() {
		var manager = mock(OAuth2AuthorizedClientManager.class);
		when(manager.authorize(any())).thenReturn(authorizedClient("authcode", "user-token"));
		var context = new McpOAuth2ClientContext(AUTHENTICATION, null, null).toTransportContext();

		var token = customizer(manager).getAccessToken(context);

		assertThat(token.getTokenValue()).isEqualTo("user-token");
		var captor = ArgumentCaptor.forClass(OAuth2AuthorizeRequest.class);
		verify(manager).authorize(captor.capture());
		assertThat(captor.getValue().getPrincipal()).isSameAs(AUTHENTICATION);
		assertThat(captor.getValue().getAttributes()).isEmpty();
		verifyNoInteractions(this.serviceManager);
	}

	@Test
	@DisplayName("Uses client_credentials without servlet request, with a DefaultOAuth2AuthorizedClientManager")
	void clientCredentialsWithoutServletRequestDefaultManager() {
		var manager = mock(DefaultOAuth2AuthorizedClientManager.class);
		when(this.serviceManager.authorize(any())).thenReturn(authorizedClient("clientcreds", "service-token"));
		var context = new McpOAuth2ClientContext(AUTHENTICATION, null, null).toTransportContext();

		var token = customizer(manager).getAccessToken(context);

		assertThat(token.getTokenValue()).isEqualTo("service-token");
		verifyNoInteractions(manager);
	}

	@Test
	@DisplayName("Uses client_credentials without authentication")
	void clientCredentialsWithoutAuthentication() {
		var manager = mock(OAuth2AuthorizedClientManager.class);
		when(this.serviceManager.authorize(any())).thenReturn(authorizedClient("clientcreds", "service-token"));

		var token = customizer(manager).getAccessToken(McpTransportContext.EMPTY);

		assertThat(token.getTokenValue()).isEqualTo("service-token");
		verifyNoInteractions(manager);
	}

	private OAuth2HybridSyncHttpRequestCustomizer customizer(OAuth2AuthorizedClientManager manager) {
		return new OAuth2HybridSyncHttpRequestCustomizer(manager, this.serviceManager, "authcode", "clientcreds");
	}

	private static OAuth2AuthorizedClient authorizedClient(String registrationId, String tokenValue) {
		var registration = ClientRegistration.withRegistrationId(registrationId)
			.clientId("client-id")
			.authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
			.tokenUri("https://auth.example.com/token")
			.build();
		var accessToken = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, tokenValue, Instant.now(),
				Instant.now().plusSeconds(60));
		return new OAuth2AuthorizedClient(registration, "user", accessToken);
	}

}

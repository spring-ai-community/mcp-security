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

import io.modelcontextprotocol.common.McpTransportContext;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springaicommunity.mcp.security.client.sync.McpOAuth2ClientContext;

import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.AuthorizedClientServiceOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizeRequest;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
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

	private static final Authentication USER = new TestingAuthenticationToken("user", "password");

	private final OAuth2AuthorizedClientManager manager = mock(OAuth2AuthorizedClientManager.class);

	private final AuthorizedClientServiceOAuth2AuthorizedClientManager serviceManager = mock(
			AuthorizedClientServiceOAuth2AuthorizedClientManager.class);

	private final OAuth2HybridSyncHttpRequestCustomizer customizer = new OAuth2HybridSyncHttpRequestCustomizer(
			this.manager, this.serviceManager, "authcode", "clientcreds");

	@Test
	@DisplayName("Uses authorization_code for the authenticated user, without servlet request")
	void authorizationCode() {
		when(this.manager.authorize(any())).thenReturn(authorizedClient("authcode", "user-token"));
		var context = new McpOAuth2ClientContext(USER, null).toTransportContext();

		var token = this.customizer.getAccessToken(context);

		assertThat(token.getTokenValue()).isEqualTo("user-token");
		var captor = ArgumentCaptor.forClass(OAuth2AuthorizeRequest.class);
		verify(this.manager).authorize(captor.capture());
		assertThat(captor.getValue().getClientRegistrationId()).isEqualTo("authcode");
		assertThat(captor.getValue().getPrincipal()).isSameAs(USER);
		assertThat(captor.getValue().getAttributes()).isEmpty();
		verifyNoInteractions(this.serviceManager);
	}

	@Test
	@DisplayName("Uses client_credentials without authenticated user")
	void clientCredentials() {
		when(this.serviceManager.authorize(any())).thenReturn(authorizedClient("clientcreds", "service-token"));

		var token = this.customizer.getAccessToken(McpTransportContext.EMPTY);

		assertThat(token.getTokenValue()).isEqualTo("service-token");
		verifyNoInteractions(this.manager);
	}

	@Test
	@DisplayName("Rejects DefaultOAuth2AuthorizedClientManager, which requires the servlet request")
	void rejectsDefaultManager() {
		var defaultManager = new DefaultOAuth2AuthorizedClientManager(mock(ClientRegistrationRepository.class),
				new HttpSessionOAuth2AuthorizedClientRepository());

		assertThatIllegalArgumentException()
			.isThrownBy(() -> new OAuth2HybridSyncHttpRequestCustomizer(defaultManager, this.serviceManager, "authcode",
					"clientcreds"))
			.withMessageContaining("McpOAuth2AuthorizedClientManager");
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

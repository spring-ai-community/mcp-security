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

package org.springaicommunity.mcp.security.client.sync.oauth2;

import java.time.Instant;
import java.util.Map;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpClientRegistrationRepository;

import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.ClientAuthorizationRequiredException;
import org.springframework.security.oauth2.client.InMemoryOAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.OAuth2AuthorizeRequest;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.RefreshTokenOAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.core.endpoint.OAuth2AccessTokenResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * Tests for {@link McpOAuth2AuthorizedClientManager}.
 *
 * @author Daniel Garnier-Moiroux
 */
class McpOAuth2AuthorizedClientManagerTests {

	private static final Authentication USER = new TestingAuthenticationToken("user", "password");

	private final ClientRegistration registration = ClientRegistration.withRegistrationId("mcp")
		.clientId("client-id")
		.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
		.redirectUri("https://app.example.com/callback")
		.authorizationUri("https://auth.example.com/authorize")
		.tokenUri("https://auth.example.com/token")
		.build();

	private final InMemoryClientRegistrationRepository registrations = new InMemoryClientRegistrationRepository(
			this.registration);

	private final InMemoryOAuth2AuthorizedClientService authorizedClientService = new InMemoryOAuth2AuthorizedClientService(
			this.registrations);

	@Test
	@DisplayName("Returns the user's token from the OAuth2AuthorizedClientService, without servlet request")
	void storedToken() {
		var token = accessToken("stored", Instant.now().plusSeconds(300));
		this.authorizedClientService
			.saveAuthorizedClient(new OAuth2AuthorizedClient(this.registration, USER.getName(), token), USER);
		var manager = new McpOAuth2AuthorizedClientManager(this.registrations, this.authorizedClientService);

		var authorizedClient = manager.authorize(authorizeRequest());

		assertThat(authorizedClient).isNotNull();
		assertThat(authorizedClient.getAccessToken().getTokenValue()).isEqualTo("stored");
	}

	@Test
	@DisplayName("Requires authorization when the user has no token")
	void noToken() {
		var manager = new McpOAuth2AuthorizedClientManager(this.registrations, this.authorizedClientService);

		assertThatExceptionOfType(ClientAuthorizationRequiredException.class)
			.isThrownBy(() -> manager.authorize(authorizeRequest()));
	}

	@Test
	@DisplayName("Does not refresh expired tokens without a refresh token provider")
	void noRefreshTokenProvider() {
		var expired = accessToken("expired", Instant.now().minusSeconds(60));
		this.authorizedClientService.saveAuthorizedClient(new OAuth2AuthorizedClient(this.registration, USER.getName(),
				expired, new OAuth2RefreshToken("refresh", Instant.now().minusSeconds(600))), USER);
		var manager = new McpOAuth2AuthorizedClientManager(this.registrations, this.authorizedClientService);

		var authorizedClient = manager.authorize(authorizeRequest());

		assertThat(authorizedClient).isNotNull();
		assertThat(authorizedClient.getAccessToken().getTokenValue()).isEqualTo("expired");
	}

	@Test
	@DisplayName("Refreshes expired tokens with the refresh token provider, and stores the new token")
	void refreshToken() {
		var expired = accessToken("expired", Instant.now().minusSeconds(60));
		this.authorizedClientService.saveAuthorizedClient(new OAuth2AuthorizedClient(this.registration, USER.getName(),
				expired, new OAuth2RefreshToken("refresh", Instant.now().minusSeconds(600))), USER);
		var refreshTokenProvider = new RefreshTokenOAuth2AuthorizedClientProvider();
		refreshTokenProvider.setAccessTokenResponseClient(request -> OAuth2AccessTokenResponse.withToken("refreshed")
			.tokenType(OAuth2AccessToken.TokenType.BEARER)
			.expiresIn(300)
			.build());
		var manager = new McpOAuth2AuthorizedClientManager(this.registrations, this.authorizedClientService,
				refreshTokenProvider);

		var authorizedClient = manager.authorize(authorizeRequest());

		assertThat(authorizedClient).isNotNull();
		assertThat(authorizedClient.getAccessToken().getTokenValue()).isEqualTo("refreshed");
		OAuth2AuthorizedClient stored = this.authorizedClientService.loadAuthorizedClient("mcp", USER.getName());
		assertThat(stored).isNotNull();
		assertThat(stored.getAccessToken().getTokenValue()).isEqualTo("refreshed");
	}

	@Test
	@DisplayName("Requires authorization when the token was issued before the client was registered")
	void tokenIssuedBeforeRegistration() {
		var registeredAt = Instant.now();
		var registration = registeredAt(registeredAt);
		var token = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "stale", registeredAt.minusSeconds(60),
				registeredAt.plusSeconds(300));
		var service = authorizedClientService(registration, token);
		var manager = new McpOAuth2AuthorizedClientManager(new InMemoryClientRegistrationRepository(registration),
				service);

		assertThatExceptionOfType(ClientAuthorizationRequiredException.class)
			.isThrownBy(() -> manager.authorize(authorizeRequest()));
	}

	@Test
	@DisplayName("Does not refresh tokens issued before the client was registered")
	void expiredTokenIssuedBeforeRegistration() {
		var registeredAt = Instant.now();
		var registration = registeredAt(registeredAt);
		var token = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "stale", registeredAt.minusSeconds(600),
				registeredAt.minusSeconds(60));
		var service = authorizedClientService(registration, token);
		var refreshTokenProvider = new RefreshTokenOAuth2AuthorizedClientProvider();
		refreshTokenProvider.setAccessTokenResponseClient(request -> {
			throw new AssertionError("must not refresh");
		});
		var manager = new McpOAuth2AuthorizedClientManager(new InMemoryClientRegistrationRepository(registration),
				service, refreshTokenProvider);

		assertThatExceptionOfType(ClientAuthorizationRequiredException.class)
			.isThrownBy(() -> manager.authorize(authorizeRequest()));
	}

	@Test
	@DisplayName("Returns tokens issued after the client was registered")
	void tokenIssuedAfterRegistration() {
		var registeredAt = Instant.now().minusSeconds(600);
		var registration = registeredAt(registeredAt);
		var token = accessToken("fresh", Instant.now().plusSeconds(300));
		var service = authorizedClientService(registration, token);
		var manager = new McpOAuth2AuthorizedClientManager(new InMemoryClientRegistrationRepository(registration),
				service);

		var authorizedClient = manager.authorize(authorizeRequest());

		assertThat(authorizedClient).isNotNull();
		assertThat(authorizedClient.getAccessToken().getTokenValue()).isEqualTo("fresh");
	}

	private ClientRegistration registeredAt(Instant registrationTime) {
		return ClientRegistration.withClientRegistration(this.registration)
			.providerConfigurationMetadata(
					Map.of(McpClientRegistrationRepository.REGISTRATION_TIME_METADATA_KEY, registrationTime))
			.build();
	}

	private static InMemoryOAuth2AuthorizedClientService authorizedClientService(ClientRegistration registration,
			OAuth2AccessToken token) {
		var service = new InMemoryOAuth2AuthorizedClientService(new InMemoryClientRegistrationRepository(registration));
		service.saveAuthorizedClient(new OAuth2AuthorizedClient(registration, USER.getName(), token,
				new OAuth2RefreshToken("refresh", token.getIssuedAt())), USER);
		return service;
	}

	private static OAuth2AuthorizeRequest authorizeRequest() {
		return OAuth2AuthorizeRequest.withClientRegistrationId("mcp").principal(USER).build();
	}

	private static OAuth2AccessToken accessToken(String value, Instant expiresAt) {
		return new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, value, expiresAt.minusSeconds(600), expiresAt);
	}

}

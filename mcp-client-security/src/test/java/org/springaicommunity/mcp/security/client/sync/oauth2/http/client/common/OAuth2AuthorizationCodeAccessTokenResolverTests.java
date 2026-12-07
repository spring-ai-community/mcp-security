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

package org.springaicommunity.mcp.security.client.sync.oauth2.http.client.common;

import java.time.Instant;
import java.util.Map;
import java.util.Set;

import io.modelcontextprotocol.common.McpTransportContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springaicommunity.mcp.security.client.sync.McpOAuth2ClientContext;

import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.ClientAuthorizationException;
import org.springframework.security.oauth2.client.ClientAuthorizationRequiredException;
import org.springframework.security.oauth2.client.OAuth2AuthorizeRequest;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProviderBuilder;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.registration.InMemoryClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2AuthorizationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link OAuth2AuthorizationCodeAccessTokenResolver}.
 *
 * @author Daniel Garnier-Moiroux
 */
class OAuth2AuthorizationCodeAccessTokenResolverTests {

	private static final String REGISTRATION_ID = "test-registration";

	private static final String TOKEN_VALUE = "test-access-token";

	private static final Authentication AUTHENTICATION = new TestingAuthenticationToken("user", "password");

	private final OAuth2AuthorizedClientManager authorizedClientManager = mock(OAuth2AuthorizedClientManager.class);

	private final ClientRegistrationRepository clientRegistrationRepository = mock(ClientRegistrationRepository.class);

	private OAuth2AuthorizationCodeAccessTokenResolver resolver;

	@BeforeEach
	void setUp() {
		this.resolver = new OAuth2AuthorizationCodeAccessTokenResolver(this.authorizedClientManager,
				this.clientRegistrationRepository, REGISTRATION_ID);
	}

	@Test
	@DisplayName("Returns the access token")
	void returnsAccessToken() {
		var registration = clientRegistration().build();
		when(clientRegistrationRepository.findByRegistrationId(REGISTRATION_ID)).thenReturn(registration);
		when(authorizedClientManager.authorize(any(OAuth2AuthorizeRequest.class)))
			.thenReturn(authorizedClient(registration));

		var accessToken = resolver.resolve(contextWithAuthentication());

		assertThat(accessToken).isNotNull().extracting(OAuth2AccessToken::getTokenValue).isEqualTo(TOKEN_VALUE);
	}

	@Test
	@DisplayName("Throws IllegalArgumentException when authorizedClientManager returns null")
	void authorizedClientManagerReturnsNull() {
		var registration = clientRegistration().build();
		when(clientRegistrationRepository.findByRegistrationId(REGISTRATION_ID)).thenReturn(registration);
		when(authorizedClientManager.authorize(any(OAuth2AuthorizeRequest.class))).thenReturn(null);

		assertThatIllegalArgumentException().isThrownBy(() -> resolver.resolve(contextWithAuthentication()))
			.withMessageContaining(REGISTRATION_ID);
	}

	@Nested
	@DisplayName("Returns no access token")
	class NoAuthorization {

		@Test
		@DisplayName("when context is empty")
		void emptyContext() {
			assertThat(resolver.resolve(McpTransportContext.EMPTY)).isNull();
			verifyNoInteractions(authorizedClientManager);
		}

		@Test
		@DisplayName("when context has no authentication")
		void contextWithoutAuthentication() {
			var context = new McpOAuth2ClientContext(null, "https://app.example.com", servletRequestAttributes())
				.toTransportContext();

			assertThat(resolver.resolve(context)).isNull();
			verifyNoInteractions(authorizedClientManager);
		}

		@Test
		@DisplayName("when the context key does not hold an McpOAuth2ClientContext")
		void contextWithOtherValue() {
			var context = McpTransportContext.create(Map.of(McpOAuth2ClientContext.KEY, AUTHENTICATION));

			assertThat(resolver.resolve(context)).isNull();
			verifyNoInteractions(authorizedClientManager);
		}

		@Test
		@DisplayName("when the manager is a DefaultOAuth2AuthorizedClientManager and there is no servlet request")
		void defaultManagerWithoutServletRequest() {
			var defaultManager = mock(DefaultOAuth2AuthorizedClientManager.class);
			var resolver = new OAuth2AuthorizationCodeAccessTokenResolver(defaultManager, clientRegistrationRepository,
					REGISTRATION_ID);

			assertThat(resolver.resolve(contextWithAuthentication())).isNull();
			verifyNoInteractions(defaultManager, clientRegistrationRepository);
		}

	}

	@Nested
	@DisplayName("Authorize request")
	class AuthorizeRequest {

		private final ClientRegistration registration = clientRegistration().build();

		@BeforeEach
		void setUp() {
			when(clientRegistrationRepository.findByRegistrationId(REGISTRATION_ID)).thenReturn(this.registration);
			when(authorizedClientManager.authorize(any(OAuth2AuthorizeRequest.class)))
				.thenReturn(authorizedClient(this.registration));
		}

		@Test
		@DisplayName("has the principal and no attributes when the context has no servlet request")
		void principalOnly() {
			resolver.resolve(contextWithAuthentication());

			var authorizeRequest = captureAuthorizeRequest();
			assertThat(authorizeRequest.getClientRegistrationId()).isEqualTo(REGISTRATION_ID);
			assertThat(authorizeRequest.getPrincipal()).isSameAs(AUTHENTICATION);
			assertThat(authorizeRequest.getAttributes()).isEmpty();
		}

		@Test
		@DisplayName("has the authorize request attributes of the context")
		void withAttributes() {
			var attributes = servletRequestAttributes();
			resolver.resolve(new McpOAuth2ClientContext(AUTHENTICATION, null, attributes).toTransportContext());

			var authorizeRequest = captureAuthorizeRequest();
			assertThat(authorizeRequest.getPrincipal()).isSameAs(AUTHENTICATION);
			assertThat(authorizeRequest.getAttributes()).containsExactlyInAnyOrderEntriesOf(attributes);
		}

		private OAuth2AuthorizeRequest captureAuthorizeRequest() {
			var captor = ArgumentCaptor.forClass(OAuth2AuthorizeRequest.class);
			verify(authorizedClientManager).authorize(captor.capture());
			return captor.getValue();
		}

	}

	@Nested
	class DynamicClientRegistration {

		@Test
		@DisplayName("when client registration does not exist, skips authorization")
		void registrationNotFound() {
			when(clientRegistrationRepository.findByRegistrationId(REGISTRATION_ID)).thenReturn(null);

			assertThat(resolver.resolve(contextWithAuthentication())).isNull();
		}

		@Test
		@DisplayName("when fail on missing client registration and registration does not exist, throws")
		void disabledAndRegistrationNotFound() {
			resolver.setFailOnMissingClientRegistration(true);
			when(clientRegistrationRepository.findByRegistrationId(REGISTRATION_ID)).thenReturn(null);

			assertThatIllegalArgumentException().isThrownBy(() -> resolver.resolve(contextWithAuthentication()))
				.withMessageContaining(REGISTRATION_ID);
		}

	}

	@Nested
	@DisplayName("Scope step up flow")
	class ScopeStepUp {

		@Test
		@DisplayName("Returns the access token when registration has no scopes")
		void noScopesInRegistration() {
			var registration = clientRegistration().build();
			when(clientRegistrationRepository.findByRegistrationId(REGISTRATION_ID)).thenReturn(registration);
			when(authorizedClientManager.authorize(any(OAuth2AuthorizeRequest.class)))
				.thenReturn(authorizedClient(registration, Set.of("read", "write")));

			var accessToken = resolver.resolve(contextWithAuthentication());

			assertThat(accessToken).isNotNull().extracting(OAuth2AccessToken::getTokenValue).isEqualTo(TOKEN_VALUE);
		}

		@Test
		@DisplayName("Returns the access token when token scopes cover all registration scopes")
		void tokenScopesCoverRegistrationScopes() {
			var registration = clientRegistration().scope("read", "write").build();
			when(clientRegistrationRepository.findByRegistrationId(REGISTRATION_ID)).thenReturn(registration);
			when(authorizedClientManager.authorize(any(OAuth2AuthorizeRequest.class)))
				.thenReturn(authorizedClient(registration, Set.of("read", "write", "admin")));

			var accessToken = resolver.resolve(contextWithAuthentication());

			assertThat(accessToken).isNotNull().extracting(OAuth2AccessToken::getTokenValue).isEqualTo(TOKEN_VALUE);
		}

		@Test
		@DisplayName("Returns the access token when registration has null scopes")
		void registrationHasNullScopes() {
			var registration = clientRegistrationWithNullScopes();
			when(clientRegistrationRepository.findByRegistrationId(REGISTRATION_ID)).thenReturn(registration);
			when(authorizedClientManager.authorize(any(OAuth2AuthorizeRequest.class)))
				.thenReturn(authorizedClient(registration, Set.of("read")));

			var accessToken = resolver.resolve(contextWithAuthentication());

			assertThat(accessToken).isNotNull().extracting(OAuth2AccessToken::getTokenValue).isEqualTo(TOKEN_VALUE);
		}

		@Test
		@DisplayName("Returns the access token when token scopes exactly match registration scopes")
		void tokenScopesExactlyMatchRegistrationScopes() {
			var registration = clientRegistration().scope("read", "write").build();
			when(clientRegistrationRepository.findByRegistrationId(REGISTRATION_ID)).thenReturn(registration);
			when(authorizedClientManager.authorize(any(OAuth2AuthorizeRequest.class)))
				.thenReturn(authorizedClient(registration, Set.of("read", "write")));

			var accessToken = resolver.resolve(contextWithAuthentication());

			assertThat(accessToken).isNotNull().extracting(OAuth2AccessToken::getTokenValue).isEqualTo(TOKEN_VALUE);
		}

		@Test
		@DisplayName("Throws ClientAuthorizationRequiredException when token is missing required scopes")
		void scopeMismatch() {
			var registration = clientRegistration().scope("read", "write").build();
			when(clientRegistrationRepository.findByRegistrationId(REGISTRATION_ID)).thenReturn(registration);
			when(authorizedClientManager.authorize(any(OAuth2AuthorizeRequest.class)))
				.thenReturn(authorizedClient(registration, Set.of("read")));

			assertThatThrownBy(() -> resolver.resolve(contextWithAuthentication()))
				.isInstanceOf(ClientAuthorizationRequiredException.class);
		}

		@Test
		@DisplayName("Throws ClientAuthorizationRequiredException when token has completely different scopes")
		void completelyDifferentScopes() {
			var registration = clientRegistration().scope("read", "write").build();
			when(clientRegistrationRepository.findByRegistrationId(REGISTRATION_ID)).thenReturn(registration);
			when(authorizedClientManager.authorize(any(OAuth2AuthorizeRequest.class)))
				.thenReturn(authorizedClient(registration, Set.of("admin")));

			assertThatThrownBy(() -> resolver.resolve(contextWithAuthentication()))
				.isInstanceOf(ClientAuthorizationRequiredException.class);
		}

		@Test
		@DisplayName("Returns the access token when only offline_access is missing from the token scopes")
		void offlineAccessIgnored() {
			var registration = clientRegistration().scope("read", "write", "offline_access").build();
			when(clientRegistrationRepository.findByRegistrationId(REGISTRATION_ID)).thenReturn(registration);
			when(authorizedClientManager.authorize(any(OAuth2AuthorizeRequest.class)))
				.thenReturn(authorizedClient(registration, Set.of("read", "write")));

			var accessToken = resolver.resolve(contextWithAuthentication());

			assertThat(accessToken).isNotNull().extracting(OAuth2AccessToken::getTokenValue).isEqualTo(TOKEN_VALUE);
		}

		@Test
		@DisplayName("Returns the access token when the registration only has the offline_access scope")
		void onlyOfflineAccessInRegistration() {
			var registration = clientRegistration().scope("offline_access").build();
			when(clientRegistrationRepository.findByRegistrationId(REGISTRATION_ID)).thenReturn(registration);
			when(authorizedClientManager.authorize(any(OAuth2AuthorizeRequest.class)))
				.thenReturn(authorizedClient(registration, Set.of("read")));

			var accessToken = resolver.resolve(contextWithAuthentication());

			assertThat(accessToken).isNotNull().extracting(OAuth2AccessToken::getTokenValue).isEqualTo(TOKEN_VALUE);
		}

		@Test
		@DisplayName("Throws ClientAuthorizationRequiredException when a scope other than offline_access is missing")
		void offlineAccessDoesNotHideMissingScopes() {
			var registration = clientRegistration().scope("read", "write", "offline_access").build();
			when(clientRegistrationRepository.findByRegistrationId(REGISTRATION_ID)).thenReturn(registration);
			when(authorizedClientManager.authorize(any(OAuth2AuthorizeRequest.class)))
				.thenReturn(authorizedClient(registration, Set.of("read", "offline_access")));

			assertThatThrownBy(() -> resolver.resolve(contextWithAuthentication()))
				.isInstanceOf(ClientAuthorizationRequiredException.class);
		}

	}

	@Nested
	@DisplayName("Refresh token failure")
	class RefreshTokenFailure {

		private final MockHttpServletRequest request = new MockHttpServletRequest();

		private final MockHttpServletResponse response = new MockHttpServletResponse();

		private final HttpSessionOAuth2AuthorizedClientRepository authorizedClientRepository = new HttpSessionOAuth2AuthorizedClientRepository();

		private final ClientRegistration registration = clientRegistration().build();

		@Test
		@DisplayName("Throws ClientAuthorizationRequiredException when the refresh token is rejected with invalid_grant")
		void invalidGrant() {
			var resolver = resolverWithRefreshFailingWith(OAuth2ErrorCodes.INVALID_GRANT);

			assertThatExceptionOfType(ClientAuthorizationRequiredException.class)
				.isThrownBy(() -> resolver.resolve(servletContext()))
				.satisfies(ex -> assertThat(ex.getClientRegistrationId()).isEqualTo(REGISTRATION_ID));
			// Spring Security's default failure handler removes the stale client, so
			// the next authorize() call starts a fresh authorization_code flow
			assertThat(this.authorizedClientRepository.<OAuth2AuthorizedClient>loadAuthorizedClient(REGISTRATION_ID,
					AUTHENTICATION, this.request))
				.isNull();
		}

		@Test
		@DisplayName("Rethrows other refresh errors as-is")
		void otherError() {
			var resolver = resolverWithRefreshFailingWith(OAuth2ErrorCodes.INVALID_CLIENT);

			assertThatExceptionOfType(ClientAuthorizationException.class)
				.isThrownBy(() -> resolver.resolve(servletContext()))
				.isNotInstanceOf(ClientAuthorizationRequiredException.class)
				.satisfies(ex -> assertThat(ex.getError().getErrorCode()).isEqualTo(OAuth2ErrorCodes.INVALID_CLIENT));
		}

		/**
		 * Real {@link DefaultOAuth2AuthorizedClientManager}, with a stored authorized
		 * client whose access token is expired, and a token endpoint rejecting the
		 * refresh token with the given error code.
		 */
		private OAuth2AuthorizationCodeAccessTokenResolver resolverWithRefreshFailingWith(String errorCode) {
			var authorizedClientProvider = OAuth2AuthorizedClientProviderBuilder.builder()
				.authorizationCode()
				.refreshToken(refresh -> refresh.accessTokenResponseClient(grantRequest -> {
					throw new OAuth2AuthorizationException(new OAuth2Error(errorCode));
				}))
				.build();
			var manager = new DefaultOAuth2AuthorizedClientManager(
					new InMemoryClientRegistrationRepository(this.registration), this.authorizedClientRepository);
			manager.setAuthorizedClientProvider(authorizedClientProvider);

			var expiredAccessToken = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, TOKEN_VALUE,
					Instant.now().minusSeconds(600), Instant.now().minusSeconds(300));
			var refreshToken = new OAuth2RefreshToken("test-refresh-token", Instant.now().minusSeconds(600));
			this.authorizedClientRepository.saveAuthorizedClient(
					new OAuth2AuthorizedClient(this.registration, "user", expiredAccessToken, refreshToken),
					AUTHENTICATION, this.request, this.response);

			when(clientRegistrationRepository.findByRegistrationId(REGISTRATION_ID)).thenReturn(this.registration);
			return new OAuth2AuthorizationCodeAccessTokenResolver(manager, clientRegistrationRepository,
					REGISTRATION_ID);
		}

		private McpTransportContext servletContext() {
			return new McpOAuth2ClientContext(AUTHENTICATION, null, Map.of(HttpServletRequest.class.getName(),
					this.request, HttpServletResponse.class.getName(), this.response))
				.toTransportContext();
		}

	}

	private static McpTransportContext contextWithAuthentication() {
		return new McpOAuth2ClientContext(AUTHENTICATION, null, null).toTransportContext();
	}

	private static Map<String, Object> servletRequestAttributes() {
		return Map.of(HttpServletRequest.class.getName(), mock(HttpServletRequest.class),
				HttpServletResponse.class.getName(), mock(HttpServletResponse.class));
	}

	private static ClientRegistration.Builder clientRegistration() {
		return ClientRegistration.withRegistrationId(REGISTRATION_ID)
			.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
			.clientId("test-client-id")
			.redirectUri("https://example.com/callback")
			.authorizationUri("https://auth.example.com/authorize")
			.tokenUri("https://auth.example.com/token");
	}

	private static OAuth2AuthorizedClient authorizedClient(ClientRegistration registration) {
		return authorizedClient(registration, Set.of());
	}

	private static OAuth2AuthorizedClient authorizedClient(ClientRegistration registration, Set<String> scopes) {
		var accessToken = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, TOKEN_VALUE, Instant.now(),
				Instant.now().plusSeconds(300), scopes);
		return new OAuth2AuthorizedClient(registration, "user", accessToken);
	}

	private static ClientRegistration clientRegistrationWithNullScopes() {
		ClientRegistration registration = mock(ClientRegistration.class);
		when(registration.getRegistrationId()).thenReturn(REGISTRATION_ID);
		when(registration.getScopes()).thenReturn(null);
		return registration;
	}

}

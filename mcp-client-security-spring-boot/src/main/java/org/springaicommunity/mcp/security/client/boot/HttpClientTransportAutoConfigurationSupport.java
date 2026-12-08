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

package org.springaicommunity.mcp.security.client.boot;

import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springaicommunity.mcp.security.client.sync.oauth2.McpOAuth2AuthorizedClientManager;

import org.springframework.beans.factory.NoUniqueBeanDefinitionException;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientProperties;
import org.springframework.security.oauth2.client.AuthorizedClientServiceOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.ClientCredentialsOAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.RefreshTokenOAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2ClientCredentialsGrantRequest;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;

/**
 * Shared logic for {@link HttpClientStreamableHttpTransportAutoConfiguration} and
 * {@link HttpClientMcpTransportAutoConfiguration}.
 *
 * @author Daniel Garnier-Moiroux
 */
final class HttpClientTransportAutoConfigurationSupport {

	private static final Logger log = LoggerFactory.getLogger(HttpClientTransportAutoConfigurationSupport.class);

	private HttpClientTransportAutoConfigurationSupport() {
	}

	/**
	 * Create a manager for {@code authorization_code} tokens, using the
	 * {@link OAuth2AuthorizedClientProvider} bean, if there is one.
	 * @throws NoUniqueBeanDefinitionException when there are multiple
	 * {@link OAuth2AuthorizedClientProvider} beans and none is primary
	 */
	static McpOAuth2AuthorizedClientManager authorizationCodeAuthorizedClientManager(
			ClientRegistrationRepository clientRegistrationRepository,
			OAuth2AuthorizedClientService authorizedClientService,
			ObjectProvider<OAuth2AuthorizedClientProvider> authorizedClientProvider) {
		var provider = authorizedClientProvider.getIfAvailable();
		if (provider == null) {
			log.debug("No {} bean: MCP tokens are not refreshed. Define a {} bean to refresh them.",
					OAuth2AuthorizedClientProvider.class.getSimpleName(),
					RefreshTokenOAuth2AuthorizedClientProvider.class.getSimpleName());
		}
		else if (!(provider instanceof RefreshTokenOAuth2AuthorizedClientProvider)) {
			log.debug(
					"{} bean is a {}, not a {}: MCP tokens might not be refreshed, and refresh token requests "
							+ "might not include the RFC 8707 resource parameter",
					OAuth2AuthorizedClientProvider.class.getSimpleName(), provider.getClass().getName(),
					RefreshTokenOAuth2AuthorizedClientProvider.class.getSimpleName());
		}
		return new McpOAuth2AuthorizedClientManager(clientRegistrationRepository, authorizedClientService, provider);
	}

	/**
	 * Create a manager for {@code client_credentials} tokens. Uses the
	 * {@link ClientCredentialsOAuth2AuthorizedClientProvider} bean if there is one,
	 * otherwise the client credentials response client bean, which adds the RFC 8707
	 * {@code resource} parameter.
	 */
	static AuthorizedClientServiceOAuth2AuthorizedClientManager clientCredentialsAuthorizedClientManager(
			ClientRegistrationRepository clientRegistrationRepository,
			OAuth2AuthorizedClientService authorizedClientService,
			ObjectProvider<ClientCredentialsOAuth2AuthorizedClientProvider> clientCredentialsAuthorizedClientProvider,
			ObjectProvider<OAuth2AccessTokenResponseClient<OAuth2ClientCredentialsGrantRequest>> clientCredentialsTokenResponseClient) {
		var provider = clientCredentialsAuthorizedClientProvider.getIfUnique(() -> {
			var defaultProvider = new ClientCredentialsOAuth2AuthorizedClientProvider();
			clientCredentialsTokenResponseClient.ifUnique(defaultProvider::setAccessTokenResponseClient);
			return defaultProvider;
		});
		var manager = new AuthorizedClientServiceOAuth2AuthorizedClientManager(clientRegistrationRepository,
				authorizedClientService);
		manager.setAuthorizedClientProvider(provider);
		return manager;
	}

	/**
	 * Resolve the single pre-registered client and create its manager. Returns
	 * {@code null} when there is not exactly one client registration.
	 * @param transportType the transport, for logging
	 * @param transportCustomizerType the customizer to register for multiple
	 * registrations, for logging
	 */
	static @Nullable PreRegisteredClient preRegisteredClient(OAuth2ClientProperties clientRegistrationProperties,
			Class<?> transportType, Class<?> transportCustomizerType,
			ClientRegistrationRepository clientRegistrationRepository,
			OAuth2AuthorizedClientService authorizedClientService,
			ObjectProvider<OAuth2AuthorizedClientProvider> authorizedClientProvider,
			ObjectProvider<ClientCredentialsOAuth2AuthorizedClientProvider> clientCredentialsAuthorizedClientProvider,
			ObjectProvider<OAuth2AccessTokenResponseClient<OAuth2ClientCredentialsGrantRequest>> clientCredentialsTokenResponseClient) {
		var registrations = clientRegistrationProperties.getRegistration();
		if (registrations.size() != 1) {
			log.warn(
					"Found {} client registrations but expected exactly 1; skipping OAuth2 customization of {}. "
							+ "Consider registering your own {} bean. Registrations found: {}",
					registrations.size(), transportType.getSimpleName(), transportCustomizerType.getSimpleName(),
					registrations.keySet());
			return null;
		}
		var registrationEntry = registrations.entrySet().iterator().next();
		var registrationId = registrationEntry.getKey();
		log.debug("Configuring pre-registered OAuth2 customizer of {} with single registration '{}'",
				transportType.getSimpleName(), registrationId);
		if (AuthorizationGrantType.CLIENT_CREDENTIALS.getValue()
			.equalsIgnoreCase(registrationEntry.getValue().getAuthorizationGrantType())) {
			return new PreRegisteredClient(registrationId,
					clientCredentialsAuthorizedClientManager(clientRegistrationRepository, authorizedClientService,
							clientCredentialsAuthorizedClientProvider, clientCredentialsTokenResponseClient));
		}
		return new PreRegisteredClient(registrationId, authorizationCodeAuthorizedClientManager(
				clientRegistrationRepository, authorizedClientService, authorizedClientProvider));
	}

	/**
	 * A single pre-registered client, and the manager for its grant type: an
	 * {@link AuthorizedClientServiceOAuth2AuthorizedClientManager} for
	 * {@code client_credentials}, an {@link McpOAuth2AuthorizedClientManager} otherwise.
	 */
	record PreRegisteredClient(String registrationId, OAuth2AuthorizedClientManager authorizedClientManager) {

	}

}

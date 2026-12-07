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

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.oauth2.client.AuthorizedClientServiceOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.ClientCredentialsOAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2ClientCredentialsGrantRequest;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;

/**
 * Shared logic for the transport customizers of a single pre-registered client.
 *
 * @author Daniel Garnier-Moiroux
 */
final class PreRegisteredClientSupport {

	private PreRegisteredClientSupport() {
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

}

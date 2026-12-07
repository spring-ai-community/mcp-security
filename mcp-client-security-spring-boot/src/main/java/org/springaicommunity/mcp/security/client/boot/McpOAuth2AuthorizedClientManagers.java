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
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProviderBuilder;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2RefreshTokenGrantRequest;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;

/**
 * Creates the {@link OAuth2AuthorizedClientManager} that MCP transports use to obtain
 * {@code authorization_code} tokens, for both legacy and modern transports. It is not a
 * bean, so that it does not replace the application's
 * {@link OAuth2AuthorizedClientManager}.
 * <ul>
 * <li>By default, an {@link AuthorizedClientServiceOAuth2AuthorizedClientManager}: tokens
 * are stored by principal name, in the {@link OAuth2AuthorizedClientService}, and do not
 * depend on the servlet request.</li>
 * <li>With {@code spring.ai.mcp.client.authorization.anonymous.enabled=true}, a
 * {@link DefaultOAuth2AuthorizedClientManager}: tokens are stored in the
 * {@link OAuth2AuthorizedClientRepository}, an
 * {@link HttpSessionOAuth2AuthorizedClientRepository} by default, and are only obtained
 * during a servlet request.</li>
 * </ul>
 *
 * @author Daniel Garnier-Moiroux
 */
final class McpOAuth2AuthorizedClientManagers {

	private McpOAuth2AuthorizedClientManagers() {
	}

	static OAuth2AuthorizedClientManager authorizationCode(McpOAuth2ClientProperties properties,
			ClientRegistrationRepository clientRegistrationRepository,
			ObjectProvider<OAuth2AuthorizedClientService> authorizedClientService,
			ObjectProvider<OAuth2AuthorizedClientRepository> authorizedClientRepository,
			ObjectProvider<OAuth2AccessTokenResponseClient<OAuth2RefreshTokenGrantRequest>> refreshTokenResponseClient) {
		var refreshTokenClient = refreshTokenResponseClient.getIfAvailable();
		var authorizedClientProvider = OAuth2AuthorizedClientProviderBuilder.builder()
			.authorizationCode()
			.refreshToken(refreshToken -> {
				if (refreshTokenClient != null) {
					refreshToken.accessTokenResponseClient(refreshTokenClient);
				}
			})
			.build();

		if (properties.getAnonymous().isEnabled()) {
			var manager = new DefaultOAuth2AuthorizedClientManager(clientRegistrationRepository,
					authorizedClientRepository.getIfAvailable(HttpSessionOAuth2AuthorizedClientRepository::new));
			manager.setAuthorizedClientProvider(authorizedClientProvider);
			return manager;
		}
		var manager = new AuthorizedClientServiceOAuth2AuthorizedClientManager(clientRegistrationRepository,
				authorizedClientService.getObject());
		manager.setAuthorizedClientProvider(authorizedClientProvider);
		return manager;
	}

}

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

import org.jspecify.annotations.Nullable;

import org.springframework.security.oauth2.client.AuthorizedClientServiceOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizeRequest;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProviderBuilder;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.RefreshTokenOAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizedClientManager;

/**
 * An {@link OAuth2AuthorizedClientManager} for MCP clients that obtain tokens with the
 * {@code authorization_code} grant, for every protocol version, with {@code HttpClient}
 * and {@code WebClient} transports. Supports the {@code authorization_code} grant, and
 * the {@code refresh_token} grant when given a refresh token provider.
 * <p>
 * Tokens issued before the client was registered, for example with a previous
 * authorization server, are neither used nor refreshed: the user must authorize the
 * client again.
 * <p>
 * It delegates to an {@link AuthorizedClientServiceOAuth2AuthorizedClientManager}: tokens
 * are stored by principal name in the {@link OAuth2AuthorizedClientService}, so MCP
 * clients also work outside the servlet request, for example on another thread. Do not
 * use Spring Security's default {@link DefaultOAuth2AuthorizedClientManager} with MCP
 * clients: it only works during the servlet request.
 * <p>
 * Pass it to the MCP customizers and filters, but do not expose it as a bean: any
 * {@link OAuth2AuthorizedClientManager} bean replaces the one Spring Security creates for
 * the rest of the application.
 * <p>
 * To add the RFC 8707 {@code resource} parameter to refresh token requests, pass a
 * {@link RefreshTokenOAuth2AuthorizedClientProvider} whose response client has an
 * {@link McpResourceParametersConverter}.
 *
 * @author Daniel Garnier-Moiroux
 */
public final class McpOAuth2AuthorizedClientManager implements OAuth2AuthorizedClientManager {

	private final AuthorizedClientServiceOAuth2AuthorizedClientManager delegate;

	/**
	 * Create a manager that only supports the {@code authorization_code} grant: tokens
	 * are not refreshed.
	 * @param clientRegistrationRepository the client registrations
	 * @param authorizedClientService where tokens are stored, by principal name
	 */
	public McpOAuth2AuthorizedClientManager(ClientRegistrationRepository clientRegistrationRepository,
			OAuth2AuthorizedClientService authorizedClientService) {
		this(clientRegistrationRepository, authorizedClientService, null);
	}

	/**
	 * Create a manager that supports the {@code authorization_code} grant, and the grants
	 * of the given provider, usually a
	 * {@link RefreshTokenOAuth2AuthorizedClientProvider}.
	 * @param clientRegistrationRepository the client registrations
	 * @param authorizedClientService where tokens are stored, by principal name
	 * @param authorizedClientProvider an additional provider, may be {@code null}
	 */
	public McpOAuth2AuthorizedClientManager(ClientRegistrationRepository clientRegistrationRepository,
			OAuth2AuthorizedClientService authorizedClientService,
			@Nullable OAuth2AuthorizedClientProvider authorizedClientProvider) {
		var builder = OAuth2AuthorizedClientProviderBuilder.builder()
			.provider(new StaleTokenOAuth2AuthorizedClientProvider())
			.authorizationCode();
		if (authorizedClientProvider != null) {
			builder.provider(authorizedClientProvider);
		}
		this.delegate = new AuthorizedClientServiceOAuth2AuthorizedClientManager(clientRegistrationRepository,
				authorizedClientService);
		this.delegate.setAuthorizedClientProvider(builder.build());
	}

	@Override
	public @Nullable OAuth2AuthorizedClient authorize(OAuth2AuthorizeRequest authorizeRequest) {
		return this.delegate.authorize(authorizeRequest);
	}

}

/*
 * Copyright 2025-2025 the original author or authors.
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

import java.net.URI;
import java.net.http.HttpRequest;

import io.modelcontextprotocol.client.transport.customizer.McpSyncHttpClientRequestCustomizer;
import io.modelcontextprotocol.common.McpTransportContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springaicommunity.mcp.security.client.sync.McpOAuth2ClientContext;
import org.springframework.http.HttpHeaders;
import org.springframework.security.oauth2.client.AuthorizedClientServiceOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizeRequest;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.util.Assert;

/**
 * Adds an OAuth2 access token to outgoing MCP client requests. Uses either the
 * {@code authorization_code} or {@code client_credentials} flow to obtain an access
 * token, depending on the context: {@code authorization_code} when the transport context
 * holds an {@link McpOAuth2ClientContext}, that is, when there is an authenticated user,
 * and {@code client_credentials} otherwise.
 * <p>
 * This is an historical workaround to Spring AI 1.x limitations around initializing
 * clients eagerly. Not relevant in most recent use-cases. Now clients must decide which
 * grant type to use.
 * <p>
 * Use an authorized manager that stores tokens by principal name, such as
 * {@link AuthorizedClientServiceOAuth2AuthorizedClientManager}. Do NOT use
 * {@link DefaultOAuth2AuthorizedClientManager} which requires a live servlet request.
 *
 * @author Daniel Garnier-Moiroux
 * @see OAuth2AuthorizationCodeSyncHttpRequestCustomizer
 * @see OAuth2ClientCredentialsSyncHttpRequestCustomizer
 * @deprecated Use {@link OAuth2AuthorizationCodeSyncHttpRequestCustomizer}
 */
@Deprecated
public class OAuth2HybridSyncHttpRequestCustomizer implements McpSyncHttpClientRequestCustomizer {

	private static final Logger log = LoggerFactory.getLogger(OAuth2HybridSyncHttpRequestCustomizer.class);

	private final OAuth2AuthorizedClientManager authorizedClientManager;

	private final AuthorizedClientServiceOAuth2AuthorizedClientManager serviceAuthorizedClientManager;

	private final String authorizationCodeClientRegistrationId;

	private final String clientCredentialsClientRegistrationId;

	public OAuth2HybridSyncHttpRequestCustomizer(OAuth2AuthorizedClientManager authorizedClientManager,
			AuthorizedClientServiceOAuth2AuthorizedClientManager serviceAuthorizedClientManager,
			String authorizationCodeClientRegistrationId, String clientCredentialsClientRegistrationId) {
		Assert.isTrue(!(authorizedClientManager instanceof DefaultOAuth2AuthorizedClientManager),
				"DefaultOAuth2AuthorizedClientManager is not supported: it requires the servlet request. Use McpOAuth2AuthorizedClientManager.");
		this.authorizedClientManager = authorizedClientManager;
		this.serviceAuthorizedClientManager = serviceAuthorizedClientManager;
		this.authorizationCodeClientRegistrationId = authorizationCodeClientRegistrationId;
		this.clientCredentialsClientRegistrationId = clientCredentialsClientRegistrationId;
	}

	@Override
	public void customize(HttpRequest.Builder builder, String method, URI endpoint, String body,
			McpTransportContext context) {
		var accessToken = getAccessToken(context);
		log.debug("Obtained access token");
		builder.setHeader(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken.getTokenValue());
	}

	public OAuth2AccessToken getAccessToken(McpTransportContext context) {
		var clientContext = McpOAuth2ClientContext.from(context);

		if (clientContext == null) {
			OAuth2AuthorizeRequest authorizeRequest = OAuth2AuthorizeRequest
				.withClientRegistrationId(this.clientCredentialsClientRegistrationId)
				.principal("mcp-client-service")
				.build();
			log.debug("No authenticated user: requesting client_credentials token");
			var authorizedClient = serviceAuthorizedClientManager.authorize(authorizeRequest);
			if (authorizedClient == null) {
				throw new IllegalArgumentException(
						"Authorization not supported for " + this.clientCredentialsClientRegistrationId);
			}
			return authorizedClient.getAccessToken();
		}

		OAuth2AuthorizeRequest authorizeRequest = OAuth2AuthorizeRequest
			.withClientRegistrationId(this.authorizationCodeClientRegistrationId)
			.principal(clientContext.authentication())
			.build();
		log.debug("Requesting access token");
		var authorizedClient = this.authorizedClientManager.authorize(authorizeRequest);
		if (authorizedClient == null) {
			throw new IllegalArgumentException(
					"Authorization not supported for " + this.authorizationCodeClientRegistrationId);
		}
		return authorizedClient.getAccessToken();
	}

}

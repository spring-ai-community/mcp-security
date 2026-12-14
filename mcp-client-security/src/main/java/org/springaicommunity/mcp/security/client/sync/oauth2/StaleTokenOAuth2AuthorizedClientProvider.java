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

import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpClientRegistrationRepository;

import org.springframework.security.oauth2.client.ClientAuthorizationRequiredException;
import org.springframework.security.oauth2.client.OAuth2AuthorizationContext;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProvider;

/**
 * Requires a new authorization when the stored access token was issued before the client
 * was registered, for example when the client was registered again with a new
 * authorization server. The tokens of the previous registration are neither used nor
 * refreshed. Otherwise, returns {@code null} so the next provider handles the request.
 *
 * @author Daniel Garnier-Moiroux
 * @see McpClientRegistrationRepository#REGISTRATION_TIME_METADATA_KEY
 * @see<a href="https://github.com/modelcontextprotocol/modelcontextprotocol/pull/2352"
 * target="_blank">SEP-2352: Clarify Authorization Server Migration</a>
 */
final class StaleTokenOAuth2AuthorizedClientProvider implements OAuth2AuthorizedClientProvider {

	private static final Logger log = LoggerFactory.getLogger(StaleTokenOAuth2AuthorizedClientProvider.class);

	@Override
	public @Nullable OAuth2AuthorizedClient authorize(OAuth2AuthorizationContext context) {
		var authorizedClient = context.getAuthorizedClient();
		if (authorizedClient == null) {
			return null;
		}
		var registration = context.getClientRegistration();
		var registrationTime = registration.getProviderDetails()
			.getConfigurationMetadata()
			.get(McpClientRegistrationRepository.REGISTRATION_TIME_METADATA_KEY);
		var issuedAt = authorizedClient.getAccessToken().getIssuedAt();
		if (registrationTime instanceof Instant time && issuedAt != null && issuedAt.isBefore(time)) {
			log.debug("Token for client [{}] was issued at {}, before the client was registered at {}",
					registration.getRegistrationId(), issuedAt, time);
			throw new ClientAuthorizationRequiredException(registration.getRegistrationId());
		}
		return null;
	}

}

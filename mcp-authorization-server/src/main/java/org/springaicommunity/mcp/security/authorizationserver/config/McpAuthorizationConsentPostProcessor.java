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

package org.springaicommunity.mcp.security.authorizationserver.config;

import java.util.function.Supplier;

import org.springaicommunity.mcp.security.authorizationserver.config.consent.McpAuthorizationConsentCustomizer;
import org.springaicommunity.mcp.security.authorizationserver.config.consent.McpAuthorizationConsentRequired;

import org.springframework.security.config.ObjectPostProcessor;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationConsentAuthenticationProvider;

/**
 * Post-processor to set up consent on the authorization endpoint: when consent is
 * required, and how the user's decision is recorded.
 * <p>
 * For internal use only.
 *
 * @author Daniel Garnier-Moiroux
 * @see McpAuthorizationConsentRequired
 * @see McpAuthorizationConsentCustomizer
 */
class McpAuthorizationConsentPostProcessor implements ObjectPostProcessor<Object> {

	private final Supplier<OAuth2AuthorizationService> authorizationService;

	/**
	 * @param authorizationService resolved when the providers are post-processed, after
	 * Spring Authorization Server has set up the service.
	 */
	McpAuthorizationConsentPostProcessor(Supplier<OAuth2AuthorizationService> authorizationService) {
		this.authorizationService = authorizationService;
	}

	@Override
	public <O> O postProcess(O object) {
		if (object instanceof OAuth2AuthorizationCodeRequestAuthenticationProvider authenticationProvider) {
			authenticationProvider.setAuthorizationConsentRequired(new McpAuthorizationConsentRequired());
		}
		else if (object instanceof OAuth2AuthorizationConsentAuthenticationProvider authenticationProvider) {
			authenticationProvider.setAuthorizationConsentCustomizer(
					new McpAuthorizationConsentCustomizer(this.authorizationService.get()));
		}
		return object;
	}

}

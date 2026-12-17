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

package org.springaicommunity.mcp.security.authorizationserver.config.consent;

import java.util.function.Predicate;

import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationContext;

/**
 * Decides whether the user must consent to an authorization request. Clients that require
 * consent, such as dynamically registered clients and clients using a Client ID Metadata
 * Document, always go through the consent page, even when they request no scopes. A
 * remembered consent is reused only when it covers the requested scopes and the redirect
 * endpoint.
 *
 * @author Daniel Garnier-Moiroux
 * @see McpAuthorizationConsentCustomizer
 */
public class McpAuthorizationConsentRequired implements Predicate<OAuth2AuthorizationCodeRequestAuthenticationContext> {

	@Override
	public boolean test(OAuth2AuthorizationCodeRequestAuthenticationContext authenticationContext) {
		OAuth2AuthorizationRequest authorizationRequest = authenticationContext.getAuthorizationRequest();
		if (authorizationRequest == null) {
			return true;
		}
		if (!authenticationContext.getRegisteredClient().getClientSettings().isRequireAuthorizationConsent()) {
			return false;
		}
		OAuth2AuthorizationConsent authorizationConsent = authenticationContext.getAuthorizationConsent();
		if (authorizationConsent == null
				|| !authorizationConsent.getScopes().containsAll(authorizationRequest.getScopes())) {
			return true;
		}
		McpRedirectTarget redirectTarget = McpRedirectTarget.of(authorizationRequest,
				authenticationContext.getRegisteredClient());
		return redirectTarget == null || !authorizationConsent.getAuthorities().contains(redirectTarget.authority());
	}

}

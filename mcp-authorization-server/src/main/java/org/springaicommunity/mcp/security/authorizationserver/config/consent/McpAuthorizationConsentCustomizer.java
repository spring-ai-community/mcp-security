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

import java.util.Set;
import java.util.function.Consumer;

import org.jspecify.annotations.Nullable;

import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationConsentAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationConsentAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationConsentAuthenticationToken;

/**
 * Records the user's decision on the consent page.
 * <p>
 * Spring Authorization Server treats a consent without authorities as a denial, so a
 * client requesting no scopes could never be approved. When the user approves, with
 * {@link McpConsentPageFilter#CONSENT_APPROVED_PARAMETER}, the redirect endpoint is
 * stored as an authority. Otherwise, the request is denied with {@code access_denied},
 * and the previously stored consent is kept.
 * <p>
 * The associated authorization request is removed when consent is denied, to avoid
 * replaying the /oauth2/authorize request and asking for consent again. This should be
 * done in the {@link OAuth2AuthorizationConsentAuthenticationProvider}, but Spring
 * Security doesn't have the hooks to do so without revoking an existing consent.
 *
 * @author Daniel Garnier-Moiroux
 * @see McpAuthorizationConsentRequired
 */
public class McpAuthorizationConsentCustomizer implements Consumer<OAuth2AuthorizationConsentAuthenticationContext> {

	private final OAuth2AuthorizationService authorizationService;

	public McpAuthorizationConsentCustomizer(OAuth2AuthorizationService authorizationService) {
		this.authorizationService = authorizationService;
	}

	@Override
	public void accept(OAuth2AuthorizationConsentAuthenticationContext context) {
		OAuth2AuthorizationConsentAuthenticationToken authentication = context.getAuthentication();
		Object approved = authentication.getAdditionalParameters().get(McpConsentPageFilter.CONSENT_APPROVED_PARAMETER);
		OAuth2AuthorizationRequest authorizationRequest = context.getAuthorizationRequest();
		McpRedirectTarget redirectTarget = (authorizationRequest != null)
				? McpRedirectTarget.of(authorizationRequest, context.getRegisteredClient()) : null;
		if (!"true".equals(approved) || redirectTarget == null) {
			// Deny without going through Spring Authorization Server's empty authorities
			// branch, which revokes the stored consent. Remove the in-flight
			// authorization, like that branch does.
			this.authorizationService.remove(context.getAuthorization());
			throw accessDenied(authentication, authorizationRequest, redirectTarget);
		}
		context.getAuthorizationConsent().authority(redirectTarget.authority());
	}

	/**
	 * Redirects to the client with {@code access_denied}, like Spring Authorization
	 * Server does when the user denies consent.
	 */
	private static OAuth2AuthorizationCodeRequestAuthenticationException accessDenied(
			OAuth2AuthorizationConsentAuthenticationToken authentication,
			@Nullable OAuth2AuthorizationRequest authorizationRequest, @Nullable McpRedirectTarget redirectTarget) {
		String state = (authorizationRequest != null) ? authorizationRequest.getState() : authentication.getState();
		Set<String> scopes = (authorizationRequest != null) ? authorizationRequest.getScopes()
				: authentication.getScopes();
		var result = new OAuth2AuthorizationCodeRequestAuthenticationToken(authentication.getAuthorizationUri(),
				authentication.getClientId(), (Authentication) authentication.getPrincipal(),
				(redirectTarget != null) ? redirectTarget.uri() : null, state, scopes, null);
		return new OAuth2AuthorizationCodeRequestAuthenticationException(
				new OAuth2Error(OAuth2ErrorCodes.ACCESS_DENIED), result);
	}

}

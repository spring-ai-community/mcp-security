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

import java.util.function.Consumer;

import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.client.metadata.ClientIdMetadataDocumentRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationContext;

import static org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationValidator.DEFAULT_REDIRECT_URI_VALIDATOR;

/**
 * Validates authorization code request redirect URIs, allowing any port on
 * {@code localhost} for Client ID Metadata Document clients only. Their metadata is
 * static, and cannot list the dynamic ports used by native apps. Other clients use Spring
 * Authorization Server's default redirect URI validator.
 *
 * @author Daniel Garnier-Moiroux
 * @see LocalhostWildcardPortValidator
 * @see ClientIdMetadataDocumentRegisteredClientRepository#CIMD_CLIENT_SETTING
 */
public final class CimdRedirectUriValidator implements Consumer<OAuth2AuthorizationCodeRequestAuthenticationContext> {

	private final LocalhostWildcardPortValidator localhostWildcardPortValidator = new LocalhostWildcardPortValidator();

	@Override
	public void accept(OAuth2AuthorizationCodeRequestAuthenticationContext context) {
		Object cimdClient = context.getRegisteredClient()
			.getClientSettings()
			.getSetting(ClientIdMetadataDocumentRegisteredClientRepository.CIMD_CLIENT_SETTING);
		if (Boolean.TRUE.equals(cimdClient)) {
			this.localhostWildcardPortValidator.accept(context);
		}
		else {
			DEFAULT_REDIRECT_URI_VALIDATOR.accept(context);
		}
	}

}

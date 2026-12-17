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

package org.springaicommunity.mcp.security.tests.common.server;

import org.springframework.core.convert.converter.Converter;
import org.springframework.security.oauth2.server.authorization.OAuth2ClientRegistration;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.converter.OAuth2ClientRegistrationRegisteredClientConverter;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;

/**
 * Converts dynamically registered clients and clients using a Client ID Metadata Document
 * into clients that do not require consent, so that tests do not go through the consent
 * page.
 */
class ConsentNotRequiredRegisteredClientConverter implements Converter<OAuth2ClientRegistration, RegisteredClient> {

	private final OAuth2ClientRegistrationRegisteredClientConverter delegate = new OAuth2ClientRegistrationRegisteredClientConverter();

	@Override
	public RegisteredClient convert(OAuth2ClientRegistration clientRegistration) {
		var registeredClient = this.delegate.convert(clientRegistration);
		var clientSettings = ClientSettings.withSettings(registeredClient.getClientSettings().getSettings())
			.requireAuthorizationConsent(false)
			.build();
		return RegisteredClient.from(registeredClient).clientSettings(clientSettings).build();
	}

}

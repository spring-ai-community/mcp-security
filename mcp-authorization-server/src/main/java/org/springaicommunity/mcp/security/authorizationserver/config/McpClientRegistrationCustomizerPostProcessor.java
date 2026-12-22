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

import org.springframework.security.config.Customizer;
import org.springframework.security.config.ObjectPostProcessor;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientRegistrationAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.converter.OAuth2ClientRegistrationRegisteredClientConverter;

/**
 * Post-processor to customize dynamically registered {@link RegisteredClient} instances
 * on {@link OAuth2ClientRegistrationAuthenticationProvider}.
 * <p>
 * For internal use only.
 *
 * @author Mohit Gupta
 */
class McpClientRegistrationCustomizerPostProcessor
		implements ObjectPostProcessor<OAuth2ClientRegistrationAuthenticationProvider> {

	private final Customizer<RegisteredClient.Builder> registeredClientCustomizer;

	McpClientRegistrationCustomizerPostProcessor(Customizer<RegisteredClient.Builder> registeredClientCustomizer) {
		this.registeredClientCustomizer = registeredClientCustomizer;
	}

	@Override
	public OAuth2ClientRegistrationAuthenticationProvider postProcess(
			OAuth2ClientRegistrationAuthenticationProvider object) {
		var defaultConverter = new OAuth2ClientRegistrationRegisteredClientConverter();
		object.setRegisteredClientConverter(clientRegistration -> {
			RegisteredClient registeredClient = defaultConverter.convert(clientRegistration);
			RegisteredClient.Builder builder = RegisteredClient.from(registeredClient);
			this.registeredClientCustomizer.customize(builder);
			return builder.build();
		});
		return object;
	}

}

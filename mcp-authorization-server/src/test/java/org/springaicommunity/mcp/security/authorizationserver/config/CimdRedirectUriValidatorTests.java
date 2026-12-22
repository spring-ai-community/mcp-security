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

import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.client.metadata.ClientIdMetadataDocumentRegisteredClientRepository;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;

import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatNoException;
import static org.mockito.Mockito.mock;

class CimdRedirectUriValidatorTests {

	private static final ClientSettings CIMD_CLIENT = ClientSettings.builder()
		.setting(ClientIdMetadataDocumentRegisteredClientRepository.CIMD_CLIENT_SETTING, true)
		.build();

	private static final ClientSettings OTHER_CLIENT = ClientSettings.builder().build();

	private final CimdRedirectUriValidator validator = new CimdRedirectUriValidator();

	@Test
	void allowsDifferentLocalhostPortForCimdClient() {
		var context = context("http://localhost:54321/callback", CIMD_CLIENT);

		assertThatNoException().isThrownBy(() -> this.validator.accept(context));
	}

	@Test
	void rejectsDifferentPathForCimdClient() {
		var context = context("http://localhost:54321/other-callback", CIMD_CLIENT);

		assertThatExceptionOfType(OAuth2AuthorizationCodeRequestAuthenticationException.class)
			.isThrownBy(() -> this.validator.accept(context));
	}

	@Test
	void rejectsDifferentLocalhostPortForOtherClient() {
		var context = context("http://localhost:54321/callback", OTHER_CLIENT);

		assertThatExceptionOfType(OAuth2AuthorizationCodeRequestAuthenticationException.class)
			.isThrownBy(() -> this.validator.accept(context));
	}

	@Test
	void allowsRegisteredRedirectUriForOtherClient() {
		var context = context("http://localhost:8080/callback", OTHER_CLIENT);

		assertThatNoException().isThrownBy(() -> this.validator.accept(context));
	}

	private static OAuth2AuthorizationCodeRequestAuthenticationContext context(String requestedRedirectUri,
			ClientSettings clientSettings) {
		Authentication principal = mock(Authentication.class);
		var authentication = new OAuth2AuthorizationCodeRequestAuthenticationToken("https://authorization-server.test",
				"client-id", principal, requestedRedirectUri, "state", Set.of(), Map.of());
		var registeredClient = RegisteredClient.withId("client-id")
			.clientId("client-id")
			.clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
			.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
			.redirectUri("http://localhost:8080/callback")
			.clientSettings(clientSettings)
			.build();
		return OAuth2AuthorizationCodeRequestAuthenticationContext.with(authentication)
			.registeredClient(registeredClient)
			.build();
	}

}

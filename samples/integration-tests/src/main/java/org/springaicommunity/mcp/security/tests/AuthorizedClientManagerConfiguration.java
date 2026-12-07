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

package org.springaicommunity.mcp.security.tests;

import org.springaicommunity.mcp.security.client.sync.oauth2.McpOAuth2AuthorizedClientManager;
import org.springaicommunity.mcp.security.client.sync.oauth2.McpResourceParametersConverter;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpClientRegistrationRepository;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.RefreshTokenOAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.endpoint.RestClientRefreshTokenTokenResponseClient;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;

/**
 * The {@link McpOAuth2AuthorizedClientManager} of the MCP clients, as the Boot
 * auto-configuration of {@code mcp-client-security-spring-boot} would create it. That
 * module is not on the classpath of these tests.
 *
 * @author Daniel Garnier-Moiroux
 */
@Configuration(proxyBeanMethods = false)
public class AuthorizedClientManagerConfiguration {

	@Bean
	McpOAuth2AuthorizedClientManager authorizedClientManager(ClientRegistrationRepository clientRegistrationRepository,
			OAuth2AuthorizedClientService authorizedClientService) {
		if (clientRegistrationRepository instanceof McpClientRegistrationRepository mcpClientRegistrationRepository) {
			var refreshTokenResponseClient = new RestClientRefreshTokenTokenResponseClient();
			refreshTokenResponseClient
				.addParametersConverter(new McpResourceParametersConverter<>(mcpClientRegistrationRepository));
			var refreshTokenProvider = new RefreshTokenOAuth2AuthorizedClientProvider();
			refreshTokenProvider.setAccessTokenResponseClient(refreshTokenResponseClient);
			return new McpOAuth2AuthorizedClientManager(clientRegistrationRepository, authorizedClientService,
					refreshTokenProvider);
		}
		return new McpOAuth2AuthorizedClientManager(clientRegistrationRepository, authorizedClientService);
	}

}

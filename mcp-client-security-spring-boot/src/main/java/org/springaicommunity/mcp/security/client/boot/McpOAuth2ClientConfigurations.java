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

package org.springaicommunity.mcp.security.client.boot;

import org.springaicommunity.mcp.security.client.sync.config.McpClientOAuth2Settings;
import org.springaicommunity.mcp.security.client.sync.oauth2.McpResourceParametersConverter;
import org.springaicommunity.mcp.security.client.sync.oauth2.metadata.McpMetadataDiscoveryService;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.DelegatingMcpOAuth2ClientManager;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.InMemoryMcpClientRegistrationRepository;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpClientRegistrationRepository;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpOAuth2ClientManager;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.ScopeStepUpMcpOAuth2ClientManager;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.cimd.CimdMcpOAuth2ClientManager;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.dcr.DcrMcpOAuth2ClientManager;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.dcr.DynamicClientRegistrationService;
import org.springaicommunity.mcp.security.common.url.UrlValidator;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.NoneNestedConditions;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientProperties;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientPropertiesMapper;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.client.ClientCredentialsOAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.RefreshTokenOAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2ClientCredentialsGrantRequest;
import org.springframework.security.oauth2.client.endpoint.OAuth2RefreshTokenGrantRequest;
import org.springframework.security.oauth2.client.endpoint.RestClientClientCredentialsTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.RestClientRefreshTokenTokenResponseClient;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;

/**
 * Configurations imported by {@link McpOAuth2ClientAutoConfiguration}, in order: the
 * {@link McpClientRegistrationRepository} first, then the beans that need it.
 *
 * @author Daniel Garnier-Moiroux
 */
class McpOAuth2ClientConfigurations {

	@Configuration(proxyBeanMethods = false)
	@ConditionalOnMissingBean(ClientRegistrationRepository.class)
	static class ClientRegistrationRepositoryConfiguration {

		@Bean
		McpClientRegistrationRepository mcpClientRegistrationRepository(OAuth2ClientProperties properties) {
			var repo = new InMemoryMcpClientRegistrationRepository();
			new OAuth2ClientPropertiesMapper(properties).asClientRegistrations()
				.values()
				.forEach(reg -> repo.save(reg, null));
			return repo;
		}

	}

	@Configuration(proxyBeanMethods = false)
	@ConditionalOnBean(McpClientRegistrationRepository.class)
	static class McpOAuth2ClientManagerConfiguration {

		@Bean
		@ConditionalOnMissingBean
		McpOAuth2ClientManager mcpOAuth2ClientManager(McpOAuth2ClientProperties properties,
				McpClientOAuth2Settings settings, McpClientRegistrationRepository registrationRepository,
				McpMetadataDiscoveryService metadataDiscoveryService, UrlValidator urlValidator,
				ObjectProvider<DynamicClientRegistrationService> dynamicClientRegistrationService) {
			boolean cimdEnabled = settings.isCimdEnabled();
			boolean dcrEnabled = properties.getDynamicClientRegistration().isEnabled();
			if (!cimdEnabled && !dcrEnabled) {
				return new ScopeStepUpMcpOAuth2ClientManager(registrationRepository);
			}
			var cimd = new CimdMcpOAuth2ClientManager(metadataDiscoveryService, registrationRepository, urlValidator);
			if (!dcrEnabled) {
				return cimd;
			}
			var dcr = new DcrMcpOAuth2ClientManager(registrationRepository,
					dynamicClientRegistrationService.getObject(), metadataDiscoveryService, urlValidator);
			return cimdEnabled ? new DelegatingMcpOAuth2ClientManager(cimd, dcr) : dcr;
		}

		/**
		 * Adds the RFC 8707 {@code resource} parameter to refresh token requests, made by
		 * Spring Security's default {@link OAuth2AuthorizedClientManager} and by the MCP
		 * transports. Uses the refresh token {@link OAuth2AccessTokenResponseClient}
		 * bean, if there is one. Backs off when there is any
		 * {@link OAuth2AuthorizedClientProvider} bean, so that Spring Security uses that
		 * provider configuration unchanged. The MCP transports then use that bean as
		 * well, and refresh token requests only include the {@code resource} parameter if
		 * that bean adds it.
		 */
		@Bean
		@ConditionalOnMissingBean(OAuth2AuthorizedClientProvider.class)
		RefreshTokenOAuth2AuthorizedClientProvider mcpRefreshTokenAuthorizedClientProvider(
				McpClientRegistrationRepository mcpClientRegistrationRepository,
				ObjectProvider<OAuth2AccessTokenResponseClient<OAuth2RefreshTokenGrantRequest>> refreshTokenResponseClient) {
			var provider = new RefreshTokenOAuth2AuthorizedClientProvider();
			provider.setAccessTokenResponseClient(refreshTokenResponseClient.getIfUnique(() -> {
				var client = new RestClientRefreshTokenTokenResponseClient();
				client.addParametersConverter(new McpResourceParametersConverter<>(mcpClientRegistrationRepository));
				return client;
			}));
			return provider;
		}

		/**
		 * Adds the RFC 8707 {@code resource} parameter to client credentials token
		 * requests made by Spring Security's default
		 * {@link OAuth2AuthorizedClientManager}. Backs off when there is a
		 * {@link ClientCredentialsOAuth2AuthorizedClientProvider} bean: Spring Security
		 * would otherwise override that provider's response client with this one.
		 */
		@Bean
		@ConditionalOnMissingBean
		@Conditional(NoClientCredentialsProviderCondition.class)
		OAuth2AccessTokenResponseClient<OAuth2ClientCredentialsGrantRequest> mcpClientCredentialsTokenResponseClient(
				McpClientRegistrationRepository mcpClientRegistrationRepository) {
			var client = new RestClientClientCredentialsTokenResponseClient();
			client.addParametersConverter(new McpResourceParametersConverter<>(mcpClientRegistrationRepository));
			return client;
		}

	}

	static class NoClientCredentialsProviderCondition extends NoneNestedConditions {

		NoClientCredentialsProviderCondition() {
			super(ConfigurationPhase.REGISTER_BEAN);
		}

		@ConditionalOnBean(ClientCredentialsOAuth2AuthorizedClientProvider.class)
		static class ClientCredentialsProviderPresent {

		}

	}

}

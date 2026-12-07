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

import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springaicommunity.mcp.security.client.sync.oauth2.McpOAuth2AuthorizedClientManager;
import org.springaicommunity.mcp.security.client.sync.oauth2.http.client.OAuth2AuthorizationCodeSyncHttpRequestCustomizer;
import org.springaicommunity.mcp.security.client.sync.oauth2.http.client.OAuth2ClientCredentialsSyncHttpRequestCustomizer;
import org.springaicommunity.mcp.security.client.sync.oauth2.http.client.OAuth2HttpClientTransportCustomizer;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpOAuth2ClientManager;
import org.springframework.ai.mcp.client.common.autoconfigure.properties.McpClientCommonProperties;
import org.springframework.ai.mcp.customizer.McpClientCustomizer;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientAutoConfiguration;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.security.oauth2.client.ClientCredentialsOAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.RefreshTokenOAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2ClientCredentialsGrantRequest;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.util.StringUtils;

/**
 * {@link AutoConfiguration Auto-configuration} for MCP OAuth2 Client transport
 * customization for 2025-11-25 and earlier protocol revisions ("legacy") versions when
 * using {@link HttpClientStreamableHttpTransport}. Adds OAuth2 capabilities to the client
 * transport, based on {@code spring.ai.mcp.client.authorization.cimd.enabled} and
 * {@code spring.ai.mcp.client.authorization.dynamic-client-registration.enabled}, as well
 * as existing Spring Security OAuth2 client registrations.
 * <p>
 * If CIMD or DCR is enabled, and there is an {@link McpOAuth2ClientManager}, an
 * {@link OAuth2HttpClientTransportCustomizer} is registered: each MCP client connection
 * uses the client registration with the same name, and clients are registered through the
 * {@link McpOAuth2ClientManager} when they do not exist.
 * <p>
 * Otherwise, if there is a single client registration, it is used for all OAuth2 enabled
 * calls: with {@link OAuth2ClientCredentialsSyncHttpRequestCustomizer} for a
 * {@code client_credentials} registration, and with
 * {@link OAuth2AuthorizationCodeSyncHttpRequestCustomizer} otherwise. In case there are
 * multiple registrations, then no customizer is registered, and users should register
 * their own customizer manually.
 * <p>
 * Tokens are stored in the {@link OAuth2AuthorizedClientService}. User tokens are stored
 * by principal name, and are only obtained for authenticated users. The application's
 * {@link OAuth2AuthorizedClientManager} bean is not used. Refresh token requests use the
 * {@link RefreshTokenOAuth2AuthorizedClientProvider} bean, if there is one.
 * <p>
 * Only enabled for {@code SYNC} clients.
 * <p>
 * It is enabled even if there are no "legacy" clients and only "modern" clients. The
 * Spring AI autoconfiguration picks up the appropriate customizers for whatever transport
 * are being built.
 *
 * @author Daniel Garnier-Moiroux
 */
@AutoConfiguration(after = { McpOAuth2ClientAutoConfiguration.class, OAuth2ClientAutoConfiguration.class })
@ConditionalOnClass(HttpClientStreamableHttpTransport.class)
@ConditionalOnProperty(prefix = McpClientCommonProperties.CONFIG_PREFIX, name = "type", havingValue = "SYNC",
		matchIfMissing = true)
class HttpClientStreamableHttpTransportAutoConfiguration {

	private static final Logger log = LoggerFactory.getLogger(HttpClientStreamableHttpTransportAutoConfiguration.class);

	@Bean
	@ConditionalOnMissingBean
	@ConditionalOnBean({ ClientRegistrationRepository.class, McpOAuth2ClientManager.class,
			OAuth2AuthorizedClientService.class })
	@Conditional(ClientRegistrationEnabledCondition.class)
	OAuth2HttpClientTransportCustomizer oauth2HttpClientTransportCustomizer(
			ClientRegistrationRepository clientRegistrationRepository, McpOAuth2ClientManager mcpOAuth2ClientManager,
			McpOAuth2ClientProperties properties, OAuth2AuthorizedClientService authorizedClientService,
			ObjectProvider<RefreshTokenOAuth2AuthorizedClientProvider> refreshTokenAuthorizedClientProvider) {
		log.debug("Configuring OAuth2 transport customizer with client registration support");
		var authorizedClientManager = new McpOAuth2AuthorizedClientManager(clientRegistrationRepository,
				authorizedClientService,
				refreshTokenAuthorizedClientProvider.getIfUnique(RefreshTokenOAuth2AuthorizedClientProvider::new));
		var customizer = new OAuth2HttpClientTransportCustomizer(authorizedClientManager, clientRegistrationRepository,
				mcpOAuth2ClientManager);
		if (StringUtils.hasText(properties.getBaseUrl())) {
			customizer.setBaseUrl(properties.getBaseUrl());
		}
		return customizer;
	}

	/**
	 * Fallback when no {@link OAuth2HttpClientTransportCustomizer} is registered, for
	 * example when both CIMD and DCR are disabled. Backs off when there is an
	 * {@link OAuth2HttpClientTransportCustomizer}, or any other
	 * {@code McpClientCustomizer<HttpClientStreamableHttpTransport.Builder>}.
	 */
	@Bean
	@ConditionalOnMissingBean
	@ConditionalOnBean({ ClientRegistrationRepository.class, OAuth2AuthorizedClientService.class })
	McpClientCustomizer<HttpClientStreamableHttpTransport.Builder> preRegisteredClientCustomizer(
			ClientRegistrationRepository clientRegistrationRepository,
			OAuth2ClientProperties clientRegistrationProperties, OAuth2AuthorizedClientService authorizedClientService,
			ObjectProvider<RefreshTokenOAuth2AuthorizedClientProvider> refreshTokenAuthorizedClientProvider,
			ObjectProvider<ClientCredentialsOAuth2AuthorizedClientProvider> clientCredentialsAuthorizedClientProvider,
			ObjectProvider<OAuth2AccessTokenResponseClient<OAuth2ClientCredentialsGrantRequest>> clientCredentialsTokenResponseClient) {

		var registrationEntries = clientRegistrationProperties.getRegistration().entrySet();
		if (registrationEntries.size() == 1) {
			var registrationEntry = registrationEntries.iterator().next();
			var registrationId = registrationEntry.getKey();
			var registration = registrationEntry.getValue();
			log.debug("Configuring pre-registered OAuth2 transport customizer with single registration '{}'",
					registrationId);
			return (name, transport) -> {
				if (AuthorizationGrantType.CLIENT_CREDENTIALS.getValue()
					.equalsIgnoreCase(registration.getAuthorizationGrantType())) {
					var clientCredentialsManager = PreRegisteredClientSupport.clientCredentialsAuthorizedClientManager(
							clientRegistrationRepository, authorizedClientService,
							clientCredentialsAuthorizedClientProvider, clientCredentialsTokenResponseClient);
					transport.addHttpRequestCustomizer(new OAuth2ClientCredentialsSyncHttpRequestCustomizer(
							clientCredentialsManager, registrationId));
					return;
				}

				var oAuth2AuthorizedClientManager = new McpOAuth2AuthorizedClientManager(clientRegistrationRepository,
						authorizedClientService, refreshTokenAuthorizedClientProvider
							.getIfUnique(RefreshTokenOAuth2AuthorizedClientProvider::new));
				var customizer = new OAuth2AuthorizationCodeSyncHttpRequestCustomizer(oAuth2AuthorizedClientManager,
						clientRegistrationRepository, registrationId);
				customizer.failOnMissingClientRegistration(true);
				transport.addHttpRequestCustomizer(customizer);
			};
		}
		else {
			log.warn(
					"Found {} client registrations but expected exactly 1; "
							+ "skipping OAuth2 transport customization. Consider registering your own {} bean. "
							+ "Registrations found: {}",
					registrationEntries.size(), OAuth2HttpClientTransportCustomizer.class.getSimpleName(),
					clientRegistrationProperties.getRegistration().keySet());
			return (name, transport) -> {
			};
		}
	}

}

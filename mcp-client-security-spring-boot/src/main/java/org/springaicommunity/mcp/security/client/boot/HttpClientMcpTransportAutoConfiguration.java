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

import io.modelcontextprotocol.modern.client.McpClient;
import io.modelcontextprotocol.modern.client.transport.HttpClientMcpTransport;
import io.modelcontextprotocol.modern.client.transport.McpHttpRequestCustomizer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springaicommunity.mcp.security.client.sync.AuthenticationMcpTransportContextProvider;
import org.springaicommunity.mcp.security.client.sync.config.McpClientOAuth2Settings;
import org.springaicommunity.mcp.security.client.sync.oauth2.http.client.modern.OAuth2AuthorizationCodeRequestCustomizer;
import org.springaicommunity.mcp.security.client.sync.oauth2.http.client.modern.OAuth2ClientCredentialsRequestCustomizer;
import org.springaicommunity.mcp.security.client.sync.oauth2.http.client.modern.OAuth2HttpClientMcpTransportCustomizer;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpOAuth2ClientManager;

import org.springframework.ai.mcp.client.common.autoconfigure.properties.McpClientCommonProperties;
import org.springframework.ai.mcp.customizer.McpClientCustomizer;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientAutoConfiguration;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.security.oauth2.client.AuthorizedClientServiceOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.ClientCredentialsOAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.RefreshTokenOAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2ClientCredentialsGrantRequest;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;

/**
 * {@link AutoConfiguration Auto-configuration} for MCP OAuth2 Client transport
 * customization when using {@link HttpClientMcpTransport}, the transport of the
 * 2026-07-28 ("modern") protocol revision. This is the modern counterpart of
 * {@link HttpClientStreamableHttpTransportAutoConfiguration}.
 * <p>
 * Spring AI selects the protocol for each connection, with
 * {@code spring.ai.mcp.client.streamable-http.connections.<name>.protocol=MODERN}, and
 * applies {@code McpClientCustomizer<HttpClientMcpTransport.Builder>} beans to modern
 * connections only. Both this auto-configuration and the legacy one are active at the
 * same time, so an application can talk to legacy and modern servers.
 * <p>
 * If CIMD or DCR is enabled, and there is an {@link McpOAuth2ClientManager}, an
 * {@link OAuth2HttpClientMcpTransportCustomizer} is registered: each MCP client
 * connection uses the client registration with the same name, and clients are registered
 * through the {@link McpOAuth2ClientManager} when they do not exist.
 * <p>
 * Otherwise, if there is a single client registration, it is used for all OAuth2 enabled
 * calls: with {@link OAuth2ClientCredentialsRequestCustomizer} for a
 * {@code client_credentials} registration, and with
 * {@link OAuth2AuthorizationCodeRequestCustomizer} otherwise. In case there are multiple
 * registrations, then no customizer is registered, and users should register their own
 * customizer manually.
 * <p>
 * Tokens are stored in the {@link OAuth2AuthorizedClientService}. User tokens are stored
 * by principal name, and are only obtained for authenticated users. The application's
 * {@link OAuth2AuthorizedClientManager} bean is not used. Tokens are refreshed with the
 * {@link OAuth2AuthorizedClientProvider} bean, by default a
 * {@link RefreshTokenOAuth2AuthorizedClientProvider}. Fails when there are multiple
 * {@link OAuth2AuthorizedClientProvider} beans: define a single
 * {@code DelegatingOAuth2AuthorizedClientProvider} bean instead.
 * <p>
 * In a servlet web application, a {@code McpClientCustomizer<McpClient.SyncBuilder>} sets
 * an {@link AuthenticationMcpTransportContextProvider} on all modern sync clients.
 * <p>
 * Only enabled for {@code SYNC} clients, and only with Spring AI 2.1 or later, when
 * Spring AI's {@code McpClientModernAutoConfiguration} is on the classpath.
 * <p>
 * It is enabled even if there are no "legacy" clients and only "modern" clients. The
 * Spring AI autoconfiguration picks up the appropriate customizers for whatever transport
 * are being built.
 *
 * @author Daniel Garnier-Moiroux
 */
@AutoConfiguration(after = { McpOAuth2ClientAutoConfiguration.class, OAuth2ClientAutoConfiguration.class })
@ConditionalOnClass(name = { HttpClientMcpTransportAutoConfiguration.MODERN_TRANSPORT_CLASS,
		HttpClientMcpTransportAutoConfiguration.MODERN_AUTOCONFIGURATION_CLASS })
@ConditionalOnProperty(prefix = McpClientCommonProperties.CONFIG_PREFIX, name = "type", havingValue = "SYNC",
		matchIfMissing = true)
class HttpClientMcpTransportAutoConfiguration {

	static final String MODERN_TRANSPORT_CLASS = "io.modelcontextprotocol.modern.client.transport.HttpClientMcpTransport";

	static final String MODERN_AUTOCONFIGURATION_CLASS = "org.springframework.ai.mcp.client.common.autoconfigure.McpClientModernAutoConfiguration";

	private static final Logger log = LoggerFactory.getLogger(HttpClientMcpTransportAutoConfiguration.class);

	@Bean
	@ConditionalOnMissingBean
	@ConditionalOnBean({ ClientRegistrationRepository.class, McpOAuth2ClientManager.class,
			OAuth2AuthorizedClientService.class })
	@Conditional(ClientRegistrationEnabledCondition.class)
	OAuth2HttpClientMcpTransportCustomizer oauth2HttpClientMcpTransportCustomizer(
			ClientRegistrationRepository clientRegistrationRepository, McpOAuth2ClientManager mcpOAuth2ClientManager,
			McpClientOAuth2Settings settings, OAuth2AuthorizedClientService authorizedClientService,
			ObjectProvider<OAuth2AuthorizedClientProvider> authorizedClientProvider) {
		log.debug("Configuring OAuth2 modern transport customizer with client registration support");
		var authorizedClientManager = HttpClientTransportAutoConfigurationSupport
			.authorizationCodeAuthorizedClientManager(clientRegistrationRepository, authorizedClientService,
					authorizedClientProvider);
		var customizer = new OAuth2HttpClientMcpTransportCustomizer(authorizedClientManager,
				clientRegistrationRepository, mcpOAuth2ClientManager);
		if (settings.getBaseUrl() != null) {
			customizer.setBaseUrl(settings.getBaseUrl());
		}
		return customizer;
	}

	/**
	 * Fallback when no {@link OAuth2HttpClientMcpTransportCustomizer} is registered, for
	 * example when both CIMD and DCR are disabled. Backs off when there is an
	 * {@link OAuth2HttpClientMcpTransportCustomizer}, or any other
	 * {@code McpClientCustomizer<HttpClientMcpTransport.Builder>}.
	 */
	@Bean
	@ConditionalOnMissingBean
	@ConditionalOnBean({ ClientRegistrationRepository.class, OAuth2AuthorizedClientService.class })
	McpClientCustomizer<HttpClientMcpTransport.Builder> preRegisteredClientMcpTransportCustomizer(
			ClientRegistrationRepository clientRegistrationRepository,
			OAuth2ClientProperties clientRegistrationProperties, OAuth2AuthorizedClientService authorizedClientService,
			ObjectProvider<OAuth2AuthorizedClientProvider> authorizedClientProvider,
			ObjectProvider<ClientCredentialsOAuth2AuthorizedClientProvider> clientCredentialsAuthorizedClientProvider,
			ObjectProvider<OAuth2AccessTokenResponseClient<OAuth2ClientCredentialsGrantRequest>> clientCredentialsTokenResponseClient) {
		var client = HttpClientTransportAutoConfigurationSupport.preRegisteredClient(clientRegistrationProperties,
				HttpClientMcpTransport.class, OAuth2HttpClientMcpTransportCustomizer.class,
				clientRegistrationRepository, authorizedClientService, authorizedClientProvider,
				clientCredentialsAuthorizedClientProvider, clientCredentialsTokenResponseClient);
		if (client == null) {
			return (name, transport) -> {
			};
		}
		var authorizedClientManager = client.authorizedClientManager();
		if (authorizedClientManager instanceof AuthorizedClientServiceOAuth2AuthorizedClientManager clientCredentialsManager) {
			return (name, transport) -> transport.requestCustomizer(McpHttpRequestCustomizer.fromSync(
					new OAuth2ClientCredentialsRequestCustomizer(clientCredentialsManager, client.registrationId())));
		}
		return (name, transport) -> {
			var customizer = new OAuth2AuthorizationCodeRequestCustomizer(authorizedClientManager,
					clientRegistrationRepository, client.registrationId());
			customizer.setFailOnMissingClientRegistration(true);
			transport.requestCustomizer(McpHttpRequestCustomizer.fromSync(customizer));
		};
	}

	/**
	 * Sets an {@link AuthenticationMcpTransportContextProvider} on modern sync clients,
	 * so that the request customizer and the authorization error handler see the current
	 * user and the base URL of the servlet request. Counterpart of the legacy
	 * {@code mcpClientTransportContextProviderCustomizer} in
	 * {@link McpOAuth2ClientAutoConfiguration}.
	 * <p>
	 * Runs first, so that a user-defined customizer can set another transport context
	 * provider.
	 */
	@Bean
	@Order(Ordered.HIGHEST_PRECEDENCE)
	@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
	McpClientCustomizer<McpClient.SyncBuilder> mcpClientModernTransportContextProviderCustomizer() {
		// Modern clients can be created for each request: create the provider once
		var transportContextProvider = new AuthenticationMcpTransportContextProvider();
		return (name, client) -> client.transportContextProvider(transportContextProvider);
	}

}

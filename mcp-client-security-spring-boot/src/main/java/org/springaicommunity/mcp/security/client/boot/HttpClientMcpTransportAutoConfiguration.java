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
import org.springaicommunity.mcp.security.client.sync.oauth2.http.client.modern.OAuth2AuthorizationCodeRequestCustomizer;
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
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2RefreshTokenGrantRequest;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.util.StringUtils;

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
 * Otherwise, if there is a single client registration,
 * {@link OAuth2AuthorizationCodeRequestCustomizer} uses that registration for all OAuth2
 * enabled calls. In case there are multiple registrations, then no customizer is
 * registered, and users should register their own customizer manually.
 * <p>
 * Tokens are stored by principal name, in the {@link OAuth2AuthorizedClientService}. With
 * {@code spring.ai.mcp.client.authorization.anonymous.enabled=true}, they are stored in
 * the HTTP session instead.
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
@AutoConfiguration(after = { McpOAuth2ClientAutoConfiguration.class })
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
	@ConditionalOnBean({ ClientRegistrationRepository.class, McpOAuth2ClientManager.class })
	@Conditional(ClientRegistrationEnabledCondition.class)
	OAuth2HttpClientMcpTransportCustomizer oauth2HttpClientMcpTransportCustomizer(
			ClientRegistrationRepository clientRegistrationRepository, McpOAuth2ClientManager mcpOAuth2ClientManager,
			McpOAuth2ClientProperties properties, ObjectProvider<OAuth2AuthorizedClientService> authorizedClientService,
			ObjectProvider<OAuth2AuthorizedClientRepository> authorizedClientRepository,
			ObjectProvider<OAuth2AccessTokenResponseClient<OAuth2RefreshTokenGrantRequest>> refreshTokenResponseClient) {
		log.debug("Configuring OAuth2 modern transport customizer with client registration support");
		var authorizedClientManager = McpOAuth2AuthorizedClientManagers.authorizationCode(properties,
				clientRegistrationRepository, authorizedClientService, authorizedClientRepository,
				refreshTokenResponseClient);
		var customizer = new OAuth2HttpClientMcpTransportCustomizer(authorizedClientManager,
				clientRegistrationRepository, mcpOAuth2ClientManager);
		if (StringUtils.hasText(properties.getBaseUrl())) {
			customizer.setBaseUrl(properties.getBaseUrl());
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
	@ConditionalOnBean({ ClientRegistrationRepository.class })
	McpClientCustomizer<HttpClientMcpTransport.Builder> preRegisteredClientMcpTransportCustomizer(
			ClientRegistrationRepository clientRegistrationRepository,
			OAuth2ClientProperties clientRegistrationProperties, McpOAuth2ClientProperties properties,
			ObjectProvider<OAuth2AuthorizedClientService> authorizedClientService,
			ObjectProvider<OAuth2AuthorizedClientRepository> authorizedClientRepository,
			ObjectProvider<OAuth2AccessTokenResponseClient<OAuth2RefreshTokenGrantRequest>> refreshTokenResponseClient) {

		var registrationIds = clientRegistrationProperties.getRegistration().keySet();
		if (registrationIds.size() == 1) {
			var registrationId = registrationIds.iterator().next();
			var oAuth2AuthorizedClientManager = McpOAuth2AuthorizedClientManagers.authorizationCode(properties,
					clientRegistrationRepository, authorizedClientService, authorizedClientRepository,
					refreshTokenResponseClient);
			log.debug("Configuring pre-registered OAuth2 modern transport customizer with single registration '{}'",
					registrationId);
			return (name, transport) -> {
				var customizer = new OAuth2AuthorizationCodeRequestCustomizer(oAuth2AuthorizedClientManager,
						clientRegistrationRepository, registrationId);
				customizer.setFailOnMissingClientRegistration(true);
				transport.requestCustomizer(McpHttpRequestCustomizer.fromSync(customizer));
			};
		}
		else {
			log.warn(
					"Found {} client registrations but expected exactly 1; "
							+ "skipping OAuth2 modern transport customization. Consider registering your own {} bean. "
							+ "Registrations found: {}",
					registrationIds.size(), OAuth2HttpClientMcpTransportCustomizer.class.getSimpleName(),
					registrationIds);
			return (name, transport) -> {
			};
		}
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
	McpClientCustomizer<McpClient.SyncBuilder> mcpClientModernTransportContextProviderCustomizer(
			McpOAuth2ClientProperties properties) {
		// Modern clients can be created for each request: create the provider once
		var transportContextProvider = new AuthenticationMcpTransportContextProvider();
		transportContextProvider.setIncludeServletRequest(properties.getAnonymous().isEnabled());
		return (name, client) -> client.transportContextProvider(transportContextProvider);
	}

}

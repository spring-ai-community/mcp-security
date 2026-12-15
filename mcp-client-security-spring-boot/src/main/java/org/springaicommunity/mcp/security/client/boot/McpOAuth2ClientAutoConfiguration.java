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

import io.modelcontextprotocol.client.McpClient;
import org.springaicommunity.mcp.security.client.sync.AuthenticationMcpTransportContextProvider;
import org.springaicommunity.mcp.security.client.sync.config.McpClientOAuth2Configurer;
import org.springaicommunity.mcp.security.client.sync.oauth2.metadata.ExactProtectedResourceValidator;
import org.springaicommunity.mcp.security.client.sync.oauth2.metadata.McpMetadataDiscoveryService;
import org.springaicommunity.mcp.security.client.sync.oauth2.metadata.ProtectedResourceValidator;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpClientRegistrationRepository;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpOAuth2ClientManager;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.dcr.DynamicClientRegistrationService;
import org.springaicommunity.mcp.security.common.url.DefaultUrlValidator;
import org.springaicommunity.mcp.security.common.url.UrlValidator;

import org.springframework.ai.mcp.client.common.autoconfigure.properties.McpClientCommonProperties;
import org.springframework.ai.mcp.customizer.McpClientCustomizer;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientAutoConfiguration;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.Customizer;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.RefreshTokenOAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import org.springframework.util.StringUtils;

/**
 * {@link AutoConfiguration Auto-configuration} for MCP OAuth2 Client support. Registers
 * the following beans:
 * <ul>
 * <li>{@link McpClientRegistrationRepository}, with the registrations from
 * {@code spring.security.oauth2.client.registration}
 * <li>{@link UrlValidator}, {@link ProtectedResourceValidator},
 * {@link McpMetadataDiscoveryService} and {@link DynamicClientRegistrationService}
 * <li>{@link McpOAuth2ClientManager}: Client ID Metadata Documents (CIMD), enabled by
 * default, and dynamic client registration (DCR), disabled by default. When both are
 * enabled, CIMD is tried first.
 * <li>A {@link RefreshTokenOAuth2AuthorizedClientProvider} and a client credentials
 * {@link OAuth2AccessTokenResponseClient}, which add the MCP server's {@code resource}
 * parameter. Spring Security's default {@link OAuth2AuthorizedClientManager} picks them
 * up.
 * <li>A {@link McpClientCustomizer} to add
 * {@link AuthenticationMcpTransportContextProvider} to all sync clients.
 * <li>A {@code Customizer<McpClientOAuth2Configurer>} to apply the
 * {@code spring.ai.mcp.client.authorization.base-url} and
 * {@code spring.ai.mcp.client.authorization.cimd.enabled} properties to
 * {@link McpClientOAuth2Configurer}.
 * </ul>
 * Only enabled for {@code SYNC} clients.
 *
 * @author Daniel Garnier-Moiroux
 * @see <a href=
 * "https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization">MCP
 * Specification: authorization</a>
 */
@AutoConfiguration(before = OAuth2ClientAutoConfiguration.class)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@EnableConfigurationProperties({ McpOAuth2ClientProperties.class, OAuth2ClientProperties.class })
@Import({ McpOAuth2ClientConfigurations.ClientRegistrationRepositoryConfiguration.class,
		McpOAuth2ClientConfigurations.McpOAuth2ClientManagerConfiguration.class })
@ConditionalOnProperty(prefix = McpClientCommonProperties.CONFIG_PREFIX, name = "type", havingValue = "SYNC",
		matchIfMissing = true)
class McpOAuth2ClientAutoConfiguration {

	@Bean
	@ConditionalOnMissingBean
	UrlValidator urlValidator(McpOAuth2ClientProperties properties) {
		return new DefaultUrlValidator(properties.isAllowLoopbackAddresses());
	}

	@Bean
	@ConditionalOnMissingBean
	ProtectedResourceValidator protectedResourceValidator() {
		return new ExactProtectedResourceValidator();
	}

	@Bean
	@ConditionalOnMissingBean
	McpMetadataDiscoveryService mcpMetadataDiscoveryService(UrlValidator urlValidator,
			ProtectedResourceValidator protectedResourceValidator) {
		var discoveryService = new McpMetadataDiscoveryService(urlValidator);
		discoveryService.setProtectedResourceValidator(protectedResourceValidator);
		return discoveryService;
	}

	@Bean
	@ConditionalOnMissingBean
	@ConditionalOnProperty(prefix = McpOAuth2ClientProperties.CONFIG_PREFIX,
			name = "dynamic-client-registration.enabled", havingValue = "true")
	DynamicClientRegistrationService dynamicClientRegistrationService(UrlValidator urlValidator) {
		return new DynamicClientRegistrationService(urlValidator);
	}

	/**
	 * Runs first, so that a user-defined customizer can set another transport context
	 * provider.
	 */
	@Bean
	@Order(Ordered.HIGHEST_PRECEDENCE)
	McpClientCustomizer<McpClient.SyncSpec> mcpClientTransportContextProviderCustomizer() {
		var transportContextProvider = new AuthenticationMcpTransportContextProvider();
		return (name, client) -> client.transportContextProvider(transportContextProvider);
	}

	/**
	 * Applies {@link McpOAuth2ClientProperties} to every
	 * {@link McpClientOAuth2Configurer}. Runs first, so that user-defined customizer
	 * beans, and the customizer passed to {@code http.with(...)}, can override the
	 * properties.
	 */
	@Bean
	@Order(Ordered.HIGHEST_PRECEDENCE)
	Customizer<McpClientOAuth2Configurer> mcpClientOAuth2PropertiesCustomizer(McpOAuth2ClientProperties properties) {
		return configurer -> {
			configurer.cimd(properties.getCimd().isEnabled());
			if (StringUtils.hasText(properties.getBaseUrl())) {
				configurer.baseUrl(properties.getBaseUrl());
			}
		};
	}

}

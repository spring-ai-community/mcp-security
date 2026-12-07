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

import org.springaicommunity.mcp.security.client.sync.AuthenticationMcpTransportContextProvider;
import org.springaicommunity.mcp.security.client.sync.config.McpClientOAuth2Configurer;
import org.springaicommunity.mcp.security.client.sync.oauth2.metadata.McpMetadataDiscoveryService;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.dcr.DynamicClientRegistrationService;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpClientRegistrationRepository;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpOAuth2ClientManager;

import org.springframework.ai.mcp.client.common.autoconfigure.properties.McpClientCommonProperties;
import org.springframework.ai.mcp.customizer.McpClientCustomizer;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientAutoConfiguration;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientProperties;
import org.springframework.boot.security.oauth2.client.autoconfigure.servlet.OAuth2ClientWebSecurityAutoConfiguration;
import org.springframework.context.annotation.Import;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;

/**
 * {@link AutoConfiguration Auto-configuration} for MCP OAuth2 Client support. Registers
 * the following beans:
 * <ul>
 * <li>{@link McpClientRegistrationRepository}
 * <li>{@link DynamicClientRegistrationService}
 * <li>{@link McpMetadataDiscoveryService}
 * <li>{@link McpOAuth2ClientManager}
 * <li>{@link OAuth2AccessTokenResponseClient} beans for refresh token and client
 * credentials requests, which add the MCP server's {@code resource} parameter. Spring
 * Security's default {@link OAuth2AuthorizedClientManager}, and the MCP transports, pick
 * them up.
 * <li>A {@link McpClientCustomizer} to add
 * {@link AuthenticationMcpTransportContextProvider} to all sync clients. It includes the
 * servlet request only when
 * {@code spring.ai.mcp.client.authorization.anonymous.enabled=true}.
 * <li>When {@code spring.ai.mcp.client.authorization.anonymous.enabled=true}, an
 * {@link org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository}.
 * <li>A {@code Customizer<McpClientOAuth2Configurer>} to apply the
 * {@code spring.ai.mcp.client.authorization.base-url} and
 * {@code spring.ai.mcp.client.authorization.cimd.enabled} properties to
 * {@link McpClientOAuth2Configurer}.
 * </ul>
 * Only enabled for {@code SYNC} clients.
 *
 * @author Daniel Garnier-Moiroux
 */
@AutoConfiguration(before = { OAuth2ClientAutoConfiguration.class, OAuth2ClientWebSecurityAutoConfiguration.class })
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@EnableConfigurationProperties({ McpOAuth2ClientProperties.class, OAuth2ClientProperties.class })
@Import({ McpOAuth2ClientConfigurations.ClientRegistrationRepositoryConfiguration.class,
		McpOAuth2ClientConfigurations.McpMetadataDiscoveryConfiguration.class,
		McpOAuth2ClientConfigurations.DynamicClientRegistrationConfiguration.class,
		McpOAuth2ClientConfigurations.OAuth2ClientManagerConfiguration.class,
		McpOAuth2ClientConfigurations.RefreshTokenConfiguration.class,
		McpOAuth2ClientConfigurations.ClientCredentialsConfiguration.class,
		McpOAuth2ClientConfigurations.McpClientConfiguration.class,
		McpOAuth2ClientConfigurations.AnonymousConfiguration.class,
		McpOAuth2ClientConfigurations.McpClientOAuth2ConfigurerConfiguration.class })
@ConditionalOnProperty(prefix = McpClientCommonProperties.CONFIG_PREFIX, name = "type", havingValue = "SYNC",
		matchIfMissing = true)
class McpOAuth2ClientAutoConfiguration {

}

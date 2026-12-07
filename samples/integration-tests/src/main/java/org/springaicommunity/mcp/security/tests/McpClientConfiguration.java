/*
 * Copyright 2025-2025 the original author or authors.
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

import java.util.ArrayList;

import io.modelcontextprotocol.client.McpClient;
import org.springaicommunity.mcp.security.client.sync.AuthenticationMcpTransportContextProvider;
import org.springaicommunity.mcp.security.client.sync.oauth2.metadata.McpMetadataDiscoveryService;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.InMemoryMcpClientRegistrationRepository;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpClientRegistrationRepository;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpOAuth2ClientManager;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.dcr.DcrMcpOAuth2ClientManager;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.dcr.DynamicClientRegistrationService;
import org.springaicommunity.mcp.security.common.url.DefaultUrlValidator;

import org.springframework.ai.mcp.customizer.McpClientCustomizer;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientProperties;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientPropertiesMapper;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;

/**
 * @author Daniel Garnier-Moiroux
 */
@Configuration
@Import({ InMemoryMcpClientRepository.class, McpController.class, InMemoryModernMcpClientRepository.class,
		ModernMcpController.class })
@EnableWebSecurity
@EnableConfigurationProperties(OAuth2ClientProperties.class)
public class McpClientConfiguration {

	public static final String CLIENT_USER = "client-user";

	public static final String CLIENT_USER_PASSWORD = "client-password";

	/**
	 * For clients that use a
	 * {@link org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizedClientManager}.
	 */
	public static AuthenticationMcpTransportContextProvider transportContextProviderWithServletRequest() {
		var transportContextProvider = new AuthenticationMcpTransportContextProvider();
		transportContextProvider.setIncludeServletRequest(true);
		return transportContextProvider;
	}

	@Bean
	McpClientCustomizer<McpClient.SyncSpec> syncClientCustomizer() {
		return (name, syncSpec) -> syncSpec.transportContextProvider(transportContextProviderWithServletRequest());
	}

	@Bean
	SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
		return http.authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
			.oauth2Client(Customizer.withDefaults())
			// Optional: most tests use anonymous users
			.formLogin(Customizer.withDefaults())
			.build();
	}

	/**
	 * The user of the MCP client application, not of the authorization server.
	 */
	@Bean
	UserDetailsService userDetailsService() {
		return new InMemoryUserDetailsManager(
				User.withUsername(CLIENT_USER).password("{noop}" + CLIENT_USER_PASSWORD).roles("USER").build());
	}

	@Bean
	McpClientRegistrationRepository mcpClientRegistrationRepository(OAuth2ClientProperties properties,
			@Value("${mcp.server.url:}") String mcpServerUrl) {
		var repo = new InMemoryMcpClientRegistrationRepository();
		new ArrayList<>(new OAuth2ClientPropertiesMapper(properties).asClientRegistrations().values())
			.forEach(reg -> repo.save(reg, mcpServerUrl));
		return repo;
	}

	@Bean
	McpOAuth2ClientManager mcpOAuth2ClientManager(McpClientRegistrationRepository mcpClientRegistrationRepository) {
		return new DcrMcpOAuth2ClientManager(mcpClientRegistrationRepository,
				new DynamicClientRegistrationService(new DefaultUrlValidator(true)),
				new McpMetadataDiscoveryService(new DefaultUrlValidator(true)), new DefaultUrlValidator(true));
	}

}

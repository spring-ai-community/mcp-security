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

import org.springaicommunity.mcp.security.client.sync.oauth2.registration.InMemoryMcpClientRegistrationRepository;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpClientRegistrationRepository;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientProperties;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientPropertiesMapper;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;

import static org.springaicommunity.mcp.security.client.sync.config.McpClientOAuth2Configurer.mcpClientOAuth2;

/**
 * MCP client configuration, on top of the {@code mcp-client-security-spring-boot}
 * auto-configuration.
 *
 * @author Daniel Garnier-Moiroux
 */
@Configuration
@Import({ InMemoryMcpClientRepository.class, McpController.class, InMemoryModernMcpClientRepository.class,
		ModernMcpController.class, AuthorizedClientManagerConfiguration.class })
@EnableWebSecurity
public class McpClientConfiguration {

	@Bean
	SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
		return http.authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
			.with(mcpClientOAuth2(), Customizer.withDefaults())
			// A user per session, MCP clients do not get tokens for anonymous users
			.addFilterBefore(new DemoUserFilter(), AnonymousAuthenticationFilter.class)
			.build();
	}

	/**
	 * Replaces the auto-configured repository, so that pre-registered clients send the
	 * MCP server URL as {@code resource=}.
	 */
	@Bean
	McpClientRegistrationRepository mcpClientRegistrationRepository(OAuth2ClientProperties properties,
			@Value("${mcp.server.url:}") String mcpServerUrl) {
		var repo = new InMemoryMcpClientRegistrationRepository();
		new OAuth2ClientPropertiesMapper(properties).asClientRegistrations()
			.values()
			.forEach(reg -> repo.save(reg, mcpServerUrl));
		return repo;
	}

}

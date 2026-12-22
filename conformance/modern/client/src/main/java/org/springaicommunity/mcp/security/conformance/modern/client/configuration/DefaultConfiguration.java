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

package org.springaicommunity.mcp.security.conformance.modern.client.configuration;

import io.modelcontextprotocol.modern.client.transport.HttpClientMcpTransport;
import jakarta.servlet.Filter;
import org.springaicommunity.mcp.security.client.sync.config.McpClientOAuth2Configurer;
import org.springaicommunity.mcp.security.client.sync.oauth2.metadata.McpMetadataDiscoveryService;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpClientRegistrationRepository;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpOAuth2ClientManager;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.cimd.CimdMcpOAuth2ClientManager;
import org.springaicommunity.mcp.security.common.url.UrlValidator;
import org.springaicommunity.mcp.security.conformance.modern.client.ConformanceClientApplication.ServerUrl;
import org.springaicommunity.mcp.security.conformance.modern.client.condition.ConditionalOnScenario;
import org.springaicommunity.mcp.security.conformance.modern.client.scenario.DefaultScenario;
import org.springaicommunity.mcp.security.conformance.modern.client.PreRegisteredClient;

import org.springframework.ai.mcp.customizer.McpClientCustomizer;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.web.server.servlet.context.ServletWebServerApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.web.SecurityFilterChain;

import static org.springaicommunity.mcp.security.conformance.modern.client.ConformanceClientApplication.REGISTRATION_ID;

@Configuration
@ConditionalOnScenario(excluded = { "auth/client-credentials-basic", "auth/client-credentials-jwt",
		"auth/wif-jwt-bearer", "auth/enterprise-managed-authorization" })
public class DefaultConfiguration {

	private final String TEST_CLIENT_ID_URL = "https://conformance-test.local/client-metadata.json";

	@Bean
	DefaultScenario defaultScenario(ServletWebServerApplicationContext serverCtx,
			McpClientCustomizer<HttpClientMcpTransport.Builder> transportCustomizer) {
		return new DefaultScenario(serverCtx, transportCustomizer);
	}

	/**
	 * Runs before the scenario.
	 */
	@Bean
	@Order(Ordered.HIGHEST_PRECEDENCE)
	@ConditionalOnScenario(included = "auth/pre-registration")
	ApplicationRunner preRegisterClient(PreRegisteredClient preRegisteredClient, ServerUrl serverUrl) {
		return args -> preRegisteredClient.save(REGISTRATION_ID, serverUrl.value(),
				AuthorizationGrantType.AUTHORIZATION_CODE, ClientAuthenticationMethod.CLIENT_SECRET_BASIC);
	}

	/**
	 * Replaces the auto-configured manager, to hardcode the client_id the suite expects.
	 */
	@Bean
	@ConditionalOnScenario(included = "auth/basic-cimd")
	McpOAuth2ClientManager cimdClientManager(McpClientRegistrationRepository clientRegistrationRepository,
			McpMetadataDiscoveryService discovery, UrlValidator urlValidator) {
		var clientManager = new CimdMcpOAuth2ClientManager(discovery, clientRegistrationRepository, urlValidator);
		clientManager.setClientRegistrationCustomizer(cr -> cr.clientId(TEST_CLIENT_ID_URL));
		return clientManager;
	}

	@Bean
	SecurityFilterChain securityFilterChain(HttpSecurity http) {
		return http.authorizeHttpRequests(authz -> authz.anyRequest().permitAll())
			.with(new McpClientOAuth2Configurer(), Customizer.withDefaults())
			.addFilterBefore(signedInUser(), OAuth2AuthorizationRequestRedirectFilter.class)
			.build();
	}

	/**
	 * Stands in for the application's login: MCP clients do not obtain tokens for
	 * anonymous users.
	 */
	private static Filter signedInUser() {
		var user = UsernamePasswordAuthenticationToken.authenticated("conformance-user", null,
				AuthorityUtils.NO_AUTHORITIES);
		return (request, response, chain) -> {
			var context = SecurityContextHolder.createEmptyContext();
			context.setAuthentication(user);
			SecurityContextHolder.setContext(context);
			chain.doFilter(request, response);
		};
	}

}

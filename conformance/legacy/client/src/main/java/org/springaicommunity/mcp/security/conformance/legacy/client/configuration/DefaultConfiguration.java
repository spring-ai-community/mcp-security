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

package org.springaicommunity.mcp.security.conformance.legacy.client.configuration;

import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import jakarta.servlet.Filter;
import org.springaicommunity.mcp.security.client.sync.config.McpClientOAuth2Configurer;
import org.springaicommunity.mcp.security.client.sync.oauth2.McpOAuth2AuthorizedClientManager;
import org.springaicommunity.mcp.security.client.sync.oauth2.http.client.OAuth2HttpClientTransportCustomizer;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpClientRegistrationRepository;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.cimd.CimdMcpOAuth2ClientManager;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.dcr.DcrMcpOAuth2ClientManager;
import org.springaicommunity.mcp.security.conformance.legacy.client.ConformanceSpringClientApplication.ServerUrl;
import org.springaicommunity.mcp.security.conformance.legacy.client.condition.ConditionalOnScenario;
import org.springaicommunity.mcp.security.conformance.legacy.client.scenario.DefaultScenario;
import org.springaicommunity.mcp.security.conformance.legacy.client.scenario.PreRegisteredClient;

import org.springframework.ai.mcp.customizer.McpClientCustomizer;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.web.server.servlet.context.ServletWebServerApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.RefreshTokenOAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@ConditionalOnScenario(excluded = "auth/client-credentials-basic")
public class DefaultConfiguration {

	private final String TEST_CLIENT_ID_URL = "https://conformance-test.local/client-metadata.json";

	@Bean
	DefaultScenario defaultScenario(ServletWebServerApplicationContext serverCtx,
			McpClientCustomizer<HttpClientStreamableHttpTransport.Builder> transportCustomizer) {
		return new DefaultScenario(serverCtx, transportCustomizer);
	}

	/**
	 * Runs before the scenario. The registration ID is the name of the transport.
	 */
	@Bean
	@Order(Ordered.HIGHEST_PRECEDENCE)
	@ConditionalOnScenario(included = "auth/pre-registration")
	ApplicationRunner preRegisterClient(PreRegisteredClient preRegisteredClient, ServerUrl serverUrl) {
		return args -> preRegisteredClient.save(DefaultScenario.TRANSPORT_NAME, serverUrl.value(),
				AuthorizationGrantType.AUTHORIZATION_CODE);
	}

	@Bean
	McpClientCustomizer<HttpClientStreamableHttpTransport.Builder> transportCustomizer(
			OAuth2AuthorizedClientService authorizedClientService,
			McpClientRegistrationRepository clientRegistrationRepository, DcrMcpOAuth2ClientManager dcrClientManager,
			CimdMcpOAuth2ClientManager cimdClientManager, @Value("${mcp.conformance.scenario}") String scenario) {
		var authorizedClientManager = new McpOAuth2AuthorizedClientManager(clientRegistrationRepository,
				authorizedClientService, new RefreshTokenOAuth2AuthorizedClientProvider());
		if (scenario.equals("auth/basic-cimd")) {
			// Hardcode the client_id
			cimdClientManager.setClientRegistrationCustomizer(cr -> cr.clientId(TEST_CLIENT_ID_URL));
			return new OAuth2HttpClientTransportCustomizer(authorizedClientManager, clientRegistrationRepository,
					cimdClientManager);
		}
		return new OAuth2HttpClientTransportCustomizer(authorizedClientManager, clientRegistrationRepository,
				dcrClientManager);
	}

	@Bean
	SecurityFilterChain securityFilterChain(HttpSecurity http) {
		return http.authorizeHttpRequests(authz -> authz.anyRequest().permitAll())
			.with(new McpClientOAuth2Configurer(), mcp -> mcp.cimd(true))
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

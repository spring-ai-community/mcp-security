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

package org.springaicommunity.mcp.security.conformance.modern.client.scenario;

import java.util.Map;

import io.modelcontextprotocol.modern.McpSchema.Implementation;
import io.modelcontextprotocol.modern.client.McpClient;
import io.modelcontextprotocol.modern.client.transport.HttpClientMcpTransport;
import io.modelcontextprotocol.modern.client.transport.McpHttpRequestCustomizer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springaicommunity.mcp.security.conformance.modern.client.PreRegisteredClient;

import org.springframework.http.HttpHeaders;
import org.springframework.security.oauth2.client.OAuth2AuthorizeRequest;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.util.Assert;

import static org.springaicommunity.mcp.security.conformance.modern.client.ConformanceClientApplication.REGISTRATION_ID;

/**
 * The client presents a JWT to the authorization server, with the {@code jwt-bearer}
 * grant. The {@link OAuth2AuthorizedClientManager} obtains the JWT.
 */
public class JwtBearerScenario implements Scenario {

	private static final Logger log = LoggerFactory.getLogger(JwtBearerScenario.class);

	private final PreRegisteredClient preRegisteredClient;

	private final ClientAuthenticationMethod authenticationMethod;

	private final OAuth2AuthorizedClientManager authorizedClientManager;

	public JwtBearerScenario(PreRegisteredClient preRegisteredClient, ClientAuthenticationMethod authenticationMethod,
			OAuth2AuthorizedClientManager authorizedClientManager) {
		this.preRegisteredClient = preRegisteredClient;
		this.authenticationMethod = authenticationMethod;
		this.authorizedClientManager = authorizedClientManager;
	}

	@Override
	public void execute(String serverUrl) {
		log.info("Executing JwtBearerScenario");
		this.preRegisteredClient.save(REGISTRATION_ID, serverUrl, AuthorizationGrantType.JWT_BEARER,
				this.authenticationMethod);

		// There is a single assertion, so a fixed principal keys the authorized client.
		var authorizeRequest = OAuth2AuthorizeRequest.withClientRegistrationId(REGISTRATION_ID)
			.principal("conformance-client")
			.build();
		McpHttpRequestCustomizer.Sync customizer = (request, headers, transportContext) -> {
			var authorizedClient = this.authorizedClientManager.authorize(authorizeRequest);
			Assert.state(authorizedClient != null, "jwt-bearer authorization not supported");
			headers.set(HttpHeaders.AUTHORIZATION, "Bearer " + authorizedClient.getAccessToken().getTokenValue());
		};
		var transport = HttpClientMcpTransport.builder(serverUrl)
			.requestCustomizer(McpHttpRequestCustomizer.fromSync(customizer))
			.build();
		var client = McpClient.sync(transport)
			.clientInfo(Implementation.builder("test-client", "1.0.0").build())
			.build();

		for (var tool : client.listTools().list().tools()) {
			client.tool(tool).arguments(Map.of()).call();
		}
	}

}

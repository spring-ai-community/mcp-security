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

package org.springaicommunity.mcp.security.conformance.legacy.client.scenario;

import java.time.Duration;

import io.modelcontextprotocol.client.McpClient;
import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import io.modelcontextprotocol.spec.McpSchema;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springaicommunity.mcp.security.client.sync.AuthenticationMcpTransportContextProvider;
import org.springaicommunity.mcp.security.client.sync.oauth2.http.client.OAuth2ClientCredentialsSyncHttpRequestCustomizer;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpClientRegistrationRepository;
import org.springaicommunity.mcp.security.conformance.legacy.client.PreRegisteredClient;
import org.springframework.security.oauth2.client.AuthorizedClientServiceOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.core.AuthorizationGrantType;

import static org.springaicommunity.mcp.security.conformance.legacy.client.ConformanceSpringClientApplication.REGISTRATION_ID;

public class ClientCredentialsScenario implements Scenario {

	private static final Logger log = LoggerFactory.getLogger(ClientCredentialsScenario.class);

	private final PreRegisteredClient preRegisteredClient;

	private final AuthorizedClientServiceOAuth2AuthorizedClientManager authorizedClientManager;

	public ClientCredentialsScenario(McpClientRegistrationRepository clientRegistrationRepository,
			PreRegisteredClient preRegisteredClient, OAuth2AuthorizedClientService authorizedClientService) {
		this.preRegisteredClient = preRegisteredClient;
		this.authorizedClientManager = new AuthorizedClientServiceOAuth2AuthorizedClientManager(
				clientRegistrationRepository, authorizedClientService);
	}

	@Override
	public void execute(String serverUrl) {
		log.info("Executing ClientCredentialsScenario");

		this.preRegisteredClient.save(REGISTRATION_ID, serverUrl, AuthorizationGrantType.CLIENT_CREDENTIALS);

		var customizer = new OAuth2ClientCredentialsSyncHttpRequestCustomizer(authorizedClientManager, REGISTRATION_ID);
		HttpClientStreamableHttpTransport transport = HttpClientStreamableHttpTransport.builder(serverUrl)
			.addHttpRequestCustomizer(customizer)
			.build();

		var client = McpClient.sync(transport)
			.transportContextProvider(new AuthenticationMcpTransportContextProvider())
			.clientInfo(McpSchema.Implementation.builder("test-client", "1.0.0").build())
			.requestTimeout(Duration.ofSeconds(30))
			.build();

		try {
			// Initialize client
			client.initialize();

			System.out.println("Successfully connected to MCP server");
		}
		finally {
			// Close the client (which will close the transport)
			client.close();

			System.out.println("Connection closed successfully");
		}
	}

}

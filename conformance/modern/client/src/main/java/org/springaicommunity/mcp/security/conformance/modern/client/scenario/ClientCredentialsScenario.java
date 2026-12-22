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
import org.springaicommunity.mcp.security.client.sync.oauth2.http.client.modern.OAuth2ClientCredentialsRequestCustomizer;
import org.springaicommunity.mcp.security.conformance.modern.client.PreRegisteredClient;

import org.springframework.security.oauth2.client.AuthorizedClientServiceOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;

import static org.springaicommunity.mcp.security.conformance.modern.client.ConformanceClientApplication.REGISTRATION_ID;

/**
 * The client gets its own token, with the client credentials grant and no user.
 */
public class ClientCredentialsScenario implements Scenario {

	private static final Logger log = LoggerFactory.getLogger(ClientCredentialsScenario.class);

	private final PreRegisteredClient preRegisteredClient;

	private final ClientAuthenticationMethod authenticationMethod;

	private final AuthorizedClientServiceOAuth2AuthorizedClientManager authorizedClientManager;

	public ClientCredentialsScenario(PreRegisteredClient preRegisteredClient,
			ClientAuthenticationMethod authenticationMethod,
			AuthorizedClientServiceOAuth2AuthorizedClientManager authorizedClientManager) {
		this.preRegisteredClient = preRegisteredClient;
		this.authenticationMethod = authenticationMethod;
		this.authorizedClientManager = authorizedClientManager;
	}

	@Override
	public void execute(String serverUrl) {
		log.info("Executing ClientCredentialsScenario");
		this.preRegisteredClient.save(REGISTRATION_ID, serverUrl, AuthorizationGrantType.CLIENT_CREDENTIALS,
				this.authenticationMethod);

		var customizer = new OAuth2ClientCredentialsRequestCustomizer(this.authorizedClientManager, REGISTRATION_ID);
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

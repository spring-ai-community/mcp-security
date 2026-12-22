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

import org.springaicommunity.mcp.security.client.sync.oauth2.metadata.McpMetadataDiscoveryService;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpClientRegistrationRepository;
import tools.jackson.databind.PropertyNamingStrategies;
import tools.jackson.databind.annotation.JsonNaming;
import tools.jackson.databind.json.JsonMapper;

import org.springframework.security.oauth2.client.registration.ClientRegistrations;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.util.Assert;

/**
 * The client registered ahead of time with the authorization server, with the ID and
 * secret in {@code MCP_CONFORMANCE_CONTEXT}.
 */
public class PreRegisteredClient {

	private final McpClientRegistrationRepository clientRegistrationRepository;

	private final McpMetadataDiscoveryService mcpMetadataDiscovery;

	public PreRegisteredClient(McpClientRegistrationRepository clientRegistrationRepository,
			McpMetadataDiscoveryService mcpMetadataDiscovery) {
		this.clientRegistrationRepository = clientRegistrationRepository;
		this.mcpMetadataDiscovery = mcpMetadataDiscovery;
	}

	public void save(String registrationId, String mcpServerUrl, AuthorizationGrantType grantType) {
		var credentials = readCredentials();
		var resourceMetadata = this.mcpMetadataDiscovery.getMcpMetadata(mcpServerUrl).protectedResourceMetadata();
		var authorizationServers = resourceMetadata.authorizationServers();
		Assert.notEmpty(authorizationServers, "The MCP server must have an authorization server");
		var registration = ClientRegistrations.fromIssuerLocation(authorizationServers.get(0))
			.registrationId(registrationId)
			.clientId(credentials.clientId())
			.clientSecret(credentials.clientSecret())
			.authorizationGrantType(grantType)
			.build();
		this.clientRegistrationRepository.save(registration, resourceMetadata.resource());
	}

	private static Credentials readCredentials() {
		String context = System.getenv("MCP_CONFORMANCE_CONTEXT");
		Assert.hasText(context, "MCP_CONFORMANCE_CONTEXT environment variable is not set");
		return JsonMapper.shared().readValue(context, Credentials.class);
	}

	@JsonNaming(PropertyNamingStrategies.SnakeCaseStrategy.class)
	private record Credentials(String clientId, String clientSecret) {

	}

}

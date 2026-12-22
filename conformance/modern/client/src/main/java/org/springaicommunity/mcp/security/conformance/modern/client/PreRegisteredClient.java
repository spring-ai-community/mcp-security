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

package org.springaicommunity.mcp.security.conformance.modern.client;

import java.util.Collection;
import java.util.List;

import org.springaicommunity.mcp.security.client.sync.oauth2.metadata.McpMetadataDiscoveryService;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpClientRegistrationRepository;

import org.springframework.security.oauth2.client.registration.ClientRegistrations;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.util.Assert;
import org.springframework.util.StringUtils;

/**
 * The client registered ahead of time with the authorization server, with the ID, and the
 * secret if any, in the {@link ConformanceContext}.
 */
public class PreRegisteredClient {

	private final McpClientRegistrationRepository clientRegistrationRepository;

	private final McpMetadataDiscoveryService mcpMetadataDiscovery;

	private final ConformanceContext conformanceContext;

	public PreRegisteredClient(McpClientRegistrationRepository clientRegistrationRepository,
			McpMetadataDiscoveryService mcpMetadataDiscovery, ConformanceContext conformanceContext) {
		this.clientRegistrationRepository = clientRegistrationRepository;
		this.mcpMetadataDiscovery = mcpMetadataDiscovery;
		this.conformanceContext = conformanceContext;
	}

	public void save(String registrationId, String mcpServerUrl, AuthorizationGrantType grantType,
			ClientAuthenticationMethod authenticationMethod) {
		var metadata = this.mcpMetadataDiscovery.getMcpMetadata(mcpServerUrl);
		var resourceMetadata = metadata.protectedResourceMetadata();
		var authorizationServers = resourceMetadata.authorizationServers();
		Assert.notEmpty(authorizationServers, "The MCP server must have an authorization server");

		Collection<String> scopes = List.of();
		var challenge = metadata.wwwAuthenticateParameters();
		if (challenge != null && StringUtils.hasText(challenge.getScope())) {
			scopes = List.of(challenge.getScope().split(" "));
		}
		else if (resourceMetadata.scopesSupported() != null) {
			scopes = resourceMetadata.scopesSupported();
		}

		var registration = ClientRegistrations.fromIssuerLocation(authorizationServers.get(0))
			.registrationId(registrationId)
			.clientId(this.conformanceContext.required("client_id"))
			.clientAuthenticationMethod(authenticationMethod)
			.authorizationGrantType(grantType)
			.scope(scopes);
		if (ClientAuthenticationMethod.CLIENT_SECRET_BASIC.equals(authenticationMethod)) {
			registration.clientSecret(this.conformanceContext.required("client_secret"));
		}
		this.clientRegistrationRepository.save(registration.build(), resourceMetadata.resource());
	}

}

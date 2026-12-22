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

import java.util.Map;
import java.util.function.Function;

import org.springaicommunity.mcp.security.client.sync.oauth2.McpOAuth2AuthorizedClientManager;
import org.springaicommunity.mcp.security.client.sync.oauth2.McpResourceParametersConverter;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpClientRegistrationRepository;
import org.springaicommunity.mcp.security.conformance.modern.client.ConformanceContext;
import org.springaicommunity.mcp.security.conformance.modern.client.condition.ConditionalOnScenario;
import org.springaicommunity.mcp.security.conformance.modern.client.scenario.JwtBearerScenario;
import org.springaicommunity.mcp.security.conformance.modern.client.PreRegisteredClient;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.client.JwtBearerOAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.OAuth2AuthorizationContext;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.endpoint.JwtBearerGrantRequest;
import org.springframework.security.oauth2.client.endpoint.RestClientJwtBearerTokenResponseClient;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.util.Assert;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.client.RestClient;

@Configuration
@ConditionalOnScenario(included = { "auth/wif-jwt-bearer", "auth/enterprise-managed-authorization" })
public class JwtBearerConfiguration {

	private final McpClientRegistrationRepository clientRegistrationRepository;

	private final OAuth2AuthorizedClientService authorizedClientService;

	public JwtBearerConfiguration(McpClientRegistrationRepository clientRegistrationRepository,
			OAuth2AuthorizedClientService authorizedClientService) {
		this.clientRegistrationRepository = clientRegistrationRepository;
		this.authorizedClientService = authorizedClientService;
	}

	/**
	 * Workload identity federation: the assertion comes from the workload's identity
	 * provider, and the client does not authenticate.
	 */
	@Bean
	@ConditionalOnScenario(included = "auth/wif-jwt-bearer")
	JwtBearerScenario workloadIdentityScenario(PreRegisteredClient preRegisteredClient,
			ConformanceContext conformanceContext) {
		var assertion = assertion(conformanceContext.required("valid_jwt"));
		return new JwtBearerScenario(preRegisteredClient, ClientAuthenticationMethod.NONE,
				authorizedClientManager(authorizationContext -> assertion));
	}

	@Bean
	@ConditionalOnScenario(included = "auth/enterprise-managed-authorization")
	JwtBearerScenario enterpriseManagedScenario(PreRegisteredClient preRegisteredClient,
			ConformanceContext conformanceContext) {
		return new JwtBearerScenario(preRegisteredClient, ClientAuthenticationMethod.CLIENT_SECRET_BASIC,
				authorizedClientManager(authorizationContext -> exchangeForIdJag(
						authorizationContext.getClientRegistration(), conformanceContext)));
	}

	private OAuth2AuthorizedClientManager authorizedClientManager(
			Function<OAuth2AuthorizationContext, Jwt> assertionResolver) {
		var tokenResponseClient = new RestClientJwtBearerTokenResponseClient();
		tokenResponseClient.addParametersConverter(
				new McpResourceParametersConverter<JwtBearerGrantRequest>(this.clientRegistrationRepository));
		var provider = new JwtBearerOAuth2AuthorizedClientProvider();
		provider.setAccessTokenResponseClient(tokenResponseClient);
		provider.setJwtAssertionResolver(assertionResolver);
		return new McpOAuth2AuthorizedClientManager(this.clientRegistrationRepository, this.authorizedClientService,
				provider);
	}

	/**
	 * Exchanges the user's ID token at the enterprise identity provider for an ID-JAG
	 * (RFC 8693), the assertion for the MCP server's authorization server.
	 */
	private Jwt exchangeForIdJag(ClientRegistration registration, ConformanceContext conformanceContext) {
		MultiValueMap<String, String> exchange = new LinkedMultiValueMap<>();
		exchange.add("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange");
		exchange.add("subject_token", conformanceContext.required("idp_id_token"));
		exchange.add("subject_token_type", "urn:ietf:params:oauth:token-type:id_token");
		exchange.add("requested_token_type", "urn:ietf:params:oauth:token-type:id-jag");
		exchange.add("audience", registration.getProviderDetails().getIssuerUri());
		exchange.add("resource",
				this.clientRegistrationRepository.findResourceIdByRegistrationId(registration.getRegistrationId()));
		exchange.add("client_id", conformanceContext.required("idp_client_id"));
		var response = RestClient.create()
			.post()
			.uri(conformanceContext.required("idp_token_endpoint"))
			// Without a content type, RestClient sends a MultiValueMap as
			// multipart/form-data. Token endpoints expect a form (RFC 6749).
			.contentType(MediaType.APPLICATION_FORM_URLENCODED)
			.body(exchange)
			.retrieve()
			.body(new ParameterizedTypeReference<Map<String, Object>>() {
			});
		Assert.state(response != null && response.get("access_token") instanceof String,
				"The identity provider must return an ID-JAG");
		return assertion((String) response.get("access_token"));
	}

	private static Jwt assertion(String tokenValue) {
		return Jwt.withTokenValue(tokenValue).header("alg", "ES256").claim("sub", "assertion").build();
	}

}

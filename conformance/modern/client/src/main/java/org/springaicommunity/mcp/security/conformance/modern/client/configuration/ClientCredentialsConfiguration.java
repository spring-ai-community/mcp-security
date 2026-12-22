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

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.interfaces.ECPrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.UUID;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.springaicommunity.mcp.security.client.sync.oauth2.McpResourceParametersConverter;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpClientRegistrationRepository;
import org.springaicommunity.mcp.security.conformance.modern.client.ConformanceContext;
import org.springaicommunity.mcp.security.conformance.modern.client.condition.ConditionalOnScenario;
import org.springaicommunity.mcp.security.conformance.modern.client.scenario.ClientCredentialsScenario;
import org.springaicommunity.mcp.security.conformance.modern.client.PreRegisteredClient;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.client.AuthorizedClientServiceOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientProviderBuilder;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.endpoint.OAuth2ClientCredentialsGrantRequest;
import org.springframework.security.oauth2.client.endpoint.RestClientClientCredentialsTokenResponseClient;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;

@Configuration
@ConditionalOnScenario(included = { "auth/client-credentials-basic", "auth/client-credentials-jwt" })
public class ClientCredentialsConfiguration {

	private final McpClientRegistrationRepository clientRegistrationRepository;

	private final OAuth2AuthorizedClientService authorizedClientService;

	public ClientCredentialsConfiguration(McpClientRegistrationRepository clientRegistrationRepository,
			OAuth2AuthorizedClientService authorizedClientService) {
		this.clientRegistrationRepository = clientRegistrationRepository;
		this.authorizedClientService = authorizedClientService;
	}

	@Bean
	@ConditionalOnScenario(included = "auth/client-credentials-basic")
	ClientCredentialsScenario clientSecretScenario(PreRegisteredClient preRegisteredClient) {
		return new ClientCredentialsScenario(preRegisteredClient, ClientAuthenticationMethod.CLIENT_SECRET_BASIC,
				authorizedClientManager(tokenResponseClient()));
	}

	@Bean
	@ConditionalOnScenario(included = "auth/client-credentials-jwt")
	ClientCredentialsScenario privateKeyJwtScenario(PreRegisteredClient preRegisteredClient,
			ConformanceContext conformanceContext) {
		var privateKey = privateKey(conformanceContext.required("private_key_pem"));
		var tokenResponseClient = tokenResponseClient();
		tokenResponseClient.addParametersConverter(grantRequest -> {
			MultiValueMap<String, String> parameters = new LinkedMultiValueMap<>();
			parameters.add("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
			parameters.add("client_assertion", clientAssertion(grantRequest.getClientRegistration(), privateKey));
			return parameters;
		});
		return new ClientCredentialsScenario(preRegisteredClient, ClientAuthenticationMethod.PRIVATE_KEY_JWT,
				authorizedClientManager(tokenResponseClient));
	}

	private RestClientClientCredentialsTokenResponseClient tokenResponseClient() {
		var tokenResponseClient = new RestClientClientCredentialsTokenResponseClient();
		tokenResponseClient
			.addParametersConverter(new McpResourceParametersConverter<OAuth2ClientCredentialsGrantRequest>(
					this.clientRegistrationRepository));
		return tokenResponseClient;
	}

	/**
	 * Not an {@code McpOAuth2AuthorizedClientManager}: the client credentials customizer
	 * only accepts this type.
	 */
	private AuthorizedClientServiceOAuth2AuthorizedClientManager authorizedClientManager(
			RestClientClientCredentialsTokenResponseClient tokenResponseClient) {
		var authorizedClientManager = new AuthorizedClientServiceOAuth2AuthorizedClientManager(
				this.clientRegistrationRepository, this.authorizedClientService);
		authorizedClientManager.setAuthorizedClientProvider(OAuth2AuthorizedClientProviderBuilder.builder()
			.clientCredentials(clientCredentials -> clientCredentials.accessTokenResponseClient(tokenResponseClient))
			.build());
		return authorizedClientManager;
	}

	private static ECPrivateKey privateKey(String pem) {
		var base64 = pem.replaceAll("-----[A-Z ]+-----", "").replaceAll("\\s", "");
		try {
			return (ECPrivateKey) KeyFactory.getInstance("EC")
				.generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(base64)));
		}
		catch (GeneralSecurityException ex) {
			throw new IllegalArgumentException("Cannot read the private key", ex);
		}
	}

	/**
	 * A {@code private_key_jwt} assertion whose audience is the authorization server's
	 * issuer.
	 */
	private static String clientAssertion(ClientRegistration registration, ECPrivateKey privateKey) {
		var now = Instant.now();
		var claims = new JWTClaimsSet.Builder().issuer(registration.getClientId())
			.subject(registration.getClientId())
			.audience(registration.getProviderDetails().getIssuerUri())
			.jwtID(UUID.randomUUID().toString())
			.issueTime(Date.from(now))
			.expirationTime(Date.from(now.plusSeconds(60)))
			.build();
		var jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.ES256), claims);
		try {
			jwt.sign(new ECDSASigner(privateKey));
		}
		catch (JOSEException ex) {
			throw new IllegalStateException("Cannot sign the client assertion", ex);
		}
		return jwt.serialize();
	}

}

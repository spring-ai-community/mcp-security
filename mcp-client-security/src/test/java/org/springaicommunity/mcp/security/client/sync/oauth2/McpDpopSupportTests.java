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

package org.springaicommunity.mcp.security.client.sync.oauth2;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;

import org.springframework.security.oauth2.client.endpoint.OAuth2AuthorizationCodeGrantRequest;
import org.springframework.security.oauth2.client.endpoint.OAuth2RefreshTokenGrantRequest;
import org.springframework.security.oauth2.client.endpoint.RestClientAuthorizationCodeTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.RestClientRefreshTokenTokenResponseClient;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationExchange;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationResponse;

import static org.assertj.core.api.Assertions.assertThat;

class McpDpopSupportTests {

	@Test
	void retriesCodeExchangeAndReusesKeyAndNonceForRefresh() throws Exception {
		var proofs = new CopyOnWriteArrayList<String>();
		var bodies = new CopyOnWriteArrayList<String>();
		var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		server.createContext("/token", exchange -> {
			try {
				proofs.add(exchange.getRequestHeaders().getFirst(McpDpopSupport.PROOF_HEADER));
				bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
				boolean challenge = proofs.size() == 1;
				String body = challenge ? """
						{"error":"use_dpop_nonce"}
						""" : """
						{"access_token":"access","token_type":"DPoP","expires_in":300,"refresh_token":"refresh"}
						""";
				byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
				exchange.getResponseHeaders().set("Content-Type", "application/json");
				exchange.getResponseHeaders()
					.set(McpDpopSupport.NONCE_HEADER, challenge ? "challenge-nonce" : "next-nonce");
				exchange.sendResponseHeaders(challenge ? 400 : 200, bytes.length);
				exchange.getResponseBody().write(bytes);
			}
			finally {
				exchange.close();
			}
		});
		server.start();

		try {
			String tokenUri = "http://127.0.0.1:" + server.getAddress().getPort() + "/token";
			String redirectUri = "https://client.example.com/callback";
			String authorizationUri = "https://as.example.com/authorize";
			var registration = ClientRegistration.withRegistrationId("mcp")
				.clientId("client")
				.clientSecret("secret")
				.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
				.authorizationUri(authorizationUri)
				.redirectUri(redirectUri)
				.tokenUri(tokenUri)
				.build();
			var request = OAuth2AuthorizationRequest.authorizationCode()
				.clientId(registration.getClientId())
				.authorizationUri(authorizationUri)
				.redirectUri(redirectUri)
				.build();
			var response = OAuth2AuthorizationResponse.success("code").redirectUri(redirectUri).build();
			var exchange = new OAuth2AuthorizationExchange(request, response);
			var dpop = new McpDpopSupport(Set.of(registration.getRegistrationId()));
			var codeClient = dpop.tokenResponseClient(RestClientAuthorizationCodeTokenResponseClient::new);
			var token = codeClient.getTokenResponse(new OAuth2AuthorizationCodeGrantRequest(registration, exchange))
				.getAccessToken();
			assertThat(token.getTokenType()).isEqualTo(OAuth2AccessToken.TokenType.DPOP);

			var refreshClient = dpop.tokenResponseClient(RestClientRefreshTokenTokenResponseClient::new);
			var refreshed = refreshClient.getTokenResponse(new OAuth2RefreshTokenGrantRequest(registration, token,
					new OAuth2RefreshToken("refresh", Instant.now())));
			assertThat(refreshed.getAccessToken().getTokenType()).isEqualTo(OAuth2AccessToken.TokenType.DPOP);
			assertThat(bodies).hasSize(3);
			assertThat(bodies.get(0)).contains("grant_type=authorization_code").isEqualTo(bodies.get(1));
			assertThat(bodies.get(2)).contains("grant_type=refresh_token");

			var first = SignedJWT.parse(proofs.get(0));
			var retry = SignedJWT.parse(proofs.get(1));
			var refresh = SignedJWT.parse(proofs.get(2));
			var verifier = new ECDSAVerifier(first.getHeader().getJWK().toECKey());
			for (var proof : List.of(first, retry, refresh)) {
				assertThat(proof.verify(verifier)).isTrue();
				assertThat(proof.getJWTClaimsSet().getStringClaim("htm")).isEqualTo("POST");
				assertThat(proof.getJWTClaimsSet().getStringClaim("htu")).isEqualTo(tokenUri);
				assertThat(proof.getJWTClaimsSet().getStringClaim("ath")).isNull();
			}
			assertThat(first.getJWTClaimsSet().getStringClaim("nonce")).isNull();
			assertThat(retry.getJWTClaimsSet().getStringClaim("nonce")).isEqualTo("challenge-nonce");
			assertThat(refresh.getJWTClaimsSet().getStringClaim("nonce")).isEqualTo("next-nonce");
			assertThat(List.of(first.getJWTClaimsSet().getJWTID(), retry.getJWTClaimsSet().getJWTID(),
					refresh.getJWTClaimsSet().getJWTID()))
				.doesNotHaveDuplicates();
		}
		finally {
			server.stop(0);
		}
	}

}

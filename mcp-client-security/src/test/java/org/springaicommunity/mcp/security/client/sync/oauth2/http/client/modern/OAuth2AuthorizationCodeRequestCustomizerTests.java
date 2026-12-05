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

package org.springaicommunity.mcp.security.client.sync.oauth2.http.client.modern;

import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import io.modelcontextprotocol.common.McpTransportContext;
import io.modelcontextprotocol.modern.JsonRpc.JSONRPCRequest;
import io.modelcontextprotocol.modern.client.transport.HttpClientMcpTransport;
import io.modelcontextprotocol.modern.client.transport.McpHttpAuthorizationErrorHandler;
import io.modelcontextprotocol.modern.client.transport.McpHttpRequest;
import io.modelcontextprotocol.modern.client.transport.McpHttpRequestHeaders;
import io.modelcontextprotocol.modern.client.transport.McpHttpRequestCustomizer;
import io.modelcontextprotocol.modern.client.transport.McpTransportRequest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springaicommunity.mcp.security.client.sync.oauth2.McpDpopSupport;
import org.springaicommunity.mcp.security.client.sync.oauth2.http.client.common.OAuth2AuthorizationCodeAccessTokenResolver;

import org.springframework.http.HttpHeaders;
import org.springframework.security.oauth2.client.ClientAuthorizationRequiredException;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.test.util.ReflectionTestUtils;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link OAuth2AuthorizationCodeRequestCustomizer}. The token logic is tested
 * in {@code OAuth2AuthorizationCodeAccessTokenResolverTests}.
 *
 * @author Daniel Garnier-Moiroux
 */
class OAuth2AuthorizationCodeRequestCustomizerTests {

	private static final String REGISTRATION_ID = "test-registration";

	private static final McpTransportContext CONTEXT = McpTransportContext.create(Map.of("test", "context"));

	private static final McpTransportRequest TRANSPORT_REQUEST = McpTransportRequest
		.builder(new JSONRPCRequest("tools/list", 1), "2026-07-28")
		.build();

	private static final McpHttpRequest REQUEST = McpHttpRequest
		.builder(URI.create("https://mcp.example.com"), TRANSPORT_REQUEST, "{}")
		.build();

	private final OAuth2AuthorizationCodeAccessTokenResolver accessTokenResolver = mock(
			OAuth2AuthorizationCodeAccessTokenResolver.class);

	private final McpHttpRequestHeaders headers = McpHttpRequestHeaders.forRequest(TRANSPORT_REQUEST);

	private OAuth2AuthorizationCodeRequestCustomizer customizer;

	@BeforeEach
	void setUp() {
		this.customizer = new OAuth2AuthorizationCodeRequestCustomizer(mock(OAuth2AuthorizedClientManager.class),
				mock(ClientRegistrationRepository.class), REGISTRATION_ID);
		ReflectionTestUtils.setField(this.customizer, "accessTokenResolver", this.accessTokenResolver);
	}

	@Test
	void addsBearerToken() {
		when(this.accessTokenResolver.resolve(CONTEXT)).thenReturn(accessToken());

		this.customizer.customize(REQUEST, this.headers, CONTEXT);

		assertThat(this.headers.get(HttpHeaders.AUTHORIZATION)).containsExactly("Bearer test-access-token");
	}

	@Test
	void signsFreshProofOnNonceRetry() throws Exception {
		this.customizer.setDpopSupport(new McpDpopSupport(Set.of(REGISTRATION_ID)));
		when(this.accessTokenResolver.resolve(any())).thenReturn(new OAuth2AccessToken(OAuth2AccessToken.TokenType.DPOP,
				"test-access-token", Instant.now(), Instant.now().plusSeconds(300)));
		var proofs = new CopyOnWriteArrayList<String>();
		var authorization = new CopyOnWriteArrayList<String>();
		var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
		server.createContext("/mcp", exchange -> {
			try {
				exchange.getRequestBody().readAllBytes();
				proofs.add(exchange.getRequestHeaders().getFirst(McpDpopSupport.PROOF_HEADER));
				authorization.add(exchange.getRequestHeaders().getFirst(HttpHeaders.AUTHORIZATION));
				if (proofs.size() == 1) {
					exchange.getResponseHeaders().set(HttpHeaders.WWW_AUTHENTICATE, "DPoP error=\"use_dpop_nonce\"");
					exchange.getResponseHeaders().set(McpDpopSupport.NONCE_HEADER, "resource-nonce");
					exchange.sendResponseHeaders(401, -1);
				}
				else {
					byte[] body = """
							{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}
							""".getBytes(StandardCharsets.UTF_8);
					exchange.getResponseHeaders().set(HttpHeaders.CONTENT_TYPE, "application/json");
					exchange.sendResponseHeaders(200, body.length);
					exchange.getResponseBody().write(body);
				}
			}
			finally {
				exchange.close();
			}
		});
		server.start();
		String endpoint = "http://127.0.0.1:" + server.getAddress().getPort() + "/mcp";
		try {
			var transport = HttpClientMcpTransport.builder(endpoint + "?key=value")
				.requestCustomizer(McpHttpRequestCustomizer.fromSync(this.customizer))
				.authorizationErrorHandler(McpHttpAuthorizationErrorHandler.fromSync(this.customizer::handleDpopNonce))
				.build();
			assertThat(transport.exchange(TRANSPORT_REQUEST).collectList().block(Duration.ofSeconds(5))).hasSize(1);
		}
		finally {
			server.stop(0);
		}

		assertThat(authorization).containsExactly("DPoP test-access-token", "DPoP test-access-token");
		var first = SignedJWT.parse(proofs.get(0));
		var retry = SignedJWT.parse(proofs.get(1));
		assertThat(first.getJWTClaimsSet().getStringClaim("nonce")).isNull();
		var publicKey = first.getHeader().getJWK().toECKey();
		assertThat(publicKey.isPrivate()).isFalse();
		assertThat(retry.verify(new ECDSAVerifier(publicKey))).isTrue();
		assertThat(retry.getJWTClaimsSet().getJWTID()).isNotEqualTo(first.getJWTClaimsSet().getJWTID());
		assertThat(retry.getJWTClaimsSet().getStringClaim("nonce")).isEqualTo("resource-nonce");
		assertThat(retry.getJWTClaimsSet().getStringClaim("htm")).isEqualTo("POST");
		assertThat(retry.getJWTClaimsSet().getStringClaim("htu")).isEqualTo(endpoint);
		assertThat(retry.getJWTClaimsSet().getStringClaim("ath"))
			.isEqualTo("WXSA1LYsphIZPxnnP-TMOtF_C_nPwWp8v0tQZBMcSAU");
	}

	@Test
	void noToken() {
		when(this.accessTokenResolver.resolve(CONTEXT)).thenReturn(null);

		this.customizer.customize(REQUEST, this.headers, CONTEXT);

		assertThat(this.headers.get(HttpHeaders.AUTHORIZATION)).isEmpty();
	}

	@Test
	void authorizationRequired() {
		when(this.accessTokenResolver.resolve(CONTEXT))
			.thenThrow(new ClientAuthorizationRequiredException(REGISTRATION_ID));

		assertThatExceptionOfType(ClientAuthorizationRequiredException.class)
			.isThrownBy(() -> this.customizer.customize(REQUEST, this.headers, CONTEXT));
		assertThat(this.headers.get(HttpHeaders.AUTHORIZATION)).isEmpty();
	}

	@ParameterizedTest
	@ValueSource(booleans = { true, false })
	void failOnMissingClientRegistration(boolean failOnMissingClientRegistration) {
		this.customizer.setFailOnMissingClientRegistration(failOnMissingClientRegistration);

		verify(this.accessTokenResolver).setFailOnMissingClientRegistration(failOnMissingClientRegistration);
	}

	private static OAuth2AccessToken accessToken() {
		return new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "test-access-token", Instant.now(),
				Instant.now().plusSeconds(300));
	}

}

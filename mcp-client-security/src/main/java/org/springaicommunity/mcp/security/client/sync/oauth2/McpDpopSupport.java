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

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.jspecify.annotations.Nullable;

import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.http.converter.FormHttpMessageConverter;
import org.springframework.security.oauth2.client.endpoint.AbstractOAuth2AuthorizationGrantRequest;
import org.springframework.security.oauth2.client.endpoint.AbstractRestClientOAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.endpoint.OAuth2AccessTokenResponseClient;
import org.springframework.security.oauth2.client.http.OAuth2ErrorResponseErrorHandler;
import org.springframework.security.oauth2.core.OAuth2AuthorizationException;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.http.converter.OAuth2AccessTokenResponseHttpMessageConverter;
import org.springframework.util.function.SingletonSupplier;
import org.springframework.web.client.RestClient;

/**
 * Shared DPoP signing keys and nonce state for explicitly enabled MCP client
 * registrations.
 */
public final class McpDpopSupport {

	public static final String PROOF_HEADER = "DPoP";

	public static final String NONCE_HEADER = "DPoP-Nonce";

	public static final String USE_NONCE = "use_dpop_nonce";

	private final Set<String> registrationIds;

	private final Map<String, ECKey> keys = new ConcurrentHashMap<>();

	private final Map<Endpoint, String> tokenNonces = new ConcurrentHashMap<>();

	private final Map<Endpoint, String> resourceNonces = new ConcurrentHashMap<>();

	private final SingletonSupplier<JdkClientHttpRequestFactory> tokenRequestFactory = SingletonSupplier
		.of(JdkClientHttpRequestFactory::new);

	public McpDpopSupport(Set<String> registrationIds) {
		this.registrationIds = Set.copyOf(registrationIds);
	}

	public boolean isEnabled(String registrationId) {
		return this.registrationIds.contains(registrationId);
	}

	public void customizeAuthorizationRequest(OAuth2AuthorizationRequest.Builder builder) {
		String registrationId = builder.build().getAttribute(OAuth2ParameterNames.REGISTRATION_ID);
		if (registrationId == null || !isEnabled(registrationId)) {
			return;
		}
		try {
			String thumbprint = this.keys.computeIfAbsent(registrationId, McpDpopSupport::generateKey)
				.computeThumbprint()
				.toString();
			builder.additionalParameters(parameters -> parameters.put("dpop_jkt", thumbprint));
		}
		catch (JOSEException ex) {
			throw new IllegalStateException("Could not compute DPoP key thumbprint", ex);
		}
	}

	public <T extends AbstractOAuth2AuthorizationGrantRequest> OAuth2AccessTokenResponseClient<T> tokenResponseClient(
			Supplier<? extends AbstractRestClientOAuth2AccessTokenResponseClient<T>> factory) {
		var defaultClient = factory.get();
		if (this.registrationIds.isEmpty()) {
			return defaultClient;
		}
		return grant -> {
			var registration = grant.getClientRegistration();
			String id = registration.getRegistrationId();
			if (!isEnabled(id)) {
				return defaultClient.getTokenResponse(grant);
			}
			var endpoint = new Endpoint(id, targetUri(URI.create(registration.getProviderDetails().getTokenUri())));
			var nonce = new TokenNonce(this.tokenNonces.get(endpoint));
			var client = factory.get();
			var errorHandler = new OAuth2ErrorResponseErrorHandler();
			client.setRestClient(RestClient.builder()
				.requestFactory(this.tokenRequestFactory.obtain())
				.configureMessageConverters(converters -> converters.addCustomConverter(new FormHttpMessageConverter())
					.addCustomConverter(new OAuth2AccessTokenResponseHttpMessageConverter()))
				.defaultStatusHandler(HttpStatusCode::isError,
						(request, response) -> errorHandler.handleError(request.getURI(), request.getMethod(),
								response))
				.requestInterceptor((request, body, execution) -> {
					request.getHeaders()
						.set(PROOF_HEADER, proof(id, request.getMethod().name(), request.getURI(), null, nonce.value));
					var response = execution.execute(request, body);
					var status = response.getStatusCode();
					var responseNonce = readNonce(response.getHeaders().getOrEmpty(NONCE_HEADER));
					if (responseNonce != null && status.is2xxSuccessful()) {
						this.tokenNonces.put(endpoint, responseNonce);
					}
					nonce.received = status.value() == HttpStatus.BAD_REQUEST.value() ? responseNonce : null;
					return response;
				})
				.build());
			try {
				return client.getTokenResponse(grant);
			}
			catch (OAuth2AuthorizationException ex) {
				if (!USE_NONCE.equals(ex.getError().getErrorCode()) || nonce.received == null) {
					throw ex;
				}
				nonce.value = nonce.received;
				this.tokenNonces.put(endpoint, nonce.received);
				return client.getTokenResponse(grant);
			}
		};
	}

	public String resourceProof(String registrationId, String method, URI uri, String accessToken) {
		return proof(registrationId, method, uri, accessToken,
				this.resourceNonces.get(new Endpoint(registrationId, targetUri(uri))));
	}

	public void rememberResourceNonce(String registrationId, URI uri, String nonce) {
		this.resourceNonces.put(new Endpoint(registrationId, targetUri(uri)), nonce);
	}

	public static @Nullable String readNonce(List<String> values) {
		if (values.size() != 1) {
			return null;
		}
		String value = values.get(0);
		return !value.isEmpty()
				&& value.chars().allMatch(c -> c == 0x21 || c >= 0x23 && c <= 0x5B || c >= 0x5D && c <= 0x7E) ? value
						: null;
	}

	private String proof(String registrationId, String method, URI uri, @Nullable String accessToken,
			@Nullable String nonce) {
		ECKey key = this.keys.computeIfAbsent(registrationId, McpDpopSupport::generateKey);
		var claims = new JWTClaimsSet.Builder().jwtID(UUID.randomUUID().toString())
			.issueTime(Date.from(Instant.now()))
			.claim("htm", method)
			.claim("htu", targetUri(uri));
		if (accessToken != null) {
			claims.claim("ath", hash(accessToken));
		}
		if (nonce != null) {
			claims.claim("nonce", nonce);
		}
		var header = new JWSHeader.Builder(JWSAlgorithm.ES256).type(new JOSEObjectType("dpop+jwt"))
			.jwk(key.toPublicJWK())
			.build();
		var jwt = new SignedJWT(header, claims.build());
		try {
			jwt.sign(new ECDSASigner(key));
			return jwt.serialize();
		}
		catch (JOSEException ex) {
			throw new IllegalStateException("Could not sign DPoP proof", ex);
		}
	}

	private static ECKey generateKey(String registrationId) {
		try {
			return new ECKeyGenerator(Curve.P_256).generate();
		}
		catch (JOSEException ex) {
			throw new IllegalStateException("Could not generate DPoP key for " + registrationId, ex);
		}
	}

	private static String hash(String accessToken) {
		try {
			return Base64URL
				.encode(MessageDigest.getInstance("SHA-256").digest(accessToken.getBytes(StandardCharsets.US_ASCII)))
				.toString();
		}
		catch (NoSuchAlgorithmException ex) {
			throw new IllegalStateException("SHA-256 is unavailable", ex);
		}
	}

	private static String targetUri(URI uri) {
		String path = uri.getRawPath();
		return uri.getScheme() + "://" + uri.getRawAuthority() + (path.isEmpty() ? "/" : path);
	}

	private record Endpoint(String registrationId, String uri) {
	}

	private static final class TokenNonce {

		private @Nullable String value;

		private @Nullable String received;

		private TokenNonce(@Nullable String value) {
			this.value = value;
		}

	}

}

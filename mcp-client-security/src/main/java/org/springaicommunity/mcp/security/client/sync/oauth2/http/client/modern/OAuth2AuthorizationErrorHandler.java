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

import io.modelcontextprotocol.common.McpTransportContext;
import io.modelcontextprotocol.modern.client.transport.McpHttpAuthorizationErrorHandler;
import io.modelcontextprotocol.modern.client.transport.McpHttpRequest;
import io.modelcontextprotocol.modern.client.transport.McpHttpResponseInfo;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springaicommunity.mcp.security.client.sync.AuthenticationMcpTransportContextProvider;
import org.springaicommunity.mcp.security.client.sync.oauth2.AuthorizationRetryFilter;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.ClientAlreadyExistsException;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.ClientRegistrationNotSupportedException;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpOAuth2ClientManager;

import org.springframework.http.HttpStatus;
import org.springframework.security.oauth2.client.ClientAuthorizationRequiredException;
import org.springframework.util.Assert;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.springframework.web.util.UriComponentsBuilder;

/**
 * Handles {@code 401} and {@code 403} answers of an MCP server for a modern client,
 * through an {@link McpOAuth2ClientManager}.
 * <ul>
 * <li>On a {@code 401}, it obtains a client from the manager, then throws
 * {@link ClientAuthorizationRequiredException}. When the client already exists, the
 * access token was rejected, for example because it expired or was revoked: it throws
 * {@link ClientAuthorizationRequiredException} so that the user authorizes the client
 * again. If the server rejects the resumed request after reauthorization, it returns
 * {@code false}. When the manager does not support the authorization server, or the base
 * URL cannot be resolved, it returns {@code false}.</li>
 * <li>On a {@code 403} with {@code insufficient_scope}, it adds the scopes to the
 * registration, then throws {@link ClientAuthorizationRequiredException}. Without new
 * scopes, it returns {@code false}.</li>
 * </ul>
 * {@link ClientAuthorizationRequiredException} reaches the caller of the MCP client
 * unwrapped. When the handler returns {@code false}, the request fails with the
 * transport's {@code McpHttpStatusException}.
 * <p>
 * To use a Client ID Metadata Document when the authorization server supports it, and
 * Dynamic Client Registration otherwise, as the MCP specification recommends, use a
 * {@link org.springaicommunity.mcp.security.client.sync.oauth2.registration.DelegatingMcpOAuth2ClientManager}.
 * <p>
 * Registration blocks, so set it through
 * {@link McpHttpAuthorizationErrorHandler#fromSync}:
 *
 * <pre>
 * HttpClientMcpTransport.builder(serverUrl)
 *     .authorizationErrorHandler(McpHttpAuthorizationErrorHandler.fromSync(handler))
 *     .build();
 * </pre>
 * <p>
 * The server URI is the request's. The base URL of the application, used for the redirect
 * URI and the CIMD {@code client_id}, is the one set with {@link #setBaseUrl(String)}.
 * When it is not set, it comes from the servlet request in the transport context, as put
 * there by {@link AuthenticationMcpTransportContextProvider}.
 *
 * @author Daniel Garnier-Moiroux
 */
public class OAuth2AuthorizationErrorHandler implements McpHttpAuthorizationErrorHandler.Sync {

	private static final Logger log = LoggerFactory.getLogger(OAuth2AuthorizationErrorHandler.class);

	private final McpOAuth2ClientManager clientManager;

	private final String registrationId;

	private @Nullable String baseUrl;

	/**
	 * @param clientManager the client manager
	 * @param registrationId the client registration ID
	 */
	public OAuth2AuthorizationErrorHandler(McpOAuth2ClientManager clientManager, String registrationId) {
		Assert.notNull(clientManager, "clientManager cannot be null");
		Assert.hasText(registrationId, "registrationId cannot be empty");
		this.clientManager = clientManager;
		this.registrationId = registrationId;
	}

	/**
	 * Set the base URL of the application, for example {@code https://app.example.com} or
	 * {@code https://example.com/app}. It is used to build the redirect URI for any
	 * DCR/CIMD client created on HTTP 401. If this is not set, the base URL is inferred
	 * from the incoming request.
	 * <p>
	 * With CIMD, this must match the base URL used to construct the {@code client_id}.
	 * @param baseUrl the base URL of the application
	 */
	public void setBaseUrl(String baseUrl) {
		Assert.hasText(baseUrl, "baseUrl must not be empty");
		this.baseUrl = baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
	}

	@Override
	public boolean handle(McpHttpRequest request, McpHttpResponseInfo response, McpTransportContext context) {
		var wwwAuthenticateHeader = response.headers().firstValue("www-authenticate").orElse(null);
		if (wwwAuthenticateHeader == null) {
			log.debug("No WWW-Authenticate header on {} for {}, cannot handle it", response, request);
			return false;
		}
		if (response.statusCode() == HttpStatus.UNAUTHORIZED.value()) {
			return handleUnauthorized(request.uri().toString(), wwwAuthenticateHeader, context);
		}
		if (response.statusCode() == HttpStatus.FORBIDDEN.value()) {
			return handleForbidden(wwwAuthenticateHeader);
		}
		return false;
	}

	private boolean handleUnauthorized(String serverUrl, String wwwAuthenticateHeader, McpTransportContext context) {
		log.debug("Handling 401 for client [{}]", this.registrationId);
		var baseUrl = resolveBaseUrl(context);
		if (baseUrl == null) {
			log.debug("Could not determine the base URL for client [{}], not handling the 401", this.registrationId);
			return false;
		}
		try {
			this.clientManager.registerClient(this.registrationId, serverUrl, wwwAuthenticateHeader, baseUrl);
		}
		catch (ClientAlreadyExistsException ex) {
			var requestAttributes = AuthenticationMcpTransportContextProvider.getRequestAttributes(context);
			if (requestAttributes != null
					&& !AuthorizationRetryFilter.allowRetry(requestAttributes.getRequest(), this.registrationId)) {
				log.debug("Client [{}] was already reauthorized for this request", this.registrationId);
				return false;
			}
			// The access token was rejected: expired, revoked, ...
			log.debug("Client [{}] already exists, the user must authorize it again", this.registrationId);
			throw new ClientAuthorizationRequiredException(this.registrationId);
		}
		catch (ClientRegistrationNotSupportedException ex) {
			log.debug("Client [{}] not registered for MCP server at {}: {}", this.registrationId, serverUrl,
					ex.getMessage());
			return false;
		}
		log.debug("Client [{}] registered, the user must authorize it", this.registrationId);
		throw new ClientAuthorizationRequiredException(this.registrationId);
	}

	private boolean handleForbidden(String wwwAuthenticateHeader) {
		log.debug("Handling 403 for client [{}]", this.registrationId);
		if (this.clientManager.updateScopes(this.registrationId, wwwAuthenticateHeader)) {
			log.debug("Client [{}] scopes updated, the user must authorize it again", this.registrationId);
			throw new ClientAuthorizationRequiredException(this.registrationId);
		}
		return false;
	}

	private @Nullable String resolveBaseUrl(McpTransportContext context) {
		if (this.baseUrl != null) {
			log.debug("Using configured base URL [{}]", this.baseUrl);
			return this.baseUrl;
		}
		var requestAttributes = context.get(AuthenticationMcpTransportContextProvider.REQUEST_ATTRIBUTES_KEY);
		if (requestAttributes instanceof ServletRequestAttributes servletRequestAttributes) {
			var baseUrl = UriComponentsBuilder
				.fromUriString(servletRequestAttributes.getRequest().getRequestURL().toString())
				.replacePath(servletRequestAttributes.getRequest().getContextPath())
				.toUriString();
			log.debug("Resolved base URL [{}] from servlet request", baseUrl);
			return baseUrl;
		}
		log.debug("No base URL configured and no servlet request available");
		return null;
	}

}

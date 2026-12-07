/*
 * Copyright 2025-2025 the original author or authors.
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

package org.springaicommunity.mcp.security.client.sync.oauth2.webclient;

import io.modelcontextprotocol.common.McpTransportContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springaicommunity.mcp.security.client.sync.AuthenticationMcpTransportContextProvider;
import org.springaicommunity.mcp.security.client.sync.McpOAuth2ClientContext;
import reactor.core.publisher.Mono;

import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.AuthorizedClientServiceOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.web.reactive.function.client.ServletOAuth2AuthorizedClientExchangeFilterFunction;
import org.springframework.util.Assert;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.ExchangeFilterFunction;
import org.springframework.web.reactive.function.client.ExchangeFunction;

/**
 * {@link ExchangeFilterFunction} that attaches an OAuth2 authorization-code access token,
 * sourced from the MCP transport context, to outgoing WebClient requests.
 * <p>
 * Prefer an {@link AuthorizedClientServiceOAuth2AuthorizedClientManager}, which stores
 * tokens by principal name. A {@link DefaultOAuth2AuthorizedClientManager} supports
 * anonymous users, but needs
 * {@link AuthenticationMcpTransportContextProvider#setIncludeServletRequest(boolean)}:
 * without the servlet request, no token is requested.
 *
 * @author Daniel Garnier-Moiroux
 */
public class McpOAuth2AuthorizationCodeExchangeFilterFunction implements ExchangeFilterFunction {

	private static final Logger log = LoggerFactory.getLogger(McpOAuth2AuthorizationCodeExchangeFilterFunction.class);

	private final ServletOAuth2AuthorizedClientExchangeFilterFunction delegate;

	private static final String AUTHENTICATION_ATTR_NAME = Authentication.class.getName();

	private final boolean requiresServletRequest;

	public McpOAuth2AuthorizationCodeExchangeFilterFunction(OAuth2AuthorizedClientManager clientManager,
			String clientRegistrationId) {
		this.delegate = new ServletOAuth2AuthorizedClientExchangeFilterFunction(clientManager);
		this.requiresServletRequest = clientManager instanceof DefaultOAuth2AuthorizedClientManager;
		this.delegate.setDefaultClientRegistrationId(clientRegistrationId);
	}

	@Override
	public Mono<ClientResponse> filter(ClientRequest request, ExchangeFunction next) {
		return updateRequestWithMcpTransportContext(request).flatMap(req -> this.delegate.filter(req, next))
			.switchIfEmpty(next.exchange(request));
	}

	public Mono<ClientRequest> updateRequestWithMcpTransportContext(ClientRequest request) {
		return Mono.deferContextual(ctx -> {
			var transportContext = ctx.getOrDefault(McpTransportContext.KEY, McpTransportContext.EMPTY);
			Assert.notNull(transportContext, "transportContext cannot be null");
			var clientContext = McpOAuth2ClientContext.from(transportContext);
			var authentication = (clientContext != null) ? clientContext.authentication() : null;
			var authorizeRequestAttributes = (clientContext != null) ? clientContext.authorizeRequestAttributes()
					: null;

			if (authentication == null) {
				log.debug("No authentication found: not requesting token");
				return Mono.empty();
			}
			if (authorizeRequestAttributes == null && this.requiresServletRequest) {
				log.debug("No servlet request found, required by {}: not requesting token",
						DefaultOAuth2AuthorizedClientManager.class.getSimpleName());
				return Mono.empty();
			}

			var req = ClientRequest.from(request);
			req.attributes(attrs -> {
				// The servlet request and response, see
				// AuthenticationMcpTransportContextProvider
				if (authorizeRequestAttributes != null) {
					authorizeRequestAttributes.forEach(attrs::putIfAbsent);
				}
				attrs.putIfAbsent(AUTHENTICATION_ATTR_NAME, authentication);
			});
			return Mono.just(req.build());
		});
	}

}

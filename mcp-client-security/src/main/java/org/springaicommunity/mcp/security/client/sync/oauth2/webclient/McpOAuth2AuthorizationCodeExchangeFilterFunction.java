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
 * for the user in the {@link McpOAuth2ClientContext} of the MCP transport context, to
 * outgoing WebClient requests. When there is no {@link McpOAuth2ClientContext}, for
 * example for anonymous users, the request is sent without a token.
 * <p>
 * Use an authorized manager that stores tokens by principal name, such as
 * {@link AuthorizedClientServiceOAuth2AuthorizedClientManager}. Do NOT use
 * {@link DefaultOAuth2AuthorizedClientManager} which requires a live servlet request.
 *
 * @author Daniel Garnier-Moiroux
 */
public class McpOAuth2AuthorizationCodeExchangeFilterFunction implements ExchangeFilterFunction {

	private static final Logger log = LoggerFactory.getLogger(McpOAuth2AuthorizationCodeExchangeFilterFunction.class);

	private final ServletOAuth2AuthorizedClientExchangeFilterFunction delegate;

	private static final String AUTHENTICATION_ATTR_NAME = Authentication.class.getName();

	public McpOAuth2AuthorizationCodeExchangeFilterFunction(OAuth2AuthorizedClientManager clientManager,
			String clientRegistrationId) {
		Assert.isTrue(!(clientManager instanceof DefaultOAuth2AuthorizedClientManager),
				"DefaultOAuth2AuthorizedClientManager is not supported: it requires the servlet request. Use McpOAuth2AuthorizedClientManager.");
		this.delegate = new ServletOAuth2AuthorizedClientExchangeFilterFunction(clientManager);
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

			if (clientContext == null) {
				log.debug("No authenticated user: not requesting token");
				return Mono.empty();
			}

			var req = ClientRequest.from(request)
				.attributes(attrs -> attrs.putIfAbsent(AUTHENTICATION_ATTR_NAME, clientContext.authentication()));
			return Mono.just(req.build());
		});
	}

}

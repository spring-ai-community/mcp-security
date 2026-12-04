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

package org.springaicommunity.mcp.security.server.requeststate;

import java.util.Map;

import io.modelcontextprotocol.common.McpTransportContext;
import io.modelcontextprotocol.server.McpTransportContextExtractor;
import org.jspecify.annotations.Nullable;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.util.Assert;

/**
 * An {@link McpTransportContextExtractor} that copies the current {@link Authentication}
 * from the {@link SecurityContextHolderStrategy} into the {@link McpTransportContext},
 * under {@link #AUTHENTICATION_KEY}. It can wrap another extractor and merge the two
 * contexts together.
 * <p>
 * When there is no current {@link Authentication}, it still populates
 * {@link #AUTHENTICATION_KEY}, with a marker value. This lets
 * {@link AuthenticationPrincipalExtractor} tell an unauthenticated request apart from a
 * transport that does not use this extractor, and reject the latter.
 * <p>
 * The extractor runs on the thread serving the HTTP request, so it only works with
 * servlet-based transports.
 *
 * @param <T> the type of the transport request
 * @author Daniel Garnier-Moiroux
 * @see AuthenticationPrincipalExtractor
 */
public final class AuthenticationMcpTransportContextExtractor<T> implements McpTransportContextExtractor<T> {

	/**
	 * The key of the {@link Authentication} in the {@link McpTransportContext}.
	 */
	public static final String AUTHENTICATION_KEY = Authentication.class.getName();

	/**
	 * The value under {@link #AUTHENTICATION_KEY} when there is no current
	 * {@link Authentication}.
	 */
	static final String NO_AUTHENTICATION = AUTHENTICATION_KEY + ".NONE";

	private final @Nullable McpTransportContextExtractor<T> delegate;

	private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder
		.getContextHolderStrategy();

	/**
	 * Create an extractor whose context only holds the current {@link Authentication}.
	 */
	public AuthenticationMcpTransportContextExtractor() {
		this(null);
	}

	/**
	 * Create an extractor that adds the current {@link Authentication} to the context
	 * extracted by {@code delegate}.
	 * @param delegate the extractor producing the base context, or {@code null} to start
	 * from an empty context
	 */
	public AuthenticationMcpTransportContextExtractor(@Nullable McpTransportContextExtractor<T> delegate) {
		this.delegate = delegate;
	}

	@Override
	public McpTransportContext extract(T request) {
		var authentication = this.securityContextHolderStrategy.getContext().getAuthentication();
		var transportContext = (this.delegate != null) ? this.delegate.extract(request) : McpTransportContext.EMPTY;
		Object value = (authentication != null) ? authentication : NO_AUTHENTICATION;
		if (transportContext == McpTransportContext.EMPTY) {
			return McpTransportContext.create(Map.of(AUTHENTICATION_KEY, value));
		}
		return transportContext.putAll(Map.of(AUTHENTICATION_KEY, value));
	}

	/**
	 * Sets the {@link SecurityContextHolderStrategy} to read the current
	 * {@link Authentication} from. Defaults to
	 * {@link SecurityContextHolder#getContextHolderStrategy()}.
	 * @param securityContextHolderStrategy the strategy to use
	 */
	public void setSecurityContextHolderStrategy(SecurityContextHolderStrategy securityContextHolderStrategy) {
		Assert.notNull(securityContextHolderStrategy, "securityContextHolderStrategy cannot be null");
		this.securityContextHolderStrategy = securityContextHolderStrategy;
	}

}

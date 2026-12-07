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

package org.springaicommunity.mcp.security.client.sync;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

import io.modelcontextprotocol.common.McpTransportContext;
import org.jspecify.annotations.Nullable;

import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;

/**
 * The caller of an MCP request, captured by
 * {@link AuthenticationMcpTransportContextProvider} and stored in the
 * {@link McpTransportContext} under {@link #KEY}.
 *
 * @param authentication the current user, if any
 * @param baseUrl the base URL of the servlet request, if any
 * @param authorizeRequestAttributes the attributes passed to the
 * {@link OAuth2AuthorizedClientManager}, if any
 * @author Daniel Garnier-Moiroux
 */
public record McpOAuth2ClientContext(@Nullable Authentication authentication, @Nullable String baseUrl,
		@Nullable Map<String, Object> authorizeRequestAttributes) {

	/**
	 * The key of the {@link McpOAuth2ClientContext} in the {@link McpTransportContext}.
	 */
	public static final String KEY = McpOAuth2ClientContext.class.getName();

	public McpOAuth2ClientContext {
		if (authorizeRequestAttributes != null) {
			authorizeRequestAttributes = Collections.unmodifiableMap(new LinkedHashMap<>(authorizeRequestAttributes));
		}
	}

	/**
	 * Read the {@link McpOAuth2ClientContext} of a transport context.
	 * @param context the transport context
	 * @return the client context, or {@code null} if there is none
	 */
	public static @Nullable McpOAuth2ClientContext from(McpTransportContext context) {
		return (context.get(KEY) instanceof McpOAuth2ClientContext clientContext) ? clientContext : null;
	}

	/**
	 * Create a transport context that holds this client context.
	 * @return the transport context
	 */
	public McpTransportContext toTransportContext() {
		return McpTransportContext.create(Map.of(KEY, this));
	}

}

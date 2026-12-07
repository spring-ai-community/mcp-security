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

import java.util.Map;

import io.modelcontextprotocol.common.McpTransportContext;
import org.jspecify.annotations.Nullable;

import org.springframework.security.core.Authentication;
import org.springframework.util.Assert;

/**
 * Data necessary to perform MCP OAuth2 flows.
 * <p>
 * <b>authentication:</b> the user on whose behalf the MCP client makes request. This is
 * used internally by Spring Security to store the OAuth2 tokens requested for that user.
 * It MUST be attributable to a defined user to avoid mixing tokens.
 * <p>
 * <b>baseURL:</b> when the MCP client operation is performed as a result of an HTTP
 * request, we capture the base URL to perform DCR/CIMD client provisioning, to create the
 * {@code client_id} and {@code redirect_uri}. This is optional, and users can hardcode a
 * base URL in the appropriate classes.
 *
 * @param authentication the current user, never {@code null}
 * @param baseUrl the base URL of the servlet request, for example
 * {@code https://app.example.com/context-path}, if the context was captured during a
 * servlet request
 * @author Daniel Garnier-Moiroux
 */
public record McpOAuth2ClientContext(Authentication authentication, @Nullable String baseUrl) {

	/**
	 * The key of the {@link McpOAuth2ClientContext} in the {@link McpTransportContext}.
	 */
	public static final String KEY = McpOAuth2ClientContext.class.getName();

	public McpOAuth2ClientContext {
		Assert.notNull(authentication, "authentication cannot be null");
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

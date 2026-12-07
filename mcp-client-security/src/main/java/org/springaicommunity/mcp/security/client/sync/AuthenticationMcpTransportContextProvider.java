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

package org.springaicommunity.mcp.security.client.sync;

import java.net.http.HttpClient;
import java.util.LinkedHashMap;
import java.util.function.Supplier;

import io.modelcontextprotocol.client.transport.customizer.McpAsyncHttpClientRequestCustomizer;
import io.modelcontextprotocol.client.transport.customizer.McpSyncHttpClientRequestCustomizer;
import io.modelcontextprotocol.common.McpTransportContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springaicommunity.mcp.security.client.sync.oauth2.http.client.OAuth2AuthorizationCodeSyncHttpRequestCustomizer;
import org.springaicommunity.mcp.security.client.sync.oauth2.http.client.OAuth2HybridSyncHttpRequestCustomizer;
import org.springaicommunity.mcp.security.client.sync.oauth2.webclient.McpOAuth2AuthorizationCodeExchangeFilterFunction;
import org.springaicommunity.mcp.security.client.sync.oauth2.webclient.McpOAuth2HybridExchangeFilterFunction;
import reactor.util.context.Context;
import reactor.util.context.ContextView;

import org.springframework.ai.model.tool.internal.ToolCallReactiveContextHolder;
import org.springframework.security.authentication.AuthenticationTrustResolver;
import org.springframework.security.authentication.AuthenticationTrustResolverImpl;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizedClientManager;
import org.springframework.util.Assert;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.springframework.web.reactive.function.client.ExchangeFilterFunction;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.util.UriComponentsBuilder;

/**
 * A supplier that captures the current user and the base URL of the servlet request, if
 * any, as an {@link McpOAuth2ClientContext}, and makes it available to MCP clients when
 * they send requests to MCP servers. In Servlet applications, this is achieved with
 * {@link SecurityContextHolder} and {@link RequestContextHolder}.
 * <p>
 * By default, the servlet request is not captured. Legacy transports need the servlet
 * request, see {@link #setIncludeServletRequest(boolean)}.
 * <p>
 * This can be used in conjunction with {@link McpSyncHttpClientRequestCustomizer} and
 * {@link McpAsyncHttpClientRequestCustomizer} for {@link HttpClient}-based transports,
 * and with {@link ExchangeFilterFunction} for {@link WebClient}-based transports.
 * <p>
 * This is usually used through a Spring AI {@code McpSyncClientCustomizer} or
 * {@code McpAsyncClientCustomizer}, like so:
 *
 * <pre>
 * &#x40;Bean
 * McpSyncClientCustomizer syncClientCustomizer() {
 *   return (name, syncSpec) -> syncSpec
 *     .transportContextProvider(
 *       new AuthenticationMcpTransportContextProvider()
 *     );
 * }
 * </pre>
 *
 * <p>
 * When using Spring's {@code ChatClient} "streaming" capabilities, you must also use
 * {@link #writeToReactorContext()} to make thread-locals available in the stream's
 * reactor context:
 *
 * <pre>
 * chatClient
 *     .prompt("your LLM prompt")
 *     .stream()
 *     .content()
 *     .contextWrite(AuthenticationMcpTransportContextProvider.writeToReactorContext())
 *     // ...
 * </pre>
 *
 * @author Daniel Garnier-Moiroux
 * @see McpOAuth2ClientContext
 * @see OAuth2AuthorizationCodeSyncHttpRequestCustomizer
 * @see OAuth2HybridSyncHttpRequestCustomizer
 * @see McpOAuth2AuthorizationCodeExchangeFilterFunction
 * @see McpOAuth2HybridExchangeFilterFunction
 */
public class AuthenticationMcpTransportContextProvider implements Supplier<McpTransportContext> {

	public static final String REACTOR_CONTEXT_KEY = "org.springaicommunity.mcp.security.client.sync.REACTOR_CONTEXT";

	private static final Logger log = LoggerFactory.getLogger(AuthenticationMcpTransportContextProvider.class);

	private static final AuthenticationTrustResolver trustResolver = new AuthenticationTrustResolverImpl();

	private final boolean reactiveContextHolderAvailable;

	private boolean includeServletRequest = false;

	public AuthenticationMcpTransportContextProvider() {
		boolean reactiveContextHolderAvailable = false;
		try {
			Class.forName("org.springframework.ai.model.tool.internal.ToolCallReactiveContextHolder");
			reactiveContextHolderAvailable = true;
		}
		catch (ClassNotFoundException ignored) {
			// Class not on the classpath; reactive context propagation is disabled.
		}
		this.reactiveContextHolderAvailable = reactiveContextHolderAvailable;
	}

	/**
	 * Capture the servlet request and response, and keep anonymous users. Required by
	 * {@link DefaultOAuth2AuthorizedClientManager}. The MCP client then only works during
	 * the servlet request.
	 * @param includeServletRequest defaults to {@code false}
	 */
	public void setIncludeServletRequest(boolean includeServletRequest) {
		this.includeServletRequest = includeServletRequest;
	}

	/**
	 * Helper function to write to thread-locals to the reactor context. Use it on your
	 * reactive {@code ChatClient} operations, such as
	 * {@code chatClient.prompt("...").stream().content()}.
	 * <p>
	 * Do NOT use if Reactor is not on the classpath.
	 */
	public static ContextView writeToReactorContext() {
		return writeToReactorContext(false);
	}

	/**
	 * Same as {@link #writeToReactorContext()}, optionally capturing the servlet request,
	 * see {@link #setIncludeServletRequest(boolean)}.
	 * @param includeServletRequest whether to capture the servlet request and response
	 */
	public static ContextView writeToReactorContext(boolean includeServletRequest) {
		var clientContext = fromThreadLocals(includeServletRequest);
		var transportContext = (clientContext != null) ? clientContext.toTransportContext() : McpTransportContext.EMPTY;
		return Context.empty().put(REACTOR_CONTEXT_KEY, transportContext);
	}

	/**
	 * Read authentication and request data from thread-locals. If they are not available,
	 * and a Spring AI {@code ToolCallReactiveContextHolder} is available on the
	 * classpath, it will try to access the values there.
	 */
	@Override
	public McpTransportContext get() {
		var clientContext = fromThreadLocals(this.includeServletRequest);

		if (this.reactiveContextHolderAvailable && clientContext == null) {
			clientContext = fromToolCallReactiveContextHolder();
		}

		if (clientContext == null) {
			log.debug("No authentication or request available, creating empty McpTransportContext");
			return McpTransportContext.EMPTY;
		}
		return clientContext.toTransportContext();
	}

	private static @Nullable McpOAuth2ClientContext fromThreadLocals(boolean includeServletRequest) {
		var authentication = SecurityContextHolder.getContext().getAuthentication();
		if (!includeServletRequest) {
			// Without the servlet request, tokens are stored by principal name
			if (authentication == null) {
				log.debug("No authenticated user, not creating an McpOAuth2ClientContext");
				return null;
			}
			if (trustResolver.isAnonymous(authentication)) {
				log.debug("Anonymous user, not creating an McpOAuth2ClientContext: anonymous users need the "
						+ "servlet request, see setIncludeServletRequest(true)");
				return null;
			}
		}
		var requestAttributes = (RequestContextHolder
			.getRequestAttributes() instanceof ServletRequestAttributes servletRequestAttributes)
					? servletRequestAttributes : null;

		if (authentication == null && requestAttributes == null) {
			return null;
		}

		String baseUrl = null;
		LinkedHashMap<String, Object> authorizeRequestAttributes = null;
		if (requestAttributes != null) {
			HttpServletRequest request = requestAttributes.getRequest();
			baseUrl = UriComponentsBuilder.fromUriString(request.getRequestURL().toString())
				.replacePath(request.getContextPath())
				.toUriString();
			if (includeServletRequest) {
				authorizeRequestAttributes = new LinkedHashMap<>();
				authorizeRequestAttributes.put(HttpServletRequest.class.getName(), request);
				var response = requestAttributes.getResponse();
				if (response != null) {
					authorizeRequestAttributes.put(HttpServletResponse.class.getName(), response);
				}
			}
		}

		log.debug("Creating McpOAuth2ClientContext from thread locals");
		return new McpOAuth2ClientContext(authentication, baseUrl, authorizeRequestAttributes);
	}

	private static @Nullable McpOAuth2ClientContext fromToolCallReactiveContextHolder() {
		var reactorContext = ToolCallReactiveContextHolder.getContext();
		if (reactorContext == Context.empty()) {
			log.debug("No context in ToolCallReactiveContextHolder");
			return null;
		}
		log.debug("Reading McpOAuth2ClientContext from ToolCallReactiveContextHolder");
		var transportContext = reactorContext.getOrDefault(REACTOR_CONTEXT_KEY, McpTransportContext.EMPTY);
		Assert.notNull(transportContext, "transportContext cannot be null");
		return McpOAuth2ClientContext.from(transportContext);
	}

}

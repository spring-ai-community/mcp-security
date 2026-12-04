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

import java.util.function.Function;

import io.modelcontextprotocol.common.McpTransportContext;
import io.modelcontextprotocol.modern.server.HmacRequestStateCodec;
import org.jspecify.annotations.Nullable;
import org.springframework.security.authentication.AuthenticationTrustResolver;
import org.springframework.security.authentication.AuthenticationTrustResolverImpl;
import org.springframework.security.core.Authentication;
import org.springframework.util.Assert;
import org.springframework.util.StringUtils;

/**
 * Extracts the authenticated principal from an {@link McpTransportContext}, to bind the
 * MRTR {@code requestState} to the principal that started the multi round-trip request.
 * An optional {@link #setPrincipalResolver(Function) principal resolver} resolves the
 * string representation from the principal.
 * <p>
 * The {@link Authentication} is read from the transport context, where an
 * {@link AuthenticationMcpTransportContextExtractor} must put it: when the transport
 * context has no {@link AuthenticationMcpTransportContextExtractor#AUTHENTICATION_KEY},
 * {@link #apply(McpTransportContext)} throws rather than leave the {@code requestState}
 * unbound.
 *
 * <p>
 * Use it with {@link HmacRequestStateCodec.Builder#principalExtractor(Function)}:
 *
 * <pre>
 * &#x40;Bean
 * RequestStateCodec requestStateCodec() {
 *     return HmacRequestStateCodec.builder()
 *         .principalExtractor(new AuthenticationPrincipalExtractor())
 *         .build();
 * }
 * </pre>
 *
 * @author Daniel Garnier-Moiroux
 * @see AuthenticationMcpTransportContextExtractor
 * @see <a href=
 * "https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr#server-requirements-basic-workflow">MRTR:
 * server requirements</a>
 */
public class AuthenticationPrincipalExtractor implements Function<McpTransportContext, @Nullable String> {

	private final AuthenticationTrustResolver trustResolver = new AuthenticationTrustResolverImpl();

	private Function<Authentication, String> principalResolver = Authentication::getName;

	/**
	 * Create an extractor that uses {@link Authentication#getName()} as the principal.
	 */
	public AuthenticationPrincipalExtractor() {
	}

	@Override
	public @Nullable String apply(McpTransportContext transportContext) {
		var authentication = transportContext.get(AuthenticationMcpTransportContextExtractor.AUTHENTICATION_KEY);
		if (authentication == null) {
			// Without the key, we cannot tell an anonymous request from a transport
			// that does not expose the Authentication, so refuse to return a null
			// principal that would match every caller.
			throw new IllegalStateException("No " + AuthenticationMcpTransportContextExtractor.AUTHENTICATION_KEY
					+ " in the MCP transport context: configure the MCP server transport with an "
					+ AuthenticationMcpTransportContextExtractor.class.getSimpleName());
		}
		if (authentication instanceof Authentication auth && this.trustResolver.isAuthenticated(auth)) {
			var principal = this.principalResolver.apply(auth);
			if (!StringUtils.hasText(principal)) {
				// A null principal is the one of unauthenticated callers: returning it
				// would let anyone open this principal's requestState.
				throw new IllegalStateException(
						"Could not resolve a principal for authenticated " + auth.getClass().getSimpleName());
			}
			return principal;
		}
		return null;
	}

	/**
	 * Sets the resolver used to turn an authenticated {@link Authentication} into a
	 * string representation of a principal. The resolver must return a non-blank value:
	 * when it does not, {@link #apply(McpTransportContext)} throws, so that the
	 * {@code requestState} of an authenticated principal is never left unbound.
	 * @param principalResolver the resolver for the principal
	 */
	public void setPrincipalResolver(Function<Authentication, String> principalResolver) {
		Assert.notNull(principalResolver, "principalResolver cannot be null");
		this.principalResolver = principalResolver;
	}

}

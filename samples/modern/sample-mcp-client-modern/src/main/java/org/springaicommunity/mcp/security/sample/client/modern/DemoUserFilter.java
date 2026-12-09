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

package org.springaicommunity.mcp.security.sample.client.modern;

import java.io.IOException;
import java.util.UUID;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * FOR DEMOS ONLY. Logs each visitor in as a new user, with a random name, so that MCP
 * clients obtain tokens without the user logging in. MCP clients do not obtain tokens for
 * anonymous users. The user is saved in the HTTP session, like a regular login. Requests
 * with {@code anonymous=true} in the query string are anonymous.
 * <p>
 * The user is NOT anonymous: every visitor passes {@code authenticated()} authorization
 * rules. Register it before Spring Security's {@link AnonymousAuthenticationFilter}:
 *
 * <pre>
 * http.addFilterBefore(new DemoUserFilter(), AnonymousAuthenticationFilter.class);
 * </pre>
 *
 * @author Daniel Garnier-Moiroux
 */
class DemoUserFilter extends OncePerRequestFilter {

	private static final String ANONYMOUS_PARAMETER = "anonymous";

	private final SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder
		.getContextHolderStrategy();

	private final SecurityContextRepository securityContextRepository = new HttpSessionSecurityContextRepository();

	@Override
	protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
			throws ServletException, IOException {
		if ("true".equals(request.getParameter(ANONYMOUS_PARAMETER))) {
			// Not saved: only this request is anonymous
			this.securityContextHolderStrategy.clearContext();
		}
		else if (this.securityContextHolderStrategy.getContext().getAuthentication() == null) {
			var context = this.securityContextHolderStrategy.createEmptyContext();
			context.setAuthentication(new DemoUserAuthenticationToken("demo-user-" + UUID.randomUUID()));
			this.securityContextHolderStrategy.setContext(context);
			this.securityContextRepository.saveContext(context, request, response);
		}
		chain.doFilter(request, response);
	}

	/**
	 * A demo user, authenticated with no credentials.
	 */
	static final class DemoUserAuthenticationToken extends AbstractAuthenticationToken {

		private final String username;

		DemoUserAuthenticationToken(String username) {
			super(AuthorityUtils.createAuthorityList("ROLE_USER"));
			this.username = username;
			setAuthenticated(true);
		}

		@Override
		public Object getCredentials() {
			return "";
		}

		@Override
		public Object getPrincipal() {
			return this.username;
		}

	}

}

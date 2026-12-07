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

package org.springaicommunity.mcp.security.tests;

import java.util.UUID;

import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.NonNull;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;

/**
 * FOR DEMOS ONLY. Gives each HTTP session its own user, with a random name, so that MCP
 * clients obtain tokens without the user logging in. MCP clients do not obtain tokens for
 * anonymous users. Requests with {@code anonymous=true} in the query string stay
 * anonymous.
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
public class DemoUserFilter extends AnonymousAuthenticationFilter {

	private static final String USERNAME_ATTRIBUTE = DemoUserFilter.class.getName() + ".USERNAME";

	private static final String ANONYMOUS_PARAMETER = "anonymous";

	public DemoUserFilter() {
		super(DemoUserFilter.class.getName());
	}

	/**
	 * Only called when there is no authentication in the security context. The security
	 * context is resolved lazily: the session is only created when the security context
	 * is read.
	 */
	@Override
	protected @NonNull Authentication createAuthentication(HttpServletRequest request) {
		if ("true".equals(request.getParameter(ANONYMOUS_PARAMETER))) {
			return super.createAuthentication(request);
		}
		var session = request.getSession();
		var username = (String) session.getAttribute(USERNAME_ATTRIBUTE);
		if (username == null) {
			username = "demo-user-" + UUID.randomUUID();
			session.setAttribute(USERNAME_ATTRIBUTE, username);
		}
		return UsernamePasswordAuthenticationToken.authenticated(username, null,
				AuthorityUtils.createAuthorityList("ROLE_USER"));
	}

}

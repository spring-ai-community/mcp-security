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

import io.modelcontextprotocol.common.McpTransportContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import org.springframework.ai.model.tool.internal.ToolCallReactiveContextHolder;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link AuthenticationMcpTransportContextProvider}.
 *
 * @author Daniel Garnier-Moiroux
 */
class AuthenticationMcpTransportContextProviderTests {

	private static final Authentication USER = new TestingAuthenticationToken("user", "password", "ROLE_USER");

	private final AuthenticationMcpTransportContextProvider provider = new AuthenticationMcpTransportContextProvider();

	@AfterEach
	void tearDown() {
		SecurityContextHolder.clearContext();
		RequestContextHolder.resetRequestAttributes();
		ToolCallReactiveContextHolder.clearContext();
	}

	@Test
	@DisplayName("Captures nothing without authentication, even during a servlet request")
	void noAuthentication() {
		setServletRequest();

		assertThat(this.provider.get()).isSameAs(McpTransportContext.EMPTY);
	}

	@Test
	@DisplayName("Captures nothing for anonymous users")
	void anonymous() {
		SecurityContextHolder.getContext()
			.setAuthentication(new AnonymousAuthenticationToken("key", "anonymousUser",
					AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS")));
		setServletRequest();

		assertThat(this.provider.get()).isSameAs(McpTransportContext.EMPTY);
	}

	@Test
	@DisplayName("Captures nothing for unauthenticated users")
	void unauthenticated() {
		SecurityContextHolder.getContext().setAuthentication(new TestingAuthenticationToken("user", "password"));
		setServletRequest();

		assertThat(this.provider.get()).isSameAs(McpTransportContext.EMPTY);
	}

	@Test
	@DisplayName("Captures the authentication, without base URL outside a servlet request")
	void authenticationOnly() {
		SecurityContextHolder.getContext().setAuthentication(USER);

		var clientContext = McpOAuth2ClientContext.from(this.provider.get());

		assertThat(clientContext).isEqualTo(new McpOAuth2ClientContext(USER, null));
	}

	@Test
	@DisplayName("Captures the authentication and the base URL of the servlet request, not the request itself")
	void authenticationAndBaseUrl() {
		SecurityContextHolder.getContext().setAuthentication(USER);
		setServletRequest();

		var transportContext = this.provider.get();

		assertThat(McpOAuth2ClientContext.from(transportContext))
			.isEqualTo(new McpOAuth2ClientContext(USER, "https://app.example.com/ctx"));
		assertThat(transportContext.get(McpOAuth2ClientContext.KEY)).isInstanceOf(McpOAuth2ClientContext.class);
	}

	@Test
	@DisplayName("Reads the context written to the reactor context when there are no thread-locals")
	void reactorContext() {
		SecurityContextHolder.getContext().setAuthentication(USER);
		setServletRequest();
		var reactorContext = AuthenticationMcpTransportContextProvider.writeToReactorContext();
		SecurityContextHolder.clearContext();
		RequestContextHolder.resetRequestAttributes();
		ToolCallReactiveContextHolder.setContext(reactorContext);

		var clientContext = McpOAuth2ClientContext.from(this.provider.get());

		assertThat(clientContext).isEqualTo(new McpOAuth2ClientContext(USER, "https://app.example.com/ctx"));
	}

	private static void setServletRequest() {
		var request = new MockHttpServletRequest("POST", "/ctx/chat");
		request.setScheme("https");
		request.setServerName("app.example.com");
		request.setServerPort(443);
		request.setContextPath("/ctx");
		request.setQueryString("q=1");
		RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
	}

}

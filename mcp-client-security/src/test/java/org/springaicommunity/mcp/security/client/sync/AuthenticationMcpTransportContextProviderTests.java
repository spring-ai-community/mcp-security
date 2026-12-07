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
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.ai.model.tool.internal.ToolCallReactiveContextHolder;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.entry;

/**
 * Tests for {@link AuthenticationMcpTransportContextProvider}.
 *
 * @author Daniel Garnier-Moiroux
 */
class AuthenticationMcpTransportContextProviderTests {

	private static final Authentication USER = new TestingAuthenticationToken("user", "password", "ROLE_USER");

	private static final Authentication ANONYMOUS = new AnonymousAuthenticationToken("key", "anonymousUser",
			AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));

	private final MockHttpServletRequest request = request();

	private final MockHttpServletResponse response = new MockHttpServletResponse();

	private final AuthenticationMcpTransportContextProvider provider = new AuthenticationMcpTransportContextProvider();

	@AfterEach
	void tearDown() {
		SecurityContextHolder.clearContext();
		RequestContextHolder.resetRequestAttributes();
		ToolCallReactiveContextHolder.clearContext();
	}

	@Test
	@DisplayName("Without authentication nor request, the context is empty")
	void empty() {
		assertThat(this.provider.get()).isSameAs(McpTransportContext.EMPTY);
	}

	@Nested
	@DisplayName("By default")
	class Default {

		@Test
		@DisplayName("captures the user")
		void authenticatedUser() {
			SecurityContextHolder.getContext().setAuthentication(USER);

			var clientContext = McpOAuth2ClientContext.from(provider.get());

			assertThat(clientContext).isEqualTo(new McpOAuth2ClientContext(USER, null, null));
		}

		@Test
		@DisplayName("captures the base URL of the servlet request, but not the request")
		void authenticatedUserInServletRequest() {
			SecurityContextHolder.getContext().setAuthentication(USER);
			setServletRequest();

			var clientContext = McpOAuth2ClientContext.from(provider.get());

			assertThat(clientContext).isEqualTo(new McpOAuth2ClientContext(USER, "https://app.example.com/ctx", null));
		}

		@Test
		@DisplayName("ignores anonymous users")
		void anonymousUser() {
			SecurityContextHolder.getContext().setAuthentication(ANONYMOUS);
			setServletRequest();

			assertThat(provider.get()).isSameAs(McpTransportContext.EMPTY);
		}

		@Test
		@DisplayName("ignores servlet requests without a user")
		void servletRequestOnly() {
			setServletRequest();

			assertThat(provider.get()).isSameAs(McpTransportContext.EMPTY);
		}

	}

	@Nested
	@DisplayName("When including the servlet request")
	class IncludeServletRequest {

		IncludeServletRequest() {
			provider.setIncludeServletRequest(true);
		}

		@Test
		@DisplayName("captures the user, the base URL, and the servlet request and response")
		void authenticatedUserInServletRequest() {
			SecurityContextHolder.getContext().setAuthentication(USER);
			setServletRequest();

			var clientContext = McpOAuth2ClientContext.from(provider.get());

			assertThat(clientContext).isNotNull();
			assertThat(clientContext.authentication()).isSameAs(USER);
			assertThat(clientContext.baseUrl()).isEqualTo("https://app.example.com/ctx");
			assertServletRequestAttributes(clientContext);
		}

		@Test
		@DisplayName("captures anonymous users")
		void anonymousUser() {
			SecurityContextHolder.getContext().setAuthentication(ANONYMOUS);
			setServletRequest();

			var clientContext = McpOAuth2ClientContext.from(provider.get());

			assertThat(clientContext).isNotNull();
			assertThat(clientContext.authentication()).isSameAs(ANONYMOUS);
			assertServletRequestAttributes(clientContext);
		}

		@Test
		@DisplayName("captures servlet requests without a user")
		void servletRequestOnly() {
			setServletRequest();

			var clientContext = McpOAuth2ClientContext.from(provider.get());

			assertThat(clientContext).isNotNull();
			assertThat(clientContext.authentication()).isNull();
			assertThat(clientContext.baseUrl()).isEqualTo("https://app.example.com/ctx");
			assertServletRequestAttributes(clientContext);
		}

		@Test
		@DisplayName("captures the user outside of a servlet request")
		void authenticatedUser() {
			SecurityContextHolder.getContext().setAuthentication(USER);

			var clientContext = McpOAuth2ClientContext.from(provider.get());

			assertThat(clientContext).isEqualTo(new McpOAuth2ClientContext(USER, null, null));
		}

	}

	@Nested
	@DisplayName("With the reactor context")
	class ReactorContext {

		@Test
		@DisplayName("writeToReactorContext does not capture the servlet request by default")
		void defaultDoesNotCaptureServletRequest() {
			captureInReactorContext(false);

			var clientContext = McpOAuth2ClientContext.from(provider.get());

			assertThat(clientContext).isEqualTo(new McpOAuth2ClientContext(USER, "https://app.example.com/ctx", null));
		}

		@Test
		@DisplayName("writeToReactorContext ignores anonymous users by default")
		void defaultIgnoresAnonymousUsers() {
			SecurityContextHolder.getContext().setAuthentication(ANONYMOUS);
			setServletRequest();

			var reactorContext = AuthenticationMcpTransportContextProvider.writeToReactorContext();

			assertThat(reactorContext
				.<McpTransportContext>get(AuthenticationMcpTransportContextProvider.REACTOR_CONTEXT_KEY))
				.isSameAs(McpTransportContext.EMPTY);
		}

		@Test
		@DisplayName("writeToReactorContext captures the servlet request when included")
		void includeServletRequest() {
			captureInReactorContext(true);

			var clientContext = McpOAuth2ClientContext.from(provider.get());

			assertThat(clientContext).isNotNull();
			assertThat(clientContext.authentication()).isSameAs(USER);
			assertServletRequestAttributes(clientContext);
		}

		/**
		 * Write the thread-locals to the reactor context, as an application does on the
		 * request thread, then clear them, as on the thread that calls the tool.
		 */
		private void captureInReactorContext(boolean includeServletRequest) {
			SecurityContextHolder.getContext().setAuthentication(USER);
			setServletRequest();
			var reactorContext = AuthenticationMcpTransportContextProvider.writeToReactorContext(includeServletRequest);
			SecurityContextHolder.clearContext();
			RequestContextHolder.resetRequestAttributes();
			ToolCallReactiveContextHolder.setContext(reactorContext);
		}

	}

	private void setServletRequest() {
		RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(this.request, this.response));
	}

	private void assertServletRequestAttributes(McpOAuth2ClientContext clientContext) {
		assertThat(clientContext.authorizeRequestAttributes()).containsOnly(
				entry(HttpServletRequest.class.getName(), this.request),
				entry(HttpServletResponse.class.getName(), this.response));
	}

	private static MockHttpServletRequest request() {
		var request = new MockHttpServletRequest("POST", "/ctx/chat");
		request.setScheme("https");
		request.setServerName("app.example.com");
		request.setServerPort(443);
		request.setContextPath("/ctx");
		return request;
	}

}

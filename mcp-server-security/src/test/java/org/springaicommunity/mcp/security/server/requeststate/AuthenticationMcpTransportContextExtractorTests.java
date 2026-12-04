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
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.security.core.context.SecurityContextImpl;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springaicommunity.mcp.security.server.requeststate.AuthenticationMcpTransportContextExtractor.NO_AUTHENTICATION;
import static org.springaicommunity.mcp.security.server.requeststate.AuthenticationMcpTransportContextExtractor.AUTHENTICATION_KEY;

class AuthenticationMcpTransportContextExtractorTests {

	private static final TestingAuthenticationToken ALICE = new TestingAuthenticationToken("alice", "n/a", "USER");

	@AfterEach
	void tearDown() {
		SecurityContextHolder.clearContext();
	}

	@Test
	void extractAuthentication() {
		SecurityContextHolder.getContext().setAuthentication(ALICE);

		var context = new AuthenticationMcpTransportContextExtractor<String>().extract("request");

		assertThat(context.get(AUTHENTICATION_KEY)).isSameAs(ALICE);
	}

	@Test
	void noAuthentication() {
		var context = new AuthenticationMcpTransportContextExtractor<String>().extract("request");

		assertThat(context.get(AUTHENTICATION_KEY)).isEqualTo(NO_AUTHENTICATION);
	}

	@Test
	void securityContextHolderStrategy() {
		var strategy = mock(SecurityContextHolderStrategy.class);
		when(strategy.getContext()).thenReturn(new SecurityContextImpl(ALICE));
		var extractor = new AuthenticationMcpTransportContextExtractor<String>();
		extractor.setSecurityContextHolderStrategy(strategy);

		var context = extractor.extract("request");

		assertThat(context.get(AUTHENTICATION_KEY)).isSameAs(ALICE);
	}

	@Test
	@SuppressWarnings("NullAway") // intentionally passing null to verify it is rejected
	void securityContextHolderStrategyNotNull() {
		assertThatIllegalArgumentException().isThrownBy(
				() -> new AuthenticationMcpTransportContextExtractor<String>().setSecurityContextHolderStrategy(null));
	}

	@Test
	void nullDelegate() {
		SecurityContextHolder.getContext().setAuthentication(ALICE);

		var context = new AuthenticationMcpTransportContextExtractor<String>(null).extract("request");

		assertThat(context.get(AUTHENTICATION_KEY)).isSameAs(ALICE);
	}

	@Test
	void extendsDelegateContext() {
		SecurityContextHolder.getContext().setAuthentication(ALICE);
		var extractor = new AuthenticationMcpTransportContextExtractor<String>(
				request -> McpTransportContext.create(Map.of("request", request)));

		var context = extractor.extract("the-request");

		assertThat(context.get("request")).isEqualTo("the-request");
		assertThat(context.get(AUTHENTICATION_KEY)).isSameAs(ALICE);
	}

	@Test
	void noAuthenticationKeepsDelegateContext() {
		var extractor = new AuthenticationMcpTransportContextExtractor<String>(
				request -> McpTransportContext.create(Map.of("request", request)));

		var context = extractor.extract("the-request");

		assertThat(context.get("request")).isEqualTo("the-request");
		assertThat(context.get(AUTHENTICATION_KEY)).isEqualTo(NO_AUTHENTICATION);
	}

}

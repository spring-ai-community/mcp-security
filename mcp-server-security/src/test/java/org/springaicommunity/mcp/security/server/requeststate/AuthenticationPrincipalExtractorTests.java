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
import io.modelcontextprotocol.modern.server.HmacRequestStateCodec;
import io.modelcontextprotocol.modern.server.McpRequestContext;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springaicommunity.mcp.security.server.requeststate.AuthenticationMcpTransportContextExtractor.AUTHENTICATION_KEY;

class AuthenticationPrincipalExtractorTests {

	private static final TestingAuthenticationToken ALICE = new TestingAuthenticationToken("alice", "n/a", "USER");

	private static final TestingAuthenticationToken EVE = new TestingAuthenticationToken("eve", "n/a", "USER");

	private final AuthenticationPrincipalExtractor extractor = new AuthenticationPrincipalExtractor();

	@Test
	void authenticated() {
		assertThat(this.extractor.apply(contextOf(ALICE))).isEqualTo("alice");
	}

	@Test
	void customPrincipalResolver() {
		this.extractor.setPrincipalResolver(authentication -> "user:" + authentication.getName());

		assertThat(this.extractor.apply(contextOf(ALICE))).isEqualTo("user:alice");
	}

	@ParameterizedTest
	@NullAndEmptySource
	@ValueSource(strings = { " " })
	@SuppressWarnings("NullAway") // intentionally returning null to verify it is rejected
	void principalResolverReturnsBlank(@Nullable String principal) {
		this.extractor.setPrincipalResolver(authentication -> principal);

		assertThatIllegalStateException().isThrownBy(() -> this.extractor.apply(contextOf(ALICE)))
			.withMessageContaining("TestingAuthenticationToken");
	}

	@Test
	@SuppressWarnings("NullAway") // intentionally passing null to verify it is rejected
	void principalResolverNotNull() {
		assertThatIllegalArgumentException().isThrownBy(() -> this.extractor.setPrincipalResolver(null));
	}

	@Test
	void noAuthentication() {
		var context = McpTransportContext
			.create(Map.of(AUTHENTICATION_KEY, AuthenticationMcpTransportContextExtractor.NO_AUTHENTICATION));

		assertThat(this.extractor.apply(context)).isNull();
	}

	@Test
	void noAuthenticationKey() {
		assertThatIllegalStateException().isThrownBy(() -> this.extractor.apply(McpTransportContext.EMPTY))
			.withMessageContaining("AuthenticationMcpTransportContextExtractor");
	}

	@Test
	void anonymous() {
		var anonymous = new AnonymousAuthenticationToken("key", "anonymousUser",
				AuthorityUtils.createAuthorityList("ROLE_ANONYMOUS"));

		assertThat(this.extractor.apply(contextOf(anonymous))).isNull();
	}

	@Test
	void unauthenticated() {
		var unauthenticated = new TestingAuthenticationToken("alice", "n/a");
		unauthenticated.setAuthenticated(false);

		assertThat(this.extractor.apply(contextOf(unauthenticated))).isNull();
	}

	@Test
	void notAnAuthentication() {
		var context = McpTransportContext.create(Map.of(AUTHENTICATION_KEY, "alice"));

		assertThat(this.extractor.apply(context)).isNull();
	}

	@Test
	void requestStateCodecBindsPrincipal() {
		var codec = HmacRequestStateCodec.builder().principalExtractor(this.extractor).build();
		var sealed = codec.seal(requestContext(ALICE), "alice-state");

		assertThat(codec.open(requestContext(ALICE), sealed)).isEqualTo("alice-state");
		assertThat(codec.open(requestContext(EVE), sealed)).isNull();
		assertThat(codec.open(
				requestContext(McpTransportContext
					.create(Map.of(AUTHENTICATION_KEY, AuthenticationMcpTransportContextExtractor.NO_AUTHENTICATION))),
				sealed))
			.isNull();
		assertThatIllegalStateException()
			.isThrownBy(() -> codec.open(requestContext(McpTransportContext.EMPTY), sealed));
	}

	private static McpTransportContext contextOf(Authentication authentication) {
		return McpTransportContext.create(Map.of(AUTHENTICATION_KEY, authentication));
	}

	private static McpRequestContext requestContext(Authentication authentication) {
		return requestContext(contextOf(authentication));
	}

	private static McpRequestContext requestContext(McpTransportContext transportContext) {
		var requestContext = mock(McpRequestContext.class);
		when(requestContext.method()).thenReturn("tools/call");
		when(requestContext.primitiveName()).thenReturn("some-tool");
		when(requestContext.transportContext()).thenReturn(transportContext);
		return requestContext;
	}

}

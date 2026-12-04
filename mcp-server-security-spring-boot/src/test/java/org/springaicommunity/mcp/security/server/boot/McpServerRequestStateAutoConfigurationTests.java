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

package org.springaicommunity.mcp.security.server.boot;

import java.util.Map;

import io.modelcontextprotocol.common.McpTransportContext;
import io.modelcontextprotocol.modern.server.McpRequestContext;
import io.modelcontextprotocol.modern.server.McpServer;
import io.modelcontextprotocol.modern.server.RequestStateCodec;
import io.modelcontextprotocol.server.McpTransportContextExtractor;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springaicommunity.mcp.security.server.requeststate.AuthenticationMcpTransportContextExtractor;
import org.springaicommunity.mcp.security.server.requeststate.AuthenticationPrincipalExtractor;

import org.springframework.ai.mcp.customizer.McpServerCustomizer;
import org.springframework.ai.mcp.server.common.autoconfigure.McpServerJsonMapperAutoConfiguration;
import org.springframework.ai.mcp.server.common.autoconfigure.McpServerModernAutoConfiguration;
import org.springframework.ai.mcp.server.webmvc.autoconfigure.McpServerModernWebMvcAutoConfiguration;
import org.springframework.ai.mcp.server.webmvc.transport.WebMvcModernServerTransport;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.servlet.function.ServerRequest;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springaicommunity.mcp.security.server.requeststate.AuthenticationMcpTransportContextExtractor.AUTHENTICATION_KEY;

class McpServerRequestStateAutoConfigurationTests {

	private static final TestingAuthenticationToken ALICE = new TestingAuthenticationToken("alice", "n/a", "USER");

	private static final TestingAuthenticationToken EVE = new TestingAuthenticationToken("eve", "n/a", "USER");

	private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(McpServerJsonMapperAutoConfiguration.class,
				McpServerModernAutoConfiguration.class, McpServerModernWebMvcAutoConfiguration.class,
				McpServerRequestStateAutoConfiguration.class))
		.withPropertyValues("spring.ai.mcp.server.protocol=MODERN");

	@AfterEach
	void tearDown() {
		SecurityContextHolder.clearContext();
	}

	@Test
	void requestStateBoundToPrincipal() {
		this.contextRunner.run((context) -> {
			assertThat(context).hasSingleBean(RequestStateCodec.class);
			var codec = context.getBean(RequestStateCodec.class);
			assertThat(ReflectionTestUtils.getField(context.getBean(McpServer.class), "requestStateCodec"))
				.isSameAs(codec);
			assertThat(context).hasSingleBean(AuthenticationPrincipalExtractor.class);
			assertThat(ReflectionTestUtils.getField(codec, "principalExtractor"))
				.isSameAs(context.getBean(AuthenticationPrincipalExtractor.class));

			var sealed = codec.seal(requestContext(ALICE), "alice-state");

			assertThat(codec.open(requestContext(ALICE), sealed)).isEqualTo("alice-state");
			assertThat(codec.open(requestContext(EVE), sealed)).isNull();
		});
	}

	@Test
	void requestStateSecret() {
		var secret = "a-secret-that-is-at-least-32-bytes-long";
		this.contextRunner.withPropertyValues("spring.ai.mcp.server.modern.request-state-secret=" + secret)
			.run((context) -> {
				var sealed = context.getBean(RequestStateCodec.class).seal(requestContext(ALICE), "alice-state");

				// Another instance, with the same secret, opens the state
				this.contextRunner.withPropertyValues("spring.ai.mcp.server.modern.request-state-secret=" + secret)
					.run((other) -> assertThat(
							other.getBean(RequestStateCodec.class).open(requestContext(ALICE), sealed))
						.isEqualTo("alice-state"));
			});
	}

	@Test
	void requestStateSecretTooShort() {
		this.contextRunner.withPropertyValues("spring.ai.mcp.server.modern.request-state-secret=too-short")
			.run((context) -> assertThat(context).hasFailed()
				.getFailure()
				.rootCause()
				.hasMessageContaining("request-state-secret must be at least 32 bytes"));
	}

	@Test
	void requestStateTtl() {
		this.contextRunner.withPropertyValues("spring.ai.mcp.server.modern.request-state-ttl=-1s").run((context) -> {
			var codec = context.getBean(RequestStateCodec.class);

			var sealed = codec.seal(requestContext(ALICE), "alice-state");

			// Expired
			assertThat(codec.open(requestContext(ALICE), sealed)).isNull();
		});
	}

	@Test
	void userDefinedPrincipalExtractor() {
		this.contextRunner.withUserConfiguration(CustomPrincipalExtractorConfiguration.class).run((context) -> {
			assertThat(context).hasSingleBean(AuthenticationPrincipalExtractor.class);
			assertThat(context).hasBean("customPrincipalExtractor");
			var codec = context.getBean(RequestStateCodec.class);
			assertThat(ReflectionTestUtils.getField(codec, "principalExtractor"))
				.isSameAs(context.getBean(AuthenticationPrincipalExtractor.class));

			var sealed = codec.seal(requestContext(ALICE), "alice-state");

			// The custom resolver maps every user to the same principal
			assertThat(codec.open(requestContext(EVE), sealed)).isEqualTo("alice-state");
		});
	}

	@Test
	void userDefinedRequestStateCodec() {
		this.contextRunner.withUserConfiguration(CustomRequestStateCodecConfiguration.class).run((context) -> {
			assertThat(context).hasSingleBean(RequestStateCodec.class);
			assertThat(context).hasBean("customRequestStateCodec");
			assertThat(ReflectionTestUtils.getField(context.getBean(McpServer.class), "requestStateCodec"))
				.isSameAs(context.getBean(RequestStateCodec.class));
		});
	}

	@Test
	void transportContextHoldsAuthentication() {
		this.contextRunner.run((context) -> {
			SecurityContextHolder.getContext().setAuthentication(ALICE);

			var transportContext = contextExtractor(context.getBean(WebMvcModernServerTransport.class))
				.extract(mock(ServerRequest.class));

			assertThat(transportContext.get(AUTHENTICATION_KEY)).isSameAs(ALICE);
		});
	}

	@Test
	void userDefinedTransportContextExtractor() {
		this.contextRunner.withUserConfiguration(CustomContextExtractorConfiguration.class).run((context) -> {
			SecurityContextHolder.getContext().setAuthentication(ALICE);

			var transportContext = contextExtractor(context.getBean(WebMvcModernServerTransport.class))
				.extract(mock(ServerRequest.class));

			assertThat(transportContext.get("custom")).isEqualTo("value");
			assertThat(transportContext.get(AUTHENTICATION_KEY)).isSameAs(ALICE);
		});
	}

	@Test
	void userDefinedSecurityContextHolderStrategy() {
		this.contextRunner.withUserConfiguration(SecurityContextHolderStrategyConfiguration.class).run((context) -> {
			var transportContext = contextExtractor(context.getBean(WebMvcModernServerTransport.class))
				.extract(mock(ServerRequest.class));

			// ALICE is only in the custom strategy, not in the SecurityContextHolder
			assertThat(transportContext.get(AUTHENTICATION_KEY)).isSameAs(ALICE);
		});
	}

	@Test
	void userDefinedContextExtractorCustomizer() {
		this.contextRunner.withUserConfiguration(ContextExtractorCustomizerConfiguration.class).run((context) -> {
			SecurityContextHolder.getContext().setAuthentication(ALICE);

			var transportContext = contextExtractor(context.getBean(WebMvcModernServerTransport.class))
				.extract(mock(ServerRequest.class));

			// Our customizer runs last: the Authentication is never dropped, but the
			// extractor set by the other customizer is replaced
			assertThat(transportContext.get(AUTHENTICATION_KEY)).isSameAs(ALICE);
			assertThat(transportContext.get("custom")).isNull();
		});
	}

	@Test
	void legacyProtocol() {
		this.contextRunner.withPropertyValues("spring.ai.mcp.server.protocol=STREAMABLE")
			.run((context) -> assertThat(context).doesNotHaveBean(RequestStateCodec.class)
				.doesNotHaveBean(AuthenticationPrincipalExtractor.class)
				.doesNotHaveBean("mcpAuthenticationTransportContextCustomizer"));
	}

	@Test
	void notServletApplication() {
		new ApplicationContextRunner()
			.withConfiguration(AutoConfigurations.of(McpServerJsonMapperAutoConfiguration.class,
					McpServerModernAutoConfiguration.class, McpServerRequestStateAutoConfiguration.class))
			.withPropertyValues("spring.ai.mcp.server.protocol=MODERN")
			.run((context) -> assertThat(context).doesNotHaveBean("mcpRequestStateCodec")
				.doesNotHaveBean("mcpAuthenticationTransportContextCustomizer"));
	}

	@SuppressWarnings("unchecked")
	private static McpTransportContextExtractor<ServerRequest> contextExtractor(WebMvcModernServerTransport transport) {
		var extractor = ReflectionTestUtils.getField(transport, "contextExtractor");
		assertThat(extractor).isInstanceOf(AuthenticationMcpTransportContextExtractor.class);
		return (McpTransportContextExtractor<ServerRequest>) extractor;
	}

	private static McpRequestContext requestContext(Authentication authentication) {
		var requestContext = mock(McpRequestContext.class);
		when(requestContext.method()).thenReturn("tools/call");
		when(requestContext.primitiveName()).thenReturn("some-tool");
		when(requestContext.transportContext())
			.thenReturn(McpTransportContext.create(Map.of(AUTHENTICATION_KEY, authentication)));
		return requestContext;
	}

	@Configuration(proxyBeanMethods = false)
	static class CustomRequestStateCodecConfiguration {

		@Bean
		RequestStateCodec customRequestStateCodec() {
			return mock(RequestStateCodec.class);
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class CustomPrincipalExtractorConfiguration {

		@Bean
		AuthenticationPrincipalExtractor customPrincipalExtractor() {
			var extractor = new AuthenticationPrincipalExtractor();
			extractor.setPrincipalResolver((authentication) -> "everyone");
			return extractor;
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class SecurityContextHolderStrategyConfiguration {

		@Bean
		SecurityContextHolderStrategy securityContextHolderStrategy() {
			var strategy = mock(SecurityContextHolderStrategy.class);
			when(strategy.getContext()).thenReturn(new SecurityContextImpl(ALICE));
			return strategy;
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class ContextExtractorCustomizerConfiguration {

		@Bean
		@Order(Ordered.LOWEST_PRECEDENCE)
		McpServerCustomizer<WebMvcModernServerTransport.Builder> contextExtractorCustomizer() {
			return (builder) -> builder
				.contextExtractor((request) -> McpTransportContext.create(Map.of("custom", "value")));
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class CustomContextExtractorConfiguration {

		@Bean
		McpTransportContextExtractor<ServerRequest> customContextExtractor() {
			return (request) -> McpTransportContext.create(Map.of("custom", "value"));
		}

	}

}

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

import java.nio.charset.StandardCharsets;

import io.modelcontextprotocol.json.jackson3.JacksonMcpJsonMapper;
import io.modelcontextprotocol.modern.server.HmacRequestStateCodec;
import io.modelcontextprotocol.modern.server.McpServer;
import io.modelcontextprotocol.modern.server.RequestStateCodec;
import io.modelcontextprotocol.server.McpTransportContextExtractor;
import org.springaicommunity.mcp.security.server.requeststate.AuthenticationMcpTransportContextExtractor;
import org.springaicommunity.mcp.security.server.requeststate.AuthenticationPrincipalExtractor;
import tools.jackson.databind.json.JsonMapper;

import org.springframework.ai.mcp.customizer.McpServerCustomizer;
import org.springframework.ai.mcp.server.common.autoconfigure.McpServerModernAutoConfiguration;
import org.springframework.ai.mcp.server.common.autoconfigure.properties.McpServerModernProperties;
import org.springframework.ai.mcp.server.webmvc.transport.WebMvcModernServerTransport;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.util.Assert;
import org.springframework.util.StringUtils;
import org.springframework.web.servlet.function.ServerRequest;

/**
 * {@link AutoConfiguration} binding the MRTR {@code requestState} of a 2026-07-28 modern
 * MCP server to the authenticated principal.
 * <p>
 * It contributes:
 * <ul>
 * <li>An {@link AuthenticationPrincipalExtractor}, that resolves the principal from the
 * {@code Authentication}. Define an {@link AuthenticationPrincipalExtractor} bean, for
 * example with a custom
 * {@link AuthenticationPrincipalExtractor#setPrincipalResolver(java.util.function.Function)
 * principal resolver}, to replace it.</li>
 * <li>A {@link RequestStateCodec}, an {@link HmacRequestStateCodec} that seals the
 * principal into the {@code requestState}, using the
 * {@link AuthenticationPrincipalExtractor}. It honors the
 * {@code spring.ai.mcp.server.modern.request-state-secret} and
 * {@code spring.ai.mcp.server.modern.request-state-ttl} properties. Define a
 * {@link RequestStateCodec} bean to replace it.</li>
 * <li>A customizer of the {@link WebMvcModernServerTransport}, that adds the current
 * {@code Authentication} to the transport context, see
 * {@link AuthenticationMcpTransportContextExtractor}. When the application defines a
 * {@code McpTransportContextExtractor<ServerRequest>} bean, its context is extended. The
 * customizer runs last, so that no other customizer drops the {@code Authentication}: a
 * context extractor set by another customizer is replaced. Define custom context
 * extraction as a {@code McpTransportContextExtractor<ServerRequest>} bean instead.</li>
 * </ul>
 * <p>
 * Runs before {@link McpServerModernAutoConfiguration}, so that our
 * {@link RequestStateCodec} takes precedence, should Spring AI ever contribute a
 * {@code @ConditionalOnMissingBean} codec of its own.
 *
 * @author Daniel Garnier-Moiroux
 * @see <a href=
 * "https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr#server-requirements-basic-workflow">MRTR:
 * server requirements</a>
 */
@AutoConfiguration(before = McpServerModernAutoConfiguration.class)
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnClass({ McpServer.class, McpServerModernProperties.class, McpServerCustomizer.class,
		WebMvcModernServerTransport.class, JacksonMcpJsonMapper.class, SecurityContextHolder.class })
public final class McpServerRequestStateAutoConfiguration {

	/**
	 * The smallest HMAC-SHA256 key accepted, in bytes, as in Spring AI's
	 * {@link McpServerModernAutoConfiguration}.
	 */
	static final int MIN_REQUEST_STATE_SECRET_BYTES = 32;

	/**
	 * Nested so that the condition class, from Spring AI, is only loaded once the
	 * class-level conditions pass.
	 */
	@Configuration(proxyBeanMethods = false)
	@Conditional(McpServerModernAutoConfiguration.EnabledModernServerCondition.class)
	@EnableConfigurationProperties(McpServerModernProperties.class)
	static class RequestStateConfiguration {

		@Bean
		@ConditionalOnMissingBean
		AuthenticationPrincipalExtractor mcpRequestStatePrincipalExtractor() {
			return new AuthenticationPrincipalExtractor();
		}

		@Bean
		@ConditionalOnMissingBean
		RequestStateCodec mcpRequestStateCodec(McpServerModernProperties properties,
				@Qualifier("mcpServerJsonMapper") JsonMapper jsonMapper,
				AuthenticationPrincipalExtractor principalExtractor) {
			var codec = HmacRequestStateCodec.builder()
				.jsonMapper(new JacksonMcpJsonMapper(jsonMapper))
				.principalExtractor(principalExtractor);
			var secret = properties.getRequestStateSecret();
			if (StringUtils.hasText(secret)) {
				byte[] key = secret.getBytes(StandardCharsets.UTF_8);
				Assert.isTrue(key.length >= MIN_REQUEST_STATE_SECRET_BYTES,
						() -> McpServerModernProperties.CONFIG_PREFIX + ".request-state-secret must be at least "
								+ MIN_REQUEST_STATE_SECRET_BYTES + " bytes; it is " + key.length);
				codec.key(key);
			}
			var ttl = properties.getRequestStateTtl();
			if (ttl != null) {
				codec.ttl(ttl);
			}
			return codec.build();
		}

		/**
		 * Runs last, so that the {@code Authentication} is always in the transport
		 * context, and the {@code requestState} always bound to the principal. The
		 * builder does not expose its current context extractor, so this replaces any
		 * extractor set by an earlier customizer; only the
		 * {@code McpTransportContextExtractor<ServerRequest>} bean is wrapped.
		 */
		@Bean
		@Order(Ordered.LOWEST_PRECEDENCE)
		McpServerCustomizer<WebMvcModernServerTransport.Builder> mcpAuthenticationTransportContextCustomizer(
				ObjectProvider<McpTransportContextExtractor<ServerRequest>> contextExtractor,
				ObjectProvider<SecurityContextHolderStrategy> securityContextHolderStrategy) {
			return (builder) -> {
				var extractor = new AuthenticationMcpTransportContextExtractor<>(contextExtractor.getIfAvailable());
				securityContextHolderStrategy.ifAvailable(extractor::setSecurityContextHolderStrategy);
				builder.contextExtractor(extractor);
			};
		}

	}

}

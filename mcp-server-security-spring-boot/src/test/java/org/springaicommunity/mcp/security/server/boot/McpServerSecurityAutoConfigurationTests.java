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

import java.util.List;

import jakarta.servlet.Filter;
import org.junit.jupiter.api.Test;
import org.springaicommunity.mcp.security.server.config.McpServerOAuth2Configurer;

import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.context.properties.source.InvalidConfigurationPropertyValueException;
import org.springframework.boot.security.autoconfigure.SecurityAutoConfiguration;
import org.springframework.boot.security.autoconfigure.web.servlet.ServletWebSecurityAutoConfiguration;
import org.springframework.boot.security.oauth2.server.resource.autoconfigure.OAuth2ResourceServerAutoConfiguration;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.web.SecurityFilterChain;
import static org.assertj.core.api.Assertions.assertThat;

class McpServerSecurityAutoConfigurationTests {

	private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner().withConfiguration(
			AutoConfigurations.of(SecurityAutoConfiguration.class, ServletWebSecurityAutoConfiguration.class,
					OAuth2ResourceServerAutoConfiguration.class, McpServerSecurityAutoConfiguration.class));

	@Test
	void createFilterChain() {
		this.contextRunner
			.withPropertyValues("spring.security.oauth2.resourceserver.jwt.issuer-uri=https://example.com/issuer")
			.run((context) -> {
				// The context fails to start because it tries to resolve the JWT
				// decoder from the issuer URI, which is unreachable in tests. This
				// proves the auto-configuration was applied and tried to build the
				// SecurityFilterChain with the McpServerOAuth2Configurer.
				assertThat(context).hasFailed();
				assertThat(context.getStartupFailure()).hasMessageContaining("mcpServerSecurityFilterChain");
			});
	}

	@Test
	void userDefinedFilterChain() {
		this.contextRunner.withUserConfiguration(CustomSecurityConfiguration.class).run((context) -> {
			assertThat(context).hasSingleBean(SecurityFilterChain.class);
			assertThat(context).hasBean("customSecurityFilterChain");
			assertThat(context).doesNotHaveBean("mcpServerSecurityFilterChain");
		});
	}

	@Test
	void userDefinedFilterChainAndJwtUri() {
		this.contextRunner
			.withPropertyValues("spring.security.oauth2.resourceserver.jwt.issuer-uri=https://example.com/issuer")
			.withUserConfiguration(CustomSecurityConfiguration.class)
			.run((context) -> {
				assertThat(context).hasSingleBean(SecurityFilterChain.class);
				assertThat(context).hasBean("customSecurityFilterChain");
				assertThat(context).doesNotHaveBean("mcpServerSecurityFilterChain");
			});
	}

	@Test
	void issuerUriNotSet() {
		this.contextRunner.run((context) -> assertThat(context).getBeanNames(SecurityFilterChain.class)
			.containsExactly("defaultSecurityFilterChain"));
	}

	@Test
	void customizerBeansOverrideProperties() {
		this.contextRunner
			.withPropertyValues("spring.security.oauth2.resourceserver.jwt.issuer-uri=https://example.com/issuer")
			.withUserConfiguration(McpServerOAuth2CustomizerConfiguration.class)
			.run((context) -> {
				assertThat(context).hasNotFailed();
				var metadata = get(context, "/.well-known/oauth-protected-resource/mcp", "https://later.example.com");
				assertThat(metadata.getStatus()).isEqualTo(200);
				assertThat(metadata.getContentAsString())
					.contains("\"authorization_servers\":[\"https://example.com/issuer\"]");
				// customizers are applied in order
				assertThat(get(context, "/mcp", "https://later.example.com").getStatus()).isEqualTo(401);
				assertThat(get(context, "/mcp", "https://bean.example.com").getStatus()).isEqualTo(403);
				assertThat(get(context, "/mcp", "http://localhost:8080").getStatus()).isEqualTo(403);
			});
	}

	@Test
	void resourceIdentifierProperty() {
		this.contextRunner
			.withPropertyValues("spring.security.oauth2.resourceserver.jwt.issuer-uri=https://example.com/issuer",
					"spring.ai.mcp.server.security.resource-identifier=https://mcp.example.com/mcp")
			.withUserConfiguration(RejectingJwtDecoderConfiguration.class)
			.run((context) -> {
				assertThat(context).hasNotFailed();
				var metadata = get(context, "/.well-known/oauth-protected-resource/mcp", "http://localhost:8080");
				assertThat(metadata.getStatus()).isEqualTo(200);
				assertThat(metadata.getContentAsString()).contains("\"resource\":\"https://mcp.example.com/mcp\"");
				assertThat(get(context, "/mcp", "http://localhost:8080").getHeader(HttpHeaders.WWW_AUTHENTICATE))
					.contains("resource_metadata=\"https://mcp.example.com/.well-known/oauth-protected-resource/mcp\"");
			});
	}

	@Test
	void invalidResourceIdentifierProperty() {
		this.contextRunner
			.withPropertyValues("spring.security.oauth2.resourceserver.jwt.issuer-uri=https://example.com/issuer",
					"spring.ai.mcp.server.security.resource-identifier=/mcp")
			.withUserConfiguration(RejectingJwtDecoderConfiguration.class)
			.run((context) -> {
				assertThat(context).hasFailed();
				assertThat(context.getStartupFailure()).rootCause()
					.isInstanceOfSatisfying(InvalidConfigurationPropertyValueException.class, (ex) -> {
						assertThat(ex.getName()).isEqualTo("spring.ai.mcp.server.security.resource-identifier");
						assertThat(ex.getValue()).isEqualTo("/mcp");
						assertThat(ex.getReason()).isEqualTo("uri must be an absolute URI with a host");
					});
			});
	}

	private static MockHttpServletResponse get(ApplicationContext context, String path, String origin)
			throws Exception {
		var request = new MockHttpServletRequest("GET", path);
		request.addHeader(HttpHeaders.ORIGIN, origin);
		var response = new MockHttpServletResponse();
		context.getBean("springSecurityFilterChain", Filter.class).doFilter(request, response, new MockFilterChain());
		return response;
	}

	@Configuration(proxyBeanMethods = false)
	static class McpServerOAuth2CustomizerConfiguration {

		// registered first, to check that @Order wins
		@Bean
		@Order(1)
		Customizer<McpServerOAuth2Configurer> laterMcpServerOAuth2Customizer() {
			return (mcp) -> mcp.allowedOrigins(List.of("https://later.example.com"));
		}

		@Bean
		@Order(0)
		Customizer<McpServerOAuth2Configurer> mcpServerOAuth2Customizer() {
			return (mcp) -> {
				mcp.jwtDecoder((token) -> {
					throw new BadJwtException("rejected");
				});
				mcp.allowedOrigins(List.of("https://bean.example.com"));
			};
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class RejectingJwtDecoderConfiguration {

		@Bean
		Customizer<McpServerOAuth2Configurer> rejectingJwtDecoderCustomizer() {
			return (mcp) -> mcp.jwtDecoder((token) -> {
				throw new BadJwtException("rejected");
			});
		}

	}

	@Configuration(proxyBeanMethods = false)
	static class CustomSecurityConfiguration {

		@Bean
		SecurityFilterChain customSecurityFilterChain(HttpSecurity http) throws Exception {
			return http.authorizeHttpRequests(auth -> auth.anyRequest().authenticated()).build();
		}

	}

}

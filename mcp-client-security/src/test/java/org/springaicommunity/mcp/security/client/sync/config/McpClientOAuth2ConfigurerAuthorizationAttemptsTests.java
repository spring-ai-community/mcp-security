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

package org.springaicommunity.mcp.security.client.sync.config;

import java.util.ArrayList;
import java.util.List;

import jakarta.servlet.Filter;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springaicommunity.mcp.security.client.sync.oauth2.AuthorizationAttemptsFilter;
import org.springaicommunity.mcp.security.client.sync.oauth2.ScopeStepUpAuthorizationRequiredException;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.InMemoryMcpClientRegistrationRepository;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.ObjectPostProcessor;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.oauth2.client.ClientAuthorizationRequiredException;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter;
import org.springframework.security.oauth2.core.OAuth2AuthorizationException;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.context.junit.jupiter.web.SpringJUnitWebConfig;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

/**
 * Checks that {@link McpClientOAuth2Configurer} stops authorization loops, with the
 * Spring Security OAuth2 client filters.
 *
 * @author Daniel Garnier-Moiroux
 */
class McpClientOAuth2ConfigurerAuthorizationAttemptsTests {

	private final MockHttpSession session = new MockHttpSession();

	@Nested
	@SpringJUnitWebConfig(SecurityConfiguration.class)
	class Capped {

		@Autowired
		private WebApplicationContext context;

		@Autowired
		private SecurityFilterChain securityFilterChain;

		@Autowired
		private List<AuthorizationAttemptsFilter> postProcessedFilters;

		@Test
		void stopsAuthorizingAfterMaxAttempts() throws Exception {
			var mvc = buildMvc(this.context);
			for (int i = 0; i < 3; i++) {
				assertRedirectsToAuthorizationServer(mvc);
			}

			assertThatExceptionOfType(OAuth2AuthorizationException.class).isThrownBy(() -> mvc
				.perform(get("/chat").session(McpClientOAuth2ConfigurerAuthorizationAttemptsTests.this.session)));
		}

		@Test
		void keepsAuthorizingOnScopeStepUps() throws Exception {
			var mvc = buildMvc(this.context, new ScopeStepUpAuthorizationRequiredException("advertised"));
			for (int i = 0; i < 5; i++) {
				assertRedirectsToAuthorizationServer(mvc);
			}
		}

		@Test
		void filterIsPostProcessedAndComesAfterRedirectFilter() {
			List<Filter> filters = this.securityFilterChain.getFilters();
			var redirectFilter = filterOfType(filters, OAuth2AuthorizationRequestRedirectFilter.class);
			var attemptsFilter = filterOfType(filters, AuthorizationAttemptsFilter.class);

			assertThat(filters.indexOf(attemptsFilter)).isGreaterThan(filters.indexOf(redirectFilter));
			assertThat(this.postProcessedFilters).containsExactly(attemptsFilter);
		}

	}

	@Nested
	@SpringJUnitWebConfig(UncappedConfiguration.class)
	class Uncapped {

		@Autowired
		private WebApplicationContext context;

		@Autowired
		private SecurityFilterChain securityFilterChain;

		@Test
		void keepsAuthorizing() throws Exception {
			var mvc = buildMvc(this.context);
			for (int i = 0; i < 5; i++) {
				assertRedirectsToAuthorizationServer(mvc);
			}
		}

		@Test
		void filterIsNotAdded() {
			assertThat(this.securityFilterChain.getFilters()).noneMatch(AuthorizationAttemptsFilter.class::isInstance);
		}

	}

	private void assertRedirectsToAuthorizationServer(MockMvc mvc) throws Exception {
		var location = mvc.perform(get("/chat").session(this.session)).andReturn().getResponse().getRedirectedUrl();
		assertThat(location).startsWith("http://localhost:1/authorize?");
	}

	private static MockMvc buildMvc(WebApplicationContext context) {
		return buildMvc(context, new ClientAuthorizationRequiredException("advertised"));
	}

	private static MockMvc buildMvc(WebApplicationContext context, ClientAuthorizationRequiredException exception) {
		// Like an MCP client called from a controller, without a valid token
		Filter authorizationRequired = (request, response, chain) -> {
			throw exception;
		};
		return MockMvcBuilders.webAppContextSetup(context)
			.addFilters(context.getBean("springSecurityFilterChain", Filter.class), authorizationRequired)
			.build();
	}

	private static <T extends Filter> T filterOfType(List<Filter> filters, Class<T> type) {
		return filters.stream().filter(type::isInstance).map(type::cast).findFirst().orElseThrow();
	}

	@Configuration
	@EnableWebSecurity
	static class SecurityConfiguration {

		@Bean
		List<AuthorizationAttemptsFilter> postProcessedFilters() {
			return new ArrayList<>();
		}

		@Bean
		SecurityFilterChain securityFilterChain(HttpSecurity http,
				List<AuthorizationAttemptsFilter> postProcessedFilters) {
			return http.authorizeHttpRequests(authorize -> authorize.anyRequest().permitAll())
				.with(new McpClientOAuth2Configurer(),
						mcp -> mcp.withObjectPostProcessor(new ObjectPostProcessor<AuthorizationAttemptsFilter>() {
							@Override
							public <O extends AuthorizationAttemptsFilter> O postProcess(O filter) {
								postProcessedFilters.add(filter);
								return filter;
							}
						}))
				.build();
		}

		@Bean
		InMemoryMcpClientRegistrationRepository clientRegistrationRepository() {
			return McpClientOAuth2ConfigurerIssuerValidationTests.SecurityConfiguration
				.clientRegistrationRepositoryWithRegistrations();
		}

	}

	@Configuration
	@EnableWebSecurity
	static class UncappedConfiguration {

		// Set before http.with(), so it takes precedence over this bean
		@Bean
		Customizer<McpClientOAuth2Configurer> maxAuthorizationAttemptsCustomizer() {
			return mcp -> mcp.maxAuthorizationAttempts(5);
		}

		@Bean
		SecurityFilterChain securityFilterChain(HttpSecurity http) {
			return http.authorizeHttpRequests(authorize -> authorize.anyRequest().permitAll())
				.with(McpClientOAuth2Configurer.mcpClientOAuth2().maxAuthorizationAttempts(null),
						Customizer.withDefaults())
				.build();
		}

		@Bean
		InMemoryMcpClientRegistrationRepository clientRegistrationRepository() {
			return McpClientOAuth2ConfigurerIssuerValidationTests.SecurityConfiguration
				.clientRegistrationRepositoryWithRegistrations();
		}

	}

}

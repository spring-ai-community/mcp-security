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

import jakarta.servlet.Filter;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.mock.web.MockServletContext;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Checks how {@link McpClientOAuth2Configurer} serves Client ID Metadata Documents.
 *
 * @author Daniel Garnier-Moiroux
 */
class McpClientOAuth2ConfigurerCimdTests {

	private static final String METADATA_DOCUMENT_PATH = "/my-client/client-id-metadata.json";

	private @Nullable AnnotationConfigWebApplicationContext context;

	@AfterEach
	void tearDown() {
		if (this.context != null) {
			this.context.close();
		}
	}

	@Test
	void servesMetadataDocumentWithRequestBaseUrl() throws Exception {
		mvc(DefaultSecurityConfiguration.class).perform(get(METADATA_DOCUMENT_PATH))
			.andExpect(status().isOk())
			.andExpect(jsonPath("$.client_id").value("http://localhost" + METADATA_DOCUMENT_PATH))
			.andExpect(jsonPath("$.redirect_uris[0]").value("http://localhost/authorize/oauth2/code/my-client"));
	}

	@Test
	void usesBaseUrl() throws Exception {
		mvc(BaseUrlSecurityConfiguration.class).perform(get(METADATA_DOCUMENT_PATH))
			.andExpect(status().isOk())
			.andExpect(jsonPath("$.client_id").value("https://app.example.com/app" + METADATA_DOCUMENT_PATH))
			.andExpect(jsonPath("$.redirect_uris[0]")
				.value("https://app.example.com/app/authorize/oauth2/code/my-client"));
	}

	@Test
	void doesNotServeMetadataDocumentWhenCimdDisabled() throws Exception {
		mvc(CimdDisabledSecurityConfiguration.class).perform(get(METADATA_DOCUMENT_PATH))
			.andExpect(status().isNotFound());
	}

	@Test
	void appliesCustomizerBeans() throws Exception {
		mvc(DefaultSecurityConfiguration.class, BaseUrlCustomizerConfiguration.class)
			.perform(get(METADATA_DOCUMENT_PATH))
			.andExpect(status().isOk())
			.andExpect(jsonPath("$.client_id").value("https://bean.example.com" + METADATA_DOCUMENT_PATH));
	}

	@Test
	void appliesCustomizerBeansInOrder() throws Exception {
		// registered in reverse order, to check that @Order wins
		mvc(DefaultSecurityConfiguration.class, LaterBaseUrlCustomizerConfiguration.class,
				BaseUrlCustomizerConfiguration.class)
			.perform(get(METADATA_DOCUMENT_PATH))
			.andExpect(status().isOk())
			.andExpect(jsonPath("$.client_id").value("https://later.example.com" + METADATA_DOCUMENT_PATH));
	}

	@Test
	void customizerBeanDisablesCimd() throws Exception {
		mvc(DefaultSecurityConfiguration.class, CimdDisabledCustomizerConfiguration.class)
			.perform(get(METADATA_DOCUMENT_PATH))
			.andExpect(status().isNotFound());
	}

	@Test
	void securityFilterChainCustomizerOverridesCustomizerBeans() throws Exception {
		mvc(OverridingSecurityConfiguration.class, CimdDisabledCustomizerConfiguration.class,
				BaseUrlCustomizerConfiguration.class)
			.perform(get(METADATA_DOCUMENT_PATH))
			.andExpect(status().isOk())
			.andExpect(jsonPath("$.client_id").value("https://chain.example.com" + METADATA_DOCUMENT_PATH));
	}

	@Test
	void configurerSettingsOverrideCustomizerBeans() throws Exception {
		mvc(PreconfiguredSecurityConfiguration.class, CimdDisabledCustomizerConfiguration.class,
				BaseUrlCustomizerConfiguration.class)
			.perform(get(METADATA_DOCUMENT_PATH))
			.andExpect(status().isOk())
			.andExpect(jsonPath("$.client_id").value("https://preconfigured.example.com" + METADATA_DOCUMENT_PATH));
	}

	@Test
	void configurerSettingsOverrideCustomizerBeansWhenCimdDisabled() throws Exception {
		mvc(PreconfiguredCimdDisabledSecurityConfiguration.class, CimdEnabledCustomizerConfiguration.class)
			.perform(get(METADATA_DOCUMENT_PATH))
			.andExpect(status().isNotFound());
	}

	@Test
	void ignoresCustomizerBeansOfOtherTypes() throws Exception {
		mvc(DefaultSecurityConfiguration.class, OtherCustomizersConfiguration.class)
			.perform(get(METADATA_DOCUMENT_PATH))
			.andExpect(status().isOk())
			.andExpect(jsonPath("$.client_id").value("http://localhost" + METADATA_DOCUMENT_PATH));
	}

	private MockMvc mvc(Class<?>... configurations) {
		var context = new AnnotationConfigWebApplicationContext();
		this.context = context;
		context.setServletContext(new MockServletContext());
		context.register(configurations);
		context.refresh();
		return MockMvcBuilders.webAppContextSetup(context)
			.addFilters(context.getBean("springSecurityFilterChain", Filter.class))
			.build();
	}

	@Configuration
	@EnableWebSecurity
	static class DefaultSecurityConfiguration {

		@Bean
		SecurityFilterChain securityFilterChain(HttpSecurity http) {
			return http.authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
				.with(McpClientOAuth2Configurer.mcpClientOAuth2(), Customizer.withDefaults())
				.build();
		}

	}

	@Configuration
	@EnableWebSecurity
	static class BaseUrlSecurityConfiguration {

		@Bean
		SecurityFilterChain securityFilterChain(HttpSecurity http) {
			return http.authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
				.with(McpClientOAuth2Configurer.mcpClientOAuth2(), mcp -> mcp.baseUrl("https://app.example.com/app/"))
				.build();
		}

	}

	@Configuration
	@EnableWebSecurity
	static class OverridingSecurityConfiguration {

		@Bean
		SecurityFilterChain securityFilterChain(HttpSecurity http) {
			return http.authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
				.with(McpClientOAuth2Configurer.mcpClientOAuth2(),
						mcp -> mcp.cimd(true).baseUrl("https://chain.example.com"))
				.build();
		}

	}

	@Configuration
	static class BaseUrlCustomizerConfiguration {

		@Bean
		@Order(0)
		Customizer<McpClientOAuth2Configurer> baseUrlCustomizer() {
			return mcp -> mcp.baseUrl("https://bean.example.com");
		}

	}

	@Configuration
	static class LaterBaseUrlCustomizerConfiguration {

		@Bean
		@Order(1)
		Customizer<McpClientOAuth2Configurer> laterBaseUrlCustomizer() {
			return mcp -> mcp.baseUrl("https://later.example.com");
		}

	}

	@Configuration
	static class CimdDisabledCustomizerConfiguration {

		@Bean
		Customizer<McpClientOAuth2Configurer> cimdDisabledCustomizer() {
			return mcp -> mcp.cimd(false);
		}

	}

	@Configuration
	@EnableWebSecurity
	static class PreconfiguredSecurityConfiguration {

		@Bean
		SecurityFilterChain securityFilterChain(HttpSecurity http) {
			return http.authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
				.with(McpClientOAuth2Configurer.mcpClientOAuth2()
					.cimd(true)
					.baseUrl("https://preconfigured.example.com"), Customizer.withDefaults())
				.build();
		}

	}

	@Configuration
	@EnableWebSecurity
	static class PreconfiguredCimdDisabledSecurityConfiguration {

		@Bean
		SecurityFilterChain securityFilterChain(HttpSecurity http) {
			return http.authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
				.with(McpClientOAuth2Configurer.mcpClientOAuth2().cimd(false), Customizer.withDefaults())
				.build();
		}

	}

	@Configuration
	static class CimdEnabledCustomizerConfiguration {

		@Bean
		Customizer<McpClientOAuth2Configurer> cimdEnabledCustomizer() {
			return mcp -> mcp.cimd(true);
		}

	}

	@Configuration
	static class OtherCustomizersConfiguration {

		@Bean
		@SuppressWarnings("rawtypes")
		Customizer rawCustomizer() {
			return (Customizer<HttpSecurity>) http -> http.getSharedObjects();
		}

		@Bean
		Customizer<?> wildcardCustomizer() {
			return (Customizer<HttpSecurity>) http -> http.getSharedObjects();
		}

		@Bean
		Customizer<HttpSecurity> httpSecurityCustomizer() {
			return http -> http.getSharedObjects();
		}

	}

	@Configuration
	@EnableWebSecurity
	static class CimdDisabledSecurityConfiguration {

		@Bean
		SecurityFilterChain securityFilterChain(HttpSecurity http) {
			return http.authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
				.with(McpClientOAuth2Configurer.mcpClientOAuth2(), mcp -> mcp.cimd(false))
				.build();
		}

	}

}

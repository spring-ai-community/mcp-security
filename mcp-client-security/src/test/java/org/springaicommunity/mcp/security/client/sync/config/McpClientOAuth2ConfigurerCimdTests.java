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
	static class CimdDisabledSecurityConfiguration {

		@Bean
		SecurityFilterChain securityFilterChain(HttpSecurity http) {
			return http.authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
				.with(McpClientOAuth2Configurer.mcpClientOAuth2(), mcp -> mcp.cimd(false))
				.build();
		}

	}

}

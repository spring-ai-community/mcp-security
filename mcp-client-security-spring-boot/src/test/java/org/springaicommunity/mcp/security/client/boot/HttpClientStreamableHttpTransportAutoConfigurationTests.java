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

package org.springaicommunity.mcp.security.client.boot;

import java.util.Arrays;
import java.util.List;

import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import org.junit.jupiter.api.Test;
import org.springaicommunity.mcp.security.client.sync.oauth2.http.client.OAuth2AuthorizationCodeSyncHttpRequestCustomizer;
import org.springaicommunity.mcp.security.client.sync.oauth2.http.client.OAuth2HttpClientTransportCustomizer;

import org.springframework.ai.mcp.customizer.McpClientCustomizer;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientAutoConfiguration;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.core.ResolvableType;
import org.springframework.security.oauth2.client.AuthorizedClientServiceOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * Tests for {@link HttpClientStreamableHttpTransportAutoConfiguration}.
 *
 * @author Daniel Garnier-Moiroux
 */
class HttpClientStreamableHttpTransportAutoConfigurationTests {

	private static final ResolvableType TRANSPORT_CUSTOMIZER_CLASS = ResolvableType
		.forClassWithGenerics(McpClientCustomizer.class, HttpClientStreamableHttpTransport.Builder.class);

	private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(McpOAuth2ClientAutoConfiguration.class,
				OAuth2ClientAutoConfiguration.class, HttpClientStreamableHttpTransportAutoConfiguration.class));

	@Test
	void defaults() {
		this.contextRunner.withUserConfiguration(CustomOAuth2AuthorizedClientManagerConfiguration.class)
			.run(context -> {
				assertThat(context).hasSingleBean(OAuth2HttpClientTransportCustomizer.class);
				assertThat(context).doesNotHaveBean("preRegisteredClientCustomizer");
				assertThat(getTransportCustomizers(context)).hasSize(1);
			});
	}

	@Test
	void customizerStoresTokensByPrincipal() {
		this.contextRunner.run(context -> assertThat(context.getBean(OAuth2HttpClientTransportCustomizer.class))
			.extracting("authorizedClientManager")
			.isInstanceOf(AuthorizedClientServiceOAuth2AuthorizedClientManager.class)
			.extracting("authorizedClientService")
			.isSameAs(context.getBean(OAuth2AuthorizedClientService.class)));
	}

	@Test
	void customizerDoesNotUseOAuth2AuthorizedClientManagerBean() {
		this.contextRunner.withUserConfiguration(CustomOAuth2AuthorizedClientManagerConfiguration.class)
			.run(context -> assertThat(context.getBean(OAuth2HttpClientTransportCustomizer.class))
				.extracting("authorizedClientManager")
				.isNotSameAs(context.getBean(OAuth2AuthorizedClientManager.class)));
	}

	@Test
	void customizerStoresTokensInSessionWhenAnonymousEnabled() {
		this.contextRunner.withPropertyValues("spring.ai.mcp.client.authorization.anonymous.enabled=true")
			.run(context -> {
				assertThat(context.getBean(OAuth2AuthorizedClientRepository.class))
					.isInstanceOf(HttpSessionOAuth2AuthorizedClientRepository.class);
				assertThat(context.getBean(OAuth2HttpClientTransportCustomizer.class))
					.extracting("authorizedClientManager")
					.isInstanceOf(DefaultOAuth2AuthorizedClientManager.class)
					.extracting("authorizedClientRepository")
					.isSameAs(context.getBean(OAuth2AuthorizedClientRepository.class));
			});
	}

	@Test
	void customizerWithoutBaseUrl() {
		this.contextRunner.withUserConfiguration(CustomOAuth2AuthorizedClientManagerConfiguration.class)
			.run(context -> assertThat(context.getBean(OAuth2HttpClientTransportCustomizer.class)).extracting("baseUrl")
				.isNull());
	}

	@Test
	void customizerUsesBaseUrl() {
		this.contextRunner.withUserConfiguration(CustomOAuth2AuthorizedClientManagerConfiguration.class)
			.withPropertyValues("spring.ai.mcp.client.authorization.base-url=https://app.example.com")
			.run(context -> assertThat(context.getBean(OAuth2HttpClientTransportCustomizer.class)).extracting("baseUrl")
				.isEqualTo("https://app.example.com"));
	}

	@Test
	void cimdEnabledWithPreRegisteredClient() {
		this.contextRunner
			.withPropertyValues("spring.security.oauth2.client.registration.test.client-id=test-client-id",
					"spring.security.oauth2.client.registration.test.client-secret=test-client-secret",
					"spring.security.oauth2.client.registration.test.authorization-grant-type=client_credentials",
					"spring.security.oauth2.client.provider.test.token-uri=https://example.com/oauth2/token")
			.withUserConfiguration(CustomOAuth2AuthorizedClientManagerConfiguration.class)
			.run(context -> {
				assertThat(context).hasSingleBean(OAuth2HttpClientTransportCustomizer.class);
				assertThat(context).doesNotHaveBean("preRegisteredClientCustomizer");
			});
	}

	@Test
	void cimdDisabledDcrEnabled() {
		this.contextRunner
			.withPropertyValues("spring.ai.mcp.client.authorization.cimd.enabled=false",
					"spring.ai.mcp.client.authorization.dynamic-client-registration.enabled=true")
			.withUserConfiguration(CustomOAuth2AuthorizedClientManagerConfiguration.class)
			.run(context -> {
				assertThat(context).hasSingleBean(OAuth2HttpClientTransportCustomizer.class);
				assertThat(context).doesNotHaveBean("preRegisteredClientCustomizer");
			});
	}

	@Test
	void customClientRegistrationRepositoryPreRegisteredCustomizer() {
		this.contextRunner.withUserConfiguration(CustomClientRegistrationRepositoryConfiguration.class).run(context -> {
			assertThat(context).doesNotHaveBean(OAuth2HttpClientTransportCustomizer.class)
				.hasBean("preRegisteredClientCustomizer");
		});
	}

	@Test
	void preRegisteredCustomizer() {
		this.contextRunner
			.withPropertyValues("spring.ai.mcp.client.authorization.cimd.enabled=false",
					"spring.ai.mcp.client.authorization.dynamic-client-registration.enabled=false",
					"spring.security.oauth2.client.registration.test.client-id=test-client-id",
					"spring.security.oauth2.client.registration.test.client-secret=test-client-secret",
					"spring.security.oauth2.client.registration.test.authorization-grant-type=client_credentials",
					"spring.security.oauth2.client.provider.test.token-uri=https://example.com/oauth2/token")
			.withUserConfiguration(CustomOAuth2AuthorizedClientManagerConfiguration.class)
			.run(context -> {
				var customizers = getTransportCustomizers(context);
				assertThat(customizers).hasSize(1);

				var transportBuilder = mock(HttpClientStreamableHttpTransport.Builder.class);
				customizers.get(0).customize("test", transportBuilder);
				verify(transportBuilder)
					.addHttpRequestCustomizer(any(OAuth2AuthorizationCodeSyncHttpRequestCustomizer.class));
			});
	}

	@Test
	void cimdAndDcrDisabledNoRegistrationNoopCustomizer() {
		this.contextRunner
			.withPropertyValues("spring.ai.mcp.client.authorization.cimd.enabled=false",
					"spring.ai.mcp.client.authorization.dynamic-client-registration.enabled=false")
			.withUserConfiguration(CustomOAuth2AuthorizedClientManagerConfiguration.class)
			.run(context -> {
				assertThat(context).hasBean("preRegisteredClientCustomizer");
				var customizers = getTransportCustomizers(context);
				assertThat(customizers).hasSize(1)
					.first()
					.satisfies(HttpClientStreamableHttpTransportAutoConfigurationTests::assertNoopCustomizer);
			});
	}

	@Test
	void multipleRegistrations() {
		this.contextRunner
			.withPropertyValues("spring.ai.mcp.client.authorization.cimd.enabled=false",
					"spring.ai.mcp.client.authorization.dynamic-client-registration.enabled=false",
					"spring.security.oauth2.client.registration.first.client-id=first-client-id",
					"spring.security.oauth2.client.registration.first.client-secret=first-client-secret",
					"spring.security.oauth2.client.registration.first.authorization-grant-type=client_credentials",
					"spring.security.oauth2.client.provider.first.token-uri=https://example.com/oauth2/token",
					"spring.security.oauth2.client.registration.second.client-id=second-client-id",
					"spring.security.oauth2.client.registration.second.client-secret=second-client-secret",
					"spring.security.oauth2.client.registration.second.authorization-grant-type=client_credentials",
					"spring.security.oauth2.client.provider.second.token-uri=https://example.com/oauth2/token")
			.withUserConfiguration(CustomOAuth2AuthorizedClientManagerConfiguration.class)
			.run(context -> {
				assertThat(context).doesNotHaveBean(OAuth2HttpClientTransportCustomizer.class)
					.hasBean("preRegisteredClientCustomizer");
				var customizers = getTransportCustomizers(context);
				assertThat(customizers).hasSize(1)
					.first()
					.satisfies(HttpClientStreamableHttpTransportAutoConfigurationTests::assertNoopCustomizer);
			});
	}

	@Test
	void dcrExplicitlyEnabled() {
		this.contextRunner
			.withPropertyValues("spring.ai.mcp.client.authorization.dynamic-client-registration.enabled=true")
			.withUserConfiguration(CustomOAuth2AuthorizedClientManagerConfiguration.class)
			.run(context -> {
				assertThat(context).hasSingleBean(OAuth2HttpClientTransportCustomizer.class);
				assertThat(context).doesNotHaveBean("preRegisteredClientCustomizer");
			});
	}

	@Test
	void backsOffOAuth2HttpClientTransportCustomizer() {
		this.contextRunner.withUserConfiguration(CustomOAuth2HttpClientTransportCustomizerConfiguration.class)
			.run(context -> {
				assertThat(context).hasSingleBean(OAuth2HttpClientTransportCustomizer.class);
				assertThat(context.getBean(OAuth2HttpClientTransportCustomizer.class)).isSameAs(
						context.getBean(CustomOAuth2HttpClientTransportCustomizerConfiguration.class).customCustomizer);
			});
	}

	@Test
	void backsOffPreRegisteredClientCustomizer() {
		this.contextRunner
			.withPropertyValues("spring.ai.mcp.client.authorization.cimd.enabled=false",
					"spring.ai.mcp.client.authorization.dynamic-client-registration.enabled=false",
					"spring.security.oauth2.client.registration.test.client-id=test-client-id",
					"spring.security.oauth2.client.registration.test.client-secret=test-client-secret",
					"spring.security.oauth2.client.registration.test.authorization-grant-type=client_credentials",
					"spring.security.oauth2.client.provider.test.token-uri=https://example.com/oauth2/token")
			.withUserConfiguration(CustomMcpClientCustomizerConfiguration.class)
			.run(context -> {
				var customizers = getTransportCustomizers(context);
				assertThat(customizers).hasSize(1)
					.first()
					.isSameAs(context.getBean(CustomMcpClientCustomizerConfiguration.class).customCustomizer);
			});
	}

	private static void assertNoopCustomizer(
			McpClientCustomizer<HttpClientStreamableHttpTransport.Builder> customizer) {
		var transportBuilder = mock(HttpClientStreamableHttpTransport.Builder.class);
		customizer.customize("test", transportBuilder);
		verifyNoInteractions(transportBuilder);
	}

	@SuppressWarnings("unchecked")
	private static List<McpClientCustomizer<HttpClientStreamableHttpTransport.Builder>> getTransportCustomizers(
			ApplicationContext context) {
		return Arrays.stream(context.getBeanNamesForType(TRANSPORT_CUSTOMIZER_CLASS))
			.map(name -> (McpClientCustomizer<HttpClientStreamableHttpTransport.Builder>) context.getBean(name))
			.toList();
	}

	@Configuration
	static class CustomOAuth2AuthorizedClientManagerConfiguration {

		@Bean
		OAuth2AuthorizedClientManager oAuth2AuthorizedClientManager() {
			return mock(OAuth2AuthorizedClientManager.class);
		}

	}

	@Configuration
	@Import(CustomOAuth2AuthorizedClientManagerConfiguration.class)
	static class CustomClientRegistrationRepositoryConfiguration {

		@Bean
		ClientRegistrationRepository clientRegistrationRepository() {
			return mock(ClientRegistrationRepository.class);
		}

	}

	@Configuration
	@Import(CustomOAuth2AuthorizedClientManagerConfiguration.class)
	static class CustomOAuth2HttpClientTransportCustomizerConfiguration {

		final OAuth2HttpClientTransportCustomizer customCustomizer = mock(OAuth2HttpClientTransportCustomizer.class);

		@Bean
		OAuth2HttpClientTransportCustomizer oAuth2HttpClientTransportCustomizer() {
			return this.customCustomizer;
		}

	}

	@Configuration
	@Import(CustomOAuth2AuthorizedClientManagerConfiguration.class)
	static class CustomMcpClientCustomizerConfiguration {

		@SuppressWarnings("unchecked")
		final McpClientCustomizer<HttpClientStreamableHttpTransport.Builder> customCustomizer = mock(
				McpClientCustomizer.class);

		@Bean
		McpClientCustomizer<HttpClientStreamableHttpTransport.Builder> mcpClientCustomizer() {
			return this.customCustomizer;
		}

	}

}

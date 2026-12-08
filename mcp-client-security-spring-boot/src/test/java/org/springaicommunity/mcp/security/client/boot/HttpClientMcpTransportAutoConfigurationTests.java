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

import java.net.URI;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import io.modelcontextprotocol.common.McpTransportContext;
import io.modelcontextprotocol.modern.JsonRpc.JSONRPCRequest;
import io.modelcontextprotocol.modern.client.McpClient;
import io.modelcontextprotocol.modern.client.transport.HttpClientMcpTransport;
import io.modelcontextprotocol.modern.client.transport.McpHttpAuthorizationErrorHandler;
import io.modelcontextprotocol.modern.client.transport.McpHttpRequest;
import io.modelcontextprotocol.modern.client.transport.McpHttpRequestCustomizer;
import io.modelcontextprotocol.modern.client.transport.McpHttpRequestHeaders;
import io.modelcontextprotocol.modern.client.transport.McpTransportRequest;
import org.assertj.core.api.InstanceOfAssertFactories;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springaicommunity.mcp.security.client.sync.AuthenticationMcpTransportContextProvider;
import org.springaicommunity.mcp.security.client.sync.oauth2.McpOAuth2AuthorizedClientManager;
import org.springaicommunity.mcp.security.client.sync.oauth2.http.client.OAuth2HttpClientTransportCustomizer;
import org.springaicommunity.mcp.security.client.sync.oauth2.http.client.modern.OAuth2HttpClientMcpTransportCustomizer;

import org.springframework.ai.mcp.client.common.autoconfigure.McpClientModernAutoConfiguration;
import org.springframework.ai.mcp.customizer.McpClientCustomizer;
import org.springframework.beans.factory.NoUniqueBeanDefinitionException;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientAutoConfiguration;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.core.ResolvableType;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.oauth2.client.ClientCredentialsOAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.RefreshTokenOAuth2AuthorizedClientProvider;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.core.OAuth2AccessToken;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * Tests for {@link HttpClientMcpTransportAutoConfiguration}.
 *
 * @author Daniel Garnier-Moiroux
 */
class HttpClientMcpTransportAutoConfigurationTests {

	private static final ResolvableType TRANSPORT_CUSTOMIZER_CLASS = ResolvableType
		.forClassWithGenerics(McpClientCustomizer.class, HttpClientMcpTransport.Builder.class);

	private static final ResolvableType LEGACY_TRANSPORT_CUSTOMIZER_CLASS = ResolvableType
		.forClassWithGenerics(McpClientCustomizer.class, HttpClientStreamableHttpTransport.Builder.class);

	private static final ResolvableType CLIENT_CUSTOMIZER_CLASS = ResolvableType
		.forClassWithGenerics(McpClientCustomizer.class, McpClient.SyncBuilder.class);

	private final WebApplicationContextRunner contextRunner = new WebApplicationContextRunner()
		.withConfiguration(AutoConfigurations.of(McpOAuth2ClientAutoConfiguration.class,
				OAuth2ClientAutoConfiguration.class, HttpClientMcpTransportAutoConfiguration.class));

	@Test
	void customizerStoresTokensByPrincipal() {
		this.contextRunner.run(context -> assertThat(context.getBean(OAuth2HttpClientMcpTransportCustomizer.class))
			.extracting("authorizedClientManager")
			.isInstanceOf(McpOAuth2AuthorizedClientManager.class)
			.extracting("delegate.authorizedClientService")
			.isSameAs(context.getBean(OAuth2AuthorizedClientService.class)));
	}

	@Test
	void customizerDoesNotUseOAuth2AuthorizedClientManagerBean() {
		this.contextRunner.withUserConfiguration(CustomOAuth2AuthorizedClientManagerConfiguration.class)
			.run(context -> assertThat(context.getBean(OAuth2HttpClientMcpTransportCustomizer.class))
				.extracting("authorizedClientManager")
				.isInstanceOf(McpOAuth2AuthorizedClientManager.class)
				.isNotSameAs(context.getBean(OAuth2AuthorizedClientManager.class)));
	}

	@Test
	void customizerRefreshesTokensWithMcpRefreshTokenProvider() {
		this.contextRunner.run(context -> assertThat(context.getBean(OAuth2HttpClientMcpTransportCustomizer.class))
			.extracting("authorizedClientManager.delegate.authorizedClientProvider.authorizedClientProviders")
			.asInstanceOf(InstanceOfAssertFactories.LIST)
			.contains(context.getBean("mcpRefreshTokenAuthorizedClientProvider")));
	}

	@Test
	void customizerRefreshesTokensWithRefreshTokenProviderBean() {
		this.contextRunner.withUserConfiguration(RefreshTokenProviderConfiguration.class)
			.run(context -> assertThat(context.getBean(OAuth2HttpClientMcpTransportCustomizer.class))
				.extracting("authorizedClientManager.delegate.authorizedClientProvider.authorizedClientProviders")
				.asInstanceOf(InstanceOfAssertFactories.LIST)
				.contains(context.getBean(RefreshTokenOAuth2AuthorizedClientProvider.class)));
	}

	@Test
	void customizerUsesSingleAuthorizedClientProviderBean() {
		this.contextRunner.withUserConfiguration(ClientCredentialsProviderConfiguration.class)
			.run(context -> assertThat(context.getBean(OAuth2HttpClientMcpTransportCustomizer.class))
				.extracting("authorizedClientManager.delegate.authorizedClientProvider.authorizedClientProviders")
				.asInstanceOf(InstanceOfAssertFactories.LIST)
				.contains(context.getBean(ClientCredentialsOAuth2AuthorizedClientProvider.class))
				.noneMatch(RefreshTokenOAuth2AuthorizedClientProvider.class::isInstance));
	}

	@Test
	void customizerFailsWithMultipleAuthorizedClientProviderBeans() {
		this.contextRunner
			.withUserConfiguration(RefreshTokenProviderConfiguration.class,
					ClientCredentialsProviderConfiguration.class)
			.run(context -> assertThat(context).hasFailed()
				.getFailure()
				.rootCause()
				.isInstanceOf(NoUniqueBeanDefinitionException.class));
	}

	@Test
	void backsOffWithoutAuthorizedClientService() {
		new WebApplicationContextRunner()
			.withConfiguration(AutoConfigurations.of(McpOAuth2ClientAutoConfiguration.class,
					HttpClientMcpTransportAutoConfiguration.class))
			.run(context -> assertThat(context).hasNotFailed()
				.doesNotHaveBean(OAuth2HttpClientMcpTransportCustomizer.class)
				.doesNotHaveBean("preRegisteredClientMcpTransportCustomizer"));
	}

	@Test
	void defaults() {
		this.contextRunner.withUserConfiguration(CustomOAuth2AuthorizedClientManagerConfiguration.class)
			.run(context -> {
				assertThat(context).hasSingleBean(OAuth2HttpClientMcpTransportCustomizer.class);
				assertThat(context).doesNotHaveBean("preRegisteredClientMcpTransportCustomizer");
				assertThat(getTransportCustomizers(context)).hasSize(1);
			});
	}

	@Test
	void customizerWithoutBaseUrl() {
		this.contextRunner.withUserConfiguration(CustomOAuth2AuthorizedClientManagerConfiguration.class)
			.run(context -> assertThat(context.getBean(OAuth2HttpClientMcpTransportCustomizer.class))
				.extracting("baseUrl")
				.isNull());
	}

	@Test
	void customizerUsesBaseUrl() {
		this.contextRunner.withUserConfiguration(CustomOAuth2AuthorizedClientManagerConfiguration.class)
			.withPropertyValues("spring.ai.mcp.client.authorization.base-url=https://app.example.com")
			.run(context -> assertThat(context.getBean(OAuth2HttpClientMcpTransportCustomizer.class))
				.extracting("baseUrl")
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
				assertThat(context).hasSingleBean(OAuth2HttpClientMcpTransportCustomizer.class);
				assertThat(context).doesNotHaveBean("preRegisteredClientMcpTransportCustomizer");
			});
	}

	@Test
	void cimdDisabledDcrEnabled() {
		this.contextRunner
			.withPropertyValues("spring.ai.mcp.client.authorization.cimd.enabled=false",
					"spring.ai.mcp.client.authorization.dynamic-client-registration.enabled=true")
			.withUserConfiguration(CustomOAuth2AuthorizedClientManagerConfiguration.class)
			.run(context -> {
				assertThat(context).hasSingleBean(OAuth2HttpClientMcpTransportCustomizer.class);
				assertThat(context).doesNotHaveBean("preRegisteredClientMcpTransportCustomizer");
			});
	}

	@Test
	void dcrExplicitlyEnabled() {
		this.contextRunner
			.withPropertyValues("spring.ai.mcp.client.authorization.dynamic-client-registration.enabled=true")
			.withUserConfiguration(CustomOAuth2AuthorizedClientManagerConfiguration.class)
			.run(context -> {
				assertThat(context).hasSingleBean(OAuth2HttpClientMcpTransportCustomizer.class);
				assertThat(context).doesNotHaveBean("preRegisteredClientMcpTransportCustomizer");
			});
	}

	@Test
	void customizerConfiguresTransport() {
		this.contextRunner.withUserConfiguration(CustomOAuth2AuthorizedClientManagerConfiguration.class)
			.run(context -> {
				var transportBuilder = mock(HttpClientMcpTransport.Builder.class);
				context.getBean(OAuth2HttpClientMcpTransportCustomizer.class).customize("test", transportBuilder);
				verify(transportBuilder).requestCustomizer(any(McpHttpRequestCustomizer.class));
				verify(transportBuilder).authorizationErrorHandler(any(McpHttpAuthorizationErrorHandler.class));
			});
	}

	@Test
	void customClientRegistrationRepositoryPreRegisteredCustomizer() {
		this.contextRunner.withUserConfiguration(CustomClientRegistrationRepositoryConfiguration.class).run(context -> {
			assertThat(context).doesNotHaveBean(OAuth2HttpClientMcpTransportCustomizer.class)
				.hasBean("preRegisteredClientMcpTransportCustomizer");
		});
	}

	@Test
	void preRegisteredClientCredentialsCustomizer() {
		this.contextRunner.withPropertyValues(preRegisteredClient("client_credentials")).run(context -> {
			saveAuthorizedClient(context, "mcp-client-service");

			var headers = customizePreRegisteredRequest(context);

			assertThat(headers.get(HttpHeaders.AUTHORIZATION)).containsExactly("Bearer test-access-token");
		});
	}

	@Test
	void preRegisteredAuthorizationCodeCustomizerFailsWithMultipleAuthorizedClientProviderBeans() {
		this.contextRunner.withPropertyValues(preRegisteredClient("authorization_code"))
			.withUserConfiguration(RefreshTokenProviderConfiguration.class,
					ClientCredentialsProviderConfiguration.class)
			.run(context -> assertThat(context).hasFailed()
				.getFailure()
				.rootCause()
				.isInstanceOf(NoUniqueBeanDefinitionException.class));
	}

	@Test
	void preRegisteredClientCredentialsCustomizerIgnoresMultipleAuthorizedClientProviderBeans() {
		this.contextRunner.withPropertyValues(preRegisteredClient("client_credentials"))
			.withUserConfiguration(RefreshTokenProviderConfiguration.class,
					ClientCredentialsProviderConfiguration.class)
			.run(context -> assertThat(context).hasNotFailed());
	}

	@Test
	void preRegisteredAuthorizationCodeCustomizer() {
		this.contextRunner.withPropertyValues(preRegisteredClient("authorization_code")).run(context -> {
			saveAuthorizedClient(context, "mcp-client-service");

			// No authenticated user: no token
			var headers = customizePreRegisteredRequest(context);

			assertThat(headers.get(HttpHeaders.AUTHORIZATION)).isEmpty();
		});
	}

	@Test
	void cimdAndDcrDisabledNoRegistrationNoopCustomizer() {
		this.contextRunner
			.withPropertyValues("spring.ai.mcp.client.authorization.cimd.enabled=false",
					"spring.ai.mcp.client.authorization.dynamic-client-registration.enabled=false")
			.withUserConfiguration(CustomOAuth2AuthorizedClientManagerConfiguration.class)
			.run(context -> {
				assertThat(context).hasBean("preRegisteredClientMcpTransportCustomizer");
				var customizers = getTransportCustomizers(context);
				assertThat(customizers).hasSize(1)
					.first()
					.satisfies(HttpClientMcpTransportAutoConfigurationTests::assertNoopCustomizer);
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
				assertThat(context).doesNotHaveBean(OAuth2HttpClientMcpTransportCustomizer.class)
					.hasBean("preRegisteredClientMcpTransportCustomizer");
				var customizers = getTransportCustomizers(context);
				assertThat(customizers).hasSize(1)
					.first()
					.satisfies(HttpClientMcpTransportAutoConfigurationTests::assertNoopCustomizer);
			});
	}

	@Test
	void backsOffOAuth2HttpClientMcpTransportCustomizer() {
		this.contextRunner.withUserConfiguration(CustomOAuth2HttpClientMcpTransportCustomizerConfiguration.class)
			.run(context -> {
				assertThat(context).hasSingleBean(OAuth2HttpClientMcpTransportCustomizer.class);
				assertThat(context.getBean(OAuth2HttpClientMcpTransportCustomizer.class)).isSameAs(context
					.getBean(CustomOAuth2HttpClientMcpTransportCustomizerConfiguration.class).customCustomizer);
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

	@Test
	void transportContextProviderCustomizer() {
		this.contextRunner.withUserConfiguration(CustomOAuth2AuthorizedClientManagerConfiguration.class)
			.run(context -> {
				assertThat(context).hasBean("mcpClientModernTransportContextProviderCustomizer");
				@SuppressWarnings("unchecked")
				var customizer = (McpClientCustomizer<McpClient.SyncBuilder>) context
					.getBean("mcpClientModernTransportContextProviderCustomizer");
				var clientBuilder = mock(McpClient.SyncBuilder.class);
				customizer.customize("test", clientBuilder);
				verify(clientBuilder).transportContextProvider(any(AuthenticationMcpTransportContextProvider.class));
			});
	}

	@Test
	void transportContextProviderCustomizerRunsBeforeUserCustomizers() {
		this.contextRunner.withUserConfiguration(CustomClientCustomizerConfiguration.class).run(context -> {
			var customizers = context.getBeanProvider(CLIENT_CUSTOMIZER_CLASS).orderedStream().toList();
			assertThat(customizers).containsExactly(
					context.getBean("mcpClientModernTransportContextProviderCustomizer"),
					context.getBean(CustomClientCustomizerConfiguration.class).customCustomizer);
		});
	}

	@Test
	void transportContextProviderCustomizerNotWebApplication() {
		new ApplicationContextRunner()
			.withConfiguration(AutoConfigurations.of(McpOAuth2ClientAutoConfiguration.class,
					HttpClientMcpTransportAutoConfiguration.class))
			.run(context -> assertThat(context).hasNotFailed()
				.doesNotHaveBean("mcpClientModernTransportContextProviderCustomizer"));
	}

	@Test
	void asyncClientType() {
		this.contextRunner.withPropertyValues("spring.ai.mcp.client.type=ASYNC")
			.withUserConfiguration(CustomOAuth2AuthorizedClientManagerConfiguration.class)
			.run(context -> {
				assertThat(context).doesNotHaveBean(OAuth2HttpClientMcpTransportCustomizer.class)
					.doesNotHaveBean("preRegisteredClientMcpTransportCustomizer")
					.doesNotHaveBean("mcpClientModernTransportContextProviderCustomizer");
			});
	}

	@Test
	void coexistsWithLegacyTransportAutoConfiguration() {
		this.contextRunner
			.withConfiguration(AutoConfigurations.of(HttpClientStreamableHttpTransportAutoConfiguration.class))
			.withUserConfiguration(CustomOAuth2AuthorizedClientManagerConfiguration.class)
			.run(context -> {
				assertThat(context).hasSingleBean(OAuth2HttpClientMcpTransportCustomizer.class)
					.hasSingleBean(OAuth2HttpClientTransportCustomizer.class)
					.hasBean("mcpClientTransportContextProviderCustomizer")
					.hasBean("mcpClientModernTransportContextProviderCustomizer");
				assertThat(getTransportCustomizers(context)).hasSize(1);
				assertThat(context.getBeanNamesForType(LEGACY_TRANSPORT_CUSTOMIZER_CLASS)).hasSize(1);
			});
	}

	@Test
	void coexistsWithLegacyTransportAutoConfigurationPreRegistered() {
		this.contextRunner
			.withConfiguration(AutoConfigurations.of(HttpClientStreamableHttpTransportAutoConfiguration.class))
			.withPropertyValues("spring.ai.mcp.client.authorization.cimd.enabled=false",
					"spring.security.oauth2.client.registration.test.client-id=test-client-id",
					"spring.security.oauth2.client.registration.test.client-secret=test-client-secret",
					"spring.security.oauth2.client.registration.test.authorization-grant-type=client_credentials",
					"spring.security.oauth2.client.provider.test.token-uri=https://example.com/oauth2/token")
			.withUserConfiguration(CustomOAuth2AuthorizedClientManagerConfiguration.class)
			.run(context -> {
				assertThat(context).hasBean("preRegisteredClientMcpTransportCustomizer")
					.hasBean("preRegisteredClientCustomizer");
			});
	}

	/**
	 * Spring AI 2.0 ships neither the modern transport, nor the modern client
	 * auto-configuration.
	 */
	@Test
	void springAi20BacksOff() {
		this.contextRunner
			.withConfiguration(AutoConfigurations.of(HttpClientStreamableHttpTransportAutoConfiguration.class))
			.withClassLoader(new FilteredClassLoader("io.modelcontextprotocol.modern.",
					McpClientModernAutoConfiguration.class.getName()))
			.withUserConfiguration(CustomOAuth2AuthorizedClientManagerConfiguration.class)
			.run(context -> {
				assertThat(context).hasNotFailed()
					.doesNotHaveBean(HttpClientMcpTransportAutoConfiguration.class)
					.hasSingleBean(OAuth2HttpClientTransportCustomizer.class)
					.hasBean("mcpClientTransportContextProviderCustomizer");
			});
	}

	/**
	 * The modern transport may be on the classpath with Spring AI 2.0, for example when
	 * the MCP SDK is upgraded on its own.
	 */
	@Test
	void modernSdkWithoutModernAutoConfigurationBacksOff() {
		this.contextRunner.withClassLoader(new FilteredClassLoader(McpClientModernAutoConfiguration.class.getName()))
			.withUserConfiguration(CustomOAuth2AuthorizedClientManagerConfiguration.class)
			.run(context -> assertThat(context).hasNotFailed()
				.doesNotHaveBean(HttpClientMcpTransportAutoConfiguration.class));
	}

	private static String[] preRegisteredClient(String grantType) {
		return new String[] { "spring.ai.mcp.client.authorization.cimd.enabled=false",
				"spring.ai.mcp.client.authorization.dynamic-client-registration.enabled=false",
				"spring.security.oauth2.client.registration.test.client-id=test-client-id",
				"spring.security.oauth2.client.registration.test.client-secret=test-client-secret",
				"spring.security.oauth2.client.registration.test.authorization-grant-type=" + grantType,
				"spring.security.oauth2.client.registration.test.redirect-uri=https://app.example.com/callback",
				"spring.security.oauth2.client.provider.test.authorization-uri=https://example.com/oauth2/authorize",
				"spring.security.oauth2.client.provider.test.token-uri=https://example.com/oauth2/token" };
	}

	private static void saveAuthorizedClient(ApplicationContext context, String principalName) {
		var registration = Objects
			.requireNonNull(context.getBean(ClientRegistrationRepository.class).findByRegistrationId("test"));
		var accessToken = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "test-access-token", Instant.now(),
				Instant.now().plusSeconds(3600));
		context.getBean(OAuth2AuthorizedClientService.class)
			.saveAuthorizedClient(new OAuth2AuthorizedClient(registration, principalName, accessToken),
					new TestingAuthenticationToken(principalName, null));
	}

	private static McpHttpRequestHeaders customizePreRegisteredRequest(ApplicationContext context) {
		var customizers = getTransportCustomizers(context);
		assertThat(customizers).hasSize(1);
		var transportBuilder = mock(HttpClientMcpTransport.Builder.class);
		customizers.get(0).customize("test", transportBuilder);
		var requestCustomizer = ArgumentCaptor.forClass(McpHttpRequestCustomizer.class);
		verify(transportBuilder).requestCustomizer(requestCustomizer.capture());
		verify(transportBuilder, never()).authorizationErrorHandler(any());

		var transportRequest = McpTransportRequest.builder(new JSONRPCRequest("tools/list", 1), "2026-07-28").build();
		var request = McpHttpRequest.builder(URI.create("https://mcp.example.com"), transportRequest, "{}").build();
		var headers = McpHttpRequestHeaders.forRequest(transportRequest);
		requestCustomizer.getValue().customize(request, headers, McpTransportContext.EMPTY).block();
		return headers;
	}

	private static void assertNoopCustomizer(McpClientCustomizer<HttpClientMcpTransport.Builder> customizer) {
		var transportBuilder = mock(HttpClientMcpTransport.Builder.class);
		customizer.customize("test", transportBuilder);
		verifyNoInteractions(transportBuilder);
	}

	@SuppressWarnings("unchecked")
	private static List<McpClientCustomizer<HttpClientMcpTransport.Builder>> getTransportCustomizers(
			ApplicationContext context) {
		return Arrays.stream(context.getBeanNamesForType(TRANSPORT_CUSTOMIZER_CLASS))
			.map(name -> (McpClientCustomizer<HttpClientMcpTransport.Builder>) context.getBean(name))
			.toList();
	}

	@Configuration
	static class RefreshTokenProviderConfiguration {

		@Bean
		RefreshTokenOAuth2AuthorizedClientProvider refreshTokenAuthorizedClientProvider() {
			return new RefreshTokenOAuth2AuthorizedClientProvider();
		}

	}

	@Configuration
	static class ClientCredentialsProviderConfiguration {

		@Bean
		ClientCredentialsOAuth2AuthorizedClientProvider clientCredentialsAuthorizedClientProvider() {
			return new ClientCredentialsOAuth2AuthorizedClientProvider();
		}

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
	static class CustomOAuth2HttpClientMcpTransportCustomizerConfiguration {

		final OAuth2HttpClientMcpTransportCustomizer customCustomizer = mock(
				OAuth2HttpClientMcpTransportCustomizer.class);

		@Bean
		OAuth2HttpClientMcpTransportCustomizer oAuth2HttpClientMcpTransportCustomizer() {
			return this.customCustomizer;
		}

	}

	@Configuration
	@Import(CustomOAuth2AuthorizedClientManagerConfiguration.class)
	static class CustomClientCustomizerConfiguration {

		final McpClientCustomizer<McpClient.SyncBuilder> customCustomizer = (name, builder) -> {
		};

		@Bean
		McpClientCustomizer<McpClient.SyncBuilder> customClientCustomizer() {
			return this.customCustomizer;
		}

	}

	@Configuration
	@Import(CustomOAuth2AuthorizedClientManagerConfiguration.class)
	static class CustomMcpClientCustomizerConfiguration {

		@SuppressWarnings("unchecked")
		final McpClientCustomizer<HttpClientMcpTransport.Builder> customCustomizer = mock(McpClientCustomizer.class);

		@Bean
		McpClientCustomizer<HttpClientMcpTransport.Builder> mcpClientCustomizer() {
			return this.customCustomizer;
		}

	}

}

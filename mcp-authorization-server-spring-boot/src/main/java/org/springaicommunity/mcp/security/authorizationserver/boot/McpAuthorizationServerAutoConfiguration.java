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

package org.springaicommunity.mcp.security.authorizationserver.boot;

import java.time.Duration;
import java.util.List;
import java.util.Set;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.http.client.ClientHttpRequestFactoryBuilder;
import org.springframework.boot.http.client.HttpClientSettings;
import org.springframework.boot.http.client.HttpRedirects;
import org.springframework.boot.http.client.InetAddressFilter;
import org.springframework.boot.security.autoconfigure.web.servlet.ConditionalOnDefaultServletWebSecurity;
import org.springframework.boot.security.autoconfigure.web.servlet.SecurityFilterProperties;
import org.springframework.boot.security.oauth2.server.authorization.autoconfigure.servlet.OAuth2AuthorizationServerAutoConfiguration;
import org.springframework.boot.security.oauth2.server.authorization.autoconfigure.servlet.OAuth2AuthorizationServerProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Conditional;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.DelegatingRegisteredClientRepository;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.client.metadata.ClientIdMetadataDocumentRegisteredClientRepository;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.client.metadata.ClientIdUrlValidator;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.client.metadata.DefaultClientIdMetadataDocumentResolver;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.client.metadata.DefaultClientMetadataValidator;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.client.metadata.MaxResponseSizeInterceptor;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.InMemoryRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.http.converter.OAuth2ClientRegistrationHttpMessageConverter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.client.RestClient;
import org.springaicommunity.mcp.security.authorizationserver.config.CimdRedirectUriValidator;
import org.springaicommunity.mcp.security.authorizationserver.config.McpAuthorizationServerConfigurer;
import org.springaicommunity.mcp.security.common.url.DefaultUrlValidator;
import static org.springaicommunity.mcp.security.authorizationserver.config.McpAuthorizationServerConfigurer.mcpAuthorizationServer;
import static org.springframework.security.config.Customizer.withDefaults;
import static org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationValidator.DEFAULT_SCOPE_VALIDATOR;

/**
 * {@link AutoConfiguration} for MCP Authorization Server security. Provides a default
 * {@link SecurityFilterChain} that secures all endpoints and applies the
 * {@code mcpAuthorizationServer} configurer, which sets up dynamic client registration,
 * resource-identifier-aware token generation, and other MCP-specific authorization server
 * features.
 * <p>
 * Heavily inspired by {@code OAuth2AuthorizationServerWebSecurityConfiguration}.
 *
 * @author Daniel Garnier-Moiroux
 */
@AutoConfiguration(before = OAuth2AuthorizationServerAutoConfiguration.class)
@ConditionalOnDefaultServletWebSecurity
@EnableConfigurationProperties({ OAuth2AuthorizationServerProperties.class,
		McpOAuth2AuthorizationServerProperties.class })
class McpAuthorizationServerAutoConfiguration {

	private static final Duration CIMD_TIMEOUT = Duration.ofSeconds(5);

	@Bean
	@Order(Ordered.HIGHEST_PRECEDENCE)
	SecurityFilterChain authorizationServerSecurityFilterChain(HttpSecurity http,
			McpOAuth2AuthorizationServerProperties properties,
			ObjectProvider<Customizer<McpAuthorizationServerConfigurer>> mcpCustomizers) {
		return http.authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
			.with(mcpAuthorizationServer(), mcp -> {
				var dcr = properties.getDynamicClientRegistration();
				mcp.dynamicClientRegistration(dcr.isEnabled());
				if (OAuth2AuthorizationServerPropertiesMapper.hasCustomTokenSettings(dcr.getToken())) {
					var tokenSettings = OAuth2AuthorizationServerPropertiesMapper.getTokenSettings(dcr.getToken());
					mcp.registeredClientCustomizer(client -> client.tokenSettings(tokenSettings));
				}
				if (properties.getCimd().isEnabled()) {
					mcp.cimd(true);
					mcp.authorizationCodeRequestValidator(
							new CimdRedirectUriValidator().andThen(DEFAULT_SCOPE_VALIDATOR));
				}
				mcpCustomizers.orderedStream().forEach(customizer -> customizer.customize(mcp));
				http.securityMatcher(new OrRequestMatcher(mcp.getEndpointsMatcher(),
						PathPatternRequestMatcher.withDefaults().matcher("/.well-known/openid-configuration")));
			})
			.exceptionHandling((exceptions) -> exceptions.defaultAuthenticationEntryPointFor(
					new LoginUrlAuthenticationEntryPoint("/login"), createRequestMatcher()))
			.build();
	}

	@Bean
	@Order(SecurityFilterProperties.BASIC_AUTH_ORDER)
	SecurityFilterChain defaultSecurityFilterChain(HttpSecurity http) {
		http.authorizeHttpRequests((authorize) -> authorize.anyRequest().authenticated()).formLogin(withDefaults());
		return http.build();
	}

	/**
	 * Supports the clients from the properties, DCR and CIMD, depending on what is
	 * enabled. Clients are stored in memory, for development and testing only. With DCR,
	 * anyone can add clients, and they are never removed. Applications should declare
	 * their own {@link RegisteredClientRepository} for production. To only change how
	 * CIMD clients are resolved, declare a {@link Customizer} of
	 * {@link ClientIdMetadataDocumentRegisteredClientRepository}.
	 */
	@Bean
	@ConditionalOnMissingBean
	@Conditional(ClientRegistrationEnabledCondition.class)
	RegisteredClientRepository mcpRegisteredClientRepository(OAuth2AuthorizationServerProperties properties,
			McpOAuth2AuthorizationServerProperties mcpProperties,
			ObjectProvider<Customizer<ClientIdMetadataDocumentRegisteredClientRepository>> cimdCustomizers) {
		boolean cimdEnabled = mcpProperties.getCimd().isEnabled();
		boolean dcrEnabled = mcpProperties.getDynamicClientRegistration().isEnabled();
		var clients = new OAuth2AuthorizationServerPropertiesMapper(properties).asRegisteredClients();
		if (!cimdEnabled) {
			return createDcrRepository(clients);
		}
		var cimd = createCimdRepository(mcpProperties.getCimd().isAllowLoopbackAddresses());
		cimdCustomizers.orderedStream().forEach(customizer -> customizer.customize(cimd));
		if (dcrEnabled) {
			var dcr = createDcrRepository(clients);
			return new DelegatingRegisteredClientRepository(List.of(dcr, cimd), dcr);
		}
		return clients.isEmpty() ? cimd : new DelegatingRegisteredClientRepository(
				List.of(new InMemoryRegisteredClientRepository(clients), cimd));
	}

	private static RegisteredClientRepository createDcrRepository(List<RegisteredClient> clients) {
		// default generated client: the repository cannot be empty, but we support DCR
		// so we should be able to add clients after it's wired. This client cannot be
		// used, because BASIC auth requires a non-empty client_id and client_secret,
		// and this one has no client_secret.
		var defaultClient = RegisteredClient.withId("default-auto-registered-client")
			.clientName("default-auto-registered-client")
			.clientId("default")
			.authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
			.clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
			.build();
		return new InMemoryRegisteredClientRepository(clients.isEmpty() ? List.of(defaultClient) : clients);
	}

	/**
	 * Anyone can make the server fetch a {@code client_id} URL: only connect to external
	 * addresses, do not follow redirects, time out, and limit the response size.
	 */
	private static ClientIdMetadataDocumentRegisteredClientRepository createCimdRepository(boolean allowLoopback) {
		var addressFilter = InetAddressFilter.externalAddresses();
		if (allowLoopback) {
			addressFilter = addressFilter.or("127.0.0.0/8", "::1/128");
		}
		var requestFactory = ClientHttpRequestFactoryBuilder.detect()
			.build(HttpClientSettings.defaults()
				.withRedirects(HttpRedirects.DONT_FOLLOW)
				.withTimeouts(CIMD_TIMEOUT, CIMD_TIMEOUT)
				.withInetAddressFilter(addressFilter));
		var restClient = RestClient.builder()
			.requestFactory(requestFactory)
			.requestInterceptor(new MaxResponseSizeInterceptor())
			.configureMessageConverters(
					converters -> converters.addCustomConverter(new OAuth2ClientRegistrationHttpMessageConverter()))
			.build();
		var repository = new ClientIdMetadataDocumentRegisteredClientRepository();
		repository.setMetadataDocumentResolver(new DefaultClientIdMetadataDocumentResolver(restClient));
		repository.setClientIdUrlValidator(new ClientIdUrlValidator(allowLoopback));
		// Native apps use loopback redirect URIs. The server never connects to them.
		repository.setMetadataValidator(new DefaultClientMetadataValidator(new DefaultUrlValidator(true)));
		return repository;
	}

	private static RequestMatcher createRequestMatcher() {
		MediaTypeRequestMatcher requestMatcher = new MediaTypeRequestMatcher(MediaType.TEXT_HTML);
		requestMatcher.setIgnoredMediaTypes(Set.of(MediaType.ALL));
		return requestMatcher;
	}

}

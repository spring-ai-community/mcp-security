/*
 * Copyright 2025-2025 the original author or authors.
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
package org.springaicommunity.mcp.security.tests.common.server;

import java.util.HashSet;
import java.util.List;

import org.springaicommunity.mcp.security.common.url.DefaultUrlValidator;
import org.springaicommunity.mcp.security.tests.AllowAllCorsConfigurationSource;

import org.springframework.boot.security.oauth2.server.authorization.autoconfigure.servlet.OAuth2AuthorizationServerProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.CsrfConfigurer;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.DelegatingRegisteredClientRepository;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.client.metadata.ClientIdMetadataDocumentRegisteredClientRepository;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.client.metadata.ClientIdUrlValidator;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.client.metadata.DefaultClientIdMetadataDocumentResolver;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.client.metadata.DefaultClientMetadataValidator;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientRegistrationAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.client.InMemoryRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.web.authentication.OAuth2AccessTokenResponseAuthenticationSuccessHandler;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AuthenticationConverter;
import org.springframework.util.StringUtils;
import static org.springaicommunity.mcp.security.authorizationserver.config.McpAuthorizationServerConfigurer.mcpAuthorizationServer;
import static org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientRegistrationAuthenticationValidator.DEFAULT_REDIRECT_URI_VALIDATOR;
import static org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientRegistrationAuthenticationValidator.DEFAULT_JWK_SET_URI_VALIDATOR;

@Configuration
@EnableWebSecurity
public class AuthorizationServer {

	@Bean
	SecurityFilterChain securityFilterChain(HttpSecurity http) {
		var tokenResponseHandler = new OAuth2AccessTokenResponseAuthenticationSuccessHandler();
		tokenResponseHandler.setAccessTokenResponseCustomizer(context -> {
			// Omit offline_access from the JSON scope while preserving the refresh token.
			var scopes = new HashSet<>(context.getAccessTokenResponse().build().getAccessToken().getScopes());
			scopes.remove("offline_access");
			context.getAccessTokenResponse().scopes(scopes);
		});
		return http.authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
			.with(mcpAuthorizationServer(), authzServer -> {
				authzServer.dynamicClientRegistration(true).cimd(true);
				authzServer.dynamicClientRegistrationValidator(
						DEFAULT_REDIRECT_URI_VALIDATOR.andThen(DEFAULT_JWK_SET_URI_VALIDATOR));
				authzServer.authorizationServer(server -> server
					.authorizationServerMetadataEndpoint(endpoint -> endpoint
						.authorizationServerMetadataCustomizer(metadata -> metadata.scope("mcp:read")
							.scope("offline_access")
							.claim("client_id_metadata_document_supported", true)))
					.tokenEndpoint(endpoint -> endpoint.accessTokenResponseHandler(tokenResponseHandler)
						.accessTokenRequestConverter(rejectMissingResource()))
					.clientRegistrationEndpoint(
							endpoint -> endpoint.authenticationProviders(providers -> providers.forEach(provider -> {
								if (provider instanceof OAuth2ClientRegistrationAuthenticationProvider registrationProvider) {
									registrationProvider.setRegisteredClientConverter(
											new ConsentNotRequiredRegisteredClientConverter());
								}
							}))));
			})
			.formLogin(Customizer.withDefaults())
			// MCP inspector
			.cors(cors -> cors.configurationSource(new AllowAllCorsConfigurationSource()))
			.csrf(CsrfConfigurer::disable)
			.build();
	}

	/**
	 * Rejects {@code authorization_code} and {@code refresh_token} token requests without
	 * the RFC 8707 {@code resource} parameter, so that tests fail when the client does
	 * not send it. Runs before the default converters, and lets other requests through.
	 */
	private static AuthenticationConverter rejectMissingResource() {
		return request -> {
			var grantType = request.getParameter(OAuth2ParameterNames.GRANT_TYPE);
			var requiresResource = AuthorizationGrantType.AUTHORIZATION_CODE.getValue().equals(grantType)
					|| AuthorizationGrantType.REFRESH_TOKEN.getValue().equals(grantType);
			if (requiresResource && !StringUtils.hasText(request.getParameter("resource"))) {
				throw new OAuth2AuthenticationException(new OAuth2Error("invalid_target",
						"The resource parameter is required for the " + grantType + " grant", null));
			}
			return null;
		};
	}

	/**
	 * {@code test-user} is the default user. {@code alice} and {@code eve} are used in
	 * tests that require two distinct users.
	 */
	@Bean
	UserDetailsService userDetailsService() {
		return new InMemoryUserDetailsManager(
				User.withUsername("test-user").password("{noop}test-password").roles("USER").build(),
				User.withUsername("alice").password("{noop}alice-password").roles("USER").build(),
				User.withUsername("eve").password("{noop}eve-password").roles("USER").build());
	}

	@Bean
	DelegatingRegisteredClientRepository repository(OAuth2AuthorizationServerProperties properties) {
		var mapper = new OAuth2AuthorizationServerPropertiesMapper(properties);
		var cimdRepository = new ClientIdMetadataDocumentRegisteredClientRepository();
		var resolver = new DefaultClientIdMetadataDocumentResolver();
		cimdRepository.setMetadataDocumentResolver(resolver);
		cimdRepository.setMetadataValidator(new DefaultClientMetadataValidator(new DefaultUrlValidator(true)));
		cimdRepository.setClientIdUrlValidator(new ClientIdUrlValidator(true));
		cimdRepository.setRegisteredClientConverter(new ConsentNotRequiredRegisteredClientConverter());
		var dcrRepository = new InMemoryRegisteredClientRepository(mapper.asRegisteredClients());
		return new DelegatingRegisteredClientRepository(List.of(cimdRepository, dcrRepository), dcrRepository);
	}

}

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

import java.util.Map;

import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springaicommunity.mcp.security.client.sync.oauth2.AuthorizationAttemptsFilter;
import org.springaicommunity.mcp.security.client.sync.oauth2.IssuerValidatingAuthorizationCodeAuthenticationProvider;
import org.springaicommunity.mcp.security.client.sync.oauth2.McpResourceAuthorizationRequestCustomizer;
import org.springaicommunity.mcp.security.client.sync.oauth2.McpResourceParametersConverter;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.InMemoryMcpClientRegistrationRepository;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpClientRegistrationRepository;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.cimd.web.OAuth2CimdEndpointFilter;

import org.springframework.beans.factory.BeanFactoryUtils;
import org.springframework.beans.factory.NoUniqueBeanDefinitionException;
import org.springframework.context.ApplicationContext;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.ObjectPostProcessor;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.annotation.web.configurers.oauth2.client.OAuth2ClientConfigurer;
import org.springframework.security.oauth2.client.endpoint.RestClientAuthorizationCodeTokenResponseClient;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.AuthenticatedPrincipalOAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizationRequestResolver;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.security.web.access.ExceptionTranslationFilter;
import org.springframework.util.Assert;
import org.springframework.util.StringUtils;

/**
 * Configurer for OAuth2 support for MCP clients.
 * <p>
 * Adds the RFC 8707 {@code resource} parameter to authorization requests and
 * authorization code token requests. Refresh token requests are made by the
 * {@link org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager} bean,
 * which this configurer does not control: provide a
 * {@code RefreshTokenOAuth2AuthorizedClientProvider} bean with a
 * {@link McpResourceParametersConverter}, or use {@code mcp-client-security-spring-boot},
 * which provides one.
 * <p>
 * When CIMD or the base URL are not set on the configurer, they default to the values of
 * the {@link McpClientOAuth2Settings} shared object or bean, if any.
 * <p>
 * Uses the {@link OAuth2AuthorizedClientRepository} bean, if any, to store tokens after
 * authorization. MCP clients read tokens from the {@code OAuth2AuthorizedClientService}:
 * use an {@link AuthenticatedPrincipalOAuth2AuthorizedClientRepository} backed by the
 * same service.
 *
 * @author Daniel Garnier-Moiroux
 */
public class McpClientOAuth2Configurer extends AbstractHttpConfigurer<McpClientOAuth2Configurer, HttpSecurity> {

	private static final Logger log = LoggerFactory.getLogger(McpClientOAuth2Configurer.class);

	private static final int DEFAULT_MAX_AUTHORIZATION_ATTEMPTS = 3;

	private Customizer<OAuth2ClientConfigurer<HttpSecurity>> oauth2ClientCustomizer = Customizer.withDefaults();

	// null until set, to fall back to McpClientOAuth2Settings
	private @Nullable Boolean cimdEnabled;

	// null until set, to fall back to McpClientOAuth2Settings
	private @Nullable String baseUrl;

	private boolean issParameterValidation = true;

	private @Nullable Integer maxAuthorizationAttempts = DEFAULT_MAX_AUTHORIZATION_ATTEMPTS;

	@Override
	public void init(HttpSecurity http) {
		var settings = getSettings(http);
		var clientRegistrationRepository = getClientRegistrationRepository(http);
		var authorizedClientRepository = getAuthorizedClientRepository(http);

		http.oauth2Client(oauth2Client -> {
			if (this.issParameterValidation) {
				oauth2Client
					.withObjectPostProcessor(IssuerValidatingAuthorizationCodeAuthenticationProvider.postProcessor());
			}
			if (clientRegistrationRepository instanceof McpClientRegistrationRepository mcpClientRegistrationRepository) {
				oauth2Client.authorizationCodeGrant(authorizationCode -> {
					var authRequestResolver = new DefaultOAuth2AuthorizationRequestResolver(
							mcpClientRegistrationRepository,
							OAuth2AuthorizationRequestRedirectFilter.DEFAULT_AUTHORIZATION_REQUEST_BASE_URI);
					authRequestResolver.setAuthorizationRequestCustomizer(
							new McpResourceAuthorizationRequestCustomizer(mcpClientRegistrationRepository));

					authorizationCode.authorizationRequestResolver(authRequestResolver);
					var tokenResponseClient = new RestClientAuthorizationCodeTokenResponseClient();
					tokenResponseClient
						.addParametersConverter(new McpResourceParametersConverter<>(mcpClientRegistrationRepository));
					authorizationCode.accessTokenResponseClient(tokenResponseClient);
				});
			}
			else {
				log.warn(
						"ClientRegistrationRepository is not of type [{}]. Instead, found bean of type [{}]. Authorization and token requests will not include a \"resource=\" parameter.",
						McpClientRegistrationRepository.class.getName(),
						clientRegistrationRepository.getClass().getName());
			}

			if (authorizedClientRepository != null) {
				oauth2Client.authorizedClientRepository(authorizedClientRepository);
			}

			this.oauth2ClientCustomizer.customize(oauth2Client);
		});

		if (this.maxAuthorizationAttempts != null) {
			var authorizationAttemptsFilter = new AuthorizationAttemptsFilter(this.maxAuthorizationAttempts);
			http.addFilterAfter(postProcess(authorizationAttemptsFilter),
					OAuth2AuthorizationRequestRedirectFilter.class);
		}

		boolean cimdEnabled = (this.cimdEnabled != null) ? this.cimdEnabled : settings.isCimdEnabled();
		if (cimdEnabled) {
			var cimdEndpointFilter = new OAuth2CimdEndpointFilter();
			String baseUrl = (this.baseUrl != null) ? this.baseUrl : settings.getBaseUrl();
			if (baseUrl != null) {
				cimdEndpointFilter.setBaseUrl(baseUrl);
			}
			http.addFilterBefore(postProcess(cimdEndpointFilter), ExceptionTranslationFilter.class);
		}

	}

	/**
	 * Customize the underlying Spring Security OAuth2 Client configuration, through an
	 * {@link OAuth2ClientConfigurer}.
	 * @param oauth2ClientCustomizer a customizer of OAuth2 Client. Defaults to a no-op
	 * {@link Customizer#withDefaults()}
	 * @return The {@link McpClientOAuth2Configurer} for further configuration
	 */
	public McpClientOAuth2Configurer oauth2Client(
			Customizer<OAuth2ClientConfigurer<HttpSecurity>> oauth2ClientCustomizer) {
		Assert.notNull(oauth2ClientCustomizer, "oauth2ClientCustomizer cannot be null");
		this.oauth2ClientCustomizer = oauth2ClientCustomizer;
		return this;
	}

	/**
	 * Enable Client ID Metadata Document support. Registers a filter serving metadata for
	 * this client. Enabled by default.
	 * @param cimdEnabled CIMD enabled if true, disabled otherwise.
	 * @return The {@link McpClientOAuth2Configurer} for further configuration
	 * @see OAuth2CimdEndpointFilter
	 */
	public McpClientOAuth2Configurer cimd(boolean cimdEnabled) {
		this.cimdEnabled = cimdEnabled;
		return this;
	}

	/**
	 * Set the base URL of the application, for example {@code https://app.example.com} or
	 * {@code https://example.com/app}. With CIMD, the client metadata document uses it
	 * for the {@code client_id} and the redirect URI, instead of the URL of the current
	 * request.
	 * <p>
	 * It must match the base URL used by the authorization error handlers of the MCP
	 * transport.
	 * @param baseUrl the base URL of the application
	 * @return The {@link McpClientOAuth2Configurer} for further configuration
	 * @see OAuth2CimdEndpointFilter#setBaseUrl(String)
	 */
	public McpClientOAuth2Configurer baseUrl(String baseUrl) {
		Assert.hasText(baseUrl, "baseUrl cannot be empty");
		this.baseUrl = baseUrl;
		return this;
	}

	/**
	 * Validate the RFC 9207 {@code iss} parameter of authorization responses, to protect
	 * against mix-up attacks. Enabled by default.
	 * <p>
	 * Disabling it is NOT recommended: it removes the mix-up attack protection. Prefer
	 * configuring the issuer of the client registration, for example with
	 * {@code spring.security.oauth2.client.provider.<id>.issuer-uri}. Only disable it as
	 * a last resort, for authorization servers that send an {@code iss} parameter when
	 * the client registration has no issuer and the issuer cannot be configured.
	 * @param issParameterValidation {@code iss} validation enabled if true, disabled
	 * otherwise.
	 * @return The {@link McpClientOAuth2Configurer} for further configuration
	 * @see IssuerValidatingAuthorizationCodeAuthenticationProvider
	 */
	public McpClientOAuth2Configurer issParameterValidation(boolean issParameterValidation) {
		this.issParameterValidation = issParameterValidation;
		return this;
	}

	/**
	 * Set the maximum number of authorizations of a client registration within a short
	 * window, to prevent authorization loops. Defaults to 3. Scope step-ups are not
	 * counted. Other settings of the {@link AuthorizationAttemptsFilter} can be changed
	 * with an {@link ObjectPostProcessor}, see {@link #withObjectPostProcessor}.
	 * <p>
	 * {@code null} removes the limit: the {@link AuthorizationAttemptsFilter} is not
	 * added.
	 * @param maxAuthorizationAttempts the maximum number of authorizations, at least 1,
	 * or {@code null} for no limit
	 * @return The {@link McpClientOAuth2Configurer} for further configuration
	 * @see AuthorizationAttemptsFilter
	 */
	public McpClientOAuth2Configurer maxAuthorizationAttempts(@Nullable Integer maxAuthorizationAttempts) {
		Assert.isTrue(maxAuthorizationAttempts == null || maxAuthorizationAttempts > 0,
				"maxAuthorizationAttempts must be greater than 0");
		this.maxAuthorizationAttempts = maxAuthorizationAttempts;
		return this;
	}

	private McpClientOAuth2Settings getSettings(HttpSecurity http) {
		McpClientOAuth2Settings settings = http.getSharedObject(McpClientOAuth2Settings.class);
		if (settings == null) {
			settings = getOptionalBean(http, McpClientOAuth2Settings.class);
			if (settings == null) {
				settings = McpClientOAuth2Settings.builder().build();
			}
			http.setSharedObject(McpClientOAuth2Settings.class, settings);
		}
		return settings;
	}

	private ClientRegistrationRepository getClientRegistrationRepository(HttpSecurity http) {
		ClientRegistrationRepository clientRegistrationRepository = http
			.getSharedObject(ClientRegistrationRepository.class);
		if (clientRegistrationRepository == null) {
			clientRegistrationRepository = getOptionalBean(http, ClientRegistrationRepository.class);
			if (clientRegistrationRepository == null) {
				clientRegistrationRepository = new InMemoryMcpClientRegistrationRepository();
			}
			http.setSharedObject(ClientRegistrationRepository.class, clientRegistrationRepository);
		}
		return clientRegistrationRepository;
	}

	private @Nullable OAuth2AuthorizedClientRepository getAuthorizedClientRepository(HttpSecurity http) {
		OAuth2AuthorizedClientRepository authorizedClientRepository = http
			.getSharedObject(OAuth2AuthorizedClientRepository.class);
		if (authorizedClientRepository == null) {
			authorizedClientRepository = getOptionalBean(http, OAuth2AuthorizedClientRepository.class);
		}
		if (authorizedClientRepository != null
				&& !(authorizedClientRepository instanceof AuthenticatedPrincipalOAuth2AuthorizedClientRepository)) {
			log.warn(
					"OAuth2AuthorizedClientRepository is of type [{}], not [{}]. MCP clients read tokens from the OAuth2AuthorizedClientService, and may not find the tokens stored by this repository.",
					authorizedClientRepository.getClass().getName(),
					AuthenticatedPrincipalOAuth2AuthorizedClientRepository.class.getName());
		}
		return authorizedClientRepository;
	}

	/**
	 * Lifted from
	 * {@code org.springframework.security.oauth2.server.authorization.config.annotation.web.configurers.OAuth2ConfigurerUtils}.
	 */
	public @Nullable static <T> T getOptionalBean(HttpSecurity http, Class<T> type) {
		Map<String, T> beansMap = BeanFactoryUtils
			.beansOfTypeIncludingAncestors(http.getSharedObject(ApplicationContext.class), type);
		if (beansMap.size() > 1) {
			throw new NoUniqueBeanDefinitionException(type, beansMap.size(),
					"Expected single matching bean of type '" + type.getName() + "' but found " + beansMap.size() + ": "
							+ StringUtils.collectionToCommaDelimitedString(beansMap.keySet()));
		}
		return (!beansMap.isEmpty() ? beansMap.values().iterator().next() : null);
	}

	public static McpClientOAuth2Configurer mcpClientOAuth2() {
		return new McpClientOAuth2Configurer();
	}

}

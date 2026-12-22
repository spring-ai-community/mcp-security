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

package org.springaicommunity.mcp.security.authorizationserver.config;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.jspecify.annotations.Nullable;
import org.springaicommunity.mcp.security.authorizationserver.config.consent.McpConsentPageFilter;

import org.springframework.beans.factory.BeanFactoryUtils;
import org.springframework.beans.factory.NoUniqueBeanDefinitionException;
import org.springframework.context.ApplicationContext;
import org.springframework.core.ResolvableType;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.McpDefaultJwtCustomizer;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.oauth2.core.OAuth2Token;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.security.oauth2.server.authorization.InMemoryOAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.InMemoryOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationValidator;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientRegistrationAuthenticationContext;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientRegistrationAuthenticationValidator;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.mcp.token.ResourceIdentifierAudienceTokenCustomizer;
import org.springframework.security.oauth2.server.authorization.token.DelegatingOAuth2TokenGenerator;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.JwtGenerator;
import org.springframework.security.oauth2.server.authorization.token.OAuth2RefreshTokenGenerator;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenGenerator;
import org.springframework.security.web.access.intercept.AuthorizationFilter;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;
import org.springframework.security.web.authentication.ui.DefaultResourcesFilter;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.util.Assert;
import org.springframework.util.StringUtils;

/**
 * {@link HttpSecurity} configurer that adapts a Spring Authorization Server to be
 * MCP-compatible, optionally enabling dynamic client registration and client id metadata
 * documents.
 *
 * @author Daniel Garnier-Moiroux
 */
public class McpAuthorizationServerConfigurer
		extends AbstractHttpConfigurer<McpAuthorizationServerConfigurer, HttpSecurity> {

	private final List<Customizer<OAuth2AuthorizationServerConfigurer>> authServerCustomizer = new ArrayList<>();

	private final List<Customizer<RegisteredClient.Builder>> registeredClientCustomizers = new ArrayList<>();

	private boolean supportDynamicClientRegistration = true;

	private boolean supportClientIdMetadataDocument = false;

	private Consumer<OAuth2ClientRegistrationAuthenticationContext> clientRegistrationValidator = new OAuth2ClientRegistrationAuthenticationValidator();

	private Consumer<OAuth2AuthorizationCodeRequestAuthenticationContext> authorizationCodeRequestValidator = new OAuth2AuthorizationCodeRequestAuthenticationValidator();

	private @Nullable String consentPage;

	private final RequestMatcher stylesheetMatcher = PathPatternRequestMatcher.withDefaults()
		.matcher(HttpMethod.GET, "/default-ui.css");

	private @Nullable RequestMatcher authorizationServerEndpointsMatcher;

	public static McpAuthorizationServerConfigurer mcpAuthorizationServer() {
		return new McpAuthorizationServerConfigurer();
	}

	/**
	 * Customize the underlying Spring Security OAuth2 Authorization Server configuration,
	 * through a {@link OAuth2AuthorizationServerConfigurer}.
	 * @param oauth2AuthorizationServerConfigurerCustomizer a customizer of OAuth2
	 * Authorization Server. Defaults to a no-op {@link Customizer#withDefaults()}.
	 * @return The {@link McpAuthorizationServerConfigurer} for further configuration.
	 */
	public McpAuthorizationServerConfigurer authorizationServer(
			Customizer<OAuth2AuthorizationServerConfigurer> oauth2AuthorizationServerConfigurerCustomizer) {
		Assert.notNull(oauth2AuthorizationServerConfigurerCustomizer,
				"oauth2AuthorizationServerConfigurerCustomizer cannot be null");
		this.authServerCustomizer.add(oauth2AuthorizationServerConfigurerCustomizer);
		return this;
	}

	/**
	 * Enable or disable dynamic client registration (DCR).
	 * <p>
	 * Registration is open: anyone can register a client without authenticating, and
	 * every client is saved to the {@link RegisteredClientRepository}. Spring's
	 * {@link org.springframework.security.oauth2.server.authorization.client.InMemoryRegisteredClientRepository}
	 * is only meant for development and testing. In production, provide a persistent
	 * {@link RegisteredClientRepository} and rate-limit the registration endpoint.
	 * @param enabled turn on DCR when true, off otherwise. Defaults to true.
	 * @return The {@link McpAuthorizationServerConfigurer} for further configuration.
	 */
	public McpAuthorizationServerConfigurer dynamicClientRegistration(boolean enabled) {
		this.supportDynamicClientRegistration = enabled;
		return this;
	}

	/**
	 * Enable or disable support for Client ID Metadata Document.
	 * @param enabled turn on CIMD when true, off otherwise. Defaults to false.
	 * @return The {@link McpAuthorizationServerConfigurer} for further configuration.
	 */
	public McpAuthorizationServerConfigurer cimd(boolean enabled) {
		this.supportClientIdMetadataDocument = enabled;
		return this;
	}

	/**
	 * Update the validator for incoming client registrations.
	 * @param clientRegistrationValidator the validator. Defaults to
	 * {@link OAuth2ClientRegistrationAuthenticationValidator};
	 * @return The {@link McpAuthorizationServerConfigurer} for further configuration.
	 */
	public McpAuthorizationServerConfigurer dynamicClientRegistrationValidator(
			Consumer<OAuth2ClientRegistrationAuthenticationContext> clientRegistrationValidator) {
		Assert.notNull(clientRegistrationValidator, "clientRegistrationValidator cannot be null");
		this.clientRegistrationValidator = clientRegistrationValidator;
		return this;
	}

	/**
	 * Update the validator for incoming authorization code requests.
	 * @param authorizationCodeRequestValidator the validator. Defaults to
	 * {@link OAuth2AuthorizationCodeRequestAuthenticationValidator};
	 * @return The {@link McpAuthorizationServerConfigurer} for further configuration.
	 */
	public McpAuthorizationServerConfigurer authorizationCodeRequestValidator(
			Consumer<OAuth2AuthorizationCodeRequestAuthenticationContext> authorizationCodeRequestValidator) {
		Assert.notNull(authorizationCodeRequestValidator, "authorizationCodeRequestValidator cannot be null");
		this.authorizationCodeRequestValidator = authorizationCodeRequestValidator;
		return this;
	}

	/**
	 * Use your own consent page instead of the default one, served at
	 * {@code /oauth2/consent}. When the user approves, the page must post
	 * {@link McpConsentPageFilter#CONSENT_APPROVED_PARAMETER} as {@code true}, otherwise
	 * the authorization request is denied.
	 * @param consentPage the URI of the consent page
	 * @return The {@link McpAuthorizationServerConfigurer} for further configuration.
	 */
	public McpAuthorizationServerConfigurer consentPage(String consentPage) {
		Assert.hasText(consentPage, "consentPage cannot be empty");
		this.consentPage = consentPage;
		return this;
	}

	/**
	 * Customize the {@link RegisteredClient} instances created during Dynamic Client
	 * Registration (for example, to configure token or client settings). Can be called
	 * multiple times; customizers are applied in registration order.
	 * @param registeredClientCustomizer a {@link Customizer} of
	 * {@link RegisteredClient.Builder}
	 * @return The {@link McpAuthorizationServerConfigurer} for further configuration.
	 */
	public McpAuthorizationServerConfigurer registeredClientCustomizer(
			Customizer<RegisteredClient.Builder> registeredClientCustomizer) {
		Assert.notNull(registeredClientCustomizer, "registeredClientCustomizer cannot be null");
		this.registeredClientCustomizers.add(registeredClientCustomizer);
		return this;
	}

	/**
	 * Matches the authorization server endpoints, and the default consent page and its
	 * stylesheet. It does not match a custom {@link #consentPage(String)}. Use it as the
	 * security matcher of the filter chain.
	 * @return the request matcher
	 */
	public RequestMatcher getEndpointsMatcher() {
		return request -> (this.authorizationServerEndpointsMatcher != null
				&& this.authorizationServerEndpointsMatcher.matches(request))
				|| (this.consentPage == null && (McpConsentPageFilter.REQUEST_MATCHER.matches(request)
						|| this.stylesheetMatcher.matches(request)));
	}

	@Override
	public void init(HttpSecurity http) {
		var clientCustomizers = List.copyOf(this.registeredClientCustomizers);
		http.authorizeHttpRequests(authz -> {
			if (this.supportDynamicClientRegistration) {
				authz.withObjectPostProcessor(McpOpenClientRegistryAuthorizationManager.postProcessor());
			}
		}).oauth2AuthorizationServer(authServer -> {
			authServer
				.addObjectPostProcessor(new McpAuthorizationConsentPostProcessor(() -> getAuthorizationService(http)));
			this.authorizationServerEndpointsMatcher = authServer.getEndpointsMatcher();
			authServer.authorizationEndpoint(authorizationEndpoint -> authorizationEndpoint
				.authorizationCodeRequestAuthenticationValidator(this.authorizationCodeRequestValidator)
				.consentPage((this.consentPage != null) ? this.consentPage : McpConsentPageFilter.CONSENT_PAGE_URI));
			authServer.addObjectPostProcessor(
					new McpClientRegistrationValidatorPostProcessor(this.clientRegistrationValidator));
			if (!clientCustomizers.isEmpty()) {
				authServer.addObjectPostProcessor(new McpClientRegistrationCustomizerPostProcessor(
						builder -> clientCustomizers.forEach(c -> c.customize(builder))));
			}
			authServer.authorizationServerMetadataEndpoint(metadataEndpoint -> {
				if (this.supportClientIdMetadataDocument) {
					metadataEndpoint.authorizationServerMetadataCustomizer(
							metadata -> metadata.claim("client_id_metadata_document_supported", true));
				}
			});
			OAuth2TokenGenerator<?> tokenGenerator = getTokenGenerator(http);
			authServer.tokenGenerator(tokenGenerator);
			if (this.supportDynamicClientRegistration) {
				authServer.clientRegistrationEndpoint(cr -> cr.openRegistrationAllowed(true));
				authServer.clientRegistrationEndpoint(cr -> cr
					.clientRegistrationRequestConverter(new McpEmptyScopeClientRegistrationAuthenticationConverter()));
			}
			this.authServerCustomizer.forEach(c -> c.customize(authServer));
		});

		// This makes Spring clients happy by ensuring that
		// NimbusJwtDecoder.withIssuerLocation(...) does not blow up on an HTTP redirect
		// to a login page.
		http.exceptionHandling(
				exc -> exc.defaultAuthenticationEntryPointFor(new HttpStatusEntryPoint(HttpStatus.NOT_FOUND),
						PathPatternRequestMatcher.withDefaults().matcher("/.well-known/openid-configuration")));
	}

	@Override
	public void configure(HttpSecurity http) {
		if (this.consentPage != null) {
			return;
		}
		RegisteredClientRepository registeredClientRepository = http.getSharedObject(RegisteredClientRepository.class);
		if (registeredClientRepository == null) {
			registeredClientRepository = http.getSharedObject(ApplicationContext.class)
				.getBean(RegisteredClientRepository.class);
			http.setSharedObject(RegisteredClientRepository.class, registeredClientRepository);
		}
		var consentPageFilter = new McpConsentPageFilter(registeredClientRepository, getAuthorizationService(http),
				getAuthorizationConsentService(http));
		http.addFilterAfter(postProcess(consentPageFilter), AuthorizationFilter.class);
		// Stylesheet for the consent page
		http.addFilter(DefaultResourcesFilter.css());
	}

	/**
	 * Lifted from
	 * {@code org.springframework.security.oauth2.server.authorization.config.annotation.web.configurers.OAuth2ConfigurerUtils}.
	 */
	private static OAuth2AuthorizationService getAuthorizationService(HttpSecurity http) {
		OAuth2AuthorizationService authorizationService = http.getSharedObject(OAuth2AuthorizationService.class);
		if (authorizationService == null) {
			authorizationService = getOptionalBean(http, OAuth2AuthorizationService.class);
			if (authorizationService == null) {
				authorizationService = new InMemoryOAuth2AuthorizationService();
			}
			http.setSharedObject(OAuth2AuthorizationService.class, authorizationService);
		}
		return authorizationService;
	}

	/**
	 * Lifted from
	 * {@code org.springframework.security.oauth2.server.authorization.config.annotation.web.configurers.OAuth2ConfigurerUtils}.
	 */
	private static OAuth2AuthorizationConsentService getAuthorizationConsentService(HttpSecurity http) {
		OAuth2AuthorizationConsentService authorizationConsentService = http
			.getSharedObject(OAuth2AuthorizationConsentService.class);
		if (authorizationConsentService == null) {
			authorizationConsentService = getOptionalBean(http, OAuth2AuthorizationConsentService.class);
			if (authorizationConsentService == null) {
				authorizationConsentService = new InMemoryOAuth2AuthorizationConsentService();
			}
			http.setSharedObject(OAuth2AuthorizationConsentService.class, authorizationConsentService);
		}
		return authorizationConsentService;
	}

	private OAuth2TokenGenerator<?> getTokenGenerator(HttpSecurity http) {
		OAuth2TokenGenerator<? extends OAuth2Token> tokenGenerator = http.getSharedObject(OAuth2TokenGenerator.class);
		if (tokenGenerator == null) {
			tokenGenerator = getOptionalBean(http, OAuth2TokenGenerator.class);
			if (tokenGenerator == null) {
				JWKSource<SecurityContext> jwkSource = getJwkSource(http);
				if (jwkSource == null) {
					throw new IllegalStateException(
							"Could not create default OAuth2TokenGenerator. Provide your own bean of type OAuth2TokenGenerator, or a bean of type JWKSource<SecurityContext> to create the default generator.");
				}
				JwtGenerator jwtGenerator = new JwtGenerator(new NimbusJwtEncoder(jwkSource));
				var audienceTokenCustomizer = new ResourceIdentifierAudienceTokenCustomizer();
				var defaultCustomizers = McpDefaultJwtCustomizer.DEFAULT_JWT_CUSTOMIZER;
				var userCustomizers = getJwtCustomizers(http);
				jwtGenerator.setJwtCustomizer(context -> {
					defaultCustomizers.customize(context);
					audienceTokenCustomizer.customize(context);
					userCustomizers.customize(context);
				});
				OAuth2RefreshTokenGenerator refreshTokenGenerator = new OAuth2RefreshTokenGenerator();
				tokenGenerator = new DelegatingOAuth2TokenGenerator(jwtGenerator, refreshTokenGenerator);
			}

		}
		http.setSharedObject(OAuth2TokenGenerator.class, tokenGenerator);
		return tokenGenerator;
	}

	private OAuth2TokenCustomizer<JwtEncodingContext> getJwtCustomizers(HttpSecurity http) {
		OAuth2TokenCustomizer<JwtEncodingContext> customizer = http.getSharedObject(OAuth2TokenCustomizer.class);
		if (customizer == null) {
			ResolvableType type = ResolvableType.forClassWithGenerics(OAuth2TokenCustomizer.class,
					JwtEncodingContext.class);
			List<OAuth2TokenCustomizer<JwtEncodingContext>> customizers = getBeans(http, type);
			customizer = context -> customizers.forEach(c -> c.customize(context));
			http.setSharedObject(OAuth2TokenCustomizer.class, customizer);
		}
		return customizer;
	}

	/**
	 * Lifted from
	 * {@code org.springframework.security.oauth2.server.authorization.config.annotation.web.configurers.OAuth2ConfigurerUtils}.
	 */
	@Nullable static JWKSource<SecurityContext> getJwkSource(HttpSecurity http) {
		JWKSource<SecurityContext> jwkSource = http.getSharedObject(JWKSource.class);
		if (jwkSource == null) {
			ResolvableType type = ResolvableType.forClassWithGenerics(JWKSource.class, SecurityContext.class);
			jwkSource = getOptionalBean(http, type);
			if (jwkSource != null) {
				http.setSharedObject(JWKSource.class, jwkSource);
			}
		}
		return jwkSource;
	}

	/**
	 * Lifted from
	 * {@code org.springframework.security.oauth2.server.authorization.config.annotation.web.configurers.OAuth2ConfigurerUtils}.
	 */
	@Nullable static <T> T getOptionalBean(HttpSecurity http, Class<T> type) {
		Map<String, T> beansMap = BeanFactoryUtils
			.beansOfTypeIncludingAncestors(http.getSharedObject(ApplicationContext.class), type);
		if (beansMap.size() > 1) {
			throw new NoUniqueBeanDefinitionException(type, beansMap.size(),
					"Expected single matching bean of type '" + type.getName() + "' but found " + beansMap.size() + ": "
							+ StringUtils.collectionToCommaDelimitedString(beansMap.keySet()));
		}
		return (!beansMap.isEmpty() ? beansMap.values().iterator().next() : null);
	}

	/**
	 * Lifted from
	 * {@code org.springframework.security.oauth2.server.authorization.config.annotation.web.configurers.OAuth2ConfigurerUtils}.
	 */
	@Nullable static <T> T getOptionalBean(HttpSecurity http, ResolvableType type) {
		ApplicationContext context = http.getSharedObject(ApplicationContext.class);
		String[] names = context.getBeanNamesForType(type);
		if (names.length > 1) {
			throw new NoUniqueBeanDefinitionException(type, names);
		}
		return (names.length == 1) ? (T) context.getBean(names[0]) : null;
	}

	static <T> List<T> getBeans(HttpSecurity http, ResolvableType type) {
		ApplicationContext context = http.getSharedObject(ApplicationContext.class);
		String[] names = context.getBeanNamesForType(type);
		return Arrays.stream(names).map(beanName -> (T) context.getBean(beanName)).toList();
	}

}

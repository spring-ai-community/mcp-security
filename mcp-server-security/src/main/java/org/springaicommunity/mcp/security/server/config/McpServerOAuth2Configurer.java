/*
 * Copyright 2025-2026 the original author or authors.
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

package org.springaicommunity.mcp.security.server.config;

import java.util.Collections;
import java.util.List;
import java.util.function.Consumer;

import jakarta.servlet.Filter;
import org.jspecify.annotations.Nullable;
import org.springaicommunity.mcp.security.server.oauth2.authentication.BearerResourceMetadataTokenAuthenticationEntryPoint;
import org.springaicommunity.mcp.security.server.oauth2.jwt.AudienceValidationJwtDecoder;
import org.springaicommunity.mcp.security.server.oauth2.metadata.ProtectedResourceMetadataPathFilter;
import org.springaicommunity.mcp.security.server.oauth2.metadata.ResourceIdentifier;
import org.springaicommunity.mcp.security.server.web.OriginValidationFilter;

import org.springframework.security.config.Customizer;
import org.springframework.security.config.ObjectPostProcessor;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.resource.OAuth2ResourceServerConfigurer;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.OAuth2ProtectedResourceMetadata;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.util.Assert;
import org.springframework.util.CollectionUtils;
import org.springframework.web.filter.CorsFilter;

/**
 * {@link HttpSecurity} configurer that sets up an MCP server as an OAuth2 resource
 * server.
 *
 * @author Daniel Garnier-Moiroux
 */
public class McpServerOAuth2Configurer extends AbstractHttpConfigurer<McpServerOAuth2Configurer, HttpSecurity> {

	public @Nullable String issuerUri = null;

	private String resourceName = "Spring MCP Resource Server";

	public @Nullable Consumer<OAuth2ProtectedResourceMetadata.Builder> customizer = null;

	private ResourceIdentifier resourceIdentifier = ResourceIdentifier.path("/mcp");

	private boolean validateAudienceClaim = false;

	private Customizer<OAuth2ResourceServerConfigurer<HttpSecurity>> oauth2ResourceServerCustomizer = Customizer
		.withDefaults();

	public @Nullable JwtDecoder jwtDecoder;

	public @Nullable SessionBindingConfigurer sessionBindingConfigurer;

	public @Nullable List<String> allowedOrigins;

	public @Nullable List<String> allowedHosts;

	public McpServerOAuth2Configurer authorizationServer(String issuerUri) {
		this.issuerUri = issuerUri;
		return this;
	}

	public McpServerOAuth2Configurer resourceName(String resourceName) {
		this.resourceName = resourceName;
		return this;
	}

	/**
	 * The resource identifier of this MCP server, used for the protected resource
	 * metadata and to validate the {@code aud} claim. Defaults to
	 * {@code ResourceIdentifier.path("/mcp")}.
	 * @see #validateAudienceClaim(boolean)
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc8707">RFC 8707 Resource
	 * Indicators for OAuth 2.0</a>
	 */
	public McpServerOAuth2Configurer resource(ResourceIdentifier resourceIdentifier) {
		Assert.notNull(resourceIdentifier, "resourceIdentifier cannot be null");
		this.resourceIdentifier = resourceIdentifier;
		return this;
	}

	public McpServerOAuth2Configurer protectedResourceMetadataCustomizer(
			Consumer<OAuth2ProtectedResourceMetadata.Builder> customizer) {
		Assert.notNull(customizer, "customizer cannot be null");
		this.customizer = customizer;
		return this;
	}

	/**
	 * Validate that the {@code aud} claim of the token contains the resource identifier,
	 * see {@link #resource(ResourceIdentifier)}. With {@link ResourceIdentifier#path},
	 * the expected value is built from the request {@code Host} and {@code X-Forwarded-*}
	 * headers, so use {@link ResourceIdentifier#uri} unless those headers are trusted.
	 */
	public McpServerOAuth2Configurer validateAudienceClaim(boolean validateAudienceClaim) {
		this.validateAudienceClaim = validateAudienceClaim;
		return this;
	}

	public McpServerOAuth2Configurer jwtDecoder(JwtDecoder jwtDecoder) {
		this.jwtDecoder = jwtDecoder;
		return this;
	}

	/**
	 * Enable binding a specific MCP Session to a given user/client identifier, as per
	 * Security Best Practices. When a session is established with a client sending a
	 * Bearer token, the session is bound to the principal's name. In practice, with
	 * OAuth2, it will be the Bearer token's {@code sub} claim.
	 * @param sessionBindingCustomizer customizer for session bindings configuration
	 * @return The {@link McpServerOAuth2Configurer} for further configuration
	 * @see <a href=
	 * "https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices#mitigation-4">Security
	 * best practices</a>
	 */
	public McpServerOAuth2Configurer sessionBinding(Customizer<SessionBindingConfigurer> sessionBindingCustomizer) {
		if (this.sessionBindingConfigurer == null) {
			this.sessionBindingConfigurer = new SessionBindingConfigurer();
		}
		sessionBindingCustomizer.customize(sessionBindingConfigurer);
		return this;
	}

	/**
	 * Customize the underlying Spring Security OAuth2 Resource Server configuration,
	 * through a {@link OAuth2ResourceServerConfigurer}.
	 * @param oauth2ResourceServerCustomizer a customizer of OAuth2 Resource Server.
	 * Defaults to a no-op {@link Customizer#withDefaults()}.
	 * @return The {@link McpServerOAuth2Configurer} for further configuration.
	 */
	public McpServerOAuth2Configurer oauth2ResourceServer(
			Customizer<OAuth2ResourceServerConfigurer<HttpSecurity>> oauth2ResourceServerCustomizer) {
		Assert.notNull(oauth2ResourceServerCustomizer, "oauth2ResourceServerCustomizer cannot be null");
		this.oauth2ResourceServerCustomizer = oauth2ResourceServerCustomizer;
		return this;
	}

	/**
	 * Restrict the {@code Origin} header of incoming requests to this allowlist, as per
	 * Security Best Practices.
	 * <p>
	 * Supports exact matches and wildcard port patterns (e.g., "https://example.com:*").
	 * @param allowedOrigins the allowed origins; must not be empty
	 * @see <a href=
	 * "https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices#mitigation-1">Security
	 * best practices</a>
	 */
	public void allowedOrigins(List<String> allowedOrigins) {
		Assert.notEmpty(allowedOrigins, "allowedOrigins cannot be empty");
		this.allowedOrigins = allowedOrigins;
	}

	/**
	 * Restrict the {@code Host} header of incoming requests to this allow-list, as per
	 * Security Best Practices.
	 * <p>
	 * Supports exact matches and wildcard port patterns (e.g., "example.com:*").
	 * @param allowedHosts the allowed hosts
	 * @see <a href=
	 * "https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices#mitigation-1">Security
	 * best practices</a>
	 */
	public void allowedHosts(List<String> allowedHosts) {
		Assert.notEmpty(allowedHosts, "allowedHosts cannot be empty");
		this.allowedHosts = allowedHosts;
	}

	@Override
	public void init(HttpSecurity http) {
		Assert.notNull(this.issuerUri, "authorizationServer cannot be null");
		Assert.notNull(this.resourceIdentifier, "resourceIdentifier cannot be null");
		var issuerUri = this.issuerUri;

		AuthenticationEntryPoint entryPoint = postProcess(
				new BearerResourceMetadataTokenAuthenticationEntryPoint(this.resourceIdentifier));

		http.oauth2ResourceServer(resourceServer -> {
			resourceServer.jwt(jwt -> jwt.decoder(getJwtDecoder(issuerUri)));
			resourceServer.authenticationEntryPoint(entryPoint);
			resourceServer.protectedResourceMetadata(protectedResource -> protectedResource
				.protectedResourceMetadataCustomizer(getProtectedMetadataCustomizer(issuerUri)));
			this.oauth2ResourceServerCustomizer.customize(resourceServer);
		});
		// Only serve the metadata at the URL from the WWW-Authenticate header
		http.addFilterAfter(postProcess(new ProtectedResourceMetadataPathFilter(this.resourceIdentifier)),
				CorsFilter.class);
		if (this.sessionBindingConfigurer != null) {
			this.sessionBindingConfigurer.addObjectPostProcessor(delegatingObjectPostProcessor());
			this.sessionBindingConfigurer.init(http);
		}

		if (!CollectionUtils.isEmpty(this.allowedOrigins)) {
			Filter originValidationFilter = postProcess(new OriginValidationFilter(
					this.allowedOrigins != null ? this.allowedOrigins : Collections.emptyList(), this.allowedHosts));
			http.addFilterAfter(originValidationFilter, CorsFilter.class);
		}
	}

	private JwtDecoder getJwtDecoder(String issuerUri) {
		JwtDecoder rawDecoder = this.jwtDecoder != null ? this.jwtDecoder
				: postProcess(NimbusJwtDecoder.withIssuerLocation(issuerUri).build());

		if (this.validateAudienceClaim) {
			return postProcess(new AudienceValidationJwtDecoder(rawDecoder, this.resourceIdentifier));
		}

		return rawDecoder;
	}

	/**
	 * Lets {@link SessionBindingConfigurer}, which is not applied to
	 * {@link HttpSecurity}, use the post-processors of this configurer.
	 */
	private ObjectPostProcessor<Object> delegatingObjectPostProcessor() {
		return McpServerOAuth2Configurer.this::postProcess;
	}

	private Consumer<OAuth2ProtectedResourceMetadata.Builder> getProtectedMetadataCustomizer(String issuerUri) {
		var resourceUri = this.resourceIdentifier.getUri();
		var defaults = (Consumer<OAuth2ProtectedResourceMetadata.Builder>) (protectedMetadata) -> {
			if (resourceUri != null) {
				protectedMetadata.resource(resourceUri);
			}
			protectedMetadata.authorizationServer(issuerUri).resourceName(this.resourceName);
		};
		if (this.customizer == null) {
			return defaults;
		}
		else {
			return defaults.andThen(this.customizer);
		}
	}

	public static McpServerOAuth2Configurer mcpServerOAuth2() {
		return new McpServerOAuth2Configurer();
	}

}

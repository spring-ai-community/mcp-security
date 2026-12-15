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

package org.springaicommunity.mcp.security.client.sync.oauth2.metadata;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springaicommunity.mcp.security.common.url.DefaultUrlValidator;
import org.springaicommunity.mcp.security.common.url.InvalidUrlException;
import org.springaicommunity.mcp.security.common.url.UrlValidator;

import org.springframework.core.ParameterizedTypeReference;
import org.springframework.core.convert.TypeDescriptor;
import org.springframework.security.oauth2.core.converter.ClaimConversionService;
import org.springframework.util.Assert;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestClient;
import org.springframework.web.util.UriComponentsBuilder;

/**
 * Service to obtain metadata from an MCP server, from WWW-Authenticate headers on
 * unauthorized calls and from OAuth2 Protected Resource Metadata endpoint.
 * <p>
 * Uses a RestClient internally to perform HTTP requests, and extracts the result as a
 * {@link Map}.
 *
 * @author Daniel Garnier-Moiroux
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc9728">RFC9728 - Protected
 * Resource Metadata</a>
 * @see <a href=
 * "https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization#protected-resource-metadata-discovery-requirements">MCP
 * - Protected Resource Metadata Discovery Requirements</a>
 */
public class McpMetadataDiscoveryService {

	private static final Logger log = LoggerFactory.getLogger(McpMetadataDiscoveryService.class);

	private final RestClient restClient;

	private final UrlValidator urlValidator;

	private ProtectedResourceValidator protectedResourceValidator = new ExactProtectedResourceValidator();

	private static final String WELL_KNOWN_PATH_SEGMENT = "/.well-known/oauth-protected-resource";

	private final TypeDescriptor LIST_STRING_TYPE = TypeDescriptor.collection(List.class,
			TypeDescriptor.valueOf(String.class));

	private final ClaimConversionService claimConversionService = ClaimConversionService.getSharedInstance();

	public McpMetadataDiscoveryService() {
		this(new DefaultUrlValidator());
	}

	public McpMetadataDiscoveryService(UrlValidator urlValidator) {
		this(RestClient.create(), urlValidator);
	}

	public McpMetadataDiscoveryService(RestClient restClient, UrlValidator urlValidator) {
		this.restClient = restClient;
		this.urlValidator = urlValidator;
	}

	/**
	 * Get metadata from the WWW-authenticate header on an unauthorized request.
	 */
	public @Nullable WwwAuthenticateParameters getWwwAuthenticateParameters(String serverUrl) {
		log.debug("Getting www-authenticate parameter");
		try {
			log.debug("Getting WWW-authenticate header for {}", serverUrl);
			this.restClient.post().uri(serverUrl).retrieve().toBodilessEntity();
		}
		catch (HttpClientErrorException.Unauthorized unauthorized) {
			var headers = unauthorized.getResponseHeaders();
			if (headers == null) {
				return null;
			}
			var authenticateHeader = headers.getFirst("www-authenticate");
			if (authenticateHeader == null) {
				log.debug("No WWW-authenticate header");
				return null;
			}
			log.debug("Got WWW-authenticate={}", authenticateHeader);
			var authenticateParameters = WwwAuthenticateParameters.parse(authenticateHeader);
			log.debug("Got www-authenticate parameters {}", authenticateParameters);
			return authenticateParameters;
		}
		log.debug("Could not get www-authenticate parameters");
		return null;
	}

	/**
	 * Get full MCP Server metadata, both from the WWW-Authenticate header and from the
	 * Protected Resource Metadata document.
	 */
	public McpMetadata getMcpMetadata(String mcpServerUrl) {
		var wwwAuthenticateParameters = getWwwAuthenticateParameters(mcpServerUrl);
		return getMcpMetadata(mcpServerUrl, wwwAuthenticateParameters);
	}

	/**
	 * Get full MCP Server metadata. Uses the first Protected Resource Metadata document
	 * found, and throws when it does not pass the {@link ProtectedResourceValidator}.
	 */
	public McpMetadata getMcpMetadata(String mcpServerUrl,
			@Nullable WwwAuthenticateParameters wwwAuthenticateParameters) {
		var rootUrl = UriComponentsBuilder.fromUriString(mcpServerUrl).replacePath(null).toUriString();
		var path = UriComponentsBuilder.fromUriString(mcpServerUrl).build().getPath();
		var candidates = new ArrayList<Candidate>();
		if (wwwAuthenticateParameters != null) {
			candidates.add(new Candidate(wwwAuthenticateParameters.getResourceMetadata(),
					ResourceMetadataSource.WWW_AUTHENTICATE));
		}
		candidates.add(new Candidate(computeWellKnownProtectedResourceUrl(rootUrl, path),
				ResourceMetadataSource.WELL_KNOWN_PATH));
		candidates.add(new Candidate(computeWellKnownProtectedResourceUrl(rootUrl, null),
				ResourceMetadataSource.WELL_KNOWN_ROOT));

		for (var candidate : candidates) {
			var resourceMetadataUrl = candidate.url();
			var metadata = getProtectedResourceMetadata(resourceMetadataUrl);
			if (metadata == null) {
				continue;
			}
			try {
				this.protectedResourceValidator.validate(new ProtectedResourceValidationContext(mcpServerUrl,
						resourceMetadataUrl, candidate.source(), metadata));
				return new McpMetadata(wwwAuthenticateParameters, metadata);
			}
			catch (InvalidResourceException ex) {
				throw new IllegalStateException(ex.getMessage(), ex);
			}
		}
		throw new IllegalStateException("Could not find protected resource metadata");
	}

	/**
	 * Get Protected Resource Metadata document.
	 * <p>
	 * The document is not validated: callers MUST validate it, for example with a
	 * {@link ProtectedResourceValidator}, before using it.
	 * @param resourceMetadataUrl The URL from which to fetch the document
	 * @return The Protected Resource Metadata document
	 */
	public @Nullable ProtectedResourceMetadata getProtectedResourceMetadata(String resourceMetadataUrl) {
		try {
			urlValidator.validateUrl(resourceMetadataUrl);
		}
		catch (InvalidUrlException e) {
			throw new IllegalStateException("Invalid MCP resource metadata url: " + e.getMessage(), e);
		}
		try {
			log.debug("Reading protected resource metadata [{}]", resourceMetadataUrl);
			var typeRef = new ParameterizedTypeReference<Map<String, Object>>() {
			};
			var response = restClient.get().uri(resourceMetadataUrl).retrieve().body(typeRef);
			if (response == null) {
				log.debug("Protected resource metadata body is null for [{}]", resourceMetadataUrl);
				return null;
			}
			log.debug("Got Protected Resource Metadata: {}", response);
			if (response.get("resource") == null) {
				throw new IllegalStateException("Resource claim in Protected Resource Metadata should not be null");
			}
			String resource = response.get("resource").toString();
			var scopesSupported = response.get("scopes_supported") != null
					? (List<String>) claimConversionService.convert(response.get("scopes_supported"), LIST_STRING_TYPE)
					: null;
			var authorizationServers = response.get("authorization_servers") != null
					? (List<String>) claimConversionService.convert(response.get("authorization_servers"),
							LIST_STRING_TYPE)
					: null;
			return new ProtectedResourceMetadata(resource, authorizationServers, scopesSupported);
		}
		catch (HttpClientErrorException.NotFound | HttpClientErrorException.Unauthorized e) {
			log.debug("Could not get protected resource metadata from [{}]: {}", resourceMetadataUrl, e.getMessage());
		}
		return null;
	}

	private String computeWellKnownProtectedResourceUrl(String rootUrl, @Nullable String path) {
		path = path != null ? path : "";
		return UriComponentsBuilder.fromUriString(rootUrl)
			.replacePath(null)
			.replacePath(WELL_KNOWN_PATH_SEGMENT + path)
			.toUriString();
	}

	private record Candidate(String url, ResourceMetadataSource source) {

	}

	/**
	 * Set the validator for Protected Resource Metadata documents. Defaults to
	 * {@link ExactProtectedResourceValidator}.
	 */
	public void setProtectedResourceValidator(ProtectedResourceValidator protectedResourceValidator) {
		Assert.notNull(protectedResourceValidator, "protectedResourceValidator cannot be null");
		this.protectedResourceValidator = protectedResourceValidator;
	}

}

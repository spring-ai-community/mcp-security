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
package org.springaicommunity.mcp.security.server.oauth2.metadata;

import java.net.URI;

import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;

import org.springframework.security.web.util.UrlUtils;
import org.springframework.util.Assert;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.springframework.web.util.UriComponentsBuilder;

/**
 * The resource identifier (URL) of a protected resource. Either a fixed absolute URI, see
 * {@link #uri(String)}, or a path resolved against the current request, see
 * {@link #path(String)}.
 *
 * @author Joe Grandja
 * @author Daniel Garnier-Moiroux
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc8707">RFC 8707 Resource
 * Indicators for OAuth 2.0</a>
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc9728">RFC 9728 OAuth 2.0
 * Protected Resource Metadata</a>
 */
public final class ResourceIdentifier {

	static final String WELL_KNOWN_PATH = "/.well-known/oauth-protected-resource";

	private final @Nullable String path;

	private final @Nullable String uri;

	private ResourceIdentifier(@Nullable String path, @Nullable String uri) {
		this.path = path;
		this.uri = uri;
	}

	/**
	 * Resource identifier resolved from the current request: its scheme, host and port,
	 * the context path, and the given {@code path}. The host comes from the request
	 * headers, so prefer {@link #uri(String)}.
	 * @param path the percent-encoded path of the resource, e.g. {@code /mcp}, without a
	 * terminating slash
	 */
	public static ResourceIdentifier path(String path) {
		Assert.hasText(path, "path cannot be empty");
		Assert.isTrue(path.startsWith("/"), "path must start with /");
		// The metadata URL has no terminating slash, see getResourceMetadataUrl, and
		// Spring Security builds the resource of the metadata from that URL
		Assert.isTrue(!path.endsWith("/"), "path must not end with /");
		assertEncoded(UriComponentsBuilder.fromPath(path), "path");
		return new ResourceIdentifier(path, null);
	}

	/**
	 * Fixed resource identifier, e.g. {@code https://mcp.example.com/mcp}. It is compared
	 * as-is with the {@code aud} claim of tokens.
	 * @param uri the absolute, percent-encoded URI of the resource
	 */
	public static ResourceIdentifier uri(String uri) {
		Assert.hasText(uri, "uri cannot be empty");
		URI parsed;
		try {
			parsed = URI.create(uri);
		}
		catch (IllegalArgumentException ex) {
			throw new IllegalArgumentException("uri must be a valid URI", ex);
		}
		Assert.isTrue(parsed.isAbsolute() && parsed.getHost() != null, "uri must be an absolute URI with a host");
		Assert.isNull(parsed.getRawFragment(), "uri must not contain a fragment");
		assertEncoded(UriComponentsBuilder.fromUriString(uri), "uri");
		return new ResourceIdentifier(null, uri);
	}

	private static void assertEncoded(UriComponentsBuilder builder, String name) {
		try {
			builder.build(true);
		}
		catch (IllegalArgumentException ex) {
			throw new IllegalArgumentException(name + " must be percent-encoded: " + ex.getMessage(), ex);
		}
	}

	/**
	 * The absolute URI of the resource, or {@code null} when resolved from the request.
	 */
	public @Nullable String getUri() {
		return this.uri;
	}

	/**
	 * The resource identifier, resolved against the request held by
	 * {@link RequestContextHolder} when built from a path.
	 */
	public String getResource() {
		if (this.uri != null) {
			return this.uri;
		}
		ServletRequestAttributes requestAttributes = (ServletRequestAttributes) RequestContextHolder
			.getRequestAttributes();
		Assert.notNull(requestAttributes, "cannot call getResource in a non-servlet environment");
		return getResource(requestAttributes.getRequest());
	}

	/**
	 * The resource identifier, resolved against the given request when built from a path.
	 */
	public String getResource(HttpServletRequest request) {
		if (this.uri != null) {
			return this.uri;
		}
		var origin = UriComponentsBuilder.fromUriString(UrlUtils.buildFullRequestUrl(request))
			.replacePath(null)
			.replaceQuery(null)
			.fragment(null)
			.toUriString();
		// the context path and the path are already encoded
		return origin + request.getContextPath() + this.path;
	}

	/**
	 * The URL of the protected resource metadata, built by inserting
	 * {@code /.well-known/oauth-protected-resource} after the context path when the
	 * resource is served by this application, otherwise after the host.
	 */
	public String getResourceMetadataUrl(HttpServletRequest request) {
		var resource = getResource(request);
		var path = UriComponentsBuilder.fromUriString(resource).build().getPath();
		if (path == null) {
			path = "";
		}
		// RFC 9728 section 3.1: remove the terminating slash
		if (path.endsWith("/")) {
			path = path.substring(0, path.length() - 1);
		}
		// Keep the context path in front of the well-known path, so that the metadata is
		// served by this application: /ctx/mcp has its metadata at
		// /ctx/.well-known/oauth-protected-resource/mcp, not
		// /.well-known/oauth-protected-resource/ctx/mcp
		var contextPath = request.getContextPath();
		if (!path.equals(contextPath) && !path.startsWith(contextPath + "/")) {
			contextPath = "";
		}
		return UriComponentsBuilder.fromUriString(resource)
			.replacePath(contextPath + WELL_KNOWN_PATH + path.substring(contextPath.length()))
			.replaceQuery(null)
			.fragment(null)
			// the resource is already encoded
			.build(true)
			.toUriString();
	}

}

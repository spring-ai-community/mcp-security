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
 */
public final class ResourceIdentifier {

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
	 * @param path the path of the resource, e.g. {@code /mcp}
	 */
	public static ResourceIdentifier path(String path) {
		Assert.hasText(path, "path cannot be empty");
		return new ResourceIdentifier(path, null);
	}

	/**
	 * Fixed resource identifier, e.g. {@code https://mcp.example.com/mcp}.
	 * @param uri the absolute URI of the resource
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
		return new ResourceIdentifier(null, uri);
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
		return UriComponentsBuilder.fromUriString(UrlUtils.buildFullRequestUrl(request))
			.replacePath(request.getContextPath() + this.path)
			.replaceQuery(null)
			.fragment(null)
			.toUriString();
	}

}

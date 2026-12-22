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
package org.springaicommunity.mcp.security.server.oauth2.metadata;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.http.HttpMethod;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.util.Assert;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.UriComponentsBuilder;
import org.springframework.web.util.UriUtils;

/**
 * Returns {@code 404} for the root protected resource metadata,
 * {@code /.well-known/oauth-protected-resource}. By default, Spring Security serves a
 * document for the root PRM, and the resource is the raw origin, e.g.
 * {@code https://mcp.example.com}, which doesn't match the MCP server's resource
 * identifier {@code https://mcp.example.com/mcp}. Using this, the client would get tokens
 * with the wrong resource claim. Instead, we turn off PRM for the root.
 * <p>
 * There's a special case where the resource identifier is just an origin with no
 * additional path, e.g. {@code https://mcp.example.com}. In that case,
 * {@code /.well-known/oauth-protected-resource} is the valid metadata path and should be
 * served.
 *
 * @author Daniel Garnier-Moiroux
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc9728">RFC 9728 OAuth 2.0
 * Protected Resource Metadata</a>
 */
public final class ProtectedResourceMetadataPathFilter extends OncePerRequestFilter {

	private static final RequestMatcher METADATA_REQUEST = PathPatternRequestMatcher.withDefaults()
		.matcher(HttpMethod.GET, ResourceIdentifier.WELL_KNOWN_PATH + "/**");

	private final ResourceIdentifier resourceIdentifier;

	public ProtectedResourceMetadataPathFilter(ResourceIdentifier resourceIdentifier) {
		Assert.notNull(resourceIdentifier, "resourceIdentifier cannot be null");
		this.resourceIdentifier = resourceIdentifier;
	}

	@Override
	protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
			throws ServletException, IOException {
		if (!METADATA_REQUEST.matches(request) || !isRootMetadata(request)) {
			filterChain.doFilter(request, response);
			return;
		}

		// When the resource identifier is the origin, or the context path, the root is
		// its metadata URL
		if (isResourceMetadata(request)) {
			filterChain.doFilter(request, response);
			return;
		}

		// Not sendError: the error dispatch could require authentication
		response.setStatus(HttpServletResponse.SC_NOT_FOUND);
	}

	private static boolean isRootMetadata(HttpServletRequest request) {
		var requestPath = getRequestPath(request);
		return requestPath.equals(ResourceIdentifier.WELL_KNOWN_PATH)
				|| requestPath.equals(ResourceIdentifier.WELL_KNOWN_PATH + "/");
	}

	private boolean isResourceMetadata(HttpServletRequest request) {
		return getRequestPath(request).equals(decode(getMetadataPath(request)));
	}

	/**
	 * Decoded path within the application, so that equivalent encodings match, e.g.
	 * {@code %7E} and {@code ~}.
	 */
	private static String getRequestPath(HttpServletRequest request) {
		return decode(request.getRequestURI().substring(request.getContextPath().length()));
	}

	private static String decode(String path) {
		return UriUtils.decode(path, StandardCharsets.UTF_8);
	}

	/**
	 * Path of the metadata within this application. When the resource is not under the
	 * context path, e.g. behind a proxy that adds the context path, the metadata URL has
	 * no context path, and the proxy adds it.
	 */
	private String getMetadataPath(HttpServletRequest request) {
		var path = UriComponentsBuilder.fromUriString(this.resourceIdentifier.getResourceMetadataUrl(request))
			.build()
			.getPath();
		if (path == null) {
			return "";
		}
		var contextPath = request.getContextPath();
		return path.startsWith(contextPath + ResourceIdentifier.WELL_KNOWN_PATH) ? path.substring(contextPath.length())
				: path;
	}

}

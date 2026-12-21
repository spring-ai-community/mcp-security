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
 * Returns {@code 404} for protected resource metadata requests other than
 * {@link ResourceIdentifier#getResourceMetadataUrl}, e.g. the root
 * {@code /.well-known/oauth-protected-resource}, which would otherwise describe a
 * resource this MCP server does not protect.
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
		if (METADATA_REQUEST.matches(request) && !isMetadataPath(request)) {
			// Not sendError: the error dispatch could require authentication
			response.setStatus(HttpServletResponse.SC_NOT_FOUND);
			return;
		}
		filterChain.doFilter(request, response);
	}

	/**
	 * Compare decoded paths, so that equivalent encodings match, e.g. {@code %7E} and
	 * {@code ~}.
	 */
	private boolean isMetadataPath(HttpServletRequest request) {
		var requestPath = request.getRequestURI().substring(request.getContextPath().length());
		return decode(requestPath).equals(decode(getMetadataPath(request)));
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

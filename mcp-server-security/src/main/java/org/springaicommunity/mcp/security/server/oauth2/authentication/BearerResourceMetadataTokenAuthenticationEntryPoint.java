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
package org.springaicommunity.mcp.security.server.oauth2.authentication;

import java.io.IOException;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springaicommunity.mcp.security.server.oauth2.metadata.ResourceIdentifier;

import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.server.resource.web.BearerTokenAuthenticationEntryPoint;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.util.Assert;
import org.springframework.web.util.UriComponentsBuilder;

/**
 * Entrypoint wrapping a {@link BearerTokenAuthenticationEntryPoint} and ensuring the
 * {@code resource_metadata} parameter of the {@code WWW-Authenticate} header points to
 * the protected resource metadata of the MCP server, including the context path and the
 * resource path, e.g.
 * {@code Bearer resource_metadata="https://example.com/.well-known/oauth-protected-resource/mcp"}.
 *
 * @author Joe Grandja
 * @author Daniel Garnier-Moiroux
 */
public final class BearerResourceMetadataTokenAuthenticationEntryPoint implements AuthenticationEntryPoint {

	private final BearerTokenAuthenticationEntryPoint delegate = new BearerTokenAuthenticationEntryPoint();

	public BearerResourceMetadataTokenAuthenticationEntryPoint(ResourceIdentifier resourceIdentifier) {
		Assert.notNull(resourceIdentifier, "resourceIdentifier cannot be null");
		this.delegate
			.setResourceMetadataParameterResolver((request) -> buildResourceMetadataUrl(request, resourceIdentifier));
	}

	@Override
	public void commence(HttpServletRequest request, HttpServletResponse response,
			AuthenticationException authException) throws IOException, ServletException {
		this.delegate.commence(request, response, authException);
	}

	private static String buildResourceMetadataUrl(HttpServletRequest request, ResourceIdentifier resourceIdentifier) {
		var resource = resourceIdentifier.getResource(request);
		var path = UriComponentsBuilder.fromUriString(resource).build().getPath();
		if (path == null) {
			path = "";
		}
		// Keep the context path in front of the well-known path, so that the metadata is
		// served by this application
		// A request to /ctx/mcp will have a www-authenticate location
		// /ctx/.well-known/oauth-protected-resource/mcp, not /.wk/opr/ctx/mcp
		var contextPath = request.getContextPath();
		if (!path.equals(contextPath) && !path.startsWith(contextPath + "/")) {
			contextPath = "";
		}
		return UriComponentsBuilder.fromUriString(resource)
			.replacePath(contextPath + "/.well-known/oauth-protected-resource" + path.substring(contextPath.length()))
			.replaceQuery(null)
			.fragment(null)
			.toUriString();
	}

}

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

package org.springaicommunity.mcp.security.authorizationserver.config.consent;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Set;

import org.jspecify.annotations.Nullable;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.util.StringUtils;
import org.springframework.web.util.UriComponents;
import org.springframework.web.util.UriComponentsBuilder;

/**
 * The redirect URI of an authorization request. Users consent to a client for a redirect
 * endpoint, which is stored as an authority with the consent.
 *
 * @param uri the redirect URI
 * @author Daniel Garnier-Moiroux
 */
record McpRedirectTarget(String uri) {

	private static final String AUTHORITY_PREFIX = "MCP_REDIRECT_URI_";

	private static final Set<String> LOOPBACK_HOSTS = Set.of("localhost", "127.0.0.1", "[::1]", "::1");

	/**
	 * The redirect URI of the request, or the only registered redirect URI when the
	 * request does not have one.
	 */
	static @Nullable McpRedirectTarget of(OAuth2AuthorizationRequest authorizationRequest,
			RegisteredClient registeredClient) {
		if (StringUtils.hasText(authorizationRequest.getRedirectUri())) {
			return new McpRedirectTarget(authorizationRequest.getRedirectUri());
		}
		if (registeredClient.getRedirectUris().size() == 1) {
			return new McpRedirectTarget(registeredClient.getRedirectUris().iterator().next());
		}
		return null;
	}

	/**
	 * The scheme, host, port and path, without the query. Loopback redirects may use any
	 * port, so their port is left out, like default ports. Other URIs without a host are
	 * kept whole, except private-use schemes.
	 */
	String endpoint() {
		UriComponents parsed = parse();
		if (parsed == null) {
			return this.uri;
		}
		String scheme = scheme(parsed);
		String host = host(parsed);
		String path = (parsed.getPath() != null) ? parsed.getPath() : "";
		if (host == null) {
			return (isPrivateUseScheme(scheme) && StringUtils.hasLength(path)) ? scheme + ":" + path : this.uri;
		}
		String endpoint = scheme + "://" + host;
		int port = parsed.getPort();
		if (port != -1 && !isLoopback() && port != defaultPort(scheme)) {
			endpoint += ":" + port;
		}
		return endpoint + path;
	}

	/**
	 * The host to display to the user, or the scheme for private-use schemes.
	 */
	String host() {
		UriComponents parsed = parse();
		if (parsed == null) {
			return this.uri;
		}
		String host = host(parsed);
		if (host != null) {
			return host;
		}
		String scheme = scheme(parsed);
		return isPrivateUseScheme(scheme) ? scheme + ":" : this.uri;
	}

	boolean isLoopback() {
		return LOOPBACK_HOSTS.contains(host());
	}

	/**
	 * The {@link #endpoint()}, URL-encoded so that it contains no comma: JDBC-based
	 * consent services store authorities as a comma-separated list.
	 */
	GrantedAuthority authority() {
		return new SimpleGrantedAuthority(AUTHORITY_PREFIX + URLEncoder.encode(endpoint(), StandardCharsets.UTF_8));
	}

	private static int defaultPort(String scheme) {
		return switch (scheme) {
			case "http" -> 80;
			case "https" -> 443;
			default -> -1;
		};
	}

	private static String scheme(UriComponents parsed) {
		return (parsed.getScheme() != null) ? parsed.getScheme().toLowerCase(Locale.ROOT) : "";
	}

	private static @Nullable String host(UriComponents parsed) {
		return StringUtils.hasLength(parsed.getHost()) ? parsed.getHost().toLowerCase(Locale.ROOT) : null;
	}

	private static boolean isPrivateUseScheme(String scheme) {
		return StringUtils.hasLength(scheme) && !"http".equals(scheme) && !"https".equals(scheme);
	}

	/**
	 * Parses the URI following RFC 3986, like browsers do. {@link java.net.URI} does not
	 * return the host of names such as {@code my_app.example}.
	 */
	private @Nullable UriComponents parse() {
		try {
			return UriComponentsBuilder.fromUriString(this.uri).build();
		}
		catch (IllegalArgumentException ex) {
			return null;
		}
	}

}

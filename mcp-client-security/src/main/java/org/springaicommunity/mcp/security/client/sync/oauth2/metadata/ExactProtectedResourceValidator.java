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

import org.springframework.web.util.UriComponentsBuilder;

/**
 * {@link ProtectedResourceValidator} that follows RFC 9728 §3.3: the {@code resource}
 * must be identical to the resource identifier the metadata URL was obtained for. That is
 * the MCP server URL, or its origin when the document was fetched from the root
 * well-known URL. Values are compared as strings.
 *
 * @author Daniel Garnier-Moiroux
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc9728#section-3.3">RFC9728 -
 * Protected Resource Metadata Validation</a>
 */
public final class ExactProtectedResourceValidator implements ProtectedResourceValidator {

	@Override
	public void validate(ProtectedResourceValidationContext context) throws InvalidResourceException {
		var expected = switch (context.source()) {
			case WWW_AUTHENTICATE, WELL_KNOWN_PATH -> context.mcpServerUrl();
			case WELL_KNOWN_ROOT -> origin(context.mcpServerUrl());
		};
		var resource = context.metadata().resource();
		if (!resource.equals(expected)) {
			throw new InvalidResourceException("Resource [%s] from [%s] (%s) does not match expected resource [%s]"
				.formatted(resource, context.resourceMetadataUrl(), context.source(), expected));
		}
	}

	private static String origin(String url) {
		var uri = UriComponentsBuilder.fromUriString(url).build();
		return UriComponentsBuilder.newInstance()
			.scheme(uri.getScheme())
			.host(uri.getHost())
			.port(uri.getPort())
			.toUriString();
	}

}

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

/**
 * How the client obtained the URL of a Protected Resource Metadata document.
 *
 * @author Daniel Garnier-Moiroux
 */
public enum ResourceMetadataSource {

	/**
	 * From the {@code resource_metadata} parameter of the {@code WWW-Authenticate}
	 * challenge.
	 */
	WWW_AUTHENTICATE,

	/**
	 * Well-known URL built with the MCP server path, e.g.
	 * {@code https://example.com/.well-known/oauth-protected-resource/mcp}.
	 */
	WELL_KNOWN_PATH,

	/**
	 * Well-known URL built at the MCP server root, e.g.
	 * {@code https://example.com/.well-known/oauth-protected-resource}.
	 */
	WELL_KNOWN_ROOT

}

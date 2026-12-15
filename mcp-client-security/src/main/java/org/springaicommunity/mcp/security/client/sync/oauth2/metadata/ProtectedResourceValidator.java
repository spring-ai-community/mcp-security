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
 * Validates that a Protected Resource Metadata document describes the MCP server the
 * client is connecting to.
 *
 * @author Daniel Garnier-Moiroux
 * @see ExactProtectedResourceValidator
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc9728#section-3.3">RFC9728 -
 * Protected Resource Metadata Validation</a>
 */
@FunctionalInterface
public interface ProtectedResourceValidator {

	/**
	 * Validate the Protected Resource Metadata document.
	 * @throws InvalidResourceException when the document does not describe the MCP server
	 */
	void validate(ProtectedResourceValidationContext context) throws InvalidResourceException;

}

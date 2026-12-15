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

import java.util.List;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Tests for {@link ExactProtectedResourceValidator}.
 */
class ExactProtectedResourceValidatorTests {

	private static final String MCP_SERVER_URL = "https://mcp.example.com:8443/v1/mcp";

	private static final String ORIGIN = "https://mcp.example.com:8443";

	private final ExactProtectedResourceValidator validator = new ExactProtectedResourceValidator();

	@ParameterizedTest
	@EnumSource(names = { "WWW_AUTHENTICATE", "WELL_KNOWN_PATH" })
	void serverUrlSourceAcceptsServerUrl(ResourceMetadataSource source) {
		assertThatCode(() -> this.validator.validate(context(source, MCP_SERVER_URL))).doesNotThrowAnyException();
	}

	@ParameterizedTest
	@EnumSource(names = { "WWW_AUTHENTICATE", "WELL_KNOWN_PATH" })
	void serverUrlSourceRejectsOrigin(ResourceMetadataSource source) {
		assertThatThrownBy(() -> this.validator.validate(context(source, ORIGIN)))
			.isInstanceOf(InvalidResourceException.class)
			.hasMessage("Resource [%s] from [https://metadata.example.com] (%s) does not match expected resource [%s]"
				.formatted(ORIGIN, source, MCP_SERVER_URL));
	}

	@ParameterizedTest
	@CsvSource({ "https://mcp.example.com/v1/mcp, https://mcp.example.com",
			"https://mcp.example.com:8443/v1/mcp, https://mcp.example.com:8443",
			"https://mcp.example.com, https://mcp.example.com",
			"https://mcp.example.com:8443, https://mcp.example.com:8443",
			"https://mcp.example.com/v1/mcp?tenant=a, https://mcp.example.com",
			"https://mcp.example.com:8443/v1/mcp?tenant=a, https://mcp.example.com:8443",
			"https://mcp.example.com/v1/mcp#section, https://mcp.example.com",
			"https://mcp.example.com:8443/v1/mcp#section, https://mcp.example.com:8443",
			"https://user@mcp.example.com/v1/mcp, https://mcp.example.com",
			"https://user@mcp.example.com:8443/v1/mcp, https://mcp.example.com:8443" })
	void wellKnownRootAcceptsOrigin(String mcpServerUrl, String origin) {
		assertThatCode(
				() -> this.validator.validate(context(mcpServerUrl, ResourceMetadataSource.WELL_KNOWN_ROOT, origin)))
			.doesNotThrowAnyException();
	}

	@ParameterizedTest
	@CsvSource({ "https://mcp.example.com/v1/mcp, https://mcp.example.com",
			"https://mcp.example.com:8443/v1/mcp, https://mcp.example.com:8443",
			"https://mcp.example.com/v1/mcp?tenant=a, https://mcp.example.com",
			"https://mcp.example.com:8443/v1/mcp?tenant=a, https://mcp.example.com:8443" })
	void wellKnownRootRejectsServerUrl(String mcpServerUrl, String origin) {
		assertThatThrownBy(() -> this.validator
			.validate(context(mcpServerUrl, ResourceMetadataSource.WELL_KNOWN_ROOT, mcpServerUrl)))
			.isInstanceOf(InvalidResourceException.class)
			.hasMessageContaining("does not match expected resource [%s]".formatted(origin));
	}

	@ParameterizedTest
	@CsvSource({ "https://mcp.example.com/v1/mcp?tenant=a, https://mcp.example.com?tenant=a",
			"https://mcp.example.com:8443/v1/mcp?tenant=a, https://mcp.example.com:8443?tenant=a",
			"https://mcp.example.com/v1/mcp, https://mcp.example.com:8443",
			"https://mcp.example.com:8443/v1/mcp, https://mcp.example.com" })
	void wellKnownRootRejectsOtherThanOrigin(String mcpServerUrl, String resource) {
		assertThatThrownBy(
				() -> this.validator.validate(context(mcpServerUrl, ResourceMetadataSource.WELL_KNOWN_ROOT, resource)))
			.isInstanceOf(InvalidResourceException.class);
	}

	@ParameterizedTest
	@EnumSource
	void rejectsOtherOrigin(ResourceMetadataSource source) {
		assertThatThrownBy(() -> this.validator.validate(context(source, "https://evil.example.com/v1/mcp")))
			.isInstanceOf(InvalidResourceException.class);
	}

	@ParameterizedTest
	@EnumSource
	void comparesAsStrings(ResourceMetadataSource source) {
		assertThatThrownBy(() -> this.validator.validate(context(source, "HTTPS://MCP.EXAMPLE.COM:8443/v1/mcp")))
			.isInstanceOf(InvalidResourceException.class);
	}

	private static ProtectedResourceValidationContext context(ResourceMetadataSource source, String resource) {
		return context(MCP_SERVER_URL, source, resource);
	}

	private static ProtectedResourceValidationContext context(String mcpServerUrl, ResourceMetadataSource source,
			String resource) {
		return new ProtectedResourceValidationContext(mcpServerUrl, "https://metadata.example.com", source,
				new ProtectedResourceMetadata(resource, List.of("https://auth.example.com"), null));
	}

}

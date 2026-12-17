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

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.assertj.core.api.Assertions.assertThat;

class McpRedirectTargetTests {

	@ParameterizedTest
	@CsvSource({ "https://client.example/callback, https://client.example/callback",
			"HTTPS://Client.Example/Callback, https://client.example/Callback",
			"https://client.example:443/callback, https://client.example/callback",
			"http://client.example:80/callback, http://client.example/callback",
			"https://client.example:8443/callback, https://client.example:8443/callback",
			"http://client.example:443/callback, http://client.example:443/callback",
			"https://client.example/callback?tenant=a, https://client.example/callback",
			"https://client.example, https://client.example",
			"http://localhost:8080/callback, http://localhost/callback",
			"http://127.0.0.1:51234/callback, http://127.0.0.1/callback",
			"'http://[::1]:51234/callback', 'http://[::1]/callback'",
			"com.example.app:/callback, com.example.app:/callback",
			"https://legit_app.example/callback, https://legit_app.example/callback",
			"http://evil_host.example:8443/callback, http://evil_host.example:8443/callback",
			"myapp://Host_A/callback, myapp://host_a/callback", "https:///callback, https:///callback" })
	void endpoint(String uri, String expectedEndpoint) {
		assertThat(new McpRedirectTarget(uri).endpoint()).isEqualTo(expectedEndpoint);
	}

	@Test
	void authorityIsUrlEncoded() {
		assertThat(new McpRedirectTarget("https://client.example/a,b%2Cc?x=1").authority().getAuthority())
			.isEqualTo("MCP_REDIRECT_URI_https%3A%2F%2Fclient.example%2Fa%2Cb%252Cc");
	}

	@ParameterizedTest
	@CsvSource({ "https://Client.Example/callback, client.example",
			"https://legit_app.example/callback, legit_app.example", "com.example.app:/callback, com.example.app:",
			"https:///callback, https:///callback" })
	void host(String uri, String expectedHost) {
		assertThat(new McpRedirectTarget(uri).host()).isEqualTo(expectedHost);
	}

}

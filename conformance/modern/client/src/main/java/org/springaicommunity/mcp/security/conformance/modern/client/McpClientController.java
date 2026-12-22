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

package org.springaicommunity.mcp.security.conformance.modern.client;

import org.springaicommunity.mcp.security.conformance.modern.client.scenario.Scenario;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Expose MCP client in a web environment. When the client needs the user to authorize it,
 * it throws {@code ClientAuthorizationRequiredException}, and Spring Security sends the
 * browser to the authorization server.
 */
@RestController
class McpClientController {

	private final Scenario scenario;

	McpClientController(Scenario scenario) {
		this.scenario = scenario;
	}

	@GetMapping("/tools-list")
	String toolsList() {
		this.scenario.getMcpClient().listTools().list();
		return "OK";
	}

	@GetMapping("/tools-call")
	String toolsCall() {
		this.scenario.getMcpClient().tool("test-tool").call();
		return "OK";
	}

}

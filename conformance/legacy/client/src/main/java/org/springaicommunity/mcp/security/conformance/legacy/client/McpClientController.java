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

package org.springaicommunity.mcp.security.conformance.legacy.client;

import org.springaicommunity.mcp.security.conformance.legacy.client.scenario.Scenario;
import io.modelcontextprotocol.spec.McpSchema;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Expose MCP client in a web environment.
 */
@RestController
class McpClientController {

	private final Scenario scenario;

	McpClientController(Scenario scenario) {
		this.scenario = scenario;
	}

	@GetMapping("/initialize-mcp-client")
	public String execute() {
		this.scenario.getMcpClient().initialize();
		return "OK";
	}

	@GetMapping("/tools-list")
	public String toolsList() {
		this.scenario.getMcpClient().listTools();
		return "OK";
	}

	@GetMapping("/tools-call")
	public String toolsCall() {
		this.scenario.getMcpClient().callTool(McpSchema.CallToolRequest.builder().name("test-tool").build());
		return "OK";
	}

}

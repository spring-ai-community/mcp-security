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

import java.util.Optional;

import org.springaicommunity.mcp.security.conformance.legacy.client.scenario.PreRegisteredClient;
import org.springaicommunity.mcp.security.conformance.legacy.client.scenario.Scenario;
import org.springaicommunity.mcp.security.client.sync.oauth2.metadata.McpMetadataDiscoveryService;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.InMemoryMcpClientRegistrationRepository;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpClientRegistrationRepository;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.cimd.CimdMcpOAuth2ClientManager;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.dcr.DcrMcpOAuth2ClientManager;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.dcr.DynamicClientRegistrationService;
import org.springaicommunity.mcp.security.common.url.DefaultUrlValidator;

import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;

/**
 * MCP Conformance Test Client - Spring HTTP Client Implementation.
 *
 * <p>
 * This client is designed to work with the MCP conformance test framework. It reads the
 * test scenario from the MCP_CONFORMANCE_SCENARIO environment variable and the server URL
 * from command-line arguments.
 *
 * <p>
 * It specifically tests the {@code auth} conformance suite. It requires Spring to work.
 *
 * <p>
 * Usage: java -jar conformance-legacy-client.jar &lt;server-url&gt;
 *
 * @see <a href= "https://github.com/modelcontextprotocol/conformance">MCP Conformance
 * Test Framework</a>
 */
@SpringBootApplication
public class ConformanceSpringClientApplication {

	public static final String REGISTRATION_ID = "default_registration";

	private final DefaultUrlValidator URL_VALIDATOR = new DefaultUrlValidator(true);

	public static void main(String[] args) {
		// DefaultScenario visits this application with a JDK HttpClient, standing in for
		// the user's browser. Each authorization takes 3 redirects: to the authorization
		// server, to the callback, and back to the page. auth/scope-retry-limit fails
		// clients that authorize more than 3 times, so the browser must allow more than
		// that, or it hides authorization loops. 20 is about what real browsers allow.
		// The JDK reads the property once, so set it before anything uses an HttpClient.
		System.setProperty("jdk.httpclient.redirects.retrylimit", "20");
		SpringApplication.run(ConformanceSpringClientApplication.class, args);
	}

	@Bean
	McpMetadataDiscoveryService discovery() {
		return new McpMetadataDiscoveryService(URL_VALIDATOR);
	}

	@Bean
	McpClientRegistrationRepository clientRegistrationRepository() {
		return new InMemoryMcpClientRegistrationRepository();
	}

	@Bean
	PreRegisteredClient preRegisteredClient(McpClientRegistrationRepository clientRegistrationRepository,
			McpMetadataDiscoveryService discovery) {
		return new PreRegisteredClient(clientRegistrationRepository, discovery);
	}

	@Bean
	DcrMcpOAuth2ClientManager dcrClientManager(McpClientRegistrationRepository clientRegistrationRepository,
			McpMetadataDiscoveryService discovery) {
		return new DcrMcpOAuth2ClientManager(clientRegistrationRepository,
				new DynamicClientRegistrationService(URL_VALIDATOR), discovery, URL_VALIDATOR);
	}

	@Bean
	CimdMcpOAuth2ClientManager cimdClientManager(McpClientRegistrationRepository clientRegistrationRepository,
			McpMetadataDiscoveryService discovery) {
		return new CimdMcpOAuth2ClientManager(discovery, clientRegistrationRepository, URL_VALIDATOR);
	}

	@Bean
	ApplicationRunner conformanceRunner(Optional<Scenario> scenario, ServerUrl serverUrl) {
		return args -> {
			String scenarioName = System.getenv("MCP_CONFORMANCE_SCENARIO");
			if (scenarioName == null || scenarioName.isEmpty()) {
				System.err.println("Error: MCP_CONFORMANCE_SCENARIO environment variable is not set");
				System.exit(1);
			}

			if (scenario.isEmpty()) {
				System.err.println("Unsupported scenario type");
				System.exit(1);
			}

			try {
				System.out.println("Executing " + scenarioName);
				scenario.get().execute(serverUrl.value());
				System.exit(0);
			}
			catch (Exception e) {
				System.err.println("Error: " + e.getMessage());
				e.printStackTrace();
				System.exit(1);
			}
		};
	}

	public record ServerUrl(String value) {
	}

	@Bean
	ServerUrl serverUrl(ApplicationArguments args) {
		var nonOptionArgs = args.getNonOptionArgs();
		if (nonOptionArgs.isEmpty()) {
			System.err.println("Usage: ConformanceSpringClientApplication <server-url>");
			System.err.println("The server URL must be provided as a command-line argument.");
			System.err.println("The MCP_CONFORMANCE_SCENARIO environment variable must be set.");
			System.exit(1);
		}

		return new ServerUrl(nonOptionArgs.get(nonOptionArgs.size() - 1));
	}

}

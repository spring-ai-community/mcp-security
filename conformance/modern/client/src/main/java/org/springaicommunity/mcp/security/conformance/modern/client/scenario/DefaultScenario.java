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

package org.springaicommunity.mcp.security.conformance.modern.client.scenario;

import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.http.HttpClient;

import io.modelcontextprotocol.modern.McpSchema.Implementation;
import io.modelcontextprotocol.modern.client.McpClient;
import io.modelcontextprotocol.modern.client.McpSyncClient;
import io.modelcontextprotocol.modern.client.transport.HttpClientMcpTransport;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springaicommunity.mcp.security.client.sync.AuthenticationMcpTransportContextProvider;

import org.springframework.ai.mcp.customizer.McpClientCustomizer;
import org.springframework.boot.web.server.servlet.context.ServletWebServerApplicationContext;
import org.springframework.http.HttpStatus;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.util.Assert;
import org.springframework.web.client.RestClient;

import static org.springaicommunity.mcp.security.conformance.modern.client.ConformanceClientApplication.REGISTRATION_ID;

/**
 * The authorization code scenarios: a {@link Browser} visits the web application, which
 * calls the MCP server as a signed-in user.
 */
public class DefaultScenario implements Scenario {

	private static final Logger log = LoggerFactory.getLogger(DefaultScenario.class);

	private final ServletWebServerApplicationContext serverCtx;

	private final McpClientCustomizer<HttpClientMcpTransport.Builder> transportCustomizer;

	private @Nullable McpSyncClient client;

	public DefaultScenario(ServletWebServerApplicationContext serverCtx,
			McpClientCustomizer<HttpClientMcpTransport.Builder> transportCustomizer) {
		this.serverCtx = serverCtx;
		this.transportCustomizer = transportCustomizer;
	}

	@Override
	public void execute(String serverUrl) {
		log.info("Executing DefaultScenario");
		var webServer = this.serverCtx.getWebServer();
		Assert.state(webServer != null, "The web server must be running");

		var transportBuilder = HttpClientMcpTransport.builder(serverUrl);
		this.transportCustomizer.customize(REGISTRATION_ID, transportBuilder);
		this.client = McpClient.sync(transportBuilder.build())
			.transportContextProvider(new AuthenticationMcpTransportContextProvider())
			.clientInfo(Implementation.builder("test-client", "1.0.0").build())
			.build();

		var browser = new Browser("http://localhost:" + webServer.getPort());
		browser.visit("/tools-list");
		browser.visit("/tools-call");
	}

	@Override
	public McpSyncClient getMcpClient() {
		if (this.client == null) {
			return Scenario.super.getMcpClient();
		}

		return this.client;
	}

	/**
	 * The user's browser: it keeps the application's session cookie and follows
	 * redirects, to the authorization server and back. The conformance authorization
	 * server approves every request without showing a page.
	 */
	static final class Browser {

		private static final Logger log = LoggerFactory.getLogger(Browser.class);

		private final RestClient restClient;

		Browser(String baseUrl) {
			var cookieManager = new CookieManager();
			cookieManager.setCookiePolicy(CookiePolicy.ACCEPT_ALL);
			var httpClient = HttpClient.newBuilder()
				.cookieHandler(cookieManager)
				.followRedirects(HttpClient.Redirect.ALWAYS)
				.build();
			this.restClient = RestClient.builder()
				.baseUrl(baseUrl)
				.requestFactory(new JdkClientHttpRequestFactory(httpClient))
				.build();
		}

		/**
		 * Visit a page, and fail if it does not load. When the HTTP client reaches its
		 * redirect limit, it returns the last redirect, which is not an error for
		 * {@link RestClient}.
		 */
		void visit(String path) {
			var response = this.restClient.get().uri(path).retrieve().toEntity(String.class);
			var status = response.getStatusCode();
			Assert.state(status.isSameCodeAs(HttpStatus.OK), () -> "Expected 200 from " + path + " but got " + status);
			var body = response.getBody();
			log.info("GET {}: {}", path, body);
			System.out.println(path + ": " + body);
		}

	}

}

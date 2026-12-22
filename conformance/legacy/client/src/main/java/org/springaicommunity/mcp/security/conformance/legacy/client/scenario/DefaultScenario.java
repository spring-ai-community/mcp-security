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

package org.springaicommunity.mcp.security.conformance.legacy.client.scenario;

import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.http.HttpClient;
import java.time.Duration;

import io.modelcontextprotocol.client.McpClient;
import io.modelcontextprotocol.client.McpSyncClient;
import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import io.modelcontextprotocol.spec.McpSchema;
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
import org.springframework.web.util.UriComponentsBuilder;

public class DefaultScenario implements Scenario {

	private static final Logger log = LoggerFactory.getLogger(DefaultScenario.class);

	public static final String TRANSPORT_NAME = "default-transport";

	private final ServletWebServerApplicationContext serverCtx;

	private final McpClientCustomizer<HttpClientStreamableHttpTransport.Builder> transportCustomizer;

	private @Nullable McpSyncClient client;

	public DefaultScenario(ServletWebServerApplicationContext serverCtx,
			McpClientCustomizer<HttpClientStreamableHttpTransport.Builder> transportCustomizer) {
		this.serverCtx = serverCtx;
		this.transportCustomizer = transportCustomizer;
	}

	@Override
	public void execute(String serverUrl) {
		log.info("Executing DefaultScenario");
		var webServer = serverCtx.getWebServer();
		Assert.state(webServer != null, "The web server must be running");
		var testServerUrl = "http://localhost:" + webServer.getPort();
		var testClient = buildTestClient(testServerUrl);

		var baseUri = UriComponentsBuilder.fromUriString(serverUrl).replacePath(null).toUriString();
		var path = UriComponentsBuilder.fromUriString(serverUrl).build().getPath();
		var transportBuilder = HttpClientStreamableHttpTransport.builder(baseUri).endpoint(path);
		transportCustomizer.customize(TRANSPORT_NAME, transportBuilder);
		HttpClientStreamableHttpTransport transport = transportBuilder.build();

		this.client = McpClient.sync(transport)
			.transportContextProvider(new AuthenticationMcpTransportContextProvider())
			.clientInfo(McpSchema.Implementation.builder("test-client", "1.0.0").build())
			.requestTimeout(Duration.ofSeconds(30))
			.build();

		try {
			visit(testClient, "/initialize-mcp-client");
			visit(testClient, "/tools-list");
			visit(testClient, "/tools-call");
		}
		finally {
			// Close the client (which will close the transport)
			this.client.close();

			System.out.println("Connection closed successfully");
		}
	}

	/**
	 * Visit a page, and fail if it does not load. When the HTTP client reaches its
	 * redirect limit, it returns the last redirect, which is not an error for
	 * {@link RestClient}.
	 */
	private static void visit(RestClient testClient, String path) {
		var status = testClient.get().uri(path).retrieve().toBodilessEntity().getStatusCode();
		Assert.state(status.isSameCodeAs(HttpStatus.OK), () -> "Expected 200 from " + path + " but got " + status);
	}

	private static RestClient buildTestClient(String testServerUrl) {
		var cookieManager = new CookieManager();
		cookieManager.setCookiePolicy(CookiePolicy.ACCEPT_ALL);
		var httpClient = HttpClient.newBuilder()
			.cookieHandler(cookieManager)
			.followRedirects(HttpClient.Redirect.ALWAYS)
			.build();
		var testClient = RestClient.builder()
			.baseUrl(testServerUrl)
			.requestFactory(new JdkClientHttpRequestFactory(httpClient))
			.build();
		return testClient;
	}

	@Override
	public McpSyncClient getMcpClient() {
		if (this.client == null) {
			return Scenario.super.getMcpClient();
		}

		return this.client;
	}

}

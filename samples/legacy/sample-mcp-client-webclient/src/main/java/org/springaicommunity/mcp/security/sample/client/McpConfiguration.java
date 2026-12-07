/*
 * Copyright 2025-2025 the original author or authors.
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

package org.springaicommunity.mcp.security.sample.client;

import io.modelcontextprotocol.client.McpClient;
import org.springaicommunity.mcp.security.client.sync.AuthenticationMcpTransportContextProvider;
import org.springaicommunity.mcp.security.client.sync.oauth2.webclient.McpOAuth2AuthorizationCodeExchangeFilterFunction;

import org.springframework.ai.mcp.customizer.McpClientCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.web.reactive.function.client.WebClient;

/**
 * @author Daniel Garnier-Moiroux
 */
@Configuration
class McpConfiguration {

	@Bean
	McpClientCustomizer<McpClient.SyncSpec> syncClientCustomizer() {
		// The WebClient filter gets tokens through the servlet request
		var transportContextProvider = new AuthenticationMcpTransportContextProvider();
		transportContextProvider.setIncludeServletRequest(true);
		return (name, syncSpec) -> syncSpec.transportContextProvider(transportContextProvider);
	}

	@Bean
	WebClient.Builder mcpWebClientBuilder(OAuth2AuthorizedClientManager clientManager) {
		return WebClient.builder()
			.filter(new McpOAuth2AuthorizationCodeExchangeFilterFunction(clientManager, "authserver"));
	}

}

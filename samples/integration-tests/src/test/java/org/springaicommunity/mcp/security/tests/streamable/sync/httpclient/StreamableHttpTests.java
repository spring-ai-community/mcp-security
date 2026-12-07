package org.springaicommunity.mcp.security.tests.streamable.sync.httpclient;

import java.net.http.HttpClient;
import java.util.concurrent.atomic.AtomicReference;

import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import io.modelcontextprotocol.client.transport.customizer.McpSyncHttpClientRequestCustomizer;
import io.modelcontextprotocol.json.jackson3.JacksonMcpJsonMapper;
import io.modelcontextprotocol.spec.McpClientTransport;
import org.junit.jupiter.api.Nested;
import org.springaicommunity.mcp.security.client.sync.oauth2.http.client.OAuth2AuthorizationCodeSyncHttpRequestCustomizer;
import org.springaicommunity.mcp.security.client.sync.oauth2.http.client.OAuth2ClientCredentialsSyncHttpRequestCustomizer;
import org.springaicommunity.mcp.security.client.sync.oauth2.http.client.OAuth2HttpClientTransportCustomizer;
import org.springaicommunity.mcp.security.client.sync.oauth2.http.client.OAuth2HybridSyncHttpRequestCustomizer;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpOAuth2ClientManager;
import org.springaicommunity.mcp.security.tests.McpClientConfiguration;
import org.springaicommunity.mcp.security.tests.common.configuration.AuthorizationServerConfiguration;
import org.springaicommunity.mcp.security.tests.common.configuration.McpServerConfiguration;
import org.springaicommunity.mcp.security.tests.common.tests.StreamableHttpAbstractTests;
import tools.jackson.databind.json.JsonMapper;

import org.springframework.ai.mcp.client.webflux.autoconfigure.StreamableHttpWebFluxTransportAutoConfiguration;
import org.springframework.ai.model.anthropic.autoconfigure.AnthropicChatAutoConfiguration;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.security.oauth2.server.authorization.autoconfigure.servlet.OAuth2AuthorizationServerAutoConfiguration;
import org.springframework.boot.security.oauth2.server.authorization.autoconfigure.servlet.OAuth2AuthorizationServerJwtAutoConfiguration;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.oauth2.client.AuthorizedClientServiceOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

/**
 * Note: Here specify the main configuration class so that nested tests know which
 * configuration to pick up. Otherwise, configuration scanning does not find the nested
 * config class in {@link Nested} tests.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = """
		mcp.server.class=org.springaicommunity.mcp.security.tests.streamable.sync.server.StreamableHttpMcpServer
		mcp.server.bind-session=true
		mcp.server.protocol=STREAMABLE
		""")
class StreamableHttpTests extends StreamableHttpAbstractTests {

	private final JacksonMcpJsonMapper jsonMapper = new JacksonMcpJsonMapper(new JsonMapper());

	@Autowired
	McpOAuth2ClientManager mcpOAuth2ClientManager;

	@Configuration
	@EnableWebMvc
	@EnableWebSecurity
	@EnableAutoConfiguration(exclude = { OAuth2AuthorizationServerAutoConfiguration.class,
			OAuth2AuthorizationServerJwtAutoConfiguration.class, AnthropicChatAutoConfiguration.class })
	@Import({ AuthorizationServerConfiguration.class, McpServerConfiguration.class, McpClientConfiguration.class })
	static class StreamableHttpConfig {

		@Bean
		McpSyncHttpClientRequestCustomizer requestCustomizer(OAuth2AuthorizedClientManager clientManager,
				ClientRegistrationRepository clientRegistrationRepository) {
			return new OAuth2AuthorizationCodeSyncHttpRequestCustomizer(clientManager, clientRegistrationRepository,
					"authserver");
		}

	}

	@Override
	public McpClientTransport buildNoSecurityTransport() {
		return HttpClientStreamableHttpTransport.builder(this.mcpServerUrl)
			.jsonMapper(jsonMapper)
			.clientBuilder(HttpClient.newBuilder())
			.build();
	}

	@Override
	public HttpClientStreamableHttpTransport buildAuthorizationCodeTransport() {
		var requestCustomizer = new OAuth2AuthorizationCodeSyncHttpRequestCustomizer(this.clientManager,
				this.clientRegistrationRepository, "authserver");

		return HttpClientStreamableHttpTransport.builder(this.mcpServerUrl)
			.clientBuilder(HttpClient.newBuilder())
			.jsonMapper(jsonMapper)
			.httpRequestCustomizer(requestCustomizer)
			.build();
	}

	@Override
	public HttpClientStreamableHttpTransport buildHybridTransport() {
		var requestCustomizer = new OAuth2HybridSyncHttpRequestCustomizer(clientManager,
				new AuthorizedClientServiceOAuth2AuthorizedClientManager(clientRegistrationRepository,
						authorizedClientService),
				"authserver", "authserver-client-credentials");

		var transport = HttpClientStreamableHttpTransport.builder(mcpServerUrl)
			.clientBuilder(HttpClient.newBuilder())
			.jsonMapper(jsonMapper)
			.httpRequestCustomizer(requestCustomizer)
			.build();
		return transport;
	}

	@Override
	public HttpClientStreamableHttpTransport buildClientCredentialsTransport() {
		var requestCustomizer = new OAuth2ClientCredentialsSyncHttpRequestCustomizer(
				new AuthorizedClientServiceOAuth2AuthorizedClientManager(clientRegistrationRepository,
						authorizedClientService),
				"authserver-client-credentials");

		var transport = HttpClientStreamableHttpTransport.builder(mcpServerUrl)
			.jsonMapper(jsonMapper)
			.clientBuilder(HttpClient.newBuilder())
			.httpRequestCustomizer(requestCustomizer)
			.build();
		return transport;
	}

	@Override
	public HttpClientStreamableHttpTransport buildTokenTransport(AtomicReference<String> currentToken) {
		var transport = HttpClientStreamableHttpTransport.builder(mcpServerUrl)
			.jsonMapper(jsonMapper)
			.clientBuilder(HttpClient.newBuilder())
			.httpRequestCustomizer((builder, method, endpoint, body, context) -> {
				builder.header("Authorization", "Bearer " + currentToken.get());
			})
			.build();
		return transport;
	}

	@Override
	public HttpClientStreamableHttpTransport buildDynamicClientRegistrationTransport(String registrationId,
			String baseUrl) {
		var transportCustomizer = new OAuth2HttpClientTransportCustomizer(this.clientManager,
				this.clientRegistrationRepository, this.mcpOAuth2ClientManager);
		transportCustomizer.setBaseUrl(baseUrl);
		var transport = HttpClientStreamableHttpTransport.builder(this.mcpServerUrl)
			.clientBuilder(HttpClient.newBuilder())
			.jsonMapper(jsonMapper);
		transportCustomizer.customize(registrationId, transport);
		return transport.build();
	}

}

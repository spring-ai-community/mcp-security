package org.springaicommunity.mcp.security.tests.streamable.sync.dcr;

import java.io.IOException;
import java.net.http.HttpClient;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import io.modelcontextprotocol.client.McpClient;
import io.modelcontextprotocol.client.transport.HttpClientStreamableHttpTransport;
import io.modelcontextprotocol.json.jackson3.JacksonMcpJsonMapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.htmlunit.HttpMethod;
import org.htmlunit.Page;
import org.htmlunit.WebClient;
import org.htmlunit.WebRequest;
import org.htmlunit.WebResponse;
import org.htmlunit.html.HtmlButton;
import org.htmlunit.html.HtmlCheckBoxInput;
import org.htmlunit.html.HtmlInput;
import org.htmlunit.html.HtmlPage;
import org.htmlunit.util.WebConnectionWrapper;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springaicommunity.mcp.security.client.sync.oauth2.http.client.OAuth2HttpClientTransportCustomizer;
import org.springaicommunity.mcp.security.client.sync.oauth2.metadata.McpMetadataDiscoveryService;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.ClientAlreadyExistsException;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.InMemoryMcpClientRegistrationRepository;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpClientRegistrationRepository;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpOAuth2ClientManager;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.dcr.DcrMcpOAuth2ClientManager;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.dcr.DcrNotSupportedException;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.dcr.DynamicClientRegistrationRequest;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.dcr.DynamicClientRegistrationService;
import org.springaicommunity.mcp.security.common.url.DefaultUrlValidator;
import org.springaicommunity.mcp.security.tests.InMemoryMcpClientRepository;
import org.springaicommunity.mcp.security.tests.McpClientConfiguration;
import org.springaicommunity.mcp.security.tests.McpController;
import org.springaicommunity.mcp.security.tests.common.configuration.AuthorizationServerConfiguration;
import org.springaicommunity.mcp.security.tests.common.configuration.McpServerConfiguration;
import tools.jackson.databind.json.JsonMapper;

import org.springframework.ai.mcp.client.common.autoconfigure.McpClientAutoConfiguration;
import org.springframework.ai.mcp.client.webflux.autoconfigure.StreamableHttpWebFluxTransportAutoConfiguration;
import org.springframework.ai.mcp.customizer.McpClientCustomizer;
import org.springframework.ai.model.anthropic.autoconfigure.AnthropicChatAutoConfiguration;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.security.oauth2.server.authorization.autoconfigure.servlet.OAuth2AuthorizationServerJwtAutoConfiguration;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.web.server.servlet.context.ServletWebServerInitializedEvent;
import org.springframework.context.ApplicationListener;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.DefaultOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizedClientRepository;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizedClientRepository;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springaicommunity.mcp.security.client.sync.config.McpClientOAuth2Configurer.mcpClientOAuth2;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = """
		mcp.server.class=org.springaicommunity.mcp.security.tests.streamable.sync.server.StreamableHttpMcpServer
		mcp.server.protocol=STREAMABLE
		mcp.server.validate-audience-claim=true
		""")
class DynamicClientRegistrationTests {

	private static final String PRE_REGISTRATION_ID = "default";

	WebClient webClient = new WebClient();

	@Value("${authorization.server.url}")
	String authorizationServerUrl;

	@Value("${mcp.server.url}")
	String mcpServerBaseUrl;

	@LocalServerPort
	int port;

	@Autowired
	private InMemoryMcpClientRepository inMemoryMcpClientRepository;

	@Autowired
	private OAuth2HttpClientTransportCustomizer transportCustomizer;

	@Autowired
	private McpClientRegistrationRepository clientRegistrationRepository;

	@Autowired
	private RecordingOAuth2AuthorizedClientRepository authorizedClientRepository;

	@BeforeEach
	void setUp() {
		this.webClient.getOptions().setThrowExceptionOnFailingStatusCode(false);
		this.authorizedClientRepository.clear();
	}

	@Test
	@DisplayName("Discover MCP Server authorization needs, automatically register client")
	void fullDynamicClientRegistration() throws IOException {
		var oauth2ClientRegistrationName = UUID.randomUUID().toString();
		assertThat(clientRegistrationRepository.findByRegistrationId(oauth2ClientRegistrationName)).isNull();

		ensureAuthServerLogin();

		var builder = HttpClientStreamableHttpTransport.builder(this.mcpServerBaseUrl)
			.clientBuilder(HttpClient.newBuilder())
			.jsonMapper(new JacksonMcpJsonMapper(new JsonMapper()));
		transportCustomizer.customize(oauth2ClientRegistrationName, builder);
		var transport = builder.build();

		var client = McpClient.sync(transport)
			.transportContextProvider(McpClientConfiguration.transportContextProviderWithServletRequest())
			.build();
		inMemoryMcpClientRepository.addClient("test-client-authcode", client);

		var callToolResponse = webClient
			.getPage("http://localhost:" + port + "/tool/call?clientName=test-client-authcode&toolName=greeter");
		var contentAsString = callToolResponse.getWebResponse().getContentAsString();
		assertThat(contentAsString)
			.isEqualTo("Called [client: test-client-authcode, tool: greeter], got response [Hello test-user]");

		// DCR was performed
		assertThat(clientRegistrationRepository.findByRegistrationId(oauth2ClientRegistrationName)).isNotNull();
		// the client was registered with the refresh_token grant
		assertThat(authorizedClientRepository.get(oauth2ClientRegistrationName)).isNotNull()
			.extracting(OAuth2AuthorizedClient::getRefreshToken)
			.isNotNull();
	}

	@Test
	@DisplayName("Pre-register client with auth server in configuration")
	void preRegisteredClient() throws IOException {
		var clientRegistrationName = PRE_REGISTRATION_ID;
		var preRegistration = clientRegistrationRepository.findByRegistrationId(clientRegistrationName);
		assertThat(preRegistration).isNotNull();

		ensureAuthServerLogin();

		var builder = HttpClientStreamableHttpTransport.builder(this.mcpServerBaseUrl)
			.clientBuilder(HttpClient.newBuilder())
			.jsonMapper(new JacksonMcpJsonMapper(new JsonMapper()));
		// we use the same transport name as the existing client registration
		transportCustomizer.customize(clientRegistrationName, builder);
		var transport = builder.build();

		var client = McpClient.sync(transport)
			.transportContextProvider(McpClientConfiguration.transportContextProviderWithServletRequest())
			.build();
		inMemoryMcpClientRepository.addClient("test-client-authcode", client);

		var callToolResponse = webClient
			.getPage("http://localhost:" + port + "/tool/call?clientName=test-client-authcode&toolName=greeter");
		var contentAsString = callToolResponse.getWebResponse().getContentAsString();
		assertThat(contentAsString)
			.isEqualTo("Called [client: test-client-authcode, tool: greeter], got response [Hello test-user]");

		// No DCR: registration existed already
		assertThat(clientRegistrationRepository.findByRegistrationId(clientRegistrationName)).isNotNull();
		// the client was pre-registered with the refresh_token grant
		assertThat(authorizedClientRepository.get(clientRegistrationName)).isNotNull()
			.extracting(OAuth2AuthorizedClient::getRefreshToken)
			.isNotNull();
	}

	@Test
	@DisplayName("Use access token without offline_access in its scopes, without reauthorization")
	void callsToolWhenOfflineAccessIsAbsentFromTokenScopes() throws Exception {
		var registrationId = UUID.randomUUID().toString();
		var clientName = "offline-access-client";
		ensureAuthServerLogin();

		var validator = new DefaultUrlValidator(true);
		var clientManager = new DcrMcpOAuth2ClientManager(clientRegistrationRepository,
				new DynamicClientRegistrationService(validator), new McpMetadataDiscoveryService(validator), validator);
		var redirectUri = "http://localhost:" + port + "/authorize/oauth2/code/" + registrationId;
		var request = DynamicClientRegistrationRequest
			.from(DynamicClientRegistrationRequest.authorizationCode(redirectUri))
			.scope("mcp:read")
			.build();
		clientManager.registerClient(registrationId, mcpServerBaseUrl + "/mcp", request);
		var registration = clientRegistrationRepository.findByRegistrationId(registrationId);
		assertThat(registration).isNotNull();
		assertThat(registration.getScopes()).containsExactlyInAnyOrder("mcp:read", "offline_access");

		var authorizationRequests = new AtomicInteger();
		webClient.setWebConnection(new WebConnectionWrapper(webClient.getWebConnection()) {
			@Override
			public WebResponse getResponse(WebRequest request) throws IOException {
				if (request.getHttpMethod() == HttpMethod.GET
						&& request.getUrl().toString().startsWith(authorizationServerUrl + "/oauth2/authorize?")) {
					// Fail promptly on a reauthorization loop.
					assertThat(authorizationRequests.incrementAndGet())
						.as("authorization requests: offline_access must not trigger reauthorization")
						.isEqualTo(1);
				}
				return super.getResponse(request);
			}
		});

		var builder = HttpClientStreamableHttpTransport.builder(mcpServerBaseUrl)
			.clientBuilder(HttpClient.newBuilder())
			.jsonMapper(new JacksonMcpJsonMapper(new JsonMapper()));
		transportCustomizer.customize(registrationId, builder);
		try (var client = McpClient.sync(builder.build())
			.transportContextProvider(McpClientConfiguration.transportContextProviderWithServletRequest())
			.build()) {
			inMemoryMcpClientRepository.addClient(clientName, client);
			var toolUrl = "http://localhost:" + port + "/tool/call?clientName=" + clientName + "&toolName=greeter";
			HtmlPage consent = webClient.getPage(toolUrl);
			consent.<HtmlCheckBoxInput>querySelector("input[name=scope][value='mcp:read']").setChecked(true);
			consent.<HtmlCheckBoxInput>querySelector("input[name=scope][value='offline_access']").setChecked(true);
			Page response = consent.<HtmlButton>querySelector("#submit-consent").click();

			var authorizedClient = authorizedClientRepository.get(registrationId);
			assertThat(authorizedClient).isNotNull();
			assertThat(authorizedClient.getRefreshToken()).isNotNull();
			assertThat(authorizedClient.getAccessToken().getScopes()).containsExactly("mcp:read");

			assertThat(response.getWebResponse().getStatusCode()).isEqualTo(200);
			assertThat(response.getWebResponse().getContentAsString())
				.isEqualTo("Called [client: " + clientName + ", tool: greeter], got response [Hello test-user]");
			Page secondResponse = webClient.getPage(toolUrl);
			assertThat(secondResponse.getWebResponse().getStatusCode()).isEqualTo(200);
			assertThat(secondResponse.getWebResponse().getContentAsString())
				.isEqualTo(response.getWebResponse().getContentAsString());
			assertThat(authorizationRequests.get()).isEqualTo(1);
		}
	}

	@Configuration
	@EnableWebMvc
	@EnableWebSecurity
	@EnableAutoConfiguration(
			exclude = { OAuth2AuthorizationServerJwtAutoConfiguration.class, McpClientAutoConfiguration.class,
					StreamableHttpWebFluxTransportAutoConfiguration.class, AnthropicChatAutoConfiguration.class })
	@Import({ AuthorizationServerConfiguration.class, McpServerConfiguration.class, InMemoryMcpClientRepository.class,
			McpController.class })
	static class StreamableHttpConfig {

		@Bean
		McpClientCustomizer<McpClient.SyncSpec> syncClientCustomizer() {
			return (name, syncSpec) -> syncSpec
				.transportContextProvider(McpClientConfiguration.transportContextProviderWithServletRequest());
		}

		@Bean
		OAuth2HttpClientTransportCustomizer clientTransportCustomizer(
				OAuth2AuthorizedClientManager oAuth2AuthorizedClientManager,
				ClientRegistrationRepository clientRegistrationRepository,
				McpOAuth2ClientManager mcpOAuth2ClientManager) {
			return new OAuth2HttpClientTransportCustomizer(oAuth2AuthorizedClientManager, clientRegistrationRepository,
					mcpOAuth2ClientManager);
		}

		@Bean
		SecurityFilterChain securityFilterChain(HttpSecurity http) {
			return http.authorizeHttpRequests(auth -> auth.anyRequest().permitAll())
				.with(mcpClientOAuth2(), Customizer.withDefaults())
				.build();
		}

		/**
		 * Pre-register a client once the server port is known, see
		 * {@code docs/migration.md}.
		 */
		@Bean
		ApplicationListener<ServletWebServerInitializedEvent> preRegisterClient(DcrMcpOAuth2ClientManager clientManager,
				@Value("${mcp.server.url}") String mcpServerBaseUrl) {
			return event -> {
				var redirectUri = "http://localhost:" + event.getWebServer().getPort() + "/authorize/oauth2/code/"
						+ PRE_REGISTRATION_ID;
				try {
					clientManager.registerClient(PRE_REGISTRATION_ID, mcpServerBaseUrl + "/mcp",
							DynamicClientRegistrationRequest.authorizationCode(redirectUri));
				}
				catch (ClientAlreadyExistsException ex) {
					// Registered already
				}
				catch (DcrNotSupportedException ex) {
					throw new IllegalStateException(ex);
				}
			};
		}

		@Bean
		DcrMcpOAuth2ClientManager mcpOAuth2ClientManager(
				McpClientRegistrationRepository mcpClientRegistrationRepository) {
			var validator = new DefaultUrlValidator(true);
			return new DcrMcpOAuth2ClientManager(mcpClientRegistrationRepository,
					new DynamicClientRegistrationService(validator), new McpMetadataDiscoveryService(validator),
					validator);
		}

		@Bean
		McpClientRegistrationRepository mcpClientRegistrationRepository() {
			return new InMemoryMcpClientRegistrationRepository();
		}

		@Bean
		RecordingOAuth2AuthorizedClientRepository authorizedClientRepository() {
			return new RecordingOAuth2AuthorizedClientRepository();
		}

		@Bean
		OAuth2AuthorizedClientManager authorizedClientManager(
				ClientRegistrationRepository mcpClientRegistrationRepository,
				OAuth2AuthorizedClientRepository oAuth2AuthorizedClientRepository) {
			return new DefaultOAuth2AuthorizedClientManager(mcpClientRegistrationRepository,
					oAuth2AuthorizedClientRepository);
		}

	}

	/**
	 * Stores authorized clients in the HTTP session, and records them so tests can
	 * inspect the tokens obtained by the client. This is what Spring Security uses for
	 * anonymous users, with no authenticated principal, just like our test cases.
	 */
	static class RecordingOAuth2AuthorizedClientRepository implements OAuth2AuthorizedClientRepository {

		private final OAuth2AuthorizedClientRepository delegate = new HttpSessionOAuth2AuthorizedClientRepository();

		private final Map<String, OAuth2AuthorizedClient> savedClients = new ConcurrentHashMap<>();

		@Override
		public <T extends OAuth2AuthorizedClient> @Nullable T loadAuthorizedClient(String clientRegistrationId,
				Authentication principal, HttpServletRequest request) {
			return this.delegate.loadAuthorizedClient(clientRegistrationId, principal, request);
		}

		@Override
		public void saveAuthorizedClient(OAuth2AuthorizedClient authorizedClient, Authentication principal,
				HttpServletRequest request, HttpServletResponse response) {
			this.savedClients.put(authorizedClient.getClientRegistration().getRegistrationId(), authorizedClient);
			this.delegate.saveAuthorizedClient(authorizedClient, principal, request, response);
		}

		@Override
		public void removeAuthorizedClient(String clientRegistrationId, Authentication principal,
				HttpServletRequest request, HttpServletResponse response) {
			this.delegate.removeAuthorizedClient(clientRegistrationId, principal, request, response);
		}

		@Nullable OAuth2AuthorizedClient get(String registrationId) {
			return this.savedClients.get(registrationId);
		}

		void clear() {
			this.savedClients.clear();
		}

	}

	private void ensureAuthServerLogin() throws IOException {
		HtmlPage loginPage = this.webClient.getPage(authorizationServerUrl);

		if (loginPage.getWebResponse().getStatusCode() == 404) {
			// Already logged in
			return;
		}
		loginPage.<HtmlInput>querySelector("#username").type("test-user");
		loginPage.<HtmlInput>querySelector("#password").type("test-password");
		loginPage.<HtmlButton>querySelector("button").click();
	}

}

package org.springaicommunity.mcp.security.tests.streamable.sync.httpclient.modern;

import java.io.IOException;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.regex.Pattern;

import io.modelcontextprotocol.modern.McpSchema;
import io.modelcontextprotocol.modern.client.McpClient;
import io.modelcontextprotocol.modern.client.McpSyncClient;
import io.modelcontextprotocol.modern.client.transport.HttpClientMcpTransport;
import io.modelcontextprotocol.modern.client.transport.McpHttpRequestCustomizer;
import io.modelcontextprotocol.modern.client.transport.McpHttpStatusException;
import org.htmlunit.WebClient;
import org.htmlunit.WebRequest;
import org.htmlunit.WebResponse;
import org.htmlunit.html.HtmlButton;
import org.htmlunit.html.HtmlInput;
import org.htmlunit.html.HtmlPage;
import org.htmlunit.util.WebConnectionWrapper;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springaicommunity.mcp.security.client.sync.AuthenticationMcpTransportContextProvider;
import org.springaicommunity.mcp.security.client.sync.oauth2.http.client.modern.OAuth2AuthorizationCodeRequestCustomizer;
import org.springaicommunity.mcp.security.client.sync.oauth2.http.client.modern.OAuth2ClientCredentialsRequestCustomizer;
import org.springaicommunity.mcp.security.client.sync.oauth2.http.client.modern.OAuth2HttpClientMcpTransportCustomizer;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpClientRegistrationRepository;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpOAuth2ClientManager;
import org.springaicommunity.mcp.security.tests.InMemoryModernMcpClientRepository;
import org.springaicommunity.mcp.security.tests.McpClientConfiguration;
import org.springaicommunity.mcp.security.tests.ModernMcpController.CallOnceResponse;
import org.springaicommunity.mcp.security.tests.common.configuration.AuthorizationServerConfiguration;
import org.springaicommunity.mcp.security.tests.common.configuration.McpServerConfiguration;
import org.springaicommunity.mcp.security.tests.common.configuration.RecordingOAuth2AuthorizedClientService;
import org.springaicommunity.mcp.security.tests.streamable.sync.server.RequestStateTool;
import org.springaicommunity.mcp.security.tests.streamable.sync.server.StreamableHttpMcpServer;
import tools.jackson.databind.json.JsonMapper;
import org.springframework.ai.model.anthropic.autoconfigure.AnthropicChatAutoConfiguration;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.security.oauth2.server.authorization.autoconfigure.servlet.OAuth2AuthorizationServerAutoConfiguration;
import org.springframework.boot.security.oauth2.server.authorization.autoconfigure.servlet.OAuth2AuthorizationServerJwtAutoConfiguration;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.oauth2.client.AuthorizedClientServiceOAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientManager;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.json.JsonContent;
import org.springframework.test.json.JsonContentAssert;
import org.springframework.web.client.RestClient;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * Integration tests for the 2026-07-28 ("modern") MCP protocol: a modern client, from the
 * MCP Java SDK, calls a modern MCP server secured with OAuth2.
 * <p>
 * Modern clients that need a user call tools through
 * {@link org.springaicommunity.mcp.security.tests.ModernMcpController}, on
 * {@code /modern/tool/call}, so that the authorization code flow runs in a servlet
 * request.
 */
@ActiveProfiles("sync")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = """
		mcp.server.class=org.springaicommunity.mcp.security.tests.streamable.sync.server.StreamableHttpMcpServer
		mcp.server.protocol=MODERN
		""")
class ModernTests {

	/**
	 * A modern MCP client using the authorization code flow, registered once in
	 * {@link ModernConfig}.
	 */
	private static final String AUTHCODE_CLIENT_NAME = "modern-authcode";

	/**
	 * Fail past this many authorization requests: the browser is in an authorization
	 * loop.
	 */
	private static final int MAX_AUTHORIZATION_REQUESTS = 3;

	@Value("${authorization.server.url}")
	String authorizationServerUrl;

	@Value("${mcp.server.url}")
	String mcpServerBaseUrl;

	@LocalServerPort
	int port;

	@Autowired
	ClientRegistrationRepository clientRegistrationRepository;

	@Autowired
	McpClientRegistrationRepository mcpClientRegistrationRepository;

	@Autowired
	RecordingOAuth2AuthorizedClientService authorizedClientService;

	@Autowired
	OAuth2AuthorizedClientManager authorizedClientManager;

	@Autowired
	McpOAuth2ClientManager mcpOAuth2ClientManager;

	@Autowired
	InMemoryModernMcpClientRepository modernClientRepository;

	WebClient webClient = new WebClient();

	/**
	 * Browsers of other users, see {@link #loginAs(String, String)}.
	 */
	List<WebClient> userBrowsers = new ArrayList<>();

	JsonMapper jsonMapper = JsonMapper.shared();

	String mcpServerUrl;

	@BeforeEach
	void setUp() {
		this.webClient.getOptions().setThrowExceptionOnFailingStatusCode(false);
		this.mcpServerUrl = this.mcpServerBaseUrl + "/mcp";
	}

	@AfterEach
	void tearDown() {
		resetTokenManagement();
		this.userBrowsers.forEach(WebClient::close);
	}

	@Test
	@DisplayName("Can fetch resource metadata")
	void resourceMetadata() {
		var restClient = RestClient.builder().defaultStatusHandler(status -> true, (request, response) -> {
		}).build();
		var response = restClient.post().uri(this.mcpServerUrl).retrieve().toBodilessEntity();

		assertThat(response.getStatusCode().value()).isEqualTo(401);
		var wwwAuthenticate = response.getHeaders().getFirst("www-authenticate");
		var pattern = Pattern.compile("^Bearer resource_metadata=\"(?<metadataUrl>[^\"]+)\"$");
		var matcher = pattern.matcher(wwwAuthenticate);
		assertThat(matcher.find()).isTrue();
		var metadataUrl = matcher.group("metadataUrl");
		assertThat(metadataUrl).contains(".well-known/oauth-protected-resource");

		var protectedResourceMetadata = restClient.get().uri(metadataUrl).retrieve().body(String.class);
		new JsonContentAssert(new JsonContent(protectedResourceMetadata))
			.hasPathSatisfying("$.resource", r -> assertThat(r).isEqualTo(this.mcpServerUrl))
			.hasPathSatisfying("$.authorization_servers[0]",
					as -> assertThat(as).isEqualTo(this.authorizationServerUrl));
	}

	@Test
	@DisplayName("Without oauth2 support, cannot call tools")
	void noSecurity() {
		var client = buildClient(HttpClientMcpTransport.builder(this.mcpServerUrl));

		assertThatExceptionOfType(McpHttpStatusException.class).isThrownBy(() -> client.tool("greeter").call())
			.extracting(McpHttpStatusException::statusCode)
			.isEqualTo(401);
	}

	@Test
	@DisplayName("With authorization_code, when no user is present, cannot call tools")
	void authorizationCodeNoUser() throws IOException {
		ensureAuthServerLogin();
		var customizer = new OAuth2AuthorizationCodeRequestCustomizer(this.authorizedClientManager,
				this.clientRegistrationRepository, "authserver");
		var client = buildClient(HttpClientMcpTransport.builder(this.mcpServerUrl)
			.requestCustomizer(McpHttpRequestCustomizer.fromSync(customizer)));

		assertThatExceptionOfType(McpHttpStatusException.class).isThrownBy(() -> client.tool("greeter").call())
			.extracting(McpHttpStatusException::statusCode)
			.isEqualTo(401);
	}

	@Test
	@DisplayName("With client_credentials, when no user is present, can call tools")
	void clientCredentials() {
		var customizer = new OAuth2ClientCredentialsRequestCustomizer(
				new AuthorizedClientServiceOAuth2AuthorizedClientManager(this.clientRegistrationRepository,
						this.authorizedClientService),
				"authserver-client-credentials");
		var client = buildClient(HttpClientMcpTransport.builder(this.mcpServerUrl)
			.requestCustomizer(McpHttpRequestCustomizer.fromSync(customizer)));

		var result = client.tool("greeter").call();

		assertThat(result.content()).hasSize(1)
			.first()
			.isInstanceOfSatisfying(McpSchema.TextContent.class,
					// the "sub" of the token is the client id, in client_credentials
					content -> assertThat(content.text()).isEqualTo("Hello default-client"));
	}

	@Test
	@DisplayName("With authorization_code, when the user is present, can call tools")
	void authorizationCode() throws IOException {
		ensureAuthServerLogin();

		var response = this.webClient
			.getPage("http://127.0.0.1:" + this.port + "/modern/tool/call?clientName=modern-authcode&toolName=greeter");

		assertThat(response.getWebResponse().getContentAsString())
			.isEqualTo("Called [client: modern-authcode, tool: greeter], got response [Hello test-user]");
	}

	@Test
	@DisplayName("Discover MCP Server authorization needs, register client with DCR, call tools")
	void dynamicClientRegistration() throws IOException {
		var registrationId = UUID.randomUUID().toString();
		assertThat(this.mcpClientRegistrationRepository.findByRegistrationId(registrationId)).isNull();
		ensureAuthServerLogin();
		var transportCustomizer = new OAuth2HttpClientMcpTransportCustomizer(this.authorizedClientManager,
				this.clientRegistrationRepository, this.mcpOAuth2ClientManager);
		var transport = HttpClientMcpTransport.builder(this.mcpServerUrl);
		transportCustomizer.customize(registrationId, transport);
		this.modernClientRepository.addClient("modern-dcr", buildClient(transport));

		var response = this.webClient
			.getPage("http://localhost:" + this.port + "/modern/tool/call?clientName=modern-dcr&toolName=greeter");

		assertThat(response.getWebResponse().getContentAsString())
			.isEqualTo("Called [client: modern-dcr, tool: greeter], got response [Hello test-user]");
		// DCR was performed
		assertThat(this.mcpClientRegistrationRepository.findByRegistrationId(registrationId)).isNotNull();
	}

	@Test
	@DisplayName("Anonymous users are not sent to the authorization server, even with a base URL")
	void anonymousUserWithBaseUrl() throws IOException {
		ensureAuthServerLogin();
		var baseUrl = "http://localhost:" + this.port;
		var transportCustomizer = new OAuth2HttpClientMcpTransportCustomizer(this.authorizedClientManager,
				this.clientRegistrationRepository, this.mcpOAuth2ClientManager);
		transportCustomizer.setBaseUrl(baseUrl);
		var transport = HttpClientMcpTransport.builder(this.mcpServerUrl);
		transportCustomizer.customize(UUID.randomUUID().toString(), transport);
		this.modernClientRepository.addClient("modern-anonymous", buildClient(transport));
		var authorizationRequests = recordAuthorizationRequests();

		var response = this.webClient
			.getPage(baseUrl + "/modern/tool/call?clientName=modern-anonymous&toolName=greeter&anonymous=true");

		// Anonymous users never get a token: authorizing would send them back to the MCP
		// server without one, get a 401, and authorize again.
		assertThat(authorizationRequests).isEmpty();
		assertThat(response.getWebResponse().getStatusCode()).isEqualTo(500);
	}

	@Test
	@DisplayName("When the MCP server rejects the access token with HTTP 401, the user authorizes again")
	void revokedAccessToken() throws IOException {
		var registrationId = UUID.randomUUID().toString();
		ensureAuthServerLogin();
		var transportCustomizer = new OAuth2HttpClientMcpTransportCustomizer(this.authorizedClientManager,
				this.clientRegistrationRepository, this.mcpOAuth2ClientManager);
		var transport = HttpClientMcpTransport.builder(this.mcpServerUrl);
		transportCustomizer.customize(registrationId, transport);
		this.modernClientRepository.addClient("modern-revoked", buildClient(transport));
		var toolCallUrl = "http://localhost:" + this.port
				+ "/modern/tool/call?clientName=modern-revoked&toolName=greeter";
		var expectedResponse = "Called [client: modern-revoked, tool: greeter], got response [Hello test-user]";
		var authorizationRequests = recordAuthorizationRequests();

		var response = this.webClient.getPage(toolCallUrl);
		assertThat(response.getWebResponse().getContentAsString()).isEqualTo(expectedResponse);
		assertThat(authorizationRequests).hasSize(1);
		var clientId = this.mcpClientRegistrationRepository.findByRegistrationId(registrationId).getClientId();

		revokeAccessTokens();
		response = this.webClient.getPage(toolCallUrl);

		assertThat(response.getWebResponse().getContentAsString()).isEqualTo(expectedResponse);
		// The user authorized the same client again
		assertThat(authorizationRequests).hasSize(2);
		assertThat(this.mcpClientRegistrationRepository.findByRegistrationId(registrationId).getClientId())
			.isEqualTo(clientId);
	}

	@Test
	@DisplayName("When the access token expires, the client refreshes it, without authorizing again")
	void refreshToken() throws IOException {
		var registrationId = UUID.randomUUID().toString();
		ensureAuthServerLogin();
		var transportCustomizer = new OAuth2HttpClientMcpTransportCustomizer(this.authorizedClientManager,
				this.clientRegistrationRepository, this.mcpOAuth2ClientManager);
		var transport = HttpClientMcpTransport.builder(this.mcpServerUrl);
		transportCustomizer.customize(registrationId, transport);
		this.modernClientRepository.addClient("modern-refresh", buildClient(transport));
		var toolCallUrl = "http://localhost:" + this.port
				+ "/modern/tool/call?clientName=modern-refresh&toolName=greeter";
		var expectedResponse = "Called [client: modern-refresh, tool: greeter], got response [Hello test-user]";
		var authorizationRequests = recordAuthorizationRequests();

		var response = this.webClient.getPage(toolCallUrl);
		assertThat(response.getWebResponse().getContentAsString()).isEqualTo(expectedResponse);
		assertThat(authorizationRequests).hasSize(1);
		var authorizedClient = this.authorizedClientService.get(registrationId);
		assertThat(authorizedClient).isNotNull();
		assertThat(authorizedClient.getRefreshToken()).isNotNull();

		// Replace the access token with an expired one, which the MCP server would
		// reject. It has a 1s TTL so it is not truly expired, but Spring Security
		// refreshes token 60s before they are really expired to account for clock skew.
		// We don't set in the past, because this would trigger
		// StaleTokenOAuth2AuthorizedClientProvider.
		var issuedAt = authorizedClient.getAccessToken().getIssuedAt();
		var expiredAccessToken = new OAuth2AccessToken(OAuth2AccessToken.TokenType.BEARER, "expired-access-token",
				issuedAt, issuedAt.plusSeconds(1));
		this.authorizedClientService.saveAuthorizedClient(
				new OAuth2AuthorizedClient(authorizedClient.getClientRegistration(),
						authorizedClient.getPrincipalName(), expiredAccessToken, authorizedClient.getRefreshToken()),
				UsernamePasswordAuthenticationToken.authenticated(authorizedClient.getPrincipalName(), null,
						List.of()));
		response = this.webClient.getPage(toolCallUrl);

		assertThat(response.getWebResponse().getContentAsString()).isEqualTo(expectedResponse);
		// The token was refreshed: the authorization server rejects refresh token
		// requests without the resource parameter, see AuthorizationServer
		assertThat(authorizationRequests).hasSize(1);
		var refreshedClient = this.authorizedClientService.get(registrationId);
		assertThat(refreshedClient).isNotNull();
		assertThat(refreshedClient.getAccessToken().getTokenValue()).isNotEqualTo("expired-access-token")
			.isNotEqualTo(authorizedClient.getAccessToken().getTokenValue());
	}

	@Test
	@DisplayName("When the MCP server rejects every access token, the user stops authorizing after 3 authorizations")
	void allAccessTokensRejected() throws IOException {
		var registrationId = UUID.randomUUID().toString();
		ensureAuthServerLogin();
		var transportCustomizer = new OAuth2HttpClientMcpTransportCustomizer(this.authorizedClientManager,
				this.clientRegistrationRepository, this.mcpOAuth2ClientManager);
		var transport = HttpClientMcpTransport.builder(this.mcpServerUrl);
		transportCustomizer.customize(registrationId, transport);
		this.modernClientRepository.addClient("modern-reject-all", buildClient(transport));
		var toolCallUrl = "http://localhost:" + this.port
				+ "/modern/tool/call?clientName=modern-reject-all&toolName=greeter";
		var authorizationRequests = recordAuthorizationRequests();

		var response = this.webClient.getPage(toolCallUrl);
		assertThat(response.getWebResponse().getContentAsString())
			.isEqualTo("Called [client: modern-reject-all, tool: greeter], got response [Hello test-user]");
		assertThat(authorizationRequests).hasSize(1);

		authorizationRequests.clear();
		rejectAllAccessTokens();
		// Without a guard, the client app and the authorization server redirect the
		// browser to each other, until recordAuthorizationRequests() fails
		response = this.webClient.getPage(toolCallUrl);

		// On a 401 the client cannot tell this from a revoked token, see
		// revokedAccessToken(): the user authorizes again. The first authorization
		// was less than 60 seconds ago, so after 2 more the error reaches the caller.
		assertThat(authorizationRequests).hasSize(2);
		assertThat(response.getWebResponse().getStatusCode()).isEqualTo(500);
	}

	@Test
	@DisplayName("A user resumes a multi round-trip request with their requestState")
	void resumeOwnRequestState() throws IOException {
		var alice = loginAs("alice", "alice-password");
		var aliceRequestState = startRequest(alice);

		var response = callOnce(alice, aliceRequestState);

		assertThat(response).isEqualTo(new CallOnceResponse(AUTHCODE_CLIENT_NAME, RequestStateTool.NAME,
				"Hello alice, resuming [started-by-alice]", null, null));
	}

	@Test
	@DisplayName("A user cannot resume a multi round-trip request with the requestState of another user")
	void cannotStealRequestState() throws IOException {
		var alice = loginAs("alice", "alice-password");
		var eve = loginAs("eve", "eve-password");
		var aliceRequestState = startRequest(alice);

		var eveResponse = callOnce(eve, aliceRequestState);

		// Without binding to the principal, eve would get:
		// "Hello eve, resuming [started-by-alice]"
		assertThat(eveResponse.result()).isNull();
		assertThat(eveResponse.error()).isEqualTo("Invalid or expired requestState");
		// alice can still resume her request
		assertThat(callOnce(alice, aliceRequestState).result()).isEqualTo("Hello alice, resuming [started-by-alice]");
	}

	@Test
	@DisplayName("Each user resumes their own multi round-trip request")
	void concurrentRequestStates() throws IOException {
		var alice = loginAs("alice", "alice-password");
		var eve = loginAs("eve", "eve-password");
		var aliceRequestState = startRequest(alice);
		var eveRequestState = startRequest(eve);

		assertThat(callOnce(eve, eveRequestState).result()).isEqualTo("Hello eve, resuming [started-by-eve]");
		assertThat(callOnce(alice, aliceRequestState).result()).isEqualTo("Hello alice, resuming [started-by-alice]");
	}

	/**
	 * Make the MCP server reject every access token, see {@link StreamableHttpMcpServer}.
	 */
	private void rejectAllAccessTokens() {
		var response = RestClient.create()
			.post()
			.uri(this.mcpServerBaseUrl + "/reject-all-tokens")
			.retrieve()
			.toBodilessEntity();
		assertThat(response.getStatusCode().value()).isEqualTo(204);
	}

	/**
	 * Revoke the access tokens the MCP server has accepted so far, see
	 * {@link StreamableHttpMcpServer}.
	 */
	private void revokeAccessTokens() {
		var response = RestClient.create()
			.post()
			.uri(this.mcpServerBaseUrl + "/revoke-tokens")
			.retrieve()
			.toBodilessEntity();
		assertThat(response.getStatusCode().value()).isEqualTo(204);
	}

	/**
	 * Reset the token handling behavior from the {@link StreamableHttpMcpServer}.
	 */
	private void resetTokenManagement() {
		var response = RestClient.create()
			.post()
			.uri(this.mcpServerBaseUrl + "/reset-token-management")
			.retrieve()
			.toBodilessEntity();
		assertThat(response.getStatusCode().value()).isEqualTo(204);
	}

	/**
	 * Record the requests the browser sends to the authorization endpoint of the
	 * authorization server, and fail on an authorization loop.
	 */
	private List<URL> recordAuthorizationRequests() {
		var authorizationRequests = new CopyOnWriteArrayList<URL>();
		new WebConnectionWrapper(this.webClient) {
			@Override
			public WebResponse getResponse(WebRequest request) throws IOException {
				var url = request.getUrl();
				if (url.toString().startsWith(ModernTests.this.authorizationServerUrl + "/oauth2/authorize")) {
					authorizationRequests.add(url);
					if (authorizationRequests.size() > MAX_AUTHORIZATION_REQUESTS) {
						throw new IllegalStateException("Authorization loop: %d authorization requests: %s"
							.formatted(authorizationRequests.size(), authorizationRequests));
					}
				}
				return super.getResponse(request);
			}
		};
		return authorizationRequests;
	}

	private static McpSyncClient buildClient(HttpClientMcpTransport.Builder transport) {
		return McpClient.sync(transport.build())
			.clientInfo(McpSchema.Implementation.builder("modern-test-client", "1.0.0").build())
			.transportContextProvider(new AuthenticationMcpTransportContextProvider())
			.build();
	}

	/**
	 * Run the first round of the {@link RequestStateTool}, and return the
	 * {@code requestState} sent by the server.
	 */
	private String startRequest(WebClient user) throws IOException {
		var response = callOnce(user, null);
		assertThat(response.inputRequired()).as("Expected an input required result, got [%s]", response).isNotNull();
		assertThat(response.inputRequired().requestState()).isNotBlank();
		return response.inputRequired().requestState();
	}

	/**
	 * Run a single round of the {@link RequestStateTool}, as {@code user}.
	 */
	private CallOnceResponse callOnce(WebClient user, @Nullable String requestState) throws IOException {
		var url = "http://127.0.0.1:%d/modern/tool/call-once?clientName=%s&toolName=%s".formatted(this.port,
				AUTHCODE_CLIENT_NAME, RequestStateTool.NAME);
		if (requestState != null) {
			url += "&requestState=" + URLEncoder.encode(requestState, StandardCharsets.UTF_8);
		}
		var response = user.getPage(url).getWebResponse();
		assertThat(response.getContentType()).isEqualTo("application/json");
		return this.jsonMapper.readValue(response.getContentAsString(), CallOnceResponse.class);
	}

	/**
	 * A new browser, logged in to the authorization server as {@code username}.
	 */
	private WebClient loginAs(String username, String password) throws IOException {
		var browser = new WebClient();
		browser.getOptions().setThrowExceptionOnFailingStatusCode(false);
		this.userBrowsers.add(browser);
		HtmlPage loginPage = browser.getPage(this.authorizationServerUrl);
		loginPage.<HtmlInput>querySelector("#username").type(username);
		loginPage.<HtmlInput>querySelector("#password").type(password);
		loginPage.<HtmlButton>querySelector("button").click();
		return browser;
	}

	private void ensureAuthServerLogin() throws IOException {
		HtmlPage loginPage = this.webClient.getPage(this.authorizationServerUrl);

		if (loginPage.getWebResponse().getStatusCode() == 404) {
			// Already logged in
			return;
		}
		loginPage.<HtmlInput>querySelector("#username").type("test-user");
		loginPage.<HtmlInput>querySelector("#password").type("test-password");
		loginPage.<HtmlButton>querySelector("button").click();
	}

	@Configuration
	@EnableWebMvc
	@EnableWebSecurity
	@EnableAutoConfiguration(exclude = { OAuth2AuthorizationServerAutoConfiguration.class,
			OAuth2AuthorizationServerJwtAutoConfiguration.class, AnthropicChatAutoConfiguration.class })
	@Import({ AuthorizationServerConfiguration.class, McpServerConfiguration.class, McpClientConfiguration.class })
	static class ModernConfig {

		@Bean
		RecordingOAuth2AuthorizedClientService authorizedClientService(
				ClientRegistrationRepository clientRegistrationRepository) {
			return new RecordingOAuth2AuthorizedClientService(clientRegistrationRepository);
		}

		@Bean
		ApplicationRunner authcodeClient(InMemoryModernMcpClientRepository modernClientRepository,
				OAuth2AuthorizedClientManager authorizedClientManager,
				ClientRegistrationRepository clientRegistrationRepository,
				@Value("${mcp.server.url}") String mcpServerBaseUrl) {
			return (args) -> {
				// Sends the access token of the user of the current request, see
				// ModernMcpController
				var customizer = new OAuth2AuthorizationCodeRequestCustomizer(authorizedClientManager,
						clientRegistrationRepository, "authserver");
				modernClientRepository.addClient(AUTHCODE_CLIENT_NAME,
						buildClient(HttpClientMcpTransport.builder(mcpServerBaseUrl + "/mcp")
							.requestCustomizer(McpHttpRequestCustomizer.fromSync(customizer))));
			};
		}

	}

}

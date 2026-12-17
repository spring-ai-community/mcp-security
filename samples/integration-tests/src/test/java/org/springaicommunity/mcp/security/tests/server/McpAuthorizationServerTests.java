package org.springaicommunity.mcp.security.tests.server;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
import java.util.Map;
import java.util.Objects;
import java.util.function.Consumer;

import org.jspecify.annotations.NonNull;
import org.junit.jupiter.api.Test;
import org.springaicommunity.mcp.security.authorizationserver.config.McpAuthorizationServerConfigurer;
import org.springaicommunity.mcp.security.authorizationserver.config.consent.McpConsentPageFilter;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.PropertyNamingStrategies;
import tools.jackson.databind.json.JsonMapper;

import org.springframework.ai.mcp.client.webflux.autoconfigure.StreamableHttpWebFluxTransportAutoConfiguration;
import org.springframework.ai.model.anthropic.autoconfigure.AnthropicChatAutoConfiguration;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.resttestclient.autoconfigure.AutoConfigureRestTestClient;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientRegistrationAuthenticationContext;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.assertj.MockMvcTester;
import org.springframework.test.web.servlet.client.RestTestClient;
import org.springframework.test.web.servlet.client.assertj.RestTestClientResponse;
import org.springframework.web.util.UriComponentsBuilder;
import org.springframework.web.util.UriUtils;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientRegistrationAuthenticationValidator.DEFAULT_JWK_SET_URI_VALIDATOR;
import static org.springframework.security.oauth2.server.authorization.authentication.OAuth2ClientRegistrationAuthenticationValidator.DEFAULT_REDIRECT_URI_VALIDATOR;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("authorization-server")
@AutoConfigureRestTestClient
@AutoConfigureMockMvc
class McpAuthorizationServerTests {

	@LocalServerPort
	int serverPort;

	@Autowired
	RestTestClient client;

	@Autowired
	private MockMvcTester mockMvc;

	private final JsonMapper mapper = JsonMapper.builder().build();

	private final JsonMapper snakeCaseMapper = JsonMapper.builder()
		.configure(DeserializationFeature.FAIL_ON_IGNORED_PROPERTIES, false)
		.propertyNamingStrategy(PropertyNamingStrategies.SNAKE_CASE)
		.build();

	@Test
	void oauthServerMetadata() {
		var clientResponse = client.get().uri("/.well-known/oauth-authorization-server").exchange();

		var response = RestTestClientResponse.from(clientResponse);
		assertThat(response).hasStatusOk();
		assertThat(response).bodyJson().extractingPath("$.issuer").isEqualTo("http://localhost:" + serverPort);
		assertThat(response).bodyJson()
			.extractingPath("$.registration_endpoint")
			.isEqualTo("http://localhost:" + serverPort + "/oauth2/register");
	}

	@Test
	void clientCredentialsToken() {
		var clientResponse = client.post()
			.uri("/oauth2/token")
			.contentType(MediaType.APPLICATION_FORM_URLENCODED)
			.body("grant_type=client_credentials&resource=https://example.com")
			.headers(h -> h.setBasicAuth("default-client", "default-secret"))
			.exchange();

		var response = RestTestClientResponse.from(clientResponse);
		assertThat(response).hasStatusOk();
		assertThat(response).bodyJson().extractingPath("access_token").isNotNull();

		var payload = extractAccessTokenClaims(response);
		assertThat(payload).containsEntry("aud", "https://example.com");
	}

	@Test
	void clientCredentialsTokenNoResource() {
		var clientResponse = client.post()
			.uri("/oauth2/token")
			.contentType(MediaType.APPLICATION_FORM_URLENCODED)
			.body("grant_type=client_credentials")
			.headers(h -> h.setBasicAuth("default-client", "default-secret"))
			.exchange();

		var response = RestTestClientResponse.from(clientResponse);
		assertThat(response).hasStatusOk();
		assertThat(response).bodyJson().extractingPath("access_token").isNotNull();
		var payload = extractAccessTokenClaims(response);
		assertThat(payload).containsEntry("aud", "default-client");
	}

	@Test
	void requireConsentWhenNoScopes() {
		var response = mockMvc.get()
			.uri("/oauth2/authorize")
			.queryParam("client_id", "default-client")
			.queryParam("redirect_url", "https://example.com")
			.queryParam("response_type", "code")
			.queryParam("code_challenge", "xxxx")
			.queryParam("code_challenge_method", "S256")
			.with(user("consent-user"))
			.exchange();

		assertThat(response).hasStatus(HttpStatus.FOUND).redirectedUrl().startsWith("http://localhost/oauth2/consent?");
	}

	@Test
	void consentPageApprovalIssuesCode() throws NoSuchAlgorithmException {
		var registeredClient = registerDynamicClient();
		var codeVerifier = "spring-ai-community";
		var authorizeResponse = mockMvc.get()
			.uri("/oauth2/authorize")
			.queryParam("client_id", registeredClient.clientId())
			.queryParam("redirect_uri", "https://example.com")
			.queryParam("response_type", "code")
			.queryParam("code_challenge", generateCodeChallenge(codeVerifier))
			.queryParam("code_challenge_method", "S256")
			.with(user("test-user"))
			.exchange();
		assertThat(authorizeResponse).hasStatus(HttpStatus.FOUND)
			.redirectedUrl()
			.startsWith("http://localhost/oauth2/consent?");
		var consentPageUrl = Objects.requireNonNull(authorizeResponse.getResponse().getRedirectedUrl());

		var consentPage = mockMvc.get().uri(URI.create(consentPageUrl)).with(user("test-user")).exchange();

		assertThat(consentPage).hasStatusOk()
			.bodyText()
			.contains("auth-code-test-client")
			.contains("<strong id=\"redirect-host\">example.com</strong>")
			.contains("name=\"" + McpConsentPageFilter.CONSENT_APPROVED_PARAMETER + "\"");

		var redirectedUrl = approveConsent(consentPageUrl);
		assertThat(redirectedUrl).startsWith("https://example.com?code=");
		var code = UriComponentsBuilder.fromUriString(redirectedUrl).build().getQueryParams().getFirst("code");

		var tokenResponse = RestTestClientResponse.from(client.post()
			.uri("/oauth2/token")
			.contentType(MediaType.APPLICATION_FORM_URLENCODED)
			.body("grant_type=authorization_code&redirect_uri=https://example.com&code_verifier=" + codeVerifier
					+ "&code=" + code)
			.headers(h -> h.setBasicAuth(registeredClient.clientId(), registeredClient.clientSecret()))
			.exchange());
		assertThat(tokenResponse).hasStatusOk();
		assertThat(tokenResponse).bodyJson().extractingPath("access_token").isNotNull();
	}

	@Test
	void dynamicClientRegistration() {
		RestTestClient.ResponseSpec clientResponse = registerClient("""
				{
					"redirect_uris": [
						"https://example.com"
					],
					"grant_types": [
						"client_credentials",
						"authorization_code"
					],
					"client_name": "Dynamically Registered Client",
					"token_endpoint_auth_method": "client_secret_basic",
					"scope": "test.read test.write",
					"resource": "http://localhost:8080/"
				}
				""");
		var response = RestTestClientResponse.from(clientResponse);

		assertThat(response).hasStatus(HttpStatus.CREATED);
		assertThat(response).bodyJson().extractingPath("client_id").isNotNull();
	}

	@Test
	void dynamicClientRegistrationEmptyScope() {
		var noScopeParam = """
				{
				    "redirect_uris": [
				        "https://example.com"
				    ],
				    "grant_types": [
				        "authorization_code"
				    ]
				}
				""";
		assertThat(RestTestClientResponse.from(registerClient(noScopeParam))).hasStatus(HttpStatus.CREATED);
		var emptyScopeParam = """
				{
				    "redirect_uris": [
				        "https://example.com"
				    ],
				    "grant_types": [
				        "authorization_code"
				    ],
				    "scope": ""
				}
				""";
		assertThat(RestTestClientResponse.from(registerClient(emptyScopeParam))).hasStatus(HttpStatus.CREATED);
	}

	@Test
	void useDynamicallyRegisteredClient() {
		RestTestClient.ResponseSpec registrationResponse = registerClient("""
				{
					"redirect_uris": [
						"https://example.com"
					],
					"grant_types": [
						"client_credentials"
					],
					"client_name": "Client Credentials-based dynamic client",
					"token_endpoint_auth_method": "client_secret_basic",
					"scope": "test.read test.write",
					"resource": "http://localhost:8080/"
				}
				""");
		var registration = RestTestClientResponse.from(registrationResponse);

		assertThat(registration).hasStatus(HttpStatus.CREATED);

		var registeredClient = snakeCaseMapper.readValue(registrationResponse.returnResult().getResponseBodyContent(),
				ClientCreationResponse.class);

		var clientResponse = client.post()
			.uri("/oauth2/token")
			.contentType(MediaType.APPLICATION_FORM_URLENCODED)
			.body("grant_type=client_credentials&resource=http://localhost:8080/&scope=test.write")
			.headers(h -> h.setBasicAuth(registeredClient.clientId(), registeredClient.clientSecret()))
			.exchange();

		var response = RestTestClientResponse.from(clientResponse);
		assertThat(response).hasStatusOk();
		assertThat(response).bodyJson().extractingPath("access_token").isNotNull();
	}

	@Test
	void refreshTokenNoResource() throws NoSuchAlgorithmException {
		var tokenEndpointRestTestClientResponse = getAuthorizationCodeGrantToken("default-client", "default-secret");

		assertThat(tokenEndpointRestTestClientResponse).hasStatusOk();
		assertThat(tokenEndpointRestTestClientResponse).bodyJson().extractingPath("access_token").isNotNull();
		// refresh_token must be present
		assertThat(tokenEndpointRestTestClientResponse).bodyJson().extractingPath("refresh_token").isNotNull();

		var tokenResponse = mapper
			.readValue(tokenEndpointRestTestClientResponse.getExchangeResult().getResponseBodyContent(), Map.class);

		var refreshToken = tokenResponse.get("refresh_token").toString();

		// the Token endpoint call based on the refresh_token grant type
		var refreshTokenResponse = client.post()
			.uri("/oauth2/token")
			.contentType(MediaType.APPLICATION_FORM_URLENCODED)
			.body("grant_type=refresh_token&refresh_token=" + refreshToken)
			.headers(h -> h.setBasicAuth("default-client", "default-secret"))
			.exchange();

		var refreshTokenRestTestClientResponse = RestTestClientResponse.from(refreshTokenResponse);
		assertThat(refreshTokenRestTestClientResponse).hasStatusOk();
		// Voilà access_token refreshed
		assertThat(refreshTokenRestTestClientResponse).bodyJson().extractingPath("access_token").isNotNull();
		assertThat(refreshTokenRestTestClientResponse).bodyJson().extractingPath("refresh_token").isNotNull();

		var refreshedAccessTokenClaimsMap = extractAccessTokenClaims(refreshTokenRestTestClientResponse);
		assertThat(refreshedAccessTokenClaimsMap).containsEntry("aud", "default-client");
	}

	@Test
	void refreshToken() throws NoSuchAlgorithmException {
		var tokenEndpointRestTestClientResponse = getAuthorizationCodeGrantToken("default-client", "default-secret");

		assertThat(tokenEndpointRestTestClientResponse).hasStatusOk();
		assertThat(tokenEndpointRestTestClientResponse).bodyJson().extractingPath("access_token").isNotNull();
		// refresh_token must be present
		assertThat(tokenEndpointRestTestClientResponse).bodyJson().extractingPath("refresh_token").isNotNull();

		var tokenResponse = mapper
			.readValue(tokenEndpointRestTestClientResponse.getExchangeResult().getResponseBodyContent(), Map.class);

		var refreshToken = tokenResponse.get("refresh_token").toString();

		// the Token endpoint call based on the refresh_token grant type
		var refreshTokenResponse = client.post()
			.uri("/oauth2/token")
			.contentType(MediaType.APPLICATION_FORM_URLENCODED)
			.body("&grant_type=refresh_token&resource=https://example.com&refresh_token=" + refreshToken)
			.headers(h -> h.setBasicAuth("default-client", "default-secret"))
			.exchange();

		var refreshTokenRestTestClientResponse = RestTestClientResponse.from(refreshTokenResponse);
		assertThat(refreshTokenRestTestClientResponse).hasStatusOk();
		// Voilà access_token refreshed
		assertThat(refreshTokenRestTestClientResponse).bodyJson().extractingPath("access_token").isNotNull();
		assertThat(refreshTokenRestTestClientResponse).bodyJson().extractingPath("refresh_token").isNotNull();

		var refreshedAccessTokenClaimsMap = extractAccessTokenClaims(refreshTokenRestTestClientResponse);
		assertThat(refreshedAccessTokenClaimsMap).containsEntry("aud", "https://example.com");
	}

	@Test
	public void authorizationCodeToken() throws NoSuchAlgorithmException {
		var tokenEndpointRestTestClientResponse = getAuthorizationCodeGrantToken("default-client", "default-secret");
		var accessTokenClaimsMap = extractAccessTokenClaims(tokenEndpointRestTestClientResponse);
		assertThat(accessTokenClaimsMap).containsEntry("aud", "https://example.com");
	}

	@Test
	public void authorizationCodeGrantTokenNoResource() throws NoSuchAlgorithmException {
		var registeredClient = registerDynamicClient();
		var codeVerifier = "spring-ai-community";

		// get authorization code
		var code = resolveAuthorizationCode(registeredClient.clientId(), codeVerifier, false);

		// the Oauth2 Token endpoint call based on the authorization_code grant type
		var clientResponse = client.post()
			.uri("/oauth2/token")
			.contentType(MediaType.APPLICATION_FORM_URLENCODED)
			.body("grant_type=authorization_code&scope=test.write&code_verifier=" + codeVerifier + "&code=" + code)
			.headers(h -> h.setBasicAuth(registeredClient.clientId(), registeredClient.clientSecret()))
			.exchange();

		var tokenEndpointRestTestClientResponse = RestTestClientResponse.from(clientResponse);
		assertThat(tokenEndpointRestTestClientResponse).hasStatusOk();
		assertThat(tokenEndpointRestTestClientResponse).bodyJson().extractingPath("access_token").isNotNull();

		var accessTokenClaimsMap = extractAccessTokenClaims(tokenEndpointRestTestClientResponse);
		assertThat(accessTokenClaimsMap).containsEntry("aud", registeredClient.clientId());
	}

	record ClientCreationResponse(String clientId, String clientSecret) {

	}

	@SuppressWarnings("unchecked")
	private Map<String, Object> extractAccessTokenClaims(RestTestClientResponse response) {
		var tokenResponse = mapper.readValue(response.getExchangeResult().getResponseBodyContent(), Map.class);
		var accessToken = tokenResponse.get("access_token").toString();
		var jwtPayload = accessToken.split("\\.")[1];
		var decodedPayload = Base64.getUrlDecoder().decode(jwtPayload);
		return mapper.readValue(decodedPayload, Map.class);
	}

	private String resolveAuthorizationCode(String clientId, String codeVerifier, boolean addResource)
			throws NoSuchAlgorithmException {
		// prepare the oauth2 authorize call
		var code_challenge = generateCodeChallenge(codeVerifier);
		var mockMvcRequestBuilder = mockMvc.get()
			.uri("/oauth2/authorize")
			.queryParam("client_id", clientId)
			.queryParam("redirect_url", "https://example.com")
			.queryParam("response_type", "code")
			.queryParam("code_challenge", code_challenge)
			.queryParam("code_challenge_method", "S256")
			.queryParam("resource", "https://example.com")
			.with(user("test-user"));

		if (addResource) {
			mockMvcRequestBuilder.queryParam("resource", "https://example.com");
		}

		var redirectedUrl = Objects.requireNonNull(mockMvcRequestBuilder.exchange().getResponse().getRedirectedUrl());
		if (redirectedUrl.startsWith("http://localhost/oauth2/consent?")) {
			redirectedUrl = approveConsent(redirectedUrl);
		}

		// extract authorization code
		return UriComponentsBuilder.fromUriString(redirectedUrl).build().getQueryParams().getFirst("code");
	}

	private String approveConsent(String consentPageUrl) {
		var params = UriComponentsBuilder.fromUriString(consentPageUrl).build().getQueryParams();
		var response = mockMvc.post()
			.uri("/oauth2/authorize")
			.contentType(MediaType.APPLICATION_FORM_URLENCODED)
			.param("client_id", UriUtils.decode(Objects.requireNonNull(params.getFirst("client_id")), UTF_8))
			.param("state", UriUtils.decode(Objects.requireNonNull(params.getFirst("state")), UTF_8))
			.param(McpConsentPageFilter.CONSENT_APPROVED_PARAMETER, "true")
			.with(user("test-user"))
			.exchange();
		return Objects.requireNonNull(response.getResponse().getRedirectedUrl());
	}

	// authorize_code grant call with call to /authorize and then /token
	private RestTestClientResponse getAuthorizationCodeGrantToken(String clientId, String clientSecret)
			throws NoSuchAlgorithmException {
		var codeVerifier = "spring-ai-community";

		// get authorization code
		var code = resolveAuthorizationCode(clientId, codeVerifier, true);

		// the Oauth2 Token endpoint call based on the authorization_code grant type
		var clientResponse = client.post()
			.uri("/oauth2/token")
			.contentType(MediaType.APPLICATION_FORM_URLENCODED)
			.body("grant_type=authorization_code" + "&scope=test.write" + "&resource=https://example.com"
					+ "&code_verifier=" + codeVerifier + "&code=" + code)
			.headers(h -> h.setBasicAuth(clientId, clientSecret))
			.exchange();

		return RestTestClientResponse.from(clientResponse);
	}

	private ClientCreationResponse registerDynamicClient() {
		RestTestClient.ResponseSpec registrationResponse = registerClient("""
				{
					"redirect_uris": [
						"https://example.com"
					],
					"grant_types": [
						"client_credentials",
						"authorization_code",
						"refresh_token"
					],
					"client_name": "auth-code-test-client",
					"token_endpoint_auth_method": "client_secret_basic",
					"scope": "test.read test.write",
					"resource": "http://localhost:8080/"
				}
				""");
		return snakeCaseMapper.readValue(registrationResponse.returnResult().getResponseBodyContent(),
				ClientCreationResponse.class);
	}

	private RestTestClient.@NonNull ResponseSpec registerClient(String registrationRequest) {
		return client.post()
			.uri("/oauth2/register")
			.contentType(MediaType.APPLICATION_JSON)
			.body(registrationRequest)
			.exchange();
	}

	private static String generateCodeChallenge(String codeVerifier) throws NoSuchAlgorithmException {
		var digest = MessageDigest.getInstance("SHA-256");
		var hash = digest.digest(codeVerifier.getBytes(StandardCharsets.UTF_8));
		return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
	}

	@Configuration
	@EnableAutoConfiguration(
			exclude = { StreamableHttpWebFluxTransportAutoConfiguration.class, AnthropicChatAutoConfiguration.class })
	static class Config {

		private final Consumer<OAuth2ClientRegistrationAuthenticationContext> ALL_SCOPES_ALLOWED_VALIDATOR = DEFAULT_REDIRECT_URI_VALIDATOR
			.andThen(DEFAULT_JWK_SET_URI_VALIDATOR);

		@Bean
		SecurityFilterChain securityFilterChain(HttpSecurity http) {
			http.with(McpAuthorizationServerConfigurer.mcpAuthorizationServer(), mcpAuthzServer -> {
				mcpAuthzServer.dynamicClientRegistrationValidator(ALL_SCOPES_ALLOWED_VALIDATOR);
			});
			http.authorizeHttpRequests(authz -> authz.anyRequest().authenticated());
			return http.build();
		}

	}

}

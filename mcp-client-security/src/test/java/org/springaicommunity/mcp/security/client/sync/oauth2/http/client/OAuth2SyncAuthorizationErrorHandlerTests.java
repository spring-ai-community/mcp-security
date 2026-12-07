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
package org.springaicommunity.mcp.security.client.sync.oauth2.http.client;

import java.net.URI;
import java.net.http.HttpHeaders;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;

import io.modelcontextprotocol.client.transport.HttpRequestSnapshot;
import io.modelcontextprotocol.common.McpTransportContext;
import org.junit.jupiter.api.Test;
import org.springaicommunity.mcp.security.client.sync.McpOAuth2ClientContext;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.cimd.CimdNotSupportedException;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.ClientAlreadyExistsException;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.dcr.DcrNotSupportedException;
import org.springaicommunity.mcp.security.client.sync.oauth2.registration.McpOAuth2ClientManager;

import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.ClientAuthorizationRequiredException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * @author Daniel Garnier-Moiroux
 */
class OAuth2SyncAuthorizationErrorHandlerTests {

	private static final Authentication AUTHENTICATION = new TestingAuthenticationToken("user", "password",
			"ROLE_USER");

	private static final String REGISTRATION_ID = "test-registration";

	private static final String MCP_SERVER_URL = "https://mcp.example.com/mcp";

	private static final String BASE_URL = "https://app.example.com";

	private static final String WWW_AUTHENTICATE_HEADER = "Bearer resource_metadata=\"https://mcp.example.com/.well-known/oauth-protected-resource\"";

	private static final String INSUFFICIENT_SCOPE_HEADER = "Bearer error=\"insufficient_scope\", scope=\"read write\"";

	private final McpOAuth2ClientManager clientManager = mock(McpOAuth2ClientManager.class);

	private final OAuth2SyncAuthorizationErrorHandler handler = new OAuth2SyncAuthorizationErrorHandler(
			this.clientManager, REGISTRATION_ID);

	private final HttpRequestSnapshot request = new HttpRequestSnapshot(URI.create(MCP_SERVER_URL), "POST",
			HttpHeaders.of(Map.of(), (k, v) -> true));

	@Test
	void unauthorizedCreatesClientAndRequiresAuthorization() throws Exception {
		this.handler.setBaseUrl(BASE_URL);

		assertThatExceptionOfType(ClientAuthorizationRequiredException.class)
			.isThrownBy(() -> this.handler.handle(this.request, response(401, WWW_AUTHENTICATE_HEADER), userContext()))
			.satisfies(ex -> assertThat(ex.getClientRegistrationId()).isEqualTo(REGISTRATION_ID));

		verify(this.clientManager).registerClient(REGISTRATION_ID, MCP_SERVER_URL, WWW_AUTHENTICATE_HEADER, BASE_URL);
	}

	@Test
	void unauthorizedStripsTrailingSlashFromBaseUrl() throws Exception {
		this.handler.setBaseUrl(BASE_URL + "/");

		assertThatExceptionOfType(ClientAuthorizationRequiredException.class)
			.isThrownBy(() -> this.handler.handle(this.request, response(401, WWW_AUTHENTICATE_HEADER), userContext()));

		verify(this.clientManager).registerClient(REGISTRATION_ID, MCP_SERVER_URL, WWW_AUTHENTICATE_HEADER, BASE_URL);
	}

	@Test
	void unauthorizedUsesBaseUrlFromServletRequest() throws Exception {
		assertThatExceptionOfType(ClientAuthorizationRequiredException.class).isThrownBy(() -> this.handler
			.handle(this.request, response(401, WWW_AUTHENTICATE_HEADER), servletRequestContext()));

		verify(this.clientManager).registerClient(REGISTRATION_ID, MCP_SERVER_URL, WWW_AUTHENTICATE_HEADER,
				"https://servlet.example.com/ctx");
	}

	@Test
	void unauthorizedPrefersBaseUrlOverServletRequest() throws Exception {
		this.handler.setBaseUrl(BASE_URL);

		assertThatExceptionOfType(ClientAuthorizationRequiredException.class).isThrownBy(() -> this.handler
			.handle(this.request, response(401, WWW_AUTHENTICATE_HEADER), servletRequestContext()));

		verify(this.clientManager).registerClient(REGISTRATION_ID, MCP_SERVER_URL, WWW_AUTHENTICATE_HEADER, BASE_URL);
	}

	@Test
	void unauthorizedWhenCimdNotSupported() throws Exception {
		this.handler.setBaseUrl(BASE_URL);
		doThrow(new CimdNotSupportedException("https://auth.example.com")).when(this.clientManager)
			.registerClient(anyString(), anyString(), anyString(), anyString());

		var handled = this.handler.handle(this.request, response(401, WWW_AUTHENTICATE_HEADER), userContext());

		assertThat(handled).isFalse();
	}

	@Test
	void unauthorizedWhenDcrNotSupported() throws Exception {
		this.handler.setBaseUrl(BASE_URL);
		doThrow(new DcrNotSupportedException("https://auth.example.com")).when(this.clientManager)
			.registerClient(anyString(), anyString(), anyString(), anyString());

		var handled = this.handler.handle(this.request, response(401, WWW_AUTHENTICATE_HEADER), userContext());

		assertThat(handled).isFalse();
	}

	@Test
	void unauthorizedWhenClientAlreadyExists() throws Exception {
		this.handler.setBaseUrl(BASE_URL);
		doThrow(new ClientAlreadyExistsException(REGISTRATION_ID)).when(this.clientManager)
			.registerClient(anyString(), anyString(), anyString(), anyString());

		assertThatExceptionOfType(ClientAuthorizationRequiredException.class)
			.isThrownBy(() -> this.handler.handle(this.request, response(401, WWW_AUTHENTICATE_HEADER), userContext()))
			.satisfies(ex -> assertThat(ex.getClientRegistrationId()).isEqualTo(REGISTRATION_ID));
	}

	@Test
	void unauthorizedWithoutAuthentication() {
		this.handler.setBaseUrl(BASE_URL);

		var handled = this.handler.handle(this.request, response(401, WWW_AUTHENTICATE_HEADER),
				McpTransportContext.EMPTY);

		assertThat(handled).isFalse();
		verifyNoInteractions(this.clientManager);
	}

	@Test
	void unauthorizedWithoutBaseUrl() {
		var handled = this.handler.handle(this.request, response(401, WWW_AUTHENTICATE_HEADER), userContext());

		assertThat(handled).isFalse();
		verifyNoInteractions(this.clientManager);
	}

	@Test
	void forbiddenUpdatesScopesAndRequiresAuthorization() {
		when(this.clientManager.updateScopes(REGISTRATION_ID, INSUFFICIENT_SCOPE_HEADER)).thenReturn(true);

		assertThatExceptionOfType(ClientAuthorizationRequiredException.class)
			.isThrownBy(() -> this.handler.handle(this.request, response(403, INSUFFICIENT_SCOPE_HEADER),
					McpTransportContext.EMPTY))
			.satisfies(ex -> assertThat(ex.getClientRegistrationId()).isEqualTo(REGISTRATION_ID));
	}

	@Test
	void forbiddenWhenScopesNotUpdated() {
		when(this.clientManager.updateScopes(REGISTRATION_ID, INSUFFICIENT_SCOPE_HEADER)).thenReturn(false);

		var handled = this.handler.handle(this.request, response(403, INSUFFICIENT_SCOPE_HEADER),
				McpTransportContext.EMPTY);

		assertThat(handled).isFalse();
	}

	@Test
	void noWwwAuthenticateHeader() {
		this.handler.setBaseUrl(BASE_URL);
		var responseInfo = mock(HttpResponse.ResponseInfo.class);
		when(responseInfo.statusCode()).thenReturn(401);
		when(responseInfo.headers()).thenReturn(HttpHeaders.of(Map.of(), (k, v) -> true));

		var handled = this.handler.handle(this.request, responseInfo, McpTransportContext.EMPTY);

		assertThat(handled).isFalse();
		verifyNoInteractions(this.clientManager);
	}

	private static McpTransportContext userContext() {
		return new McpOAuth2ClientContext(AUTHENTICATION, null, null).toTransportContext();
	}

	private static McpTransportContext servletRequestContext() {
		return new McpOAuth2ClientContext(AUTHENTICATION, "https://servlet.example.com/ctx", null).toTransportContext();
	}

	private static HttpResponse.ResponseInfo response(int statusCode, String wwwAuthenticateHeader) {
		var responseInfo = mock(HttpResponse.ResponseInfo.class);
		when(responseInfo.statusCode()).thenReturn(statusCode);
		when(responseInfo.headers())
			.thenReturn(HttpHeaders.of(Map.of("WWW-Authenticate", List.of(wwwAuthenticateHeader)), (k, v) -> true));
		return responseInfo;
	}

}

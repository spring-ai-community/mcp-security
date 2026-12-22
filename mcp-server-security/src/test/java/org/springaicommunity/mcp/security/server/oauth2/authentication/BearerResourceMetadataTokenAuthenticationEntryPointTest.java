package org.springaicommunity.mcp.security.server.oauth2.authentication;

import java.io.IOException;

import jakarta.servlet.ServletException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springaicommunity.mcp.security.server.oauth2.metadata.ResourceIdentifier;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.oauth2.server.resource.BearerTokenErrors;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import static org.assertj.core.api.Assertions.assertThat;

class BearerResourceMetadataTokenAuthenticationEntryPointTest {

	private final MockHttpServletRequest request = new MockHttpServletRequest();

	private final MockHttpServletResponse response = new MockHttpServletResponse();

	private final BearerResourceMetadataTokenAuthenticationEntryPoint entryPoint = new BearerResourceMetadataTokenAuthenticationEntryPoint(
			ResourceIdentifier.path("/mcp"));

	@BeforeEach
	void setUp() {
		this.request.setScheme("https");
		this.request.setServerName("example.com");
		this.request.setServerPort(443);
	}

	@Test
	void commenceThenWwwAuthenticateHeader() throws ServletException, IOException {
		this.entryPoint.commence(this.request, this.response, new BadCredentialsException("unauthenticated"));

		assertThat(this.response.getStatus()).isEqualTo(HttpStatus.UNAUTHORIZED.value());
		assertThat(this.response.getHeaders(HttpHeaders.WWW_AUTHENTICATE)).containsExactly(
				"Bearer resource_metadata=\"https://example.com/.well-known/oauth-protected-resource/mcp\"");
	}

	@Test
	void commenceWithCustomContextPathThenWwwAuthenticateHeader() throws Exception {
		this.request.setContextPath("/foo");
		this.request.setRequestURI("/foo/some/endpoint");

		this.entryPoint.commence(this.request, this.response, new BadCredentialsException("unauthenticated"));

		assertThat(this.response.getHeaders(HttpHeaders.WWW_AUTHENTICATE)).containsExactly(
				"Bearer resource_metadata=\"https://example.com/foo/.well-known/oauth-protected-resource/mcp\"");
	}

	@Test
	void commenceWithDefaultContextPathThenWwwAuthenticateHeader() throws Exception {
		this.request.setContextPath("");
		this.request.setRequestURI("/some/endpoint");

		this.entryPoint.commence(this.request, this.response, new BadCredentialsException("unauthenticated"));

		assertThat(this.response.getHeaders(HttpHeaders.WWW_AUTHENTICATE)).containsExactly(
				"Bearer resource_metadata=\"https://example.com/.well-known/oauth-protected-resource/mcp\"");
	}

	@Test
	void commenceWithQueryThenResourceMetadataHasNoQuery() throws Exception {
		this.request.setRequestURI("/mcp");
		this.request.setQueryString("foo=bar");

		this.entryPoint.commence(this.request, this.response, new BadCredentialsException("unauthenticated"));

		assertThat(this.response.getHeaders(HttpHeaders.WWW_AUTHENTICATE)).containsExactly(
				"Bearer resource_metadata=\"https://example.com/.well-known/oauth-protected-resource/mcp\"");
	}

	@Test
	void commenceWithUriThenResourceMetadataUsesUriNotRequestHost() throws Exception {
		var uriEntryPoint = new BearerResourceMetadataTokenAuthenticationEntryPoint(
				ResourceIdentifier.uri("https://mcp.example.com:8443/mcp"));
		this.request.setServerName("attacker.example.com");
		this.request.setRequestURI("/mcp");

		uriEntryPoint.commence(this.request, this.response, new BadCredentialsException("unauthenticated"));

		assertThat(this.response.getHeaders(HttpHeaders.WWW_AUTHENTICATE)).containsExactly(
				"Bearer resource_metadata=\"https://mcp.example.com:8443/.well-known/oauth-protected-resource/mcp\"");
	}

	@ParameterizedTest
	@CsvSource({
			// uri under the context path: same URL as with a path
			"/ctx, https://mcp.example.com/ctx/mcp, https://mcp.example.com/ctx/.well-known/oauth-protected-resource/mcp",
			"/ctx, https://mcp.example.com/ctx, https://mcp.example.com/ctx/.well-known/oauth-protected-resource",
			// uri not under the context path: no context path
			"/ctx, https://mcp.example.com/mcp, https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
			"/ctx, https://mcp.example.com/ctxfoo/mcp, https://mcp.example.com/.well-known/oauth-protected-resource/ctxfoo/mcp",
			"/ctx, https://mcp.example.com, https://mcp.example.com/.well-known/oauth-protected-resource",
			// no context path
			"'', https://mcp.example.com/mcp, https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
			// terminating slash removed
			"'', https://mcp.example.com/, https://mcp.example.com/.well-known/oauth-protected-resource",
			"'', https://mcp.example.com/mcp/, https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
			"/ctx, https://mcp.example.com/ctx/, https://mcp.example.com/ctx/.well-known/oauth-protected-resource",
			// already encoded
			"'', https://mcp.example.com/my%20mcp, https://mcp.example.com/.well-known/oauth-protected-resource/my%20mcp" })
	void commenceWithUriAndContextPathThenResourceMetadataIncludesContextPathOnce(String contextPath, String uri,
			String expected) throws Exception {
		var uriEntryPoint = new BearerResourceMetadataTokenAuthenticationEntryPoint(ResourceIdentifier.uri(uri));
		this.request.setContextPath(contextPath);
		this.request.setRequestURI(contextPath + "/mcp");

		uriEntryPoint.commence(this.request, this.response, new BadCredentialsException("unauthenticated"));

		assertThat(this.response.getHeaders(HttpHeaders.WWW_AUTHENTICATE))
			.containsExactly("Bearer resource_metadata=\"" + expected + "\"");
	}

	@Test
	void commenceWithEncodedContextPathThenResourceMetadataNotEncodedAgain() throws Exception {
		this.request.setContextPath("/my%20ctx");
		this.request.setRequestURI("/my%20ctx/mcp");

		this.entryPoint.commence(this.request, this.response, new BadCredentialsException("unauthenticated"));

		assertThat(this.response.getHeaders(HttpHeaders.WWW_AUTHENTICATE)).containsExactly(
				"Bearer resource_metadata=\"https://example.com/my%20ctx/.well-known/oauth-protected-resource/mcp\"");
	}

	@Test
	void commenceWithInvalidTokenThenAllParametersQuoted() throws Exception {
		this.entryPoint.commence(this.request, this.response, new InvalidBearerTokenException("token expired"));

		assertThat(this.response.getStatus()).isEqualTo(HttpStatus.UNAUTHORIZED.value());
		assertThat(this.response.getHeaders(HttpHeaders.WWW_AUTHENTICATE))
			.containsExactly("Bearer error=\"invalid_token\", error_description=\"token expired\", "
					+ "error_uri=\"https://tools.ietf.org/html/rfc6750#section-3.1\", "
					+ "resource_metadata=\"https://example.com/.well-known/oauth-protected-resource/mcp\"");
	}

	@Test
	void commenceWithInsufficientScopeThenAllParametersQuoted() throws Exception {
		var authException = new OAuth2AuthenticationException(
				BearerTokenErrors.insufficientScope("missing scope", "mcp:read mcp:write"));

		this.entryPoint.commence(this.request, this.response, authException);

		assertThat(this.response.getStatus()).isEqualTo(HttpStatus.FORBIDDEN.value());
		assertThat(this.response.getHeaders(HttpHeaders.WWW_AUTHENTICATE))
			.containsExactly("Bearer error=\"insufficient_scope\", error_description=\"missing scope\", "
					+ "error_uri=\"https://tools.ietf.org/html/rfc6750#section-3.1\", scope=\"mcp:read mcp:write\", "
					+ "resource_metadata=\"https://example.com/.well-known/oauth-protected-resource/mcp\"");
	}

}

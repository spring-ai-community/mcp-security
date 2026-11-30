package org.springaicommunity.mcp.security.server.oauth2.authentication;

import java.io.IOException;

import jakarta.servlet.ServletException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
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
			new ResourceIdentifier("/mcp"));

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

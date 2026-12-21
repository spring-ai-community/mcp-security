package org.springaicommunity.mcp.security.server.oauth2.metadata;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.assertj.core.api.Assertions.assertThat;

class ProtectedResourceMetadataPathFilterTests {

	@ParameterizedTest
	@CsvSource({
			// metadata of the resource
			"path, /mcp, '', GET, /.well-known/oauth-protected-resource/mcp, 200",
			"path, /mcp, /ctx, GET, /ctx/.well-known/oauth-protected-resource/mcp, 200",
			"uri, https://mcp.example.com/mcp, '', GET, /.well-known/oauth-protected-resource/mcp, 200",
			"uri, https://mcp.example.com/ctx/mcp, /ctx, GET, /ctx/.well-known/oauth-protected-resource/mcp, 200",
			"uri, https://mcp.example.com, '', GET, /.well-known/oauth-protected-resource, 200",
			// proxy maps https://mcp.example.com/* to /ctx/*
			"uri, https://mcp.example.com/mcp, /ctx, GET, /ctx/.well-known/oauth-protected-resource/mcp, 200",
			"uri, https://mcp.example.com/my%20mcp, '', GET, /.well-known/oauth-protected-resource/my%20mcp, 200",
			// equivalent encodings
			"path, /my mcp, '', GET, /.well-known/oauth-protected-resource/my%20mcp, 200",
			"uri, https://mcp.example.com/~mcp, '', GET, /.well-known/oauth-protected-resource/%7Emcp, 200",
			"uri, https://mcp.example.com/%7Emcp, '', GET, /.well-known/oauth-protected-resource/~mcp, 200",
			"uri, https://mcp.example.com/a%2fb, '', GET, /.well-known/oauth-protected-resource/a%2Fb, 200",
			// other metadata
			"path, /mcp, '', GET, /.well-known/oauth-protected-resource, 404",
			"path, /mcp, '', GET, /.well-known/oauth-protected-resource/, 404",
			"path, /mcp, '', GET, /.well-known/oauth-protected-resource/other, 404",
			"path, /mcp, /ctx, GET, /ctx/.well-known/oauth-protected-resource, 404",
			"path, /mcp, /ctx, GET, /ctx/.well-known/oauth-protected-resource/ctx/mcp, 404",
			"uri, https://mcp.example.com/mcp, '', GET, /.well-known/oauth-protected-resource, 404",
			"uri, https://mcp.example.com/mcp, /ctx, GET, /ctx/.well-known/oauth-protected-resource, 404",
			"uri, https://mcp.example.com/mcp, /ctx, GET, /ctx/.well-known/oauth-protected-resource/ctx/mcp, 404",
			// not metadata
			"path, /mcp, '', GET, /mcp, 200", "path, /mcp, '', POST, /.well-known/oauth-protected-resource, 200",
			"path, /mcp, '', GET, /.well-known/openid-configuration, 200" })
	void doFilter(String type, String resource, String contextPath, String method, String requestUri,
			int expectedStatus) throws Exception {
		var identifier = type.equals("uri") ? ResourceIdentifier.uri(resource) : ResourceIdentifier.path(resource);
		var filter = new ProtectedResourceMetadataPathFilter(identifier);
		var request = new MockHttpServletRequest(method, requestUri);
		request.setScheme("https");
		request.setServerName("mcp.example.com");
		request.setServerPort(443);
		request.setContextPath(contextPath);
		var response = new MockHttpServletResponse();
		var chain = new MockFilterChain();

		filter.doFilter(request, response, chain);

		assertThat(response.getStatus()).isEqualTo(expectedStatus);
		assertThat(chain.getRequest() != null).isEqualTo(expectedStatus == 200);
	}

}

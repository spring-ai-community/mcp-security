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
			// root metadata
			"path, /mcp, '', GET, /.well-known/oauth-protected-resource, 404",
			"path, /mcp, '', GET, /.well-known/oauth-protected-resource/, 404",
			"path, /mcp, '', GET, /.well-known/oauth%2Dprotected-resource, 404",
			"path, /mcp, /ctx, GET, /ctx/.well-known/oauth-protected-resource, 404",
			"uri, https://mcp.example.com/mcp, '', GET, /.well-known/oauth-protected-resource, 404",
			"uri, https://mcp.example.com/mcp, /ctx, GET, /ctx/.well-known/oauth-protected-resource, 404",
			// root metadata, when it is the metadata of the resource
			"uri, https://mcp.example.com, '', GET, /.well-known/oauth-protected-resource, 200",
			"uri, https://mcp.example.com/, '', GET, /.well-known/oauth-protected-resource, 200",
			"uri, https://mcp.example.com/ctx, /ctx, GET, /ctx/.well-known/oauth-protected-resource, 200",
			// other metadata
			"path, /mcp, '', GET, /.well-known/oauth-protected-resource/mcp, 200",
			"path, /mcp, '', GET, /.well-known/oauth-protected-resource/other, 200",
			"path, /mcp, /ctx, GET, /ctx/.well-known/oauth-protected-resource/mcp, 200",
			"uri, https://mcp.example.com/mcp, /ctx, GET, /ctx/.well-known/oauth-protected-resource/mcp, 200",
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

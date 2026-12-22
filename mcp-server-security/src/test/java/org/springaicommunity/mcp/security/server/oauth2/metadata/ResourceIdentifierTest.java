package org.springaicommunity.mcp.security.server.oauth2.metadata;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.BDDAssertions.catchThrowable;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

class ResourceIdentifierTest {

	@AfterEach
	void tearDown() {
		RequestContextHolder.resetRequestAttributes();
	}

	@Test
	void path_ShouldThrowException_WhenPathIsEmpty() {
		// when
		Throwable thrown = catchThrowable(() -> ResourceIdentifier.path(""));

		// then
		assertThat(thrown).isInstanceOf(IllegalArgumentException.class).hasMessageContaining("path cannot be empty");
	}

	@Test
	void getResource_ShouldBuildFullUrlBasedOnCurrentRequest() {
		// given
		RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request("my.host.com")));

		var identifier = ResourceIdentifier.path("/mcp");

		// when
		String result = identifier.getResource();

		// then
		assertThat(result).isEqualTo("https://my.host.com:8443/foo/mcp");
	}

	@Test
	void getResource_ShouldUseGivenRequest() {
		// given
		var identifier = ResourceIdentifier.path("/mcp");

		// when
		String result = identifier.getResource(request("my.host.com"));

		// then
		assertThat(result).isEqualTo("https://my.host.com:8443/foo/mcp");
	}

	@Test
	void getUri_ShouldBeNull_WhenPath() {
		assertThat(ResourceIdentifier.path("/mcp").getUri()).isNull();
	}

	@Test
	void getUri_ShouldReturnUri_WhenUri() {
		assertThat(ResourceIdentifier.uri("https://mcp.example.com/mcp").getUri())
			.isEqualTo("https://mcp.example.com/mcp");
	}

	@Test
	void uri_getResource_ShouldIgnoreGivenRequest() {
		// given
		var identifier = ResourceIdentifier.uri("https://mcp.example.com/mcp");

		// when
		String result = identifier.getResource(request("attacker.example.com"));

		// then
		assertThat(result).isEqualTo("https://mcp.example.com/mcp");
	}

	@ParameterizedTest
	@ValueSource(strings = { "", "/mcp", "mcp.example.com/mcp", "https://mcp.example.com/mcp#fragment",
			"https://mcp example.com/mcp", "https://mcp.example.com/café", "https://mcp.example.com/mcp?q=café" })
	void uri_ShouldThrowException_WhenUriIsInvalid(String uri) {
		// when
		Throwable thrown = catchThrowable(() -> ResourceIdentifier.uri(uri));

		// then
		assertThat(thrown).isInstanceOf(IllegalArgumentException.class);
	}

	@ParameterizedTest
	@ValueSource(strings = { "https://mcp.example.com/caf%C3%A9", "https://mcp.example.com/my%20mcp",
			"https://mcp.example.com/a%2Fb", "https://mcp.example.com:8443/mcp?tenant=a" })
	void uri_ShouldAcceptEncodedUri(String uri) {
		assertThat(ResourceIdentifier.uri(uri).getResource()).isEqualTo(uri);
	}

	@Test
	void path_ShouldThrowException_WhenPathDoesNotStartWithSlash() {
		// when
		Throwable thrown = catchThrowable(() -> ResourceIdentifier.path("mcp"));

		// then
		assertThat(thrown).isInstanceOf(IllegalArgumentException.class).hasMessageContaining("path must start with /");
	}

	@ParameterizedTest
	@ValueSource(strings = { "/", "/mcp/" })
	void path_ShouldThrowException_WhenPathEndsWithSlash(String path) {
		// when
		Throwable thrown = catchThrowable(() -> ResourceIdentifier.path(path));

		// then
		assertThat(thrown).isInstanceOf(IllegalArgumentException.class)
			.hasMessageContaining("path must not end with /");
	}

	@ParameterizedTest
	@ValueSource(strings = { "/café", "/my mcp" })
	void path_ShouldThrowException_WhenPathIsNotEncoded(String path) {
		// when
		Throwable thrown = catchThrowable(() -> ResourceIdentifier.path(path));

		// then
		assertThat(thrown).isInstanceOf(IllegalArgumentException.class)
			.hasMessageContaining("path must be percent-encoded");
	}

	@Test
	void path_getResource_ShouldNotEncodeAgain() {
		// given
		var request = request("my.host.com");
		request.setContextPath("/my%20ctx");
		request.setRequestURI("/my%20ctx/other/path");

		// when
		String result = ResourceIdentifier.path("/caf%C3%A9").getResource(request);

		// then
		assertThat(result).isEqualTo("https://my.host.com:8443/my%20ctx/caf%C3%A9");
	}

	@Test
	void uri_getResource_ShouldIgnoreCurrentRequest() {
		// given
		RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request("attacker.example.com")));

		var identifier = ResourceIdentifier.uri("https://mcp.example.com/mcp");

		// when
		String result = identifier.getResource();

		// then
		assertThat(result).isEqualTo("https://mcp.example.com/mcp");
	}

	@Test
	void uri_getResource_ShouldNotRequireRequest() {
		// given
		var identifier = ResourceIdentifier.uri("https://mcp.example.com/mcp");

		// then
		assertThat(identifier.getResource()).isEqualTo("https://mcp.example.com/mcp");
	}

	private static MockHttpServletRequest request(String serverName) {
		MockHttpServletRequest request = new MockHttpServletRequest();
		request.setScheme("https");
		request.setServerName(serverName);
		request.setServerPort(8443);
		request.setContextPath("/foo");
		request.setRequestURI("/foo/other/path");
		return request;
	}

}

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
			"https://mcp example.com/mcp" })
	void uri_ShouldThrowException_WhenUriIsInvalid(String uri) {
		// when
		Throwable thrown = catchThrowable(() -> ResourceIdentifier.uri(uri));

		// then
		assertThat(thrown).isInstanceOf(IllegalArgumentException.class);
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

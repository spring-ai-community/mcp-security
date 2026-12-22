package org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.client.metadata;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.zip.GZIPOutputStream;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.server.authorization.http.converter.OAuth2ClientRegistrationHttpMessageConverter;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.test.web.client.match.MockRestRequestMatchers;
import org.springframework.test.web.client.response.MockRestResponseCreators;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class DefaultClientIdMetadataDocumentResolverTest {

	private MockRestServiceServer server;

	private DefaultClientIdMetadataDocumentResolver resolver;

	private static final String CLIENT_JSON = """
			{
			  "client_id": "test-client",
			  "client_name": "Test Client",
			  "grant_types": ["authorization_code"]
			}
			""";

	@BeforeEach
	void setUp() {
		var builder = RestClient.builder()
			.configureMessageConverters((messageConverters) -> messageConverters
				.addCustomConverter(new OAuth2ClientRegistrationHttpMessageConverter()));
		server = MockRestServiceServer.bindTo(builder).build();
		resolver = new DefaultClientIdMetadataDocumentResolver(builder.build());
	}

	@Test
	void resolve() throws Exception {
		URI clientId = new URI("https://example.com/client");

		server.expect(MockRestRequestMatchers.requestTo(clientId))
			.andRespond(MockRestResponseCreators.withSuccess(CLIENT_JSON, MediaType.APPLICATION_JSON));

		ClientIdMetadataDocumentResolver.Result result = resolver.resolve(clientId);

		assertThat(result).isNotNull();
		assertThat(result.clientRegistration()).isNotNull();
		assertThat(result.clientRegistration().getClientId()).isEqualTo("test-client");
		assertThat(result.clientRegistration().getClientName()).isEqualTo("Test Client");
		assertThat(result.clientRegistration().getGrantTypes())
			.containsExactly(AuthorizationGrantType.AUTHORIZATION_CODE.getValue());
		assertThat(result.responseAttributes().cacheMaxAgeSeconds()).isEqualTo(300);
		server.verify();
	}

	@Test
	void localhost() throws Exception {
		URI clientId = new URI("http://localhost:1234/client");

		server.expect(MockRestRequestMatchers.requestTo(clientId))
			.andRespond(MockRestResponseCreators.withSuccess(CLIENT_JSON, MediaType.APPLICATION_JSON));

		ClientIdMetadataDocumentResolver.Result result = resolver.resolve(clientId);

		assertThat(result).isNotNull();
		assertThat(result.clientRegistration().getClientId()).isEqualTo("test-client");
		server.verify();
	}

	@Test
	void emptyBody() throws Exception {
		URI clientId = new URI("https://example.com/client");

		server.expect(MockRestRequestMatchers.requestTo(clientId))
			.andRespond(MockRestResponseCreators.withSuccess("", MediaType.APPLICATION_JSON));

		assertThatExceptionOfType(InvalidClientMetadataException.class).isThrownBy(() -> resolver.resolve(clientId))
			.withMessageContaining("Client metadata response must not have an empty body");
		server.verify();
	}

	@Nested
	class DefaultRestClient {

		private static final int MAX_BYTES = 5 * 1024;

		private final DefaultClientIdMetadataDocumentResolver defaultResolver = new DefaultClientIdMetadataDocumentResolver();

		private final CountDownLatch disconnected = new CountDownLatch(1);

		private HttpServer httpServer;

		@BeforeEach
		void startServer() throws IOException {
			httpServer = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
			httpServer.createContext("/max", (exchange) -> respond(exchange, document(MAX_BYTES)));
			httpServer.createContext("/too-large", (exchange) -> respond(exchange, document(MAX_BYTES + 1)));
			httpServer.createContext("/gzip", (exchange) -> {
				var compressed = new ByteArrayOutputStream();
				try (var gzip = new GZIPOutputStream(compressed)) {
					gzip.write(document(1024 * 1024));
				}
				assertThat(compressed.size()).isLessThan(MAX_BYTES);
				exchange.getResponseHeaders().add(HttpHeaders.CONTENT_ENCODING, "gzip");
				respond(exchange, compressed.toByteArray());
			});
			httpServer.createContext("/endless", (exchange) -> {
				// Leading spaces are valid JSON, "x" is not
				byte[] chunk = exchange.getRequestURI().getQuery().repeat(1024).getBytes(StandardCharsets.UTF_8);
				exchange.getResponseHeaders().add(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE);
				exchange.sendResponseHeaders(200, 0);
				try {
					while (true) {
						exchange.getResponseBody().write(chunk);
					}
				}
				catch (IOException ex) {
					disconnected.countDown();
				}
			});
			httpServer.createContext("/slow", (exchange) -> {
				exchange.getResponseHeaders().add(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE);
				exchange.sendResponseHeaders(200, 0);
				try {
					while (true) {
						exchange.getResponseBody().write(' ');
						exchange.getResponseBody().flush();
						Thread.sleep(200);
					}
				}
				catch (IOException | InterruptedException ex) {
					disconnected.countDown();
				}
			});
			httpServer.start();
		}

		@AfterEach
		void stopServer() {
			httpServer.stop(0);
		}

		@Test
		void maxSize() throws Exception {
			assertThat(defaultResolver.resolve(uri("/max")).clientRegistration().getClientId())
				.isEqualTo("test-client");
		}

		@ParameterizedTest
		@ValueSource(strings = { "/too-large", "/gzip" })
		void tooLarge(String path) {
			assertThatThrownBy(() -> defaultResolver.resolve(uri(path)))
				.hasStackTraceContaining("Response body is larger than 5120 bytes");
		}

		@Test
		@Timeout(value = 10, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
		void stopsReading() throws Exception {
			assertThatThrownBy(() -> defaultResolver.resolve(uri("/endless?%20")))
				.hasStackTraceContaining("Response body is larger than 5120 bytes");
			assertThat(disconnected.await(5, TimeUnit.SECONDS)).isTrue();
		}

		@Test
		@Timeout(value = 10, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
		void stopsReadingInvalidDocument() throws Exception {
			assertThatThrownBy(() -> defaultResolver.resolve(uri("/endless?x")))
				.isInstanceOf(RestClientException.class);
			assertThat(disconnected.await(5, TimeUnit.SECONDS)).isTrue();
		}

		@Test
		@Timeout(value = 15, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
		void timesOutOnSlowResponse() throws Exception {
			assertThatThrownBy(() -> defaultResolver.resolve(uri("/slow"))).isInstanceOf(RestClientException.class);
			assertThat(disconnected.await(5, TimeUnit.SECONDS)).isTrue();
		}

		private URI uri(String path) {
			return URI.create("http://127.0.0.1:%s%s".formatted(httpServer.getAddress().getPort(), path));
		}

		private static byte[] document(int size) {
			String json = CLIENT_JSON.strip();
			return (json + " ".repeat(size - json.length())).getBytes(StandardCharsets.UTF_8);
		}

		private static void respond(HttpExchange exchange, byte[] body) throws IOException {
			exchange.getResponseHeaders().add(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_JSON_VALUE);
			exchange.sendResponseHeaders(200, body.length);
			exchange.getResponseBody().write(body);
			exchange.close();
		}

	}

	@Nested
	class CacheControl {

		@Test
		void noStore() throws Exception {
			URI clientId = new URI("https://example.com/client");

			server.expect(MockRestRequestMatchers.requestTo(clientId))
				.andRespond(MockRestResponseCreators.withSuccess(CLIENT_JSON, MediaType.APPLICATION_JSON)
					.header(HttpHeaders.CACHE_CONTROL, "no-store"));

			ClientIdMetadataDocumentResolver.Result result = resolver.resolve(clientId);

			assertThat(result.responseAttributes().cacheMaxAgeSeconds()).isEqualTo(-1);
			server.verify();
		}

		@Test
		void maxAge() throws Exception {
			URI clientId = new URI("https://example.com/client");

			server.expect(MockRestRequestMatchers.requestTo(clientId))
				.andRespond(MockRestResponseCreators.withSuccess(CLIENT_JSON, MediaType.APPLICATION_JSON)
					.header(HttpHeaders.CACHE_CONTROL, "max-age=100"));

			ClientIdMetadataDocumentResolver.Result result = resolver.resolve(clientId);

			assertThat(result.responseAttributes().cacheMaxAgeSeconds()).isEqualTo(100);
			server.verify();
		}

		@Test
		void maxAgeZero() throws Exception {
			URI clientId = new URI("https://example.com/client");

			server.expect(MockRestRequestMatchers.requestTo(clientId))
				.andRespond(MockRestResponseCreators.withSuccess(CLIENT_JSON, MediaType.APPLICATION_JSON)
					.header(HttpHeaders.CACHE_CONTROL, "max-age=0"));

			ClientIdMetadataDocumentResolver.Result result = resolver.resolve(clientId);

			assertThat(result.responseAttributes().cacheMaxAgeSeconds()).isEqualTo(-1);
			server.verify();
		}

		@Test
		void maxAgeTooLong() throws Exception {
			URI clientId = new URI("https://example.com/client");

			server.expect(MockRestRequestMatchers.requestTo(clientId))
				.andRespond(MockRestResponseCreators.withSuccess(CLIENT_JSON, MediaType.APPLICATION_JSON)
					.header(HttpHeaders.CACHE_CONTROL, "max-age=100000"));

			ClientIdMetadataDocumentResolver.Result result = resolver.resolve(clientId);

			assertThat(result.responseAttributes().cacheMaxAgeSeconds()).isEqualTo(86400);
			server.verify();
		}

		@Test
		void multipleDirectives() throws Exception {
			URI clientId = new URI("https://example.com/client");

			server.expect(MockRestRequestMatchers.requestTo(clientId))
				.andRespond(MockRestResponseCreators.withSuccess(CLIENT_JSON, MediaType.APPLICATION_JSON)
					.header(HttpHeaders.CACHE_CONTROL, "public, max-age=3600"));

			ClientIdMetadataDocumentResolver.Result result = resolver.resolve(clientId);

			assertThat(result.responseAttributes().cacheMaxAgeSeconds()).isEqualTo(3600);
			server.verify();
		}

		@Test
		void negative() throws Exception {
			URI clientId = new URI("https://example.com/client");

			server.expect(MockRestRequestMatchers.requestTo(clientId))
				.andRespond(MockRestResponseCreators.withSuccess(CLIENT_JSON, MediaType.APPLICATION_JSON)
					.header(HttpHeaders.CACHE_CONTROL, "max-age=-10"));

			ClientIdMetadataDocumentResolver.Result result = resolver.resolve(clientId);

			assertThat(result.responseAttributes().cacheMaxAgeSeconds()).isEqualTo(300);
			server.verify();
		}

		@Test
		void missingMaxAge() throws Exception {
			URI clientId = new URI("https://example.com/client");

			server.expect(MockRestRequestMatchers.requestTo(clientId))
				.andRespond(MockRestResponseCreators.withSuccess(CLIENT_JSON, MediaType.APPLICATION_JSON)
					.header(HttpHeaders.CACHE_CONTROL, "public"));

			ClientIdMetadataDocumentResolver.Result result = resolver.resolve(clientId);

			assertThat(result.responseAttributes().cacheMaxAgeSeconds()).isEqualTo(300);
			server.verify();
		}

	}

}

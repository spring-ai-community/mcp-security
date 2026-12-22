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
package org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.client.metadata;

import java.io.IOException;
import java.io.InputStream;

import org.jspecify.annotations.Nullable;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpRequest;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.client.ClientHttpRequestExecution;
import org.springframework.http.client.ClientHttpRequestInterceptor;
import org.springframework.http.client.ClientHttpResponse;
import org.springframework.util.Assert;

/**
 * Fails when reading a response body larger than a maximum size, after decompression.
 *
 * @author Daniel Garnier-Moiroux
 * @see <a href=
 * "https://www.ietf.org/archive/id/draft-ietf-oauth-client-id-metadata-document-03.html#section-10.11">OAuth
 * Client ID Metadata Document > 10.11. Maximum Response Size</a>
 */
public final class MaxResponseSizeInterceptor implements ClientHttpRequestInterceptor {

	private static final int DEFAULT_MAX_BYTES = 5 * 1024;

	private final int maxBytes;

	/**
	 * Limit responses to 5 kilobytes, as recommended for Client ID Metadata Documents.
	 */
	public MaxResponseSizeInterceptor() {
		this(DEFAULT_MAX_BYTES);
	}

	public MaxResponseSizeInterceptor(int maxBytes) {
		Assert.isTrue(maxBytes > 0, "maxBytes must be greater than 0");
		this.maxBytes = maxBytes;
	}

	@Override
	public ClientHttpResponse intercept(HttpRequest request, byte[] body, ClientHttpRequestExecution execution)
			throws IOException {
		return new LimitedResponse(execution.execute(request, body), this.maxBytes);
	}

	private static final class LimitedResponse implements ClientHttpResponse {

		private final ClientHttpResponse delegate;

		private final int maxBytes;

		private @Nullable InputStream body;

		private LimitedResponse(ClientHttpResponse delegate, int maxBytes) {
			this.delegate = delegate;
			this.maxBytes = maxBytes;
		}

		@Override
		public HttpStatusCode getStatusCode() throws IOException {
			return this.delegate.getStatusCode();
		}

		@Override
		public String getStatusText() throws IOException {
			return this.delegate.getStatusText();
		}

		@Override
		public HttpHeaders getHeaders() {
			return this.delegate.getHeaders();
		}

		@Override
		public InputStream getBody() throws IOException {
			if (this.body == null) {
				this.body = new LimitedInputStream(this.delegate.getBody(), this.maxBytes);
			}
			return this.body;
		}

		@Override
		public void close() {
			// Closing the response drains the body, which may be endless. Close the body
			// first, to stop reading.
			try {
				getBody().close();
			}
			catch (IOException ex) {
				// ignore
			}
			finally {
				this.delegate.close();
			}
		}

	}

	private static final class LimitedInputStream extends InputStream {

		private final InputStream delegate;

		private final int maxBytes;

		private long count = 0;

		private LimitedInputStream(InputStream delegate, int maxBytes) {
			this.delegate = delegate;
			this.maxBytes = maxBytes;
		}

		@Override
		public int read() throws IOException {
			int value = this.delegate.read();
			if (value != -1) {
				add(1);
			}
			return value;
		}

		@Override
		public int read(byte[] bytes, int offset, int length) throws IOException {
			int read = this.delegate.read(bytes, offset, length);
			if (read > 0) {
				add(read);
			}
			return read;
		}

		private void add(int read) throws IOException {
			this.count += read;
			if (this.count > this.maxBytes) {
				throw new IOException("Response body is larger than %s bytes".formatted(this.maxBytes));
			}
		}

		@Override
		public void close() throws IOException {
			this.delegate.close();
		}

	}

}

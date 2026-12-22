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

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import org.springframework.http.HttpRequest;
import org.springframework.http.client.ClientHttpRequestExecution;
import org.springframework.http.client.ClientHttpResponse;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIOException;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class MaxResponseSizeInterceptorTests {

	@Test
	void keepsFailingAfterLimitIsExceeded() throws IOException {
		ClientHttpResponse delegate = mock(ClientHttpResponse.class);
		when(delegate.getBody()).thenReturn(new ByteArrayInputStream(new byte[100]));
		ClientHttpRequestExecution execution = mock(ClientHttpRequestExecution.class);
		when(execution.execute(any(), any())).thenReturn(delegate);
		InputStream body = new MaxResponseSizeInterceptor(10).intercept(mock(HttpRequest.class), new byte[0], execution)
			.getBody();

		assertThat(body.read(new byte[8])).isEqualTo(8);
		assertThatIOException().isThrownBy(() -> body.read(new byte[20]));
		assertThatIOException().isThrownBy(body::read);
	}

	@ParameterizedTest
	@ValueSource(classes = { IOException.class, IllegalStateException.class })
	void closesResponseWhenClosingBodyFails(Class<? extends Throwable> exceptionType) throws IOException {
		InputStream body = mock(InputStream.class);
		doThrow(exceptionType).when(body).close();
		ClientHttpResponse delegate = mock(ClientHttpResponse.class);
		when(delegate.getBody()).thenReturn(body);
		ClientHttpRequestExecution execution = mock(ClientHttpRequestExecution.class);
		when(execution.execute(any(), any())).thenReturn(delegate);
		ClientHttpResponse response = new MaxResponseSizeInterceptor().intercept(mock(HttpRequest.class), new byte[0],
				execution);

		catchThrowable(response::close);

		verify(delegate).close();
	}

}

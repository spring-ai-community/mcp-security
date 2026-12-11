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

package org.springaicommunity.mcp.security.client.sync.oauth2;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.oauth2.client.ClientAuthorizationRequiredException;
import org.springframework.security.oauth2.core.OAuth2AuthorizationException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * @author Daniel Garnier-Moiroux
 */
class AuthorizationAttemptsFilterTests {

	private static final Instant NOW = Instant.parse("2026-12-09T10:00:00Z");

	private final MockHttpSession session = new MockHttpSession();

	private final AuthorizationAttemptsFilter filter = new AuthorizationAttemptsFilter(3);

	@BeforeEach
	void setUp() {
		this.filter.setClock(Clock.fixed(NOW, ZoneOffset.UTC));
	}

	@Test
	void stopsAfterMaxAttempts() {
		authorize("first");
		authorize("first");
		authorize("first");

		assertThatExceptionOfType(OAuth2AuthorizationException.class).isThrownBy(() -> doFilter("first"))
			.satisfies(ex -> assertThat(ex.getError().getErrorCode())
				.isEqualTo(AuthorizationAttemptsFilter.TOO_MANY_AUTHORIZATION_ATTEMPTS_ERROR_CODE))
			// Otherwise the redirect filter would find it and authorize again
			.withNoCause();
	}

	@Test
	void countsEachRegistrationSeparately() {
		authorize("first");
		authorize("second");
		authorize("third");
		authorize("fourth");
		authorize("first");
		authorize("first");

		assertThatExceptionOfType(OAuth2AuthorizationException.class).isThrownBy(() -> doFilter("first"));
		authorize("second");
	}

	@Test
	void startsAgainAfterWindow() {
		authorize("first");
		authorize("first");
		authorize("first");
		this.filter.setClock(Clock.fixed(NOW.plus(Duration.ofSeconds(61)), ZoneOffset.UTC));

		authorize("first");
	}

	@Test
	void customWindow() {
		this.filter.setWindow(Duration.ofMinutes(5));
		authorize("first");
		authorize("first");
		authorize("first");
		this.filter.setClock(Clock.fixed(NOW.plus(Duration.ofSeconds(61)), ZoneOffset.UTC));

		assertThatExceptionOfType(OAuth2AuthorizationException.class).isThrownBy(() -> doFilter("first"));
	}

	@Test
	void scopeStepUpsAreNotCounted() {
		authorize("first");
		authorize("first");
		for (int i = 0; i < 5; i++) {
			stepUp("first");
		}
		authorize("first");

		assertThatExceptionOfType(OAuth2AuthorizationException.class).isThrownBy(() -> doFilter("first"));
		// Cannot loop, so not blocked either
		stepUp("first");
	}

	@Test
	void findsWrappedException() {
		FilterChain chain = (request, response) -> {
			throw new ServletException(new RuntimeException(new ClientAuthorizationRequiredException("first")));
		};
		for (int i = 0; i < 3; i++) {
			assertThatExceptionOfType(ServletException.class).isThrownBy(() -> doFilter(chain));
		}

		assertThatExceptionOfType(OAuth2AuthorizationException.class).isThrownBy(() -> doFilter(chain));
	}

	@Test
	void otherExceptionsAreNotCounted() {
		FilterChain chain = (request, response) -> {
			throw new IllegalStateException("boom");
		};
		for (int i = 0; i < 5; i++) {
			assertThatExceptionOfType(IllegalStateException.class).isThrownBy(() -> doFilter(chain));
		}
		assertThat(this.session.getAttributeNames().hasMoreElements()).isFalse();
	}

	/**
	 * A request that needs authorization, and is let through to the redirect filter.
	 */
	private void authorize(String registrationId) {
		assertThatExceptionOfType(ClientAuthorizationRequiredException.class)
			.isThrownBy(() -> doFilter(registrationId));
	}

	private void stepUp(String registrationId) {
		assertThatExceptionOfType(ScopeStepUpAuthorizationRequiredException.class)
			.isThrownBy(() -> doFilter((request, response) -> {
				throw new ScopeStepUpAuthorizationRequiredException(registrationId);
			}));
	}

	private void doFilter(String registrationId) throws Exception {
		doFilter((request, response) -> {
			throw new ClientAuthorizationRequiredException(registrationId);
		});
	}

	private void doFilter(FilterChain chain) throws Exception {
		var request = new MockHttpServletRequest("GET", "/chat");
		request.setSession(this.session);
		this.filter.doFilter(request, new MockHttpServletResponse(), chain);
	}

}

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

import java.io.IOException;
import java.io.Serializable;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.springframework.security.oauth2.client.ClientAuthorizationRequiredException;
import org.springframework.security.oauth2.client.web.OAuth2AuthorizationRequestRedirectFilter;
import org.springframework.security.oauth2.core.OAuth2AuthorizationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.web.util.ThrowableAnalyzer;
import org.springframework.util.Assert;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Caps the number of authorizations of a client registration within a short window, to
 * prevent authorization loops. Must come after the
 * {@link OAuth2AuthorizationRequestRedirectFilter}.
 * <p>
 * Each {@link ClientAuthorizationRequiredException} is counted in the session, per client
 * registration. When the previous one is older than the window, the count starts again. A
 * {@link ScopeStepUpAuthorizationRequiredException} is not counted: it is only thrown
 * when new scopes were added to the registration, so it cannot loop. When the count
 * reaches the maximum, an {@link OAuth2AuthorizationException} is thrown instead, and the
 * user is not sent to the authorization server.
 * <p>
 * The session attributes are {@link Serializable}. When sessions are serialized with
 * Jackson, allow the types whose name starts with the name of this class.
 *
 * @author Daniel Garnier-Moiroux
 */
public final class AuthorizationAttemptsFilter extends OncePerRequestFilter {

	/**
	 * Error code of the {@link OAuth2AuthorizationException} thrown when the maximum
	 * number of authorizations is reached.
	 */
	public static final String TOO_MANY_AUTHORIZATION_ATTEMPTS_ERROR_CODE = "too_many_authorization_attempts";

	static final String ATTEMPTS_ATTR_NAME_PREFIX = AuthorizationAttemptsFilter.class.getName() + ".ATTEMPTS.";

	private static final Duration DEFAULT_WINDOW = Duration.ofSeconds(60);

	private static final Logger log = LoggerFactory.getLogger(AuthorizationAttemptsFilter.class);

	private final ThrowableAnalyzer throwableAnalyzer = new DefaultThrowableAnalyzer();

	private final int maxAttempts;

	private Duration window = DEFAULT_WINDOW;

	private Clock clock = Clock.systemUTC();

	public AuthorizationAttemptsFilter(int maxAttempts) {
		Assert.isTrue(maxAttempts > 0, "maxAttempts must be greater than 0");
		this.maxAttempts = maxAttempts;
	}

	@Override
	protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
			throws ServletException, IOException {
		try {
			filterChain.doFilter(request, response);
		}
		catch (ServletException | RuntimeException ex) {
			ClientAuthorizationRequiredException authzEx = (ClientAuthorizationRequiredException) this.throwableAnalyzer
				.getFirstThrowableOfType(ClientAuthorizationRequiredException.class,
						this.throwableAnalyzer.determineCauseChain(ex));
			if (authzEx == null || authzEx instanceof ScopeStepUpAuthorizationRequiredException) {
				// scope-step up are not counted, as a server may require different scopes
				// for different tools.
				throw ex;
			}
			countAttempt(request, authzEx.getClientRegistrationId());
			throw ex;
		}
	}

	/**
	 * Set how long after an authorization the next one for the same client registration
	 * still counts towards the maximum. Defaults to 60 seconds.
	 * @param window the window
	 */
	public void setWindow(Duration window) {
		Assert.notNull(window, "window cannot be null");
		Assert.isTrue(!window.isNegative(), "window cannot be negative");
		this.window = window;
	}

	public void setClock(Clock clock) {
		Assert.notNull(clock, "clock cannot be null");
		this.clock = clock;
	}

	private void countAttempt(HttpServletRequest request, String registrationId) {
		HttpSession session = request.getSession();
		String attrName = ATTEMPTS_ATTR_NAME_PREFIX + registrationId;
		Instant now = this.clock.instant();
		int previous = (session.getAttribute(attrName) instanceof Attempts attempts
				&& !attempts.lastAttemptAt().plus(this.window).isBefore(now)) ? attempts.count() : 0;
		if (previous >= this.maxAttempts) {
			log.warn(
					"Client registration [{}] already authorized {} times, not authorizing again for request [{}]. This may be an authorization loop.",
					registrationId, previous, request.getRequestURI());
			// No cause: the redirect filter would find the
			// ClientAuthorizationRequiredException and authorize again.
			throw new OAuth2AuthorizationException(new OAuth2Error(TOO_MANY_AUTHORIZATION_ATTEMPTS_ERROR_CODE,
					"Client registration [" + registrationId + "] authorized " + previous + " times", null));
		}
		session.setAttribute(attrName, new Attempts(previous + 1, now));
	}

	/**
	 * Number of authorizations of a client registration, the last one at
	 * {@code lastAttemptAt}.
	 */
	record Attempts(int count, Instant lastAttemptAt) implements Serializable {
	}

	/**
	 * Same as the one in {@link OAuth2AuthorizationRequestRedirectFilter}, so that both
	 * filters find the same {@link ClientAuthorizationRequiredException}.
	 */
	private static final class DefaultThrowableAnalyzer extends ThrowableAnalyzer {

		@Override
		protected void initExtractorMap() {
			super.initExtractorMap();
			registerExtractor(ServletException.class, (throwable) -> {
				ThrowableAnalyzer.verifyThrowableHierarchy(throwable, ServletException.class);
				return ((ServletException) throwable).getRootCause();
			});
		}

	}

}

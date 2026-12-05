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
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.Nullable;

import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.WebUtils;

/**
 * Carries the authorization retry history across Spring Security's saved-request
 * redirect. The browser receives an opaque lookup value and the history stays in the
 * session.
 */
public final class AuthorizationRetryFilter extends OncePerRequestFilter {

	private static final String RETRY_PARAMETER = "mcpAuthorizationRetry";

	private static final String RETRY_ATTRIBUTE = AuthorizationRetryFilter.class.getName() + ".RETRY";

	private static final String REGISTRATION_ATTRIBUTE = AuthorizationRetryFilter.class.getName() + ".REGISTRATION";

	/**
	 * Record a registration that requires reauthorization after an HTTP 401.
	 * @param request the current browser request
	 * @param registrationId the OAuth2 registration ID
	 * @return whether the registration can still be reauthorized
	 */
	public static boolean allowRetry(HttpServletRequest request, String registrationId) {
		if (request.getAttribute(RETRY_ATTRIBUTE) instanceof Retry retry
				&& retry.registrationIds().contains(registrationId)) {
			return false;
		}
		request.setAttribute(REGISTRATION_ATTRIBUTE, registrationId);
		return true;
	}

	/**
	 * Decorate the OAuth2 redirect filter's request cache.
	 * @param delegate the configured request cache
	 * @return the cache that records retry history when saving a request
	 */
	public static RequestCache requestCache(RequestCache delegate) {
		return new RetryRequestCache(delegate);
	}

	@Override
	protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
			throws ServletException, IOException {
		var query = request.getQueryString();
		var session = (query != null && query.contains(RETRY_PARAMETER + "=")) ? request.getSession(false) : null;
		if (session != null && query != null) {
			synchronized (WebUtils.getSessionMutex(session)) {
				if (session.getAttribute(RETRY_ATTRIBUTE) instanceof Retry retry
						&& retry.requestUri().equals(request.getRequestURI())
						&& Arrays.asList(query.split("&")).contains(RETRY_PARAMETER + "=" + retry.id())) {
					session.removeAttribute(RETRY_ATTRIBUTE);
					request.setAttribute(RETRY_ATTRIBUTE, retry);
				}
			}
		}
		chain.doFilter(request, response);
	}

	private record Retry(String id, String requestUri, Set<String> registrationIds) implements Serializable {
	}

	private record RetryRequestCache(RequestCache delegate) implements RequestCache {

		@Override
		public void saveRequest(HttpServletRequest request, HttpServletResponse response) {
			var registrationIds = new HashSet<String>();
			if (request.getAttribute(RETRY_ATTRIBUTE) instanceof Retry retry) {
				registrationIds.addAll(retry.registrationIds());
			}
			if (request.getAttribute(REGISTRATION_ATTRIBUTE) instanceof String registrationId) {
				registrationIds.add(registrationId);
			}
			if (registrationIds.isEmpty()) {
				this.delegate.saveRequest(request, response);
				return;
			}
			var retry = new Retry(UUID.randomUUID().toString(), request.getRequestURI(), Set.copyOf(registrationIds));
			this.delegate.saveRequest(new HttpServletRequestWrapper(request) {
				@Override
				public String getQueryString() {
					var query = super.getQueryString();
					return ((query != null && !query.isEmpty()) ? query + "&" : "") + RETRY_PARAMETER + "="
							+ retry.id();
				}
			}, response);
			var session = request.getSession(false);
			if (session != null) {
				session.setAttribute(RETRY_ATTRIBUTE, retry);
			}
		}

		@Override
		public @Nullable SavedRequest getRequest(HttpServletRequest request, HttpServletResponse response) {
			return this.delegate.getRequest(request, response);
		}

		@Override
		public @Nullable HttpServletRequest getMatchingRequest(HttpServletRequest request,
				HttpServletResponse response) {
			return this.delegate.getMatchingRequest(request, response);
		}

		@Override
		public void removeRequest(HttpServletRequest request, HttpServletResponse response) {
			this.delegate.removeRequest(request, response);
		}

	}

}

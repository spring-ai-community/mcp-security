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

package org.springaicommunity.mcp.security.server.session;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import org.jspecify.annotations.Nullable;

import org.springframework.util.Assert;

/**
 * In-memory implementation of {@link McpSessionBindingRepository}. Stores session
 * bindings in a {@code Map}.
 * <p>
 * It tracks session activity, and purges session bindings when the session has been
 * inactive for more than two days. This timeout must be longer than the idle timeout of
 * the MCP transport: a session that outlives its binding is no longer bound to a user.
 * <p>
 * <b>NOTE:</b> This is a simplified implementation that MAY be used in a production
 * environment. However, bindings are kept in local memory with no size limit: every new
 * session adds one, and it is only removed after the session timeout. It may not suit
 * deployments with many sessions, or horizontally-scaled deployments where sessions must
 * be shared between instances. The expectation is that the consuming application will
 * provide its own implementation of {@link McpSessionBindingRepository} that meets the
 * requirements of its deployment environment.
 *
 * @author Daniel Garnier-Moiroux
 */
public class InMemoryMcpSessionBindingRepository implements McpSessionBindingRepository {

	private final Map<String, SessionBinding> bindings = new ConcurrentHashMap<>();

	private Duration sessionTimeout = Duration.ofHours(48);

	@Override
	public @Nullable String findSessionBindingId(String sessionId) {
		SessionBinding binding = this.bindings.get(sessionId);
		if (binding == null) {
			return null;
		}

		if (isExpired(binding, Instant.now())) {
			this.bindings.remove(sessionId);
			return null;
		}

		binding.setLastAccessedTime(Instant.now());
		return binding.getUserId();
	}

	@Override
	public void bindSession(String sessionId, String sessionBindingId) throws InvalidMcpSessionBindingException {
		Assert.notNull(sessionId, "sessionId cannot be null");
		Assert.notNull(sessionBindingId, "userId cannot be null");

		cleanUpExpiredSessions();

		// This should NEVER happen, as you should only ever bind user ID to new sessions
		SessionBinding existing = this.bindings.putIfAbsent(sessionId,
				new SessionBinding(sessionBindingId, Instant.now()));
		if (existing != null) {
			throw new InvalidMcpSessionBindingException("Session binding already exists for session ID: " + sessionId);
		}
	}

	/**
	 * Sets the session timeout duration. Defaults to 2 days. Should be at least twice the
	 * idle timeout of the MCP transport, so that bindings outlive their sessions.
	 * @param sessionTimeout the session timeout
	 */
	public void setSessionTimeout(Duration sessionTimeout) {
		this.sessionTimeout = sessionTimeout;
	}

	private void cleanUpExpiredSessions() {
		Instant now = Instant.now();
		this.bindings.entrySet().removeIf(entry -> isExpired(entry.getValue(), now));
	}

	private boolean isExpired(SessionBinding binding, Instant now) {
		return now.isAfter(binding.getLastAccessedTime().plus(this.sessionTimeout));
	}

	private static final class SessionBinding {

		private final String userId;

		private volatile Instant lastAccessedTime;

		private SessionBinding(String userId, Instant lastAccessedTime) {
			this.userId = userId;
			this.lastAccessedTime = lastAccessedTime;
		}

		public String getUserId() {
			return this.userId;
		}

		public Instant getLastAccessedTime() {
			return this.lastAccessedTime;
		}

		public void setLastAccessedTime(Instant lastAccessedTime) {
			this.lastAccessedTime = lastAccessedTime;
		}

	}

}

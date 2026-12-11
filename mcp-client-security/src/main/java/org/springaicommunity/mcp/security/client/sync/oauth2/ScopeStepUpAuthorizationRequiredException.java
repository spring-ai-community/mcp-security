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

import java.io.Serial;

import org.springframework.security.oauth2.client.ClientAuthorizationRequiredException;

/**
 * Thrown when new scopes were added to a client registration, after an
 * {@code insufficient_scope} error, and the user must authorize the client again. Not
 * counted by the {@link AuthorizationAttemptsFilter}.
 *
 * @author Daniel Garnier-Moiroux
 */
public class ScopeStepUpAuthorizationRequiredException extends ClientAuthorizationRequiredException {

	@Serial
	private static final long serialVersionUID = 3925552052978382784L;

	public ScopeStepUpAuthorizationRequiredException(String clientRegistrationId) {
		super(clientRegistrationId);
	}

}

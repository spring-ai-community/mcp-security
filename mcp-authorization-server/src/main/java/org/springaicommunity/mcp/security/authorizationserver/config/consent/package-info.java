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

/**
 * Tracks user consent for issuing tokens. This is required in MCP because:
 * <ul>
 * <li>Since clients are dynamically registered ahead of time, unknown clients may be
 * registered with the server, and we want to make them visible to end-users.</li>
 * <li>Spring Authorization Server does not support "consent required" + "no scopes". In
 * MCP, it's not uncommon to have no scopes requested.</li>
 * </ul>
 * <p>
 * To make this possible, we publish our own consent page which differentiates between
 * "approved with no scopes" vs "consent denied". We also bind the consent to a client's
 * {@code redirect_uri}.
 * @see <a href="https://github.com/spring-projects/spring-security/issues/18565">Spring
 * Security #18565</a>
 */

@NullMarked
package org.springaicommunity.mcp.security.authorizationserver.config.consent;

import org.jspecify.annotations.NullMarked;

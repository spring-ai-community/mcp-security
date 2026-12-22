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

package org.springaicommunity.mcp.security.conformance.modern.client;

import java.util.Map;

import org.jspecify.annotations.Nullable;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

import org.springframework.util.Assert;
import org.springframework.util.StringUtils;

/**
 * The scenario data the suite passes as JSON in {@code MCP_CONFORMANCE_CONTEXT}. Empty
 * when the suite passes none.
 */
public class ConformanceContext {

	private final Map<String, Object> values;

	public ConformanceContext(@Nullable String json) {
		this.values = StringUtils.hasText(json)
				? JsonMapper.shared().readValue(json, new TypeReference<Map<String, Object>>() {
				}) : Map.of();
	}

	public String required(String key) {
		Assert.state(this.values.get(key) instanceof String, () -> "MCP_CONFORMANCE_CONTEXT has no " + key);
		return (String) this.values.get(key);
	}

}

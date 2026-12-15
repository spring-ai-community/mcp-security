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

package org.springaicommunity.mcp.security.client.sync.config;

import org.jspecify.annotations.Nullable;

import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.util.Assert;

/**
 * Default settings of {@link McpClientOAuth2Configurer}, used when they are not set on
 * the configurer. Register as a bean or as an {@link HttpSecurity} shared object.
 *
 * @author Daniel Garnier-Moiroux
 */
public final class McpClientOAuth2Settings {

	private final boolean cimdEnabled;

	private final @Nullable String baseUrl;

	private McpClientOAuth2Settings(Builder builder) {
		this.cimdEnabled = builder.cimdEnabled;
		this.baseUrl = builder.baseUrl;
	}

	/**
	 * Whether Client ID Metadata Document support is enabled. Defaults to {@code true}.
	 * @return {@code true} if CIMD is enabled
	 * @see McpClientOAuth2Configurer#cimd(boolean)
	 */
	public boolean isCimdEnabled() {
		return this.cimdEnabled;
	}

	/**
	 * The base URL of the application, or {@code null} to use the URL of the current
	 * request.
	 * @return the base URL
	 * @see McpClientOAuth2Configurer#baseUrl(String)
	 */
	public @Nullable String getBaseUrl() {
		return this.baseUrl;
	}

	public static Builder builder() {
		return new Builder();
	}

	public static final class Builder {

		private boolean cimdEnabled = true;

		private @Nullable String baseUrl;

		private Builder() {
		}

		/**
		 * Enable Client ID Metadata Document support.
		 * @param cimdEnabled CIMD enabled if true, disabled otherwise
		 * @return the {@link Builder} for further configuration
		 */
		public Builder cimdEnabled(boolean cimdEnabled) {
			this.cimdEnabled = cimdEnabled;
			return this;
		}

		/**
		 * Set the base URL of the application.
		 * @param baseUrl the base URL of the application
		 * @return the {@link Builder} for further configuration
		 */
		public Builder baseUrl(String baseUrl) {
			Assert.hasText(baseUrl, "baseUrl cannot be empty");
			this.baseUrl = baseUrl;
			return this;
		}

		public McpClientOAuth2Settings build() {
			return new McpClientOAuth2Settings(this);
		}

	}

}

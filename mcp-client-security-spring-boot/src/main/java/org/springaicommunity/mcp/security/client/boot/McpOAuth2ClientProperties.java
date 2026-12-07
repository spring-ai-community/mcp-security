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

package org.springaicommunity.mcp.security.client.boot;

import org.jspecify.annotations.Nullable;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Configuration properties for MCP OAuth2 Client.
 *
 * @author Daniel Garnier-Moiroux
 */
@ConfigurationProperties(McpOAuth2ClientProperties.CONFIG_PREFIX)
public class McpOAuth2ClientProperties {

	public static final String CONFIG_PREFIX = "spring.ai.mcp.client.authorization";

	/**
	 * Whether to allow MCP servers and authorization servers on loopback addresses, such
	 * as localhost, 127.0.0.1 and [::1]. For development only.
	 */
	private boolean allowLoopbackAddresses = false;

	/**
	 * Base URL of the application, for example https://app.example.com. Used for the
	 * redirect URI of registered clients and for the client_id when using CIMD. Defaults
	 * to the base URL of the current request.
	 */
	private @Nullable String baseUrl;

	private DynamicClientRegistration dynamicClientRegistration = new DynamicClientRegistration();

	private Cimd cimd = new Cimd();

	private Anonymous anonymous = new Anonymous();

	public boolean isAllowLoopbackAddresses() {
		return allowLoopbackAddresses;
	}

	public void setAllowLoopbackAddresses(boolean allowLoopbackAddresses) {
		this.allowLoopbackAddresses = allowLoopbackAddresses;
	}

	public @Nullable String getBaseUrl() {
		return baseUrl;
	}

	public void setBaseUrl(@Nullable String baseUrl) {
		this.baseUrl = baseUrl;
	}

	public DynamicClientRegistration getDynamicClientRegistration() {
		return dynamicClientRegistration;
	}

	public void setDynamicClientRegistration(DynamicClientRegistration dynamicClientRegistration) {
		this.dynamicClientRegistration = dynamicClientRegistration;
	}

	public Cimd getCimd() {
		return cimd;
	}

	public void setCimd(Cimd cimd) {
		this.cimd = cimd;
	}

	public Anonymous getAnonymous() {
		return anonymous;
	}

	public void setAnonymous(Anonymous anonymous) {
		this.anonymous = anonymous;
	}

	/**
	 * Dynamic Client Registration (DCR) configuration.
	 */
	public static class DynamicClientRegistration {

		/**
		 * Whether to register clients with Dynamic Client Registration (DCR). When CIMD
		 * is also enabled, CIMD is tried first.
		 */
		private boolean enabled = false;

		public boolean isEnabled() {
			return enabled;
		}

		public void setEnabled(boolean enabled) {
			this.enabled = enabled;
		}

	}

	/**
	 * Client ID Metadata Document (CIMD) configuration.
	 */
	public static class Cimd {

		/**
		 * Whether to register clients with Client ID Metadata Documents (CIMD). When both
		 * CIMD and DCR are disabled, declare a single client registration under
		 * spring.security.oauth2.client.registration, or provide your own
		 * OAuth2HttpClientTransportCustomizer or OAuth2HttpClientMcpTransportCustomizer
		 * bean.
		 */
		private boolean enabled = true;

		public boolean isEnabled() {
			return enabled;
		}

		public void setEnabled(boolean enabled) {
			this.enabled = enabled;
		}

	}

	/**
	 * Support for anonymous users.
	 */
	public static class Anonymous {

		/**
		 * Whether to support anonymous users, by storing tokens in the HTTP session
		 * instead of by principal name. MCP clients then only get tokens during a servlet
		 * request.
		 */
		private boolean enabled = false;

		public boolean isEnabled() {
			return enabled;
		}

		public void setEnabled(boolean enabled) {
			this.enabled = enabled;
		}

	}

}

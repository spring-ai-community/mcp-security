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

package org.springaicommunity.mcp.security.authorizationserver.boot;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.security.oauth2.server.authorization.autoconfigure.servlet.OAuth2AuthorizationServerProperties;

/**
 * @author Daniel Garnier-Moiroux
 */
@ConfigurationProperties(value = McpOAuth2AuthorizationServerProperties.CONFIG_PREFIX)
class McpOAuth2AuthorizationServerProperties {

	public static final String CONFIG_PREFIX = "spring.ai.mcp.authorizationserver";

	private DynamicClientRegistration dynamicClientRegistration = new DynamicClientRegistration();

	private Cimd cimd = new Cimd();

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

	public static class Cimd {

		/**
		 * Enable support for Client ID Metadata Documents.
		 */
		private boolean enabled = false;

		/**
		 * Whether to allow client ID URLs on loopback addresses, such as
		 * http://localhost. For development purposes. Loopback redirect URIs are always
		 * allowed.
		 */
		private boolean allowLoopbackAddresses = false;

		public boolean isEnabled() {
			return enabled;
		}

		public void setEnabled(boolean enabled) {
			this.enabled = enabled;
		}

		public boolean isAllowLoopbackAddresses() {
			return allowLoopbackAddresses;
		}

		public void setAllowLoopbackAddresses(boolean allowLoopbackAddresses) {
			this.allowLoopbackAddresses = allowLoopbackAddresses;
		}

	}

	public static class DynamicClientRegistration {

		/**
		 * Enable dynamic client registration.
		 */
		private boolean enabled = true;

		/**
		 * Token settings for dynamically registered clients.
		 */
		private OAuth2AuthorizationServerProperties.Token token = new OAuth2AuthorizationServerProperties.Token();

		public boolean isEnabled() {
			return enabled;
		}

		public void setEnabled(boolean enabled) {
			this.enabled = enabled;
		}

		public OAuth2AuthorizationServerProperties.Token getToken() {
			return token;
		}

		public void setToken(OAuth2AuthorizationServerProperties.Token token) {
			this.token = token;
		}

	}

}

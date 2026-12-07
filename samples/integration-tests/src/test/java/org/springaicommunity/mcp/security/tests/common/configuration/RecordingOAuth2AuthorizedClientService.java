package org.springaicommunity.mcp.security.tests.common.configuration;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import org.jspecify.annotations.Nullable;

import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.InMemoryOAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;

/**
 * Stores authorized clients by principal name, and records the last one saved for each
 * registration, so tests can inspect the tokens obtained by the client.
 */
public class RecordingOAuth2AuthorizedClientService implements OAuth2AuthorizedClientService {

	private final OAuth2AuthorizedClientService delegate;

	private final Map<String, OAuth2AuthorizedClient> savedClients = new ConcurrentHashMap<>();

	public RecordingOAuth2AuthorizedClientService(ClientRegistrationRepository clientRegistrationRepository) {
		this.delegate = new InMemoryOAuth2AuthorizedClientService(clientRegistrationRepository);
	}

	@Override
	public <T extends OAuth2AuthorizedClient> @Nullable T loadAuthorizedClient(String clientRegistrationId,
			String principalName) {
		return this.delegate.loadAuthorizedClient(clientRegistrationId, principalName);
	}

	@Override
	public void saveAuthorizedClient(OAuth2AuthorizedClient authorizedClient, Authentication principal) {
		this.savedClients.put(authorizedClient.getClientRegistration().getRegistrationId(), authorizedClient);
		this.delegate.saveAuthorizedClient(authorizedClient, principal);
	}

	@Override
	public void removeAuthorizedClient(String clientRegistrationId, String principalName) {
		this.delegate.removeAuthorizedClient(clientRegistrationId, principalName);
	}

	public @Nullable OAuth2AuthorizedClient get(String registrationId) {
		return this.savedClients.get(registrationId);
	}

	public void clear() {
		this.savedClients.clear();
	}

}

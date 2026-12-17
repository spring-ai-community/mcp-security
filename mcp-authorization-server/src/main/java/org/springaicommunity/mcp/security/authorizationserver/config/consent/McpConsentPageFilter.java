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

package org.springaicommunity.mcp.security.authorizationserver.config.consent;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.Nullable;

import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.authentication.AuthenticationTrustResolver;
import org.springframework.security.authentication.AuthenticationTrustResolverImpl;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsent;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.UriComponentsBuilder;

/**
 * Renders the consent page, at {@link #CONSENT_PAGE_URI}.
 * <p>
 * The page shows the client, the redirect host, the target resources and the requested
 * scopes. Approving posts {@link McpConsentPageFilter#CONSENT_APPROVED_PARAMETER}, which
 * is required even when no scopes are requested. Cancelling denies the request.
 *
 * @author Daniel Garnier-Moiroux
 */
public class McpConsentPageFilter extends OncePerRequestFilter {

	/**
	 * Parameter that the consent page posts when the user approves the authorization
	 * request. A custom consent page must send it with the value {@code true}, otherwise
	 * the request is denied.
	 */
	public static final String CONSENT_APPROVED_PARAMETER = "consent_approved";

	public static final String CONSENT_PAGE_URI = "/oauth2/consent";

	public static final RequestMatcher REQUEST_MATCHER = PathPatternRequestMatcher.withDefaults()
		.matcher(HttpMethod.GET, CONSENT_PAGE_URI);

	private static final OAuth2TokenType STATE_TOKEN_TYPE = new OAuth2TokenType(OAuth2ParameterNames.STATE);

	private final RegisteredClientRepository registeredClientRepository;

	private final OAuth2AuthorizationService authorizationService;

	private final OAuth2AuthorizationConsentService authorizationConsentService;

	private final AuthenticationTrustResolver trustResolver = new AuthenticationTrustResolverImpl();

	public McpConsentPageFilter(RegisteredClientRepository registeredClientRepository,
			OAuth2AuthorizationService authorizationService,
			OAuth2AuthorizationConsentService authorizationConsentService) {
		this.registeredClientRepository = registeredClientRepository;
		this.authorizationService = authorizationService;
		this.authorizationConsentService = authorizationConsentService;
	}

	@Override
	protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
			throws ServletException, IOException {
		if (!REQUEST_MATCHER.matches(request)) {
			filterChain.doFilter(request, response);
			return;
		}
		ConsentDetails details = resolveDetails(request);
		if (details == null) {
			response.sendError(HttpStatus.BAD_REQUEST.value(), "Invalid consent request");
			return;
		}
		response.setStatus(HttpStatus.OK.value());
		response.setContentType(MediaType.TEXT_HTML_VALUE);
		response.setCharacterEncoding(StandardCharsets.UTF_8.name());
		response.setHeader("Cache-Control", "no-store");
		response.getWriter().write(render(request, details));
	}

	private @Nullable ConsentDetails resolveDetails(HttpServletRequest request) {
		Authentication principal = SecurityContextHolder.getContextHolderStrategy().getContext().getAuthentication();
		String clientId = request.getParameter(OAuth2ParameterNames.CLIENT_ID);
		String state = request.getParameter(OAuth2ParameterNames.STATE);
		if (principal == null || !this.trustResolver.isAuthenticated(principal) || clientId == null || state == null) {
			return null;
		}
		OAuth2Authorization authorization = this.authorizationService.findByToken(state, STATE_TOKEN_TYPE);
		RegisteredClient registeredClient = this.registeredClientRepository.findByClientId(clientId);
		if (authorization == null || registeredClient == null
				|| !registeredClient.getId().equals(authorization.getRegisteredClientId())
				|| !principal.getName().equals(authorization.getPrincipalName())) {
			return null;
		}
		OAuth2AuthorizationRequest authorizationRequest = authorization
			.getAttribute(OAuth2AuthorizationRequest.class.getName());
		if (authorizationRequest == null) {
			return null;
		}
		McpRedirectTarget redirectTarget = McpRedirectTarget.of(authorizationRequest, registeredClient);
		if (redirectTarget == null) {
			return null;
		}
		OAuth2AuthorizationConsent consent = this.authorizationConsentService.findById(registeredClient.getId(),
				principal.getName());
		Set<String> previouslyApproved = (consent != null) ? consent.getScopes() : Set.of();
		Set<String> requested = authorizationRequest.getScopes();
		Set<String> toApprove = new LinkedHashSet<>();
		Set<String> alreadyApproved = new LinkedHashSet<>();
		for (String scope : requested) {
			if (OidcScopes.OPENID.equals(scope)) {
				continue;
			}
			(previouslyApproved.contains(scope) ? alreadyApproved : toApprove).add(scope);
		}
		return new ConsentDetails(principal.getName(), registeredClient, state,
				authorizationEndpointPath(authorizationRequest), redirectTarget, toApprove, alreadyApproved,
				requested.contains(OidcScopes.OPENID),
				resources(authorizationRequest.getAdditionalParameters().get("resource")));
	}

	private static List<String> resources(@Nullable Object resource) {
		if (resource instanceof String value) {
			return List.of(value);
		}
		if (resource instanceof String[] values) {
			return List.of(values);
		}
		if (resource instanceof Collection<?> values) {
			return values.stream().map(String::valueOf).toList();
		}
		return List.of();
	}

	private String render(HttpServletRequest request, ConsentDetails details) {
		RegisteredClient client = details.registeredClient();
		McpRedirectTarget redirectTarget = details.redirectTarget();
		String hiddenInputs = renderHiddenInput(OAuth2ParameterNames.CLIENT_ID, client.getClientId())
				+ renderHiddenInput(OAuth2ParameterNames.STATE, details.state());
		String approveHiddenInputs = hiddenInputs + renderHiddenInput(CONSENT_APPROVED_PARAMETER, "true")
				+ (details.openid() ? renderHiddenInput(OAuth2ParameterNames.SCOPE, OidcScopes.OPENID) : "");
		return HtmlTemplates.fromTemplate(CONSENT_PAGE_TEMPLATE)
			.withRawHtml("contextPath", request.getContextPath())
			.withValue("action", details.authorizationEndpointPath())
			.withValue("clientName", client.getClientName())
			.withValue("principalName", details.principalName())
			.withValue("clientId", client.getClientId())
			.withValue("redirectHost", redirectTarget.host())
			.withValue("redirectUri", redirectTarget.uri())
			.withRawHtml("resources", renderResources(details.resources()))
			.withRawHtml("loopbackWarning", redirectTarget.isLoopback() ? renderLoopbackWarning(redirectTarget) : "")
			.withRawHtml("approveHiddenInputs", approveHiddenInputs)
			.withRawHtml("scopes", renderScopes(details))
			.withRawHtml("cancelHiddenInputs", hiddenInputs)
			.render();
	}

	private static String renderResources(List<String> resources) {
		if (resources.isEmpty()) {
			return "";
		}
		StringBuilder values = new StringBuilder();
		for (String resource : resources) {
			values.append(HtmlTemplates.fromTemplate(CODE_TEMPLATE).withValue("value", resource).render());
		}
		return HtmlTemplates.fromTemplate(RESOURCES_ROW_TEMPLATE).withRawHtml("resources", values.toString()).render();
	}

	private static String renderLoopbackWarning(McpRedirectTarget redirectTarget) {
		return HtmlTemplates.fromTemplate(LOOPBACK_WARNING_TEMPLATE)
			.withValue("redirectHost", redirectTarget.host())
			.render();
	}

	private static String renderScopes(ConsentDetails details) {
		StringBuilder scopes = new StringBuilder();
		if (!details.scopesToApprove().isEmpty()) {
			scopes.append(renderScopeGroup(REQUESTED_SCOPES_TITLE, details.scopesToApprove(), SCOPE_TEMPLATE));
		}
		if (!details.scopesAlreadyApproved().isEmpty()) {
			scopes.append(
					renderScopeGroup(APPROVED_SCOPES_TITLE, details.scopesAlreadyApproved(), APPROVED_SCOPE_TEMPLATE));
		}
		return scopes.toString();
	}

	private static String renderScopeGroup(String title, Collection<String> scopes, String scopeTemplate) {
		StringBuilder items = new StringBuilder();
		for (String scope : scopes) {
			items.append(HtmlTemplates.fromTemplate(scopeTemplate).withValue("scope", scope).render());
		}
		return HtmlTemplates.fromTemplate(SCOPE_GROUP_TEMPLATE)
			.withValue("title", title)
			.withRawHtml("scopes", items.toString())
			.render();
	}

	private static String renderHiddenInput(String name, String value) {
		return HtmlTemplates.fromTemplate(HIDDEN_HTML_INPUT_TEMPLATE)
			.withValue("name", name)
			.withValue("value", value)
			.render();
	}

	/**
	 * The path of the endpoint that received the authorization request, including the
	 * context path and the issuer path, if any.
	 */
	private static String authorizationEndpointPath(OAuth2AuthorizationRequest authorizationRequest) {
		String path = UriComponentsBuilder.fromUriString(authorizationRequest.getAuthorizationUri()).build().getPath();
		return (path != null) ? path : authorizationRequest.getAuthorizationUri();
	}

	private record ConsentDetails(String principalName, RegisteredClient registeredClient, String state,
			String authorizationEndpointPath, McpRedirectTarget redirectTarget, Set<String> scopesToApprove,
			Set<String> scopesAlreadyApproved, boolean openid, List<String> resources) {
	}

	private static final String CONSENT_PAGE_TEMPLATE = """
			<!DOCTYPE html>
			<html lang="en">
			  <head>
			    <meta charset="utf-8">
			    <meta name="viewport" content="width=device-width, initial-scale=1, shrink-to-fit=no">
			    <title>Consent required</title>
			    <link href="{{contextPath}}/default-ui.css" rel="stylesheet" />
			    <style>
			.consent-form {
			    max-width: 480px;
			    padding: 0 15px 15px 15px;
			    margin: 0 auto 2rem auto;
			    box-sizing: border-box;
			}
			.consent-form td {
			    overflow-wrap: anywhere;
			}
			.consent-form form + form {
			    margin-top: 0.5rem;
			}
			.consent-scopes {
			    border: none;
			    padding: 0;
			    margin: 2rem 0;
			}
			.consent-scopes legend {
			    padding: 0;
			    margin-bottom: 0.5rem;
			    font-size: 1.25rem;
			    font-weight: 500;
			}
			.consent-scopes p {
			    margin: 0.5rem 0;
			}
			    </style>
			  </head>
			  <body>
			    <div class="content">
			      <div class="consent-form">
			        <h2>Consent required</h2>
			        <p><strong>{{clientName}}</strong> wants to access your account <strong>{{principalName}}</strong>.</p>
			        <table class="table-striped">
			          <tr><td>Client ID</td><td><code>{{clientId}}</code></td></tr>
			          <tr><td>Redirects to</td><td><strong id="redirect-host">{{redirectHost}}</strong><br><code>{{redirectUri}}</code></td></tr>
			{{resources}}
			        </table>
			{{loopbackWarning}}
			        <form name="consent_form" method="post" action="{{action}}">
			{{approveHiddenInputs}}
			{{scopes}}
			          <button id="submit-consent" type="submit" class="primary">Approve</button>
			        </form>
			        <form name="cancel_form" method="post" action="{{action}}">
			{{cancelHiddenInputs}}
			          <button id="cancel-consent" type="submit">Cancel</button>
			        </form>
			        <p><small>If you do not approve, click Cancel. No information will be shared with the application.</small></p>
			      </div>
			    </div>
			  </body>
			</html>""";

	private static final String RESOURCES_ROW_TEMPLATE = """
			<tr><td>Access requested for</td><td>{{resources}}</td></tr>
			""";

	private static final String CODE_TEMPLATE = """
			<code>{{value}}</code><br>""";

	private static final String LOOPBACK_WARNING_TEMPLATE = """
			<div class="alert alert-danger" role="alert" id="loopback-warning">This application redirects to your own device ({{redirectHost}}). Any application running on your device could receive the authorization. Only approve if you started this sign-in yourself.</div>
			""";

	private static final String REQUESTED_SCOPES_TITLE = "The application requests the following permissions";

	private static final String APPROVED_SCOPES_TITLE = "You have already granted the following permissions";

	private static final String SCOPE_GROUP_TEMPLATE = """
			          <fieldset class="consent-scopes">
			            <legend>{{title}}</legend>
			{{scopes}}
			          </fieldset>
			""";

	private static final String SCOPE_TEMPLATE = """
			          <p><input type="checkbox" name="scope" value="{{scope}}" id="{{scope}}"> <label for="{{scope}}">{{scope}}</label></p>
			""";

	private static final String APPROVED_SCOPE_TEMPLATE = """
			          <p><input type="checkbox" id="{{scope}}" checked disabled> <label for="{{scope}}">{{scope}}</label></p>
			""";

	private static final String HIDDEN_HTML_INPUT_TEMPLATE = """
			          <input name="{{name}}" type="hidden" value="{{value}}" />
			""";

}

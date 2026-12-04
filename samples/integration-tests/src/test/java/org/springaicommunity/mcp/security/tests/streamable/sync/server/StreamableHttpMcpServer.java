package org.springaicommunity.mcp.security.tests.streamable.sync.server;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

import org.springaicommunity.mcp.security.server.boot.McpServerRequestStateAutoConfiguration;
import org.springaicommunity.mcp.security.tests.AllowAllCorsConfigurationSource;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.CsrfConfigurer;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.servlet.function.RouterFunction;
import org.springframework.web.servlet.function.RouterFunctions;
import org.springframework.web.servlet.function.ServerResponse;
import static org.springaicommunity.mcp.security.server.config.McpServerOAuth2Configurer.mcpServerOAuth2;

/**
 * MCP server secured with OAuth2.
 * <p>
 * For tests, {@code POST /revoke-tokens} revokes every access token the server has
 * accepted so far: requests that carry them are rejected with HTTP 401
 * {@code invalid_token}, like an authorization server revoking the tokens. Tokens issued
 * afterwards are accepted. JWTs are validated locally, so this cannot be done on the
 * authorization server.
 * <p>
 * {@code POST /reject-all-tokens} makes the server reject every access token, including
 * tokens issued afterwards, with HTTP 401 {@code invalid_token}.
 * <p>
 * {@code POST /reset-token-management-token-management} undoes both: every valid token is
 * accepted again.
 * <p>
 * Only this class file is copied to the MCP server's classpath: use lambdas, not nested
 * or anonymous classes.
 */
@Configuration
@EnableWebSecurity
@Import({ GreeterTool.class, RequestStateTool.class })
// The MCP server gets the classes of mcp-server-security-spring-boot, not the jar and its
// AutoConfiguration.imports: import the auto-configuration explicitly
@ImportAutoConfiguration(McpServerRequestStateAutoConfiguration.class)
public class StreamableHttpMcpServer {

	private final Set<String> acceptedTokens = ConcurrentHashMap.newKeySet();

	private final Set<String> revokedTokens = ConcurrentHashMap.newKeySet();

	private final AtomicBoolean rejectAll = new AtomicBoolean(false);

	@Bean
	SecurityFilterChain securityFilterChain(HttpSecurity http,
			@Value("${spring.security.oauth2.resourceserver.jwt.issuer-uri}") String issuerUrl,
			@Value("${mcp.server.validate-audience-claim:false}") boolean validateAudienceClaim,
			@Value("${mcp.server.bind-session:false}") boolean bindSession) {
		return http //
			.authorizeHttpRequests(auth -> {
				auth.requestMatchers("/revoke-tokens").permitAll();
				auth.requestMatchers("/reject-all-tokens").permitAll();
				auth.requestMatchers("/reset-token-management").permitAll();
				auth.anyRequest().authenticated();
			})
			.with(mcpServerOAuth2(), (mcpAuthorization) -> {
				mcpAuthorization.authorizationServer(issuerUrl);
				mcpAuthorization.jwtDecoder(revocableJwtDecoder(issuerUrl));
				mcpAuthorization.validateAudienceClaim(validateAudienceClaim);
				mcpAuthorization.resourcePath("/mcp");
				if (bindSession) {
					mcpAuthorization.sessionBinding(Customizer.withDefaults());
				}
			})
			// MCP inspector
			.cors(cors -> cors.configurationSource(new AllowAllCorsConfigurationSource()))
			.csrf(CsrfConfigurer::disable)
			.build();
	}

	@Bean
	RouterFunction<ServerResponse> revokeTokens() {
		return RouterFunctions.route().POST("/revoke-tokens", request -> {
			this.revokedTokens.addAll(this.acceptedTokens);
			return ServerResponse.noContent().build();
		}).build();
	}

	@Bean
	RouterFunction<ServerResponse> rejectAllTokens() {
		return RouterFunctions.route().POST("/reject-all-tokens", request -> {
			this.rejectAll.set(true);
			return ServerResponse.noContent().build();
		}).build();
	}

	@Bean
	RouterFunction<ServerResponse> resetTokenManagement() {
		return RouterFunctions.route().POST("/reset-token-management", request -> {
			this.rejectAll.set(false);
			this.revokedTokens.clear();
			this.acceptedTokens.clear();
			return ServerResponse.noContent().build();
		}).build();
	}

	private JwtDecoder revocableJwtDecoder(String issuerUrl) {
		OAuth2TokenValidator<Jwt> notRevoked = jwt -> {
			if (this.rejectAll.get()) {
				return OAuth2TokenValidatorResult
					.failure(new OAuth2Error(OAuth2ErrorCodes.INVALID_TOKEN, "All access tokens are rejected", null));
			}
			if (this.revokedTokens.contains(jwt.getTokenValue())) {
				return OAuth2TokenValidatorResult
					.failure(new OAuth2Error(OAuth2ErrorCodes.INVALID_TOKEN, "The access token was revoked", null));
			}
			this.acceptedTokens.add(jwt.getTokenValue());
			return OAuth2TokenValidatorResult.success();
		};
		var decoder = NimbusJwtDecoder.withIssuerLocation(issuerUrl).build();
		decoder.setJwtValidator(
				new DelegatingOAuth2TokenValidator<>(JwtValidators.createDefaultWithIssuer(issuerUrl), notRevoked));
		return decoder;
	}

}

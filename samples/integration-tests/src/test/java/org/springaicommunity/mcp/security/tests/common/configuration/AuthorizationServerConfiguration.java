package org.springaicommunity.mcp.security.tests.common.configuration;

import org.springaicommunity.mcp.security.authorizationserver.config.McpAuthorizationServerConfigurer;
import org.springaicommunity.mcp.security.common.url.UrlValidator;
import org.springaicommunity.mcp.security.tests.AllowAllCorsConfigurationSource;
import org.springaicommunity.mcp.security.tests.common.server.AuthorizationServer;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.experimental.boot.server.exec.CommonsExecWebServerFactoryBean;
import org.springframework.experimental.boot.test.context.DynamicPortUrl;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.DelegatingRegisteredClientRepository;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.McpDefaultJwtCustomizer;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.client.metadata.ClientMetadataValidator;
import org.springframework.security.oauth2.server.authorization.mcp.token.ResourceIdentifierAudienceTokenCustomizer;
import static org.springaicommunity.mcp.security.tests.common.configuration.AuthorizationServerConfiguration.ORDER;
import static org.springframework.experimental.boot.server.exec.MavenClasspathEntry.springBootStarter;

@Configuration
@Order(ORDER)
public class AuthorizationServerConfiguration {

	public final static int ORDER = McpServerConfiguration.ORDER - 1;

	@Bean
	@DynamicPortUrl(name = "authorization.server.url")
	static CommonsExecWebServerFactoryBean authorizationServer() {
		// The properties file is inferred from the bean name, here it's in
		// resources/testjars/authorizationServer
		return CommonsExecWebServerFactoryBean.builder()
			.useGenericSpringBootMain()
			.setAdditionalBeanClassNames(AuthorizationServer.class.getName())
			.classpath((classpath) -> classpath.entries(springBootStarter("oauth2-authorization-server"))
				.scan(AuthorizationServer.class)
				.classes(AllowAllCorsConfigurationSource.class)
				.scan(McpAuthorizationServerConfigurer.class)
				.scan(ClientMetadataValidator.class)
				.scan(UrlValidator.class)
				// mcp-authorization-server adds classes to Spring Security packages. Copy
				// them by name: scanning a package only reads it from the first jar that
				// has it, which may be spring-security-config.
				.classes(DelegatingRegisteredClientRepository.class, McpDefaultJwtCustomizer.class)
				.classes(ResourceIdentifierAudienceTokenCustomizer.class));
	}

}

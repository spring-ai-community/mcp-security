package org.springaicommunity.mcp.security.tests.common.configuration;

import java.util.List;

import org.eclipse.aether.repository.RemoteRepository;
import org.junit.jupiter.api.Order;
import org.springaicommunity.mcp.security.server.boot.McpServerRequestStateAutoConfiguration;
import org.springaicommunity.mcp.security.server.config.McpServerOAuth2Configurer;
import org.springaicommunity.mcp.security.server.oauth2.authentication.BearerResourceMetadataTokenAuthenticationEntryPoint;
import org.springaicommunity.mcp.security.server.oauth2.jwt.AudienceValidationJwtDecoder;
import org.springaicommunity.mcp.security.server.oauth2.metadata.ResourceIdentifier;
import org.springaicommunity.mcp.security.server.requeststate.AuthenticationPrincipalExtractor;
import org.springaicommunity.mcp.security.server.session.McpSessionBindingRepository;
import org.springaicommunity.mcp.security.tests.AllowAllCorsConfigurationSource;
import org.springaicommunity.mcp.security.tests.streamable.sync.server.GreeterTool;
import org.springaicommunity.mcp.security.tests.streamable.sync.server.RequestStateTool;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.experimental.boot.server.exec.CommonsExecWebServerFactoryBean;
import org.springframework.experimental.boot.server.exec.MavenClasspathEntry;
import org.springframework.experimental.boot.server.exec.ResourceClasspathEntry;
import org.springframework.experimental.boot.test.context.DynamicPortUrl;
import static org.springaicommunity.mcp.security.tests.common.configuration.McpServerConfiguration.ORDER;
import static org.springframework.experimental.boot.server.exec.MavenClasspathEntry.springBootDependency;
import static org.springframework.experimental.boot.server.exec.MavenClasspathEntry.springBootStarter;

@Configuration
@Order(ORDER)
public class McpServerConfiguration {

	public final static int ORDER = 0;

	@Bean
	@DynamicPortUrl(name = "mcp.server.url")
	public CommonsExecWebServerFactoryBean mcpServer(@Value("${authorization.server.url}") String issuerUri,
			@Value("${mcp.server.protocol}") String mcpServerProtocol,
			@Value("${mcp.server.class}") String mcpServerClass,
			@Value("${mcp.server.validate-audience-claim:false}") String validateAudienceClaim,
			@Value("${mcp.server.bind-session:false}") String bindSession) {
		// The properties file is inferred from the bean name, here it's in
		// resources/testjars/mcpServer
		String mcpServerResourceName = mcpServerClass.replace('.', '/') + ".class";
		return CommonsExecWebServerFactoryBean.builder()
			.useGenericSpringBootMain()
			.setAdditionalBeanClassNames(mcpServerClass)
			.systemProperties(props -> {
				props.putIfAbsent("spring.security.oauth2.resourceserver.jwt.issuer-uri", issuerUri);
				props.putIfAbsent("spring.ai.mcp.server.protocol", mcpServerProtocol);
				props.putIfAbsent("mcp.server.validate-audience-claim", validateAudienceClaim);
				props.putIfAbsent("mcp.server.bind-session", bindSession);
			})
			.classpath((classpath) -> classpath
				.entries(springBootStarter("webmvc"), springBootStarter("oauth2-resource-server"),
						springBootDependency("spring-boot-jackson2"), springAiStarter("mcp-server-webmvc"))
				.entries(new ResourceClasspathEntry(mcpServerResourceName, mcpServerResourceName))
				.classes(BearerResourceMetadataTokenAuthenticationEntryPoint.class)
				.classes(AllowAllCorsConfigurationSource.class)
				.classes(GreeterTool.class)
				.classes(RequestStateTool.class)
				.scan(AudienceValidationJwtDecoder.class)
				.scan(AuthenticationPrincipalExtractor.class)
				.scan(McpServerRequestStateAutoConfiguration.class)
				.scan(McpSessionBindingRepository.class)
				.scan(McpServerOAuth2Configurer.class)
				.scan(ResourceIdentifier.class));
	}

	public static MavenClasspathEntry springAiStarter(String starterName) {
		return new MavenClasspathEntry("org.springframework.ai:spring-ai-starter-" + starterName + ":2.1.0",
				List.of(newCentralRepository(), newSpringMilestoneRepository(), newSpringSnapshotRepository()));
	}

	private static RemoteRepository newCentralRepository() {
		return new RemoteRepository.Builder("central", "default", "https://repo.maven.apache.org/maven2/").build();
	}

	private static RemoteRepository newSpringSnapshotRepository() {
		return new RemoteRepository.Builder("spring-snapshot", "default", "https://repo.spring.io/snapshot/").build();
	}

	private static RemoteRepository newSpringMilestoneRepository() {
		return new RemoteRepository.Builder("spring-milestone", "default", "https://repo.spring.io/milestone/").build();
	}

}

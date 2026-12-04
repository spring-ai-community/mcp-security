package org.springaicommunity.mcp.security.tests.streamable.sync.server;

import java.util.List;
import java.util.Map;

import io.modelcontextprotocol.modern.McpSchema;
import io.modelcontextprotocol.modern.server.McpSyncResponse;
import io.modelcontextprotocol.modern.server.feature.McpSyncTool;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.core.context.SecurityContextHolder;

/**
 * A modern tool, that uses a multi round-trip request (MRTR). The first round answers
 * with an {@code InputRequiredResult}, holding a {@code requestState} that records the
 * user who started the request. The client sends the {@code requestState} back in the
 * second round, which completes the call.
 * <p>
 * Only this class file is copied to the MCP server's classpath: use lambdas, not nested
 * or anonymous classes.
 */
@Configuration(proxyBeanMethods = false)
public class RequestStateTool {

	public static final String NAME = "request-state-greeter";

	@Bean
	List<McpSyncTool> requestStateTools() {
		var definition = McpSchema.Tool.builder(NAME, Map.of("type", "object"))
			.description("Greets you nicely, in two rounds")
			.build();
		return List.of(McpSyncTool.of(definition, (ctx, request) -> {
			var name = SecurityContextHolder.getContext().getAuthentication().getName();
			if (request.requestState() == null) {
				return McpSyncResponse
					.result(McpSchema.InputRequiredResult.builder().requestState("started-by-" + name).build());
			}
			var text = "Hello %s, resuming [%s]".formatted(name, request.requestState());
			return McpSyncResponse.result(
					McpSchema.CallToolResult.builder().addContent(new McpSchema.TextContent(null, text, null)).build());
		}));
	}

}

package org.springaicommunity.mcp.security.tests;

import io.modelcontextprotocol.modern.McpException;
import io.modelcontextprotocol.modern.McpSchema;
import org.jspecify.annotations.Nullable;

import org.springframework.util.Assert;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Calls tools with MCP clients for the 2026-07-28 ("modern") protocol. Counterpart of
 * {@link McpController} for legacy clients.
 *
 * @author Daniel Garnier-Moiroux
 */
@RestController
public class ModernMcpController {

	private final InMemoryModernMcpClientRepository repository;

	ModernMcpController(InMemoryModernMcpClientRepository repository) {
		this.repository = repository;
	}

	@GetMapping("/modern/tool/call")
	public String callTool(String clientName, String toolName) {
		var client = this.repository.getClientByName(clientName);
		Assert.notNull(client, () -> "No modern MCP client named [%s]".formatted(clientName));
		var toolResponse = ((McpSchema.TextContent) client.tool(toolName).call().content().get(0)).text();
		return "Called [client: %s, tool: %s], got response [%s]".formatted(clientName, toolName, toolResponse);
	}

	/**
	 * Run a single round of a multi round-trip request (MRTR), optionally sending the
	 * {@code requestState} of an earlier round.
	 */
	@GetMapping("/modern/tool/call-once")
	public CallOnceResponse callToolOnce(String clientName, String toolName, @Nullable String requestState) {
		var client = this.repository.getClientByName(clientName);
		Assert.notNull(client, () -> "No modern MCP client named [%s]".formatted(clientName));
		McpSchema.CallToolOutcome outcome;
		try {
			outcome = client.tool(toolName).requestState(requestState).callOnce();
		}
		catch (McpException ex) {
			return new CallOnceResponse(clientName, toolName, null, null, ex.error().message());
		}
		if (outcome instanceof McpSchema.InputRequiredResult inputRequired) {
			return new CallOnceResponse(clientName, toolName, null, new InputRequired(inputRequired.requestState()),
					null);
		}
		var result = ((McpSchema.TextContent) ((McpSchema.CallToolResult) outcome).content().get(0)).text();
		return new CallOnceResponse(clientName, toolName, result, null, null);
	}

	/**
	 * The outcome of a single round of a tool call: exactly one of {@code result},
	 * {@code inputRequired} and {@code error} is set.
	 *
	 * @param client the name of the MCP client
	 * @param tool the name of the tool
	 * @param result the text of the tool result, when the call completed
	 * @param inputRequired the input the server requires, to run another round
	 * @param error the JSON-RPC error message, when the call failed
	 */
	public record CallOnceResponse(String client, String tool, @Nullable String result,
			@Nullable InputRequired inputRequired, @Nullable String error) {
	}

	/**
	 * @param requestState the {@code requestState} to send back in the next round
	 */
	public record InputRequired(@Nullable String requestState) {
	}

}

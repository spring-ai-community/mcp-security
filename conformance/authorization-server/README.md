# MCP authorization server conformance

An authorization server for the [MCP conformance suite](https://github.com/modelcontextprotocol/conformance), built on
`mcp-authorization-server-spring-boot`. It only uses the auto-configuration: the user and the OAuth2 client are in
`application.yml`.

## Running

Requires Node.js and curl, and ports 9000 (authorization server) and 3000 (the suite's callback) to be free. From the
root of the repository, build and run all scenarios:

```bash
./mvnw clean verify -Pconformance -DskipTests -pl conformance/authorization-server -am
```

Once built, run the scenarios without building again:

```bash
./mvnw exec:exec@conformance -pl conformance/authorization-server
```

`run-conformance.sh` starts the server and runs the suite. The suite expects a user to log in with a browser: the
script does it with curl. The build fails when a check fails or is skipped. The results and the server logs are in
`target/conformance`.

## Results

All scenarios pass:

```
authorization-server-metadata-endpoint
authorization-code-grant
dpop (draft, not part of the 2026-07-28 spec)
```

`authorization-server-metadata-endpoint` has a warning: Client ID Metadata Documents are recommended, but the
auto-configuration does not enable them.

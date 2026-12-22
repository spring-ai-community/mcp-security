#!/usr/bin/env bash
# Starts the authorization server and runs the MCP conformance authorization server scenarios. Called by Maven, see README.md.
# Usage: run-conformance.sh <suite-version> <jar> <log-dir>
set -uo pipefail

suite_version=$1 jar=$2 log_dir=$3
issuer=http://localhost:9000

if [ ! -f "$jar" ]; then
  echo "$jar does not exist, build it first: ./mvnw clean package -DskipTests" >&2
  exit 1
fi

# The suite prints the authorization URL and waits for a user to log in with a browser: do it with curl instead.
# After the login, the authorization server redirects to the authorization request, and then to the suite's callback.
log_in() {
  local cookies csrf
  cookies=$(mktemp)
  csrf=$(curl -sL -H 'Accept: text/html' -b "$cookies" -c "$cookies" "$1" | sed -n 's/.*name="_csrf".*value="\([^"]*\)".*/\1/p')
  curl -sL -o /dev/null -b "$cookies" -c "$cookies" \
    -d username=user -d password=password --data-urlencode "_csrf=$csrf" "$issuer/login"
  rm -f "$cookies"
}

rm -rf "$log_dir"
mkdir -p "$log_dir"

java -jar "$jar" > "$log_dir/server.log" 2>&1 &
server_pid=$!
trap 'kill "$server_pid" 2> /dev/null' EXIT

until grep -q 'Started ConformanceAuthorizationServerApplication' "$log_dir/server.log"; do
  if ! kill -0 "$server_pid" 2> /dev/null; then
    echo "The authorization server did not start, see $log_dir/server.log" >&2
    exit 1
  fi
  sleep 0.5
done

# All scenarios run together: authorization-code-grant uses the result of authorization-server-metadata-endpoint
npx --yes "@modelcontextprotocol/conformance@$suite_version" authorization \
    --url "$issuer" \
    --client-id conformance-client \
    --client-secret conformance-secret \
    --resource http://localhost:8080/mcp \
    --output-dir "$log_dir" < /dev/null 2>&1 |
  while IFS= read -r line; do
    printf '%s\n' "$line"
    case $line in
      "$issuer/oauth2/authorize?"*) log_in "$line" ;;
    esac
  done
result=$?

# The suite's summary leaves out warnings and skipped checks. A skipped check tests nothing: count it as a failure.
echo
grep -rh -A6 '"status": "WARNING"' "$log_dir" --include=checks.json | sed -n 's/.*"errorMessage": /Warning: /p'
if grep -rq '"status": "SKIPPED"' "$log_dir" --include=checks.json; then
  echo "Some checks were skipped, see the checks.json files in $log_dir" >&2
  result=1
fi
exit "$result"

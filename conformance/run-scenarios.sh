#!/usr/bin/env bash
# Runs MCP conformance client scenarios one by one. Called by Maven, see the README of each conformance client.
# Usage: run-scenarios.sh <suite-version> <spec-version> <jar> <log-dir> "<scenario> <scenario> ..."
set -u

suite_version=$1 spec_version=$2 jar=$3 log_dir=$4 scenarios=$5

if [ ! -f "$jar" ]; then
  echo "$jar does not exist, build it first: ./mvnw clean package -DskipTests" >&2
  exit 1
fi

mkdir -p "$log_dir"
total=0
failed=()
for scenario in $scenarios; do
  total=$((total + 1))
  log="$log_dir/${scenario//\//_}.log"
  if npx --yes "@modelcontextprotocol/conformance@$suite_version" client \
      --command "java -jar $jar" \
      --spec-version "$spec_version" \
      --scenario "$scenario" > "$log" 2>&1 < /dev/null; then
    result=PASS
  else
    result=FAIL
    failed+=("$scenario")
  fi
  printf '%s  %-36s %s\n' "$result" "$scenario" "$(grep '^Passed:' "$log" | tail -1)"
done

echo
echo "$((total - ${#failed[@]}))/$total scenarios passed. Logs: $log_dir"
[ "$total" -gt 0 ] && [ ${#failed[@]} -eq 0 ]

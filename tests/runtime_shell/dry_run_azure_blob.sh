#!/bin/sh

FLB_ROOT=${FLB_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
FLB_BIN=${FLB_BIN:-$FLB_ROOT/build/bin/fluent-bit}
FLB_RUNTIME_SHELL_CONF=${FLB_RUNTIME_SHELL_CONF:-$FLB_ROOT/tests/runtime_shell/conf}

echo "Using Fluent Bit at: $FLB_BIN"

CONFIG_FILE="$FLB_RUNTIME_SHELL_CONF/dry_run_azure_blob.conf"
OUTPUT_FILE=$(mktemp "${TMPDIR:-/tmp}/dry_run_azure_blob.XXXXXX") || exit 1
trap 'rm -f "$OUTPUT_FILE"' EXIT

echo "Running Fluent Bit with --dry-run and a valid azure_blob output..."
echo "Config:"
cat "$CONFIG_FILE"

"$FLB_BIN" --dry-run -c "$CONFIG_FILE" > "$OUTPUT_FILE" 2>&1
EXIT_CODE=$?
echo "Fluent Bit --dry-run exited with code: $EXIT_CODE"

echo "Output file content:"
cat "$OUTPUT_FILE"

TEST_OK=$(grep -c "configuration test is successful" "$OUTPUT_FILE" || true)
CRASHED=$(grep -c "caught signal" "$OUTPUT_FILE" || true)

if [ "$EXIT_CODE" -eq 0 ] && [ "$TEST_OK" -gt 0 ] && [ "$CRASHED" -eq 0 ]; then
    echo "Test passed: --dry-run accepted the azure_blob output without crashing"
    exit 0
fi

echo "Test failed: --dry-run should accept a valid azure_blob output"
echo "Exit code: $EXIT_CODE (expected 0)"
echo "Success message count: $TEST_OK (expected > 0)"
echo "Crash message count: $CRASHED (expected 0)"
exit 1

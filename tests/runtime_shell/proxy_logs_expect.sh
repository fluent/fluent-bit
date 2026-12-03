#!/bin/sh

# Setup environment if not already set
FLB_ROOT=${FLB_ROOT:-$(CDPATH= cd "$(dirname "$0")/../.." && pwd)}
if [ -z "$FLB_BIN" ]; then
    FLB_BIN=${FLB_BIN:-$FLB_ROOT/build/bin/fluent-bit}
fi

echo "Using Fluent Bit at: $FLB_BIN"

. "$FLB_RUNTIME_SHELL_PATH/go_plugins/build_test_plugins.sh"

test_proxy_logs_compatibility() {
    export SIGNAL_FILE_PATH="/tmp/flb_signal_logs_$$.txt"
    STDOUT_OUTPUT_FILE="/tmp/test_logs_stdout_$$.txt"
    EXPECTED_BYTES="message:[116 101 115 116 32 108 111 103 32 101 110 116 114 121]"
    
    rm -f "$STDOUT_OUTPUT_FILE" "$SIGNAL_FILE_PATH"
    
    "$FLB_BIN" -e "$FLB_ROOT/build/test_logs_go.so" -c "$FLB_RUNTIME_SHELL_CONF/proxy_logs_test.conf" > "$STDOUT_OUTPUT_FILE" 2>&1 &
    FLB_PID=$!
    
    RECORD_WAIT=0
    until grep -Fq "message:test log entry" "$STDOUT_OUTPUT_FILE" ||
          grep -Fq "$EXPECTED_BYTES" "$STDOUT_OUTPUT_FILE"; do
        if ! kill -0 "$FLB_PID" 2>/dev/null || [ "$RECORD_WAIT" -ge 30 ]; then
            break
        fi
        RECORD_WAIT=$((RECORD_WAIT + 1))
        sleep 1
    done

    FLB_STATUS=0
    kill "$FLB_PID" 2>/dev/null || FLB_STATUS=1
    SHUTDOWN_WAIT=0
    while kill -0 "$FLB_PID" 2>/dev/null; do
        if [ "$SHUTDOWN_WAIT" -ge 15 ]; then
            echo "FAIL: Go plugin shutdown exceeded 15 seconds"
            FLB_STATUS=1
            kill -KILL "$FLB_PID" 2>/dev/null || :
            break
        fi
        SHUTDOWN_WAIT=$((SHUTDOWN_WAIT + 1))
        sleep 1
    done
    wait "$FLB_PID" 2>/dev/null || FLB_STATUS=1
    
    if [ "$FLB_STATUS" -eq 0 ] &&
        { grep -Fq "message:test log entry" "$STDOUT_OUTPUT_FILE" ||
          grep -Fq "$EXPECTED_BYTES" "$STDOUT_OUTPUT_FILE"; }; then
        echo "SUCCESS: Go output plugin received the test record"
    else
        echo "FAIL: Go output plugin did not process the record and shut down cleanly"
        FLB_STATUS=1
    fi
    if [ -f "$STDOUT_OUTPUT_FILE" ]; then
        cat "$STDOUT_OUTPUT_FILE"
    fi
    
    # Clean up
    rm -f "$STDOUT_OUTPUT_FILE" "$SIGNAL_FILE_PATH"
    return "$FLB_STATUS"
}

# Count the lines in a file that contain a fixed string.
count_lines() {
    grep -Fc "$1" "$2" || :
}

# Wait until a fixed string appears a number of times in a file, while the
# process is alive. Return 1 on timeout or when the process exits.
wait_for_count() {
    WAIT_PATTERN=$1
    WAIT_COUNT=$2
    WAIT_FILE=$3
    WAIT_PID=$4
    WAIT_SECONDS=0
    while [ "$(count_lines "$WAIT_PATTERN" "$WAIT_FILE")" -lt "$WAIT_COUNT" ]; do
        if ! kill -0 "$WAIT_PID" 2>/dev/null || [ "$WAIT_SECONDS" -ge 30 ]; then
            return 1
        fi
        WAIT_SECONDS=$((WAIT_SECONDS + 1))
        sleep 1
    done
    return 0
}

# Go outputs with workers get one thread pool per instance, and hot reload
# stops every worker of the old context before it is freed.
test_proxy_output_workers_reload() {
    # build_test_plugins.sh enables errexit, and a failed shunit2 assertion
    # returns non-zero. Run without it so every assertion reports and
    # Fluent Bit is always stopped.
    set +e

    if ! STDOUT_OUTPUT_FILE=$(mktemp "${TMPDIR:-/tmp}/test_logs_workers_reload.XXXXXX"); then
        fail "could not create the Fluent Bit log file"
        return 1
    fi
    OUTPUTS=2
    RELOADS=2
    STARTED="worker #0 started"
    STOPPED="thread worker #0 stopped"
    RELOADED="successful reload done"

    "$FLB_BIN" -e "$FLB_ROOT/build/test_logs_go.so" -c "$FLB_RUNTIME_SHELL_CONF/proxy_logs_workers_reload.conf" > "$STDOUT_OUTPUT_FILE" 2>&1 &
    FLB_PID=$!

    if ! wait_for_count "$STARTED" "$OUTPUTS" "$STDOUT_OUTPUT_FILE" "$FLB_PID"; then
        fail "Go output workers did not start"
    fi
    # Let every thread pool of the first context report its workers.
    sleep 2
    assertEquals "one worker per Go output instance after startup" \
        "$OUTPUTS" "$(count_lines "$STARTED" "$STDOUT_OUTPUT_FILE")"

    RELOAD=1
    while [ "$RELOAD" -le "$RELOADS" ]; do
        kill -HUP "$FLB_PID" 2>/dev/null
        if ! wait_for_count "$RELOADED" "$RELOAD" "$STDOUT_OUTPUT_FILE" "$FLB_PID"; then
            fail "reload $RELOAD did not complete"
        fi
        # Give the timers of any worker left from the old context time to run.
        sleep 3
        kill -0 "$FLB_PID" 2>/dev/null
        assertEquals "Fluent Bit is running after reload $RELOAD" 0 "$?"
        RELOAD=$((RELOAD + 1))
    done

    kill -TERM "$FLB_PID" 2>/dev/null
    SHUTDOWN_WAIT=0
    while kill -0 "$FLB_PID" 2>/dev/null; do
        if [ "$SHUTDOWN_WAIT" -ge 15 ]; then
            fail "Fluent Bit shutdown exceeded 15 seconds"
            kill -KILL "$FLB_PID" 2>/dev/null
            break
        fi
        SHUTDOWN_WAIT=$((SHUTDOWN_WAIT + 1))
        sleep 1
    done
    wait "$FLB_PID"
    FLB_STATUS=$?
    STARTED_COUNT=$(count_lines "$STARTED" "$STDOUT_OUTPUT_FILE")
    STOPPED_COUNT=$(count_lines "$STOPPED" "$STDOUT_OUTPUT_FILE")
    EXPECTED_COUNT=$((OUTPUTS * (RELOADS + 1)))

    assertEquals "Fluent Bit exits cleanly" 0 "$FLB_STATUS"
    assertEquals "one worker per Go output instance per context" \
        "$EXPECTED_COUNT" "$STARTED_COUNT"
    assertEquals "every started worker is stopped" \
        "$STARTED_COUNT" "$STOPPED_COUNT"

    # Print the Fluent Bit log without the records written by the Go output.
    grep -v '^map\[' "$STDOUT_OUTPUT_FILE"

    rm -f "$STDOUT_OUTPUT_FILE"
}

# Load the runtime shell environment
. "$FLB_RUNTIME_SHELL_PATH/runtime_shell.env"

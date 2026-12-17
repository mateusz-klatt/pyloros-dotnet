#!/usr/bin/env bash
# Isolate demo keys and keep transient prompts out of build logs.
set -euo pipefail
umask 077
work=$(mktemp -d "$HOME/pyloros-ci.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
export TMPDIR="$work/tmp"
mkdir "$TMPDIR"

expect_demo() {
    local expected=$1 message=$2 rc=0
    shift 2
    run_demo "$@" > "$work/result" 2>&1 || rc=$?
    if [[ $rc != "$expected" ]] || ! grep -Fq -- "$message" "$work/result"; then
        printf 'Expected "%s" with exit %s, got exit %s.\n' "$message" "$expected" "$rc" >&2
        exit 1
    fi
    if compgen -G "$TMPDIR/pyloros-demo-*" >/dev/null; then
        echo 'Temporary simulation data remained after the demo exited.' >&2
        exit 1
    fi
    printf 'PASS "%s" (exit %s)\n' "$message" "$rc"
}

digest() {
    sha256sum "$1" | cut -d' ' -f1
}
bad=$(printf '%064d' 0)

app=examples/RemoteAuthDemo
dotnet build "$app" -c Release
run_demo() {
    timeout 45s dotnet run --no-build -c Release --project "$app" -- "$@"
}

fixture="$PYLOROS_TEST_NATIVE_DIR/libpyloros.so"
lib=$PYLOROS_REAL_NATIVE_LIBRARY
sha=$(digest "$lib")
expect_demo 0 '[Simulation] Verified.' --fixture "$fixture" "$(digest "$fixture")"
expect_demo 10 'Native library verification failed' --demo "$lib" "$bad"
expect_demo 0 '[Simulation] Verified.' --demo "$lib" "$sha"
expect_demo 3 '[Simulation] Authentication cancelled.' --demo "$lib" "$sha" --demo-scenario cancel
expect_demo 4 '[Simulation] Authentication timed out (Timeout).' --demo "$lib" "$sha" --demo-scenario timeout

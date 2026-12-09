#!/bin/sh
set -eu

test_name=network::internet::linux_test::isolated_linux_internet
build=$(mktemp)
output=$(mktemp)
trap 'rm -f "$build" "$output"' EXIT
cargo test --locked --bin vmnook --no-run --message-format=json >"$build"
binary=$(python3 - "$build" <<'PY'
import json
import sys

with open(sys.argv[1]) as messages:
    binaries = [
        item["executable"]
        for item in map(json.loads, messages)
        if item.get("reason") == "compiler-artifact"
        and item.get("executable")
        and item["target"]["name"] == "vmnook"
        and item["profile"]["test"]
    ]
if len(binaries) != 1:
    sys.exit(f"Expected one vmnook test executable, found {len(binaries)}")
print(binaries[0])
PY
)
test -x "$binary"
if ! unshare --mount --net --propagation private -- "$binary" --ignored --exact "$test_name" >"$output" 2>&1; then
    cat "$output"
    exit 1
fi
cat "$output"
if ! grep -Fxq "test $test_name ... ok" "$output" ||
   ! grep -Fq 'test result: ok. 1 passed; 0 failed; 0 ignored;' "$output"; then
    echo "Expected exactly one successful execution of $test_name" >&2
    exit 1
fi

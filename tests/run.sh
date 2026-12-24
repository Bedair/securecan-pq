#!/usr/bin/env bash
# Build and run the host tests (WSL). Runs the normal and the sanitizer build in parallel.
set -euo pipefail
cd "$(dirname "$0")"

run() { # <build dir> <SANITIZE value>
  cmake -S . -B "$1" -G Ninja -DSANITIZE="$2" >/dev/null
  cmake --build "$1"
  ctest --test-dir "$1" --output-on-failure -j 4
}

run build OFF > >(sed 's/^/[normal]   /') 2>&1 & normal=$!
run build-sanitize ON > >(sed 's/^/[sanitize] /') 2>&1 & sanitize=$!
status=0
wait $normal || status=1
wait $sanitize || status=1
sleep 0.2 # let the output filters finish
[ $status -eq 0 ] && echo "ALL HOST TESTS PASSED" || echo "HOST TESTS FAILED"
exit $status

#!/usr/bin/env bash
# The same sequence CI runs, in the same order, failing on the first red step.
set -euo pipefail
cd "$(dirname "$0")/.."
bun fmt --check
bun run build
bun run typecheck
bun lint --no-script
bun test --parallel
echo "✓ format, build, typecheck, lint and tests all pass"

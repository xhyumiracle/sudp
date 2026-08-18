#!/usr/bin/env bash
# SUDP protocol microbenchmark. Builds the packages (same steps as run.sh),
# spawns the demo custodian, and runs the timed loop in runner/bench.ts.

set -euo pipefail
cd "$(dirname "$0")"
REPO="$(cd ../.. && pwd)"

echo "== Building @sudp/authorizer (TS)"
(cd "$REPO/authorizer/ts" && npm install --silent && npm run --silent build)

echo "== Building @sudp/requester (TS)"
(cd "$REPO/requester/ts" && npm install --silent && npm run --silent build)

echo "== Building sudp-demo-custodian (Rust, release)"
(cd custodian && cargo build --release --quiet)

echo "== Installing demo runner deps"
(cd runner && npm install --silent)

echo "== Running benchmark"
cd runner && npx tsx bench.ts

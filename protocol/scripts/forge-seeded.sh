#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../contracts"
if git rev-parse HEAD >/dev/null 2>&1; then
  export FOUNDRY_FUZZ_SEED="0x$(git rev-parse HEAD)"
fi
forge test "$@"

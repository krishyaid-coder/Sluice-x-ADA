#!/usr/bin/env bash
# One-shot setup for the 0.2.0 stack. Idempotent.
#
# - Installs gateway's Node deps.
# - Generates identity keys and signed delegations the agent needs.
#
# Run once before `docker compose up` or `pytest tests/test_v1_stack.py`.
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ ! -d gateway/node_modules/adap-core ]]; then
  echo "installing gateway deps"
  (cd gateway && npm install)
fi

if [[ ! -f fixtures/directory.json ]]; then
  echo "minting fixtures (writer / alice / bob keys and signed delegations)"
  node scripts/mint-fixtures.mjs
else
  echo "fixtures/directory.json already present. Skipping mint."
  echo "Run 'node scripts/mint-fixtures.mjs' manually to rotate."
fi

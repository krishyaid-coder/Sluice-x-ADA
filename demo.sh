#!/usr/bin/env bash
# v1 trusts the local card terminal. v2 will verify its seal.
set -euo pipefail
cd "$(dirname "$0")"

if [[ ! -x .venv/bin/python ]]; then
  python3 -m venv .venv
  .venv/bin/pip install -q -e "./sluice" cryptography
fi
# shellcheck disable=SC1091
source .venv/bin/activate

rm -rf trace/terminal.jsonl trace/receipts.jsonl trace/combined.jsonl trace/sluice-audit.db trace/mock-issuer.key trace/mock-issuer.pub
mkdir -p trace

python agent.py
python trace/stitch.py
echo
echo "---- sluice report ----"
python -m sluice report --config sluice-config.yaml --last 1

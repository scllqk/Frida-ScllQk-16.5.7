#!/bin/bash
# Thin wrapper: the v17 orchestrator is the single source of truth.
# Every checklist item has exactly one script under scripts/v17/.
set -euo pipefail
cd "$(dirname "$0")/.."
exec python3 scripts/v17/build_all.py "$@"

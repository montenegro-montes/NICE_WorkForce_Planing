#!/usr/bin/env bash
# Rebuilds the final 42-role consensus from the archived raw model runs.
# Usage (from llm-annotation/): bash scripts/rebuild_consensus_42roles.sh [outdir]
# The result is byte-identical to 04_consensus/consensus_42roles/.
set -e
cd "$(dirname "$0")"
R=../03_model_runs
OUT=${1:-/tmp/consensus_42roles_rebuilt}
"${PYTHON_BIN:-python3}" bridge_roles.py consensus \
  --dirs "$R/roles_llama+$R/roles_llama_2024+$R/roles_llama_new" \
         "$R/roles_qwen14+$R/roles_qwen14_2024+$R/roles_qwen14_new" \
  --min-votes 2 --out "$OUT"
for f in consensus_roles.csv consensus_tasks.csv; do cmp "$OUT/$f" ../04_consensus/consensus_42roles/$f && echo "identical: $f"; done

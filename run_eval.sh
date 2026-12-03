#!/usr/bin/env bash
# Live OpenAI benchmark: naive single-shot vs single-shot+context vs closed-loop agent,
# repeated RUNS times per scenario/arm, graded on held-out events.
# Overrides: DETECTFORGE_ENV_FILE=/path/.env RUNS=5 TEMPERATURE=0.5 MODEL=gpt-4.1-mini ./run_eval.sh
set -euo pipefail
cd "$(dirname "$0")"
export DETECTFORGE_ENV_FILE="${DETECTFORGE_ENV_FILE:-.env}"
MODEL="${MODEL:-gpt-4.1-mini}"
PYTHONPATH=src .venv/bin/python -m detectforge.cli eval \
  --model "$MODEL" \
  --out-dir "results/$MODEL" \
  --runs "${RUNS:-5}" \
  --temperature "${TEMPERATURE:-0.5}" \
  --workers "${WORKERS:-5}"

#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")/.."
exec uv run python eval/run_all.py --run-benign "$@"

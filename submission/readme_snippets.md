# Integration notes for the README owner

The versioned decision policy lives in `mybroker/config/policy.yaml`. Role B's loader should expose the last valid configuration through `get_policy()`. Set `SENTINEL_POLICY_FILE` to use another path. The integration gate is a valid reload followed by an invalid reload that preserves the previous decision.

Start the integrated broker with `uv run sentinel broker --module mybroker.policy`. On a judging machine with the pinned model available locally and 16 GB RAM, use this benign live check against the running broker.

```sh
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite benign --model ollama:gemma4:e4b-it-q4_K_M
```

Run Role C's tests with `uv run python -m pytest tests/c_*.py` in a shell that expands globs. For PowerShell, use `uv run python -m pytest tests -o python_files=c_*.py`. The evaluation report separates measured results from pending integration evidence.

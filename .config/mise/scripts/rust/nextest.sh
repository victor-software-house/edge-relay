#!/usr/bin/env bash
# Shared runner for tasks extending `rust:nextest`.
# Reads `NEXTEST_CARGO_ARGS`, `NEXTEST_PROFILE`, `--shard`, and `--filterset`.
set -euo pipefail

args=(cargo nextest run --locked)
cargo_args=()
if [ -n "${NEXTEST_CARGO_ARGS:-}" ]; then
  # Whitespace-separated cargo flags only (use comma-separated values for --features).
  read -r -a cargo_args <<<"${NEXTEST_CARGO_ARGS}"
fi
if [ "${#cargo_args[@]}" -gt 0 ]; then
  args+=("${cargo_args[@]}")
else
  args+=(--workspace --all-features)
fi
if [ -n "${usage_shard:-}" ]; then
  args+=(--partition "hash:${usage_shard}")
fi
if [ -n "${usage_filterset:-}" ]; then
  args+=(-E "${usage_filterset}")
fi
exec "${args[@]}"

#!/usr/bin/env bash
# Shared contiguous shard slicing helper for sharded mise tasks.
# Source from a task extending `ci:sharded` and call `shard_bounds`.
# Prints "<start> <end>" (0-based half-open slice) to stdout.

shard_bounds() {
  local total=${1:-}
  local spec=${2:-}
  if [[ ! $total =~ ^[0-9]+$ ]]; then
    echo "invalid shard total $total; expected a non-negative integer" >&2
    return 2
  fi
  total=$((10#$total))
  if [ -z "$spec" ]; then
    printf '0 %s\n' "$total"
    return 0
  fi
  if [[ ! $spec =~ ^[1-9][0-9]*/[1-9][0-9]*$ ]]; then
    echo "invalid shard $spec; expected i/N (1-based)" >&2
    return 2
  fi
  local idx=${spec%/*}
  local count=${spec#*/}
  if [ "$idx" -gt "$count" ]; then
    echo "invalid shard $spec; expected 1 <= i <= N" >&2
    return 2
  fi
  printf '%s %s\n' $(((idx - 1) * total / count)) $((idx * total / count))
}

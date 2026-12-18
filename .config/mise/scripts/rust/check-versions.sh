#!/usr/bin/env bash
set -euo pipefail

if [ -n "${VERCTL_CONFIG:-}" ]; then
  if [ ! -f "$VERCTL_CONFIG" ]; then
    echo "VERCTL_CONFIG=$VERCTL_CONFIG names no file" >&2
    exit 1
  fi
  exec ver check versions
fi

if [ -f .ctl/ver.yaml ]; then
  echo ".ctl/ver.yaml is retired; move it to .config/ver.yaml or .config/ver.toml" >&2
  exit 1
fi

for candidate in .config/ver.toml .config/ver.yaml .config/ver.yml .config/ver.jsonc .config/ver.json; do
  if [ -f "$candidate" ]; then
    VERCTL_CONFIG="$candidate" exec ver check versions
  fi
done

echo "no release config: this repository declares no releases, nothing to compare"
exit 0

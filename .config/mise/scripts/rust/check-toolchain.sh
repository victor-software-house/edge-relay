#!/usr/bin/env bash
set -euo pipefail

if [ "$(rustc -V)" != "$(env -u RUSTUP_TOOLCHAIN RUSTUP_AUTO_INSTALL=0 rustc -V)" ]; then
  echo "✘ mise.toml and rust-toolchain.toml pin different toolchains" >&2
  exit 1
fi

version=$(rustc -V | cut -d' ' -f2)
cargo metadata --no-deps --locked --format-version 1 | jq --arg v "$version" \
  '[.packages[] | select(.rust_version != $v) | .name] |
   if length > 0 then
     error("✘ rust-version differs from the pinned stable in: \(join(", "))")
   else
     empty
   end'

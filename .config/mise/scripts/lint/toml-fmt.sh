#!/usr/bin/env bash
# Check the format of tracked or named TOML files with tombi.
set -euo pipefail
tracked=$(mktemp)
trap 'rm -f "$tracked"' EXIT
if [ "$#" -gt 0 ]; then
  printf '%s\0' "$@" >"$tracked"
else
  git ls-files -z ':(glob)**/*.toml' >"$tracked"
fi
files=()
while IFS= read -r -d '' file; do
  if [ ! -f "$file" ] || [ -L "$file" ]; then continue; fi
  literal=""
  for ((i = 0; i < ${#file}; i++)); do
    char=${file:i:1}
    case $char in
      '[' | ']' | '*' | '?' | '{' | '}') literal+="[$char]" ;;
      *) literal+=$char ;;
    esac
  done
  files+=("$literal")
done <"$tracked"
if [ "${#files[@]}" -gt 0 ]; then
  tombi format --check --offline "${files[@]}"
fi

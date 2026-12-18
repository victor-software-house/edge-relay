#!/usr/bin/env bash
# Runs every Rust ast-grep practice rule configured in sgconfig.yml.
set -euo pipefail

if [ ! -f sgconfig.yml ] || ! compgen -G '.ast-grep/rules/*.yml' >/dev/null; then
  exit 0
fi

has_generated_header() {
  local file="$1"
  local count=0
  local line
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      "// @generated"*) return 0 ;;
      "//"*) ;;
      *) return 1 ;;
    esac
    count=$((count + 1))
    if [ "$count" -ge 12 ]; then
      return 1
    fi
  done <"$file"
  return 1
}

escape_glob() {
  local s="$1"
  local close="}"
  s="${s//\\/\\\\}"
  s="${s//\*/\\*}"
  s="${s//\?/\\?}"
  s="${s//\[/\\[}"
  s="${s//\]/\\]}"
  s="${s//\{/\\{}"
  s="${s//$close/\\$close}"
  printf '%s' "$s"
}

collect_generated_globs() {
  local file escaped
  if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    return 0
  fi
  while IFS= read -r -d '' file; do
    if [ -f "$file" ] && has_generated_header "$file"; then
      escaped=$(escape_glob "$file")
      generated_globs+=(--globs "!$escaped")
    fi
  done < <(if git grep -z --untracked -l '^// @generated' -- '*.rs' 2>/dev/null; then :; fi)
}

want_format=1
for arg in "$@"; do
  case $arg in
    -U | --update-all | -i | --interactive | --format | --format=* | --json | --json=*)
      want_format=0
      ;;
  esac
done
format_args=()
if [ "$want_format" -eq 1 ] && [ "${GITHUB_ACTIONS:-}" = "true" ]; then
  format_args=(--format github)
fi
generated_globs=()
collect_generated_globs

ast-grep scan --globs '*.rs' \
  ${generated_globs[@]+"${generated_globs[@]}"} \
  ${format_args[@]+"${format_args[@]}"} \
  --error=unused-suppression --error=no-suppress-all "$@"
if compgen -G '.ast-grep/tests/*.yml' >/dev/null ||
  compgen -G '.ast-grep/tests/*.yaml' >/dev/null; then
  ast-grep test --skip-snapshot-tests
fi

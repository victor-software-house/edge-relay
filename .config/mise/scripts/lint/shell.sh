#!/usr/bin/env bash
# With files as arguments, it picks the shell scripts out of those.
# It takes file paths only, so an argument that starts with - is an error.
# Set shellcheck options in .shellcheckrc.
# With none, it takes every tracked file.
#
# A shell script is a regular file that ends in .sh or .bash, or starts with a
# sh or bash shebang. A deleted file or a link is skipped.
#
# The generated paths in the command below are skipped too, as git globs.
# -x lets shellcheck follow the files a script sources.
set -euo pipefail
ws='[[:space:]]'
shebang="^#!${ws}*(/usr/bin/env${ws}+(-S${ws}+)?|/(usr/)?(local/)?bin/)(ba)?sh(${ws}|\$)"
generated_globs=(
  'target/*'
  'CHANGELOG.md'
  'tests/fixtures/*'
  'crates/*/tests/fixtures/*'
)
# Reads names that each end in a zero byte, and prints the shell scripts.
# Only the first 128 characters of a file with another extension are read.
scripts() {
  while IFS= read -r -d '' file; do
    if [ ! -f "$file" ] || [ -L "$file" ]; then continue; fi
    skip=0
    for glob in "${generated_globs[@]}"; do
      # shellcheck disable=SC2053
      if [[ ${file#./} == $glob ]]; then
        skip=1
        break
      fi
    done
    if [ "$skip" -eq 1 ]; then continue; fi
    case $file in
      *.sh | *.bash) printf '%s\0' "$file" ;;
      *)
        first=
        { IFS= read -r -n 128 first; } 2>/dev/null <"$file" || true
        if [[ $first =~ $shebang ]]; then printf '%s\0' "$file"; fi
        ;;
    esac
  done
}
files=()
if [ "$#" -gt 0 ]; then
  for arg in "$@"; do
    case $arg in
      -*)
        echo "lint:shell takes file paths; set shellcheck options in .shellcheckrc" >&2
        exit 2
        ;;
    esac
  done
  while IFS= read -r -d '' file; do
    files+=("$file")
  done < <(printf '%s\0' "$@" | scripts)
else
  list=$(mktemp)
  trap 'rm -f "$list"' EXIT
  git ls-files -z -- \
    ':(exclude,glob)target/**' \
    ':(exclude,glob)CHANGELOG.md' \
    ':(exclude,glob)tests/fixtures/**' \
    ':(exclude,glob)crates/*/tests/fixtures/**' >"$list"
  while IFS= read -r -d '' file; do
    files+=("$file")
  done < <(scripts <"$list")
fi
if [ "${#files[@]}" -eq 0 ]; then
  exit 0
fi
status=0
shellcheck -x "${files[@]}" || status=$?
named=()
noext=()
for file in "${files[@]}"; do
  case $file in
    *.sh | *.bash) named+=("$file") ;;
    *) noext+=("$file") ;;
  esac
done
format_args=()
if [ "${GITHUB_ACTIONS:-}" = "true" ]; then
  format_args=(--format github)
fi
if [ "${#named[@]}" -gt 0 ]; then
  ast-grep scan ${format_args[@]+"${format_args[@]}"} \
    --error=unused-suppression --error=no-suppress-all \
    "${named[@]}" || status=$?
fi
if [ "${#noext[@]}" -gt 0 ]; then
  for rule in .ast-grep/rules/sh-*.yml; do
    if [ ! -f "$rule" ]; then continue; fi
    is_task_rule=0
    case $rule in
      .ast-grep/rules/sh-mise-task-*.yml) is_task_rule=1 ;;
    esac
    for file in "${noext[@]}"; do
      if [ "$is_task_rule" -eq 1 ]; then
        case $file in
          mise-tasks/lib/* | ./mise-tasks/lib/*) continue ;;
          mise-tasks/* | ./mise-tasks/*) ;;
          *) continue ;;
        esac
      fi
      if ! ast-grep scan --rule "$rule" --stdin <"$file"; then
        echo "$file: failed $rule" >&2
        status=1
      fi
    done
  done
fi
if compgen -G '.ast-grep/tests/*.yml' >/dev/null ||
  compgen -G '.ast-grep/tests/*.yaml' >/dev/null; then
  ast-grep test --skip-snapshot-tests || status=$?
fi
exit "$status"

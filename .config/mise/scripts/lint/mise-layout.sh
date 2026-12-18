#!/bin/sh
# Checks mise configs and tasks against the shared mise_task_layout policy.
# It forbids nested mise calls, && chains, inline scripts, and misplaced tools.
#
# Reuses .git/workflow-policy/<commit> so one pull serves both policies offline.
# git exports GIT_DIR, GIT_WORK_TREE and GIT_INDEX_FILE to pre-push hooks.
# Unset them before the first git call.
render=$(pwd)
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
commit=c36ca36fe657ad69a0f5e445c1be0628fe63b02a
policy=$(git rev-parse --git-path "workflow-policy/$commit") || exit 1
scripts=$(git rev-parse --git-path "mise-scripts.$$.yaml") || exit 1
trap 'rm -f "$scripts"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 131' QUIT
trap 'exit 143' TERM
if [ ! -d "$policy" ]; then
  mkdir -p "${policy%/*}" || exit 1
  waited=0
  until mkdir "$policy.lock" 2>/dev/null; do
    waited=$((waited + 1))
    if [ "$waited" -gt 600 ]; then
      echo "✘ $policy.lock has been held for 600 s; remove it if no run is pulling" >&2
      exit 1
    fi
    sleep 1
  done
  trap 'rm -rf "${policy:?}.part"; rmdir "$policy.lock" 2>/dev/null; rm -f "$scripts"' EXIT
  if [ ! -d "$policy" ]; then
    rm -rf "${policy:?}.part"
    url='git::https://github.com/victor-software-house/actions.git//policy?ref=c36ca36fe657ad69a0f5e445c1be0628fe63b02a'
    if conftest pull --absolute-paths -p "$policy.part" "$url"; then
      mv "$policy.part" "$policy"
    fi
  fi
  trap 'rm -f "$scripts"' EXIT
  rmdir "$policy.lock"
  [ -d "$policy" ] || exit 1
fi
cd "$render" || exit 1
sh "$policy/mise-scripts.sh" >"$scripts" || exit 1
files=$(git -c core.quotePath=false ls-files \
  'mise.toml' \
  ':(glob)mise.*.toml' \
  ':(glob).config/mise/conf.d/*.toml' \
  ':(glob).mise/conf.d/*.toml' \
  ':(glob)mise/conf.d/*.toml' \
  ':(glob)mise-tasks/**/*.toml') || exit 1
if [ -z "$files" ]; then
  empty=$(git rev-parse --git-path "mise-empty.$$.json") || exit 1
  trap 'rm -f "$scripts" "$empty"' EXIT
  printf '{}\n' >"$empty"
  conftest test --strict --combine -p "$policy" --namespace mise_task_layout --data "$scripts" "$empty"
  exit $?
fi
set --
while IFS= read -r file; do
  set -- "$@" "$file"
done <<EOF
$files
EOF
conftest test --strict --combine -p "$policy" --namespace mise_task_layout --data "$scripts" "$@"

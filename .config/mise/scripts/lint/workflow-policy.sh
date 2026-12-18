#!/bin/sh
# conftest pulls the policy by commit into the git directory, so the
# repository carries no copy. --absolute-paths keeps a linked worktree's
# absolute git directory whole.
#
# git exports GIT_DIR, GIT_WORK_TREE and GIT_INDEX_FILE to pre-push in a linked
# worktree. The script unsets them before its first git call.
# With them set, a render below the root would take its own folder as the top.
# The pull's clone would then read the pusher's repository.
#
# Each pinned commit gets a folder of its own, filled once and never
# rewritten. verify then runs offline after the first run, and no file of an
# older pin mixes in.
#
# Renders that share the git directory, such as cli/ and worker/, may run at
# once. A mkdir lock lets one of them pull, into a .part folder it renames
# when the pull is whole.
#
# An exit, or one of the hangup (HUP), interrupt (INT), quit (QUIT) and
# terminate (TERM) signals, removes both while the run has the lock.
# A run killed outright leaves the lock, and the next run fails after 600 s
# with a message that shows the path of the lock.
#
# Each run writes the workflows' text to a file of its own. An exit, or one
# of those signals, removes it on every path.
#
# conftest parses each workflow as YAML. The policy's texts.sh writes the
# workflows' text as data beside it, for the pins rule to read comments from.
#
# conftest reads the policy's defaults.yaml, the repository's parameters and
# exceptions (.github/workflow-policy/config.yaml), and
# .github/actionlint.yaml's runner labels. Each --namespace is a rule from the
# workflow_policy answer, or one of the repository's own packages in
# .github/workflow-policy/ that workflow_policy_namespaces lists.
#
# GitHub runs only the repository root's workflows. Like lint:workflows, this
# script checks the root's workflows with the actionlint.yaml at the root. A
# render below the root, such as cli/, reads its own .github/workflow-policy/
# when it keeps one, and the root's otherwise.
#
# Each file is passed only where it exists, and a listed package that no file
# defines fails the script. conftest fails on a missing folder, so the script
# checks the tracked workflows only. With none, nothing runs and the check
# passes. -z hands xargs each path unquoted, whatever it contains.
render=$(pwd)
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
cd "$(git rev-parse --show-toplevel)" || exit 1
files=$(git ls-files \
  ':(glob).github/workflows/*.yml' \
  ':(glob).github/workflows/*.yaml' \
  ':(glob)action.yml' \
  ':(glob)action.yaml' \
  ':(glob)**/action.yml' \
  ':(glob)**/action.yaml' \
  ':(exclude,glob)**/tests/fixtures/**' \
  ':(exclude,glob)**/testdata/**') || exit 1
[ -n "$files" ] || exit 0
commit=c36ca36fe657ad69a0f5e445c1be0628fe63b02a
policy=$(git rev-parse --git-path "workflow-policy/$commit") || exit 1
texts=$(git rev-parse --git-path "workflow-texts.$$.yaml") || exit 1
trap 'rm -f "$texts"' EXIT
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
  trap 'rm -rf "${policy:?}.part"; rmdir "$policy.lock" 2>/dev/null; rm -f "$texts"' EXIT
  if [ ! -d "$policy" ]; then
    rm -rf "${policy:?}.part"
    url='git::https://github.com/victor-software-house/actions.git//policy?ref=c36ca36fe657ad69a0f5e445c1be0628fe63b02a'
    if conftest pull --absolute-paths -p "$policy.part" "$url"; then
      mv "$policy.part" "$policy"
    fi
  fi
  trap 'rm -f "$texts"' EXIT
  rmdir "$policy.lock"
  [ -d "$policy" ] || exit 1
fi
sh "$policy/texts.sh" >"$texts" || exit 1
settings=.github/workflow-policy
if [ -d "$render/.github/workflow-policy" ]; then settings="$render/.github/workflow-policy"; fi
set -- -p "$policy" --data "$policy/defaults.yaml" --data "$texts"
if [ -d "$settings" ]; then set -- "$@" -p "$settings"; fi
if [ -f "$settings/config.yaml" ]; then set -- "$@" --data "$settings/config.yaml"; fi
if [ -f .github/actionlint.yaml ]; then set -- "$@" --data .github/actionlint.yaml; fi
set -- "$@" --namespace workflow_drafts
set -- "$@" --namespace workflow_concurrency
set -- "$@" --namespace workflow_labels
set -- "$@" --namespace workflow_permissions
set -- "$@" --namespace workflow_pins
set -- "$@" --namespace workflow_mise_env
set -- "$@" --namespace workflow_scripts
set -- "$@" --namespace workflow_macos_signing
set -- "$@" --namespace workflow_mise_pins
if [ -d "$settings" ] && find "$settings" -type f -name '*_test.rego' | grep -q .; then
  conftest verify --strict -p "$policy" -p "$settings" --data "$policy/defaults.yaml" || exit 1
fi
git ls-files -z \
  ':(glob).github/workflows/*.yml' \
  ':(glob).github/workflows/*.yaml' \
  ':(glob)action.yml' \
  ':(glob)action.yaml' \
  ':(glob)**/action.yml' \
  ':(glob)**/action.yaml' \
  ':(exclude,glob)**/tests/fixtures/**' \
  ':(exclude,glob)**/testdata/**' |
  xargs -0 conftest test --strict "$@"

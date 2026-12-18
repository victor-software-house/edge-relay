#!/bin/sh
# jactionlint runs shellcheck on every run: script, from the search path.
# GitHub runs only the workflows at the repository root, plus composite
# actions (action.yml and action.yaml). The script lints both from the root,
# even in a render below it, such as cli/.
#
# jactionlint exits 3 on a workflow folder with no file (jactionlint 2.5.0).
# The script therefore lints tracked workflows and composite actions only.
# With none, as in a fresh Bun render, nothing runs and the check passes.
#
# :(glob) keeps * in .github/workflows itself, the files GitHub runs. A failing
# git ls-files fails the script. -z hands xargs each path unquoted, whatever it
# contains.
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
git ls-files -z \
  ':(glob).github/workflows/*.yml' \
  ':(glob).github/workflows/*.yaml' \
  ':(glob)action.yml' \
  ':(glob)action.yaml' \
  ':(glob)**/action.yml' \
  ':(glob)**/action.yaml' \
  ':(exclude,glob)**/tests/fixtures/**' \
  ':(exclude,glob)**/testdata/**' |
  xargs -0 jactionlint

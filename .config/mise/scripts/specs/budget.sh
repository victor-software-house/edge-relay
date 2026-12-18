#!/usr/bin/env bash
# The environment variable OPENSPEC_BUDGETS contains the budgets, as
# space-separated name=words pairs:
#
#   OPENSPEC_BUDGETS="proposal=600 design=2500 tasks=1500 note=60 spec=1200 research=2500"
#
# Each name bounds one file of a change:
#
#   proposal   proposal.md
#   design     design.md
#   tasks      tasks.md
#   note       an evidence note in tasks.md
#   spec       specs/**/spec.md
#   research   research.md
#
# Archived changes and the specs under openspec/specs/ are not checked. The
# budgets bound a change's scope, so a change over one is split into smaller
# changes, not cut down to fit.
#
# A word is a whitespace-separated token, as wc -w counts it, so list markers,
# table pipes, code blocks and HTML comments count.
# The count skips a reference-style link definition: `[label]: <url-or-path>`,
# with an optional title in double quotes or parentheses and no prose after it.
# A footnote definition, `[^1]: text`, and a line such as
# `[Note]: some prose` count.
#
# In tasks.md the budget covers the task text: headings, the task lines and
# their Verify lines. An evidence note is a nested list item, with the lines
# indented under it. It starts with a date, such as `  - 2026-11-09 (UTC): …`,
# or with a linked date, such as `  - [2026-11-09][notes]: …`.
# It counts toward its own budget instead.
#
# budget.awk counts the words. It sits beside this file in the package that mise
# unpacks, so the task finds it through its own path.
set -euo pipefail

budget_names="proposal design tasks note spec research"
awk_options=()

# Prints a message about OPENSPEC_BUDGETS and ends the task.
refuse() {
  echo "specs:budget: $*" >&2
  exit 2
}

# Ends the task unless a pair is a known name, an equals sign and a positive
# whole number of words.
check_pair() {
  local pair=$1 name=${1%%=*} words=${1#*=}
  case $pair in
    *=*) ;;
    *) refuse "OPENSPEC_BUDGETS has \"$pair\", which needs =words after the name" ;;
  esac
  case " $budget_names " in
    *" $name "*) ;;
    *) refuse "OPENSPEC_BUDGETS has the unknown budget \"$name\"; the budgets are $budget_names" ;;
  esac
  case $words in
    '' | *[!0-9]* | 0*)
      refuse "OPENSPEC_BUDGETS has \"$pair\"; words must be a positive whole number"
      ;;
  esac
}

# Ends the task unless the names in seen, each between spaces, are every budget.
require_all() {
  local seen=$1 name
  for name in $budget_names; do
    case $seen in
      *" $name "*) ;;
      *) refuse "OPENSPEC_BUDGETS has no budget for $name" ;;
    esac
  done
}

# Fills awk_options with one -v option for each pair of OPENSPEC_BUDGETS.
read_budgets() {
  local pairs pair seen=" "
  read -r -a pairs <<<"${OPENSPEC_BUDGETS:-}"
  if [ "${#pairs[@]}" -eq 0 ]; then
    refuse "OPENSPEC_BUDGETS is not set; set name=words pairs, such as proposal=600"
  fi
  for pair in "${pairs[@]}"; do
    check_pair "$pair"
    case $seen in
      *" ${pair%%=*} "*) refuse "OPENSPEC_BUDGETS has more than one budget for ${pair%%=*}" ;;
    esac
    seen="$seen${pair%%=*} "
    awk_options+=(-v "${pair%%=*}=${pair#*=}")
  done
  require_all "$seen"
}

# Prints each Markdown file of the open changes, one path a line.
change_files() {
  find openspec/changes -path openspec/changes/archive -prune -o -type f -name '*.md' -print |
    LC_ALL=C sort
}

main() {
  read_budgets
  [ -d openspec/changes ] || exit 0
  change_files | awk "${awk_options[@]}" -f "$(dirname "${BASH_SOURCE[0]}")/budget.awk"
}

main

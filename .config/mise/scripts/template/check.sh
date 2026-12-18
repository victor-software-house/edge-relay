#!/usr/bin/env bash
# A newer tag that renders the same files passes with a notice.
# The repo takes the new _commit on its next real change.
#
# TEMPLATE_DRIFT=notice reports drift as a notice and leaves changes in the tree.
# The shared workflow sets it outside update PRs, so new tags never break them.
set -euo pipefail

answers=.copier-answers.yml
drift=${TEMPLATE_DRIFT:-fail}
case "$drift" in
  fail | notice) ;;
  *)
    echo "::error::TEMPLATE_DRIFT is $drift, expected fail or notice."
    exit 1
    ;;
esac

recorded() { sed -n 's/^_commit: //p' "$answers"; }

current=$(recorded)
src=$(sed -n 's/^_src_path: //p' "$answers")
# Copier picks the newest release tag and skips prereleases.
# Only release tags like v1.2.3 count.
tag=$(
  git ls-remote --tags --refs "$src" 'v*' |
    sed 's#.*refs/tags/##' |
    grep -E '^v[0-9]+(\.[0-9]+)*$' |
    sort -V |
    tail -n 1
)
if [ -z "$tag" ]; then
  echo "::error::No release tag in $src."
  exit 1
fi

template=$(mktemp -d)
trap 'rm -rf "$template"' EXIT
# Shallow clones warn on annotated tags, so read mise.toml from a partial clone.
git clone --quiet --filter=blob:none --no-checkout "$src" "$template"
# Run the copier version pinned in that tag's mise.toml.
copier=$(git -C "$template" show "$tag:mise.toml" | sed -n 's/^"pypi:copier" = "\(.*\)"$/\1/p')
if [ -z "$copier" ]; then
  echo "::error::Template $tag pins no copier in mise.toml."
  exit 1
fi

# copier update refuses a dirty tree, so whatever it changes is what the
# newest tag brings.
uvx "copier@$copier" update --quiet --defaults --vcs-ref "$tag"
latest=$(recorded)
changes=$(git status --porcelain --untracked-files=all -- . ":(exclude)$answers")
if [ -n "$changes" ] && [ "$drift" = notice ]; then
  echo "::notice::Template $latest changes this repository, which records $current."
  git status --short -- . ":(exclude)$answers"
  exit 0
fi
if [ -n "$changes" ]; then
  msg="Template $latest changes this repository, which records $current."
  echo "::error::$msg Run copier update and commit the result."
  git status --short -- . ":(exclude)$answers"
  git diff -- . ":(exclude)$answers"
  exit 1
fi
if [ "$latest" = "$current" ]; then
  echo "On the newest template tag, $current (copier $copier)."
else
  echo "::notice::Template $latest renders no change here; the repository records $current."
fi

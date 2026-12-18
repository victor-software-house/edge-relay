#!/usr/bin/env bash
#USAGE arg "<piece>" var=#true help="A piece to turn off, from the pieces or pieces_extra answer"
# Plain copier update deletes files of a dropped piece.
# Render with and without the pieces, then exclude the diff from the update.
#
# Copier then leaves those files alone on later updates.
# Name dependent pieces too, or copier stops with a choice error.
set -euo pipefail

answers=.copier-answers.yml
read -ra off <<<"${usage_piece:?}"
for piece in "${off[@]}"; do
  expr="(.pieces // []) + (.pieces_extra // []) | contains([\"$piece\"])"
  if ! yq -e "$expr" "$answers" >/dev/null 2>&1; then
    echo "template:off: $piece is not on in $answers" >&2
    exit 1
  fi
done

src=$(yq '._src_path' "$answers")
commit=$(yq '._commit' "$answers")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git clone --quiet --filter=blob:none "$src" "$work/template"
copier=$(
  git -C "$work/template" show "$commit:mise.toml" |
    sed -n 's/^"pypi:copier" = "\(.*\)"$/\1/p'
)
list=$(printf '"%s",' "${off[@]}")
yq 'with_entries(select(.key | test("^_") | not))' "$answers" >"$work/on.yml"
drop="[${list%,}]"
yq ".pieces = ((.pieces // []) - $drop) | .pieces_extra = ((.pieces_extra // []) - $drop)" \
  "$work/on.yml" >"$work/off.yml"

files() {
  (cd "$1" && find . -type f ! -name .copier-answers.yml | sed 's|^\./||' | sort)
}

for side in on off; do
  # A dependent piece left on fails copier's choice validator, before any file
  # here changes; its last line names the piece's rule.
  if ! uvx "copier@$copier" copy --quiet --defaults --vcs-ref "$commit" \
    --data-file "$work/$side.yml" "$work/template" "$work/$side" 2>"$work/err"; then
    tail -n 1 "$work/err" >&2
    echo "template:off: nothing changed; name every piece that builds on ${off[*]} too" >&2
    exit 1
  fi
done

paths=()
excludes=()
while IFS= read -r path; do
  paths+=("$path")
  # A leading slash anchors the pattern to the repository root.
  excludes+=(--exclude "/$path")
done < <(comm -23 <(files "$work/on") <(files "$work/off"))

uvx "copier@$copier" update --quiet --defaults --vcs-ref=:current: \
  --data "pieces=$(yq -o json -I0 '.pieces // []' "$work/off.yml")" \
  --data "pieces_extra=$(yq -o json -I0 '.pieces_extra // []' "$work/off.yml")" \
  ${excludes[@]+"${excludes[@]}"}

echo "Turned off ${off[*]}. The repository now owns these files:"
printf '%s\n' ${paths[@]+"${paths[@]}"}

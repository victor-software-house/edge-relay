#!/usr/bin/env bash
#USAGE arg "<piece>" var=#true help="Piece to turn on (from pieces or pieces_extra)"
#USAGE flag "--data <answer>" var=#true help="Answer as key=value; repeat for each"
# copier update renders the pieces' files over the repo's own files.
# Kept files get conflict markers that git diff --check reports.
#
# Recorded answers stay, and new questions take template defaults.
# Pass --data key=value for answers with no default or a different value.
set -euo pipefail

answers=.copier-answers.yml
read -ra on <<<"${usage_piece:?}"
# mise quotes each --data value, so eval splits words while keeping spaces.
data=()
eval "data=(${usage_data:-})"
data_args=()
for answer in "${data[@]+"${data[@]}"}"; do
  case $answer in
    *=*) ;;
    *)
      echo "template:on: --data $answer is not key=value" >&2
      exit 1
      ;;
  esac
  case ${answer%%=*} in
    pieces | pieces_extra)
      echo "template:on: --data cannot set ${answer%%=*}, which the piece arguments set" >&2
      exit 1
      ;;
  esac
  data_args+=(--data "$answer")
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
# The template's own questions show which list each piece belongs to.
# Split templates keep piece choices in copier/questions/pieces.yml.
pieces_match=$(git -C "$work/template" ls-tree -r --name-only "$commit" -- copier/questions/pieces.yml)
pieces_path=${pieces_match:-copier.yml}
git -C "$work/template" show "$commit:$pieces_path" >"$work/pieces.yml"
cp "$answers" "$work/answers.yml"
for piece in "${on[@]}"; do
  q_pieces=".pieces.choices[] | (.value // .) | select(. == \"$piece\")"
  q_extra=".pieces_extra.choices[] | (.value // .) | select(. == \"$piece\")"
  if yq -e "$q_pieces" "$work/pieces.yml" >/dev/null 2>&1; then
    key=pieces
  elif yq -e "$q_extra" "$work/pieces.yml" >/dev/null 2>&1; then
    key=pieces_extra
  else
    echo "template:on: the template at $commit has no piece $piece" >&2
    exit 1
  fi
  yq -i ".$key = (((.$key // []) + [\"$piece\"]) | unique)" "$work/answers.yml"
done

uvx "copier@$copier" update --quiet --defaults --vcs-ref=:current: \
  --data "pieces=$(yq -o json -I0 '.pieces // []' "$work/answers.yml")" \
  --data "pieces_extra=$(yq -o json -I0 '.pieces_extra // []' "$work/answers.yml")" \
  ${data_args[@]+"${data_args[@]}"}

if ! git diff --check; then
  echo "template:on: resolve the conflict markers above, where the repository kept its own file" >&2
  exit 1
fi

# Enabled pieces can add tools missing from the lockfiles.
# Lock only missing tools that `mise lock --dry-run --json` reports.
#
# Run once for the default profiles, then once per tracked mise.<profile>.toml.
# Skip hooks (no lockfile) and local profiles.
lock_missing() {
  local pending missing
  pending=$("$@" mise lock --dry-run --json | yq -p json -o tsv '[.[].name] | unique')
  read -ra missing <<<"$pending"
  if [ -n "$pending" ]; then
    "$@" mise lock "${missing[@]}"
  fi
}

lock_missing env -u MISE_ENV
configs=$(git ls-files --cached --others --exclude-standard -- 'mise.*.toml')
for config in $configs; do
  # The index still lists a profile file deleted from the working tree.
  [ -f "$config" ] || continue
  profile=${config#mise.}
  profile=${profile%.toml}
  case $profile in
    hooks | local | *.local) continue ;;
  esac
  lock_missing env MISE_ENV="$profile"
done

echo "Turned on ${on[*]}."

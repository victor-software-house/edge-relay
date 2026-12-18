#!/usr/bin/env bash
set -euo pipefail

metadata=$(cargo metadata --no-deps --locked --format-version 1)

jq '
  [.packages[]
   | select(.publish != [] and any(.targets[]; any(.kind[]; . == "lib" or . == "proc-macro")))
   | select(
       (.metadata.docs.rs."all-features" != true
        and (.metadata.docs.rs.features | type) != "array")
       or ((.metadata.docs.rs."rustdoc-args" // []) as $a
           | ($a | index("--cap-lints")) as $i
           | $i == null or $a[$i + 1] != "warn"))
   | .name]
  | if length > 0 then
      error("✘ [package.metadata.docs.rs] needs features and --cap-lints warn: \(join(", "))")
    else empty end
' <<<"$metadata"

roots=$(
  jq -r '
    .packages[]
    | select(.publish != [] and (.features | del(.default) | length > 0))
    | .targets[]
    | select(any(.kind[]; . == "lib" or . == "proc-macro"))
    | .src_path
  ' <<<"$metadata"
)

missing=0
while IFS= read -r root; do
  [ -n "$root" ] || continue
  if ! grep -q -F '#![cfg_attr(docsrs, feature(doc_cfg))]' "$root"; then
    echo "✘ no #![cfg_attr(docsrs, feature(doc_cfg))] in $root"
    missing=1
  fi
done <<<"$roots"
[ "$missing" -eq 0 ] || exit 1

pedantic_allow='(^|[^[:alnum:]_-])["'\'']?pedantic["'\'']?'
pedantic_allow+='([[:space:]]*[.][[:space:]]*level)?[[:space:]]*=[[:space:]]*'
pedantic_allow+='(["'\'']allow|[{][^}]*level[[:space:]]*=[[:space:]]*["'\'']allow)'
status=0
git grep -n -E \
  -e "clippy[[:space:]]*::[[:space:]]*missing[-_](errors|panics)[-_]doc" \
  -e "(^|[^[:alnum:]_-])[\"']?missing[-_](errors|panics)[-_]doc[\"']?[[:space:]]*[]=.]" \
  -e "clippy[[:space:]]*::[[:space:]]*pedanti[c]" \
  -e "$pedantic_allow" \
  -e "[[](workspace[.])?lints[.]clippy[.]pedantic[]]" \
  -- '*.rs' '*.toml' '*.sh' 'mise-tasks/**' '.config/mise/**' || status=$?
case $status in
  0)
    echo "✘ keep clippy::missing_{errors,panics}_doc and pedantic at their default levels" >&2
    exit 1
    ;;
  1) ;;
  *) exit "$status" ;;
esac

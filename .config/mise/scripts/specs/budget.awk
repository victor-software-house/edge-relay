# Counts the words of each change file named on stdin, one path a line, and
# prints each file over its budget. The budgets arrive as the variables
# proposal, design, tasks, note, spec and research, which budget.sh sets from
# OPENSPEC_BUDGETS.

# BusyBox awk keeps a -v value a string, and would compare 949 > 1200 as
# text. Adding 0 makes each budget a number.
BEGIN { proposal += 0; design += 0; tasks += 0; spec += 0; research += 0; note += 0 }
# A reference-style link definition: a label that is not a footnote, one
# target token, and at most a title in double quotes or parentheses.
BEGIN {
  definition = "^[ \t]*\\[[^]^][^]]*\\]:[ \t]*[^ \t]+"
  definition = definition "([ \t]+(\"[^\"]*\"|\\([^)]*\\)))?[ \t]*$"
}
function budget(path) {
  if (path ~ /^openspec\/changes\/[^\/]+\/proposal\.md$/) return proposal
  if (path ~ /^openspec\/changes\/[^\/]+\/design\.md$/) return design
  if (path ~ /^openspec\/changes\/[^\/]+\/tasks\.md$/) return tasks
  if (path ~ /^openspec\/changes\/[^\/]+\/research\.md$/) return research
  if (path ~ /^openspec\/changes\/[^\/]+\/specs\/.+\/spec\.md$/) return spec
  return 0
}
function end_note() {
  if (in_note && note_words > note) {
    printf "%s:%d: evidence note has %d words, over its budget of %d\n",
      path, note_line, note_words, note
    failed = 1
  }
  in_note = 0
}
{
  path = $0
  limit = budget(path)
  if (limit == 0) next
  is_tasks = path ~ /\/tasks\.md$/
  words = 0
  in_note = 0
  line = 0
  while ((getline text < path) > 0) {
    line++
    # Prose after the target keeps counting, and so does a title in
    # single quotes.
    if (text ~ definition) continue
    n = split(text, tokens)
    if (!is_tasks) { words += n; continue }
    indent = match(text, /[^ \t]/) - 1
    if (in_note && n > 0 && indent <= note_indent) end_note()
    if (!in_note && text ~ /^[ \t]+[-*+][ \t]+\[?[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]/) {
      in_note = 1
      note_indent = indent
      note_line = line
      note_words = 0
    }
    if (in_note) note_words += n
    else words += n
  }
  close(path)
  if (is_tasks) end_note()
  if (words > limit) {
    printf "%s: %d words, over its budget of %d\n", path, words, limit
    failed = 1
  }
}
END {
  if (failed) print "✘ split each change over a budget into smaller changes,",
    "each with its own proposal; do not cut text to fit"
  exit failed
}

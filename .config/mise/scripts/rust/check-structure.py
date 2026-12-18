#!/usr/bin/env python3
"""Check Rust source file limits, directory counts, and integration test layout.

File line counts and flat directory counts are signals of missing module
boundaries, not targets to chase by mechanical splitting.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

WARN_LIMIT = 500
FAIL_LIMIT = 800
TEST_WARN_LIMIT = 500
TEST_FAIL_LIMIT = 800
WARN_DIR_FILES = 8
MAX_DIR_FILES = 12
SINGLE_INTEGRATION_BINARY = True
CARGO_COMMENT_WARN_BLOCK = 6
CARGO_COMMENT_MAX_BLOCK = 10
CARGO_COMMENT_WARN_PERCENT = 40
CARGO_COMMENT_MAX_PERCENT = 50
CARGO_COMMENT_MIN_LINES = 20
GENERATED_PATHS = []
FIXTURE_PATHS = ["tests/fixtures/**", "crates/*/tests/fixtures/**"]
PERF_MANIFEST = "bench/Cargo.toml"
CHECK_FIXTURE_SUFFIX = True
BASELINE_FILE = Path("structure-baseline.toml")

INLINE_TEST_MOD_RULE = r"""
id: inline-test-mod
language: rust
rule:
  all:
    - kind: mod_item
    - has:
        field: body
        kind: declaration_list
    - follows:
        all:
          - kind: attribute_item
          - regex: |
              (?x)^\#\[cfg\((?:(?:[^]"]|"[^"]*")*[(,\s])?
              test(?:[,\s)](?:[^]"]|"[^"]*")*)?\)\]$
          - not:
              regex: '\bnot\s*\((?:(?:[^)"]|"[^"]*")*[(,\s])?test[),\s]'
        stopBy:
          not:
            any:
              - kind: attribute_item
              - kind: line_comment
              - kind: block_comment
"""

OUTLINE_TEST_MOD_RULE = r"""
id: outline-test-mod
language: rust
rule:
  all:
    - kind: mod_item
    - not:
        has:
          field: body
          kind: declaration_list
    - follows:
        all:
          - kind: attribute_item
          - regex: |
              (?x)^\#\[cfg\((?:(?:[^]"]|"[^"]*")*[(,\s])?
              test(?:[,\s)](?:[^]"]|"[^"]*")*)?\)\]$
          - not:
              regex: '\bnot\s*\((?:(?:[^)"]|"[^"]*")*[(,\s])?test[),\s]'
        stopBy:
          not:
            any:
              - kind: attribute_item
              - kind: line_comment
              - kind: block_comment
"""

MOD_NAME_RE = re.compile(r"\bmod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;")
PATH_ATTR_RE = re.compile(r'#\[\s*path\s*=\s*"([^"]+)"\s*\]')
BRACE_RE = re.compile(r"\{([^{}]+)\}")


def expand_braces(pattern: str) -> list[str]:
    match = BRACE_RE.search(pattern)
    if match is None:
        return [pattern]
    prefix = pattern[: match.start()]
    suffix = pattern[match.end() :]
    expanded: list[str] = []
    for option in match.group(1).split(","):
        expanded.extend(expand_braces(f"{prefix}{option}{suffix}"))
    return expanded


def glob_to_regex(pattern: str, *, literal_separator: bool) -> re.Pattern[str]:
    star = "[^/]*" if literal_separator else ".*"
    question = "[^/]" if literal_separator else "."
    parts: list[str] = ["^"]
    idx = 0
    length = len(pattern)
    while idx < length:
        if pattern.startswith("**/", idx):
            parts.append("(?:.*/)?")
            idx += 3
        elif pattern.startswith("**", idx):
            parts.append(".*")
            idx += 2
        else:
            ch = pattern[idx]
            parts.append(star if ch == "*" else question if ch == "?" else re.escape(ch))
            idx += 1
    parts.append("$")
    return re.compile("".join(parts))


def strip_dot_slash(raw: str) -> str:
    cleaned = raw
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.lstrip("/").rstrip("/")


def compile_globs(patterns: list[str], *, literal_separator: bool) -> list[re.Pattern[str]]:
    compiled: list[re.Pattern[str]] = []
    for raw in patterns:
        cleaned = strip_dot_slash(raw)
        for item in expand_braces(cleaned):
            compiled.append(glob_to_regex(item, literal_separator=literal_separator))
    return compiled


GENERATED_REGEXES = compile_globs(GENERATED_PATHS, literal_separator=False)
FIXTURE_REGEXES = compile_globs(FIXTURE_PATHS, literal_separator=False)


def is_fixture(path: Path) -> bool:
    posix = path.as_posix()
    return any(rx.match(posix) is not None for rx in FIXTURE_REGEXES)


def has_generated_header(path: Path) -> bool:
    try:
        with path.open("r", encoding="utf-8", errors="ignore") as handle:
            for _ in range(12):
                line = handle.readline()
                if not line:
                    break
                if line.startswith("// @generated"):
                    return True
                if not line.startswith("//"):
                    return False
    except OSError:
        return False
    return False


def is_generated(path: Path) -> bool:
    posix = path.as_posix()
    return any(rx.match(posix) is not None for rx in GENERATED_REGEXES) or has_generated_header(
        path
    )


def git_ls_files(*patterns: str) -> list[Path]:
    result = subprocess.run(
        ["git", "ls-files", "-z", "--", *patterns],
        check=True,
        capture_output=True,
    )
    paths: list[Path] = []
    for raw in result.stdout.split(b"\0"):
        if not raw:
            continue
        path = Path(raw.decode("utf-8"))
        if path.is_file():
            paths.append(path)
    return sorted(paths)


def run_ast_grep(rule: str, files: list[Path]) -> list[dict]:
    if not files:
        return []
    cmd = ["ast-grep", "scan", "--inline-rules", rule, "--json=stream"]
    cmd.extend(str(p) for p in files)
    result = subprocess.run(cmd, check=False, capture_output=True, text=True)
    if result.returncode not in (0, 1):
        sys.stderr.write(result.stderr)
        sys.exit(result.returncode)
    return [json.loads(line) for line in result.stdout.splitlines() if line.strip()]


def inline_test_lines(files: list[Path]) -> dict[Path, int]:
    counts: dict[Path, int] = {}
    for match in run_ast_grep(INLINE_TEST_MOD_RULE, files):
        resolved = Path(match["file"]).resolve()
        start = match["range"]["start"]["line"]
        end = match["range"]["end"]["line"]
        lines = resolved.read_text(encoding="utf-8").splitlines()
        while start > 0 and lines[start - 1].strip().startswith("#["):
            start -= 1
        counts[resolved] = counts.get(resolved, 0) + (end - start + 1)
    return counts


def resolved_module_candidates(owner: Path, mod_name: str, explicit: str | None) -> list[Path]:
    parent = owner.parent
    if explicit is not None:
        return [(parent / explicit).resolve()]
    base = parent if owner.name in ("lib.rs", "main.rs", "mod.rs") else parent / owner.stem
    return [(base / f"{mod_name}.rs").resolve(), (base / mod_name / "mod.rs").resolve()]


def explicit_path_attr(owner: Path, mod_line: int) -> str | None:
    lines = owner.read_text(encoding="utf-8").splitlines()
    idx = mod_line - 1
    while idx >= 0:
        stripped = lines[idx].strip()
        if not stripped or stripped.startswith("//"):
            idx -= 1
            continue
        if stripped.startswith("#["):
            found = PATH_ATTR_RE.search(stripped)
            if found:
                return found.group(1)
            idx -= 1
            continue
        break
    return None


def moved_test_files(files: list[Path]) -> set[Path]:
    skipped: set[Path] = set()
    for match in run_ast_grep(OUTLINE_TEST_MOD_RULE, files):
        owner = Path(match["file"])
        found = MOD_NAME_RE.search(match["text"])
        if not found:
            continue
        explicit = explicit_path_attr(owner, match["range"]["start"]["line"])
        for candidate in resolved_module_candidates(owner, found.group(1), explicit):
            skipped.add(candidate)
    return skipped


def measure_files(files: list[Path], all_rs: list[Path]) -> tuple[dict[str, int], dict[str, int]]:
    skipped = moved_test_files(files)
    test_dirs = {path.with_suffix("") for path in skipped if path.name != "mod.rs"} | {
        path.parent for path in skipped if path.name == "mod.rs"
    }
    test_lines = inline_test_lines(files)
    measured: dict[str, int] = {}
    measured_tests: dict[str, int] = {}
    for path in files:
        resolved = path.resolve()
        key = path.as_posix()
        total = len(path.read_text(encoding="utf-8").splitlines())
        if resolved in skipped or any(parent in test_dirs for parent in resolved.parents):
            measured_tests[key] = total
            continue
        measured[key] = max(0, total - test_lines.get(resolved, 0))
    for path in all_rs:
        if "src" in path.parts or "tests" not in path.parts:
            continue
        key = path.as_posix()
        measured_tests[key] = len(path.read_text(encoding="utf-8").splitlines())
    return measured, measured_tests


def count_dir_files(measured: dict[str, int]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for name in measured:
        parent = Path(name).parent.as_posix()
        counts[parent] = counts.get(parent, 0) + 1
    return counts


def load_toml(path: Path) -> dict | None:
    if not path.is_file():
        return None
    try:
        with path.open("rb") as fh:
            return tomllib.load(fh)
    except tomllib.TOMLDecodeError:
        return None


def load_baseline(path: Path) -> tuple[dict[str, int], dict[str, int], dict[str, int]]:
    if not path.is_file():
        return {}, {}, {}
    with path.open("rb") as fh:
        data = tomllib.load(fh)
    files = {str(k): int(v) for k, v in data.get("files", {}).items()}
    dirs = {str(k): int(v) for k, v in data.get("directories", {}).items()}
    test_files = {str(k): int(v) for k, v in data.get("test_files", {}).items()}
    return files, dirs, test_files


def write_baseline(
    path: Path,
    measured: dict[str, int],
    dir_counts: dict[str, int],
    measured_tests: dict[str, int],
) -> None:
    lines = [
        f"# Tracked Rust source files over {FAIL_LIMIT} non-test lines at adoption.",
        "# Entries may only shrink and must be removed once they drop within limits.",
        "# Regenerate once at adoption with",
        "# `mise run check:structure -- --write-baseline`.",
        "",
        "[files]",
    ]
    for name, count in sorted(measured.items()):
        if count > FAIL_LIMIT:
            lines.append(f'"{name}" = {count}')
    if MAX_DIR_FILES > 0:
        over_dirs = [
            (name, count) for name, count in sorted(dir_counts.items()) if count > MAX_DIR_FILES
        ]
        if over_dirs:
            lines.extend(["", "[directories]"])
            for name, count in over_dirs:
                lines.append(f'"{name}" = {count}')
    if TEST_FAIL_LIMIT > 0:
        over_tests = [
            (name, count)
            for name, count in sorted(measured_tests.items())
            if count > TEST_FAIL_LIMIT
        ]
        if over_tests:
            lines.extend(["", "[test_files]"])
            for name, count in over_tests:
                lines.append(f'"{name}" = {count}')
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def evaluate_test_files(
    measured_tests: dict[str, int], baseline: dict[str, int]
) -> tuple[list[str], list[str]]:
    warnings: list[str] = []
    errors: list[str] = []
    if TEST_FAIL_LIMIT <= 0:
        if TEST_WARN_LIMIT > 0:
            for name, count in sorted(measured_tests.items()):
                if count > TEST_WARN_LIMIT:
                    warnings.append(
                        f"▲ {name}: {count} test lines (warns over {TEST_WARN_LIMIT})"
                    )
        return warnings, errors
    for name, count in sorted(measured_tests.items()):
        if count > TEST_FAIL_LIMIT:
            limit = baseline.get(name)
            if limit is None:
                errors.append(
                    f"✘ {name}: {count} test lines exceeds limit {TEST_FAIL_LIMIT} "
                    "(split by domain into focused test modules)"
                )
            elif count > limit:
                errors.append(f"✘ {name}: {count} test lines grew past baseline {limit}")
        elif 0 < TEST_WARN_LIMIT < count:
            warnings.append(
                f"▲ {name}: {count} test lines "
                f"(warns over {TEST_WARN_LIMIT}, fails over {TEST_FAIL_LIMIT})"
            )
    for name, limit in sorted(baseline.items()):
        actual = measured_tests.get(name)
        if actual is None:
            errors.append(
                f"✘ {BASELINE_FILE}: stale test file entry {name} "
                "(file no longer measured); remove it"
            )
        elif actual <= TEST_FAIL_LIMIT:
            errors.append(
                f"✘ {BASELINE_FILE}: stale test file entry {name} "
                f"({actual} <= {TEST_FAIL_LIMIT}, was {limit}); remove it"
            )
    return warnings, errors


def evaluate_files(
    measured: dict[str, int], baseline: dict[str, int]
) -> tuple[list[str], list[str]]:
    warnings: list[str] = []
    errors: list[str] = []
    for name, count in sorted(measured.items()):
        if count > FAIL_LIMIT:
            limit = baseline.get(name)
            if limit is None:
                errors.append(f"✘ {name}: {count} lines exceeds limit {FAIL_LIMIT}")
            elif count > limit:
                errors.append(f"✘ {name}: {count} lines grew past baseline {limit}")
        elif count > WARN_LIMIT:
            warnings.append(
                f"▲ {name}: {count} lines (warns over {WARN_LIMIT}, fails over {FAIL_LIMIT})"
            )
    for name, limit in sorted(baseline.items()):
        actual = measured.get(name)
        if actual is None:
            errors.append(
                f"✘ {BASELINE_FILE}: stale entry {name} (file no longer measured); remove it"
            )
        elif actual <= FAIL_LIMIT:
            errors.append(
                f"✘ {BASELINE_FILE}: stale entry {name} "
                f"({actual} <= {FAIL_LIMIT}, was {limit}); remove it"
            )
    return warnings, errors


def evaluate_directories(
    dir_counts: dict[str, int], baseline: dict[str, int]
) -> tuple[list[str], list[str]]:
    warnings: list[str] = []
    errors: list[str] = []
    if MAX_DIR_FILES <= 0:
        if WARN_DIR_FILES > 0:
            for name, count in sorted(dir_counts.items()):
                if count > WARN_DIR_FILES:
                    warnings.append(
                        f"▲ {name}: {count} source files (warns over {WARN_DIR_FILES})"
                    )
        return warnings, errors
    for name, count in sorted(dir_counts.items()):
        if count > MAX_DIR_FILES:
            limit = baseline.get(name)
            if limit is None:
                errors.append(
                    f"✘ {name}: {count} source files exceeds limit {MAX_DIR_FILES} "
                    "(group cohesive modules into subdirectories)"
                )
            elif count > limit:
                errors.append(f"✘ {name}: {count} source files grew past baseline {limit}")
        elif 0 < WARN_DIR_FILES < count:
            warnings.append(
                f"▲ {name}: {count} source files "
                f"(warns over {WARN_DIR_FILES}, fails over {MAX_DIR_FILES})"
            )
    for name, limit in sorted(baseline.items()):
        actual = dir_counts.get(name)
        if actual is None:
            errors.append(
                f"✘ {BASELINE_FILE}: stale directory entry {name} "
                "(directory no longer measured); remove it"
            )
        elif actual <= MAX_DIR_FILES:
            errors.append(
                f"✘ {BASELINE_FILE}: stale directory entry {name} "
                f"({actual} <= {MAX_DIR_FILES}, was {limit}); remove it"
            )
    return warnings, errors


def workspace_manifests() -> list[Path]:
    root = Path("Cargo.toml")
    root_data = load_toml(root)
    if root_data is None:
        return []
    manifests: list[Path] = [root] if isinstance(root_data.get("package"), dict) else []
    workspace = root_data.get("workspace")
    if not isinstance(workspace, dict):
        return manifests
    member_rxs = compile_globs(
        [str(m) for m in workspace.get("members", [])], literal_separator=True
    )
    exclude_rxs = compile_globs(
        [str(e) for e in workspace.get("exclude", [])], literal_separator=True
    )
    for candidate in git_ls_files("*/Cargo.toml"):
        parent = candidate.parent.as_posix()
        included = any(rx.match(parent) is not None for rx in member_rxs)
        excluded = any(rx.match(parent) is not None for rx in exclude_rxs)
        if included and not excluded:
            manifests.append(candidate)
    return sorted(set(manifests))


def nearest_manifest_dir(path: Path, crate_dirs: set[Path]) -> Path | None:
    current = path.parent
    while True:
        if current in crate_dirs:
            return current
        if current == current.parent:
            return None
        current = current.parent


def check_crate_integration(manifest: Path, crate_tests: list[Path]) -> list[str]:
    data = load_toml(manifest)
    if data is None or not crate_tests:
        return []
    package = data.get("package")
    if not isinstance(package, dict):
        return []
    errors: list[str] = []
    label = manifest.as_posix()
    if package.get("autotests") is not False:
        errors.append(f"✘ {label}: missing autotests = false while tests/ has Rust files")
    declared = data.get("test", [])
    if not isinstance(declared, list) or not all(isinstance(entry, dict) for entry in declared):
        errors.append(
            f'✘ {label}: declare one [[test]] with name = "it" and path = "tests/it/main.rs"'
        )
        return errors
    libtest_targets = [entry for entry in declared if entry.get("harness", True) is not False]
    valid_libtest = (
        len(libtest_targets) == 1
        and libtest_targets[0].get("name") == "it"
        and libtest_targets[0].get("path") == "tests/it/main.rs"
    )
    if not valid_libtest:
        errors.append(
            f'✘ {label}: declare one [[test]] with name = "it" and path = "tests/it/main.rs"'
        )
    entry = manifest.parent / "tests" / "it" / "main.rs"
    if entry not in crate_tests:
        errors.append(f"✘ {label}: integration entry {entry.as_posix()} is missing")
    return errors


def evaluate_integration_binaries(all_rs: list[Path]) -> list[str]:
    if not SINGLE_INTEGRATION_BINARY:
        return []
    manifests = workspace_manifests()
    crate_dirs = {m.parent for m in manifests}
    tests_by_crate: dict[Path, list[Path]] = {d: [] for d in crate_dirs}
    for rs_file in all_rs:
        owner = nearest_manifest_dir(rs_file, crate_dirs)
        if owner is None:
            continue
        rel = rs_file.relative_to(owner)
        if rel.parts and rel.parts[0] == "tests":
            tests_by_crate[owner].append(rs_file)
    errors: list[str] = []
    for manifest in manifests:
        errors.extend(check_crate_integration(manifest, tests_by_crate[manifest.parent]))
    return errors


def advance_toml_multiline_state(line: str, state: str | None) -> str | None:
    idx = 0
    length = len(line)
    while idx < length:
        if state is not None:
            if state == '"""' and line[idx] == "\\":
                idx += 2
                continue
            if line.startswith(state, idx):
                state = None
                idx += 3
                continue
            idx += 1
            continue
        ch = line[idx]
        if ch == "#":
            break
        if line.startswith('"""', idx):
            state = '"""'
            idx += 3
            continue
        if line.startswith("'''", idx):
            state = "'''"
            idx += 3
            continue
        if ch == '"':
            idx += 1
            while idx < length:
                if line[idx] == "\\":
                    idx += 2
                    continue
                if line[idx] == '"':
                    idx += 1
                    break
                idx += 1
            continue
        if ch == "'":
            idx += 1
            while idx < length and line[idx] != "'":
                idx += 1
            if idx < length:
                idx += 1
            continue
        idx += 1
    return state


def is_document_features_comment(stripped: str) -> bool:
    return (
        stripped == "##"
        or stripped.startswith("## ")
        or stripped == "#!"
        or stripped.startswith("#! ")
    )


def is_document_features_table(table: str) -> bool:
    return (
        table == "features"
        or table == "dependencies"
        or table.startswith("dependencies.")
        or (
            table.startswith("target.")
            and (table.endswith(".dependencies") or ".dependencies." in table)
        )
    )


def evaluate_cargo_manifest_comments(manifest: Path) -> tuple[list[str], list[str]]:
    try:
        lines = manifest.read_text(encoding="utf-8").splitlines()
    except OSError:
        return [], []
    label = manifest.as_posix()
    warnings: list[str] = []
    errors: list[str] = []

    multiline_state: str | None = None
    current_table = ""
    comment_rows: list[int] = []
    non_blank = 0
    for lineno, line in enumerate(lines, 1):
        in_multiline = multiline_state is not None
        stripped = line.strip()
        if not in_multiline:
            if not stripped:
                continue
            if stripped.startswith("#"):
                if is_document_features_table(current_table) and is_document_features_comment(
                    stripped
                ):
                    continue
                non_blank += 1
                comment_rows.append(lineno)
                continue
            if stripped.startswith("[") and not stripped.startswith("[["):
                header = stripped.split("#", 1)[0].strip()
                if header.startswith("[") and header.endswith("]"):
                    current_table = header[1:-1].strip()
            elif stripped.startswith("[["):
                current_table = ""
        if stripped or in_multiline:
            non_blank += 1
        multiline_state = advance_toml_multiline_state(line, multiline_state)

    if CARGO_COMMENT_WARN_BLOCK > 0 or CARGO_COMMENT_MAX_BLOCK > 0:
        idx = 0
        while idx < len(comment_rows):
            start_line = comment_rows[idx]
            end = idx
            while end + 1 < len(comment_rows) and comment_rows[end + 1] == comment_rows[end] + 1:
                end += 1
            block_len = comment_rows[end] - start_line + 1
            if 0 < CARGO_COMMENT_MAX_BLOCK < block_len:
                errors.append(
                    f"✘ {label}:{start_line}: comment block is {block_len} lines "
                    f"(max {CARGO_COMMENT_MAX_BLOCK}; keep notes concise and move history to Git or docs)"
                )
            elif 0 < CARGO_COMMENT_WARN_BLOCK < block_len:
                warnings.append(
                    f"▲ {label}:{start_line}: comment block is {block_len} lines "
                    f"(warns over {CARGO_COMMENT_WARN_BLOCK}, fails over {CARGO_COMMENT_MAX_BLOCK})"
                )
            idx = end + 1

    if (
        (CARGO_COMMENT_WARN_PERCENT > 0 or CARGO_COMMENT_MAX_PERCENT > 0)
        and non_blank >= CARGO_COMMENT_MIN_LINES
    ):
        comment_count = len(comment_rows)
        percent = (comment_count * 100) // non_blank
        if (
            CARGO_COMMENT_MAX_PERCENT > 0
            and comment_count * 100 > CARGO_COMMENT_MAX_PERCENT * non_blank
        ):
            errors.append(
                f"✘ {label}: {percent}% comment lines ({comment_count}/{non_blank}) "
                f"exceeds max {CARGO_COMMENT_MAX_PERCENT}%"
            )
        elif (
            CARGO_COMMENT_WARN_PERCENT > 0
            and comment_count * 100 > CARGO_COMMENT_WARN_PERCENT * non_blank
        ):
            warnings.append(
                f"▲ {label}: {percent}% comment lines ({comment_count}/{non_blank}, "
                f"warns over {CARGO_COMMENT_WARN_PERCENT}%, fails over {CARGO_COMMENT_MAX_PERCENT}%)"
            )

    return warnings, errors


def evaluate_cargo_comments() -> tuple[list[str], list[str]]:
    if (
        CARGO_COMMENT_WARN_BLOCK == 0
        and CARGO_COMMENT_MAX_BLOCK == 0
        and CARGO_COMMENT_WARN_PERCENT == 0
        and CARGO_COMMENT_MAX_PERCENT == 0
    ):
        return [], []
    manifests = workspace_manifests()
    root = Path("Cargo.toml")
    if root.is_file() and root not in manifests:
        manifests = [root, *manifests]
    warnings: list[str] = []
    errors: list[str] = []
    for manifest in manifests:
        w, e = evaluate_cargo_manifest_comments(manifest)
        warnings.extend(w)
        errors.extend(e)
    return warnings, errors


def is_asset_file(path: Path) -> bool:
    parts = path.parts
    return any(
        parts[idx] == "src" and idx + 1 < len(parts) and parts[idx + 1] == "assets"
        for idx in range(len(parts) - 1)
    )


CONVENTIONAL_TXT_NAMES = frozenset(
    {
        "CMakeLists.txt",
        "humans.txt",
        "requirements.txt",
        "robots.txt",
        "security.txt",
    }
)


def is_legal_notice(name: str) -> bool:
    upper = name.upper()
    return upper.startswith(("LICENSE", "LICENCE", "NOTICE", "COPYING"))


def evaluate_fixture_suffixes() -> list[str]:
    if not CHECK_FIXTURE_SUFFIX:
        return []
    errors: list[str] = []
    for path in git_ls_files():
        in_fixture = is_fixture(path)
        in_assets = is_asset_file(path)
        if not in_fixture and not in_assets:
            continue
        name = path.name
        if name.endswith(".fixture"):
            real_name = name.removesuffix(".fixture")
            errors.append(
                f"✘ {path.as_posix()}: rename to {real_name} "
                "(fixture directories already skip linters; do not add a .fixture suffix)"
            )
        elif name.endswith(".txt") and not is_legal_notice(name) and name not in CONVENTIONAL_TXT_NAMES:
            stem = name.removesuffix(".txt")
            if "." in stem:
                errors.append(
                    f"✘ {path.as_posix()}: rename to {stem} "
                    "(use the real language extension instead of a .txt suffix)"
                )
            else:
                errors.append(
                    f"✘ {path.as_posix()}: replace .txt with a real language or format extension "
                    "(do not use .txt for fixtures or embedded assets)"
                )
    return errors


def iter_manifest_dep_tables(data: dict[str, object]) -> list[dict[str, object]]:
    tables: list[dict[str, object]] = []
    for key in ("dependencies", "dev-dependencies", "build-dependencies"):
        table = data.get(key)
        if isinstance(table, dict):
            tables.append(table)
    workspace = data.get("workspace")
    if isinstance(workspace, dict):
        ws_deps = workspace.get("dependencies")
        if isinstance(ws_deps, dict):
            tables.append(ws_deps)
    targets = data.get("target")
    if isinstance(targets, dict):
        for cfg_table in targets.values():
            if not isinstance(cfg_table, dict):
                continue
            for key in ("dependencies", "dev-dependencies", "build-dependencies"):
                table = cfg_table.get(key)
                if isinstance(table, dict):
                    tables.append(table)
    patch = data.get("patch")
    if isinstance(patch, dict):
        for source_table in patch.values():
            if isinstance(source_table, dict):
                tables.append(source_table)
    return tables


def is_parent_path(raw: str) -> bool:
    return ".." in Path(raw.replace("\\", "/")).parts


def evaluate_cargo_parent_paths() -> list[str]:
    perf_path = Path(PERF_MANIFEST).as_posix()
    errors: list[str] = []
    for manifest in git_ls_files("Cargo.toml", "**/Cargo.toml"):
        if is_generated(manifest) or is_fixture(manifest):
            continue
        posix = manifest.as_posix()
        if posix == perf_path or "fuzz" in manifest.parts:
            continue
        try:
            data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
            continue
        for dep_table in iter_manifest_dep_tables(data):
            for name, spec in dep_table.items():
                if not isinstance(spec, dict):
                    continue
                raw_path = spec.get("path")
                if isinstance(raw_path, str) and is_parent_path(raw_path):
                    errors.append(
                        f"✘ {posix}: dependency '{name}' climbs with '..' ({raw_path}); "
                        "join the root Cargo workspace and inherit with workspace = true"
                    )
    return errors


VER_CONFIG_CANDIDATES = (
    Path(".config/ver.toml"),
    Path(".config/ver.yaml"),
    Path(".config/ver.yml"),
    Path(".ctl/ver.yaml"),
)
MUSL_ALLOCATOR_CRATES = frozenset(
    {
        "mimalloc",
        "tikv-jemallocator",
        "jemallocator",
        "snmalloc-rs",
        "rpmalloc",
    }
)


TRIPLE_ARCH_PROFILES: dict[str, tuple[str, str]] = {
    "x86_64": ("x86_64", "64"),
    "aarch64": ("aarch64", "64"),
    "armv7": ("arm", "32"),
    "arm": ("arm", "32"),
    "i686": ("x86", "32"),
    "i586": ("x86", "32"),
    "riscv64": ("riscv64", "64"),
    "powerpc64": ("powerpc64", "64"),
    "s390x": ("s390x", "64"),
    "loongarch64": ("loongarch64", "64"),
}


ARCH_ALIASES: dict[str, str] = {
    "arm64": "aarch64",
    "amd64": "x86_64",
    "x64": "x86_64",
    "x86": "i686",
}


def profile_from_musl_label(label: str) -> tuple[str, str] | None:
    lower = label.lower()
    if re.search(r"(?:^|[^a-z0-9])(x86[-_]64|amd64)(?![0-9])", lower):
        return TRIPLE_ARCH_PROFILES["x86_64"]
    for raw_token in re.split(r"[^a-z0-9]+", lower):
        token = ARCH_ALIASES.get(raw_token, raw_token)
        if token in TRIPLE_ARCH_PROFILES:
            return TRIPLE_ARCH_PROFILES[token]
        if token.startswith("armv7"):
            return TRIPLE_ARCH_PROFILES["armv7"]
        if token.startswith("riscv64"):
            return TRIPLE_ARCH_PROFILES["riscv64"]
        if token.startswith("powerpc64"):
            return TRIPLE_ARCH_PROFILES["powerpc64"]
    return None


def yaml_assets_musl_labels(text: str) -> list[str]:
    labels: list[str] = []
    in_assets = False
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0:
            in_assets = line.lstrip(" ").startswith("assets:")
            continue
        if not in_assets:
            continue
        stripped = line.strip()
        if stripped.startswith("triple:"):
            val = stripped.split(":", 1)[1].strip().strip("'\"")
            if "musl" in val.lower():
                labels.append(val)
        elif ":" in stripped:
            key = stripped.split(":", 1)[0].strip().strip("'\"")
            if "musl" in key.lower():
                labels.append(key)
    return labels


def ver_config_musl_targets() -> tuple[Path, list[tuple[str, str] | None]] | None:
    for path in VER_CONFIG_CANDIDATES:
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        labels: list[str] = []
        if path.suffix == ".toml":
            try:
                data = tomllib.loads(text)
            except tomllib.TOMLDecodeError:
                continue
            assets = data.get("assets")
            if not isinstance(assets, dict):
                continue
            for key, entry in assets.items():
                triple = entry.get("triple", "") if isinstance(entry, dict) else ""
                if "musl" in str(triple).lower():
                    labels.append(str(triple))
                elif "musl" in str(key).lower():
                    labels.append(str(key))
        else:
            labels = yaml_assets_musl_labels(text)
        if labels:
            profiles = list(dict.fromkeys(profile_from_musl_label(lbl) for lbl in labels))
            return path, profiles
    return None


def split_cfg_args(text: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    in_str = False
    start = 0
    for idx, ch in enumerate(text):
        if ch == '"':
            in_str = not in_str
        elif not in_str:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            elif ch == "," and depth == 0:
                parts.append(text[start:idx].strip())
                start = idx + 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def eval_cfg_for_profile(expr: str, profile: tuple[str, str] | None) -> bool | None:
    s = re.sub(r"\s+\(", "(", expr.strip())
    if s.startswith("all(") and s.endswith(")"):
        values = [eval_cfg_for_profile(arg, profile) for arg in split_cfg_args(s[4:-1])]
        if any(v is False for v in values):
            return False
        if all(v is True for v in values):
            return True
        return None
    if s.startswith("any(") and s.endswith(")"):
        values = [eval_cfg_for_profile(arg, profile) for arg in split_cfg_args(s[4:-1])]
        if any(v is True for v in values):
            return True
        if all(v is False for v in values):
            return False
        return None
    if s.startswith("not(") and s.endswith(")"):
        inner = eval_cfg_for_profile(s[4:-1], profile)
        return None if inner is None else (not inner)
    compact = re.sub(r"\s+", "", s).lower()
    if compact in ("unix", 'target_family="unix"', 'target_os="linux"', 'target_env="musl"'):
        return True
    if compact in ("windows", 'target_family="windows"'):
        return False
    if compact.startswith("target_os="):
        return compact == 'target_os="linux"'
    if compact.startswith("target_env="):
        return compact == 'target_env="musl"'
    if compact.startswith("target_family="):
        return compact == 'target_family="unix"'
    if compact.startswith("target_vendor="):
        return compact == 'target_vendor="unknown"'
    if compact.startswith("target_pointer_width="):
        return None if profile is None else compact == f'target_pointer_width="{profile[1]}"'
    if compact.startswith("target_arch="):
        return None if profile is None else compact == f'target_arch="{profile[0]}"'
    return None


def target_cfg_covers_musl(cfg_key: str, profiles: list[tuple[str, str] | None]) -> bool:
    key = re.sub(r"\s+\(", "(", cfg_key.strip())
    if key.startswith("cfg(") and key.endswith(")"):
        return any(eval_cfg_for_profile(key[4:-1], profile) is True for profile in profiles)
    return "musl" in key.lower()


def manifest_declares_musl_allocator(
    data: dict[str, object], profiles: list[tuple[str, str] | None]
) -> bool:
    dep_tables: list[object] = [data.get("dependencies")]
    targets = data.get("target")
    if isinstance(targets, dict):
        for cfg_key, cfg_table in targets.items():
            if not target_cfg_covers_musl(str(cfg_key), profiles):
                continue
            if isinstance(cfg_table, dict):
                dep_tables.append(cfg_table.get("dependencies"))
    for table in dep_tables:
        if not isinstance(table, dict):
            continue
        for name, spec in table.items():
            pkg_name = name
            if isinstance(spec, dict) and isinstance(spec.get("package"), str):
                pkg_name = spec["package"]
            if pkg_name in MUSL_ALLOCATOR_CRATES:
                return True
    return False


def has_global_allocator_in_sources(all_rs: list[Path]) -> bool:
    for path in all_rs:
        if any(part in ("tests", "examples", "benches") for part in path.parts):
            continue
        if "src" not in path.parts:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        for raw_line in text.splitlines():
            code = raw_line.split("//", 1)[0]
            if "#[global_allocator]" in code:
                return True
    return False


def evaluate_musl_allocator(all_rs: list[Path]) -> list[str]:
    found = ver_config_musl_targets()
    if found is None:
        return []
    ver_path, profiles = found
    manifests = workspace_manifests()
    root = Path("Cargo.toml")
    if root.is_file() and root not in manifests:
        manifests = [root, *manifests]

    has_allocator_dep = False
    for manifest in manifests:
        try:
            data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
            continue
        if manifest == root:
            for section in ("workspace", "package"):
                table = data.get(section)
                if not isinstance(table, dict):
                    continue
                metadata = table.get("metadata")
                if not isinstance(metadata, dict):
                    continue
                opt_out = metadata.get("musl-allocator")
                if isinstance(opt_out, dict) and opt_out.get("allow_default") is True:
                    reason = opt_out.get("reason")
                    if isinstance(reason, str) and reason.strip():
                        return []
                    return [
                        f"✘ {manifest.as_posix()}: [{section}.metadata.musl-allocator] "
                        "allow_default = true requires a non-empty reason"
                    ]
        if manifest_declares_musl_allocator(data, profiles):
            has_allocator_dep = True

    errors: list[str] = []
    if not has_allocator_dep:
        errors.append(
            f"✘ {ver_path.as_posix()} declares a musl target without a musl allocator dependency; "
            "add mimalloc under [target.'cfg(target_env = \"musl\")'.dependencies] "
            "or opt out with [workspace.metadata.musl-allocator] allow_default = true and reason"
        )
    if not has_global_allocator_in_sources(all_rs):
        errors.append(
            f"✘ {ver_path.as_posix()} declares a musl target without #[global_allocator] in any crate source; "
            "install MiMalloc behind #[cfg(target_env = \"musl\")] in main.rs "
            "or opt out with [workspace.metadata.musl-allocator] allow_default = true and reason"
        )
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description="Check Rust structural limits.")
    parser.add_argument(
        "--write-baseline",
        action="store_true",
        help="Write structure-baseline.toml from files and directories over limits.",
    )
    args = parser.parse_args()

    all_rs = [p for p in git_ls_files("*.rs") if not is_generated(p) and not is_fixture(p)]
    src_files = [p for p in all_rs if "src" in p.parts]
    measured, measured_tests = measure_files(src_files, all_rs)
    dir_counts = count_dir_files(measured)
    if args.write_baseline:
        write_baseline(BASELINE_FILE, measured, dir_counts, measured_tests)
        return 0

    file_baseline, dir_baseline, test_baseline = load_baseline(BASELINE_FILE)
    warnings, errors = evaluate_files(measured, file_baseline)
    test_warnings, test_errors = evaluate_test_files(measured_tests, test_baseline)
    dir_warnings, dir_errors = evaluate_directories(dir_counts, dir_baseline)
    cargo_warnings, cargo_errors = evaluate_cargo_comments()
    warnings.extend(test_warnings)
    warnings.extend(dir_warnings)
    warnings.extend(cargo_warnings)
    errors.extend(test_errors)
    errors.extend(dir_errors)
    errors.extend(cargo_errors)
    errors.extend(evaluate_integration_binaries(all_rs))
    errors.extend(evaluate_fixture_suffixes())
    errors.extend(evaluate_cargo_parent_paths())
    errors.extend(evaluate_musl_allocator(all_rs))
    for line in warnings:
        print(line, file=sys.stderr)
    for line in errors:
        print(line, file=sys.stderr)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())

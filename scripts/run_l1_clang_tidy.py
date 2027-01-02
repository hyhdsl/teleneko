#!/usr/bin/env python3
"""L1 static analysis gate: runs clang-tidy across tracked C++ translation units.

Consumes the CMake-generated `compile_commands.json` database and enforces the
repository's `.clang-tidy` policy (including `-warnings-as-errors`) in parallel
across all first-party production C++ translation units under `SOURCE_ROOTS`.

Exit-code contract:
  - 0: All matching translation units passed with 0 diagnostics (or 0 files matched).
  - 1: One or more translation units emitted clang-tidy diagnostics or failed.
  - 2: Prerequisite error (`compile_commands.json` missing in `--build-dir`).
"""

import argparse
import concurrent.futures
import os
import subprocess
import sys
from pathlib import Path

# Production C++ source directories covered by the L1 clang-tidy quality gate.
SOURCE_ROOTS = ("shared/src/", "server-core/src/", "server-cli/src/", "client-core/src/")


def collect_sources(repo_root: Path, changed_only: bool, base_ref: str) -> list[Path]:
    """Collect tracked (or git-modified) `.cpp` files under `SOURCE_ROOTS`."""
    if changed_only:
        # Filter to Added/Copied/Modified/Renamed files to skip deleted paths.
        cmd = ["git", "diff", "--name-only", "--diff-filter=ACMR", base_ref]
    else:
        cmd = ["git", "ls-files"]
    out = subprocess.check_output(cmd, cwd=repo_root, text=True).splitlines()
    files: list[Path] = []
    for rel in out:
        norm = rel.replace("\\", "/")
        if norm.endswith(".cpp") and norm.startswith(SOURCE_ROOTS):
            full = repo_root / norm
            if full.exists():
                files.append(full)
    return sorted(files)


def run_one(clang_tidy_bin: str, build_dir: Path, repo_root: Path, src: Path) -> tuple[str, int, str]:
    """Invoke clang-tidy on a single translation unit and return `(rel_path, rc, output)`."""
    rel = src.relative_to(repo_root).as_posix()
    cmd = [
        clang_tidy_bin,
        "-p",
        str(build_dir),
        "--quiet",
        str(src),
    ]
    # Merge stderr into stdout so diagnostic context stays grouped per file.
    proc = subprocess.run(cmd, cwd=repo_root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return rel, proc.returncode, proc.stdout


def main() -> int:
    """CLI entry point orchestrating parallel clang-tidy execution and reporting."""
    parser = argparse.ArgumentParser(description="Run Teleneko L1 clang-tidy gate.")
    parser.add_argument("--build-dir", required=True, help="CMake build directory containing compile_commands.json")
    parser.add_argument("--clang-tidy", default="clang-tidy", help="clang-tidy executable path")
    parser.add_argument("--jobs", type=int, default=min(4, os.cpu_count() or 2), help="Parallel worker count")
    parser.add_argument("--changed-only", action="store_true", help="Only analyze git-modified C++ files")
    parser.add_argument("--base-ref", default="HEAD~1", help="Base ref for --changed-only")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    build_dir = Path(args.build_dir).resolve()
    compile_db = build_dir / "compile_commands.json"
    if not compile_db.is_file():
        print(f"ERROR: compile_commands.json not found at {compile_db}", file=sys.stderr)
        return 2

    sources = collect_sources(repo_root, args.changed_only, args.base_ref)
    if not sources:
        print("L1 clang-tidy: 0 matching C++ source files to analyze (PASS).")
        return 0

    print(f"L1 clang-tidy: analyzing {len(sources)} translation units with {args.jobs} worker(s)...")
    failures: list[tuple[str, int, str]] = []
    # Execute clang-tidy subprocesses concurrently; print diagnostics as each finishes.
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        futs = [pool.submit(run_one, args.clang_tidy, build_dir, repo_root, s) for s in sources]
        for fut in concurrent.futures.as_completed(futs):
            rel, rc, output = fut.result()
            if rc != 0:
                failures.append((rel, rc, output))
                print(f"[FAIL] {rel} (exit={rc})")
                if output.strip():
                    print(output.rstrip())
            else:
                print(f"[PASS] {rel}")

    if failures:
        print(f"\nL1 clang-tidy FAILED: {len(failures)}/{len(sources)} file(s) had diagnostics.", file=sys.stderr)
        return 1

    print(f"\nL1 clang-tidy PASSED: {len(sources)}/{len(sources)} file(s) clean (0 warnings/errors).")
    return 0


if __name__ == "__main__":
    sys.exit(main())

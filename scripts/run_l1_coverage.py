#!/usr/bin/env python3
"""L1 coverage gate: runs gcovr and enforces core module line coverage thresholds.

Evaluates two security-critical scopes from a coverage-instrumented CMake build
after unit/integration tests have generated `.gcda` execution counts:
  1. `shared/crypto` (`shared/src/crypto/*.cpp`): cryptographic primitives,
     envelopes, key exchange, Merkle tree, TOTP, and OpenPGP verification.
  2. `server/storage` (`server-core/src/storage/sqlite/*.cpp`, and optionally
     `mysql/*.cpp` when `--include-mysql` is supplied): Track A persistence.

Exit-code contract:
  - 0: Every evaluated scope has `line_total > 0` and meets or exceeds its
       minimum line coverage threshold (default 85.0%).
  - 1: One or more scopes fell below threshold or reported 0 measurable lines.
  - Non-zero exception exit if `gcovr` itself fails to parse `.gcda`/`.gcno`.
"""

import argparse
import json
import subprocess
import sys
from pathlib import Path


def measure_scope(repo_root: Path, obj_dir: Path, filter_regex: str, jobs: int) -> tuple[float, int, int, list[tuple[str, float, int, int]]]:
    """Invoke `gcovr --json-summary` for one object directory and regex filter.

    Returns `(line_percent, line_covered, line_total, sorted_per_file_stats)`.
    """
    cmd = [
        "gcovr",
        "-j",
        str(max(1, jobs)),
        "--root",
        str(repo_root),
        "--object-directory",
        str(obj_dir),
        "--filter",
        filter_regex,
        # Exclude compiler-synthesized exception-unwind and unreachable branches.
        "--exclude-unreachable-branches",
        "--exclude-throw-branches",
        "--json-summary",
        "-",
        str(obj_dir),
    ]
    proc = subprocess.run(cmd, cwd=repo_root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"gcovr failed (rc={proc.returncode}): {proc.stderr.strip()}")
    summary = json.loads(proc.stdout)
    line_covered = int(summary.get("line_covered", 0))
    line_total = int(summary.get("line_total", 0))
    line_percent = float(summary.get("line_percent", 0.0))
    per_file: list[tuple[str, float, int, int]] = []
    for entry in summary.get("files", []):
        per_file.append((
            str(entry.get("filename", "")),
            float(entry.get("line_percent", 0.0)),
            int(entry.get("line_covered", 0)),
            int(entry.get("line_total", 0)),
        ))
    return line_percent, line_covered, line_total, sorted(per_file)


def main() -> int:
    """CLI entry point resolving target object dirs and verifying coverage gates."""
    parser = argparse.ArgumentParser(description="Enforce Teleneko L1 gcovr coverage thresholds.")
    parser.add_argument("--build-dir", required=True, help="Coverage CMake build directory")
    parser.add_argument("--min-crypto-lines", type=float, default=85.0, help="Min line coverage % for shared/src/crypto")
    parser.add_argument("--min-storage-lines", type=float, default=85.0, help="Min line coverage % for server-core/src/storage/sqlite")
    parser.add_argument("--include-mysql", action="store_true", help="Also include server-core/src/storage/mysql in storage scope")
    parser.add_argument("--jobs", type=int, default=4, help="Parallel gcov workers")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    build_dir = Path(args.build_dir).resolve()

    # Narrow object search to target CMakeFiles subdir for faster gcov scanning,
    # falling back to the component build root if generator layout differs.
    crypto_obj = build_dir / "shared" / "CMakeFiles" / "teleneko_shared.dir" / "src" / "crypto"
    if not crypto_obj.is_dir():
        crypto_obj = build_dir / "shared"

    storage_obj = (
        build_dir / "server-core" / "CMakeFiles" / "teleneko_server_storage.dir" / "src" / "storage"
        if args.include_mysql
        else build_dir / "server-core" / "CMakeFiles" / "teleneko_server_storage.dir" / "src" / "storage" / "sqlite"
    )
    if not storage_obj.is_dir():
        storage_obj = build_dir / "server-core"

    storage_filter = (
        r"server-core/src/storage/(sqlite|mysql)/.*\.cpp$"
        if args.include_mysql
        else r"server-core/src/storage/sqlite/.*\.cpp$"
    )
    scopes = [
        ("shared/crypto", crypto_obj, r"shared/src/crypto/.*\.cpp$", args.min_crypto_lines),
        ("server/storage", storage_obj, storage_filter, args.min_storage_lines),
    ]

    all_ok = True
    for label, obj_dir, regex, threshold in scopes:
        pct, covered, total, files = measure_scope(repo_root, obj_dir, regex, args.jobs)
        # Require total > 0 so misconfigured builds with 0 .gcda files cannot silently pass.
        passed = total > 0 and pct >= threshold
        status = "PASS" if passed else "FAIL"
        print(f"[{status}] {label}: {pct:.2f}% ({covered}/{total} lines; required >= {threshold:.1f}%)")
        for fname, fpct, fcov, ftot in files:
            print(f"    - {fname}: {fpct:.2f}% ({fcov}/{ftot})")
        if not passed:
            all_ok = False

    if not all_ok:
        print("\nL1 coverage gate FAILED.", file=sys.stderr)
        return 1
    print("\nL1 coverage gate PASSED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""L2 libFuzzer smoke runner across all 8 untrusted parsing surfaces.

Executes time- and iteration-bounded libFuzzer harnesses built with Clang
AddressSanitizer (ASan) + UndefinedBehaviorSanitizer (UBSan) against every
untrusted network, storage, crypto-container, and media parser entry point.

Exit-code contract:
  - 0: All 8 fuzz binaries exist and completed with 0 crashes and 0 sanitizer
       violations.
  - 1: One or more fuzz binaries were missing or exited non-zero (crash, ASan,
       or UBSan failure; crash artifacts written with `/tmp/teleneko_fuzz_`).
"""

import argparse
import os
import subprocess
import sys
from pathlib import Path

# Exhaustive list of L2 untrusted-input fuzz targets built under tests/fuzz/.
FUZZ_TARGETS = [
    "fuzz_binary_frame_header",
    "fuzz_control_plane_http",
    "fuzz_toml_config_parser",
    "fuzz_encrypted_local_vault",
    "fuzz_dual_key_envelope",
    "fuzz_epoch_key_distributor",
    "fuzz_protobuf_entry_points",
    "fuzz_in_memory_media_decoder",
]


def main() -> int:
    """CLI entry point invoking each libFuzzer target sequentially with ASan/UBSan."""
    parser = argparse.ArgumentParser(description="Run all 8 Teleneko L2 libFuzzer targets.")
    parser.add_argument("--build-dir", required=True, help="CMake fuzz build directory")
    parser.add_argument("--runs", type=int, default=5000, help="libFuzzer -runs count per target")
    parser.add_argument("--max-total-time", type=int, default=15, help="Max seconds per target")
    parser.add_argument("--max-len", type=int, default=4096, help="Max input size in bytes")
    args = parser.parse_args()

    fuzz_dir = Path(args.build_dir).resolve() / "tests" / "fuzz"
    env = os.environ.copy()
    # Keep full ASan + UBSan active; disable LSan ptrace stop-the-world for unprivileged containers.
    env.setdefault("ASAN_OPTIONS", "detect_leaks=0:halt_on_error=1")
    env.setdefault("UBSAN_OPTIONS", "print_stacktrace=1:halt_on_error=1")

    failures: list[str] = []
    for name in FUZZ_TARGETS:
        binary = fuzz_dir / name
        if not binary.is_file():
            print(f"[FAIL] Missing fuzz binary: {binary}", file=sys.stderr)
            failures.append(name)
            continue

        # Bound runs, wall time, and input length so CI smoke runs stay deterministic.
        cmd = [
            str(binary),
            f"-runs={args.runs}",
            f"-max_total_time={args.max_total_time}",
            f"-max_len={args.max_len}",
            "-artifact_prefix=/tmp/teleneko_fuzz_",
            "-print_final_stats=1",
        ]
        print(f"=== Running {name} (-runs={args.runs}, -max_total_time={args.max_total_time}s) ===")
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
        summary_lines = [
            ln for ln in proc.stdout.splitlines()
            if "Done " in ln or "stat::" in ln or "ERROR" in ln or "SUMMARY:" in ln
        ]
        for ln in summary_lines[-8:]:
            print("  " + ln)
        if proc.returncode != 0:
            print(f"[FAIL] {name} exited with code {proc.returncode}", file=sys.stderr)
            print(proc.stdout[-2000:], file=sys.stderr)
            failures.append(name)
        else:
            print(f"[PASS] {name}: 0 crashes, 0 ASan/UBSan violations.")

    if failures:
        print(f"\nL2 libFuzzer suite FAILED ({len(failures)}/{len(FUZZ_TARGETS)}).", file=sys.stderr)
        return 1

    print(f"\nL2 libFuzzer suite PASSED ({len(FUZZ_TARGETS)}/{len(FUZZ_TARGETS)} targets clean).")
    return 0


if __name__ == "__main__":
    sys.exit(main())

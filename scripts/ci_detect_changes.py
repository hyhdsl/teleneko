#!/usr/bin/env python3
"""Branch-protection-safe CI change classifier for teleneko.

Computes job-level outputs (`linux_changed`, `windows_changed`, `reason`) from
the git diff between base and head so GitHub Actions can skip heavy C++
compilation jobs on docs-only or platform-unrelated changes while keeping
required branch-protection status checks satisfied (`skipped` satisfies
required checks; top-level `paths-ignore` does not).

Path classification rules (evaluated top-to-bottom):
  1. Documentation and static media assets (`.md`, `.pdf`, `.png`, root
     `LICENSE`/`.gitleaks.toml`/`.clang-format`, `.github/` templates) are
     ignored unless their basename is in `NEVER_DOC_BASENAMES` (`CMakeLists.txt`,
     `requirements.txt`, `constraints.txt`).
  2. `scripts/ci_detect_changes.py` itself triggers BOTH Linux and Windows CI.
  3. Server/deployment/Linux-tooling prefixes (`server-core/`, `server-cli/`,
     `migrations/`, `docker/`, `deploy/`, `config/`, `tests/server/`,
     `tests/fuzz/`, `ci/`, `.clang-tidy`, `scripts/*`) trigger Linux CI only.
  4. `.github/workflows/ci-windows-client.yml` triggers Windows CI only.
  5. Fail-safe default: any shared, client, proto, root CMake, or unrecognized
     path triggers BOTH Linux and Windows CI. Non-diff events, missing commits,
     or empty diffs also fail-safe to full CI.

Exit-code contract:
  - 0: Classification completed (including fail-safe fallback) or `--self-test`
       passed all built-in assertions.
  - 1: `--self-test` failed one or more classification assertions.
"""

from __future__ import annotations

import argparse
import os
import posixpath
import subprocess
import sys
from typing import Iterable, Tuple

# GitHub sends an all-zero base SHA for newly created branches or non-diff events.
ZERO_SHA = "0" * 40

# File extensions treated as pure documentation or static assets (no C++ rebuild).
DOC_AND_STATIC_EXTS = frozenset({
    ".md",
    ".markdown",
    ".mdx",
    ".docx",
    ".doc",
    ".pdf",
    ".rst",
    ".adoc",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".svg",
    ".ico",
    ".bmp",
    ".avif",
})

# Root-level repository metadata/config files that never affect compiled C++ binaries.
DOC_ONLY_ROOT_FILES = frozenset({
    "license",
    "notice",
    "disclaimer",
    "authors",
    "copying",
    "changelog",
    "codeowners",
    ".gitleaks.toml",
    ".gitignore",
    ".clang-format",
})

# Basenames that look like `.txt` files but MUST always trigger builds.
NEVER_DOC_BASENAMES = frozenset({
    "cmakelists.txt",
    "requirements.txt",
    "constraints.txt",
})

# Exact paths that only affect Linux CI workflows or Linux static analysis.
LINUX_ONLY_EXACT = frozenset({
    ".clang-tidy",
    ".github/workflows/ci-linux-server-client.yml",
})

# Directory prefixes scoped exclusively to the Linux server/fuzz/deployment stack.
LINUX_ONLY_PREFIXES = (
    "server-core/",
    "server-cli/",
    "migrations/",
    "docker/",
    "deploy/",
    "config/",
    "tests/server/",
    "tests/fuzz/",
    "ci/",
)

# Exact paths that only affect the Windows client CI workflow.
WINDOWS_ONLY_EXACT = frozenset({
    ".github/workflows/ci-windows-client.yml",
})

# Classifier script itself must always be verified across both platforms.
SHARED_SCRIPT_EXACT = frozenset({
    "scripts/ci_detect_changes.py",
})


def normalize_path(raw: str) -> str:
    """Normalize a git diff path to a clean relative POSIX path."""
    p = raw.strip().replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


def is_doc_or_static(path: str) -> bool:
    """Return True if `path` is documentation, repo metadata, or a static asset."""
    p = normalize_path(path)
    p_lower = p.lower()
    base_lower = posixpath.basename(p_lower)

    # Guard against treating build/dependency manifests (e.g. CMakeLists.txt) as docs.
    if base_lower in NEVER_DOC_BASENAMES:
        return False

    if "/" not in p_lower and base_lower in DOC_ONLY_ROOT_FILES:
        return True

    if p_lower.startswith(".github/issue_template/") or p_lower in {
        ".github/pull_request_template.md",
        ".github/codeowners",
        ".github/funding.yml",
        ".github/security.md",
    }:
        return True

    _, ext = posixpath.splitext(base_lower)
    if ext in DOC_AND_STATIC_EXTS:
        return True

    if ext == ".txt":
        # Treat plain .txt files as documentation ONLY at repo root or under docs/.
        if "/" not in p_lower or p_lower.startswith("docs/") or p_lower.startswith("doc/"):
            return True

    return False


def classify_path(path: str) -> Tuple[bool, bool]:
    """Return (needs_linux_ci, needs_windows_ci) for a single changed path."""
    p = normalize_path(path)
    if not p:
        return (False, False)

    if is_doc_or_static(p):
        return (False, False)

    if p in SHARED_SCRIPT_EXACT:
        return (True, True)

    if p in LINUX_ONLY_EXACT or p.startswith(LINUX_ONLY_PREFIXES) or p.startswith("scripts/"):
        return (True, False)

    if p in WINDOWS_ONLY_EXACT:
        return (False, True)

    # Default fail-safe: shared, client, proto, root CMake, or unrecognized paths run both.
    return (True, True)


def classify_changes(paths: Iterable[str]) -> Tuple[bool, bool, str]:
    """Aggregate per-path CI requirements into `(linux_needed, windows_needed, reason)`."""
    normalized = [normalize_path(p) for p in paths if normalize_path(p)]
    if not normalized:
        # Empty commit or empty diff: fail-safe to run full CI so intentional triggers work.
        return (True, True, "empty_diff_fallback")

    linux_needed = False
    windows_needed = False
    for p in normalized:
        need_l, need_w = classify_path(p)
        linux_needed = linux_needed or need_l
        windows_needed = windows_needed or need_w

    if not linux_needed and not windows_needed:
        reason = "docs_or_static_only"
    elif linux_needed and not windows_needed:
        reason = "linux_only_changes"
    elif windows_needed and not linux_needed:
        reason = "windows_only_changes"
    else:
        reason = "shared_or_cross_platform_changes"
    return (linux_needed, windows_needed, reason)


def git_changed_files(event: str, base: str, head: str) -> Tuple[bool, list[str], str]:
    """Query `git diff --name-only base head` safely.

    Returns `(ok, files, reason)`. On `ok=False` (non-diff trigger, missing
    commit in shallow clone, zero base SHA, or git error), the caller MUST
    fail-safe to running full CI on both platforms.
    """
    if event not in {"pull_request", "push"}:
        return (False, [], f"non_diff_event:{event or 'unknown'}")

    if not base or base == ZERO_SHA or not head:
        return (False, [], "missing_or_zero_base_sha")

    # Verify both commits exist locally before diffing.
    for ref in (base, head):
        chk = subprocess.run(
            ["git", "cat-file", "-e", f"{ref}^{{commit}}"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        if chk.returncode != 0:
            return (False, [], f"missing_commit:{ref}")

    proc = subprocess.run(
        ["git", "diff", "--name-only", base, head],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return (False, [], f"git_diff_failed:{proc.returncode}")

    files = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    return (True, files, "ok")


def write_outputs(path: str, linux_changed: bool, windows_changed: bool, reason: str) -> None:
    """Append GitHub Actions step outputs to `path` (if provided) and mirror to stdout."""
    lines = [
        f"linux_changed={'true' if linux_changed else 'false'}",
        f"windows_changed={'true' if windows_changed else 'false'}",
        f"reason={reason}",
    ]
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            for line in lines:
                fh.write(line + "\n")
    for line in lines:
        print(line)


def run_self_test() -> int:
    """Execute built-in unit assertions covering all path classification categories.

    Returns 0 when all assertions pass, or 1 on the first mismatch.
    """
    cases = [
        ("docs_md_only", ["README.md", "SECURITY.md", "DISCLAIMER.md"], (False, False)),
        ("docs_office_pdf_images", ["docs/spec.docx", "docs/manual.pdf", "docs/arch.png", "notes.txt"], (False, False)),
        ("license_and_gitleaks", ["LICENSE", ".gitleaks.toml", ".gitignore"], (False, False)),
        ("cmakelists_never_doc", ["CMakeLists.txt"], (True, True)),
        ("nested_cmakelists_never_doc", ["shared/CMakeLists.txt"], (True, True)),
        ("test_txt_fixture_never_doc", ["tests/shared/vector.txt"], (True, True)),
        ("server_only", ["server-core/src/main.cpp", "migrations/sqlite/0001_initial_track_a_schema.sql", "docker/Dockerfile.dev-linux"], (True, False)),
        ("server_and_docs", ["server-core/src/foo.cpp", "README.md"], (True, False)),
        ("linux_workflow_only", [".github/workflows/ci-linux-server-client.yml", ".clang-tidy"], (True, False)),
        ("windows_workflow_only", [".github/workflows/ci-windows-client.yml"], (False, True)),
        ("client_and_shared", ["client-core/src/client_engine.cpp"], (True, True)),
        ("shared_header", ["shared/include/teleneko/crypto/aead.hpp"], (True, True)),
        ("proto_change", ["proto/teleneko_wire.proto"], (True, True)),
        ("detector_script_itself", ["scripts/ci_detect_changes.py"], (True, True)),
        ("linux_script_only", ["scripts/run_l1_clang_tidy.py"], (True, False)),
        ("empty_diff_failsafe", [], (True, True)),
    ]
    for name, files, expected in cases:
        got_l, got_w, reason = classify_changes(files)
        if (got_l, got_w) != expected:
            print(f"FAIL [{name}]: files={files} expected={expected} got={(got_l, got_w)} ({reason})", file=sys.stderr)
            return 1
    print(f"Self-test passed ({len(cases)}/16 cases).")
    return 0


def main() -> int:
    """CLI entry point parsing CI refs and writing GitHub Actions outputs."""
    parser = argparse.ArgumentParser(description="Classify changed files for teleneko CI path filtering.")
    parser.add_argument("--event", default=os.environ.get("GITHUB_EVENT_NAME", ""), help="GitHub event name")
    parser.add_argument("--base", default="", help="Base git commit SHA")
    parser.add_argument("--head", default="HEAD", help="Head git commit SHA")
    parser.add_argument("--github-output", default=os.environ.get("GITHUB_OUTPUT", ""), help="Path to GITHUB_OUTPUT")
    parser.add_argument("--self-test", action="store_true", help="Run built-in classification assertions")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    ok, files, err_reason = git_changed_files(args.event, args.base, args.head)
    if not ok:
        # Fail-safe: never skip required builds when git history is incomplete.
        print(f"[ci_detect_changes] Fallback to full CI ({err_reason}).")
        write_outputs(args.github_output, True, True, f"fallback:{err_reason}")
        return 0

    linux_changed, windows_changed, reason = classify_changes(files)
    print(f"[ci_detect_changes] {len(files)} changed file(s) -> reason={reason}")
    for f in files[:30]:
        print(f"  - {f}")
    if len(files) > 30:
        print(f"  ... ({len(files) - 30} more)")
    write_outputs(args.github_output, linux_changed, windows_changed, reason)
    return 0


if __name__ == "__main__":
    sys.exit(main())

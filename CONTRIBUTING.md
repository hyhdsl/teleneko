# Contributing to teleneko

Thank you for your interest in contributing to **teleneko**! This guide covers our contribution workflow, engineering standards, and policy on AI-assisted contributions.

---

## 🤖 AI-Assisted & AI-Generated Contributions

**teleneko welcomes contributions authored or assisted by AI coding agents and tools.**

As noted in [AI_DISCLOSURE.md](AI_DISCLOSURE.md), this repository itself is heavily developed with AI coding agents. To keep the codebase reliable, auditable, and legally clean, contributors submitting AI-assisted or AI-generated changes must follow these rules:

1. **Clear Disclosure**: State in your pull request description whether AI tools or coding agents were used and summarize which parts were AI-assisted.
2. **Contributor Accountability**: You are responsible for reviewing, understanding, and testing every line you submit. Do not open unreviewed "drive-by" pull requests that you cannot explain or maintain.
3. **Full Verification**: All submitted code must compile cleanly with `-DTELENEKO_WERROR=ON` and pass every required automated test and sanitizer gate.
4. **License & Provenance Compliance**: Ensure that all contributed code (human- or AI-authored) is compatible with **AGPL-3.0-only** and does not copy incompatibly licensed or proprietary third-party code.

---

## 🛠️ Engineering & Hygiene Standards

All pull requests are checked automatically by CI. Please adhere to the following standards:

- **Language, Sanitization & Secret Scanning**: All source code, headers, comments, tests, commit messages, and documentation in this repository must be **English-only** and free of personal paths, credentials, internal hostnames, or private notes. **Gitleaks** secret scanning ([.gitleaks.toml](.gitleaks.toml)) runs automatically across full Git history and the working tree on every push and pull request—never commit real tokens, passwords, or private keys (including inside `tests/`).
- **Explicit File Naming**: Name files after their concrete domain responsibility. Generic filenames (`utils.*`, `util.*`, `manager.*`, `helper.*`, `helpers.*`, `common.*`) are rejected by CI.
- **Strict C++20 Compilation & Static Analysis**: Maintain zero warnings under `-DTELENEKO_WERROR=ON` across Linux (**GCC** and **Clang**) and Windows (**MSYS2 UCRT64**), and keep all translation units clean under [.clang-tidy](.clang-tidy).
- **Formatting**: Format C++ code with `.clang-format` before committing.
- **Architectural Boundaries**:
  - Keep **Track A** (`c_*`) and **Track B** (`s_*`) strictly isolated; never persist Track B messages, keys, or metadata to disk or database tables.
  - Keep `shared/` lightweight and free of `nlohmann/json` dependencies.
  - Keep SQLite3 and MySQL 8 schemas in `migrations/` at exact table-level parity, and update [deploy/sql/mysql_least_privilege_app_role.sql](deploy/sql/mysql_least_privilege_app_role.sql) whenever new tables are added.
  - Use audited cryptographic primitives from **OpenSSL 3.x** and **libsodium** only—never introduce hand-rolled cryptographic primitives.
- **Deterministic Tests**: Add or update unit/integration tests with explicit, deterministic assertions (avoid flaky sleeps or nondeterministic assumptions).

---

## 🔀 Development & Pull Request Workflow

1. **Fork & Branch**: Create a focused feature or bugfix branch from `main` (for example, `feat/<topic>` or `fix/<topic>`).
2. **Build & Test Locally**: Use the presets in [CMakePresets.json](CMakePresets.json):
   ```bash
   # Release build & tests
   cmake --preset linux-gcc-release
   cmake --build --preset linux-gcc-release --parallel
   ctest --preset linux-gcc-release --output-on-failure

   # Memory & undefined-behavior sanitizers
   cmake --preset linux-gcc-asan
   cmake --build --preset linux-gcc-asan --parallel
   ctest --preset linux-gcc-asan --output-on-failure

   # ThreadSanitizer
   cmake --preset linux-gcc-tsan
   cmake --build --preset linux-gcc-tsan --parallel
   ctest --preset linux-gcc-tsan --output-on-failure

   # Clang Release, clang-tidy static analysis, and libFuzzer smoke harnesses
   cmake --preset linux-clang-release
   cmake --build --preset linux-clang-release --parallel
   ctest --preset linux-clang-release --output-on-failure
   python3 scripts/run_l1_clang_tidy.py --build-dir build/linux-clang-release

   cmake --preset linux-clang-fuzz
   cmake --build --preset linux-clang-fuzz --parallel
   python3 scripts/run_l2_fuzz_smoke.py --build-dir build/linux-clang-fuzz
   ```
   On Windows, verify client builds and tests with `win-ucrt64-debug` and `win-ucrt64-release`.
3. **Clean Commits**: Keep commits logically scoped and descriptive (Conventional Commits style such as `feat(server): ...`, `fix(client): ...`, `docs: ...`, `test: ...` is recommended).
4. **Open a Pull Request**: Target `main`, describe the motivation, behavioral changes, testing performed, and AI-assistance disclosure.
5. **CI & Review**: Ensure all required GitHub Actions checks pass and resolve review conversations:
   - Always-on gates (even on documentation-only pull requests): **Repository Hygiene & Naming Gate** and **Secret Scanning (Gitleaks)**.
   - Full C++ verification gates: **Linux Release + Live MySQL 8.0 + GnuPG**, **Debian 12 Release**, **ASan + UBSan**, **ThreadSanitizer**, **Linux Clang + `clang-tidy` + `libFuzzer`**, and **Windows MSYS2 UCRT64 (Debug & Release)**.
   - **Smart Path Filtering**: Pull requests that only touch documentation or static assets (such as `.md`, `.pdf`, `.docx`, images, or license files) automatically skip heavy C++ compilation jobs via job-level conditions while remaining compatible with branch protection. Similarly, Linux-server-only changes skip Windows client builds.

---

## 🔒 Security Issues

Never open a public pull request or issue for an undisclosed security vulnerability. Follow the private reporting process in [SECURITY.md](SECURITY.md).

---

## ⚖️ License

By contributing to **teleneko**, you agree that your contributions will be licensed under the **GNU Affero General Public License v3.0 (`AGPL-3.0-only`)**. See [LICENSE](LICENSE).

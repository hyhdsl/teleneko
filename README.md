# 🐾 teleneko

> [!WARNING]
> **AI-Authored Project**: This repository is primarily built and maintained by AI coding agents with minimal human intervention. Please read [AI_DISCLOSURE.md](AI_DISCLOSURE.md) and [DISCLAIMER.md](DISCLAIMER.md) before using or deploying this software in production.

> A modern **C++20** single-tenant, multi-user, **dual-track encrypted chat system** engineered for strict track isolation, runtime-blind auditing, and zero-trace ephemeral conversations.

---

## ✨ Why teleneko?

Most chat platforms force a binary choice between **organizational governance** and **ephemeral privacy**. **teleneko** separates them at the protocol, cryptography, and storage layers into two strictly isolated tracks that can never cross-reference, forward, or silently downgrade into one another:

| Feature | 🗂️ Track A — Governed Chat (`c_<uuidv7>`) | 🫥 Track B — Secret Chat (`s_<uuidv7>`) |
| :--- | :--- | :--- |
| **Scope** | Direct, Group, Public Channel, Private Room | Strict **1-to-1** only |
| **Participants** | Registered users (`u_*`) & policy-gated guests (`g_*`) | Registered users (`u_*`) only (guests forbidden) |
| **Device Model** | Multi-device with per-device revocation, epoch rotation & E2EE history sync | Strictly **device-bound** (`d_*`) Double Ratchet |
| **Delivery** | Persistent, policy-bounded sync window (`410 Gone` cutoff) | **Online-only** direct relay (offline peers rejected) |
| **Server Storage** | SQLite3 / MySQL 8 + SHA-256 CAS blobs | **RAM-only** bounded queues (zero DB tables, zero disk logs) |
| **Cryptography** | Dual-key envelope (`DEK` wrapped by Epoch Chain + offline `TAK_pub` / multi-auditor) | Ephemeral X25519 + Double Ratchet + burn-after-read zeroing |
| **Governance** | RBAC bitmasks, recall tombstones (`messages_retained`), Merkle checkpoints, hash-chained audit logs | Invisible to Review API, MCP, and Bots (`403` / hard-filtered) |

---

## 🔐 Security & Architecture Highlights

- **🛡️ Runtime-Blind Dual-Key Envelope (Track A)**: The server never holds message decryption keys at runtime. Every message is encrypted with a fresh 256-bit `DEK`, wrapped once for active chat participants (rotating `epoch + 1` on kick/leave/revocation) and once for offline **Tenant Audit Public Keys (`TAK_pub`)** supporting single-auditor or multi-auditor policies.
- **📌 Client-Side TOFU Pinning & Vault Protection**: Clients persist encrypted local vaults (`Argon2id` + `XChaCha20-Poly1305`) with Trust-On-First-Use pinning for server audit policies, Merkle checkpoint chains, peer device sets, and GPG verification identities to detect silent server or database tampering.
- **🪦 Tamper-Evident Recall Tombstones & Archival Boundaries**: Admin recalls atomically move original ciphertext into an isolated `messages_retained` vault and replace regular sync/search/media responses with `MSG_RECALLED` tombstones—accessible only via controlled offline audit review. Soft-deleted chats are strictly archived (never silently purged); physical destruction requires explicit offline operator action.
- **🌳 Segmented Merkle Checkpoints & External Audit Anchoring**: Track A messages and recall tombstones are signed over a deterministic, domain-separated **Canonical Byte Stream** (never raw Protobuf bytes) and anchored into chained `merkle_checkpoints`. Administrative and runtime events form a continuous SHA-256 hash chain (`audit_logs`) with support for external append-only anchor files and least-privilege MySQL application roles.
- **🔑 Physically Separated Encrypted Key Backups**: Database and CAS backups strictly exclude private key material. Server cryptographic keys are backed up and restored exclusively through a dedicated authenticated encrypted container (`keys export-encrypted` / `keys import-encrypted`).
- **📦 Privacy-Preserving CAS Media**: Attachments are stored in SHA-256 prefix-sharded directories (`blobs/xx/yy/<sha256>`) with zero chat IDs exposed on disk, ownership/membership-verified deduplicated references, grace-period-safe garbage collection, and strict retention-window enforcement.
- **🧠 Hardened RAM-Only Ephemeral Relay (Track B)**: Enforces `RLIMIT_CORE=0`, explicit secret memory zeroization (`sodium_memzero` / `OPENSSL_cleanse`), bounded in-memory queues, graceful shutdown wipe broadcasts, and in-memory-only client media decoding.
- **🤖 Isolated MCP & Bot Surface**: Supports stdio and Streamable HTTP MCP adapters strictly scoped to Track A with mandatory audit logging and zero visibility into Track B.
- **🎨 Terminal-Native Experience**: Cross-platform terminal client core and TUI with Markdown rendering and adaptive terminal graphics probing (Kitty Graphics / Sixel / iTerm2 → half-block ANSI / ASCII fallback), paired with an interactive and scriptable `server-cli`.

---

## 🧩 Monorepo Components

- **`/proto`** — Protobuf wire protocol definitions shared across server and client endpoints.
- **`/shared`** — Prefixed UUIDv7 identity & RBAC masks, 16-byte binary frame codec, deterministic canonical signing serializer, dual-key envelope, Merkle hash tree, TOTP 2FA, GPG verification helpers, and CAS path derivation.
- **`/server-core`** — Async TLS 1.3 binary gateway (`teleneko-server`), strict track isolation router, Track A storage & policy engine (SQLite3 & MySQL 8), Track B RAM-only relay, Review API, maintenance runner, and MCP adapter.
- **`/server-cli`** — Interactive (`teleneko> `) and one-shot administrative CLI (`init`, `user`, `device`, `chat`, `guest`, `invite`, `policy`, `audit`, `backup`, `restore`, `prune`, `doctor`, `keys`).
- **`/client-core`** — Cross-platform TLS 1.3 binary client, encrypted local vault, Track A epoch & multi-device sync engine, Track B Double Ratchet, checkpoint/signature verifiers, and in-memory media decoder.
- **`/client-tui`** — Terminal UI layer with Markdown and adaptive inline media preview.
- **`/migrations`** — Dedicated SQLite3 and MySQL 8 dialect migration scripts maintained in strict table parity.
- **`/deploy`** — Example TOML configuration, systemd/deployment templates, and MySQL least-privilege SQL role templates.
- **`/docker`** — Reproducible Linux development and verification container definitions.

---

## 🖥️ Platform Support & Building

- **Server (`server-core`, `server-cli`)**: **x86-64 Linux**
- **Client (`client-core`, `client-tui`)**: **x86-64 Windows** (MSYS2 UCRT64) & **x86-64 Linux**

Build and test presets are defined in [CMakePresets.json](CMakePresets.json) with strict `-DTELENEKO_WERROR=ON` enforcement:

```bash
# Linux (GCC Release)
cmake --preset linux-gcc-release
cmake --build --preset linux-gcc-release --parallel
ctest --preset linux-gcc-release --output-on-failure

# Linux (Sanitizers: ASan + UBSan + LSan, or TSan via linux-gcc-tsan)
cmake --preset linux-gcc-asan
cmake --build --preset linux-gcc-asan --parallel
ctest --preset linux-gcc-asan --output-on-failure

# Linux (Clang Release, clang-tidy, and libFuzzer presets)
cmake --preset linux-clang-release
cmake --build --preset linux-clang-release --parallel
ctest --preset linux-clang-release --output-on-failure
```

On Windows, configure and test the client targets using the MSYS2 UCRT64 presets (`win-ucrt64-debug`, `win-ucrt64-release`). See [deploy/config/server.toml.example](deploy/config/server.toml.example) and `teleneko-server --help` / `--check-config` for server configuration and file-based secret loading.

Continuous integration enforces repository hygiene, automated secret scanning ([.gitleaks.toml](.gitleaks.toml)), multi-compiler `-Werror` builds (GCC, Clang, and Windows MSYS2 UCRT64), live MySQL 8.0 integration tests, sanitizers (`ASan`/`UBSan`/`TSan`), `clang-tidy` static analysis, and `libFuzzer` protocol fuzzing.

---

## 📚 Security, Governance & Contributing

- **Glossary & Codenames (`L1`/`L2`, `TKV1`, `TR-1`, etc.)**: [docs/GLOSSARY.md](docs/GLOSSARY.md)
- **Security Policy & Vulnerability Reporting**: [SECURITY.md](SECURITY.md)
- **Contributing Guide (including AI-assisted PRs)**: [CONTRIBUTING.md](CONTRIBUTING.md)
- **AI Authorship Disclosure**: [AI_DISCLOSURE.md](AI_DISCLOSURE.md)
- **Legal & Security Disclaimer**: [DISCLAIMER.md](DISCLAIMER.md)

---

## ⚠️ Disclaimer

> [!WARNING]
> **NO WARRANTY & SECURITY NOTICE**: **teleneko** is provided **"AS IS"**, without warranty of any kind, express or implied, including but not limited to warranties of merchantability, fitness for a particular purpose, non-infringement, or cryptographic/security suitability.
>
> - This software has **not** undergone an independent third-party cryptographic or security audit, and is primarily authored by AI coding agents (see [AI_DISCLOSURE.md](AI_DISCLOSURE.md)).
> - **Do not deploy in high-risk, safety-critical, or regulated production environments** without conducting your own thorough source code review, threat modeling, and independent security audit.
> - **Operator Responsibility**: Anyone deploying or operating a **teleneko** server is solely responsible for key custody (including offline audit keys and encrypted key backups), server hardening, data retention governance, and compliance with all applicable local laws, privacy regulations, and cryptographic export/use restrictions.
> - In no event shall the authors or copyright holders be liable for any claim, damages, data loss, confidentiality breach, or other liability arising from the use of this software. See [DISCLAIMER.md](DISCLAIMER.md) for the full disclaimer.

---

## ⚖️ License

**teleneko** is free software licensed under the **GNU Affero General Public License v3.0 (`AGPL-3.0-only`)**. See [LICENSE](LICENSE) for the full license text.

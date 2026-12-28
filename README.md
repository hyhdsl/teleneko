# 🐾 teleneko

> [!WARNING]
> **AI-Authored Project**: This repository is primarily built and maintained by AI coding agents with minimal human intervention. Please read [AI_DISCLOSURE.md](AI_DISCLOSURE.md) before using or deploying this software in production.

> A modern **C++20** single-tenant, multi-user, **dual-track encrypted chat system** engineered for strict track isolation, runtime-blind auditing, and zero-trace ephemeral conversations.

---

## ✨ Why teleneko?

Most chat platforms force a binary choice between **organizational governance** and **ephemeral privacy**. **teleneko** separates them at the protocol, cryptography, and storage layers into two strictly isolated tracks that can never cross-reference, forward, or silently downgrade into one another:

| Feature | 🗂️ Track A — Governed Chat (`c_<uuidv7>`) | 🫥 Track B — Secret Chat (`s_<uuidv7>`) |
| :--- | :--- | :--- |
| **Scope** | Direct, Group, Public Channel, Private Room | Strict **1-to-1** only |
| **Participants** | Registered users (`u_*`) & policy-gated guests (`g_*`) | Registered users (`u_*`) only (guests forbidden) |
| **Device Model** | Multi-device with per-device revocation & epoch rotation | Strictly **device-bound** (`d_*`) Double Ratchet |
| **Delivery** | Persistent, policy-bounded sync window (`410 Gone` cutoff) | **Online-only** direct relay (offline peers rejected) |
| **Server Storage** | SQLite3 / MySQL 8 + SHA-256 CAS blobs | **RAM-only** bounded queues (zero DB tables, zero disk logs) |
| **Cryptography** | Dual-key envelope (`DEK` wrapped by Epoch Chain + offline `TAK_pub`) | Ephemeral X25519 + Double Ratchet + burn-after-read zeroing |
| **Governance** | RBAC bitmasks, recall tombstones (`messages_retained`), Merkle checkpoints | Invisible to Review API, MCP, and Bots (`403` / hard-filtered) |

---

## 🔐 Security & Architecture Highlights

- **🛡️ Runtime-Blind Dual-Key Envelope (Track A)**: The server never holds message decryption keys at runtime. Every message is encrypted with a fresh 256-bit `DEK`, wrapped once for active chat participants (rotating `epoch + 1` on kick/leave) and once for an offline **Tenant Audit Public Key (`TAK_pub`)**.
- **🪦 Tamper-Evident Recall Tombstones**: Admin recalls atomically move original ciphertext into an isolated `messages_retained` vault and replace regular sync/search/media responses with `MSG_RECALLED` tombstones—accessible only via controlled offline audit review with immutable `audit_logs`.
- **🌳 Segmented Merkle Checkpoints**: Every Track A message and recall tombstone is signed over a deterministic, domain-separated **Canonical Byte Stream** (never raw Protobuf bytes) and anchored into chained `merkle_checkpoints` to detect silent database tampering or rollback.
- **📦 Privacy-Preserving CAS Media**: Attachments are stored in SHA-256 prefix-sharded directories (`blobs/xx/yy/<sha256>`) with zero chat IDs exposed on disk, unified reference-counted garbage collection, and strict retention-window enforcement.
- **🧠 Hardened RAM-Only Ephemeral Relay (Track B)**: Enforces `RLIMIT_CORE=0`, explicit secret memory zeroization (`sodium_memzero` / `OPENSSL_cleanse`), bounded in-memory queues, graceful shutdown wipe broadcasts, and in-memory-only client media decoding.
- **🤖 Isolated MCP & Bot Surface**: Supports stdio and Streamable HTTP MCP adapters strictly scoped to Track A with mandatory audit logging and zero visibility into Track B.
- **🎨 Terminal-Native Experience**: Cross-platform TUI with Markdown rendering and automatic terminal graphics probing (Kitty Graphics / Sixel / iTerm2 → half-block ANSI / ASCII fallback), paired with an interactive & scriptable `server-cli`.

---

## 🧩 Monorepo Components

- **`/shared`** — Prefixed UUIDv7 identity & RBAC masks, 16-byte binary frame codec, deterministic canonical signing serializer, dual-key envelope, Merkle hash tree, TOTP 2FA, and CAS path utilities.
- **`/server-core`** — Async TLS 1.3 binary gateway, strict track isolation router, Track A storage & policy engine (SQLite3 & MySQL 8), Track B RAM-only relay, Review API, and MCP adapter.
- **`/server-cli`** — Interactive (`teleneko> `) and one-shot administrative CLI (`init`, `backup`, `prune`, `audit-decrypt`).
- **`/client-core`** — Cross-platform TLS 1.3 binary client, Track A epoch state, Track B Double Ratchet, checkpoint verifier, and in-memory media decoder.
- **`/client-tui`** — Modern terminal UI with Markdown and adaptive inline media preview.
- **`/migrations`** — Dedicated SQLite3 and MySQL 8 dialect migration scripts.

---

## 🖥️ Platform Support

- **Server (`server-core`, `server-cli`)**: **x86-64 Linux**
- **Client (`client-core`, `client-tui`)**: **x86-64 Windows** & **x86-64 Linux**

---

## ⚖️ License

**teleneko** is free software licensed under the **GNU Affero General Public License v3.0 (`AGPL-3.0-only`)**. See [LICENSE](LICENSE) for details.

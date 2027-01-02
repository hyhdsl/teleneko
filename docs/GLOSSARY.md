# teleneko Glossary & Designations

This document defines the architectural codenames, policy and verification tiers, entity identifier prefixes, binary container magic headers, and cryptographic acronyms used throughout the **teleneko** codebase, scripts, and CI workflows.

> [!IMPORTANT]
> **Disambiguating `L1` and `L2`**: The labels `L1` and `L2` appear in **two distinct contexts** in this repository:
> - **Policy Tiers (`L1` / `L2`)**: Track A governance hierarchy — `L1` is the global tenant policy (`server_policies`) and `L2` is the per-chat policy override (`chats`), strictly bounded by `L1` ceilings.
> - **Verification Tiers (`L1` / `L2` / `L3`)**: Automated build and security verification gates — `L1` (static analysis, `-Werror`, coverage), `L2` (`libFuzzer` fuzzing), and `L3` (black-box TLS/forensic checks and frozen golden compatibility vectors).

---

## 1. Dual-Track Architecture & Entity Prefixes

All identifiers use a single-letter type prefix followed by an underscore and a time-ordered UUIDv7 (`shared/include/teleneko/shared/identity/prefixed_uuidv7.hpp`). Protocol parsers and routers enforce strict track isolation directly on these prefixes.

| Term / Prefix | Meaning | Scope | Notes |
| :--- | :--- | :--- | :--- |
| **Track A** | Governed Persistent Chat | Persistent / Auditable | Direct chats, groups, public channels, and private rooms backed by SQLite3 / MySQL 8 + SHA-256 CAS blobs, dual-key audit envelopes, RBAC, recall tombstones, and Merkle checkpoints. |
| **Track B** | Ephemeral Secret Chat | RAM-Only / 1-to-1 | Strict 1-to-1 device-bound conversations between registered users (`u_*`). Both peers must be online; zero database tables, zero disk logs, Double Ratchet with burn-after-read zeroization. |
| `u_<uuidv7>` | Registered User | Track A & Track B | Long-lived account principal supporting TOTP 2FA, hosted OpenPGP/GPG keys, and multiple devices. |
| `g_<uuidv7>` | Guest Principal | Track A Public Channels Only | Time-limited unauthenticated lease (`guest_leases`); hard-evicted at expiration with zero grace period; forbidden in Track B and management roles. |
| `d_<uuidv7>` | Client Device | Track A & Track B | Holds a device-specific Ed25519 signing key and X25519 key-agreement key. Revoking a device triggers immediate Track A epoch rotation across its active chats. |
| `c_<uuidv7>` | Track A Chat | Track A Only | Persistent conversation identifier (`direct`, `group`, `public_channel`, `private_room`). |
| `s_<uuidv7>` | Track B Secret Session | Track B Only | Ephemeral RAM-only session identifier. Structurally rejected by Review API, MCP, local Vault, and local search index. |
| `m_<uuidv7>` | Track A Message | Track A Only | Message identifier (also retained for recalled message tombstones). |
| `i_<uuidv7>` | Invite Token Record | Control / Registration | Registration invitation primary key (the server stores only the SHA-256 digest of the secret invite token). |
| `r_<uuidv7>` | Recall Event | Track A Only | Primary key in `recall_events` linking a tombstone to its archived `messages_retained` row. |
| `a_<uuidv7>` | Audit Log Entry | Track A / Ops | Primary key of an entry in the SHA-256 hash-chained `audit_logs` table. |

---

## 2. Policy Hierarchy (`L1` vs. `L2`)

Track A governance splits policy into two layers (`server-core/include/teleneko/server/policy/retention_policy_engine.hpp`):

| Tier | Name | Persistence | Authority & Bounds |
| :--- | :--- | :--- | :--- |
| **L1** | Global Tenant Policy | `server_policies` table | Server-wide security ceilings configured via offline `server-cli` (`teleneko policy set`): `guest_enabled`, `guest_ttl_sec`, `default_retention_days`, `max_retention_days`, `audit_retention_days`, `mention_all_daily_limit`, `self_recall_window_sec`, and active audit policy (`audit_mode`, `active_tak_pub` / `audit_auditors_json`). |
| **L2** | Per-Chat Policy Override | `chats` table | Adjustable by chat `Admin`/`Owner` (`ManageChatPolicy` / `ManageRetentionOverride`), strictly clamped by `L1` ceilings (`retention_days_override`, `slow_mode_max_msgs_per_min`, `mention_all_daily_limit_override`, `allow_guests_override`, `allow_media_upload`, `allow_member_invite`, `allow_history_for_new_members`). |

---

## 3. Verification Tiers (`L1` / `L2` / `L3`)

Automated verification scripts under `scripts/` and CI jobs in `.github/workflows/` are grouped by layer:

| Tier | Focus | Representative Tooling & Scripts |
| :--- | :--- | :--- |
| **L1** | Static Analysis, Multi-Compiler & Coverage | GCC + Clang `-DTELENEKO_WERROR=ON`, `.clang-tidy` across all production translation units (`scripts/run_l1_clang_tidy.py`), and `gcovr` core coverage verification (`scripts/run_l1_coverage.py`). |
| **L2** | Fuzz Testing (`libFuzzer`) | Coverage-guided fuzz harnesses (`tests/fuzz/*`, `scripts/run_l2_fuzz_smoke.py`) exercising all untrusted parsing surfaces (binary frame headers, control-plane HTTP parser, TOML parser, encrypted vault, dual-key envelope, epoch key distributor, Protobuf frames, and in-memory media decoder). |
| **L3** | Black-Box Protocol Forensics & Golden Vectors | External `openssl s_client` verification of TLS 1.2 rejection, TLS 1.3 zero-session-ticket enforcement, and SPKI pinning (`scripts/verify_l3_tls_blackbox.py`); `SIGKILL` Track B zero-disk canary forensics; frozen backward-compatibility golden vectors (`TKV1`, v1 92-byte envelopes, `TNK1`, canonical streams, Merkle proofs, and v1 SQLite schema). |

---

## 4. Binary Magic Headers & Container Formats

| Magic / Tag | Layer | Purpose & Cryptographic Construction | Primary Implementation |
| :--- | :--- | :--- | :--- |
| `TNK1` | Wire Frame Header | 4-byte magic prefix of the fixed 16-byte big-endian binary frame header over TLS 1.3. | `shared/src/protocol/binary_frame_header.cpp` |
| `TNMA` | Audit Envelope v2 | Multi-auditor `DualKeyEnvelope` container supporting `ANY_OF_N` (1-of-N) and `ALL_OF_N` (N-of-N XOR secret sharing, up to 16 auditors). Single-auditor v1 remains a compact 92-byte blob without a magic header. | `shared/src/crypto/dual_key_envelope.cpp` |
| `TKT1` | At-Rest TOTP Secret | Server-side encrypted TOTP seed container using a 256-bit `KEK` and `XChaCha20-Poly1305` with `user_id` bound in AAD. | `shared/src/crypto/totp_authenticator.cpp` |
| `TKV1` | Client Local Vault | Client encrypted vault (`Argon2id` + `XChaCha20-Poly1305`, atomic `0600` writes). Structurally refuses to persist any Track B (`s_*`) state. | `client-core/src/storage/encrypted_local_vault.cpp` |
| `EXT1` | Vault Extension v1 | Backward-compatible trailing section inside `TKV1` plaintext storing Track A unsent drafts and historical `K_epoch` keys. | `client-core/src/storage/encrypted_local_vault.cpp` |
| `EXT2` | Vault Extension v2 | Trailing `TKV1` section persisting peer device Ed25519 TOFU pins and optional single TLS SPKI pin. | `client-core/src/storage/encrypted_local_vault.cpp` |
| `EXT3` | Vault Extension v3 | Trailing `TKV1` section persisting server audit policy TOFU pin, Merkle checkpoint pins, peer GPG TOFU pins, device-set trust/endorsement state, and multi-SPKI TLS pin sets. | `client-core/src/storage/encrypted_local_vault.cpp` |
| `TKS1` | History Sync Bundle | End-to-end encrypted, Ed25519-signed bundle for migrating historical Track A `K_epoch` keys between devices belonging to the same user (server relays opaque bytes only). | `client-core/src/session/client_app_engine_extensions.cpp` |
| `TKB1` | Server Key Backup | Passphrase-encrypted server key archive (`Argon2id` + `XChaCha20-Poly1305`) produced by `teleneko keys export-encrypted` and restored via `keys import-encrypted`, physically separated from DB/CAS backups. | `server-cli/src/cli_keys_ops_commands.cpp` |

---

## 5. Requirement & Hardening Tags Referenced in Source Comments

Inline comments and test suites occasionally reference concise domain tags to trace security invariants:

| Prefix | Domain | Summary |
| :--- | :--- | :--- |
| `ST-1`..`ST-8` | Storage, CAS & Announcements | Upload membership/quota enforcement, CAS GC grace windows, seek-based ranged blob reads, avatar GC protection, MySQL read-path reconnect, E2EE announcements, media forwarding ownership checks, and strict archive vs. hard-purge separation. |
| `TOTP-1`..`TOTP-5` | TOTP 2FA Lifecycle | Two-step pending setup/confirmation, Base32/`otpauth://` URIs, KEK enforcement and rotation, atomic replay prevention, and recovery-code fallback/wiping. |
| `GPG-1`..`GPG-5` | Hosted OpenPGP/GPG | Historical `user_gpg_keys` ledger (`active`/`retired`/`revoked`), Proof-of-Possession binding, v2 context-bound signatures, client TOFU pinning, and revoked/expired status enforcement with subprocess timeouts. |
| `BD-1`..`BD-10` | Architectural Boundaries | Online session invalidation on CLI updates, zero-grace guest eviction, epoch rotation on device revocation, zero-plaintext server private chats, `joined_epoch` history isolation, decoupled `audit_retention_days`, strict RBAC rank ordering and 5-tier bitmask separation, user-block isolation, and client leave/kick vs. archive local state rules. |
| `DB-1`..`DB-3` | Tamper Detection | Client TOFU pinning for server audit policies and Merkle checkpoints, least-privilege append-only MySQL application role, and external audit log anchoring. |
| `CLI-1`..`CLI-6` | Administrative CLI & Daemon | File/stdin secret ingestion (`--password-stdin`, `*_FILE`), `restore`/`doctor`/`prune --all`/`guest` commands, unified `--operator-id` audit logging, `--check-config`, and REPL tokenization hardening. |
| `KEY-1`..`KEY-6` | Key Custody & Key Chain | Physically separated `TKB1` key backups, device cross-endorsement and unknown-device warnings, `TKS1` same-account history sync, chained checkpoint key rotation certificates, `audit_key_history` ledger, and multi-SPKI TLS pinning. |
| `TR-1` | Optional Proxy Tunneling | Native Asio `SOCKS5 (socks5h://)` and `HTTP CONNECT` client dialer (`proxy_tunnel_dialer`) preserving inner TLS 1.3 and SPKI pinning, plus hardened `deploy/xray-reality/` reverse-tunnel templates. |

---

## 6. Cryptographic & Protocol Acronyms

| Acronym | Expansion | Role in teleneko |
| :--- | :--- | :--- |
| **AAD** | Additional Authenticated Data | Context bytes authenticated (but not encrypted) by AEAD ciphers to prevent cross-chat, cross-epoch, or TTL-tampering attacks. |
| **CAS** | Content-Addressed Storage | SHA-256 prefix-sharded attachment storage (`blobs/xx/yy/<sha256>`) that never exposes `chat_id` in filesystem paths. |
| **DEK** | Data Encryption Key | Fresh random 256-bit key generated per Track A message and zeroized immediately after sealing. |
| **FS / PCS** | Forward Secrecy / Post-Compromise Security | Security guarantees provided by Track B's X25519 Double Ratchet (past confidentiality and future recovery after state compromise). |
| **K_epoch** | Chat Epoch Key | 256-bit symmetric key shared by active Track A chat devices for a given epoch; rotated to `epoch + 1` on membership changes or device revocation. |
| **KEK** | Key Encryption Key | 256-bit server key protecting at-rest TOTP secrets (`TKT1`). |
| **MCP** | Model Context Protocol | `2025-03-26` tool protocol (`stdio` and Streamable HTTP) scoped strictly to Track A with mandatory audit logging. |
| **MKSKIPPED** | Skipped Message Keys | Bounded cache (64 per packet, 128 global FIFO, wiped on use/shutdown) in Track B's Double Ratchet for out-of-order frame delivery. |
| **PoP** | Proof of Possession | Cryptographic signature over a server-issued challenge proving ownership of a private OpenPGP/GPG key before binding its public key. |
| **RBAC** | Role-Based Access Control | Strict 5-level hierarchy (`Owner > Admin > Moderator > Member > Guest`) paired with a 64-bit permission bitmask. |
| **SPKI** | Subject Public Key Info | DER-encoded public key inside an X.509 certificate; pinned by its 64-character lowercase SHA-256 hex digest. |
| **TAK** | Tenant Audit Key (`TAK_pub` / `TAK_priv`) | Offline X25519 audit key pair(s) used in `DualKeyEnvelope` so the runtime server never possesses message decryption keys. |
| **TOFU** | Trust On First Use | First-seen verification model persisted in the encrypted client vault (`TKV1`) to detect unexpected server-side key or policy mutations. |
| **UKS** | Unknown Key-Share | Key-agreement attack mitigated by binding both parties' public keys into HKDF salts and signed handshake transcripts. |

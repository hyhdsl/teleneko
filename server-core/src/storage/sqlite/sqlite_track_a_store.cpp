/**
 * @file sqlite_track_a_store.cpp
 * @brief Thread-safe SQLite3 implementation of `ITrackAStore` (WAL mode, `foreign_keys = ON`).
 *
 * Architecture & Dialect Model:
 * - Single embedded SQLite3 connection opened with `SQLITE_OPEN_FULLMUTEX` and guarded by
 *   `std::mutex mutex_` for deterministic host-level serialization across worker threads.
 * - Configured on open with `PRAGMA foreign_keys = ON`, `journal_mode = WAL`,
 *   `synchronous = NORMAL`, `temp_store = MEMORY`, a 32 MiB page cache (`-32000`),
 *   a 64 MiB WAL size cap (`journal_size_limit`), and a 5-second `busy_timeout`.
 * - Every prepared `sqlite3_stmt` is wrapped in the local `StmtGuard` RAII helper so
 *   statement handles are finalized on every early-return and error path.
 * - All multi-statement mutations use explicit `BEGIN IMMEDIATE` / `COMMIT` / `ROLLBACK`
 *   transactions so writer locks are acquired upfront, guaranteeing atomicity for:
 *   per-chat monotonic `chat_seq` allocation, inline `MerkleHashTree::compute_leaf_hash`
 *   binding, five-step recall-to-retained ciphertext isolation (`messages_retained`),
 *   policy + `audit_key_history` archival, retention pruning, ownership transfer,
 *   atomic quota/invite consumption, and reference-counted CAS media garbage collection.
 * - Dialect parity: implements all 22 Track A schema tables (`schema_migrations`,
 *   `server_policies`, `audit_key_history`, `users`, `devices`, `guest_leases`, `chats`,
 *   `chat_members`, `messages`, `mention_all_daily_usage`, `recall_events`,
 *   `messages_retained`, `pinned_messages`, `merkle_checkpoints`, `media_blobs`,
 *   `chat_media_refs`, `audit_logs`, `invite_tokens`, `message_reactions`, `user_blocks`,
 *   `user_gpg_keys`, `checkpoint_key_rotations`) with semantic parity to `MysqlTrackAStore`.
 * - Status invariants: every repository method returns a `[[nodiscard]]` `StorageStatus`
 *   or `StorageResult<T>` mapping constraint misses and authorization failures to typed
 *   `ProtocolErrorCode` values (`NotFound`, `Forbidden`, `TotpInvalid`, `RateLimited`,
 *   `RetentionExpiredGone`, `GuestLeaseExpired`, `InvalidIdentifier`, `InvalidSignature`).
 *
 * @security Track B ephemeral sessions (`s_<uuidv7>`) have zero database tables and are
 *           structurally absent from every schema definition and SQL predicate.
 */
#include "teleneko/server/storage/sqlite/sqlite_track_a_store.hpp"

#include <algorithm>
#include <cstring>
#include <nlohmann/json.hpp>
#include <stdexcept>
#include <unordered_map>

#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/merkle_hash_tree.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"

namespace teleneko::server::storage {

namespace {

using shared::identity::ChatRole;
using shared::identity::role_to_string;
using shared::protocol::ProtocolErrorCode;

// ============================================================================
// Internal SQLite3 Statement, Binding, and Serialization Helpers
// ============================================================================

// RAII wrapper guaranteeing sqlite3_finalize() on all return paths.
struct StmtGuard {
  sqlite3_stmt* stmt = nullptr;
  ~StmtGuard() {
    if (stmt != nullptr) {
      sqlite3_finalize(stmt);
    }
  }
};

// Extracts a binary-safe UTF-8 string column from the current SQLite row (empty if NULL).
std::string col_text(sqlite3_stmt* s, int col) {
  const auto* ptr = sqlite3_column_text(s, col);
  if (ptr == nullptr) return {};
  return std::string(reinterpret_cast<const char*>(ptr),
                     static_cast<size_t>(sqlite3_column_bytes(s, col)));
}

// Extracts a variable-length BLOB column into a byte vector (empty if NULL or 0 bytes).
std::vector<uint8_t> col_blob(sqlite3_stmt* s, int col) {
  const auto* ptr = static_cast<const uint8_t*>(sqlite3_column_blob(s, col));
  const int len = sqlite3_column_bytes(s, col);
  if (ptr == nullptr || len <= 0) return {};
  return std::vector<uint8_t>(ptr, ptr + len);
}

// Extracts a fixed-size BLOB (e.g., 32-byte key/hash or 64-byte Ed25519 signature),
// zero-filling any trailing bytes if the stored value is shorter or NULL.
template <size_t N>
std::array<uint8_t, N> col_fixed_blob(sqlite3_stmt* s, int col) {
  std::array<uint8_t, N> out{};
  const auto* ptr = static_cast<const uint8_t*>(sqlite3_column_blob(s, col));
  const int len = sqlite3_column_bytes(s, col);
  if (ptr != nullptr && len > 0) {
    std::memcpy(out.data(), ptr, std::min(N, static_cast<size_t>(len)));
  }
  return out;
}

// Binds a non-NULL UTF-8 string view; SQLite treats nullptr as SQL NULL even when
// byte length is 0, so empty string_views explicitly pass "" to satisfy NOT NULL columns.
void bind_text(sqlite3_stmt* s, int idx, std::string_view v) {
  // SQLite binds NULL when ptr == nullptr even if len == 0; pass "" for empty views so NOT NULL holds.
  sqlite3_bind_text(s, idx, v.empty() ? "" : v.data(), static_cast<int>(v.size()),
                    SQLITE_TRANSIENT);
}

// Binds a non-NULL BLOB payload; zero-length spans bind an empty BLOB ("", 0) rather than SQL NULL.
void bind_blob(sqlite3_stmt* s, int idx, const uint8_t* ptr, size_t len) {
  if (ptr == nullptr || len == 0) {
    sqlite3_bind_blob(s, idx, "", 0, SQLITE_STATIC);
  } else {
    sqlite3_bind_blob(s, idx, ptr, static_cast<int>(len), SQLITE_TRANSIENT);
  }
}

// Maps persisted lowercase chat role strings back to ChatRole (defaults to least-privileged Guest).
ChatRole parse_role(std::string_view s) {
  if (s == "owner") return ChatRole::Owner;
  if (s == "admin") return ChatRole::Admin;
  if (s == "moderator") return ChatRole::Moderator;
  if (s == "member") return ChatRole::Member;
  return ChatRole::Guest;
}

// Encodes a 32-byte public key or digest into a 64-character lowercase hex string.
std::string encode_hex_32(const std::array<uint8_t, 32>& bytes) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(64);
  for (uint8_t b : bytes) {
    out.push_back(kHex[(b >> 4U) & 0x0FU]);
    out.push_back(kHex[b & 0x0FU]);
  }
  return out;
}

// Decodes a 64-character hex string into 32 raw bytes; returns false on length or character errors.
bool decode_hex_32(std::string_view hex, std::array<uint8_t, 32>* out) {
  if (hex.size() != 64) return false;
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
  };
  for (size_t i = 0; i < 32; ++i) {
    const int hi = nibble(hex[2 * i]);
    const int lo = nibble(hex[2 * i + 1]);
    if (hi < 0 || lo < 0) return false;
    (*out)[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  return true;
}

// Serializes the multi-auditor TAK key roster into JSON for server_policies / audit_key_history.
std::string serialize_auditors_json(
    const std::vector<shared::crypto::AuditorPublicKey>& auditors) {
  nlohmann::json arr = nlohmann::json::array();
  for (const auto& a : auditors) {
    arr.push_back({{"auditor_id", a.auditor_id}, {"tak_pub_hex", encode_hex_32(a.public_key)}});
  }
  return arr.dump();
}

// Fault-tolerant parser for stored auditor rosters; skips malformed entries instead of throwing.
std::vector<shared::crypto::AuditorPublicKey> deserialize_auditors_json(std::string_view raw) {
  std::vector<shared::crypto::AuditorPublicKey> out;
  if (raw.empty()) return out;
  const auto parsed = nlohmann::json::parse(raw.begin(), raw.end(), nullptr, false);
  if (!parsed.is_array()) return out;
  for (const auto& item : parsed) {
    if (!item.is_object() || !item.contains("auditor_id") || !item.contains("tak_pub_hex")) {
      continue;
    }
    if (!item["auditor_id"].is_string() || !item["tak_pub_hex"].is_string()) {
      continue;
    }
    shared::crypto::AuditorPublicKey a;
    a.auditor_id = item["auditor_id"].get<std::string>();
    if (decode_hex_32(item["tak_pub_hex"].get<std::string>(), &a.public_key)) {
      out.push_back(std::move(a));
    }
  }
  return out;
}

}  // namespace

// ============================================================================
// Connection Lifecycle & Schema Migrations
// ============================================================================

SqliteTrackAStore::SqliteTrackAStore(const std::string& db_path) {
  // Open with FULLMUTEX for defensive thread safety alongside mutex_, then enable
  // foreign keys, WAL concurrency, NORMAL synchronous durability (recommended for WAL),
  // a 32 MiB page cache, a 64 MiB WAL size cap, and a 5s busy timeout.
  if (sqlite3_open_v2(db_path.c_str(),
                      &db_,
                      SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                      nullptr) != SQLITE_OK) {
    if (db_ != nullptr) {
      sqlite3_close(db_);
      db_ = nullptr;
    }
    return;
  }
  (void)exec_sql_unlocked(
      "PRAGMA foreign_keys = ON;"
      "PRAGMA journal_mode = WAL;"
      "PRAGMA synchronous = NORMAL;"
      "PRAGMA temp_store = MEMORY;"
      "PRAGMA cache_size = -32000;"
      "PRAGMA journal_size_limit = 67108864;"
      "PRAGMA busy_timeout = 5000;");
}

// Runs PRAGMA optimize to refresh planner statistics before closing the SQLite handle.
SqliteTrackAStore::~SqliteTrackAStore() {
  std::lock_guard<std::mutex> lock(mutex_);
  if (db_ != nullptr) {
    (void)exec_sql_unlocked("PRAGMA optimize;");
    sqlite3_close(db_);
    db_ = nullptr;
  }
}

// Executes a raw SQL script or transaction control statement; caller MUST hold mutex_.
StorageStatus SqliteTrackAStore::exec_sql_unlocked(std::string_view sql) {
  if (db_ == nullptr) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, "SQLite DB not open");
  }
  char* err = nullptr;
  const std::string sql_str(sql);
  if (sqlite3_exec(db_, sql_str.c_str(), nullptr, nullptr, &err) != SQLITE_OK) {
    std::string msg = err != nullptr ? err : sqlite3_errmsg(db_);
    sqlite3_free(err);
    return StorageStatus::error(ProtocolErrorCode::InternalError, std::move(msg));
  }
  return StorageStatus::success();
}

// Applies an unversioned DDL/DML migration script under mutex_ serialization.
StorageStatus SqliteTrackAStore::apply_migrations(std::string_view migration_sql) {
  std::lock_guard<std::mutex> lock(mutex_);
  return exec_sql_unlocked(migration_sql);
}

// Idempotently applies a named schema migration and verifies its SHA-256 digest against
// schema_migrations; rejects tampered or drifted scripts with InvalidSignature.
StorageStatus SqliteTrackAStore::apply_versioned_migration(std::string_view version,
                                                           std::string_view migration_sql,
                                                           int64_t applied_at_ms) {
  if (version.empty() || version.size() > 64U) {
    return StorageStatus::error(ProtocolErrorCode::InvalidIdentifier,
                                "migration version must be 1..64 characters");
  }
  const std::string checksum = shared::crypto::sha256_hex(std::span<const uint8_t>(
      reinterpret_cast<const uint8_t*>(migration_sql.data()), migration_sql.size()));

  std::lock_guard<std::mutex> lock(mutex_);
  if (auto st = exec_sql_unlocked(
          "CREATE TABLE IF NOT EXISTS schema_migrations ("
          "  version TEXT PRIMARY KEY,"
          "  checksum_sha256 TEXT NOT NULL CHECK (length(checksum_sha256) = 64),"
          "  applied_at_ms INTEGER NOT NULL"
          ") STRICT;");
      !st.ok()) {
    return st;
  }

  {
    StmtGuard g;
    if (sqlite3_prepare_v2(db_, "SELECT checksum_sha256 FROM schema_migrations WHERE version = ?",
                           -1, &g.stmt, nullptr) != SQLITE_OK) {
      return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
    }
    bind_text(g.stmt, 1, version);
    const int rc = sqlite3_step(g.stmt);
    if (rc == SQLITE_ROW) {
      const std::string existing = col_text(g.stmt, 0);
      if (existing != checksum) {
        return StorageStatus::error(ProtocolErrorCode::InvalidSignature,
                                    "schema migration checksum mismatch for version: " +
                                        std::string(version));
      }
      return StorageStatus::success();
    }
  }

  if (auto st = exec_sql_unlocked(migration_sql); !st.ok()) {
    return st;
  }
  StmtGuard ins;
  if (sqlite3_prepare_v2(
          db_,
          "INSERT INTO schema_migrations (version, checksum_sha256, applied_at_ms) VALUES (?, ?, ?)",
          -1, &ins.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(ins.stmt, 1, version);
  bind_text(ins.stmt, 2, checksum);
  sqlite3_bind_int64(ins.stmt, 3, applied_at_ms);
  if (sqlite3_step(ins.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  return StorageStatus::success();
}

// ============================================================================
// Server Policy & Audit Key History
// ============================================================================

// Reads the singleton server policy row (policy_id = 1); returns NotFound if uninitialized.
StorageResult<ServerPolicyRecord> SqliteTrackAStore::get_policy() {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT guest_enabled, guest_ttl_sec, default_retention_days, max_retention_days, "
      "active_audit_key_version, active_tak_pub, updated_at_ms, mention_all_daily_limit, "
      "self_recall_window_sec, audit_policy_mode, audit_auditors_json, audit_retention_days "
      "FROM server_policies WHERE policy_id = 1";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<ServerPolicyRecord>::failure(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  if (sqlite3_step(g.stmt) != SQLITE_ROW) {
    return StorageResult<ServerPolicyRecord>::failure(ProtocolErrorCode::NotFound, "server_policies row not initialized");
  }
  ServerPolicyRecord rec;
  rec.guest_enabled = sqlite3_column_int(g.stmt, 0) != 0;
  rec.guest_ttl_sec = static_cast<uint32_t>(sqlite3_column_int64(g.stmt, 1));
  rec.default_retention_days = static_cast<uint32_t>(sqlite3_column_int64(g.stmt, 2));
  rec.max_retention_days = static_cast<uint32_t>(sqlite3_column_int64(g.stmt, 3));
  rec.active_audit_key_version = static_cast<uint32_t>(sqlite3_column_int64(g.stmt, 4));
  rec.active_tak_pub = col_fixed_blob<32>(g.stmt, 5);
  rec.updated_at_ms = sqlite3_column_int64(g.stmt, 6);
  rec.mention_all_daily_limit = static_cast<uint32_t>(sqlite3_column_int64(g.stmt, 7));
  rec.self_recall_window_sec = static_cast<uint32_t>(sqlite3_column_int64(g.stmt, 8));
  rec.audit_policy_mode =
      shared::crypto::parse_audit_policy_mode(col_text(g.stmt, 9))
          .value_or(shared::crypto::AuditPolicyMode::Single);
  rec.active_audit_auditors = deserialize_auditors_json(col_text(g.stmt, 10));
  rec.audit_retention_days = static_cast<uint32_t>(sqlite3_column_int64(g.stmt, 11));
  return StorageResult<ServerPolicyRecord>::success(std::move(rec));
}

// Atomically upserts singleton server_policies (policy_id = 1), retires prior active
// audit_key_history versions, and archives the active TAK roster snapshot in one transaction.
StorageStatus SqliteTrackAStore::upsert_policy(const ServerPolicyRecord& p) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (auto st = exec_sql_unlocked("BEGIN IMMEDIATE;"); !st.ok()) {
    return st;
  }
  {
    StmtGuard g;
    const char* sql =
        "INSERT INTO server_policies (policy_id, guest_enabled, guest_ttl_sec, default_retention_days, "
        "max_retention_days, active_audit_key_version, active_tak_pub, updated_at_ms, "
        "mention_all_daily_limit, self_recall_window_sec, audit_policy_mode, audit_auditors_json, "
        "audit_retention_days) "
        "VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(policy_id) DO UPDATE SET "
        "guest_enabled=excluded.guest_enabled, guest_ttl_sec=excluded.guest_ttl_sec, "
        "default_retention_days=excluded.default_retention_days, max_retention_days=excluded.max_retention_days, "
        "active_audit_key_version=excluded.active_audit_key_version, active_tak_pub=excluded.active_tak_pub, "
        "updated_at_ms=excluded.updated_at_ms, mention_all_daily_limit=excluded.mention_all_daily_limit, "
        "self_recall_window_sec=excluded.self_recall_window_sec, "
        "audit_policy_mode=excluded.audit_policy_mode, audit_auditors_json=excluded.audit_auditors_json, "
        "audit_retention_days=excluded.audit_retention_days";
    if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
      std::string err = sqlite3_errmsg(db_);
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageStatus::error(ProtocolErrorCode::InternalError, std::move(err));
    }
    const std::string mode_str(shared::crypto::audit_policy_mode_to_string(p.audit_policy_mode));
    const std::string auditors_json = serialize_auditors_json(p.active_audit_auditors);
    sqlite3_bind_int(g.stmt, 1, p.guest_enabled ? 1 : 0);
    sqlite3_bind_int64(g.stmt, 2, p.guest_ttl_sec);
    sqlite3_bind_int64(g.stmt, 3, p.default_retention_days);
    sqlite3_bind_int64(g.stmt, 4, p.max_retention_days);
    sqlite3_bind_int64(g.stmt, 5, p.active_audit_key_version);
    bind_blob(g.stmt, 6, p.active_tak_pub.data(), p.active_tak_pub.size());
    sqlite3_bind_int64(g.stmt, 7, p.updated_at_ms);
    sqlite3_bind_int64(g.stmt, 8, p.mention_all_daily_limit);
    sqlite3_bind_int64(g.stmt, 9, p.self_recall_window_sec);
    sqlite3_bind_text(g.stmt, 10, mode_str.c_str(), static_cast<int>(mode_str.size()), SQLITE_TRANSIENT);
    sqlite3_bind_text(g.stmt, 11, auditors_json.c_str(), static_cast<int>(auditors_json.size()), SQLITE_TRANSIENT);
    sqlite3_bind_int64(g.stmt, 12, p.audit_retention_days);
    if (sqlite3_step(g.stmt) != SQLITE_DONE) {
      std::string err = sqlite3_errmsg(db_);
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageStatus::error(ProtocolErrorCode::InternalError, std::move(err));
    }
  }

  // Auto-archive active audit key version snapshot into audit_key_history (KEY-5).
  const auto eff = p.effective_audit_policy();
  const std::string eff_mode(shared::crypto::audit_policy_mode_to_string(eff.mode));
  const std::string eff_auditors_json = serialize_auditors_json(eff.auditors);
  {
    StmtGuard retire;
    const char* retire_sql =
        "UPDATE audit_key_history SET retired_at_ms = ? "
        "WHERE audit_key_version <> ? AND retired_at_ms IS NULL";
    if (sqlite3_prepare_v2(db_, retire_sql, -1, &retire.stmt, nullptr) == SQLITE_OK) {
      sqlite3_bind_int64(retire.stmt, 1, p.updated_at_ms);
      sqlite3_bind_int64(retire.stmt, 2, p.active_audit_key_version);
      (void)sqlite3_step(retire.stmt);
    }
  }
  {
    StmtGuard hist;
    const char* hist_sql =
        "INSERT INTO audit_key_history (audit_key_version, mode, auditors_json, activated_at_ms, retired_at_ms) "
        "VALUES (?, ?, ?, ?, NULL) "
        "ON CONFLICT(audit_key_version) DO UPDATE SET "
        "mode=excluded.mode, auditors_json=excluded.auditors_json, retired_at_ms=NULL";
    if (sqlite3_prepare_v2(db_, hist_sql, -1, &hist.stmt, nullptr) != SQLITE_OK) {
      std::string err = sqlite3_errmsg(db_);
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageStatus::error(ProtocolErrorCode::InternalError, std::move(err));
    }
    sqlite3_bind_int64(hist.stmt, 1, p.active_audit_key_version);
    sqlite3_bind_text(hist.stmt, 2, eff_mode.c_str(), static_cast<int>(eff_mode.size()), SQLITE_TRANSIENT);
    sqlite3_bind_text(hist.stmt, 3, eff_auditors_json.c_str(),
                      static_cast<int>(eff_auditors_json.size()), SQLITE_TRANSIENT);
    sqlite3_bind_int64(hist.stmt, 4, p.updated_at_ms);
    if (sqlite3_step(hist.stmt) != SQLITE_DONE) {
      std::string err = sqlite3_errmsg(db_);
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageStatus::error(ProtocolErrorCode::InternalError, std::move(err));
    }
  }

  if (auto cst = exec_sql_unlocked("COMMIT;"); !cst.ok()) {
    (void)exec_sql_unlocked("ROLLBACK;");
    return cst;
  }
  return StorageStatus::success();
}

// Upserts an explicit audit key version snapshot into audit_key_history for offline audit replay.
StorageStatus SqliteTrackAStore::record_audit_key_history(const AuditKeyHistoryRecord& rec) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "INSERT INTO audit_key_history (audit_key_version, mode, auditors_json, activated_at_ms, retired_at_ms) "
      "VALUES (?, ?, ?, ?, ?) "
      "ON CONFLICT(audit_key_version) DO UPDATE SET "
      "mode=excluded.mode, auditors_json=excluded.auditors_json, "
      "activated_at_ms=excluded.activated_at_ms, retired_at_ms=excluded.retired_at_ms";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  const std::string mode_str(shared::crypto::audit_policy_mode_to_string(rec.mode));
  const std::string auditors_json = serialize_auditors_json(rec.auditors);
  sqlite3_bind_int64(g.stmt, 1, rec.audit_key_version);
  sqlite3_bind_text(g.stmt, 2, mode_str.c_str(), static_cast<int>(mode_str.size()), SQLITE_TRANSIENT);
  sqlite3_bind_text(g.stmt, 3, auditors_json.c_str(), static_cast<int>(auditors_json.size()), SQLITE_TRANSIENT);
  sqlite3_bind_int64(g.stmt, 4, rec.activated_at_ms);
  if (rec.retired_at_ms.has_value()) {
    sqlite3_bind_int64(g.stmt, 5, *rec.retired_at_ms);
  } else {
    sqlite3_bind_null(g.stmt, 5);
  }
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  return StorageStatus::success();
}

// Looks up a historical TAK key version by audit_key_version (returns NotFound if absent).
StorageResult<AuditKeyHistoryRecord> SqliteTrackAStore::find_audit_key_history(
    uint32_t audit_key_version) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT audit_key_version, mode, auditors_json, activated_at_ms, retired_at_ms "
      "FROM audit_key_history WHERE audit_key_version = ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<AuditKeyHistoryRecord>::failure(ProtocolErrorCode::InternalError,
                                                         sqlite3_errmsg(db_));
  }
  sqlite3_bind_int64(g.stmt, 1, audit_key_version);
  if (sqlite3_step(g.stmt) != SQLITE_ROW) {
    return StorageResult<AuditKeyHistoryRecord>::failure(ProtocolErrorCode::NotFound,
                                                         "audit key history version not found");
  }
  AuditKeyHistoryRecord r;
  r.audit_key_version = static_cast<uint32_t>(sqlite3_column_int64(g.stmt, 0));
  r.mode = shared::crypto::parse_audit_policy_mode(col_text(g.stmt, 1))
               .value_or(shared::crypto::AuditPolicyMode::Single);
  r.auditors = deserialize_auditors_json(col_text(g.stmt, 2));
  r.activated_at_ms = sqlite3_column_int64(g.stmt, 3);
  if (sqlite3_column_type(g.stmt, 4) != SQLITE_NULL) {
    r.retired_at_ms = sqlite3_column_int64(g.stmt, 4);
  }
  return StorageResult<AuditKeyHistoryRecord>::success(std::move(r));
}

// Lists all recorded audit key versions in ascending version order for audit verification.
StorageResult<std::vector<AuditKeyHistoryRecord>> SqliteTrackAStore::list_audit_key_history() {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT audit_key_version, mode, auditors_json, activated_at_ms, retired_at_ms "
      "FROM audit_key_history ORDER BY audit_key_version ASC";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<std::vector<AuditKeyHistoryRecord>>::failure(
        ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  std::vector<AuditKeyHistoryRecord> out;
  while (sqlite3_step(g.stmt) == SQLITE_ROW) {
    AuditKeyHistoryRecord r;
    r.audit_key_version = static_cast<uint32_t>(sqlite3_column_int64(g.stmt, 0));
    r.mode = shared::crypto::parse_audit_policy_mode(col_text(g.stmt, 1))
                 .value_or(shared::crypto::AuditPolicyMode::Single);
    r.auditors = deserialize_auditors_json(col_text(g.stmt, 2));
    r.activated_at_ms = sqlite3_column_int64(g.stmt, 3);
    if (sqlite3_column_type(g.stmt, 4) != SQLITE_NULL) {
      r.retired_at_ms = sqlite3_column_int64(g.stmt, 4);
    }
    out.push_back(std::move(r));
  }
  return StorageResult<std::vector<AuditKeyHistoryRecord>>::success(std::move(out));
}

// ============================================================================
// Users, TOTP Replay Protection & Recovery Codes
// ============================================================================

// Inserts a new user account row; empty totp_secret_enc is stored as SQL NULL and empty
// dm_policy defaults to "everyone".
StorageStatus SqliteTrackAStore::create_user(const UserRecord& u) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "INSERT INTO users (user_id, username, password_hash, identity_ed25519_pub, totp_secret_enc, "
      "totp_enabled, totp_last_step, recovery_codes_hash_json, status, created_at_ms, "
      "display_name, avatar_sha256, bio, dm_policy) "
      "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, u.user_id);
  bind_text(g.stmt, 2, u.username);
  bind_text(g.stmt, 3, u.password_hash);
  bind_blob(g.stmt, 4, u.identity_ed25519_pub.data(), u.identity_ed25519_pub.size());
  if (u.totp_secret_enc.empty()) {
    sqlite3_bind_null(g.stmt, 5);
  } else {
    bind_blob(g.stmt, 5, u.totp_secret_enc.data(), u.totp_secret_enc.size());
  }
  sqlite3_bind_int(g.stmt, 6, u.totp_enabled ? 1 : 0);
  sqlite3_bind_int64(g.stmt, 7, u.totp_last_step);
  bind_text(g.stmt, 8, u.recovery_codes_hash_json);
  bind_text(g.stmt, 9, u.status);
  sqlite3_bind_int64(g.stmt, 10, u.created_at_ms);
  bind_text(g.stmt, 11, u.display_name);
  bind_text(g.stmt, 12, u.avatar_sha256);
  bind_text(g.stmt, 13, u.bio);
  bind_text(g.stmt, 14, u.dm_policy.empty() ? std::string_view("everyone") : u.dm_policy);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  return StorageStatus::success();
}

// Fetches a complete user record (including profile and hosted GPG summary) by user_id.
StorageResult<UserRecord> SqliteTrackAStore::find_user_by_id(std::string_view user_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT user_id, username, password_hash, identity_ed25519_pub, totp_secret_enc, "
      "totp_enabled, totp_last_step, recovery_codes_hash_json, status, created_at_ms, "
      "display_name, avatar_sha256, bio, gpg_key_fingerprint, gpg_public_key_armored, dm_policy "
      "FROM users WHERE user_id = ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<UserRecord>::failure(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, user_id);
  if (sqlite3_step(g.stmt) != SQLITE_ROW) {
    return StorageResult<UserRecord>::failure(ProtocolErrorCode::NotFound, "user not found");
  }
  UserRecord u;
  u.user_id = col_text(g.stmt, 0);
  u.username = col_text(g.stmt, 1);
  u.password_hash = col_text(g.stmt, 2);
  u.identity_ed25519_pub = col_fixed_blob<32>(g.stmt, 3);
  u.totp_secret_enc = col_blob(g.stmt, 4);
  u.totp_enabled = sqlite3_column_int(g.stmt, 5) != 0;
  u.totp_last_step = sqlite3_column_int64(g.stmt, 6);
  u.recovery_codes_hash_json = col_text(g.stmt, 7);
  u.status = col_text(g.stmt, 8);
  u.created_at_ms = sqlite3_column_int64(g.stmt, 9);
  u.display_name = col_text(g.stmt, 10);
  u.avatar_sha256 = col_text(g.stmt, 11);
  u.bio = col_text(g.stmt, 12);
  u.gpg_key_fingerprint = col_text(g.stmt, 13);
  u.gpg_public_key_armored = col_text(g.stmt, 14);
  u.dm_policy = col_text(g.stmt, 15);
  return StorageResult<UserRecord>::success(std::move(u));
}

// Fetches a complete user record by unique username for authentication and lookup flows.
StorageResult<UserRecord> SqliteTrackAStore::find_user_by_username(std::string_view username) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT user_id, username, password_hash, identity_ed25519_pub, totp_secret_enc, "
      "totp_enabled, totp_last_step, recovery_codes_hash_json, status, created_at_ms, "
      "display_name, avatar_sha256, bio, gpg_key_fingerprint, gpg_public_key_armored, dm_policy "
      "FROM users WHERE username = ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<UserRecord>::failure(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, username);
  if (sqlite3_step(g.stmt) != SQLITE_ROW) {
    return StorageResult<UserRecord>::failure(ProtocolErrorCode::NotFound, "user not found");
  }
  UserRecord u;
  u.user_id = col_text(g.stmt, 0);
  u.username = col_text(g.stmt, 1);
  u.password_hash = col_text(g.stmt, 2);
  u.identity_ed25519_pub = col_fixed_blob<32>(g.stmt, 3);
  u.totp_secret_enc = col_blob(g.stmt, 4);
  u.totp_enabled = sqlite3_column_int(g.stmt, 5) != 0;
  u.totp_last_step = sqlite3_column_int64(g.stmt, 6);
  u.recovery_codes_hash_json = col_text(g.stmt, 7);
  u.status = col_text(g.stmt, 8);
  u.created_at_ms = sqlite3_column_int64(g.stmt, 9);
  u.display_name = col_text(g.stmt, 10);
  u.avatar_sha256 = col_text(g.stmt, 11);
  u.bio = col_text(g.stmt, 12);
  u.gpg_key_fingerprint = col_text(g.stmt, 13);
  u.gpg_public_key_armored = col_text(g.stmt, 14);
  u.dm_policy = col_text(g.stmt, 15);
  return StorageResult<UserRecord>::success(std::move(u));
}

// Returns the most recently created user accounts up to limit for administrative inspection.
StorageResult<std::vector<UserRecord>> SqliteTrackAStore::list_users(uint32_t limit) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT user_id, username, password_hash, identity_ed25519_pub, totp_secret_enc, "
      "totp_enabled, totp_last_step, recovery_codes_hash_json, status, created_at_ms, dm_policy "
      "FROM users ORDER BY created_at_ms DESC LIMIT ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<std::vector<UserRecord>>::failure(
        ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  sqlite3_bind_int64(g.stmt, 1, static_cast<int64_t>(limit));
  std::vector<UserRecord> users;
  while (sqlite3_step(g.stmt) == SQLITE_ROW) {
    UserRecord u;
    u.user_id = col_text(g.stmt, 0);
    u.username = col_text(g.stmt, 1);
    u.password_hash = col_text(g.stmt, 2);
    u.identity_ed25519_pub = col_fixed_blob<32>(g.stmt, 3);
    u.totp_secret_enc = col_blob(g.stmt, 4);
    u.totp_enabled = sqlite3_column_int(g.stmt, 5) != 0;
    u.totp_last_step = sqlite3_column_int64(g.stmt, 6);
    u.recovery_codes_hash_json = col_text(g.stmt, 7);
    u.status = col_text(g.stmt, 8);
    u.created_at_ms = sqlite3_column_int64(g.stmt, 9);
    u.dm_policy = col_text(g.stmt, 10);
    users.push_back(std::move(u));
  }
  return StorageResult<std::vector<UserRecord>>::success(std::move(users));
}

// Updates a user's account lifecycle status (e.g., active/disabled); returns NotFound if missing.
StorageStatus SqliteTrackAStore::update_user_status(std::string_view user_id,
                                                    std::string_view status) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  if (sqlite3_prepare_v2(db_, "UPDATE users SET status = ? WHERE user_id = ?", -1, &g.stmt,
                         nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, status);
  bind_text(g.stmt, 2, user_id);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  if (sqlite3_changes(db_) == 0) {
    return StorageStatus::error(ProtocolErrorCode::NotFound, "user not found");
  }
  return StorageStatus::success();
}

// Replaces a user's Argon2id password hash; returns NotFound if user_id does not exist.
StorageStatus SqliteTrackAStore::update_user_password_hash(std::string_view user_id,
                                                           std::string_view new_password_hash) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  if (sqlite3_prepare_v2(db_, "UPDATE users SET password_hash = ? WHERE user_id = ?", -1, &g.stmt,
                         nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, new_password_hash);
  bind_text(g.stmt, 2, user_id);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  if (sqlite3_changes(db_) == 0) {
    return StorageStatus::error(ProtocolErrorCode::NotFound, "user not found");
  }
  return StorageStatus::success();
}

// Atomically advances totp_last_step via `WHERE totp_last_step < ?` to prevent TOTP code
// replay within the same 30-second window (returns TotpInvalid if already consumed or missing).
StorageStatus SqliteTrackAStore::update_user_totp_step(std::string_view user_id,
                                                       int64_t last_step) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  if (sqlite3_prepare_v2(
          db_,
          "UPDATE users SET totp_last_step = ? WHERE user_id = ? AND totp_last_step < ?",
          -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  sqlite3_bind_int64(g.stmt, 1, last_step);
  bind_text(g.stmt, 2, user_id);
  sqlite3_bind_int64(g.stmt, 3, last_step);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  if (sqlite3_changes(db_) != 1) {
    return StorageStatus::error(ProtocolErrorCode::TotpInvalid,
                                "TOTP step already consumed or user not found");
  }
  return StorageStatus::success();
}

// Persists encrypted TOTP secret, enabled flag, initial/reset step watermark, and hashed
// recovery codes JSON; returns NotFound if user_id is missing.
StorageStatus SqliteTrackAStore::update_user_totp_config(
    std::string_view user_id,
    const std::vector<uint8_t>& totp_secret_enc,
    bool totp_enabled,
    int64_t totp_last_step,
    std::string_view recovery_codes_hash_json) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  if (sqlite3_prepare_v2(
          db_,
          "UPDATE users SET totp_secret_enc = ?, totp_enabled = ?, totp_last_step = ?, "
          "recovery_codes_hash_json = ? WHERE user_id = ?",
          -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  if (totp_secret_enc.empty()) {
    sqlite3_bind_null(g.stmt, 1);
  } else {
    bind_blob(g.stmt, 1, totp_secret_enc.data(), totp_secret_enc.size());
  }
  sqlite3_bind_int(g.stmt, 2, totp_enabled ? 1 : 0);
  sqlite3_bind_int64(g.stmt, 3, totp_last_step);
  bind_text(g.stmt, 4, recovery_codes_hash_json);
  bind_text(g.stmt, 5, user_id);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  if (sqlite3_changes(db_) == 0) {
    return StorageStatus::error(ProtocolErrorCode::NotFound, "user not found");
  }
  return StorageStatus::success();
}

// Unconditionally replaces the hashed recovery_codes_hash_json payload (e.g., on regeneration).
StorageStatus SqliteTrackAStore::update_user_recovery_codes_json(
    std::string_view user_id,
    std::string_view recovery_codes_hash_json) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  if (sqlite3_prepare_v2(db_, "UPDATE users SET recovery_codes_hash_json = ? WHERE user_id = ?", -1,
                         &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, recovery_codes_hash_json);
  bind_text(g.stmt, 2, user_id);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  return StorageStatus::success();
}

// Compare-and-swap update for single-use recovery code consumption: succeeds iff the stored
// JSON still matches expected_old_json, blocking concurrent double-spend (TotpInvalid).
StorageStatus SqliteTrackAStore::compare_and_swap_user_recovery_codes_json(
    std::string_view user_id,
    std::string_view expected_old_json,
    std::string_view new_json) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  if (sqlite3_prepare_v2(
          db_,
          "UPDATE users SET recovery_codes_hash_json = ? "
          "WHERE user_id = ? AND recovery_codes_hash_json = ?",
          -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, new_json);
  bind_text(g.stmt, 2, user_id);
  bind_text(g.stmt, 3, expected_old_json);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  if (sqlite3_changes(db_) != 1) {
    return StorageStatus::error(ProtocolErrorCode::TotpInvalid,
                                "recovery code already consumed concurrently");
  }
  return StorageStatus::success();
}

// ============================================================================
// Devices & Cross-Device Endorsements
// ============================================================================

// Registers an active device with its Ed25519 signing key, X25519 key-agreement public key,
// and optional cross-device endorsement signature (revoked_at_ms starts NULL).
StorageStatus SqliteTrackAStore::register_device(const DeviceRecord& d) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "INSERT INTO devices (device_id, user_id, device_name, sign_ed25519_pub, dh_x25519_pub, "
      "revoked_at_ms, last_seen_ms, created_at_ms, endorsed_by_device_id, endorsement_sig, "
      "endorsed_at_ms) VALUES (?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?)";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, d.device_id);
  bind_text(g.stmt, 2, d.user_id);
  bind_text(g.stmt, 3, d.device_name);
  bind_blob(g.stmt, 4, d.sign_ed25519_pub.data(), d.sign_ed25519_pub.size());
  bind_blob(g.stmt, 5, d.dh_x25519_pub.data(), d.dh_x25519_pub.size());
  sqlite3_bind_int64(g.stmt, 6, d.last_seen_ms);
  sqlite3_bind_int64(g.stmt, 7, d.created_at_ms);
  bind_text(g.stmt, 8, d.endorsed_by_device_id);
  bind_blob(g.stmt, 9, d.endorsement_sig.data(), d.endorsement_sig.size());
  sqlite3_bind_int64(g.stmt, 10, d.endorsed_at_ms);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  return StorageStatus::success();
}

// Soft-revokes a device by stamping revoked_at_ms so future key wraps and auth exclude it.
StorageStatus SqliteTrackAStore::revoke_device(std::string_view device_id, int64_t revoked_at_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  if (sqlite3_prepare_v2(db_, "UPDATE devices SET revoked_at_ms = ? WHERE device_id = ?", -1,
                         &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  sqlite3_bind_int64(g.stmt, 1, revoked_at_ms);
  bind_text(g.stmt, 2, device_id);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  return StorageStatus::success();
}

// Records an existing trusted device's endorsement signature onto an active target device
// belonging to the same user; rejects missing or already-revoked devices with NotFound.
StorageStatus SqliteTrackAStore::set_device_endorsement(std::string_view user_id,
                                                        std::string_view target_device_id,
                                                        std::string_view endorsed_by_device_id,
                                                        std::span<const uint8_t> endorsement_sig,
                                                        int64_t endorsed_at_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "UPDATE devices SET endorsed_by_device_id = ?, endorsement_sig = ?, endorsed_at_ms = ? "
      "WHERE user_id = ? AND device_id = ? AND revoked_at_ms IS NULL";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, endorsed_by_device_id);
  bind_blob(g.stmt, 2, endorsement_sig.data(), endorsement_sig.size());
  sqlite3_bind_int64(g.stmt, 3, endorsed_at_ms);
  bind_text(g.stmt, 4, user_id);
  bind_text(g.stmt, 5, target_device_id);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  if (sqlite3_changes(db_) == 0) {
    return StorageStatus::error(ProtocolErrorCode::NotFound, "active target device not found");
  }
  return StorageStatus::success();
}

// Lists all non-revoked (`revoked_at_ms IS NULL`) devices for user_id (used for key wrapping).
StorageResult<std::vector<DeviceRecord>> SqliteTrackAStore::list_active_devices(
    std::string_view user_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT device_id, user_id, device_name, sign_ed25519_pub, dh_x25519_pub, last_seen_ms, "
      "created_at_ms, endorsed_by_device_id, endorsement_sig, endorsed_at_ms "
      "FROM devices WHERE user_id = ? AND revoked_at_ms IS NULL";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<std::vector<DeviceRecord>>::failure(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, user_id);
  std::vector<DeviceRecord> out;
  while (sqlite3_step(g.stmt) == SQLITE_ROW) {
    DeviceRecord d;
    d.device_id = col_text(g.stmt, 0);
    d.user_id = col_text(g.stmt, 1);
    d.device_name = col_text(g.stmt, 2);
    d.sign_ed25519_pub = col_fixed_blob<32>(g.stmt, 3);
    d.dh_x25519_pub = col_fixed_blob<32>(g.stmt, 4);
    d.last_seen_ms = sqlite3_column_int64(g.stmt, 5);
    d.created_at_ms = sqlite3_column_int64(g.stmt, 6);
    d.endorsed_by_device_id = col_text(g.stmt, 7);
    d.endorsement_sig = col_blob(g.stmt, 8);
    d.endorsed_at_ms = sqlite3_column_int64(g.stmt, 9);
    out.push_back(std::move(d));
  }
  return StorageResult<std::vector<DeviceRecord>>::success(std::move(out));
}

// Lists both active and revoked devices for user_id (used for device audit/history views).
StorageResult<std::vector<DeviceRecord>> SqliteTrackAStore::list_all_devices(
    std::string_view user_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT device_id, user_id, device_name, sign_ed25519_pub, dh_x25519_pub, "
      "revoked_at_ms, last_seen_ms, created_at_ms, endorsed_by_device_id, endorsement_sig, "
      "endorsed_at_ms FROM devices WHERE user_id = ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<std::vector<DeviceRecord>>::failure(
        ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, user_id);
  std::vector<DeviceRecord> out;
  while (sqlite3_step(g.stmt) == SQLITE_ROW) {
    DeviceRecord d;
    d.device_id = col_text(g.stmt, 0);
    d.user_id = col_text(g.stmt, 1);
    d.device_name = col_text(g.stmt, 2);
    d.sign_ed25519_pub = col_fixed_blob<32>(g.stmt, 3);
    d.dh_x25519_pub = col_fixed_blob<32>(g.stmt, 4);
    if (sqlite3_column_type(g.stmt, 5) != SQLITE_NULL) {
      d.revoked_at_ms = sqlite3_column_int64(g.stmt, 5);
    }
    d.last_seen_ms = sqlite3_column_int64(g.stmt, 6);
    d.created_at_ms = sqlite3_column_int64(g.stmt, 7);
    d.endorsed_by_device_id = col_text(g.stmt, 8);
    d.endorsement_sig = col_blob(g.stmt, 9);
    d.endorsed_at_ms = sqlite3_column_int64(g.stmt, 10);
    out.push_back(std::move(d));
  }
  return StorageResult<std::vector<DeviceRecord>>::success(std::move(out));
}

// ============================================================================
// Guest Leases
// ============================================================================

// Creates or extends a temporary guest lease; COALESCE preserves an existing ephemeral
// X25519 key if a lease renewal omits it.
StorageStatus SqliteTrackAStore::upsert_guest_lease(const GuestLeaseRecord& gl) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "INSERT INTO guest_leases (guest_id, display_name, ephemeral_ed25519_pub, "
      "ephemeral_x25519_pub, issued_at_ms, expires_at_ms, revoked_at_ms) "
      "VALUES (?, ?, ?, ?, ?, ?, NULL) "
      "ON CONFLICT(guest_id) DO UPDATE SET expires_at_ms=excluded.expires_at_ms, "
      "ephemeral_x25519_pub=COALESCE(excluded.ephemeral_x25519_pub, guest_leases.ephemeral_x25519_pub)";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, gl.guest_id);
  bind_text(g.stmt, 2, gl.display_name);
  bind_blob(g.stmt, 3, gl.ephemeral_ed25519_pub.data(), gl.ephemeral_ed25519_pub.size());
  if (gl.ephemeral_x25519_pub.has_value()) {
    bind_blob(g.stmt, 4, gl.ephemeral_x25519_pub->data(), gl.ephemeral_x25519_pub->size());
  } else {
    sqlite3_bind_null(g.stmt, 4);
  }
  sqlite3_bind_int64(g.stmt, 5, gl.issued_at_ms);
  sqlite3_bind_int64(g.stmt, 6, gl.expires_at_ms);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  return StorageStatus::success();
}

// Resolves a guest lease only if unrevoked and strictly unexpired (`expires_at_ms > now_ms`),
// otherwise returns GuestLeaseExpired.
StorageResult<GuestLeaseRecord> SqliteTrackAStore::find_valid_guest(std::string_view guest_id,
                                                                    int64_t now_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT guest_id, display_name, ephemeral_ed25519_pub, ephemeral_x25519_pub, "
      "issued_at_ms, expires_at_ms "
      "FROM guest_leases WHERE guest_id = ? AND revoked_at_ms IS NULL AND expires_at_ms > ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<GuestLeaseRecord>::failure(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, guest_id);
  sqlite3_bind_int64(g.stmt, 2, now_ms);
  if (sqlite3_step(g.stmt) != SQLITE_ROW) {
    return StorageResult<GuestLeaseRecord>::failure(ProtocolErrorCode::GuestLeaseExpired, "guest lease expired or missing");
  }
  GuestLeaseRecord r;
  r.guest_id = col_text(g.stmt, 0);
  r.display_name = col_text(g.stmt, 1);
  r.ephemeral_ed25519_pub = col_fixed_blob<32>(g.stmt, 2);
  if (sqlite3_column_type(g.stmt, 3) != SQLITE_NULL && sqlite3_column_bytes(g.stmt, 3) == 32) {
    r.ephemeral_x25519_pub = col_fixed_blob<32>(g.stmt, 3);
  }
  r.issued_at_ms = sqlite3_column_int64(g.stmt, 4);
  r.expires_at_ms = sqlite3_column_int64(g.stmt, 5);
  return StorageResult<GuestLeaseRecord>::success(std::move(r));
}

// Lists guest leases (either active-only or including expired/revoked) newest-first up to limit.
StorageResult<std::vector<GuestLeaseRecord>> SqliteTrackAStore::list_guest_leases(
    bool include_expired,
    int64_t now_ms,
    uint32_t limit) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql = include_expired
                        ? "SELECT guest_id, display_name, ephemeral_ed25519_pub, ephemeral_x25519_pub, "
                          "issued_at_ms, expires_at_ms, revoked_at_ms "
                          "FROM guest_leases ORDER BY issued_at_ms DESC, guest_id DESC LIMIT ?"
                        : "SELECT guest_id, display_name, ephemeral_ed25519_pub, ephemeral_x25519_pub, "
                          "issued_at_ms, expires_at_ms, revoked_at_ms "
                          "FROM guest_leases WHERE revoked_at_ms IS NULL AND expires_at_ms > ? "
                          "ORDER BY issued_at_ms DESC, guest_id DESC LIMIT ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<std::vector<GuestLeaseRecord>>::failure(ProtocolErrorCode::InternalError,
                                                                 sqlite3_errmsg(db_));
  }
  if (include_expired) {
    sqlite3_bind_int64(g.stmt, 1, static_cast<int64_t>(limit));
  } else {
    sqlite3_bind_int64(g.stmt, 1, now_ms);
    sqlite3_bind_int64(g.stmt, 2, static_cast<int64_t>(limit));
  }
  std::vector<GuestLeaseRecord> out;
  while (sqlite3_step(g.stmt) == SQLITE_ROW) {
    GuestLeaseRecord r;
    r.guest_id = col_text(g.stmt, 0);
    r.display_name = col_text(g.stmt, 1);
    r.ephemeral_ed25519_pub = col_fixed_blob<32>(g.stmt, 2);
    if (sqlite3_column_type(g.stmt, 3) != SQLITE_NULL && sqlite3_column_bytes(g.stmt, 3) == 32) {
      r.ephemeral_x25519_pub = col_fixed_blob<32>(g.stmt, 3);
    }
    r.issued_at_ms = sqlite3_column_int64(g.stmt, 4);
    r.expires_at_ms = sqlite3_column_int64(g.stmt, 5);
    if (sqlite3_column_type(g.stmt, 6) != SQLITE_NULL) {
      r.revoked_at_ms = sqlite3_column_int64(g.stmt, 6);
    }
    out.push_back(std::move(r));
  }
  return StorageResult<std::vector<GuestLeaseRecord>>::success(std::move(out));
}

// Atomically revokes a guest lease (preserving first revocation timestamp via COALESCE) and
// evicts the guest from all active chat_members rows while scrubbing wrapped epoch keys.
StorageStatus SqliteTrackAStore::revoke_guest_lease(std::string_view guest_id,
                                                    int64_t revoked_at_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (auto st = exec_sql_unlocked("BEGIN IMMEDIATE;"); !st.ok()) {
    return st;
  }
  int changed = 0;
  {
    StmtGuard g;
    const char* sql =
        "UPDATE guest_leases SET revoked_at_ms = COALESCE(revoked_at_ms, ?) WHERE guest_id = ?";
    if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
      std::string err = sqlite3_errmsg(db_);
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageStatus::error(ProtocolErrorCode::InternalError, std::move(err));
    }
    sqlite3_bind_int64(g.stmt, 1, revoked_at_ms);
    bind_text(g.stmt, 2, guest_id);
    if (sqlite3_step(g.stmt) != SQLITE_DONE) {
      std::string err = sqlite3_errmsg(db_);
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageStatus::error(ProtocolErrorCode::InternalError, std::move(err));
    }
    changed = sqlite3_changes(db_);
  }
  if (changed == 0) {
    (void)exec_sql_unlocked("ROLLBACK;");
    return StorageStatus::error(ProtocolErrorCode::NotFound, "guest lease not found");
  }
  {
    StmtGuard upd;
    const char* sql =
        "UPDATE chat_members SET join_state = 'left', wrapped_epoch_key_for_devices = NULL, "
        "updated_at_ms = ? WHERE join_state = 'active' AND principal_id = ?";
    if (sqlite3_prepare_v2(db_, sql, -1, &upd.stmt, nullptr) != SQLITE_OK) {
      std::string err = sqlite3_errmsg(db_);
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageStatus::error(ProtocolErrorCode::InternalError, std::move(err));
    }
    sqlite3_bind_int64(upd.stmt, 1, revoked_at_ms);
    bind_text(upd.stmt, 2, guest_id);
    if (sqlite3_step(upd.stmt) != SQLITE_DONE) {
      std::string err = sqlite3_errmsg(db_);
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageStatus::error(ProtocolErrorCode::InternalError, std::move(err));
    }
  }
  if (auto cst = exec_sql_unlocked("COMMIT;"); !cst.ok()) {
    (void)exec_sql_unlocked("ROLLBACK;");
    return cst;
  }
  return StorageStatus::success();
}

// Maintenance sweep: atomically evicts expired/revoked guests from active chat_members
// (clearing wrapped epoch keys) and deletes their guest_leases rows, returning deleted count.
StorageResult<uint64_t> SqliteTrackAStore::prune_expired_guest_leases(int64_t now_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (auto st = exec_sql_unlocked("BEGIN IMMEDIATE;"); !st.ok()) {
    return StorageResult<uint64_t>::failure(st.code, st.message);
  }
  // Evict expired or revoked guests from active chat memberships first.
  {
    StmtGuard upd;
    const char* sql =
        "UPDATE chat_members SET join_state = 'left', wrapped_epoch_key_for_devices = NULL, "
        "updated_at_ms = ? "
        "WHERE join_state = 'active' AND principal_id IN ("
        "  SELECT guest_id FROM guest_leases WHERE expires_at_ms <= ? OR revoked_at_ms IS NOT NULL"
        ")";
    if (sqlite3_prepare_v2(db_, sql, -1, &upd.stmt, nullptr) != SQLITE_OK) {
      std::string err = sqlite3_errmsg(db_);
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageResult<uint64_t>::failure(ProtocolErrorCode::InternalError, std::move(err));
    }
    sqlite3_bind_int64(upd.stmt, 1, now_ms);
    sqlite3_bind_int64(upd.stmt, 2, now_ms);
    if (sqlite3_step(upd.stmt) != SQLITE_DONE) {
      std::string err = sqlite3_errmsg(db_);
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageResult<uint64_t>::failure(ProtocolErrorCode::InternalError, std::move(err));
    }
  }
  uint64_t deleted = 0;
  {
    StmtGuard del;
    const char* sql = "DELETE FROM guest_leases WHERE expires_at_ms <= ? OR revoked_at_ms IS NOT NULL";
    if (sqlite3_prepare_v2(db_, sql, -1, &del.stmt, nullptr) != SQLITE_OK) {
      std::string err = sqlite3_errmsg(db_);
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageResult<uint64_t>::failure(ProtocolErrorCode::InternalError, std::move(err));
    }
    sqlite3_bind_int64(del.stmt, 1, now_ms);
    if (sqlite3_step(del.stmt) != SQLITE_DONE) {
      std::string err = sqlite3_errmsg(db_);
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageResult<uint64_t>::failure(ProtocolErrorCode::InternalError, std::move(err));
    }
    deleted = static_cast<uint64_t>(sqlite3_changes(db_));
  }
  if (auto cst = exec_sql_unlocked("COMMIT;"); !cst.ok()) {
    (void)exec_sql_unlocked("ROLLBACK;");
    return StorageResult<uint64_t>::failure(cst.code, cst.message);
  }
  return StorageResult<uint64_t>::success(deleted);
}

// ============================================================================
// Chats, Memberships & Lifecycle State
// ============================================================================

// Inserts a new Track A chat (direct, group, or public_channel) with initial epoch and policy
// overrides; defaults empty extra_policy_json to "{}" and empty status to "active".
StorageStatus SqliteTrackAStore::create_chat(const ChatRecord& c) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "INSERT INTO chats (chat_id, chat_type, title, current_epoch, retention_days_override, "
      "created_at_ms, slow_mode_max_msgs_per_min, mention_all_daily_limit_override, "
      "allow_guests_override, allow_media_upload, allow_member_invite, extra_policy_json, "
      "status, archived_at_ms, needs_epoch_rotation) "
      "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, c.chat_id);
  bind_text(g.stmt, 2, c.chat_type);
  bind_text(g.stmt, 3, c.title);
  sqlite3_bind_int64(g.stmt, 4, static_cast<int64_t>(c.current_epoch));
  if (c.retention_days_override.has_value()) {
    sqlite3_bind_int64(g.stmt, 5, *c.retention_days_override);
  } else {
    sqlite3_bind_null(g.stmt, 5);
  }
  sqlite3_bind_int64(g.stmt, 6, c.created_at_ms);
  sqlite3_bind_int64(g.stmt, 7, static_cast<int64_t>(c.slow_mode_max_msgs_per_min));
  if (c.mention_all_daily_limit_override.has_value()) {
    sqlite3_bind_int64(g.stmt, 8, static_cast<int64_t>(*c.mention_all_daily_limit_override));
  } else {
    sqlite3_bind_null(g.stmt, 8);
  }
  if (c.allow_guests_override.has_value()) {
    sqlite3_bind_int64(g.stmt, 9, *c.allow_guests_override ? 1 : 0);
  } else {
    sqlite3_bind_null(g.stmt, 9);
  }
  sqlite3_bind_int64(g.stmt, 10, c.allow_media_upload ? 1 : 0);
  sqlite3_bind_int64(g.stmt, 11, c.allow_member_invite ? 1 : 0);
  bind_text(g.stmt, 12, c.extra_policy_json.empty() ? std::string_view("{}") : c.extra_policy_json);
  bind_text(g.stmt, 13, c.status.empty() ? std::string_view("active") : c.status);
  if (c.archived_at_ms.has_value()) {
    sqlite3_bind_int64(g.stmt, 14, *c.archived_at_ms);
  } else {
    sqlite3_bind_null(g.stmt, 14);
  }
  sqlite3_bind_int64(g.stmt, 15, c.needs_epoch_rotation ? 1 : 0);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  return StorageStatus::success();
}

// Fetches full chat metadata, signed announcement payload, policy overrides, and archive state.
StorageResult<ChatRecord> SqliteTrackAStore::find_chat(std::string_view chat_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT chat_id, chat_type, title, current_epoch, retention_days_override, "
      "announcement_id, announcement_blob, announcement_sig, created_at_ms, "
      "slow_mode_max_msgs_per_min, mention_all_daily_limit_override, allow_guests_override, "
      "allow_media_upload, allow_member_invite, extra_policy_json, status, archived_at_ms, "
      "needs_epoch_rotation "
      "FROM chats WHERE chat_id = ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<ChatRecord>::failure(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, chat_id);
  if (sqlite3_step(g.stmt) != SQLITE_ROW) {
    return StorageResult<ChatRecord>::failure(ProtocolErrorCode::NotFound, "chat not found");
  }
  ChatRecord c;
  c.chat_id = col_text(g.stmt, 0);
  c.chat_type = col_text(g.stmt, 1);
  c.title = col_text(g.stmt, 2);
  c.current_epoch = static_cast<uint64_t>(sqlite3_column_int64(g.stmt, 3));
  if (sqlite3_column_type(g.stmt, 4) != SQLITE_NULL) {
    c.retention_days_override = static_cast<uint32_t>(sqlite3_column_int64(g.stmt, 4));
  }
  if (sqlite3_column_type(g.stmt, 5) != SQLITE_NULL) {
    c.announcement_id = col_text(g.stmt, 5);
  }
  c.announcement_blob = col_blob(g.stmt, 6);
  c.announcement_sig = col_blob(g.stmt, 7);
  c.created_at_ms = sqlite3_column_int64(g.stmt, 8);
  c.slow_mode_max_msgs_per_min = static_cast<uint32_t>(sqlite3_column_int64(g.stmt, 9));
  if (sqlite3_column_type(g.stmt, 10) != SQLITE_NULL) {
    c.mention_all_daily_limit_override = static_cast<uint32_t>(sqlite3_column_int64(g.stmt, 10));
  }
  if (sqlite3_column_type(g.stmt, 11) != SQLITE_NULL) {
    c.allow_guests_override = (sqlite3_column_int64(g.stmt, 11) != 0);
  }
  c.allow_media_upload = (sqlite3_column_int64(g.stmt, 12) != 0);
  c.allow_member_invite = (sqlite3_column_int64(g.stmt, 13) != 0);
  c.extra_policy_json = col_text(g.stmt, 14);
  if (c.extra_policy_json.empty()) c.extra_policy_json = "{}";
  c.status = col_text(g.stmt, 15);
  if (c.status.empty()) c.status = "active";
  if (sqlite3_column_type(g.stmt, 16) != SQLITE_NULL) {
    c.archived_at_ms = sqlite3_column_int64(g.stmt, 16);
  }
  c.needs_epoch_rotation = (sqlite3_column_int64(g.stmt, 17) != 0);
  return StorageResult<ChatRecord>::success(std::move(c));
}

// Inserts or updates a principal's chat membership, role, permission mask, joined_epoch floor,
// and wrapped epoch keys; rejects invalid join_state values outside {active, kicked, left}.
StorageStatus SqliteTrackAStore::upsert_chat_member(const ChatMemberRecord& m) {
  // Close dead `pending` state: only active, kicked, and left transitions are valid.
  if (m.join_state != "active" && m.join_state != "kicked" && m.join_state != "left") {
    return StorageStatus::error(ProtocolErrorCode::InvalidIdentifier,
                                "join_state must be active, kicked, or left");
  }
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "INSERT INTO chat_members (chat_id, principal_id, role, permission_mask, joined_epoch, "
      "join_state, wrapped_epoch_key_for_devices, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
      "ON CONFLICT(chat_id, principal_id) DO UPDATE SET role=excluded.role, "
      "permission_mask=excluded.permission_mask, joined_epoch=excluded.joined_epoch, "
      "join_state=excluded.join_state, wrapped_epoch_key_for_devices=excluded.wrapped_epoch_key_for_devices, "
      "updated_at_ms=excluded.updated_at_ms";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, m.chat_id);
  bind_text(g.stmt, 2, m.principal_id);
  bind_text(g.stmt, 3, role_to_string(m.role));
  sqlite3_bind_int64(g.stmt, 4, static_cast<int64_t>(m.permission_mask));
  sqlite3_bind_int64(g.stmt, 5, static_cast<int64_t>(m.joined_epoch));
  bind_text(g.stmt, 6, m.join_state);
  if (m.wrapped_epoch_key_for_devices.empty()) {
    sqlite3_bind_null(g.stmt, 7);
  } else {
    bind_blob(g.stmt, 7, m.wrapped_epoch_key_for_devices.data(), m.wrapped_epoch_key_for_devices.size());
  }
  sqlite3_bind_int64(g.stmt, 8, m.updated_at_ms);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::Forbidden, sqlite3_errmsg(db_));
  }
  return StorageStatus::success();
}

// Fetches a single principal's membership record (including joined_epoch and mute state).
StorageResult<ChatMemberRecord> SqliteTrackAStore::find_chat_member(std::string_view chat_id,
                                                                    std::string_view principal_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT chat_id, principal_id, role, permission_mask, joined_epoch, join_state, "
      "wrapped_epoch_key_for_devices, updated_at_ms, last_read_seq, muted_until_ms, "
      "notifications_muted_until_ms "
      "FROM chat_members WHERE chat_id = ? AND principal_id = ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<ChatMemberRecord>::failure(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, chat_id);
  bind_text(g.stmt, 2, principal_id);
  if (sqlite3_step(g.stmt) != SQLITE_ROW) {
    return StorageResult<ChatMemberRecord>::failure(ProtocolErrorCode::NotFound, "chat member not found");
  }
  ChatMemberRecord m;
  m.chat_id = col_text(g.stmt, 0);
  m.principal_id = col_text(g.stmt, 1);
  m.role = parse_role(col_text(g.stmt, 2));
  m.permission_mask = static_cast<uint64_t>(sqlite3_column_int64(g.stmt, 3));
  m.joined_epoch = static_cast<uint64_t>(sqlite3_column_int64(g.stmt, 4));
  m.join_state = col_text(g.stmt, 5);
  m.wrapped_epoch_key_for_devices = col_blob(g.stmt, 6);
  m.updated_at_ms = sqlite3_column_int64(g.stmt, 7);
  m.last_read_seq = static_cast<uint64_t>(sqlite3_column_int64(g.stmt, 8));
  m.muted_until_ms = sqlite3_column_int64(g.stmt, 9);
  m.notifications_muted_until_ms = sqlite3_column_int64(g.stmt, 10);
  return StorageResult<ChatMemberRecord>::success(std::move(m));
}

// Lists all members with `join_state = 'active'` for key distribution and authorization checks.
StorageResult<std::vector<ChatMemberRecord>> SqliteTrackAStore::list_active_chat_members(
    std::string_view chat_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT chat_id, principal_id, role, permission_mask, joined_epoch, join_state, "
      "wrapped_epoch_key_for_devices, updated_at_ms, last_read_seq, muted_until_ms, "
      "notifications_muted_until_ms FROM chat_members "
      "WHERE chat_id = ? AND join_state = 'active'";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<std::vector<ChatMemberRecord>>::failure(
        ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, chat_id);
  std::vector<ChatMemberRecord> members;
  while (sqlite3_step(g.stmt) == SQLITE_ROW) {
    ChatMemberRecord m;
    m.chat_id = col_text(g.stmt, 0);
    m.principal_id = col_text(g.stmt, 1);
    m.role = parse_role(col_text(g.stmt, 2));
    m.permission_mask = static_cast<uint64_t>(sqlite3_column_int64(g.stmt, 3));
    m.joined_epoch = static_cast<uint64_t>(sqlite3_column_int64(g.stmt, 4));
    m.join_state = col_text(g.stmt, 5);
    m.wrapped_epoch_key_for_devices = col_blob(g.stmt, 6);
    m.updated_at_ms = sqlite3_column_int64(g.stmt, 7);
    m.last_read_seq = static_cast<uint64_t>(sqlite3_column_int64(g.stmt, 8));
    m.muted_until_ms = sqlite3_column_int64(g.stmt, 9);
    m.notifications_muted_until_ms = sqlite3_column_int64(g.stmt, 10);
    members.push_back(std::move(m));
  }
  return StorageResult<std::vector<ChatMemberRecord>>::success(std::move(members));
}

// Returns active chat summaries for a principal, joining chats + chat_members with a correlated
// subquery for latest_chat_seq (0 if empty) to drive unread badges and sync cursors.
StorageResult<std::vector<ChatSummaryRecord>> SqliteTrackAStore::list_chats_for_principal(
    std::string_view principal_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT c.chat_id, c.chat_type, c.title, c.current_epoch, c.retention_days_override, "
      "c.announcement_id, c.announcement_blob, c.announcement_sig, c.created_at_ms, "
      "m.role, m.permission_mask, m.joined_epoch, m.join_state, m.wrapped_epoch_key_for_devices, "
      "m.updated_at_ms, m.last_read_seq, "
      "COALESCE((SELECT MAX(msg.chat_seq) FROM messages msg WHERE msg.chat_id = c.chat_id), 0), "
      "m.muted_until_ms, m.notifications_muted_until_ms, c.slow_mode_max_msgs_per_min, "
      "c.mention_all_daily_limit_override, c.allow_guests_override, c.allow_media_upload, "
      "c.allow_member_invite, c.extra_policy_json, c.status, c.archived_at_ms, c.needs_epoch_rotation "
      "FROM chat_members m JOIN chats c ON c.chat_id = m.chat_id "
      "WHERE m.principal_id = ? AND m.join_state = 'active' ORDER BY c.created_at_ms DESC";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<std::vector<ChatSummaryRecord>>::failure(
        ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, principal_id);
  std::vector<ChatSummaryRecord> out;
  while (sqlite3_step(g.stmt) == SQLITE_ROW) {
    ChatSummaryRecord s;
    s.chat.chat_id = col_text(g.stmt, 0);
    s.chat.chat_type = col_text(g.stmt, 1);
    s.chat.title = col_text(g.stmt, 2);
    s.chat.current_epoch = static_cast<uint64_t>(sqlite3_column_int64(g.stmt, 3));
    if (sqlite3_column_type(g.stmt, 4) != SQLITE_NULL) {
      s.chat.retention_days_override = static_cast<uint32_t>(sqlite3_column_int64(g.stmt, 4));
    }
    if (sqlite3_column_type(g.stmt, 5) != SQLITE_NULL) {
      s.chat.announcement_id = col_text(g.stmt, 5);
    }
    s.chat.announcement_blob = col_blob(g.stmt, 6);
    s.chat.announcement_sig = col_blob(g.stmt, 7);
    s.chat.created_at_ms = sqlite3_column_int64(g.stmt, 8);
    s.membership.chat_id = s.chat.chat_id;
    s.membership.principal_id = std::string(principal_id);
    s.membership.role = parse_role(col_text(g.stmt, 9));
    s.membership.permission_mask = static_cast<uint64_t>(sqlite3_column_int64(g.stmt, 10));
    s.membership.joined_epoch = static_cast<uint64_t>(sqlite3_column_int64(g.stmt, 11));
    s.membership.join_state = col_text(g.stmt, 12);
    s.membership.wrapped_epoch_key_for_devices = col_blob(g.stmt, 13);
    s.membership.updated_at_ms = sqlite3_column_int64(g.stmt, 14);
    s.membership.last_read_seq = static_cast<uint64_t>(sqlite3_column_int64(g.stmt, 15));
    s.latest_chat_seq = static_cast<uint64_t>(sqlite3_column_int64(g.stmt, 16));
    s.membership.muted_until_ms = sqlite3_column_int64(g.stmt, 17);
    s.membership.notifications_muted_until_ms = sqlite3_column_int64(g.stmt, 18);
    s.chat.slow_mode_max_msgs_per_min = static_cast<uint32_t>(sqlite3_column_int64(g.stmt, 19));
    if (sqlite3_column_type(g.stmt, 20) != SQLITE_NULL) {
      s.chat.mention_all_daily_limit_override =
          static_cast<uint32_t>(sqlite3_column_int64(g.stmt, 20));
    }
    if (sqlite3_column_type(g.stmt, 21) != SQLITE_NULL) {
      s.chat.allow_guests_override = (sqlite3_column_int64(g.stmt, 21) != 0);
    }
    s.chat.allow_media_upload = (sqlite3_column_int64(g.stmt, 22) != 0);
    s.chat.allow_member_invite = (sqlite3_column_int64(g.stmt, 23) != 0);
    s.chat.extra_policy_json = col_text(g.stmt, 24);
    if (s.chat.extra_policy_json.empty()) s.chat.extra_policy_json = "{}";
    s.chat.status = col_text(g.stmt, 25);
    if (s.chat.status.empty()) s.chat.status = "active";
    if (sqlite3_column_type(g.stmt, 26) != SQLITE_NULL) {
      s.chat.archived_at_ms = sqlite3_column_int64(g.stmt, 26);
    }
    s.chat.needs_epoch_rotation = (sqlite3_column_int64(g.stmt, 27) != 0);
    out.push_back(std::move(s));
  }
  return StorageResult<std::vector<ChatSummaryRecord>>::success(std::move(out));
}

// Lists Track A chats ordered oldest-first up to limit (used by bounded administrative views).
StorageResult<std::vector<ChatRecord>> SqliteTrackAStore::list_all_chats(uint32_t limit) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT chat_id, chat_type, title, current_epoch, retention_days_override, "
      "announcement_id, announcement_blob, announcement_sig, created_at_ms, "
      "slow_mode_max_msgs_per_min, mention_all_daily_limit_override, allow_guests_override, "
      "allow_media_upload, allow_member_invite, extra_policy_json, status, archived_at_ms, "
      "needs_epoch_rotation "
      "FROM chats ORDER BY created_at_ms ASC LIMIT ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<std::vector<ChatRecord>>::failure(
        ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  sqlite3_bind_int64(g.stmt, 1, limit);
  std::vector<ChatRecord> out;
  while (sqlite3_step(g.stmt) == SQLITE_ROW) {
    ChatRecord c;
    c.chat_id = col_text(g.stmt, 0);
    c.chat_type = col_text(g.stmt, 1);
    c.title = col_text(g.stmt, 2);
    c.current_epoch = static_cast<uint64_t>(sqlite3_column_int64(g.stmt, 3));
    if (sqlite3_column_type(g.stmt, 4) != SQLITE_NULL) {
      c.retention_days_override = static_cast<uint32_t>(sqlite3_column_int64(g.stmt, 4));
    }
    if (sqlite3_column_type(g.stmt, 5) != SQLITE_NULL) {
      c.announcement_id = col_text(g.stmt, 5);
    }
    c.announcement_blob = col_blob(g.stmt, 6);
    c.announcement_sig = col_blob(g.stmt, 7);
    c.created_at_ms = sqlite3_column_int64(g.stmt, 8);
    c.slow_mode_max_msgs_per_min = static_cast<uint32_t>(sqlite3_column_int64(g.stmt, 9));
    if (sqlite3_column_type(g.stmt, 10) != SQLITE_NULL) {
      c.mention_all_daily_limit_override = static_cast<uint32_t>(sqlite3_column_int64(g.stmt, 10));
    }
    if (sqlite3_column_type(g.stmt, 11) != SQLITE_NULL) {
      c.allow_guests_override = (sqlite3_column_int64(g.stmt, 11) != 0);
    }
    c.allow_media_upload = (sqlite3_column_int64(g.stmt, 12) != 0);
    c.allow_member_invite = (sqlite3_column_int64(g.stmt, 13) != 0);
    c.extra_policy_json = col_text(g.stmt, 14);
    if (c.extra_policy_json.empty()) c.extra_policy_json = "{}";
    c.status = col_text(g.stmt, 15);
    if (c.status.empty()) c.status = "active";
    if (sqlite3_column_type(g.stmt, 16) != SQLITE_NULL) {
      c.archived_at_ms = sqlite3_column_int64(g.stmt, 16);
    }
    c.needs_epoch_rotation = (sqlite3_column_int64(g.stmt, 17) != 0);
    out.push_back(std::move(c));
  }
  return StorageResult<std::vector<ChatRecord>>::success(std::move(out));
}

// Keyset-paginated scan of all chats ordered by `chat_id ASC` for background retention and
// checkpoint maintenance loops without OFFSET drift.
StorageResult<std::vector<ChatRecord>> SqliteTrackAStore::list_all_chats_page(
    std::string_view after_chat_id,
    uint32_t limit) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const uint32_t safe_limit = std::max<uint32_t>(limit, 1U);
  const char* sql =
      "SELECT chat_id, chat_type, title, current_epoch, retention_days_override, "
      "announcement_id, announcement_blob, announcement_sig, created_at_ms, "
      "slow_mode_max_msgs_per_min, mention_all_daily_limit_override, allow_guests_override, "
      "allow_media_upload, allow_member_invite, extra_policy_json, status, archived_at_ms, "
      "needs_epoch_rotation "
      "FROM chats WHERE (? = '' OR chat_id > ?) ORDER BY chat_id ASC LIMIT ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<std::vector<ChatRecord>>::failure(
        ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, after_chat_id);
  bind_text(g.stmt, 2, after_chat_id);
  sqlite3_bind_int64(g.stmt, 3, static_cast<int64_t>(safe_limit));
  std::vector<ChatRecord> out;
  while (sqlite3_step(g.stmt) == SQLITE_ROW) {
    ChatRecord c;
    c.chat_id = col_text(g.stmt, 0);
    c.chat_type = col_text(g.stmt, 1);
    c.title = col_text(g.stmt, 2);
    c.current_epoch = static_cast<uint64_t>(sqlite3_column_int64(g.stmt, 3));
    if (sqlite3_column_type(g.stmt, 4) != SQLITE_NULL) {
      c.retention_days_override = static_cast<uint32_t>(sqlite3_column_int64(g.stmt, 4));
    }
    if (sqlite3_column_type(g.stmt, 5) != SQLITE_NULL) {
      c.announcement_id = col_text(g.stmt, 5);
    }
    c.announcement_blob = col_blob(g.stmt, 6);
    c.announcement_sig = col_blob(g.stmt, 7);
    c.created_at_ms = sqlite3_column_int64(g.stmt, 8);
    c.slow_mode_max_msgs_per_min = static_cast<uint32_t>(sqlite3_column_int64(g.stmt, 9));
    if (sqlite3_column_type(g.stmt, 10) != SQLITE_NULL) {
      c.mention_all_daily_limit_override = static_cast<uint32_t>(sqlite3_column_int64(g.stmt, 10));
    }
    if (sqlite3_column_type(g.stmt, 11) != SQLITE_NULL) {
      c.allow_guests_override = (sqlite3_column_int64(g.stmt, 11) != 0);
    }
    c.allow_media_upload = (sqlite3_column_int64(g.stmt, 12) != 0);
    c.allow_member_invite = (sqlite3_column_int64(g.stmt, 13) != 0);
    c.extra_policy_json = col_text(g.stmt, 14);
    if (c.extra_policy_json.empty()) c.extra_policy_json = "{}";
    c.status = col_text(g.stmt, 15);
    if (c.status.empty()) c.status = "active";
    if (sqlite3_column_type(g.stmt, 16) != SQLITE_NULL) {
      c.archived_at_ms = sqlite3_column_int64(g.stmt, 16);
    }
    c.needs_epoch_rotation = (sqlite3_column_int64(g.stmt, 17) != 0);
    out.push_back(std::move(c));
  }
  return StorageResult<std::vector<ChatRecord>>::success(std::move(out));
}

// Transitions a chat between 'active' and 'archived' (soft-archive freezes retention pruning).
StorageStatus SqliteTrackAStore::set_chat_status(std::string_view chat_id,
                                                 std::string_view status,
                                                 std::optional<int64_t> archived_at_ms) {
  if (status != "active" && status != "archived") {
    return StorageStatus::error(ProtocolErrorCode::InvalidIdentifier,
                                "chat status must be 'active' or 'archived'");
  }
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql = "UPDATE chats SET status = ?, archived_at_ms = ? WHERE chat_id = ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, status);
  if (archived_at_ms.has_value()) {
    sqlite3_bind_int64(g.stmt, 2, *archived_at_ms);
  } else {
    sqlite3_bind_null(g.stmt, 2);
  }
  bind_text(g.stmt, 3, chat_id);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  if (sqlite3_changes(db_) == 0) {
    return StorageStatus::error(ProtocolErrorCode::NotFound, "chat not found");
  }
  return StorageStatus::success();
}

// Marks or clears the deferred epoch-rotation flag on a chat (e.g., after member eviction).
StorageStatus SqliteTrackAStore::set_chat_needs_epoch_rotation(std::string_view chat_id,
                                                               bool needs_rotation) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql = "UPDATE chats SET needs_epoch_rotation = ? WHERE chat_id = ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  sqlite3_bind_int64(g.stmt, 1, needs_rotation ? 1 : 0);
  bind_text(g.stmt, 2, chat_id);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  if (sqlite3_changes(db_) == 0) {
    return StorageStatus::error(ProtocolErrorCode::NotFound, "chat not found");
  }
  return StorageStatus::success();
}

// ============================================================================
// Checkpoint Signing Key Rotations
// ============================================================================

// Appends a signed server checkpoint-key rotation certificate establishing key-version continuity.
StorageStatus SqliteTrackAStore::append_checkpoint_key_rotation(
    const shared::crypto::CheckpointKeyRotationCert& cert,
    int64_t created_at_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "INSERT INTO checkpoint_key_rotations (key_version, old_ed25519_pub, new_ed25519_pub, "
      "valid_from_ms, signed_by_old_key, created_at_ms) VALUES (?, ?, ?, ?, ?, ?)";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  sqlite3_bind_int64(g.stmt, 1, static_cast<int64_t>(cert.key_version));
  bind_blob(g.stmt, 2, cert.old_ed25519_pub.data(), cert.old_ed25519_pub.size());
  bind_blob(g.stmt, 3, cert.new_ed25519_pub.data(), cert.new_ed25519_pub.size());
  sqlite3_bind_int64(g.stmt, 4, cert.valid_from_ms);
  bind_blob(g.stmt, 5, cert.signed_by_old_key.data(), cert.signed_by_old_key.size());
  sqlite3_bind_int64(g.stmt, 6, created_at_ms);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  return StorageStatus::success();
}

// Lists all persisted checkpoint key rotation certificates in ascending key_version order.
StorageResult<std::vector<shared::crypto::CheckpointKeyRotationCert>>
SqliteTrackAStore::list_checkpoint_key_rotations() {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT key_version, old_ed25519_pub, new_ed25519_pub, valid_from_ms, signed_by_old_key "
      "FROM checkpoint_key_rotations ORDER BY key_version ASC";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<std::vector<shared::crypto::CheckpointKeyRotationCert>>::failure(
        ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  std::vector<shared::crypto::CheckpointKeyRotationCert> out;
  while (sqlite3_step(g.stmt) == SQLITE_ROW) {
    shared::crypto::CheckpointKeyRotationCert cert;
    cert.key_version = static_cast<uint32_t>(sqlite3_column_int64(g.stmt, 0));
    const auto old_b = col_blob(g.stmt, 1);
    const auto new_b = col_blob(g.stmt, 2);
    const auto sig_b = col_blob(g.stmt, 4);
    if (old_b.size() == 32U) std::copy(old_b.begin(), old_b.end(), cert.old_ed25519_pub.begin());
    if (new_b.size() == 32U) std::copy(new_b.begin(), new_b.end(), cert.new_ed25519_pub.begin());
    cert.valid_from_ms = sqlite3_column_int64(g.stmt, 3);
    if (sig_b.size() == 64U) std::copy(sig_b.begin(), sig_b.end(), cert.signed_by_old_key.begin());
    out.push_back(cert);
  }
  return StorageResult<std::vector<shared::crypto::CheckpointKeyRotationCert>>::success(
      std::move(out));
}

// ============================================================================
// Hard Purge, Read Cursors & Chat Metadata Mutations
// ============================================================================

// Permanently deletes a chat and all dependent Track A rows in a single BEGIN IMMEDIATE
// transaction, ordered to respect foreign keys (messages_retained -> recall_events -> chats)
// and clearing media_blobs.gc_eligible_after_ms so CAS GC reclaims exclusive blobs promptly.
StorageStatus SqliteTrackAStore::purge_chat_hard_atomic(std::string_view chat_id) {
  // Hard delete (CLI-only): strictly ordered to satisfy all FOREIGN KEY constraints
  // (especially messages_retained.recall_event_id ON DELETE RESTRICT) and immediately
  // clear upload grace timers on blobs that were attached to this purged chat so the
  // subsequent CAS GC loop can reclaim exclusively-owned disk files to zero.
  std::lock_guard<std::mutex> lock(mutex_);
  if (auto st = exec_sql_unlocked("BEGIN IMMEDIATE;"); !st.ok()) {
    return st;
  }

  {
    StmtGuard chk;
    if (sqlite3_prepare_v2(db_, "SELECT 1 FROM chats WHERE chat_id = ?", -1, &chk.stmt, nullptr) !=
        SQLITE_OK) {
      std::string err = sqlite3_errmsg(db_);
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageStatus::error(ProtocolErrorCode::InternalError, std::move(err));
    }
    bind_text(chk.stmt, 1, chat_id);
    if (sqlite3_step(chk.stmt) != SQLITE_ROW) {
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageStatus::error(ProtocolErrorCode::NotFound, "chat not found");
    }
  }

  auto run_bound_stmt = [&](const char* sql) -> StorageStatus {
    StmtGuard s;
    if (sqlite3_prepare_v2(db_, sql, -1, &s.stmt, nullptr) != SQLITE_OK) {
      return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
    }
    bind_text(s.stmt, 1, chat_id);
    if (sqlite3_step(s.stmt) != SQLITE_DONE) {
      return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
    }
    return StorageStatus::success();
  };

  static constexpr const char* kPurgeSteps[] = {
      ("UPDATE media_blobs SET gc_eligible_after_ms = NULL "
       "WHERE sha256_hex IN (SELECT DISTINCT sha256_hex FROM chat_media_refs WHERE chat_id = ?)"),
      "DELETE FROM messages_retained WHERE chat_id = ?",
      "DELETE FROM recall_events WHERE chat_id = ?",
      "DELETE FROM chat_media_refs WHERE chat_id = ?",
      "DELETE FROM pinned_messages WHERE chat_id = ?",
      "DELETE FROM message_reactions WHERE chat_id = ?",
      "DELETE FROM mention_all_daily_usage WHERE chat_id = ?",
      "DELETE FROM merkle_checkpoints WHERE chat_id = ?",
      "DELETE FROM messages WHERE chat_id = ?",
      "DELETE FROM chat_members WHERE chat_id = ?",
      "DELETE FROM chats WHERE chat_id = ?",
  };
  for (const char* step_sql : kPurgeSteps) {
    if (auto st = run_bound_stmt(step_sql); !st.ok()) {
      (void)exec_sql_unlocked("ROLLBACK;");
      return st;
    }
  }

  if (auto cst = exec_sql_unlocked("COMMIT;"); !cst.ok()) {
    (void)exec_sql_unlocked("ROLLBACK;");
    return cst;
  }
  return StorageStatus::success();
}

// Monotonically advances an active member's read cursor via `MAX(last_read_seq, ?)` so
// out-of-order client acks never regress unread tracking; returns Forbidden if not active.
StorageStatus SqliteTrackAStore::update_member_read_cursor(std::string_view chat_id,
                                                           std::string_view principal_id,
                                                           uint64_t last_read_seq,
                                                           int64_t updated_at_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "UPDATE chat_members SET last_read_seq = MAX(last_read_seq, ?), updated_at_ms = ? "
      "WHERE chat_id = ? AND principal_id = ? AND join_state = 'active'";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  sqlite3_bind_int64(g.stmt, 1, static_cast<sqlite3_int64>(last_read_seq));
  sqlite3_bind_int64(g.stmt, 2, updated_at_ms);
  bind_text(g.stmt, 3, chat_id);
  bind_text(g.stmt, 4, principal_id);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  if (sqlite3_changes(db_) == 0) {
    return StorageStatus::error(ProtocolErrorCode::Forbidden, "active chat membership not found");
  }
  return StorageStatus::success();
}

// Returns sender_id, created_at_ms, and chat_seq for a non-recalled (`is_recalled = 0`)
// message to validate self-recall windows and moderation permissions.
StorageResult<ActiveMessageMetadata> SqliteTrackAStore::find_message_sender(
    std::string_view chat_id,
    std::string_view message_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT sender_id, created_at_ms, chat_seq FROM messages "
      "WHERE chat_id = ? AND message_id = ? AND is_recalled = 0";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<ActiveMessageMetadata>::failure(
        ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, chat_id);
  bind_text(g.stmt, 2, message_id);
  if (sqlite3_step(g.stmt) != SQLITE_ROW) {
    return StorageResult<ActiveMessageMetadata>::failure(
        ProtocolErrorCode::NotFound, "message not found");
  }
  ActiveMessageMetadata meta;
  meta.sender_id = col_text(g.stmt, 0);
  meta.created_at_ms = sqlite3_column_int64(g.stmt, 1);
  meta.chat_seq = static_cast<uint64_t>(sqlite3_column_int64(g.stmt, 2));
  return StorageResult<ActiveMessageMetadata>::success(std::move(meta));
}

// Atomically increments chats.current_epoch under BEGIN IMMEDIATE and returns the new epoch.
StorageResult<uint64_t> SqliteTrackAStore::increment_chat_epoch(std::string_view chat_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (auto st = exec_sql_unlocked("BEGIN IMMEDIATE;"); !st.ok()) {
    return StorageResult<uint64_t>::failure(st.code, st.message);
  }
  StmtGuard u;
  if (sqlite3_prepare_v2(db_, "UPDATE chats SET current_epoch = current_epoch + 1 WHERE chat_id = ?",
                         -1, &u.stmt, nullptr) != SQLITE_OK) {
    (void)exec_sql_unlocked("ROLLBACK;");
    return StorageResult<uint64_t>::failure(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(u.stmt, 1, chat_id);
  if (sqlite3_step(u.stmt) != SQLITE_DONE || sqlite3_changes(db_) == 0) {
    (void)exec_sql_unlocked("ROLLBACK;");
    return StorageResult<uint64_t>::failure(ProtocolErrorCode::NotFound, "chat not found");
  }
  StmtGuard s;
  if (sqlite3_prepare_v2(db_, "SELECT current_epoch FROM chats WHERE chat_id = ?", -1, &s.stmt,
                         nullptr) != SQLITE_OK) {
    (void)exec_sql_unlocked("ROLLBACK;");
    return StorageResult<uint64_t>::failure(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(s.stmt, 1, chat_id);
  uint64_t new_epoch = 0;
  if (sqlite3_step(s.stmt) == SQLITE_ROW) {
    new_epoch = static_cast<uint64_t>(sqlite3_column_int64(s.stmt, 0));
  }
  if (auto cst = exec_sql_unlocked("COMMIT;"); !cst.ok()) {
    (void)exec_sql_unlocked("ROLLBACK;");
    return StorageResult<uint64_t>::failure(cst.code, cst.message);
  }
  return StorageResult<uint64_t>::success(new_epoch);
}

// Updates or clears (NULL) a chat's per-chat retention_days_override; returns NotFound if missing.
StorageStatus SqliteTrackAStore::update_chat_retention_override(
    std::string_view chat_id,
    std::optional<uint32_t> retention_days) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  if (sqlite3_prepare_v2(db_, "UPDATE chats SET retention_days_override = ? WHERE chat_id = ?", -1,
                         &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  if (retention_days.has_value()) {
    sqlite3_bind_int64(g.stmt, 1, *retention_days);
  } else {
    sqlite3_bind_null(g.stmt, 1);
  }
  bind_text(g.stmt, 2, chat_id);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  if (sqlite3_changes(db_) == 0) {
    return StorageStatus::error(ProtocolErrorCode::NotFound, "chat not found");
  }
  return StorageStatus::success();
}

// Stores an announcement's identifier, ciphertext/metadata blob, and sender signature on the chat.
StorageStatus SqliteTrackAStore::set_chat_announcement(std::string_view chat_id,
                                                       std::string_view announcement_id,
                                                       const std::vector<uint8_t>& blob,
                                                       const std::vector<uint8_t>& sig) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "UPDATE chats SET announcement_id = ?, announcement_blob = ?, announcement_sig = ? WHERE chat_id = ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, announcement_id);
  bind_blob(g.stmt, 2, blob.data(), blob.size());
  bind_blob(g.stmt, 3, sig.data(), sig.size());
  bind_text(g.stmt, 4, chat_id);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  return StorageStatus::success();
}

// ============================================================================
// Messages, Quotas, Sync, Recall Tombstones, Pins & Retention Pruning
// ============================================================================

// Atomically allocates the next monotonic per-chat `chat_seq` under BEGIN IMMEDIATE,
// computes `MerkleHashTree::compute_leaf_hash` inline against the allocated sequence when
// the caller passed an all-zero placeholder, and inserts the message row.
StorageResult<uint64_t> SqliteTrackAStore::append_message(const TrackAMessageRecord& msg) {
  // BEGIN IMMEDIATE acquires a write lock up front so MAX(chat_seq)+1 allocation
  // and INSERT execute atomically without sequence races.
  std::lock_guard<std::mutex> lock(mutex_);
  if (auto st = exec_sql_unlocked("BEGIN IMMEDIATE;"); !st.ok()) {
    return StorageResult<uint64_t>::failure(st.code, st.message);
  }

  uint64_t next_seq = 1;
  {
    StmtGuard q;
    if (sqlite3_prepare_v2(db_, "SELECT COALESCE(MAX(chat_seq), 0) + 1 FROM messages WHERE chat_id = ?",
                           -1, &q.stmt, nullptr) != SQLITE_OK) {
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageResult<uint64_t>::failure(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
    }
    bind_text(q.stmt, 1, msg.chat_id);
    if (sqlite3_step(q.stmt) == SQLITE_ROW) {
      next_seq = static_cast<uint64_t>(sqlite3_column_int64(q.stmt, 0));
    }
  }

  // Bind the Merkle leaf hash to the exact allocated chat_seq when caller left it zero.
  std::array<uint8_t, 32> leaf_hash = msg.merkle_leaf_hash;
  if (std::all_of(leaf_hash.begin(), leaf_hash.end(), [](uint8_t b) { return b == 0; })) {
    const auto canonical = shared::crypto::canonical_track_a_message_payload(
        msg.chat_id, msg.message_id, msg.sender_id, msg.sender_device_id, msg.epoch,
        msg.created_at_ms, msg.ciphertext, msg.content_nonce, msg.wrapped_dek_group,
        msg.group_wrap_nonce, msg.wrapped_dek_audit, msg.audit_key_version,
        msg.media_sha256_refs);
    const auto digest = shared::crypto::sha256_digest(canonical);
    leaf_hash = shared::crypto::MerkleHashTree::compute_leaf_hash(
        msg.chat_id, next_seq, shared::crypto::MerkleLeafKind::TrackAMessage, msg.message_id,
        digest, msg.sig_sender);
  }

  {
    auto encode_mentions_json = [](const std::vector<std::string>& ids) -> std::string {
      std::string out = "[";
      for (size_t i = 0; i < ids.size(); ++i) {
        if (i > 0) out.push_back(',');
        out.push_back('"');
        out.append(ids[i]);
        out.push_back('"');
      }
      out.push_back(']');
      return out;
    };
    StmtGuard ins;
    const char* sql =
        "INSERT INTO messages (message_id, chat_id, chat_seq, sender_id, sender_device_id, epoch, "
        "created_at_ms, is_recalled, ciphertext, content_nonce, wrapped_dek_group, group_wrap_nonce, "
        "wrapped_dek_audit, audit_key_version, sig_sender, merkle_leaf_hash, "
        "reply_to_message_id, mentioned_principal_ids_json, mention_all) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
    if (sqlite3_prepare_v2(db_, sql, -1, &ins.stmt, nullptr) != SQLITE_OK) {
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageResult<uint64_t>::failure(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
    }
    bind_text(ins.stmt, 1, msg.message_id);
    bind_text(ins.stmt, 2, msg.chat_id);
    sqlite3_bind_int64(ins.stmt, 3, static_cast<int64_t>(next_seq));
    bind_text(ins.stmt, 4, msg.sender_id);
    if (msg.sender_device_id.empty()) {
      sqlite3_bind_null(ins.stmt, 5);
    } else {
      bind_text(ins.stmt, 5, msg.sender_device_id);
    }
    sqlite3_bind_int64(ins.stmt, 6, static_cast<int64_t>(msg.epoch));
    sqlite3_bind_int64(ins.stmt, 7, msg.created_at_ms);
    bind_blob(ins.stmt, 8, msg.ciphertext.data(), msg.ciphertext.size());
    bind_blob(ins.stmt, 9, msg.content_nonce.data(), msg.content_nonce.size());
    bind_blob(ins.stmt, 10, msg.wrapped_dek_group.data(), msg.wrapped_dek_group.size());
    bind_blob(ins.stmt, 11, msg.group_wrap_nonce.data(), msg.group_wrap_nonce.size());
    bind_blob(ins.stmt, 12, msg.wrapped_dek_audit.data(), msg.wrapped_dek_audit.size());
    sqlite3_bind_int64(ins.stmt, 13, msg.audit_key_version);
    bind_blob(ins.stmt, 14, msg.sig_sender.data(), msg.sig_sender.size());
    bind_blob(ins.stmt, 15, leaf_hash.data(), leaf_hash.size());
    if (msg.reply_to_message_id.has_value() && !msg.reply_to_message_id->empty()) {
      bind_text(ins.stmt, 16, *msg.reply_to_message_id);
    } else {
      sqlite3_bind_null(ins.stmt, 16);
    }
    const std::string mentions_json = encode_mentions_json(msg.mentioned_principal_ids);
    bind_text(ins.stmt, 17, mentions_json);
    sqlite3_bind_int(ins.stmt, 18, msg.mention_all ? 1 : 0);

    if (sqlite3_step(ins.stmt) != SQLITE_DONE) {
      std::string err = sqlite3_errmsg(db_);
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageResult<uint64_t>::failure(ProtocolErrorCode::InternalError, std::move(err));
    }
  }

  if (auto cst = exec_sql_unlocked("COMMIT;"); !cst.ok()) {
    (void)exec_sql_unlocked("ROLLBACK;");
    return StorageResult<uint64_t>::failure(cst.code, cst.message);
  }
  return StorageResult<uint64_t>::success(next_seq);
}

// Atomically checks and increments a sender's per-chat daily `@all` mention quota using
// INSERT ... DO NOTHING + conditional `UPDATE ... WHERE used_count < ?` under BEGIN IMMEDIATE;
// returns Forbidden when disabled (daily_limit == 0) or RateLimited when exhausted.
StorageStatus SqliteTrackAStore::consume_mention_all_quota_atomic(
    std::string_view chat_id,
    std::string_view sender_id,
    int64_t utc_day_index,
    uint32_t daily_limit,
    int64_t now_ms) {
  if (daily_limit == 0) {
    return StorageStatus::error(ProtocolErrorCode::Forbidden,
                                "@all mentions are disabled by server policy");
  }
  std::lock_guard<std::mutex> lock(mutex_);
  if (auto st = exec_sql_unlocked("BEGIN IMMEDIATE;"); !st.ok()) {
    return st;
  }
  struct RollbackGuard {
    sqlite3* db;
    bool committed = false;
    void commit() noexcept { committed = true; }
    ~RollbackGuard() {
      if (!committed) (void)sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr);
    }
  } rb{db_};

  // Ensure row exists with used_count = 0, then atomically increment iff used_count < daily_limit.
  {
    StmtGuard ins;
    const char* ins_sql =
        "INSERT INTO mention_all_daily_usage (chat_id, sender_id, utc_day_index, used_count, updated_at_ms) "
        "VALUES (?, ?, ?, 0, ?) ON CONFLICT(chat_id, sender_id, utc_day_index) DO NOTHING";
    if (sqlite3_prepare_v2(db_, ins_sql, -1, &ins.stmt, nullptr) != SQLITE_OK) {
      return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
    }
    bind_text(ins.stmt, 1, chat_id);
    bind_text(ins.stmt, 2, sender_id);
    sqlite3_bind_int64(ins.stmt, 3, utc_day_index);
    sqlite3_bind_int64(ins.stmt, 4, now_ms);
    if (sqlite3_step(ins.stmt) != SQLITE_DONE) {
      return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
    }
  }
  {
    StmtGuard upd;
    const char* upd_sql =
        "UPDATE mention_all_daily_usage SET used_count = used_count + 1, updated_at_ms = ? "
        "WHERE chat_id = ? AND sender_id = ? AND utc_day_index = ? AND used_count < ?";
    if (sqlite3_prepare_v2(db_, upd_sql, -1, &upd.stmt, nullptr) != SQLITE_OK) {
      return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
    }
    sqlite3_bind_int64(upd.stmt, 1, now_ms);
    bind_text(upd.stmt, 2, chat_id);
    bind_text(upd.stmt, 3, sender_id);
    sqlite3_bind_int64(upd.stmt, 4, utc_day_index);
    sqlite3_bind_int64(upd.stmt, 5, daily_limit);
    if (sqlite3_step(upd.stmt) != SQLITE_DONE) {
      return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
    }
    if (sqlite3_changes(db_) != 1) {
      return StorageStatus::error(ProtocolErrorCode::RateLimited,
                                  "daily @all mention limit exceeded for this group");
    }
  }
  if (auto st = exec_sql_unlocked("COMMIT;"); !st.ok()) {
    return st;
  }
  rb.commit();
  return StorageStatus::success();
}

// Forward-paginated Track A sync (`chat_seq > after_chat_seq`, ascending order):
// - Rejects cursors older than effective_cutoff_ms with RetentionExpiredGone (410 Gone).
// - Enforces `m.epoch >= min_epoch` (member.joined_epoch) to guarantee forward secrecy for
//   newly joined members, and filters by `m.created_at_ms >= effective_cutoff_ms`.
// - Uses LEFT JOIN recall_events for recall masking: recalled rows NEVER hydrate ciphertext
//   or wrapped DEKs and emit only the signed tombstone; also LEFT JOINs reply targets to flag
//   recalled/pruned parent messages.
// - Fetches `safe_limit + 1` rows to compute `has_more`, then batch-loads ACTIVE media refs
//   (`ref_id ASC`, preserving canonical signature order) and emoji reactions for live items.
StorageResult<SyncPageResult> SqliteTrackAStore::fetch_sync_page(std::string_view chat_id,
                                                                 uint64_t after_chat_seq,
                                                                 int64_t effective_cutoff_ms,
                                                                 uint32_t limit,
                                                                 uint64_t min_epoch) {
  std::lock_guard<std::mutex> lock(mutex_);

  // Retention window check: if caller supplied a non-zero cursor whose referenced message
  // is strictly older than effective_cutoff_ms, reject with 410 Gone.
  if (after_chat_seq > 0) {
    StmtGuard chk;
    if (sqlite3_prepare_v2(db_, "SELECT created_at_ms FROM messages WHERE chat_id = ? AND chat_seq = ?",
                           -1, &chk.stmt, nullptr) == SQLITE_OK) {
      bind_text(chk.stmt, 1, chat_id);
      sqlite3_bind_int64(chk.stmt, 2, static_cast<int64_t>(after_chat_seq));
      if (sqlite3_step(chk.stmt) == SQLITE_ROW) {
        const int64_t cursor_ts = sqlite3_column_int64(chk.stmt, 0);
        if (cursor_ts < effective_cutoff_ms) {
          return StorageResult<SyncPageResult>::failure(
              ProtocolErrorCode::RetentionExpiredGone,
              "requested sync cursor falls outside retention window (410 Gone)");
        }
      }
    }
  }

  StmtGuard q;
  const char* sql =
      "SELECT m.message_id, m.chat_id, m.chat_seq, m.sender_id, m.sender_device_id, m.epoch, "
      "m.created_at_ms, m.is_recalled, m.ciphertext, m.content_nonce, m.wrapped_dek_group, "
      "m.group_wrap_nonce, m.wrapped_dek_audit, m.audit_key_version, m.sig_sender, m.merkle_leaf_hash, "
      "r.recall_event_id, r.actor_id, r.actor_role, r.reason_code, r.recalled_at_ms, r.tombstone_sig, r.tombstone_leaf_hash, "
      "m.reply_to_message_id, m.mentioned_principal_ids_json, m.mention_all, "
      "CASE WHEN m.reply_to_message_id IS NOT NULL AND (p.message_id IS NULL OR p.is_recalled = 1) THEN 1 ELSE 0 END, "
      "CASE WHEN m.reply_to_message_id IS NOT NULL AND p.message_id IS NOT NULL AND p.is_recalled = 0 THEN p.chat_seq ELSE 0 END "
      "FROM messages m "
      "LEFT JOIN recall_events r ON r.target_message_id = m.message_id "
      "LEFT JOIN messages p ON p.message_id = m.reply_to_message_id "
      "WHERE m.chat_id = ? AND m.chat_seq > ? AND m.created_at_ms >= ? AND m.epoch >= ? "
      "ORDER BY m.chat_seq ASC LIMIT ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &q.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<SyncPageResult>::failure(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  const uint32_t safe_limit = std::clamp<uint32_t>(limit, 1U, 500U);
  bind_text(q.stmt, 1, chat_id);
  sqlite3_bind_int64(q.stmt, 2, static_cast<int64_t>(after_chat_seq));
  sqlite3_bind_int64(q.stmt, 3, effective_cutoff_ms);
  sqlite3_bind_int64(q.stmt, 4, static_cast<int64_t>(min_epoch));
  sqlite3_bind_int64(q.stmt, 5, static_cast<int64_t>(safe_limit + 1U));

  SyncPageResult page;
  page.effective_cutoff_ms = effective_cutoff_ms;
  page.next_after_chat_seq = after_chat_seq;

  while (sqlite3_step(q.stmt) == SQLITE_ROW) {
    if (page.items.size() == safe_limit) {
      page.has_more = true;
      break;
    }
    SyncItemRecord item;
    auto& m = item.message;
    m.message_id = col_text(q.stmt, 0);
    m.chat_id = col_text(q.stmt, 1);
    m.chat_seq = static_cast<uint64_t>(sqlite3_column_int64(q.stmt, 2));
    m.sender_id = col_text(q.stmt, 3);
    m.sender_device_id = col_text(q.stmt, 4);
    m.epoch = static_cast<uint64_t>(sqlite3_column_int64(q.stmt, 5));
    m.created_at_ms = sqlite3_column_int64(q.stmt, 6);
    m.is_recalled = sqlite3_column_int(q.stmt, 7) != 0;
    m.audit_key_version = static_cast<uint32_t>(sqlite3_column_int64(q.stmt, 13));
    m.sig_sender = col_fixed_blob<64>(q.stmt, 14);
    m.merkle_leaf_hash = col_fixed_blob<32>(q.stmt, 15);
    if (sqlite3_column_type(q.stmt, 23) != SQLITE_NULL) {
      m.reply_to_message_id = col_text(q.stmt, 23);
    }
    {
      const std::string mj = col_text(q.stmt, 24);
      size_t pos = 0;
      while ((pos = mj.find('"', pos)) != std::string::npos) {
        const size_t end = mj.find('"', pos + 1U);
        if (end == std::string::npos) break;
        if (end > pos + 1U) {
          m.mentioned_principal_ids.push_back(mj.substr(pos + 1U, end - pos - 1U));
        }
        pos = end + 1U;
      }
    }
    m.mention_all = sqlite3_column_int(q.stmt, 25) != 0;
    m.reply_target_recalled = sqlite3_column_int(q.stmt, 26) != 0;
    m.reply_to_chat_seq = static_cast<uint64_t>(sqlite3_column_int64(q.stmt, 27));

    if (!m.is_recalled) {
      m.ciphertext = col_blob(q.stmt, 8);
      m.content_nonce = col_blob(q.stmt, 9);
      m.wrapped_dek_group = col_blob(q.stmt, 10);
      m.group_wrap_nonce = col_blob(q.stmt, 11);
      m.wrapped_dek_audit = col_blob(q.stmt, 12);
    } else if (sqlite3_column_type(q.stmt, 16) != SQLITE_NULL) {
      // Recalled message: NEVER populate ciphertext or wrapped DEKs; emit tombstone only.
      RecallEventRecord tomb;
      tomb.recall_event_id = col_text(q.stmt, 16);
      tomb.chat_id = m.chat_id;
      tomb.target_message_id = m.message_id;
      tomb.actor_id = col_text(q.stmt, 17);
      tomb.actor_role = col_text(q.stmt, 18);
      tomb.reason_code = static_cast<uint32_t>(sqlite3_column_int64(q.stmt, 19));
      tomb.recalled_at_ms = sqlite3_column_int64(q.stmt, 20);
      tomb.tombstone_sig = col_fixed_blob<64>(q.stmt, 21);
      tomb.tombstone_leaf_hash = col_fixed_blob<32>(q.stmt, 22);
      item.recall_tombstone = std::move(tomb);
    }

    page.next_after_chat_seq = m.chat_seq;
    page.items.push_back(std::move(item));
  }

  // Batch-load ACTIVE media_sha256_refs in insertion order (`ref_id ASC`) for all
  // non-recalled messages on this page so synced items preserve attachment refs
  // and canonical `sig_sender` verification succeeds offline.
  std::unordered_map<std::string, size_t> active_msg_idx;
  std::vector<std::string> active_msg_ids;
  for (size_t i = 0; i < page.items.size(); ++i) {
    if (!page.items[i].message.is_recalled) {
      active_msg_idx.emplace(page.items[i].message.message_id, i);
      active_msg_ids.push_back(page.items[i].message.message_id);
    }
  }
  if (!active_msg_ids.empty()) {
    std::string msql =
        "SELECT message_id, sha256_hex FROM chat_media_refs "
        "WHERE chat_id = ? AND visibility_state = 'ACTIVE' AND message_id IN (";
    for (size_t i = 0; i < active_msg_ids.size(); ++i) {
      if (i > 0) msql += ',';
      msql += '?';
    }
    msql += ") ORDER BY ref_id ASC";
    StmtGuard mq;
    if (sqlite3_prepare_v2(db_, msql.c_str(), -1, &mq.stmt, nullptr) == SQLITE_OK) {
      bind_text(mq.stmt, 1, chat_id);
      for (size_t i = 0; i < active_msg_ids.size(); ++i) {
        bind_text(mq.stmt, static_cast<int>(i + 2U), active_msg_ids[i]);
      }
      while (sqlite3_step(mq.stmt) == SQLITE_ROW) {
        const std::string mid = col_text(mq.stmt, 0);
        const auto it = active_msg_idx.find(mid);
        if (it != active_msg_idx.end()) {
          page.items[it->second].message.media_sha256_refs.push_back(col_text(mq.stmt, 1));
        }
      }
    }

    // Batch-load emoji reactions for all non-recalled messages on this page.
    std::string rsql =
        "SELECT message_id, emoji, principal_id FROM message_reactions "
        "WHERE chat_id = ? AND message_id IN (";
    for (size_t i = 0; i < active_msg_ids.size(); ++i) {
      if (i > 0) rsql += ',';
      rsql += '?';
    }
    rsql += ") ORDER BY created_at_ms ASC";
    StmtGuard rq;
    if (sqlite3_prepare_v2(db_, rsql.c_str(), -1, &rq.stmt, nullptr) == SQLITE_OK) {
      bind_text(rq.stmt, 1, chat_id);
      for (size_t i = 0; i < active_msg_ids.size(); ++i) {
        bind_text(rq.stmt, static_cast<int>(i + 2U), active_msg_ids[i]);
      }
      while (sqlite3_step(rq.stmt) == SQLITE_ROW) {
        const std::string mid = col_text(rq.stmt, 0);
        const auto it = active_msg_idx.find(mid);
        if (it == active_msg_idx.end()) continue;
        const std::string emoji = col_text(rq.stmt, 1);
        const std::string pid = col_text(rq.stmt, 2);
        auto& groups = page.items[it->second].message.reactions;
        auto git = std::find_if(groups.begin(), groups.end(),
                                [&](const MessageReactionGroup& grp) { return grp.emoji == emoji; });
        if (git == groups.end()) {
          groups.push_back(MessageReactionGroup{emoji, {pid}});
        } else {
          git->principal_ids.push_back(pid);
        }
      }
    }
  }

  return StorageResult<SyncPageResult>::success(std::move(page));
}

// Five-step atomic recall transaction (BEGIN IMMEDIATE with full ROLLBACK on any failure):
//   1. Insert signed recall tombstone into recall_events.
//   2. Copy live ciphertext & wrapped DEKs (`is_recalled = 0`) into isolated messages_retained.
//   3. Strip live ciphertext/DEKs (set NULL) and set `is_recalled = 1` in messages.
//   4. Transition ACTIVE chat_media_refs to RECALLED_RETAINED (blocks member downloads,
//      protects audit blobs from CAS GC).
//   5. Delete any pinned_messages entry so recalled items never linger in pin lists.
StorageStatus SqliteTrackAStore::recall_message_atomic(const RecallEventRecord& recall) {
  // Five-step atomic recall transaction:
  //   1. Record signed tombstone in recall_events.
  //   2. Copy original ciphertext/DEKs into isolated messages_retained vault.
  //   3. Null out live ciphertext/DEKs and set is_recalled=1 in messages.
  //   4. Transition ACTIVE chat_media_refs to RECALLED_RETAINED (blocks regular downloads, preserves audit blobs).
  //   5. Remove any pinned_messages entry for the recalled message.
  std::lock_guard<std::mutex> lock(mutex_);
  if (auto st = exec_sql_unlocked("BEGIN IMMEDIATE;"); !st.ok()) {
    return st;
  }

  // 1. Insert recall_events
  {
    StmtGuard ins_r;
    const char* sql =
        "INSERT INTO recall_events (recall_event_id, chat_id, target_message_id, actor_id, "
        "actor_role, reason_code, recalled_at_ms, tombstone_sig, tombstone_leaf_hash) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)";
    if (sqlite3_prepare_v2(db_, sql, -1, &ins_r.stmt, nullptr) != SQLITE_OK) {
      std::string err = sqlite3_errmsg(db_);
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageStatus::error(ProtocolErrorCode::InternalError, std::move(err));
    }
    bind_text(ins_r.stmt, 1, recall.recall_event_id);
    bind_text(ins_r.stmt, 2, recall.chat_id);
    bind_text(ins_r.stmt, 3, recall.target_message_id);
    bind_text(ins_r.stmt, 4, recall.actor_id);
    bind_text(ins_r.stmt, 5, recall.actor_role);
    sqlite3_bind_int64(ins_r.stmt, 6, recall.reason_code);
    sqlite3_bind_int64(ins_r.stmt, 7, recall.recalled_at_ms);
    bind_blob(ins_r.stmt, 8, recall.tombstone_sig.data(), recall.tombstone_sig.size());
    bind_blob(ins_r.stmt, 9, recall.tombstone_leaf_hash.data(), recall.tombstone_leaf_hash.size());
    if (sqlite3_step(ins_r.stmt) != SQLITE_DONE) {
      std::string err = sqlite3_errmsg(db_);
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageStatus::error(ProtocolErrorCode::InternalError, std::move(err));
    }
  }

  // 2. Copy original ciphertext & wrapped DEKs to isolated messages_retained vault
  {
    StmtGuard copy_m;
    const char* sql =
        "INSERT INTO messages_retained (message_id, chat_id, recall_event_id, sender_id, epoch, "
        "original_created_at_ms, ciphertext, content_nonce, wrapped_dek_group, group_wrap_nonce, "
        "wrapped_dek_audit, audit_key_version, sig_sender, merkle_leaf_hash, retained_at_ms) "
        "SELECT message_id, chat_id, ?, sender_id, epoch, created_at_ms, ciphertext, content_nonce, "
        "wrapped_dek_group, group_wrap_nonce, wrapped_dek_audit, audit_key_version, sig_sender, "
        "merkle_leaf_hash, ? FROM messages WHERE message_id = ? AND chat_id = ? AND is_recalled = 0";
    if (sqlite3_prepare_v2(db_, sql, -1, &copy_m.stmt, nullptr) != SQLITE_OK) {
      std::string err = sqlite3_errmsg(db_);
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageStatus::error(ProtocolErrorCode::InternalError, std::move(err));
    }
    bind_text(copy_m.stmt, 1, recall.recall_event_id);
    sqlite3_bind_int64(copy_m.stmt, 2, recall.recalled_at_ms);
    bind_text(copy_m.stmt, 3, recall.target_message_id);
    bind_text(copy_m.stmt, 4, recall.chat_id);
    if (sqlite3_step(copy_m.stmt) != SQLITE_DONE || sqlite3_changes(db_) == 0) {
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageStatus::error(ProtocolErrorCode::NotFound, "target message not found or already recalled");
    }
  }

  // 3. Strip original ciphertext & DEKs from regular messages table
  {
    StmtGuard blank_m;
    const char* sql =
        "UPDATE messages SET is_recalled = 1, ciphertext = NULL, content_nonce = NULL, "
        "wrapped_dek_group = NULL, group_wrap_nonce = NULL, wrapped_dek_audit = NULL "
        "WHERE message_id = ? AND chat_id = ?";
    if (sqlite3_prepare_v2(db_, sql, -1, &blank_m.stmt, nullptr) != SQLITE_OK) {
      std::string err = sqlite3_errmsg(db_);
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageStatus::error(ProtocolErrorCode::InternalError, std::move(err));
    }
    bind_text(blank_m.stmt, 1, recall.target_message_id);
    bind_text(blank_m.stmt, 2, recall.chat_id);
    if (sqlite3_step(blank_m.stmt) != SQLITE_DONE) {
      std::string err = sqlite3_errmsg(db_);
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageStatus::error(ProtocolErrorCode::InternalError, std::move(err));
    }
  }

  // 4. Transition chat_media_refs to RECALLED_RETAINED so normal media download is blocked
  {
    StmtGuard upd_media;
    const char* sql =
        "UPDATE chat_media_refs SET visibility_state = 'RECALLED_RETAINED' "
        "WHERE message_id = ? AND chat_id = ? AND visibility_state = 'ACTIVE'";
    if (sqlite3_prepare_v2(db_, sql, -1, &upd_media.stmt, nullptr) != SQLITE_OK) {
      std::string err = sqlite3_errmsg(db_);
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageStatus::error(ProtocolErrorCode::InternalError, std::move(err));
    }
    bind_text(upd_media.stmt, 1, recall.target_message_id);
    bind_text(upd_media.stmt, 2, recall.chat_id);
    (void)sqlite3_step(upd_media.stmt);
  }

  // 5. Atomically unpin the recalled message so it never lingers in pinned_message_ids.
  {
    StmtGuard del_pin;
    const char* sql = "DELETE FROM pinned_messages WHERE chat_id = ? AND message_id = ?";
    if (sqlite3_prepare_v2(db_, sql, -1, &del_pin.stmt, nullptr) != SQLITE_OK) {
      std::string err = sqlite3_errmsg(db_);
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageStatus::error(ProtocolErrorCode::InternalError, std::move(err));
    }
    bind_text(del_pin.stmt, 1, recall.chat_id);
    bind_text(del_pin.stmt, 2, recall.target_message_id);
    (void)sqlite3_step(del_pin.stmt);
  }

  if (auto cst = exec_sql_unlocked("COMMIT;"); !cst.ok()) {
    (void)exec_sql_unlocked("ROLLBACK;");
    return cst;
  }
  return StorageStatus::success();
}

// Upserts a message's pinned state (`pinned_flag = 1` or `0`) in pinned_messages.
StorageStatus SqliteTrackAStore::set_pinned_flag(std::string_view chat_id,
                                                 std::string_view message_id,
                                                 std::string_view pinned_by,
                                                 bool pinned_flag,
                                                 int64_t pinned_at_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "INSERT INTO pinned_messages (chat_id, message_id, pinned_by, pinned_flag, pinned_at_ms) "
      "VALUES (?, ?, ?, ?, ?) "
      "ON CONFLICT(chat_id, message_id) DO UPDATE SET pinned_flag=excluded.pinned_flag, pinned_at_ms=excluded.pinned_at_ms";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, chat_id);
  bind_text(g.stmt, 2, message_id);
  bind_text(g.stmt, 3, pinned_by);
  sqlite3_bind_int(g.stmt, 4, pinned_flag ? 1 : 0);
  sqlite3_bind_int64(g.stmt, 5, pinned_at_ms);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  return StorageStatus::success();
}

// Background retention sweep for a single chat under BEGIN IMMEDIATE:
// - Short-circuits with 0 deletions if `chats.status = 'archived'` (soft-archive freeze).
// - Marks expired ACTIVE media refs as PURGEABLE while leaving RECALLED_RETAINED untouched.
// - Deletes expired non-recalled messages (`is_recalled = 0`), preserving recall tombstones.
StorageResult<uint64_t> SqliteTrackAStore::prune_expired_messages(std::string_view chat_id,
                                                                  int64_t effective_cutoff_ms) {
  // Atomically mark expired ACTIVE media refs as PURGEABLE (preserving RECALLED_RETAINED
  // for offline audit) and delete expired non-recalled messages.
  // Hard boundary (ST-8): soft-archived chats MUST NEVER be pruned.
  std::lock_guard<std::mutex> lock(mutex_);
  if (auto st = exec_sql_unlocked("BEGIN IMMEDIATE;"); !st.ok()) {
    return StorageResult<uint64_t>::failure(st.code, st.message);
  }

  {
    StmtGuard chk;
    if (sqlite3_prepare_v2(db_, "SELECT status FROM chats WHERE chat_id = ?", -1, &chk.stmt,
                           nullptr) == SQLITE_OK) {
      bind_text(chk.stmt, 1, chat_id);
      if (sqlite3_step(chk.stmt) == SQLITE_ROW && col_text(chk.stmt, 0) == "archived") {
        (void)exec_sql_unlocked("COMMIT;");
        return StorageResult<uint64_t>::success(0U);
      }
    }
  }

  // Transition expired active media refs to PURGEABLE; keep RECALLED_RETAINED intact for audit.
  {
    StmtGuard upd;
    const char* sql =
        "UPDATE chat_media_refs SET visibility_state = 'PURGEABLE' "
        "WHERE chat_id = ? AND created_at_ms < ? AND visibility_state = 'ACTIVE'";
    if (sqlite3_prepare_v2(db_, sql, -1, &upd.stmt, nullptr) == SQLITE_OK) {
      bind_text(upd.stmt, 1, chat_id);
      sqlite3_bind_int64(upd.stmt, 2, effective_cutoff_ms);
      (void)sqlite3_step(upd.stmt);
    }
  }

  uint64_t deleted = 0;
  {
    StmtGuard del;
    const char* sql =
        "DELETE FROM messages WHERE chat_id = ? AND created_at_ms < ? AND is_recalled = 0";
    if (sqlite3_prepare_v2(db_, sql, -1, &del.stmt, nullptr) != SQLITE_OK) {
      std::string err = sqlite3_errmsg(db_);
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageResult<uint64_t>::failure(ProtocolErrorCode::InternalError, std::move(err));
    }
    bind_text(del.stmt, 1, chat_id);
    sqlite3_bind_int64(del.stmt, 2, effective_cutoff_ms);
    if (sqlite3_step(del.stmt) != SQLITE_DONE) {
      std::string err = sqlite3_errmsg(db_);
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageResult<uint64_t>::failure(ProtocolErrorCode::InternalError, std::move(err));
    }
    deleted = static_cast<uint64_t>(sqlite3_changes(db_));
  }

  if (auto cst = exec_sql_unlocked("COMMIT;"); !cst.ok()) {
    (void)exec_sql_unlocked("ROLLBACK;");
    return StorageResult<uint64_t>::failure(cst.code, cst.message);
  }
  return StorageResult<uint64_t>::success(deleted);
}

// Admin-only audit-vault retention sweep under BEGIN IMMEDIATE: clears upload grace timers
// on referenced blobs, transitions aged RECALLED_RETAINED media refs to PURGEABLE, and
// deletes messages_retained rows strictly older than retained_before_ms.
StorageResult<uint64_t> SqliteTrackAStore::prune_retained_messages_older_than(
    int64_t retained_before_ms) {
  // Explicit admin-only audit retention pruning (BD-6): deletes messages_retained older
  // than retained_before_ms and transitions their RECALLED_RETAINED media refs to PURGEABLE.
  std::lock_guard<std::mutex> lock(mutex_);
  if (auto st = exec_sql_unlocked("BEGIN IMMEDIATE;"); !st.ok()) {
    return StorageResult<uint64_t>::failure(st.code, st.message);
  }

  {
    StmtGuard clr;
    const char* sql =
        "UPDATE media_blobs SET gc_eligible_after_ms = NULL "
        "WHERE sha256_hex IN ("
        "  SELECT DISTINCT r.sha256_hex FROM chat_media_refs r "
        "  WHERE r.visibility_state = 'RECALLED_RETAINED' "
        "    AND r.message_id IN (SELECT message_id FROM messages_retained WHERE retained_at_ms < ?)"
        ")";
    if (sqlite3_prepare_v2(db_, sql, -1, &clr.stmt, nullptr) == SQLITE_OK) {
      sqlite3_bind_int64(clr.stmt, 1, retained_before_ms);
      (void)sqlite3_step(clr.stmt);
    }
  }
  {
    StmtGuard upd;
    const char* sql =
        "UPDATE chat_media_refs SET visibility_state = 'PURGEABLE' "
        "WHERE visibility_state = 'RECALLED_RETAINED' "
        "  AND message_id IN (SELECT message_id FROM messages_retained WHERE retained_at_ms < ?)";
    if (sqlite3_prepare_v2(db_, sql, -1, &upd.stmt, nullptr) != SQLITE_OK) {
      std::string err = sqlite3_errmsg(db_);
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageResult<uint64_t>::failure(ProtocolErrorCode::InternalError, std::move(err));
    }
    sqlite3_bind_int64(upd.stmt, 1, retained_before_ms);
    if (sqlite3_step(upd.stmt) != SQLITE_DONE) {
      std::string err = sqlite3_errmsg(db_);
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageResult<uint64_t>::failure(ProtocolErrorCode::InternalError, std::move(err));
    }
  }

  uint64_t deleted = 0;
  {
    StmtGuard del;
    const char* sql = "DELETE FROM messages_retained WHERE retained_at_ms < ?";
    if (sqlite3_prepare_v2(db_, sql, -1, &del.stmt, nullptr) != SQLITE_OK) {
      std::string err = sqlite3_errmsg(db_);
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageResult<uint64_t>::failure(ProtocolErrorCode::InternalError, std::move(err));
    }
    sqlite3_bind_int64(del.stmt, 1, retained_before_ms);
    if (sqlite3_step(del.stmt) != SQLITE_DONE) {
      std::string err = sqlite3_errmsg(db_);
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageResult<uint64_t>::failure(ProtocolErrorCode::InternalError, std::move(err));
    }
    deleted = static_cast<uint64_t>(sqlite3_changes(db_));
  }

  if (auto cst = exec_sql_unlocked("COMMIT;"); !cst.ok()) {
    (void)exec_sql_unlocked("ROLLBACK;");
    return StorageResult<uint64_t>::failure(cst.code, cst.message);
  }
  return StorageResult<uint64_t>::success(deleted);
}

// Reads an isolated recalled message from messages_retained for authorized offline audit
// decryption; never exposed to regular client sync endpoints.
StorageResult<RetainedMessageRecord> SqliteTrackAStore::fetch_retained_message(
    std::string_view chat_id,
    std::string_view message_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT message_id, chat_id, recall_event_id, sender_id, epoch, original_created_at_ms, "
      "ciphertext, content_nonce, wrapped_dek_group, group_wrap_nonce, wrapped_dek_audit, "
      "audit_key_version, sig_sender, merkle_leaf_hash, retained_at_ms "
      "FROM messages_retained WHERE chat_id = ? AND message_id = ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<RetainedMessageRecord>::failure(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, chat_id);
  bind_text(g.stmt, 2, message_id);
  if (sqlite3_step(g.stmt) != SQLITE_ROW) {
    return StorageResult<RetainedMessageRecord>::failure(ProtocolErrorCode::NotFound, "retained message not found");
  }
  RetainedMessageRecord r;
  r.message_id = col_text(g.stmt, 0);
  r.chat_id = col_text(g.stmt, 1);
  r.recall_event_id = col_text(g.stmt, 2);
  r.sender_id = col_text(g.stmt, 3);
  r.epoch = static_cast<uint64_t>(sqlite3_column_int64(g.stmt, 4));
  r.original_created_at_ms = sqlite3_column_int64(g.stmt, 5);
  r.ciphertext = col_blob(g.stmt, 6);
  r.content_nonce = col_blob(g.stmt, 7);
  r.wrapped_dek_group = col_blob(g.stmt, 8);
  r.group_wrap_nonce = col_blob(g.stmt, 9);
  r.wrapped_dek_audit = col_blob(g.stmt, 10);
  r.audit_key_version = static_cast<uint32_t>(sqlite3_column_int64(g.stmt, 11));
  r.sig_sender = col_fixed_blob<64>(g.stmt, 12);
  r.merkle_leaf_hash = col_fixed_blob<32>(g.stmt, 13);
  r.retained_at_ms = sqlite3_column_int64(g.stmt, 14);
  return StorageResult<RetainedMessageRecord>::success(std::move(r));
}

// ============================================================================
// CAS Media Blobs, Reference Authorization & Garbage Collection
// ============================================================================

// Registers a content-addressed media blob by SHA-256; duplicate re-uploads monotonically
// extend `gc_eligible_after_ms` without overwriting an existing non-empty `uploader_user_id`.
StorageStatus SqliteTrackAStore::register_media_blob(const MediaBlobRecord& b) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  // On duplicate SHA-256 re-upload, extend upload grace period (ST-2) without ever allowing
  // a later uploader to overwrite an existing non-empty uploader_user_id (ST-7).
  const char* sql =
      "INSERT INTO media_blobs (sha256_hex, size_bytes, storage_rel_path, mime_hint, "
      "created_at_ms, gc_eligible_after_ms, uploader_user_id) "
      "VALUES (?, ?, ?, ?, ?, ?, ?) "
      "ON CONFLICT(sha256_hex) DO UPDATE SET "
      "gc_eligible_after_ms = CASE "
      "  WHEN excluded.gc_eligible_after_ms IS NULL THEN media_blobs.gc_eligible_after_ms "
      "  WHEN media_blobs.gc_eligible_after_ms IS NULL THEN excluded.gc_eligible_after_ms "
      "  ELSE MAX(media_blobs.gc_eligible_after_ms, excluded.gc_eligible_after_ms) END, "
      "uploader_user_id = CASE "
      "  WHEN media_blobs.uploader_user_id = '' THEN excluded.uploader_user_id "
      "  ELSE media_blobs.uploader_user_id END";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, b.sha256_hex);
  sqlite3_bind_int64(g.stmt, 2, static_cast<int64_t>(b.size_bytes));
  bind_text(g.stmt, 3, b.storage_rel_path);
  bind_text(g.stmt, 4, b.mime_hint);
  sqlite3_bind_int64(g.stmt, 5, b.created_at_ms);
  if (b.gc_eligible_after_ms.has_value()) {
    sqlite3_bind_int64(g.stmt, 6, *b.gc_eligible_after_ms);
  } else {
    sqlite3_bind_null(g.stmt, 6);
  }
  bind_text(g.stmt, 7, b.uploader_user_id);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  return StorageStatus::success();
}

// Binds a registered CAS blob to a Track A message as an ACTIVE chat_media_refs entry and
// clears `media_blobs.gc_eligible_after_ms` so future retention expiry unlocks timely GC.
StorageStatus SqliteTrackAStore::attach_media_ref(std::string_view chat_id,
                                                  std::string_view message_id,
                                                  std::string_view sha256_hex,
                                                  uint64_t epoch,
                                                  int64_t created_at_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "INSERT INTO chat_media_refs (chat_id, message_id, sha256_hex, epoch, visibility_state, created_at_ms) "
      "VALUES (?, ?, ?, ?, 'ACTIVE', ?)";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, chat_id);
  bind_text(g.stmt, 2, message_id);
  bind_text(g.stmt, 3, sha256_hex);
  sqlite3_bind_int64(g.stmt, 4, static_cast<int64_t>(epoch));
  sqlite3_bind_int64(g.stmt, 5, created_at_ms);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  // Once attached to a Track A message ref, the blob is protected by chat_media_refs;
  // clear the pre-attach upload grace timer so post-retention GC can reclaim promptly.
  {
    StmtGuard clr;
    if (sqlite3_prepare_v2(db_, "UPDATE media_blobs SET gc_eligible_after_ms = NULL WHERE sha256_hex = ?",
                           -1, &clr.stmt, nullptr) == SQLITE_OK) {
      bind_text(clr.stmt, 1, sha256_hex);
      (void)sqlite3_step(clr.stmt);
    }
  }
  return StorageStatus::success();
}

// Authorizes a member's media download in chat_id: prioritizes ACTIVE refs and newest epoch,
// then rejects non-ACTIVE refs (Forbidden), pre-join epochs (`ref_epoch < min_epoch`, Forbidden),
// and retention-expired refs (`ref_created < effective_cutoff_ms`, RetentionExpiredGone).
StorageResult<MediaBlobRecord> SqliteTrackAStore::resolve_authorized_media_download(
    std::string_view chat_id,
    std::string_view sha256_hex,
    int64_t effective_cutoff_ms,
    uint64_t min_epoch) {
  // Prioritize ACTIVE refs over RECALLED_RETAINED/PURGEABLE (and newest epoch first) in case the
  // same blob was attached multiple times; reject pre-join epochs (403), non-ACTIVE (403), or expired (410).
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT b.sha256_hex, b.size_bytes, b.storage_rel_path, b.mime_hint, b.created_at_ms, "
      "r.visibility_state, r.created_at_ms, r.epoch "
      "FROM chat_media_refs r "
      "JOIN media_blobs b ON b.sha256_hex = r.sha256_hex "
      "WHERE r.chat_id = ? AND r.sha256_hex = ? "
      "ORDER BY (r.visibility_state = 'ACTIVE') DESC, r.epoch DESC, r.created_at_ms DESC LIMIT 1";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<MediaBlobRecord>::failure(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, chat_id);
  bind_text(g.stmt, 2, sha256_hex);
  if (sqlite3_step(g.stmt) != SQLITE_ROW) {
    return StorageResult<MediaBlobRecord>::failure(ProtocolErrorCode::NotFound, "media ref not found in chat");
  }
  const std::string state = col_text(g.stmt, 5);
  const int64_t ref_created = sqlite3_column_int64(g.stmt, 6);
  const uint64_t ref_epoch = static_cast<uint64_t>(sqlite3_column_int64(g.stmt, 7));
  if (state != "ACTIVE") {
    return StorageResult<MediaBlobRecord>::failure(ProtocolErrorCode::Forbidden, "media recalled or purgeable");
  }
  if (min_epoch > 0 && ref_epoch < min_epoch) {
    return StorageResult<MediaBlobRecord>::failure(
        ProtocolErrorCode::Forbidden, "media belongs to an epoch prior to member join");
  }
  if (ref_created < effective_cutoff_ms) {
    return StorageResult<MediaBlobRecord>::failure(ProtocolErrorCode::RetentionExpiredGone, "media outside retention window (410 Gone)");
  }

  MediaBlobRecord b;
  b.sha256_hex = col_text(g.stmt, 0);
  b.size_bytes = static_cast<uint64_t>(sqlite3_column_int64(g.stmt, 1));
  b.storage_rel_path = col_text(g.stmt, 2);
  b.mime_hint = col_text(g.stmt, 3);
  b.created_at_ms = sqlite3_column_int64(g.stmt, 4);
  return StorageResult<MediaBlobRecord>::success(std::move(b));
}

// Direct metadata lookup by SHA-256 in media_blobs (used for upload dedup and audit export).
StorageResult<MediaBlobRecord> SqliteTrackAStore::find_media_blob(std::string_view sha256_hex) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT sha256_hex, size_bytes, storage_rel_path, mime_hint, created_at_ms, "
      "gc_eligible_after_ms, uploader_user_id "
      "FROM media_blobs WHERE sha256_hex = ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<MediaBlobRecord>::failure(ProtocolErrorCode::InternalError,
                                                   sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, sha256_hex);
  if (sqlite3_step(g.stmt) != SQLITE_ROW) {
    return StorageResult<MediaBlobRecord>::failure(ProtocolErrorCode::NotFound,
                                                   "media blob not found");
  }
  MediaBlobRecord b;
  b.sha256_hex = col_text(g.stmt, 0);
  b.size_bytes = static_cast<uint64_t>(sqlite3_column_int64(g.stmt, 1));
  b.storage_rel_path = col_text(g.stmt, 2);
  b.mime_hint = col_text(g.stmt, 3);
  b.created_at_ms = sqlite3_column_int64(g.stmt, 4);
  if (sqlite3_column_type(g.stmt, 5) != SQLITE_NULL) {
    b.gc_eligible_after_ms = sqlite3_column_int64(g.stmt, 5);
  }
  b.uploader_user_id = col_text(g.stmt, 6);
  return StorageResult<MediaBlobRecord>::success(std::move(b));
}

// Resolves a media blob ONLY if referenced by at least one `users.avatar_sha256` row,
// preventing arbitrary unreferenced or chat-private blob reads via the avatar endpoint.
StorageResult<MediaBlobRecord> SqliteTrackAStore::find_avatar_media_blob(
    std::string_view sha256_hex) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT b.sha256_hex, b.size_bytes, b.storage_rel_path, b.mime_hint, b.created_at_ms, "
      "b.gc_eligible_after_ms, b.uploader_user_id "
      "FROM media_blobs b "
      "WHERE b.sha256_hex = ? "
      "  AND EXISTS (SELECT 1 FROM users u WHERE u.avatar_sha256 = b.sha256_hex) "
      "LIMIT 1";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<MediaBlobRecord>::failure(ProtocolErrorCode::InternalError,
                                                   sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, sha256_hex);
  if (sqlite3_step(g.stmt) != SQLITE_ROW) {
    return StorageResult<MediaBlobRecord>::failure(ProtocolErrorCode::NotFound,
                                                   "avatar media blob not found");
  }
  MediaBlobRecord b;
  b.sha256_hex = col_text(g.stmt, 0);
  b.size_bytes = static_cast<uint64_t>(sqlite3_column_int64(g.stmt, 1));
  b.storage_rel_path = col_text(g.stmt, 2);
  b.mime_hint = col_text(g.stmt, 3);
  b.created_at_ms = sqlite3_column_int64(g.stmt, 4);
  if (sqlite3_column_type(g.stmt, 5) != SQLITE_NULL) {
    b.gc_eligible_after_ms = sqlite3_column_int64(g.stmt, 5);
  }
  b.uploader_user_id = col_text(g.stmt, 6);
  return StorageResult<MediaBlobRecord>::success(std::move(b));
}

// Verifies whether principal_id may attach sha256_hex to a new message: allows the original
// uploader, any active member of an active chat holding an ACTIVE ref at `r.epoch >= joined_epoch`
// (zero-copy forwarding), or an unattributed legacy blob with zero prior chat_media_refs.
StorageResult<bool> SqliteTrackAStore::can_principal_reference_media(
    std::string_view principal_id,
    std::string_view sha256_hex) {
  // ST-7: Reference ownership check (prevents cross-chat hash claiming while enabling
  // zero-copy forwarding reuse for authorized active members).
  std::lock_guard<std::mutex> lock(mutex_);
  std::string uploader;
  {
    StmtGuard q;
    if (sqlite3_prepare_v2(db_, "SELECT uploader_user_id FROM media_blobs WHERE sha256_hex = ?",
                           -1, &q.stmt, nullptr) != SQLITE_OK) {
      return StorageResult<bool>::failure(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
    }
    bind_text(q.stmt, 1, sha256_hex);
    if (sqlite3_step(q.stmt) != SQLITE_ROW) {
      return StorageResult<bool>::success(false);
    }
    uploader = col_text(q.stmt, 0);
  }
  if (!uploader.empty() && uploader == principal_id) {
    return StorageResult<bool>::success(true);
  }
  {
    StmtGuard q;
    const char* sql =
        "SELECT 1 FROM chat_media_refs r "
        "JOIN chat_members cm ON cm.chat_id = r.chat_id AND cm.principal_id = ? "
        "  AND cm.join_state = 'active' "
        "JOIN chats c ON c.chat_id = r.chat_id AND c.status = 'active' "
        "WHERE r.sha256_hex = ? AND r.visibility_state = 'ACTIVE' "
        "  AND r.epoch >= cm.joined_epoch "
        "LIMIT 1";
    if (sqlite3_prepare_v2(db_, sql, -1, &q.stmt, nullptr) != SQLITE_OK) {
      return StorageResult<bool>::failure(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
    }
    bind_text(q.stmt, 1, principal_id);
    bind_text(q.stmt, 2, sha256_hex);
    if (sqlite3_step(q.stmt) == SQLITE_ROW) {
      return StorageResult<bool>::success(true);
    }
  }
  // Legacy unattributed blob (empty uploader_user_id) with zero existing chat references may be
  // bound once by its initial sender, but never claimed once bound to another chat.
  if (uploader.empty()) {
    StmtGuard q;
    if (sqlite3_prepare_v2(db_, "SELECT 1 FROM chat_media_refs WHERE sha256_hex = ? LIMIT 1",
                           -1, &q.stmt, nullptr) != SQLITE_OK) {
      return StorageResult<bool>::failure(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
    }
    bind_text(q.stmt, 1, sha256_hex);
    if (sqlite3_step(q.stmt) != SQLITE_ROW) {
      return StorageResult<bool>::success(true);
    }
  }
  return StorageResult<bool>::success(false);
}

// Sums stored media_blobs bytes attributed to uploader_user_id for per-user quota checks.
StorageResult<uint64_t> SqliteTrackAStore::get_media_storage_usage_bytes(
    std::string_view uploader_user_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT COALESCE(SUM(size_bytes), 0) FROM media_blobs WHERE uploader_user_id = ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<uint64_t>::failure(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, uploader_user_id);
  if (sqlite3_step(g.stmt) != SQLITE_ROW) {
    return StorageResult<uint64_t>::success(0U);
  }
  return StorageResult<uint64_t>::success(static_cast<uint64_t>(sqlite3_column_int64(g.stmt, 0)));
}

// Sums total stored bytes across all media_blobs rows for server-wide storage cap checks.
StorageResult<uint64_t> SqliteTrackAStore::get_total_media_storage_usage_bytes() {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql = "SELECT COALESCE(SUM(size_bytes), 0) FROM media_blobs";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<uint64_t>::failure(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  if (sqlite3_step(g.stmt) != SQLITE_ROW) {
    return StorageResult<uint64_t>::success(0U);
  }
  return StorageResult<uint64_t>::success(static_cast<uint64_t>(sqlite3_column_int64(g.stmt, 0)));
}

// Atomic CAS GC sweep under BEGIN IMMEDIATE: selects up to batch_limit blobs whose upload
// grace window elapsed (`gc_eligible_after_ms IS NULL OR <= now_ms`) with ZERO ACTIVE /
// RECALLED_RETAINED refs and ZERO `users.avatar_sha256` references, deletes PURGEABLE refs
// and media_blobs rows, and returns the evicted records so caller can unlink disk files.
StorageResult<std::vector<MediaBlobRecord>> SqliteTrackAStore::collect_and_delete_unreferenced_blobs(
    uint32_t batch_limit,
    int64_t now_ms) {
  // CAS GC transaction: select blobs whose upload grace period has elapsed (ST-2),
  // with ZERO ACTIVE and ZERO RECALLED_RETAINED chat_media_refs (BD-6), and NOT
  // referenced by any user's avatar_sha256 (ST-4).
  std::lock_guard<std::mutex> lock(mutex_);
  if (auto st = exec_sql_unlocked("BEGIN IMMEDIATE;"); !st.ok()) {
    return StorageResult<std::vector<MediaBlobRecord>>::failure(st.code, st.message);
  }

  std::vector<MediaBlobRecord> candidates;
  {
    StmtGuard q;
    const char* sql =
        "SELECT b.sha256_hex, b.size_bytes, b.storage_rel_path, b.mime_hint, b.created_at_ms "
        "FROM media_blobs b "
        "WHERE (b.gc_eligible_after_ms IS NULL OR b.gc_eligible_after_ms <= ?) "
        "  AND NOT EXISTS ("
        "    SELECT 1 FROM chat_media_refs r "
        "    WHERE r.sha256_hex = b.sha256_hex AND r.visibility_state IN ('ACTIVE', 'RECALLED_RETAINED')"
        "  ) "
        "  AND NOT EXISTS ("
        "    SELECT 1 FROM users u WHERE u.avatar_sha256 = b.sha256_hex"
        "  ) "
        "LIMIT ?";
    if (sqlite3_prepare_v2(db_, sql, -1, &q.stmt, nullptr) != SQLITE_OK) {
      std::string err = sqlite3_errmsg(db_);
      (void)exec_sql_unlocked("ROLLBACK;");
      return StorageResult<std::vector<MediaBlobRecord>>::failure(ProtocolErrorCode::InternalError, std::move(err));
    }
    sqlite3_bind_int64(q.stmt, 1, now_ms);
    sqlite3_bind_int64(q.stmt, 2, batch_limit);
    while (sqlite3_step(q.stmt) == SQLITE_ROW) {
      MediaBlobRecord b;
      b.sha256_hex = col_text(q.stmt, 0);
      b.size_bytes = static_cast<uint64_t>(sqlite3_column_int64(q.stmt, 1));
      b.storage_rel_path = col_text(q.stmt, 2);
      b.mime_hint = col_text(q.stmt, 3);
      b.created_at_ms = sqlite3_column_int64(q.stmt, 4);
      candidates.push_back(std::move(b));
    }
  }

  for (const auto& b : candidates) {
    StmtGuard del_refs;
    if (sqlite3_prepare_v2(db_, "DELETE FROM chat_media_refs WHERE sha256_hex = ? AND visibility_state = 'PURGEABLE'",
                           -1, &del_refs.stmt, nullptr) == SQLITE_OK) {
      bind_text(del_refs.stmt, 1, b.sha256_hex);
      (void)sqlite3_step(del_refs.stmt);
    }
    StmtGuard del_blob;
    if (sqlite3_prepare_v2(db_, "DELETE FROM media_blobs WHERE sha256_hex = ?", -1, &del_blob.stmt,
                           nullptr) == SQLITE_OK) {
      bind_text(del_blob.stmt, 1, b.sha256_hex);
      (void)sqlite3_step(del_blob.stmt);
    }
  }

  if (auto cst = exec_sql_unlocked("COMMIT;"); !cst.ok()) {
    (void)exec_sql_unlocked("ROLLBACK;");
    return StorageResult<std::vector<MediaBlobRecord>>::failure(cst.code, cst.message);
  }
  return StorageResult<std::vector<MediaBlobRecord>>::success(std::move(candidates));
}

// ============================================================================
// Merkle Checkpoints & Tamper-Evident Audit Hash Chain
// ============================================================================

// Returns the highest-checkpoint_seq Merkle checkpoint for chat_id, or std::nullopt if none.
StorageResult<std::optional<MerkleCheckpointRecord>> SqliteTrackAStore::latest_checkpoint(
    std::string_view chat_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT checkpoint_id, chat_id, checkpoint_seq, epoch, range_start_seq, range_end_seq, "
      "prev_checkpoint_hash, merkle_root, server_sig, created_at_ms "
      "FROM merkle_checkpoints WHERE chat_id = ? ORDER BY checkpoint_seq DESC LIMIT 1";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<std::optional<MerkleCheckpointRecord>>::failure(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, chat_id);
  if (sqlite3_step(g.stmt) != SQLITE_ROW) {
    return StorageResult<std::optional<MerkleCheckpointRecord>>::success(std::nullopt);
  }
  MerkleCheckpointRecord c;
  c.checkpoint_id = col_text(g.stmt, 0);
  c.chat_id = col_text(g.stmt, 1);
  c.checkpoint_seq = static_cast<uint64_t>(sqlite3_column_int64(g.stmt, 2));
  c.epoch = static_cast<uint64_t>(sqlite3_column_int64(g.stmt, 3));
  c.range_start_seq = static_cast<uint64_t>(sqlite3_column_int64(g.stmt, 4));
  c.range_end_seq = static_cast<uint64_t>(sqlite3_column_int64(g.stmt, 5));
  c.prev_checkpoint_hash = col_fixed_blob<32>(g.stmt, 6);
  c.merkle_root = col_fixed_blob<32>(g.stmt, 7);
  c.server_sig = col_fixed_blob<64>(g.stmt, 8);
  c.created_at_ms = sqlite3_column_int64(g.stmt, 9);
  return StorageResult<std::optional<MerkleCheckpointRecord>>::success(std::move(c));
}

// Appends a signed Merkle checkpoint row chaining prev_checkpoint_hash -> merkle_root.
StorageStatus SqliteTrackAStore::append_checkpoint(const MerkleCheckpointRecord& c) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "INSERT INTO merkle_checkpoints (checkpoint_id, chat_id, checkpoint_seq, epoch, "
      "range_start_seq, range_end_seq, prev_checkpoint_hash, merkle_root, server_sig, created_at_ms) "
      "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, c.checkpoint_id);
  bind_text(g.stmt, 2, c.chat_id);
  sqlite3_bind_int64(g.stmt, 3, static_cast<int64_t>(c.checkpoint_seq));
  sqlite3_bind_int64(g.stmt, 4, static_cast<int64_t>(c.epoch));
  sqlite3_bind_int64(g.stmt, 5, static_cast<int64_t>(c.range_start_seq));
  sqlite3_bind_int64(g.stmt, 6, static_cast<int64_t>(c.range_end_seq));
  bind_blob(g.stmt, 7, c.prev_checkpoint_hash.data(), c.prev_checkpoint_hash.size());
  bind_blob(g.stmt, 8, c.merkle_root.data(), c.merkle_root.size());
  bind_blob(g.stmt, 9, c.server_sig.data(), c.server_sig.size());
  sqlite3_bind_int64(g.stmt, 10, c.created_at_ms);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  return StorageStatus::success();
}

// Appends an immutable entry to audit_logs storing both prev_log_hash and entry_hash to
// maintain the server's tamper-evident SHA-256 audit hash chain.
StorageStatus SqliteTrackAStore::append_audit_log(const AuditLogRecord& a) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "INSERT INTO audit_logs (audit_id, actor_id, actor_kind, action_type, target_chat_id, "
      "target_entity_id, metadata_json, prev_log_hash, entry_hash, created_at_ms) "
      "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, a.audit_id);
  bind_text(g.stmt, 2, a.actor_id);
  bind_text(g.stmt, 3, a.actor_kind);
  bind_text(g.stmt, 4, a.action_type);
  if (a.target_chat_id.has_value()) {
    bind_text(g.stmt, 5, *a.target_chat_id);
  } else {
    sqlite3_bind_null(g.stmt, 5);
  }
  if (a.target_entity_id.has_value()) {
    bind_text(g.stmt, 6, *a.target_entity_id);
  } else {
    sqlite3_bind_null(g.stmt, 6);
  }
  bind_text(g.stmt, 7, a.metadata_json);
  bind_blob(g.stmt, 8, a.prev_log_hash.data(), a.prev_log_hash.size());
  bind_blob(g.stmt, 9, a.entry_hash.data(), a.entry_hash.size());
  sqlite3_bind_int64(g.stmt, 10, a.created_at_ms);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  return StorageStatus::success();
}

// Lists audit_logs newest-first with deterministic `(created_at_ms DESC, audit_id DESC)`
// tie-breaking so callers can inspect or reconstruct the tail of the audit hash chain.
StorageResult<std::vector<AuditLogRecord>> SqliteTrackAStore::list_audit_logs(uint32_t limit) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT audit_id, actor_id, actor_kind, action_type, target_chat_id, target_entity_id, "
      "metadata_json, prev_log_hash, entry_hash, created_at_ms "
      "FROM audit_logs ORDER BY created_at_ms DESC, audit_id DESC LIMIT ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<std::vector<AuditLogRecord>>::failure(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  sqlite3_bind_int64(g.stmt, 1, limit);
  std::vector<AuditLogRecord> out;
  while (sqlite3_step(g.stmt) == SQLITE_ROW) {
    AuditLogRecord a;
    a.audit_id = col_text(g.stmt, 0);
    a.actor_id = col_text(g.stmt, 1);
    a.actor_kind = col_text(g.stmt, 2);
    a.action_type = col_text(g.stmt, 3);
    if (sqlite3_column_type(g.stmt, 4) != SQLITE_NULL) {
      a.target_chat_id = col_text(g.stmt, 4);
    }
    if (sqlite3_column_type(g.stmt, 5) != SQLITE_NULL) {
      a.target_entity_id = col_text(g.stmt, 5);
    }
    a.metadata_json = col_text(g.stmt, 6);
    a.prev_log_hash = col_fixed_blob<32>(g.stmt, 7);
    a.entry_hash = col_fixed_blob<32>(g.stmt, 8);
    a.created_at_ms = sqlite3_column_int64(g.stmt, 9);
    out.push_back(std::move(a));
  }
  return StorageResult<std::vector<AuditLogRecord>>::success(std::move(out));
}

// ============================================================================
// Invite Tokens
// ============================================================================

// Persists a new registration invite token (only its SHA-256 digest is stored, never plaintext).
StorageStatus SqliteTrackAStore::create_invite_token(const InviteTokenRecord& invite) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "INSERT INTO invite_tokens (invite_id, token_hash_sha256, created_by, max_uses, used_count, "
      "expires_at_ms, revoked_at_ms, note, created_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, invite.invite_id);
  bind_text(g.stmt, 2, invite.token_hash_sha256);
  bind_text(g.stmt, 3, invite.created_by);
  sqlite3_bind_int64(g.stmt, 4, invite.max_uses);
  sqlite3_bind_int64(g.stmt, 5, invite.used_count);
  sqlite3_bind_int64(g.stmt, 6, invite.expires_at_ms);
  if (invite.revoked_at_ms.has_value()) {
    sqlite3_bind_int64(g.stmt, 7, *invite.revoked_at_ms);
  } else {
    sqlite3_bind_null(g.stmt, 7);
  }
  bind_text(g.stmt, 8, invite.note);
  sqlite3_bind_int64(g.stmt, 9, invite.created_at_ms);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  return StorageStatus::success();
}

// Atomically consumes one use of an invite token under BEGIN IMMEDIATE (`revoked_at_ms IS NULL`,
// `expires_at_ms > now_ms`, and `used_count < max_uses`) and returns the updated token record;
// rolls back with AuthenticationFailed if invalid, expired, revoked, or exhausted.
StorageResult<InviteTokenRecord> SqliteTrackAStore::consume_invite_token_atomic(
    std::string_view token_hash_sha256,
    int64_t now_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (sqlite3_exec(db_, "BEGIN IMMEDIATE;", nullptr, nullptr, nullptr) != SQLITE_OK) {
    return StorageResult<InviteTokenRecord>::failure(
        ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  struct RollbackGuard {
    sqlite3* db;
    bool committed = false;
    void commit() noexcept { committed = true; }
    ~RollbackGuard() {
      if (!committed) (void)sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr);
    }
  } rb{db_};

  {
    StmtGuard upd;
    const char* upd_sql =
        "UPDATE invite_tokens SET used_count = used_count + 1 "
        "WHERE token_hash_sha256 = ? AND revoked_at_ms IS NULL "
        "AND expires_at_ms > ? AND used_count < max_uses";
    if (sqlite3_prepare_v2(db_, upd_sql, -1, &upd.stmt, nullptr) != SQLITE_OK) {
      return StorageResult<InviteTokenRecord>::failure(
          ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
    }
    bind_text(upd.stmt, 1, token_hash_sha256);
    sqlite3_bind_int64(upd.stmt, 2, now_ms);
    if (sqlite3_step(upd.stmt) != SQLITE_DONE) {
      return StorageResult<InviteTokenRecord>::failure(
          ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
    }
    if (sqlite3_changes(db_) != 1) {
      return StorageResult<InviteTokenRecord>::failure(
          ProtocolErrorCode::AuthenticationFailed, "invalid, expired, revoked, or exhausted invite token");
    }
  }

  InviteTokenRecord rec;
  {
    StmtGuard sel;
    const char* sel_sql =
        "SELECT invite_id, token_hash_sha256, created_by, max_uses, used_count, "
        "expires_at_ms, revoked_at_ms, note, created_at_ms "
        "FROM invite_tokens WHERE token_hash_sha256 = ?";
    if (sqlite3_prepare_v2(db_, sel_sql, -1, &sel.stmt, nullptr) != SQLITE_OK) {
      return StorageResult<InviteTokenRecord>::failure(
          ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
    }
    bind_text(sel.stmt, 1, token_hash_sha256);
    if (sqlite3_step(sel.stmt) != SQLITE_ROW) {
      return StorageResult<InviteTokenRecord>::failure(
          ProtocolErrorCode::NotFound, "invite token disappeared");
    }
    rec.invite_id = col_text(sel.stmt, 0);
    rec.token_hash_sha256 = col_text(sel.stmt, 1);
    rec.created_by = col_text(sel.stmt, 2);
    rec.max_uses = static_cast<uint32_t>(sqlite3_column_int64(sel.stmt, 3));
    rec.used_count = static_cast<uint32_t>(sqlite3_column_int64(sel.stmt, 4));
    rec.expires_at_ms = sqlite3_column_int64(sel.stmt, 5);
    if (sqlite3_column_type(sel.stmt, 6) != SQLITE_NULL) {
      rec.revoked_at_ms = sqlite3_column_int64(sel.stmt, 6);
    }
    rec.note = col_text(sel.stmt, 7);
    rec.created_at_ms = sqlite3_column_int64(sel.stmt, 8);
  }

  if (sqlite3_exec(db_, "COMMIT;", nullptr, nullptr, nullptr) != SQLITE_OK) {
    return StorageResult<InviteTokenRecord>::failure(
        ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  rb.commit();
  return StorageResult<InviteTokenRecord>::success(std::move(rec));
}

// Lists invite token metadata newest-first up to limit for administrative management.
StorageResult<std::vector<InviteTokenRecord>> SqliteTrackAStore::list_invite_tokens(uint32_t limit) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT invite_id, token_hash_sha256, created_by, max_uses, used_count, "
      "expires_at_ms, revoked_at_ms, note, created_at_ms "
      "FROM invite_tokens ORDER BY created_at_ms DESC LIMIT ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<std::vector<InviteTokenRecord>>::failure(
        ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  sqlite3_bind_int64(g.stmt, 1, limit);
  std::vector<InviteTokenRecord> out;
  while (sqlite3_step(g.stmt) == SQLITE_ROW) {
    InviteTokenRecord rec;
    rec.invite_id = col_text(g.stmt, 0);
    rec.token_hash_sha256 = col_text(g.stmt, 1);
    rec.created_by = col_text(g.stmt, 2);
    rec.max_uses = static_cast<uint32_t>(sqlite3_column_int64(g.stmt, 3));
    rec.used_count = static_cast<uint32_t>(sqlite3_column_int64(g.stmt, 4));
    rec.expires_at_ms = sqlite3_column_int64(g.stmt, 5);
    if (sqlite3_column_type(g.stmt, 6) != SQLITE_NULL) {
      rec.revoked_at_ms = sqlite3_column_int64(g.stmt, 6);
    }
    rec.note = col_text(g.stmt, 7);
    rec.created_at_ms = sqlite3_column_int64(g.stmt, 8);
    out.push_back(std::move(rec));
  }
  return StorageResult<std::vector<InviteTokenRecord>>::success(std::move(out));
}

// Revokes an invite token by stamping revoked_at_ms; returns NotFound if invite_id is unknown.
StorageStatus SqliteTrackAStore::revoke_invite_token(std::string_view invite_id,
                                                     int64_t revoked_at_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql = "UPDATE invite_tokens SET revoked_at_ms = ? WHERE invite_id = ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  sqlite3_bind_int64(g.stmt, 1, revoked_at_ms);
  bind_text(g.stmt, 2, invite_id);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  if (sqlite3_changes(db_) == 0) {
    return StorageStatus::error(ProtocolErrorCode::NotFound, "invite token not found");
  }
  return StorageStatus::success();
}

// ============================================================================
// User Profiles, Chat Governance, Moderation & Reactions
// ============================================================================

// Updates a user's mutable profile fields (display_name, avatar_sha256, bio, and active
// GPG fingerprint/public-key summary); returns NotFound if user_id does not exist.
StorageStatus SqliteTrackAStore::update_user_profile(std::string_view user_id,
                                                     std::string_view display_name,
                                                     std::string_view avatar_sha256,
                                                     std::string_view bio,
                                                     std::string_view gpg_key_fingerprint,
                                                     std::string_view gpg_public_key_armored) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "UPDATE users SET display_name = ?, avatar_sha256 = ?, bio = ?, "
      "gpg_key_fingerprint = ?, gpg_public_key_armored = ? WHERE user_id = ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, display_name);
  bind_text(g.stmt, 2, avatar_sha256);
  bind_text(g.stmt, 3, bio);
  bind_text(g.stmt, 4, gpg_key_fingerprint);
  bind_text(g.stmt, 5, gpg_public_key_armored);
  bind_text(g.stmt, 6, user_id);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  if (sqlite3_changes(db_) == 0) {
    return StorageStatus::error(ProtocolErrorCode::NotFound, "user not found");
  }
  return StorageStatus::success();
}

// Updates a user's direct-message admission policy (`dm_policy`); returns NotFound if missing.
StorageStatus SqliteTrackAStore::set_user_dm_policy(std::string_view user_id,
                                                    std::string_view dm_policy) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql = "UPDATE users SET dm_policy = ? WHERE user_id = ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, dm_policy);
  bind_text(g.stmt, 2, user_id);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  if (sqlite3_changes(db_) == 0) {
    return StorageStatus::error(ProtocolErrorCode::NotFound, "user not found");
  }
  return StorageStatus::success();
}

// Updates a chat's display title; returns NotFound if chat_id does not exist.
StorageStatus SqliteTrackAStore::rename_chat(std::string_view chat_id, std::string_view new_title) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql = "UPDATE chats SET title = ? WHERE chat_id = ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, new_title);
  bind_text(g.stmt, 2, chat_id);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  if (sqlite3_changes(db_) == 0) {
    return StorageStatus::error(ProtocolErrorCode::NotFound, "chat not found");
  }
  return StorageStatus::success();
}

// Atomically transfers chat ownership under BEGIN IMMEDIATE: demotes from_owner_id (must be
// active owner, else Forbidden) to admin and promotes active target to_user_id (else NotFound)
// to owner, resetting both permission masks to role defaults.
StorageStatus SqliteTrackAStore::transfer_chat_ownership_atomic(std::string_view chat_id,
                                                                std::string_view from_owner_id,
                                                                std::string_view to_user_id,
                                                                int64_t now_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (auto st = exec_sql_unlocked("BEGIN IMMEDIATE;"); !st.ok()) {
    return st;
  }
  bool committed = false;
  struct RollbackGuard {
    SqliteTrackAStore* self;
    bool* committed;
    ~RollbackGuard() {
      if (!*committed) (void)self->exec_sql_unlocked("ROLLBACK;");
    }
  } rb{this, &committed};

  const uint64_t admin_mask = shared::identity::default_permission_mask(ChatRole::Admin);
  const uint64_t owner_mask = shared::identity::default_permission_mask(ChatRole::Owner);

  {
    StmtGuard g;
    const char* sql =
        "UPDATE chat_members SET role = 'admin', permission_mask = ?, updated_at_ms = ? "
        "WHERE chat_id = ? AND principal_id = ? AND role = 'owner' AND join_state = 'active'";
    if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
      return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
    }
    sqlite3_bind_int64(g.stmt, 1, static_cast<sqlite3_int64>(admin_mask));
    sqlite3_bind_int64(g.stmt, 2, now_ms);
    bind_text(g.stmt, 3, chat_id);
    bind_text(g.stmt, 4, from_owner_id);
    if (sqlite3_step(g.stmt) != SQLITE_DONE) {
      return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
    }
    if (sqlite3_changes(db_) == 0) {
      return StorageStatus::error(ProtocolErrorCode::Forbidden, "caller is not an active chat owner");
    }
  }

  {
    StmtGuard g;
    const char* sql =
        "UPDATE chat_members SET role = 'owner', permission_mask = ?, updated_at_ms = ? "
        "WHERE chat_id = ? AND principal_id = ? AND join_state = 'active'";
    if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
      return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
    }
    sqlite3_bind_int64(g.stmt, 1, static_cast<sqlite3_int64>(owner_mask));
    sqlite3_bind_int64(g.stmt, 2, now_ms);
    bind_text(g.stmt, 3, chat_id);
    bind_text(g.stmt, 4, to_user_id);
    if (sqlite3_step(g.stmt) != SQLITE_DONE) {
      return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
    }
    if (sqlite3_changes(db_) == 0) {
      return StorageStatus::error(ProtocolErrorCode::NotFound, "target active member not found");
    }
  }

  if (auto st = exec_sql_unlocked("COMMIT;"); !st.ok()) {
    return st;
  }
  committed = true;
  return StorageStatus::success();
}

// Sets or clears (0) a member's speaking mute deadline (`muted_until_ms`); requires active membership.
StorageStatus SqliteTrackAStore::set_member_muted_until(std::string_view chat_id,
                                                        std::string_view target_principal_id,
                                                        int64_t muted_until_ms,
                                                        int64_t now_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "UPDATE chat_members SET muted_until_ms = ?, updated_at_ms = ? "
      "WHERE chat_id = ? AND principal_id = ? AND join_state = 'active'";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  sqlite3_bind_int64(g.stmt, 1, muted_until_ms);
  sqlite3_bind_int64(g.stmt, 2, now_ms);
  bind_text(g.stmt, 3, chat_id);
  bind_text(g.stmt, 4, target_principal_id);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  if (sqlite3_changes(db_) == 0) {
    return StorageStatus::error(ProtocolErrorCode::NotFound, "active chat member not found");
  }
  return StorageStatus::success();
}

// Updates a chat's per-sender slow-mode rate limit (`slow_mode_max_msgs_per_min`, 0 = disabled).
StorageStatus SqliteTrackAStore::update_chat_slow_mode(std::string_view chat_id,
                                                       uint32_t max_msgs_per_min) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql = "UPDATE chats SET slow_mode_max_msgs_per_min = ? WHERE chat_id = ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  sqlite3_bind_int64(g.stmt, 1, static_cast<sqlite3_int64>(max_msgs_per_min));
  bind_text(g.stmt, 2, chat_id);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  if (sqlite3_changes(db_) == 0) {
    return StorageStatus::error(ProtocolErrorCode::NotFound, "chat not found");
  }
  return StorageStatus::success();
}

// Applies per-chat policy overrides (retention, slow mode, @all limit, guest access, media
// upload, member invite, and extensible extra_policy_json); returns NotFound if missing.
StorageStatus SqliteTrackAStore::update_chat_policy(std::string_view chat_id,
                                                    const ChatPolicyRecord& policy) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "UPDATE chats SET retention_days_override = ?, slow_mode_max_msgs_per_min = ?, "
      "mention_all_daily_limit_override = ?, allow_guests_override = ?, "
      "allow_media_upload = ?, allow_member_invite = ?, extra_policy_json = ? "
      "WHERE chat_id = ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  if (policy.retention_days_override.has_value()) {
    sqlite3_bind_int64(g.stmt, 1, static_cast<sqlite3_int64>(*policy.retention_days_override));
  } else {
    sqlite3_bind_null(g.stmt, 1);
  }
  sqlite3_bind_int64(g.stmt, 2, static_cast<sqlite3_int64>(policy.slow_mode_max_msgs_per_min));
  if (policy.mention_all_daily_limit_override.has_value()) {
    sqlite3_bind_int64(g.stmt, 3,
                       static_cast<sqlite3_int64>(*policy.mention_all_daily_limit_override));
  } else {
    sqlite3_bind_null(g.stmt, 3);
  }
  if (policy.allow_guests_override.has_value()) {
    sqlite3_bind_int64(g.stmt, 4, *policy.allow_guests_override ? 1 : 0);
  } else {
    sqlite3_bind_null(g.stmt, 4);
  }
  sqlite3_bind_int64(g.stmt, 5, policy.allow_media_upload ? 1 : 0);
  sqlite3_bind_int64(g.stmt, 6, policy.allow_member_invite ? 1 : 0);
  bind_text(g.stmt, 7,
            policy.extra_policy_json.empty() ? std::string_view("{}") : policy.extra_policy_json);
  bind_text(g.stmt, 8, chat_id);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  if (sqlite3_changes(db_) == 0) {
    return StorageStatus::error(ProtocolErrorCode::NotFound, "chat not found");
  }
  return StorageStatus::success();
}

// Counts messages sent by sender_id in chat_id strictly after since_ms for slow-mode enforcement.
StorageResult<uint32_t> SqliteTrackAStore::count_recent_messages_by_sender(
    std::string_view chat_id,
    std::string_view sender_id,
    int64_t since_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT COUNT(*) FROM messages WHERE chat_id = ? AND sender_id = ? AND created_at_ms > ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<uint32_t>::failure(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, chat_id);
  bind_text(g.stmt, 2, sender_id);
  sqlite3_bind_int64(g.stmt, 3, since_ms);
  if (sqlite3_step(g.stmt) != SQLITE_ROW) {
    return StorageResult<uint32_t>::success(0);
  }
  return StorageResult<uint32_t>::success(
      static_cast<uint32_t>(sqlite3_column_int64(g.stmt, 0)));
}

// Sets or clears a member's personal notification-mute deadline (`notifications_muted_until_ms`).
StorageStatus SqliteTrackAStore::set_member_notifications_muted_until(
    std::string_view chat_id,
    std::string_view principal_id,
    int64_t muted_until_ms,
    int64_t now_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "UPDATE chat_members SET notifications_muted_until_ms = ?, updated_at_ms = ? "
      "WHERE chat_id = ? AND principal_id = ? AND join_state = 'active'";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  sqlite3_bind_int64(g.stmt, 1, muted_until_ms);
  sqlite3_bind_int64(g.stmt, 2, now_ms);
  bind_text(g.stmt, 3, chat_id);
  bind_text(g.stmt, 4, principal_id);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  if (sqlite3_changes(db_) == 0) {
    return StorageStatus::error(ProtocolErrorCode::Forbidden, "active chat membership not found");
  }
  return StorageStatus::success();
}

// Idempotently adds (upsert) or removes a principal's emoji reaction on a Track A message.
StorageStatus SqliteTrackAStore::toggle_message_reaction(std::string_view chat_id,
                                                         std::string_view message_id,
                                                         std::string_view principal_id,
                                                         std::string_view emoji,
                                                         bool add,
                                                         int64_t now_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  if (add) {
    const char* sql =
        "INSERT INTO message_reactions (chat_id, message_id, principal_id, emoji, created_at_ms) "
        "VALUES (?, ?, ?, ?, ?) "
        "ON CONFLICT(chat_id, message_id, principal_id, emoji) DO UPDATE SET created_at_ms = excluded.created_at_ms";
    if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
      return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
    }
    bind_text(g.stmt, 1, chat_id);
    bind_text(g.stmt, 2, message_id);
    bind_text(g.stmt, 3, principal_id);
    bind_text(g.stmt, 4, emoji);
    sqlite3_bind_int64(g.stmt, 5, now_ms);
  } else {
    const char* sql =
        "DELETE FROM message_reactions WHERE chat_id = ? AND message_id = ? "
        "AND principal_id = ? AND emoji = ?";
    if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
      return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
    }
    bind_text(g.stmt, 1, chat_id);
    bind_text(g.stmt, 2, message_id);
    bind_text(g.stmt, 3, principal_id);
    bind_text(g.stmt, 4, emoji);
  }
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  return StorageStatus::success();
}

// ============================================================================
// User Blocks, Reverse Sync, Pinned Queries & Discovery
// ============================================================================

// Idempotently adds or removes a directional block edge (`blocker_user_id -> blocked_user_id`).
StorageStatus SqliteTrackAStore::set_user_block(std::string_view blocker_user_id,
                                                std::string_view blocked_user_id,
                                                bool block,
                                                int64_t now_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  if (block) {
    const char* sql =
        "INSERT INTO user_blocks (blocker_user_id, blocked_user_id, created_at_ms) "
        "VALUES (?, ?, ?) ON CONFLICT(blocker_user_id, blocked_user_id) DO NOTHING";
    if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
      return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
    }
    bind_text(g.stmt, 1, blocker_user_id);
    bind_text(g.stmt, 2, blocked_user_id);
    sqlite3_bind_int64(g.stmt, 3, now_ms);
  } else {
    const char* sql =
        "DELETE FROM user_blocks WHERE blocker_user_id = ? AND blocked_user_id = ?";
    if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
      return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
    }
    bind_text(g.stmt, 1, blocker_user_id);
    bind_text(g.stmt, 2, blocked_user_id);
  }
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  return StorageStatus::success();
}

// Returns true iff blocker_user_id currently blocks blocked_user_id.
StorageResult<bool> SqliteTrackAStore::is_user_blocked(std::string_view blocker_user_id,
                                                       std::string_view blocked_user_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT 1 FROM user_blocks WHERE blocker_user_id = ? AND blocked_user_id = ? LIMIT 1";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<bool>::failure(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, blocker_user_id);
  bind_text(g.stmt, 2, blocked_user_id);
  const bool found = (sqlite3_step(g.stmt) == SQLITE_ROW);
  return StorageResult<bool>::success(found);
}

// Lists all user IDs blocked by blocker_user_id ordered most-recently-blocked first.
StorageResult<std::vector<std::string>> SqliteTrackAStore::list_blocked_users(
    std::string_view blocker_user_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT blocked_user_id FROM user_blocks WHERE blocker_user_id = ? "
      "ORDER BY created_at_ms DESC";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<std::vector<std::string>>::failure(
        ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, blocker_user_id);
  std::vector<std::string> out;
  while (sqlite3_step(g.stmt) == SQLITE_ROW) {
    out.push_back(col_text(g.stmt, 0));
  }
  return StorageResult<std::vector<std::string>>::success(std::move(out));
}

// Backward-paginated Track A history fetch (`chat_seq < before_chat_seq`, clamped to int64_t max):
// - Enforces `m.created_at_ms >= effective_cutoff_ms` and `m.epoch >= min_epoch` (joined_epoch).
// - Masks recalled rows identically to `fetch_sync_page` via LEFT JOIN recall_events.
// - Queries DESC with `safe_limit + 1` to compute `has_more`, reverses items back to ascending
//   chronological display order, populates earliest/next sequence bounds, and batch-loads
//   ACTIVE media refs and reactions for non-recalled rows.
StorageResult<SyncPageResult> SqliteTrackAStore::fetch_sync_page_before(
    std::string_view chat_id,
    uint64_t before_chat_seq,
    int64_t effective_cutoff_ms,
    uint32_t limit,
    uint64_t min_epoch) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard q;
  const char* sql =
      "SELECT m.message_id, m.chat_id, m.chat_seq, m.sender_id, m.sender_device_id, m.epoch, "
      "m.created_at_ms, m.is_recalled, m.ciphertext, m.content_nonce, m.wrapped_dek_group, "
      "m.group_wrap_nonce, m.wrapped_dek_audit, m.audit_key_version, m.sig_sender, m.merkle_leaf_hash, "
      "r.recall_event_id, r.actor_id, r.actor_role, r.reason_code, r.recalled_at_ms, r.tombstone_sig, r.tombstone_leaf_hash, "
      "m.reply_to_message_id, m.mentioned_principal_ids_json, m.mention_all, "
      "CASE WHEN m.reply_to_message_id IS NOT NULL AND (p.message_id IS NULL OR p.is_recalled = 1) THEN 1 ELSE 0 END, "
      "CASE WHEN m.reply_to_message_id IS NOT NULL AND p.message_id IS NOT NULL AND p.is_recalled = 0 THEN p.chat_seq ELSE 0 END "
      "FROM messages m "
      "LEFT JOIN recall_events r ON r.target_message_id = m.message_id "
      "LEFT JOIN messages p ON p.message_id = m.reply_to_message_id "
      "WHERE m.chat_id = ? AND m.chat_seq < ? AND m.created_at_ms >= ? AND m.epoch >= ? "
      "ORDER BY m.chat_seq DESC LIMIT ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &q.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<SyncPageResult>::failure(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  const uint32_t safe_limit = std::clamp<uint32_t>(limit, 1U, 500U);
  const int64_t safe_before = static_cast<int64_t>(
      std::min<uint64_t>(before_chat_seq, static_cast<uint64_t>(std::numeric_limits<int64_t>::max())));
  bind_text(q.stmt, 1, chat_id);
  sqlite3_bind_int64(q.stmt, 2, safe_before);
  sqlite3_bind_int64(q.stmt, 3, effective_cutoff_ms);
  sqlite3_bind_int64(q.stmt, 4, static_cast<int64_t>(min_epoch));
  sqlite3_bind_int64(q.stmt, 5, static_cast<int64_t>(safe_limit + 1U));

  SyncPageResult page;
  page.effective_cutoff_ms = effective_cutoff_ms;
  while (sqlite3_step(q.stmt) == SQLITE_ROW) {
    if (page.items.size() == safe_limit) {
      page.has_more = true;
      break;
    }
    SyncItemRecord item;
    auto& m = item.message;
    m.message_id = col_text(q.stmt, 0);
    m.chat_id = col_text(q.stmt, 1);
    m.chat_seq = static_cast<uint64_t>(sqlite3_column_int64(q.stmt, 2));
    m.sender_id = col_text(q.stmt, 3);
    m.sender_device_id = col_text(q.stmt, 4);
    m.epoch = static_cast<uint64_t>(sqlite3_column_int64(q.stmt, 5));
    m.created_at_ms = sqlite3_column_int64(q.stmt, 6);
    m.is_recalled = sqlite3_column_int(q.stmt, 7) != 0;
    m.audit_key_version = static_cast<uint32_t>(sqlite3_column_int64(q.stmt, 13));
    m.sig_sender = col_fixed_blob<64>(q.stmt, 14);
    m.merkle_leaf_hash = col_fixed_blob<32>(q.stmt, 15);
    if (sqlite3_column_type(q.stmt, 23) != SQLITE_NULL) {
      m.reply_to_message_id = col_text(q.stmt, 23);
    }
    {
      const std::string mj = col_text(q.stmt, 24);
      size_t pos = 0;
      while ((pos = mj.find('"', pos)) != std::string::npos) {
        const size_t end = mj.find('"', pos + 1U);
        if (end == std::string::npos) break;
        if (end > pos + 1U) {
          m.mentioned_principal_ids.push_back(mj.substr(pos + 1U, end - pos - 1U));
        }
        pos = end + 1U;
      }
    }
    m.mention_all = sqlite3_column_int(q.stmt, 25) != 0;
    m.reply_target_recalled = sqlite3_column_int(q.stmt, 26) != 0;
    m.reply_to_chat_seq = static_cast<uint64_t>(sqlite3_column_int64(q.stmt, 27));
    if (!m.is_recalled) {
      m.ciphertext = col_blob(q.stmt, 8);
      m.content_nonce = col_blob(q.stmt, 9);
      m.wrapped_dek_group = col_blob(q.stmt, 10);
      m.group_wrap_nonce = col_blob(q.stmt, 11);
      m.wrapped_dek_audit = col_blob(q.stmt, 12);
    } else if (sqlite3_column_type(q.stmt, 16) != SQLITE_NULL) {
      RecallEventRecord tomb;
      tomb.recall_event_id = col_text(q.stmt, 16);
      tomb.chat_id = m.chat_id;
      tomb.target_message_id = m.message_id;
      tomb.actor_id = col_text(q.stmt, 17);
      tomb.actor_role = col_text(q.stmt, 18);
      tomb.reason_code = static_cast<uint32_t>(sqlite3_column_int64(q.stmt, 19));
      tomb.recalled_at_ms = sqlite3_column_int64(q.stmt, 20);
      tomb.tombstone_sig = col_fixed_blob<64>(q.stmt, 21);
      tomb.tombstone_leaf_hash = col_fixed_blob<32>(q.stmt, 22);
      item.recall_tombstone = std::move(tomb);
    }
    page.items.push_back(std::move(item));
  }

  // Reverse into chronological ascending `chat_seq` display order.
  std::reverse(page.items.begin(), page.items.end());
  if (!page.items.empty()) {
    page.earliest_chat_seq = page.items.front().message.chat_seq;
    page.next_after_chat_seq = page.items.back().message.chat_seq;
  }

  std::unordered_map<std::string, size_t> active_msg_idx;
  std::vector<std::string> active_msg_ids;
  for (size_t i = 0; i < page.items.size(); ++i) {
    if (!page.items[i].message.is_recalled) {
      active_msg_idx.emplace(page.items[i].message.message_id, i);
      active_msg_ids.push_back(page.items[i].message.message_id);
    }
  }
  if (!active_msg_ids.empty()) {
    std::string msql =
        "SELECT message_id, sha256_hex FROM chat_media_refs "
        "WHERE chat_id = ? AND visibility_state = 'ACTIVE' AND message_id IN (";
    for (size_t i = 0; i < active_msg_ids.size(); ++i) {
      if (i > 0) msql += ',';
      msql += '?';
    }
    msql += ") ORDER BY ref_id ASC";
    StmtGuard mq;
    if (sqlite3_prepare_v2(db_, msql.c_str(), -1, &mq.stmt, nullptr) == SQLITE_OK) {
      bind_text(mq.stmt, 1, chat_id);
      for (size_t i = 0; i < active_msg_ids.size(); ++i) {
        bind_text(mq.stmt, static_cast<int>(i + 2U), active_msg_ids[i]);
      }
      while (sqlite3_step(mq.stmt) == SQLITE_ROW) {
        const auto it = active_msg_idx.find(col_text(mq.stmt, 0));
        if (it != active_msg_idx.end()) {
          page.items[it->second].message.media_sha256_refs.push_back(col_text(mq.stmt, 1));
        }
      }
    }
    std::string rsql =
        "SELECT message_id, emoji, principal_id FROM message_reactions "
        "WHERE chat_id = ? AND message_id IN (";
    for (size_t i = 0; i < active_msg_ids.size(); ++i) {
      if (i > 0) rsql += ',';
      rsql += '?';
    }
    rsql += ") ORDER BY created_at_ms ASC";
    StmtGuard rq;
    if (sqlite3_prepare_v2(db_, rsql.c_str(), -1, &rq.stmt, nullptr) == SQLITE_OK) {
      bind_text(rq.stmt, 1, chat_id);
      for (size_t i = 0; i < active_msg_ids.size(); ++i) {
        bind_text(rq.stmt, static_cast<int>(i + 2U), active_msg_ids[i]);
      }
      while (sqlite3_step(rq.stmt) == SQLITE_ROW) {
        const auto it = active_msg_idx.find(col_text(rq.stmt, 0));
        if (it == active_msg_idx.end()) continue;
        const std::string em = col_text(rq.stmt, 1);
        const std::string pid = col_text(rq.stmt, 2);
        auto& groups = page.items[it->second].message.reactions;
        auto git = std::find_if(groups.begin(), groups.end(),
                                [&](const MessageReactionGroup& grp) { return grp.emoji == em; });
        if (git == groups.end()) {
          groups.push_back(MessageReactionGroup{em, {pid}});
        } else {
          git->principal_ids.push_back(pid);
        }
      }
    }
  }
  return StorageResult<SyncPageResult>::success(std::move(page));
}

// Lists pinned message IDs for chat_id newest-pinned-first, joining messages to exclude
// recalled rows (`m.is_recalled = 0`) defensively.
StorageResult<std::vector<std::string>> SqliteTrackAStore::list_pinned_message_ids(
    std::string_view chat_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT p.message_id FROM pinned_messages p "
      "JOIN messages m ON m.message_id = p.message_id AND m.chat_id = p.chat_id "
      "WHERE p.chat_id = ? AND p.pinned_flag = 1 AND m.is_recalled = 0 "
      "ORDER BY p.pinned_at_ms DESC";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<std::vector<std::string>>::failure(
        ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, chat_id);
  std::vector<std::string> out;
  while (sqlite3_step(g.stmt) == SQLITE_ROW) {
    out.push_back(col_text(g.stmt, 0));
  }
  return StorageResult<std::vector<std::string>>::success(std::move(out));
}

// Counts unread non-recalled messages sent by others after last_read_seq within the retention
// window that either set `mention_all = 1` or contain the quoted principal_id in mentions JSON.
StorageResult<uint64_t> SqliteTrackAStore::count_unread_mentions(std::string_view chat_id,
                                                                 std::string_view principal_id,
                                                                 uint64_t last_read_seq,
                                                                 int64_t effective_cutoff_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT COUNT(*) FROM messages "
      "WHERE chat_id = ? AND chat_seq > ? AND created_at_ms >= ? AND is_recalled = 0 "
      "AND sender_id != ? AND (mention_all = 1 OR instr(mentioned_principal_ids_json, ?) > 0)";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<uint64_t>::failure(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  const std::string quoted_pid = "\"" + std::string(principal_id) + "\"";
  bind_text(g.stmt, 1, chat_id);
  sqlite3_bind_int64(g.stmt, 2, static_cast<int64_t>(last_read_seq));
  sqlite3_bind_int64(g.stmt, 3, effective_cutoff_ms);
  bind_text(g.stmt, 4, principal_id);
  bind_text(g.stmt, 5, quoted_pid);
  uint64_t cnt = 0;
  if (sqlite3_step(g.stmt) == SQLITE_ROW) {
    cnt = static_cast<uint64_t>(sqlite3_column_int64(g.stmt, 0));
  }
  return StorageResult<uint64_t>::success(cnt);
}

// Case-insensitive substring search over active users' username and display_name (capped at 20),
// escaping LIKE wildcards ('%', '_', and backslash) with an explicit SQLite ESCAPE clause.
StorageResult<std::vector<UserRecord>> SqliteTrackAStore::search_users(std::string_view query,
                                                                       uint32_t limit) {
  std::lock_guard<std::mutex> lock(mutex_);
  const uint32_t safe_limit = std::clamp<uint32_t>(limit, 1U, 20U);
  std::string escaped;
  escaped.reserve(query.size() + 2);
  escaped.push_back('%');
  for (char c : query) {
    if (c == '%' || c == '_' || c == '\\') escaped.push_back('\\');
    escaped.push_back(c);
  }
  escaped.push_back('%');

  StmtGuard g;
  const char* sql =
      "SELECT user_id, username, display_name, avatar_sha256, bio, status "
      "FROM users WHERE status = 'active' "
      "AND (LOWER(username) LIKE LOWER(?) ESCAPE '\\' OR LOWER(display_name) LIKE LOWER(?) ESCAPE '\\') "
      "ORDER BY username ASC LIMIT ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<std::vector<UserRecord>>::failure(
        ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, escaped);
  bind_text(g.stmt, 2, escaped);
  sqlite3_bind_int64(g.stmt, 3, static_cast<int64_t>(safe_limit));
  std::vector<UserRecord> out;
  while (sqlite3_step(g.stmt) == SQLITE_ROW) {
    UserRecord u;
    u.user_id = col_text(g.stmt, 0);
    u.username = col_text(g.stmt, 1);
    u.display_name = col_text(g.stmt, 2);
    u.avatar_sha256 = col_text(g.stmt, 3);
    u.bio = col_text(g.stmt, 4);
    u.status = col_text(g.stmt, 5);
    out.push_back(std::move(u));
  }
  return StorageResult<std::vector<UserRecord>>::success(std::move(out));
}

// Lists active `public_channel` chats with active member counts (capped at 50), optionally
// filtered by case-insensitive title substring with escaped LIKE wildcards.
StorageResult<std::vector<PublicChatSummaryRecord>> SqliteTrackAStore::list_public_chats(
    std::string_view query,
    uint32_t limit) {
  std::lock_guard<std::mutex> lock(mutex_);
  const uint32_t safe_limit = std::clamp<uint32_t>(limit, 1U, 50U);
  std::string escaped;
  escaped.reserve(query.size() + 2);
  escaped.push_back('%');
  for (char c : query) {
    if (c == '%' || c == '_' || c == '\\') escaped.push_back('\\');
    escaped.push_back(c);
  }
  escaped.push_back('%');

  StmtGuard g;
  const char* sql =
      "SELECT c.chat_id, c.title, "
      "(SELECT COUNT(*) FROM chat_members cm WHERE cm.chat_id = c.chat_id AND cm.join_state = 'active') "
      "FROM chats c WHERE c.chat_type = 'public_channel' AND c.status = 'active' "
      "AND (? = '' OR LOWER(c.title) LIKE LOWER(?) ESCAPE '\\') "
      "ORDER BY c.created_at_ms DESC LIMIT ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<std::vector<PublicChatSummaryRecord>>::failure(
        ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, query);
  bind_text(g.stmt, 2, escaped);
  sqlite3_bind_int64(g.stmt, 3, static_cast<int64_t>(safe_limit));
  std::vector<PublicChatSummaryRecord> out;
  while (sqlite3_step(g.stmt) == SQLITE_ROW) {
    PublicChatSummaryRecord item;
    item.chat_id = col_text(g.stmt, 0);
    item.title = col_text(g.stmt, 1);
    item.member_count = static_cast<uint64_t>(sqlite3_column_int64(g.stmt, 2));
    out.push_back(std::move(item));
  }
  return StorageResult<std::vector<PublicChatSummaryRecord>>::success(std::move(out));
}

// ============================================================================
// Hosted User GPG Keys (Key Ring & Rotation Handover)
// ============================================================================

// Inserts or updates a user's hosted armored OpenPGP public key, lifecycle status, and
// optional cryptographic rotation handover signature from a predecessor fingerprint.
StorageStatus SqliteTrackAStore::upsert_user_gpg_key(const UserGpgKeyRecord& key) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "INSERT INTO user_gpg_keys (user_id, fingerprint, public_key_armored, status, "
      "created_at_ms, retired_at_ms, revoked_at_ms, handover_from_fingerprint, "
      "handover_sig_armored) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
      "ON CONFLICT(user_id, fingerprint) DO UPDATE SET "
      "public_key_armored = excluded.public_key_armored, status = excluded.status, "
      "retired_at_ms = excluded.retired_at_ms, revoked_at_ms = excluded.revoked_at_ms, "
      "handover_from_fingerprint = excluded.handover_from_fingerprint, "
      "handover_sig_armored = excluded.handover_sig_armored";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, key.user_id);
  bind_text(g.stmt, 2, key.fingerprint);
  bind_text(g.stmt, 3, key.public_key_armored);
  bind_text(g.stmt, 4, key.status);
  sqlite3_bind_int64(g.stmt, 5, key.created_at_ms);
  if (key.retired_at_ms.has_value()) {
    sqlite3_bind_int64(g.stmt, 6, *key.retired_at_ms);
  } else {
    sqlite3_bind_null(g.stmt, 6);
  }
  if (key.revoked_at_ms.has_value()) {
    sqlite3_bind_int64(g.stmt, 7, *key.revoked_at_ms);
  } else {
    sqlite3_bind_null(g.stmt, 7);
  }
  bind_text(g.stmt, 8, key.handover_from_fingerprint);
  bind_text(g.stmt, 9, key.handover_sig_armored);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  return StorageStatus::success();
}

// Lists all hosted GPG keys (active, retired, revoked) for user_id newest-first.
StorageResult<std::vector<UserGpgKeyRecord>> SqliteTrackAStore::list_user_gpg_keys(
    std::string_view user_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT user_id, fingerprint, public_key_armored, status, created_at_ms, "
      "retired_at_ms, revoked_at_ms, handover_from_fingerprint, handover_sig_armored "
      "FROM user_gpg_keys WHERE user_id = ? ORDER BY created_at_ms DESC, fingerprint ASC";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<std::vector<UserGpgKeyRecord>>::failure(
        ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, user_id);
  std::vector<UserGpgKeyRecord> out;
  while (sqlite3_step(g.stmt) == SQLITE_ROW) {
    UserGpgKeyRecord rec;
    rec.user_id = col_text(g.stmt, 0);
    rec.fingerprint = col_text(g.stmt, 1);
    rec.public_key_armored = col_text(g.stmt, 2);
    rec.status = col_text(g.stmt, 3);
    rec.created_at_ms = sqlite3_column_int64(g.stmt, 4);
    if (sqlite3_column_type(g.stmt, 5) != SQLITE_NULL) {
      rec.retired_at_ms = sqlite3_column_int64(g.stmt, 5);
    }
    if (sqlite3_column_type(g.stmt, 6) != SQLITE_NULL) {
      rec.revoked_at_ms = sqlite3_column_int64(g.stmt, 6);
    }
    rec.handover_from_fingerprint = col_text(g.stmt, 7);
    rec.handover_sig_armored = col_text(g.stmt, 8);
    out.push_back(std::move(rec));
  }
  return StorageResult<std::vector<UserGpgKeyRecord>>::success(std::move(out));
}

// Looks up a specific hosted GPG key by `(user_id, fingerprint)`; returns NotFound if absent.
StorageResult<UserGpgKeyRecord> SqliteTrackAStore::find_user_gpg_key(
    std::string_view user_id,
    std::string_view fingerprint) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "SELECT user_id, fingerprint, public_key_armored, status, created_at_ms, "
      "retired_at_ms, revoked_at_ms, handover_from_fingerprint, handover_sig_armored "
      "FROM user_gpg_keys WHERE user_id = ? AND fingerprint = ?";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageResult<UserGpgKeyRecord>::failure(
        ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  bind_text(g.stmt, 1, user_id);
  bind_text(g.stmt, 2, fingerprint);
  if (sqlite3_step(g.stmt) != SQLITE_ROW) {
    return StorageResult<UserGpgKeyRecord>::failure(
        ProtocolErrorCode::NotFound, "hosted GPG key not found");
  }
  UserGpgKeyRecord rec;
  rec.user_id = col_text(g.stmt, 0);
  rec.fingerprint = col_text(g.stmt, 1);
  rec.public_key_armored = col_text(g.stmt, 2);
  rec.status = col_text(g.stmt, 3);
  rec.created_at_ms = sqlite3_column_int64(g.stmt, 4);
  if (sqlite3_column_type(g.stmt, 5) != SQLITE_NULL) {
    rec.retired_at_ms = sqlite3_column_int64(g.stmt, 5);
  }
  if (sqlite3_column_type(g.stmt, 6) != SQLITE_NULL) {
    rec.revoked_at_ms = sqlite3_column_int64(g.stmt, 6);
  }
  rec.handover_from_fingerprint = col_text(g.stmt, 7);
  rec.handover_sig_armored = col_text(g.stmt, 8);
  return StorageResult<UserGpgKeyRecord>::success(std::move(rec));
}

// Marks all currently `active` hosted GPG keys for user_id as `retired` prior to activating a replacement.
StorageStatus SqliteTrackAStore::retire_active_user_gpg_keys(std::string_view user_id,
                                                             int64_t retired_at_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql =
      "UPDATE user_gpg_keys SET status = 'retired', retired_at_ms = ? "
      "WHERE user_id = ? AND status = 'active'";
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  sqlite3_bind_int64(g.stmt, 1, retired_at_ms);
  bind_text(g.stmt, 2, user_id);
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  return StorageStatus::success();
}

// Transitions a single hosted GPG key's lifecycle status (`revoked`, `retired`, or reactivated)
// while stamping or clearing the corresponding lifecycle timestamps; returns NotFound if missing.
StorageStatus SqliteTrackAStore::update_user_gpg_key_status(std::string_view user_id,
                                                            std::string_view fingerprint,
                                                            std::string_view status,
                                                            int64_t updated_at_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  StmtGuard g;
  const char* sql = nullptr;
  if (status == "revoked") {
    sql = "UPDATE user_gpg_keys SET status = 'revoked', revoked_at_ms = ? "
          "WHERE user_id = ? AND fingerprint = ?";
  } else if (status == "retired") {
    sql = "UPDATE user_gpg_keys SET status = 'retired', retired_at_ms = ? "
          "WHERE user_id = ? AND fingerprint = ?";
  } else {
    sql = "UPDATE user_gpg_keys SET status = ?, retired_at_ms = NULL, revoked_at_ms = NULL "
          "WHERE user_id = ? AND fingerprint = ?";
  }
  if (sqlite3_prepare_v2(db_, sql, -1, &g.stmt, nullptr) != SQLITE_OK) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  if (status == "revoked" || status == "retired") {
    sqlite3_bind_int64(g.stmt, 1, updated_at_ms);
    bind_text(g.stmt, 2, user_id);
    bind_text(g.stmt, 3, fingerprint);
  } else {
    bind_text(g.stmt, 1, status);
    bind_text(g.stmt, 2, user_id);
    bind_text(g.stmt, 3, fingerprint);
  }
  if (sqlite3_step(g.stmt) != SQLITE_DONE) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, sqlite3_errmsg(db_));
  }
  if (sqlite3_changes(db_) == 0) {
    return StorageStatus::error(ProtocolErrorCode::NotFound, "hosted GPG key not found");
  }
  return StorageStatus::success();
}

}  // namespace teleneko::server::storage

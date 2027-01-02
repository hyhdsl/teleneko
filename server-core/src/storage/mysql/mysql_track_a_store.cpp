/**
 * @file mysql_track_a_store.cpp
 * @brief Thread-safe MySQL 8.0+ / MariaDB Connector/C implementation of `ITrackAStore`.
 *
 * Architecture & Dialect Model:
 * - Single Connector/C `MYSQL*` session serialized by `std::mutex mutex_` and opened with
 *   `utf8mb4`, `CLIENT_MULTI_STATEMENTS` (for multi-statement DDL migrations), and
 *   `CLIENT_FOUND_ROWS` (so `mysql_affected_rows()` reports matched rows even on idempotent
 *   UPDATEs, enabling reliable `NotFound` detection via `exec_update_expect_found_unlocked`).
 * - Transport security: enforces `MYSQL_OPT_SSL_ENFORCE` with a TLS 1.2 / TLS 1.3 floor
 *   whenever TLS or client/CA PEM paths are configured, plus optional server certificate
 *   verification and mTLS client key/cert presentation.
 * - Connection resilience: `ensure_connected_unlocked()` probes liveness with `mysql_ping()`
 *   and auto-reconnects ONLY when `!in_transaction_`; `exec_unlocked()` and `query_unlocked()`
 *   retry once on transient disconnect errors (`CR_SERVER_GONE_ERROR = 2006`,
 *   `CR_SERVER_LOST = 2013`, `ER_CLIENT_INTERACTION_TIMEOUT = 4031`) strictly outside active
 *   transactions so a mid-transaction drop never silently commits partial state.
 * - Resource & escaping safety: every `MYSQL_RES*` handle is wrapped in `MysqlResGuard` RAII;
 *   strings are escaped via `mysql_real_escape_string` (`quote_str_unlocked`) and binary
 *   payloads use `X'...'` hex literals (`quote_blob`). `last_affected_rows_` is captured
 *   immediately after `mysql_real_query` before draining multi-statement result sets.
 * - Atomicity: multi-step writes use InnoDB transactions (`START TRANSACTION` / `FOR UPDATE` /
 *   `COMMIT` / `ROLLBACK`) for monotonic `chat_seq` allocation, inline
 *   `MerkleHashTree::compute_leaf_hash` binding, five-step recall-to-retained isolation,
 *   policy + `audit_key_history` archival, retention pruning, ownership transfer, and CAS GC.
 * - Dialect parity: implements all 22 Track A schema tables (`schema_migrations`,
 *   `server_policies`, `audit_key_history`, `users`, `devices`, `guest_leases`, `chats`,
 *   `chat_members`, `messages`, `mention_all_daily_usage`, `recall_events`,
 *   `messages_retained`, `pinned_messages`, `merkle_checkpoints`, `media_blobs`,
 *   `chat_media_refs`, `audit_logs`, `invite_tokens`, `message_reactions`, `user_blocks`,
 *   `user_gpg_keys`, `checkpoint_key_rotations`) with semantic parity to `SqliteTrackAStore`.
 * - Status invariants: every repository method returns a `[[nodiscard]]` `StorageStatus`
 *   or `StorageResult<T>` mapping constraint/state failures to typed `ProtocolErrorCode`
 *   values (`NotFound`, `Forbidden`, `TotpInvalid`, `RateLimited`, `RetentionExpiredGone`,
 *   `GuestLeaseExpired`, `InvalidIdentifier`, `InvalidSignature`).
 *
 * @security Track B ephemeral sessions (`s_<uuidv7>`) have zero database tables and are
 *           structurally absent from every schema definition and SQL query.
 */
#include "teleneko/server/storage/mysql/mysql_track_a_store.hpp"

#include <algorithm>
#include <cstring>
#include <nlohmann/json.hpp>

#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/merkle_hash_tree.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include <unordered_map>

namespace teleneko::server::storage {

namespace {

using shared::identity::ChatRole;
using shared::identity::role_to_string;
using shared::protocol::ProtocolErrorCode;

// ============================================================================
// Internal MySQL Result, Field Parsing, and Serialization Helpers
// ============================================================================

// RAII wrapper guaranteeing mysql_free_result() on all return paths.
struct MysqlResGuard {
  MYSQL_RES* res = nullptr;
  ~MysqlResGuard() {
    if (res != nullptr) mysql_free_result(res);
  }
};

// Extracts a binary-safe UTF-8 string from a MySQL result column using its byte length.
std::string field_str(MYSQL_ROW row, unsigned long* lens, int idx) {
  if (row[idx] == nullptr) return {};
  return std::string(row[idx], lens[idx]);
}

// Extracts a variable-length VARBINARY/BLOB column into a byte vector (empty if NULL or 0 bytes).
std::vector<uint8_t> field_blob(MYSQL_ROW row, unsigned long* lens, int idx) {
  if (row[idx] == nullptr || lens[idx] == 0) return {};
  const auto* p = reinterpret_cast<const uint8_t*>(row[idx]);
  return std::vector<uint8_t>(p, p + lens[idx]);
}

// Extracts a fixed-size binary column (e.g., 32-byte key/hash or 64-byte signature),
// zero-filling any trailing bytes if the stored value is shorter or NULL.
template <size_t N>
std::array<uint8_t, N> field_fixed(MYSQL_ROW row, unsigned long* lens, int idx) {
  std::array<uint8_t, N> out{};
  if (row[idx] != nullptr && lens[idx] > 0) {
    std::memcpy(out.data(), row[idx], std::min(N, static_cast<size_t>(lens[idx])));
  }
  return out;
}

// Parses a signed 64-bit integer from a MySQL text-protocol result cell (0 if NULL).
int64_t field_i64(MYSQL_ROW row, int idx) {
  return (row[idx] != nullptr) ? std::stoll(row[idx]) : 0LL;
}

// Parses an unsigned 64-bit integer from a MySQL text-protocol result cell (0 if NULL).
uint64_t field_u64(MYSQL_ROW row, int idx) {
  return (row[idx] != nullptr) ? std::stoull(row[idx]) : 0ULL;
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
// Connection Lifecycle, Escaping, Query Execution & Schema Migrations
// ============================================================================

// Opens the initial Connector/C connection; callers inspect is_connected() / last_error().
MysqlTrackAStore::MysqlTrackAStore(const MysqlConnectionConfig& cfg) : cfg_(cfg) {
  (void)connect_unlocked();
}

// Re-initializes the MYSQL* handle with utf8mb4, TLS/mTLS options, and CLIENT_MULTI_STATEMENTS |
// CLIENT_FOUND_ROWS; resets in_transaction_ to false. Caller MUST hold mutex_.
bool MysqlTrackAStore::connect_unlocked() {
  if (conn_ != nullptr) {
    mysql_close(conn_);
    conn_ = nullptr;
  }
  in_transaction_ = false;
  connect_error_.clear();

  // Initialize Connector/C handle with utf8mb4, optional mandatory TLS/mTLS, and
  // CLIENT_MULTI_STATEMENTS for applying DDL migration scripts cleanly.
  conn_ = mysql_init(nullptr);
  if (conn_ == nullptr) {
    connect_error_ = "mysql_init failed";
    return false;
  }
  mysql_options(conn_, MYSQL_SET_CHARSET_NAME, "utf8mb4");
  if (cfg_.require_tls || !cfg_.ssl_ca_pem.empty() || !cfg_.ssl_cert_pem.empty()) {
    my_bool enforce = 1;
    mysql_optionsv(conn_, MYSQL_OPT_SSL_ENFORCE, &enforce);
    // Enforce modern TLS floor (TLS 1.2 / 1.3) to block legacy TLS 1.0/1.1 downgrades.
#if defined(MARIADB_VERSION_ID)
    const char* tls_versions = "TLSv1.2,TLSv1.3";
    mysql_optionsv(conn_, MARIADB_OPT_TLS_VERSION, tls_versions);
#else
    const char* tls_versions = "TLSv1.2,TLSv1.3";
    mysql_options(conn_, MYSQL_OPT_TLS_VERSION, tls_versions);
#endif
  }
  if (!cfg_.ssl_ca_pem.empty()) {
    mysql_optionsv(conn_, MYSQL_OPT_SSL_CA, cfg_.ssl_ca_pem.c_str());
    my_bool verify = cfg_.ssl_verify_server_cert ? 1 : 0;
    mysql_optionsv(conn_, MYSQL_OPT_SSL_VERIFY_SERVER_CERT, &verify);
  }
  if (!cfg_.ssl_cert_pem.empty()) {
    mysql_optionsv(conn_, MYSQL_OPT_SSL_CERT, cfg_.ssl_cert_pem.c_str());
  }
  if (!cfg_.ssl_key_pem.empty()) {
    mysql_optionsv(conn_, MYSQL_OPT_SSL_KEY, cfg_.ssl_key_pem.c_str());
  }
  if (mysql_real_connect(conn_,
                         cfg_.host.c_str(),
                         cfg_.user.c_str(),
                         cfg_.password.c_str(),
                         cfg_.database.c_str(),
                         cfg_.port,
                         nullptr,
                         CLIENT_MULTI_STATEMENTS | CLIENT_FOUND_ROWS) == nullptr) {
    connect_error_ = mysql_error(conn_);
    mysql_close(conn_);
    conn_ = nullptr;
    return false;
  }
  return true;
}

// Checks connection health via mysql_ping() and reconnects iff outside an active transaction.
// Caller MUST hold mutex_.
bool MysqlTrackAStore::ensure_connected_unlocked() {
  if (conn_ != nullptr && mysql_ping(conn_) == 0) {
    return true;
  }
  if (in_transaction_) {
    // Never silently reconnect mid-transaction: surface the error so the caller retries cleanly.
    return false;
  }
  return connect_unlocked();
}

// Thread-safe health check / reconnect entry point used by server startup and liveness probes.
bool MysqlTrackAStore::ping_or_reconnect() {
  std::lock_guard<std::mutex> lock(mutex_);
  return ensure_connected_unlocked();
}

// Closes the Connector/C connection under mutex_ serialization.
MysqlTrackAStore::~MysqlTrackAStore() {
  std::lock_guard<std::mutex> lock(mutex_);
  if (conn_ != nullptr) {
    mysql_close(conn_);
    conn_ = nullptr;
  }
}

// Escapes and single-quotes a UTF-8 string using mysql_real_escape_string (or a safe fallback
// quote escaper if conn_ is currently disconnected); caller MUST hold mutex_.
std::string MysqlTrackAStore::quote_str_unlocked(std::string_view s) const {
  if (conn_ == nullptr) {
    std::string out;
    out.reserve(s.size() + 2);
    out.push_back('\'');
    for (char c : s) {
      if (c == '\'' || c == '\\') out.push_back('\\');
      out.push_back(c);
    }
    out.push_back('\'');
    return out;
  }
  std::string escaped(s.size() * 2 + 1, '\0');
  const unsigned long out_len =
      mysql_real_escape_string(conn_, escaped.data(), s.data(), static_cast<unsigned long>(s.size()));
  escaped.resize(out_len);
  return "'" + escaped + "'";
}

// Encodes arbitrary binary bytes as a MySQL hex literal (`X'...'`), avoiding charset or
// NUL-byte issues when binding keys, nonces, ciphertexts, and signatures.
std::string MysqlTrackAStore::quote_blob(const uint8_t* ptr, size_t len) {
  static constexpr char kHex[] = "0123456789abcdef";
  if (ptr == nullptr || len == 0) return "X''";
  std::string out;
  out.reserve(len * 2 + 3);
  out.append("X'");
  for (size_t i = 0; i < len; ++i) {
    out.push_back(kHex[(ptr[i] >> 4U) & 0x0FU]);
    out.push_back(kHex[ptr[i] & 0x0FU]);
  }
  out.push_back('\'');
  return out;
}

// Executes a non-returning statement or DDL script, updates in_transaction_ and
// last_affected_rows_, retries once on transient non-transactional disconnects (2006/2013/4031),
// and drains all multi-statement result sets. Caller MUST hold mutex_.
StorageStatus MysqlTrackAStore::exec_unlocked(const std::string& sql) {
  last_affected_rows_ = 0;
  const bool is_begin = (sql == "START TRANSACTION");
  const bool is_end = (sql == "COMMIT" || sql == "ROLLBACK");
  if (!in_transaction_ && !ensure_connected_unlocked()) {
    return StorageStatus::error(ProtocolErrorCode::InternalError,
                                connect_error_.empty() ? "MySQL connection not open" : connect_error_);
  }
  if (conn_ == nullptr) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, "MySQL connection not open");
  }
  if (mysql_real_query(conn_, sql.data(), static_cast<unsigned long>(sql.size())) != 0) {
    const unsigned int err_no = mysql_errno(conn_);
    // Retry once on transient connection drop (CR_SERVER_GONE_ERROR=2006 / CR_SERVER_LOST=2013
    // / ER_CLIENT_INTERACTION_TIMEOUT=4031) when outside an active transaction.
    if (!in_transaction_ && (err_no == 2006U || err_no == 2013U || err_no == 4031U) &&
        connect_unlocked() &&
        mysql_real_query(conn_, sql.data(), static_cast<unsigned long>(sql.size())) == 0) {
      // Recovered cleanly.
    } else {
      if (is_end) in_transaction_ = false;
      return StorageStatus::error(ProtocolErrorCode::InternalError, mysql_error(conn_));
    }
  }
  // Capture affected/matched rows BEFORE draining multi-statement result sets:
  // MariaDB Connector/C resets mysql_affected_rows(conn_) to (my_ulonglong)-1
  // once mysql_store_result() / mysql_next_result() is called.
  const my_ulonglong raw_affected = mysql_affected_rows(conn_);
  last_affected_rows_ =
      (raw_affected == static_cast<my_ulonglong>(-1)) ? 0U : static_cast<uint64_t>(raw_affected);
  // Drain any multi-statement result sets cleanly.
  do {
    if (MYSQL_RES* r = mysql_store_result(conn_); r != nullptr) {
      mysql_free_result(r);
    }
  } while (mysql_next_result(conn_) == 0);
  if (is_begin) in_transaction_ = true;
  if (is_end) in_transaction_ = false;
  return StorageStatus::success();
}

// Executes a SELECT query (caller immediately consumes mysql_store_result(conn_)), retrying once
// on transient non-transactional disconnects (2006/2013/4031). Caller MUST hold mutex_.
StorageStatus MysqlTrackAStore::query_unlocked(const std::string& sql) {
  if (!in_transaction_ && !ensure_connected_unlocked()) {
    return StorageStatus::error(ProtocolErrorCode::InternalError,
                                connect_error_.empty() ? "MySQL connection not open" : connect_error_);
  }
  if (conn_ == nullptr) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, "MySQL connection not open");
  }
  if (mysql_real_query(conn_, sql.data(), static_cast<unsigned long>(sql.size())) != 0) {
    const unsigned int err_no = mysql_errno(conn_);
    if (!in_transaction_ && (err_no == 2006U || err_no == 2013U || err_no == 4031U) &&
        connect_unlocked() &&
        mysql_real_query(conn_, sql.data(), static_cast<unsigned long>(sql.size())) == 0) {
      return StorageStatus::success();
    }
    return StorageStatus::error(ProtocolErrorCode::InternalError, mysql_error(conn_));
  }
  return StorageStatus::success();
}

// Helper for UPDATE statements that must match an existing row (relies on CLIENT_FOUND_ROWS
// so idempotent same-value updates still report last_affected_rows_ >= 1). Caller MUST hold mutex_.
StorageStatus MysqlTrackAStore::exec_update_expect_found_unlocked(const std::string& sql,
                                                                  const char* not_found_msg) {
  auto st = exec_unlocked(sql);
  if (!st.ok()) return st;
  if (last_affected_rows_ == 0) {
    return StorageStatus::error(ProtocolErrorCode::NotFound, not_found_msg);
  }
  return StorageStatus::success();
}

// Applies an unversioned multi-statement DDL/DML migration script under mutex_ serialization.
StorageStatus MysqlTrackAStore::apply_migrations(std::string_view migration_sql) {
  std::lock_guard<std::mutex> lock(mutex_);
  return exec_unlocked(std::string(migration_sql));
}

// Idempotently applies a named schema migration and verifies its SHA-256 digest against
// schema_migrations; rejects tampered or drifted scripts with InvalidSignature.
StorageStatus MysqlTrackAStore::apply_versioned_migration(std::string_view version,
                                                          std::string_view migration_sql,
                                                          int64_t applied_at_ms) {
  if (version.empty() || version.size() > 64U) {
    return StorageStatus::error(ProtocolErrorCode::InvalidIdentifier,
                                "migration version must be 1..64 characters");
  }
  const std::string checksum = shared::crypto::sha256_hex(std::span<const uint8_t>(
      reinterpret_cast<const uint8_t*>(migration_sql.data()), migration_sql.size()));

  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, "not connected");
  }
  if (auto st = exec_unlocked(
          "CREATE TABLE IF NOT EXISTS schema_migrations ("
          "  version VARCHAR(64) PRIMARY KEY,"
          "  checksum_sha256 CHAR(64) NOT NULL,"
          "  applied_at_ms BIGINT NOT NULL"
          ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin");
      !st.ok()) {
    return st;
  }

  const std::string check_sql =
      "SELECT checksum_sha256 FROM schema_migrations WHERE version=" + quote_str_unlocked(version);
  if (mysql_real_query(conn_, check_sql.data(), static_cast<unsigned long>(check_sql.size())) != 0) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, mysql_error(conn_));
  }
  {
    MysqlResGuard g{mysql_store_result(conn_)};
    if (MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr; row != nullptr) {
      auto* lens = mysql_fetch_lengths(g.res);
      const std::string existing = field_str(row, lens, 0);
      if (existing != checksum) {
        return StorageStatus::error(ProtocolErrorCode::InvalidSignature,
                                    "schema migration checksum mismatch for version: " +
                                        std::string(version));
      }
      return StorageStatus::success();
    }
  }

  if (auto st = exec_unlocked(std::string(migration_sql)); !st.ok()) {
    return st;
  }
  return exec_unlocked(
      "INSERT INTO schema_migrations (version, checksum_sha256, applied_at_ms) VALUES (" +
      quote_str_unlocked(version) + "," + quote_str_unlocked(checksum) + "," +
      std::to_string(applied_at_ms) + ")");
}

// ============================================================================
// Server Policy & Audit Key History
// ============================================================================

// Reads the singleton server policy row (policy_id = 1); returns NotFound if uninitialized.
StorageResult<ServerPolicyRecord> MysqlTrackAStore::get_policy() {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageResult<ServerPolicyRecord>::failure(ProtocolErrorCode::InternalError, "not connected");
  }
  const std::string sql =
      "SELECT guest_enabled, guest_ttl_sec, default_retention_days, max_retention_days, "
      "active_audit_key_version, active_tak_pub, updated_at_ms, mention_all_daily_limit, "
      "self_recall_window_sec, audit_policy_mode, audit_auditors_json, audit_retention_days "
      "FROM server_policies WHERE policy_id=1";
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<ServerPolicyRecord>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr;
  if (!row) {
    return StorageResult<ServerPolicyRecord>::failure(ProtocolErrorCode::NotFound, "policy not initialized");
  }
  auto* lens = mysql_fetch_lengths(g.res);
  ServerPolicyRecord p;
  p.guest_enabled = field_i64(row, 0) != 0;
  p.guest_ttl_sec = static_cast<uint32_t>(field_u64(row, 1));
  p.default_retention_days = static_cast<uint32_t>(field_u64(row, 2));
  p.max_retention_days = static_cast<uint32_t>(field_u64(row, 3));
  p.active_audit_key_version = static_cast<uint32_t>(field_u64(row, 4));
  p.active_tak_pub = field_fixed<32>(row, lens, 5);
  p.updated_at_ms = field_i64(row, 6);
  p.mention_all_daily_limit = static_cast<uint32_t>(field_u64(row, 7));
  p.self_recall_window_sec = static_cast<uint32_t>(field_u64(row, 8));
  p.audit_policy_mode =
      shared::crypto::parse_audit_policy_mode(field_str(row, lens, 9))
          .value_or(shared::crypto::AuditPolicyMode::Single);
  p.active_audit_auditors = deserialize_auditors_json(field_str(row, lens, 10));
  p.audit_retention_days = static_cast<uint32_t>(field_u64(row, 11));
  return StorageResult<ServerPolicyRecord>::success(std::move(p));
}

// Atomically upserts singleton server_policies (policy_id = 1), retires prior active
// audit_key_history versions, and archives the active TAK roster snapshot in one transaction.
StorageStatus MysqlTrackAStore::upsert_policy(const ServerPolicyRecord& p) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (auto st = exec_unlocked("START TRANSACTION"); !st.ok()) {
    return st;
  }
  const std::string mode_str(shared::crypto::audit_policy_mode_to_string(p.audit_policy_mode));
  const std::string auditors_json = serialize_auditors_json(p.active_audit_auditors);
  const std::string sql =
      "INSERT INTO server_policies (policy_id, guest_enabled, guest_ttl_sec, default_retention_days, "
      "max_retention_days, active_audit_key_version, active_tak_pub, updated_at_ms, "
      "mention_all_daily_limit, self_recall_window_sec, audit_policy_mode, audit_auditors_json, "
      "audit_retention_days) VALUES (1," +
      std::to_string(p.guest_enabled ? 1 : 0) + "," + std::to_string(p.guest_ttl_sec) + "," +
      std::to_string(p.default_retention_days) + "," + std::to_string(p.max_retention_days) + "," +
      std::to_string(p.active_audit_key_version) + "," +
      quote_blob(p.active_tak_pub.data(), p.active_tak_pub.size()) + "," +
      std::to_string(p.updated_at_ms) + "," + std::to_string(p.mention_all_daily_limit) + "," +
      std::to_string(p.self_recall_window_sec) + "," +
      quote_str_unlocked(mode_str) + "," + quote_str_unlocked(auditors_json) + "," +
      std::to_string(p.audit_retention_days) +
      ") ON DUPLICATE KEY UPDATE guest_enabled=VALUES(guest_enabled), guest_ttl_sec=VALUES(guest_ttl_sec), "
      "default_retention_days=VALUES(default_retention_days), max_retention_days=VALUES(max_retention_days), "
      "active_audit_key_version=VALUES(active_audit_key_version), active_tak_pub=VALUES(active_tak_pub), "
      "updated_at_ms=VALUES(updated_at_ms), mention_all_daily_limit=VALUES(mention_all_daily_limit), "
      "self_recall_window_sec=VALUES(self_recall_window_sec), "
      "audit_policy_mode=VALUES(audit_policy_mode), audit_auditors_json=VALUES(audit_auditors_json), "
      "audit_retention_days=VALUES(audit_retention_days)";
  if (auto st = exec_unlocked(sql); !st.ok()) {
    (void)exec_unlocked("ROLLBACK");
    return st;
  }

  // Auto-archive active audit key version snapshot into audit_key_history (KEY-5).
  const auto eff = p.effective_audit_policy();
  const std::string eff_mode(shared::crypto::audit_policy_mode_to_string(eff.mode));
  const std::string eff_auditors_json = serialize_auditors_json(eff.auditors);
  if (auto st = exec_unlocked(
          "UPDATE audit_key_history SET retired_at_ms=" + std::to_string(p.updated_at_ms) +
          " WHERE audit_key_version <> " + std::to_string(p.active_audit_key_version) +
          " AND retired_at_ms IS NULL");
      !st.ok()) {
    (void)exec_unlocked("ROLLBACK");
    return st;
  }
  const std::string hist_sql =
      "INSERT INTO audit_key_history (audit_key_version, mode, auditors_json, activated_at_ms, retired_at_ms) VALUES (" +
      std::to_string(p.active_audit_key_version) + "," + quote_str_unlocked(eff_mode) + "," +
      quote_str_unlocked(eff_auditors_json) + "," + std::to_string(p.updated_at_ms) +
      ",NULL) ON DUPLICATE KEY UPDATE mode=VALUES(mode), auditors_json=VALUES(auditors_json), retired_at_ms=NULL";
  if (auto st = exec_unlocked(hist_sql); !st.ok()) {
    (void)exec_unlocked("ROLLBACK");
    return st;
  }
  if (auto cst = exec_unlocked("COMMIT"); !cst.ok()) {
    (void)exec_unlocked("ROLLBACK");
    return cst;
  }
  return StorageStatus::success();
}

// Upserts an explicit audit key version snapshot into audit_key_history for offline audit replay.
StorageStatus MysqlTrackAStore::record_audit_key_history(const AuditKeyHistoryRecord& rec) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, "not connected");
  }
  const std::string mode_str(shared::crypto::audit_policy_mode_to_string(rec.mode));
  const std::string auditors_json = serialize_auditors_json(rec.auditors);
  const std::string sql =
      "INSERT INTO audit_key_history (audit_key_version, mode, auditors_json, activated_at_ms, retired_at_ms) VALUES (" +
      std::to_string(rec.audit_key_version) + "," + quote_str_unlocked(mode_str) + "," +
      quote_str_unlocked(auditors_json) + "," + std::to_string(rec.activated_at_ms) + "," +
      (rec.retired_at_ms.has_value() ? std::to_string(*rec.retired_at_ms) : "NULL") +
      ") ON DUPLICATE KEY UPDATE mode=VALUES(mode), auditors_json=VALUES(auditors_json), "
      "activated_at_ms=VALUES(activated_at_ms), retired_at_ms=VALUES(retired_at_ms)";
  return exec_unlocked(sql);
}

// Looks up a historical TAK key version by audit_key_version (returns NotFound if absent).
StorageResult<AuditKeyHistoryRecord> MysqlTrackAStore::find_audit_key_history(
    uint32_t audit_key_version) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageResult<AuditKeyHistoryRecord>::failure(ProtocolErrorCode::InternalError,
                                                         "not connected");
  }
  const std::string sql =
      "SELECT audit_key_version, mode, auditors_json, activated_at_ms, retired_at_ms "
      "FROM audit_key_history WHERE audit_key_version=" +
      std::to_string(audit_key_version);
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<AuditKeyHistoryRecord>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr;
  if (!row) {
    return StorageResult<AuditKeyHistoryRecord>::failure(ProtocolErrorCode::NotFound,
                                                         "audit key history version not found");
  }
  auto* lens = mysql_fetch_lengths(g.res);
  AuditKeyHistoryRecord r;
  r.audit_key_version = static_cast<uint32_t>(field_u64(row, 0));
  r.mode = shared::crypto::parse_audit_policy_mode(field_str(row, lens, 1))
               .value_or(shared::crypto::AuditPolicyMode::Single);
  r.auditors = deserialize_auditors_json(field_str(row, lens, 2));
  r.activated_at_ms = field_i64(row, 3);
  if (row[4] != nullptr) r.retired_at_ms = field_i64(row, 4);
  return StorageResult<AuditKeyHistoryRecord>::success(std::move(r));
}

// Lists all recorded audit key versions in ascending version order for audit verification.
StorageResult<std::vector<AuditKeyHistoryRecord>> MysqlTrackAStore::list_audit_key_history() {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageResult<std::vector<AuditKeyHistoryRecord>>::failure(
        ProtocolErrorCode::InternalError, "not connected");
  }
  const std::string sql =
      "SELECT audit_key_version, mode, auditors_json, activated_at_ms, retired_at_ms "
      "FROM audit_key_history ORDER BY audit_key_version ASC";
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<std::vector<AuditKeyHistoryRecord>>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  std::vector<AuditKeyHistoryRecord> out;
  while (MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr) {
    auto* lens = mysql_fetch_lengths(g.res);
    AuditKeyHistoryRecord r;
    r.audit_key_version = static_cast<uint32_t>(field_u64(row, 0));
    r.mode = shared::crypto::parse_audit_policy_mode(field_str(row, lens, 1))
                 .value_or(shared::crypto::AuditPolicyMode::Single);
    r.auditors = deserialize_auditors_json(field_str(row, lens, 2));
    r.activated_at_ms = field_i64(row, 3);
    if (row[4] != nullptr) r.retired_at_ms = field_i64(row, 4);
    out.push_back(std::move(r));
  }
  return StorageResult<std::vector<AuditKeyHistoryRecord>>::success(std::move(out));
}

// ============================================================================
// Users, TOTP Replay Protection & Recovery Codes
// ============================================================================

// Inserts a new user account row; empty totp_secret_enc is stored as SQL NULL and empty
// dm_policy defaults to "everyone".
StorageStatus MysqlTrackAStore::create_user(const UserRecord& u) {
  std::lock_guard<std::mutex> lock(mutex_);
  const std::string_view dm_pol = u.dm_policy.empty() ? std::string_view("everyone") : u.dm_policy;
  const std::string sql =
      "INSERT INTO users (user_id, username, password_hash, identity_ed25519_pub, totp_secret_enc, "
      "totp_enabled, totp_last_step, recovery_codes_hash_json, status, created_at_ms, "
      "display_name, avatar_sha256, bio, dm_policy) VALUES (" +
      quote_str_unlocked(u.user_id) + "," + quote_str_unlocked(u.username) + "," +
      quote_str_unlocked(u.password_hash) + "," +
      quote_blob(u.identity_ed25519_pub.data(), u.identity_ed25519_pub.size()) + "," +
      (u.totp_secret_enc.empty() ? "NULL" : quote_blob(u.totp_secret_enc.data(), u.totp_secret_enc.size())) + "," +
      std::to_string(u.totp_enabled ? 1 : 0) + "," + std::to_string(u.totp_last_step) + "," +
      quote_str_unlocked(u.recovery_codes_hash_json) + "," + quote_str_unlocked(u.status) + "," +
      std::to_string(u.created_at_ms) + "," + quote_str_unlocked(u.display_name) + "," +
      quote_str_unlocked(u.avatar_sha256) + "," + quote_str_unlocked(u.bio) + "," +
      quote_str_unlocked(dm_pol) + ")";
  return exec_unlocked(sql);
}

// Fetches a complete user record (including profile and hosted GPG summary) by user_id.
StorageResult<UserRecord> MysqlTrackAStore::find_user_by_id(std::string_view user_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) return StorageResult<UserRecord>::failure(ProtocolErrorCode::InternalError, "not connected");
  const std::string sql =
      "SELECT user_id, username, password_hash, identity_ed25519_pub, totp_secret_enc, totp_enabled, "
      "totp_last_step, recovery_codes_hash_json, status, created_at_ms, display_name, avatar_sha256, "
      "bio, gpg_key_fingerprint, COALESCE(gpg_public_key_armored, ''), dm_policy "
      "FROM users WHERE user_id=" +
      quote_str_unlocked(user_id);
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<UserRecord>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr;
  if (!row) return StorageResult<UserRecord>::failure(ProtocolErrorCode::NotFound, "user not found");
  auto* lens = mysql_fetch_lengths(g.res);
  UserRecord u;
  u.user_id = field_str(row, lens, 0);
  u.username = field_str(row, lens, 1);
  u.password_hash = field_str(row, lens, 2);
  u.identity_ed25519_pub = field_fixed<32>(row, lens, 3);
  u.totp_secret_enc = field_blob(row, lens, 4);
  u.totp_enabled = field_i64(row, 5) != 0;
  u.totp_last_step = field_i64(row, 6);
  u.recovery_codes_hash_json = field_str(row, lens, 7);
  u.status = field_str(row, lens, 8);
  u.created_at_ms = field_i64(row, 9);
  u.display_name = field_str(row, lens, 10);
  u.avatar_sha256 = field_str(row, lens, 11);
  u.bio = field_str(row, lens, 12);
  u.gpg_key_fingerprint = field_str(row, lens, 13);
  u.gpg_public_key_armored = field_str(row, lens, 14);
  u.dm_policy = field_str(row, lens, 15);
  return StorageResult<UserRecord>::success(std::move(u));
}

// Fetches a complete user record by unique username for authentication and lookup flows.
StorageResult<UserRecord> MysqlTrackAStore::find_user_by_username(std::string_view username) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) return StorageResult<UserRecord>::failure(ProtocolErrorCode::InternalError, "not connected");
  const std::string sql =
      "SELECT user_id, username, password_hash, identity_ed25519_pub, totp_secret_enc, totp_enabled, "
      "totp_last_step, recovery_codes_hash_json, status, created_at_ms, display_name, avatar_sha256, "
      "bio, gpg_key_fingerprint, COALESCE(gpg_public_key_armored, ''), dm_policy "
      "FROM users WHERE username=" +
      quote_str_unlocked(username);
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<UserRecord>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr;
  if (!row) return StorageResult<UserRecord>::failure(ProtocolErrorCode::NotFound, "user not found");
  auto* lens = mysql_fetch_lengths(g.res);
  UserRecord u;
  u.user_id = field_str(row, lens, 0);
  u.username = field_str(row, lens, 1);
  u.password_hash = field_str(row, lens, 2);
  u.identity_ed25519_pub = field_fixed<32>(row, lens, 3);
  u.totp_secret_enc = field_blob(row, lens, 4);
  u.totp_enabled = field_i64(row, 5) != 0;
  u.totp_last_step = field_i64(row, 6);
  u.recovery_codes_hash_json = field_str(row, lens, 7);
  u.status = field_str(row, lens, 8);
  u.created_at_ms = field_i64(row, 9);
  u.display_name = field_str(row, lens, 10);
  u.avatar_sha256 = field_str(row, lens, 11);
  u.bio = field_str(row, lens, 12);
  u.gpg_key_fingerprint = field_str(row, lens, 13);
  u.gpg_public_key_armored = field_str(row, lens, 14);
  u.dm_policy = field_str(row, lens, 15);
  return StorageResult<UserRecord>::success(std::move(u));
}

// Atomically advances totp_last_step via `WHERE totp_last_step < last_step` to prevent TOTP
// replay within the same 30-second window (returns TotpInvalid if already consumed or missing).
StorageStatus MysqlTrackAStore::update_user_totp_step(std::string_view user_id, int64_t last_step) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto st = exec_unlocked(
      "UPDATE users SET totp_last_step=" + std::to_string(last_step) +
      " WHERE user_id=" + quote_str_unlocked(user_id) +
      " AND totp_last_step < " + std::to_string(last_step));
  if (!st.ok()) {
    return st;
  }
  if (last_affected_rows_ != 1U) {
    return StorageStatus::error(ProtocolErrorCode::TotpInvalid,
                                "TOTP step already consumed or user not found");
  }
  return StorageStatus::success();
}

// Persists encrypted TOTP secret, enabled flag, initial/reset step watermark, and hashed
// recovery codes JSON; returns NotFound if user_id is missing.
StorageStatus MysqlTrackAStore::update_user_totp_config(
    std::string_view user_id,
    const std::vector<uint8_t>& totp_secret_enc,
    bool totp_enabled,
    int64_t totp_last_step,
    std::string_view recovery_codes_hash_json) {
  std::lock_guard<std::mutex> lock(mutex_);
  const std::string sec_sql =
      totp_secret_enc.empty() ? "NULL" : quote_blob(totp_secret_enc.data(), totp_secret_enc.size());
  return exec_update_expect_found_unlocked(
      "UPDATE users SET totp_secret_enc=" + sec_sql +
          ", totp_enabled=" + std::string(totp_enabled ? "1" : "0") +
          ", totp_last_step=" + std::to_string(totp_last_step) +
          ", recovery_codes_hash_json=" + quote_str_unlocked(recovery_codes_hash_json) +
          " WHERE user_id=" + quote_str_unlocked(user_id),
      "user not found");
}

// Returns the most recently created user accounts up to limit for administrative inspection.
StorageResult<std::vector<UserRecord>> MysqlTrackAStore::list_users(uint32_t limit) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageResult<std::vector<UserRecord>>::failure(
        ProtocolErrorCode::InternalError, "not connected");
  }
  const std::string sql =
      "SELECT user_id, username, password_hash, identity_ed25519_pub, totp_secret_enc, "
      "totp_enabled, totp_last_step, recovery_codes_hash_json, status, created_at_ms, dm_policy "
      "FROM users ORDER BY created_at_ms DESC LIMIT " + std::to_string(limit);
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<std::vector<UserRecord>>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  std::vector<UserRecord> users;
  MYSQL_ROW row = nullptr;
  while (g.res && (row = mysql_fetch_row(g.res)) != nullptr) {
    auto* lens = mysql_fetch_lengths(g.res);
    UserRecord u;
    u.user_id = field_str(row, lens, 0);
    u.username = field_str(row, lens, 1);
    u.password_hash = field_str(row, lens, 2);
    auto pk = field_blob(row, lens, 3);
    if (pk.size() == 32) std::copy(pk.begin(), pk.end(), u.identity_ed25519_pub.begin());
    u.totp_secret_enc = field_blob(row, lens, 4);
    u.totp_enabled = field_i64(row, 5) != 0;
    u.totp_last_step = field_i64(row, 6);
    u.recovery_codes_hash_json = field_str(row, lens, 7);
    u.status = field_str(row, lens, 8);
    u.created_at_ms = field_i64(row, 9);
    u.dm_policy = field_str(row, lens, 10);
    users.push_back(std::move(u));
  }
  return StorageResult<std::vector<UserRecord>>::success(std::move(users));
}

// Updates a user's account lifecycle status (e.g., active/disabled); returns NotFound if missing.
StorageStatus MysqlTrackAStore::update_user_status(std::string_view user_id,
                                                   std::string_view status) {
  std::lock_guard<std::mutex> lock(mutex_);
  return exec_update_expect_found_unlocked(
      "UPDATE users SET status=" + quote_str_unlocked(status) +
          " WHERE user_id=" + quote_str_unlocked(user_id),
      "user not found");
}

// Replaces a user's Argon2id password hash; returns NotFound if user_id does not exist.
StorageStatus MysqlTrackAStore::update_user_password_hash(std::string_view user_id,
                                                          std::string_view new_password_hash) {
  std::lock_guard<std::mutex> lock(mutex_);
  return exec_update_expect_found_unlocked(
      "UPDATE users SET password_hash=" + quote_str_unlocked(new_password_hash) +
          " WHERE user_id=" + quote_str_unlocked(user_id),
      "user not found");
}

// Unconditionally replaces the hashed recovery_codes_hash_json payload (e.g., on regeneration).
StorageStatus MysqlTrackAStore::update_user_recovery_codes_json(
    std::string_view user_id,
    std::string_view recovery_codes_hash_json) {
  std::lock_guard<std::mutex> lock(mutex_);
  return exec_unlocked("UPDATE users SET recovery_codes_hash_json=" +
                       quote_str_unlocked(recovery_codes_hash_json) +
                       " WHERE user_id=" + quote_str_unlocked(user_id));
}

// Compare-and-swap update for single-use recovery code consumption using `CAST(... AS JSON)`
// for canonical MySQL JSON equality; blocks concurrent double-spend with TotpInvalid.
StorageStatus MysqlTrackAStore::compare_and_swap_user_recovery_codes_json(
    std::string_view user_id,
    std::string_view expected_old_json,
    std::string_view new_json) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto st = exec_unlocked(
      "UPDATE users SET recovery_codes_hash_json=" + quote_str_unlocked(new_json) +
      " WHERE user_id=" + quote_str_unlocked(user_id) +
      " AND recovery_codes_hash_json = CAST(" + quote_str_unlocked(expected_old_json) +
      " AS JSON)");
  if (!st.ok()) {
    return st;
  }
  if (last_affected_rows_ != 1U) {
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
StorageStatus MysqlTrackAStore::register_device(const DeviceRecord& d) {
  std::lock_guard<std::mutex> lock(mutex_);
  const std::string end_sig =
      d.endorsement_sig.empty()
          ? "NULL"
          : quote_blob(d.endorsement_sig.data(), d.endorsement_sig.size());
  const std::string sql =
      "INSERT INTO devices (device_id, user_id, device_name, sign_ed25519_pub, dh_x25519_pub, "
      "revoked_at_ms, last_seen_ms, created_at_ms, endorsed_by_device_id, endorsement_sig, "
      "endorsed_at_ms) VALUES (" +
      quote_str_unlocked(d.device_id) + "," + quote_str_unlocked(d.user_id) + "," +
      quote_str_unlocked(d.device_name) + "," +
      quote_blob(d.sign_ed25519_pub.data(), d.sign_ed25519_pub.size()) + "," +
      quote_blob(d.dh_x25519_pub.data(), d.dh_x25519_pub.size()) + ",NULL," +
      std::to_string(d.last_seen_ms) + "," + std::to_string(d.created_at_ms) + "," +
      quote_str_unlocked(d.endorsed_by_device_id) + "," + end_sig + "," +
      std::to_string(d.endorsed_at_ms) + ")";
  return exec_unlocked(sql);
}

// Soft-revokes a device by stamping revoked_at_ms so future key wraps and auth exclude it.
StorageStatus MysqlTrackAStore::revoke_device(std::string_view device_id, int64_t revoked_at_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  return exec_unlocked("UPDATE devices SET revoked_at_ms=" + std::to_string(revoked_at_ms) +
                       " WHERE device_id=" + quote_str_unlocked(device_id));
}

// Records an existing trusted device's endorsement signature onto an active target device
// belonging to the same user; rejects missing or already-revoked devices with NotFound.
StorageStatus MysqlTrackAStore::set_device_endorsement(std::string_view user_id,
                                                       std::string_view target_device_id,
                                                       std::string_view endorsed_by_device_id,
                                                       std::span<const uint8_t> endorsement_sig,
                                                       int64_t endorsed_at_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  const std::string end_sig =
      endorsement_sig.empty()
          ? "NULL"
          : quote_blob(endorsement_sig.data(), endorsement_sig.size());
  const std::string sql =
      "UPDATE devices SET endorsed_by_device_id=" + quote_str_unlocked(endorsed_by_device_id) +
      ", endorsement_sig=" + end_sig + ", endorsed_at_ms=" + std::to_string(endorsed_at_ms) +
      " WHERE user_id=" + quote_str_unlocked(user_id) +
      " AND device_id=" + quote_str_unlocked(target_device_id) + " AND revoked_at_ms IS NULL";
  auto st = exec_unlocked(sql);
  if (!st.ok()) return st;
  if (last_affected_rows_ == 0U) {
    return StorageStatus::error(ProtocolErrorCode::NotFound, "active target device not found");
  }
  return StorageStatus::success();
}

// Lists all non-revoked (`revoked_at_ms IS NULL`) devices for user_id (used for key wrapping).
StorageResult<std::vector<DeviceRecord>> MysqlTrackAStore::list_active_devices(std::string_view user_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) return StorageResult<std::vector<DeviceRecord>>::failure(ProtocolErrorCode::InternalError, "not connected");
  const std::string sql =
      "SELECT device_id, user_id, device_name, sign_ed25519_pub, dh_x25519_pub, last_seen_ms, "
      "created_at_ms, endorsed_by_device_id, endorsement_sig, endorsed_at_ms "
      "FROM devices WHERE user_id=" + quote_str_unlocked(user_id) + " AND revoked_at_ms IS NULL";
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<std::vector<DeviceRecord>>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  std::vector<DeviceRecord> out;
  while (MYSQL_ROW row = mysql_fetch_row(g.res)) {
    auto* lens = mysql_fetch_lengths(g.res);
    DeviceRecord d;
    d.device_id = field_str(row, lens, 0);
    d.user_id = field_str(row, lens, 1);
    d.device_name = field_str(row, lens, 2);
    d.sign_ed25519_pub = field_fixed<32>(row, lens, 3);
    d.dh_x25519_pub = field_fixed<32>(row, lens, 4);
    d.last_seen_ms = field_i64(row, 5);
    d.created_at_ms = field_i64(row, 6);
    d.endorsed_by_device_id = field_str(row, lens, 7);
    if (row[8] != nullptr && lens[8] > 0) {
      d.endorsement_sig = field_blob(row, lens, 8);
    }
    d.endorsed_at_ms = field_i64(row, 9);
    out.push_back(std::move(d));
  }
  return StorageResult<std::vector<DeviceRecord>>::success(std::move(out));
}

// Lists both active and revoked devices for user_id (used for device audit/history views).
StorageResult<std::vector<DeviceRecord>> MysqlTrackAStore::list_all_devices(std::string_view user_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) return StorageResult<std::vector<DeviceRecord>>::failure(ProtocolErrorCode::InternalError, "not connected");
  const std::string sql =
      "SELECT device_id, user_id, device_name, sign_ed25519_pub, dh_x25519_pub, "
      "revoked_at_ms, last_seen_ms, created_at_ms, endorsed_by_device_id, endorsement_sig, "
      "endorsed_at_ms FROM devices WHERE user_id=" + quote_str_unlocked(user_id);
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<std::vector<DeviceRecord>>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  std::vector<DeviceRecord> out;
  while (MYSQL_ROW row = mysql_fetch_row(g.res)) {
    auto* lens = mysql_fetch_lengths(g.res);
    DeviceRecord d;
    d.device_id = field_str(row, lens, 0);
    d.user_id = field_str(row, lens, 1);
    d.device_name = field_str(row, lens, 2);
    d.sign_ed25519_pub = field_fixed<32>(row, lens, 3);
    d.dh_x25519_pub = field_fixed<32>(row, lens, 4);
    if (row[5] != nullptr) {
      d.revoked_at_ms = field_i64(row, 5);
    }
    d.last_seen_ms = field_i64(row, 6);
    d.created_at_ms = field_i64(row, 7);
    d.endorsed_by_device_id = field_str(row, lens, 8);
    if (row[9] != nullptr && lens[9] > 0) {
      d.endorsement_sig = field_blob(row, lens, 9);
    }
    d.endorsed_at_ms = field_i64(row, 10);
    out.push_back(std::move(d));
  }
  return StorageResult<std::vector<DeviceRecord>>::success(std::move(out));
}

// ============================================================================
// Guest Leases
// ============================================================================

// Creates or extends a temporary guest lease; COALESCE preserves an existing ephemeral
// X25519 key if a lease renewal omits it.
StorageStatus MysqlTrackAStore::upsert_guest_lease(const GuestLeaseRecord& gl) {
  std::lock_guard<std::mutex> lock(mutex_);
  const std::string x_pub = gl.ephemeral_x25519_pub.has_value()
                                ? quote_blob(gl.ephemeral_x25519_pub->data(),
                                             gl.ephemeral_x25519_pub->size())
                                : "NULL";
  const std::string sql =
      "INSERT INTO guest_leases (guest_id, display_name, ephemeral_ed25519_pub, "
      "ephemeral_x25519_pub, issued_at_ms, expires_at_ms, revoked_at_ms) VALUES (" +
      quote_str_unlocked(gl.guest_id) + "," + quote_str_unlocked(gl.display_name) + "," +
      quote_blob(gl.ephemeral_ed25519_pub.data(), gl.ephemeral_ed25519_pub.size()) + "," +
      x_pub + "," + std::to_string(gl.issued_at_ms) + "," + std::to_string(gl.expires_at_ms) +
      ",NULL) ON DUPLICATE KEY UPDATE expires_at_ms=VALUES(expires_at_ms), "
      "ephemeral_x25519_pub=COALESCE(VALUES(ephemeral_x25519_pub), ephemeral_x25519_pub)";
  return exec_unlocked(sql);
}

// Resolves a guest lease only if unrevoked and strictly unexpired (`expires_at_ms > now_ms`),
// otherwise returns GuestLeaseExpired.
StorageResult<GuestLeaseRecord> MysqlTrackAStore::find_valid_guest(std::string_view guest_id, int64_t now_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) return StorageResult<GuestLeaseRecord>::failure(ProtocolErrorCode::InternalError, "not connected");
  const std::string sql =
      "SELECT guest_id, display_name, ephemeral_ed25519_pub, ephemeral_x25519_pub, "
      "issued_at_ms, expires_at_ms "
      "FROM guest_leases WHERE guest_id=" + quote_str_unlocked(guest_id) +
      " AND revoked_at_ms IS NULL AND expires_at_ms > " + std::to_string(now_ms);
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<GuestLeaseRecord>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr;
  if (!row) return StorageResult<GuestLeaseRecord>::failure(ProtocolErrorCode::GuestLeaseExpired, "guest expired");
  auto* lens = mysql_fetch_lengths(g.res);
  GuestLeaseRecord r;
  r.guest_id = field_str(row, lens, 0);
  r.display_name = field_str(row, lens, 1);
  r.ephemeral_ed25519_pub = field_fixed<32>(row, lens, 2);
  if (row[3] != nullptr && lens[3] == 32) {
    r.ephemeral_x25519_pub = field_fixed<32>(row, lens, 3);
  }
  r.issued_at_ms = field_i64(row, 4);
  r.expires_at_ms = field_i64(row, 5);
  return StorageResult<GuestLeaseRecord>::success(std::move(r));
}

// Lists guest leases (either active-only or including expired/revoked) newest-first up to limit.
StorageResult<std::vector<GuestLeaseRecord>> MysqlTrackAStore::list_guest_leases(
    bool include_expired,
    int64_t now_ms,
    uint32_t limit) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageResult<std::vector<GuestLeaseRecord>>::failure(ProtocolErrorCode::InternalError,
                                                                 "not connected");
  }
  const std::string sql =
      std::string("SELECT guest_id, display_name, ephemeral_ed25519_pub, ephemeral_x25519_pub, "
                  "issued_at_ms, expires_at_ms, revoked_at_ms FROM guest_leases ") +
      (include_expired ? "" : ("WHERE revoked_at_ms IS NULL AND expires_at_ms > " + std::to_string(now_ms) + " ")) +
      "ORDER BY issued_at_ms DESC, guest_id DESC LIMIT " + std::to_string(limit);
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<std::vector<GuestLeaseRecord>>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  std::vector<GuestLeaseRecord> out;
  while (MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr) {
    auto* lens = mysql_fetch_lengths(g.res);
    GuestLeaseRecord r;
    r.guest_id = field_str(row, lens, 0);
    r.display_name = field_str(row, lens, 1);
    r.ephemeral_ed25519_pub = field_fixed<32>(row, lens, 2);
    if (row[3] != nullptr && lens[3] == 32) {
      r.ephemeral_x25519_pub = field_fixed<32>(row, lens, 3);
    }
    r.issued_at_ms = field_i64(row, 4);
    r.expires_at_ms = field_i64(row, 5);
    if (row[6] != nullptr) {
      r.revoked_at_ms = field_i64(row, 6);
    }
    out.push_back(std::move(r));
  }
  return StorageResult<std::vector<GuestLeaseRecord>>::success(std::move(out));
}

// Atomically revokes a guest lease (preserving first revocation timestamp via COALESCE) and
// evicts the guest from all active chat_members rows while scrubbing wrapped epoch keys.
StorageStatus MysqlTrackAStore::revoke_guest_lease(std::string_view guest_id,
                                                   int64_t revoked_at_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (auto st = exec_unlocked("START TRANSACTION"); !st.ok()) {
    return st;
  }
  const std::string upd_guest =
      "UPDATE guest_leases SET revoked_at_ms=COALESCE(revoked_at_ms," +
      std::to_string(revoked_at_ms) + ") WHERE guest_id=" + quote_str_unlocked(guest_id);
  if (auto st = exec_unlocked(upd_guest); !st.ok()) {
    (void)exec_unlocked("ROLLBACK");
    return st;
  }
  if (last_affected_rows_ == 0U) {
    (void)exec_unlocked("ROLLBACK");
    return StorageStatus::error(ProtocolErrorCode::NotFound, "guest lease not found");
  }
  const std::string upd_mem =
      "UPDATE chat_members SET join_state='left', wrapped_epoch_key_for_devices=NULL, "
      "updated_at_ms=" + std::to_string(revoked_at_ms) +
      " WHERE join_state='active' AND principal_id=" + quote_str_unlocked(guest_id);
  if (auto st = exec_unlocked(upd_mem); !st.ok()) {
    (void)exec_unlocked("ROLLBACK");
    return st;
  }
  if (auto cst = exec_unlocked("COMMIT"); !cst.ok()) {
    (void)exec_unlocked("ROLLBACK");
    return cst;
  }
  return StorageStatus::success();
}

// Maintenance sweep: atomically evicts expired/revoked guests from active chat_members
// (clearing wrapped epoch keys) and deletes their guest_leases rows, returning deleted count.
StorageResult<uint64_t> MysqlTrackAStore::prune_expired_guest_leases(int64_t now_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (auto st = exec_unlocked("START TRANSACTION"); !st.ok()) {
    return StorageResult<uint64_t>::failure(st.code, st.message);
  }
  const std::string upd =
      "UPDATE chat_members SET join_state='left', wrapped_epoch_key_for_devices=NULL, "
      "updated_at_ms=" + std::to_string(now_ms) +
      " WHERE join_state='active' AND principal_id IN ("
      "SELECT guest_id FROM guest_leases WHERE expires_at_ms <= " + std::to_string(now_ms) +
      " OR revoked_at_ms IS NOT NULL)";
  if (auto st = exec_unlocked(upd); !st.ok()) {
    (void)exec_unlocked("ROLLBACK");
    return StorageResult<uint64_t>::failure(st.code, st.message);
  }
  const std::string del =
      "DELETE FROM guest_leases WHERE expires_at_ms <= " + std::to_string(now_ms) +
      " OR revoked_at_ms IS NOT NULL";
  if (auto st = exec_unlocked(del); !st.ok()) {
    (void)exec_unlocked("ROLLBACK");
    return StorageResult<uint64_t>::failure(st.code, st.message);
  }
  const uint64_t deleted = last_affected_rows_;
  if (auto cst = exec_unlocked("COMMIT"); !cst.ok()) {
    (void)exec_unlocked("ROLLBACK");
    return StorageResult<uint64_t>::failure(cst.code, cst.message);
  }
  return StorageResult<uint64_t>::success(deleted);
}

// ============================================================================
// Chats, Memberships & Lifecycle State
// ============================================================================

// Inserts a new Track A chat (direct, group, or public_channel) with initial epoch and policy
// overrides; defaults empty extra_policy_json to "{}" and empty status to "active".
StorageStatus MysqlTrackAStore::create_chat(const ChatRecord& c) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, "not connected");
  }
  const std::string sql =
      "INSERT INTO chats (chat_id, chat_type, title, current_epoch, retention_days_override, "
      "created_at_ms, slow_mode_max_msgs_per_min, mention_all_daily_limit_override, "
      "allow_guests_override, allow_media_upload, allow_member_invite, extra_policy_json, "
      "status, archived_at_ms, needs_epoch_rotation) VALUES (" +
      quote_str_unlocked(c.chat_id) + "," + quote_str_unlocked(c.chat_type) + "," +
      quote_str_unlocked(c.title) + "," + std::to_string(c.current_epoch) + "," +
      (c.retention_days_override ? std::to_string(*c.retention_days_override) : "NULL") + "," +
      std::to_string(c.created_at_ms) + "," + std::to_string(c.slow_mode_max_msgs_per_min) + "," +
      (c.mention_all_daily_limit_override ? std::to_string(*c.mention_all_daily_limit_override)
                                          : "NULL") +
      "," + (c.allow_guests_override ? (*c.allow_guests_override ? "1" : "0") : "NULL") + "," +
      (c.allow_media_upload ? "1" : "0") + "," + (c.allow_member_invite ? "1" : "0") + "," +
      quote_str_unlocked(c.extra_policy_json.empty() ? std::string_view("{}")
                                                     : c.extra_policy_json) +
      "," + quote_str_unlocked(c.status.empty() ? std::string_view("active") : c.status) + "," +
      (c.archived_at_ms.has_value() ? std::to_string(*c.archived_at_ms) : "NULL") + "," +
      (c.needs_epoch_rotation ? "1" : "0") + ")";
  return exec_unlocked(sql);
}

// Fetches full chat metadata, signed announcement payload, policy overrides, and archive state.
StorageResult<ChatRecord> MysqlTrackAStore::find_chat(std::string_view chat_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) return StorageResult<ChatRecord>::failure(ProtocolErrorCode::InternalError, "not connected");
  const std::string sql =
      "SELECT chat_id, chat_type, title, current_epoch, retention_days_override, announcement_id, "
      "announcement_blob, announcement_sig, created_at_ms, slow_mode_max_msgs_per_min, "
      "mention_all_daily_limit_override, allow_guests_override, allow_media_upload, "
      "allow_member_invite, extra_policy_json, status, archived_at_ms, needs_epoch_rotation "
      "FROM chats WHERE chat_id=" + quote_str_unlocked(chat_id);
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<ChatRecord>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr;
  if (!row) return StorageResult<ChatRecord>::failure(ProtocolErrorCode::NotFound, "chat not found");
  auto* lens = mysql_fetch_lengths(g.res);
  ChatRecord c;
  c.chat_id = field_str(row, lens, 0);
  c.chat_type = field_str(row, lens, 1);
  c.title = field_str(row, lens, 2);
  c.current_epoch = field_u64(row, 3);
  if (row[4] != nullptr) c.retention_days_override = static_cast<uint32_t>(field_u64(row, 4));
  if (row[5] != nullptr) c.announcement_id = field_str(row, lens, 5);
  c.announcement_blob = field_blob(row, lens, 6);
  c.announcement_sig = field_blob(row, lens, 7);
  c.created_at_ms = field_i64(row, 8);
  c.slow_mode_max_msgs_per_min = static_cast<uint32_t>(field_u64(row, 9));
  if (row[10] != nullptr) {
    c.mention_all_daily_limit_override = static_cast<uint32_t>(field_u64(row, 10));
  }
  if (row[11] != nullptr) {
    c.allow_guests_override = (field_u64(row, 11) != 0);
  }
  c.allow_media_upload = (field_u64(row, 12) != 0);
  c.allow_member_invite = (field_u64(row, 13) != 0);
  c.extra_policy_json = field_str(row, lens, 14);
  if (c.extra_policy_json.empty()) c.extra_policy_json = "{}";
  c.status = field_str(row, lens, 15);
  if (c.status.empty()) c.status = "active";
  if (row[16] != nullptr) c.archived_at_ms = field_i64(row, 16);
  c.needs_epoch_rotation = (field_u64(row, 17) != 0);
  return StorageResult<ChatRecord>::success(std::move(c));
}

// Inserts or updates a principal's chat membership, role, permission mask, joined_epoch floor,
// and wrapped epoch keys; rejects invalid join_state values outside {active, kicked, left}.
StorageStatus MysqlTrackAStore::upsert_chat_member(const ChatMemberRecord& m) {
  // Close dead `pending` state: only active, kicked, and left transitions are valid.
  if (m.join_state != "active" && m.join_state != "kicked" && m.join_state != "left") {
    return StorageStatus::error(ProtocolErrorCode::InvalidIdentifier,
                                "join_state must be active, kicked, or left");
  }
  std::lock_guard<std::mutex> lock(mutex_);
  const std::string sql =
      "INSERT INTO chat_members (chat_id, principal_id, role, permission_mask, joined_epoch, "
      "join_state, wrapped_epoch_key_for_devices, updated_at_ms) VALUES (" +
      quote_str_unlocked(m.chat_id) + "," + quote_str_unlocked(m.principal_id) + "," +
      quote_str_unlocked(role_to_string(m.role)) + "," + std::to_string(m.permission_mask) + "," +
      std::to_string(m.joined_epoch) + "," + quote_str_unlocked(m.join_state) + "," +
      (m.wrapped_epoch_key_for_devices.empty()
           ? "NULL"
           : quote_blob(m.wrapped_epoch_key_for_devices.data(), m.wrapped_epoch_key_for_devices.size())) +
      "," + std::to_string(m.updated_at_ms) +
      ") ON DUPLICATE KEY UPDATE role=VALUES(role), permission_mask=VALUES(permission_mask), "
      "joined_epoch=VALUES(joined_epoch), join_state=VALUES(join_state), "
      "wrapped_epoch_key_for_devices=VALUES(wrapped_epoch_key_for_devices), updated_at_ms=VALUES(updated_at_ms)";
  return exec_unlocked(sql);
}

// Fetches a single principal's membership record (including joined_epoch and mute state).
StorageResult<ChatMemberRecord> MysqlTrackAStore::find_chat_member(std::string_view chat_id,
                                                                   std::string_view principal_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) return StorageResult<ChatMemberRecord>::failure(ProtocolErrorCode::InternalError, "not connected");
  const std::string sql =
      "SELECT chat_id, principal_id, role, permission_mask, joined_epoch, join_state, "
      "wrapped_epoch_key_for_devices, updated_at_ms, last_read_seq, muted_until_ms, "
      "notifications_muted_until_ms FROM chat_members WHERE chat_id=" +
      quote_str_unlocked(chat_id) + " AND principal_id=" + quote_str_unlocked(principal_id);
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<ChatMemberRecord>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr;
  if (!row) return StorageResult<ChatMemberRecord>::failure(ProtocolErrorCode::NotFound, "member not found");
  auto* lens = mysql_fetch_lengths(g.res);
  ChatMemberRecord m;
  m.chat_id = field_str(row, lens, 0);
  m.principal_id = field_str(row, lens, 1);
  m.role = parse_role(field_str(row, lens, 2));
  m.permission_mask = field_u64(row, 3);
  m.joined_epoch = field_u64(row, 4);
  m.join_state = field_str(row, lens, 5);
  m.wrapped_epoch_key_for_devices = field_blob(row, lens, 6);
  m.updated_at_ms = field_i64(row, 7);
  m.last_read_seq = field_u64(row, 8);
  m.muted_until_ms = field_i64(row, 9);
  m.notifications_muted_until_ms = field_i64(row, 10);
  return StorageResult<ChatMemberRecord>::success(std::move(m));
}

// Lists all members with `join_state = 'active'` for key distribution and authorization checks.
StorageResult<std::vector<ChatMemberRecord>> MysqlTrackAStore::list_active_chat_members(
    std::string_view chat_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageResult<std::vector<ChatMemberRecord>>::failure(
        ProtocolErrorCode::InternalError, "not connected");
  }
  const std::string sql =
      "SELECT chat_id, principal_id, role, permission_mask, joined_epoch, join_state, "
      "wrapped_epoch_key_for_devices, updated_at_ms, last_read_seq, muted_until_ms, "
      "notifications_muted_until_ms FROM chat_members WHERE chat_id=" +
      quote_str_unlocked(chat_id) + " AND join_state='active'";
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<std::vector<ChatMemberRecord>>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  std::vector<ChatMemberRecord> members;
  MYSQL_ROW row = nullptr;
  while (g.res && (row = mysql_fetch_row(g.res)) != nullptr) {
    auto* lens = mysql_fetch_lengths(g.res);
    ChatMemberRecord m;
    m.chat_id = field_str(row, lens, 0);
    m.principal_id = field_str(row, lens, 1);
    m.role = parse_role(field_str(row, lens, 2));
    m.permission_mask = field_u64(row, 3);
    m.joined_epoch = field_u64(row, 4);
    m.join_state = field_str(row, lens, 5);
    m.wrapped_epoch_key_for_devices = field_blob(row, lens, 6);
    m.updated_at_ms = field_i64(row, 7);
    m.last_read_seq = field_u64(row, 8);
    m.muted_until_ms = field_i64(row, 9);
    m.notifications_muted_until_ms = field_i64(row, 10);
    members.push_back(std::move(m));
  }
  return StorageResult<std::vector<ChatMemberRecord>>::success(std::move(members));
}

// Returns active chat summaries for a principal, joining chats + chat_members with a correlated
// subquery for latest_chat_seq (0 if empty) to drive unread badges and sync cursors.
StorageResult<std::vector<ChatSummaryRecord>> MysqlTrackAStore::list_chats_for_principal(
    std::string_view principal_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageResult<std::vector<ChatSummaryRecord>>::failure(
        ProtocolErrorCode::InternalError, "not connected");
  }
  const std::string sql =
      "SELECT c.chat_id, c.chat_type, c.title, c.current_epoch, c.retention_days_override, "
      "c.announcement_id, c.announcement_blob, c.announcement_sig, c.created_at_ms, "
      "m.role, m.permission_mask, m.joined_epoch, m.join_state, m.wrapped_epoch_key_for_devices, "
      "m.updated_at_ms, m.last_read_seq, "
      "COALESCE((SELECT MAX(msg.chat_seq) FROM messages msg WHERE msg.chat_id=c.chat_id), 0), "
      "m.muted_until_ms, m.notifications_muted_until_ms, c.slow_mode_max_msgs_per_min, "
      "c.mention_all_daily_limit_override, c.allow_guests_override, c.allow_media_upload, "
      "c.allow_member_invite, c.extra_policy_json, c.status, c.archived_at_ms, c.needs_epoch_rotation "
      "FROM chat_members m JOIN chats c ON c.chat_id=m.chat_id "
      "WHERE m.principal_id=" + quote_str_unlocked(principal_id) +
      " AND m.join_state='active' ORDER BY c.created_at_ms DESC";
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<std::vector<ChatSummaryRecord>>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  std::vector<ChatSummaryRecord> out;
  MYSQL_ROW row = nullptr;
  while (g.res && (row = mysql_fetch_row(g.res)) != nullptr) {
    auto* lens = mysql_fetch_lengths(g.res);
    ChatSummaryRecord s;
    s.chat.chat_id = field_str(row, lens, 0);
    s.chat.chat_type = field_str(row, lens, 1);
    s.chat.title = field_str(row, lens, 2);
    s.chat.current_epoch = field_u64(row, 3);
    if (row[4] != nullptr) {
      s.chat.retention_days_override = static_cast<uint32_t>(field_u64(row, 4));
    }
    if (row[5] != nullptr) {
      s.chat.announcement_id = field_str(row, lens, 5);
    }
    s.chat.announcement_blob = field_blob(row, lens, 6);
    s.chat.announcement_sig = field_blob(row, lens, 7);
    s.chat.created_at_ms = field_i64(row, 8);
    s.membership.chat_id = s.chat.chat_id;
    s.membership.principal_id = std::string(principal_id);
    s.membership.role = parse_role(field_str(row, lens, 9));
    s.membership.permission_mask = field_u64(row, 10);
    s.membership.joined_epoch = field_u64(row, 11);
    s.membership.join_state = field_str(row, lens, 12);
    s.membership.wrapped_epoch_key_for_devices = field_blob(row, lens, 13);
    s.membership.updated_at_ms = field_i64(row, 14);
    s.membership.last_read_seq = field_u64(row, 15);
    s.latest_chat_seq = field_u64(row, 16);
    s.membership.muted_until_ms = field_i64(row, 17);
    s.membership.notifications_muted_until_ms = field_i64(row, 18);
    s.chat.slow_mode_max_msgs_per_min = static_cast<uint32_t>(field_u64(row, 19));
    if (row[20] != nullptr) {
      s.chat.mention_all_daily_limit_override = static_cast<uint32_t>(field_u64(row, 20));
    }
    if (row[21] != nullptr) {
      s.chat.allow_guests_override = (field_u64(row, 21) != 0);
    }
    s.chat.allow_media_upload = (field_u64(row, 22) != 0);
    s.chat.allow_member_invite = (field_u64(row, 23) != 0);
    s.chat.extra_policy_json = field_str(row, lens, 24);
    if (s.chat.extra_policy_json.empty()) s.chat.extra_policy_json = "{}";
    s.chat.status = field_str(row, lens, 25);
    if (s.chat.status.empty()) s.chat.status = "active";
    if (row[26] != nullptr) s.chat.archived_at_ms = field_i64(row, 26);
    s.chat.needs_epoch_rotation = (field_u64(row, 27) != 0);
    out.push_back(std::move(s));
  }
  return StorageResult<std::vector<ChatSummaryRecord>>::success(std::move(out));
}

// Lists Track A chats ordered oldest-first up to limit (used by bounded administrative views).
StorageResult<std::vector<ChatRecord>> MysqlTrackAStore::list_all_chats(uint32_t limit) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageResult<std::vector<ChatRecord>>::failure(
        ProtocolErrorCode::InternalError, "not connected");
  }
  const std::string sql =
      "SELECT chat_id, chat_type, title, current_epoch, retention_days_override, "
      "announcement_id, announcement_blob, announcement_sig, created_at_ms, "
      "slow_mode_max_msgs_per_min, mention_all_daily_limit_override, allow_guests_override, "
      "allow_media_upload, allow_member_invite, extra_policy_json, status, archived_at_ms, "
      "needs_epoch_rotation "
      "FROM chats ORDER BY created_at_ms ASC LIMIT " + std::to_string(limit);
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<std::vector<ChatRecord>>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  std::vector<ChatRecord> out;
  MYSQL_ROW row = nullptr;
  while (g.res && (row = mysql_fetch_row(g.res)) != nullptr) {
    auto* lens = mysql_fetch_lengths(g.res);
    ChatRecord c;
    c.chat_id = field_str(row, lens, 0);
    c.chat_type = field_str(row, lens, 1);
    c.title = field_str(row, lens, 2);
    c.current_epoch = field_u64(row, 3);
    if (row[4] != nullptr) c.retention_days_override = static_cast<uint32_t>(field_u64(row, 4));
    if (row[5] != nullptr) c.announcement_id = field_str(row, lens, 5);
    c.announcement_blob = field_blob(row, lens, 6);
    c.announcement_sig = field_blob(row, lens, 7);
    c.created_at_ms = field_i64(row, 8);
    c.slow_mode_max_msgs_per_min = static_cast<uint32_t>(field_u64(row, 9));
    if (row[10] != nullptr) {
      c.mention_all_daily_limit_override = static_cast<uint32_t>(field_u64(row, 10));
    }
    if (row[11] != nullptr) c.allow_guests_override = (field_u64(row, 11) != 0);
    c.allow_media_upload = (field_u64(row, 12) != 0);
    c.allow_member_invite = (field_u64(row, 13) != 0);
    c.extra_policy_json = field_str(row, lens, 14);
    if (c.extra_policy_json.empty()) c.extra_policy_json = "{}";
    c.status = field_str(row, lens, 15);
    if (c.status.empty()) c.status = "active";
    if (row[16] != nullptr) c.archived_at_ms = field_i64(row, 16);
    c.needs_epoch_rotation = (field_u64(row, 17) != 0);
    out.push_back(std::move(c));
  }
  return StorageResult<std::vector<ChatRecord>>::success(std::move(out));
}

// Keyset-paginated scan of all chats ordered by `chat_id ASC` for background retention and
// checkpoint maintenance loops without OFFSET drift.
StorageResult<std::vector<ChatRecord>> MysqlTrackAStore::list_all_chats_page(
    std::string_view after_chat_id,
    uint32_t limit) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageResult<std::vector<ChatRecord>>::failure(
        ProtocolErrorCode::InternalError, "not connected");
  }
  const uint32_t safe_limit = std::max<uint32_t>(limit, 1U);
  const std::string where =
      after_chat_id.empty() ? std::string() : (" WHERE chat_id > " + quote_str_unlocked(after_chat_id));
  const std::string sql =
      "SELECT chat_id, chat_type, title, current_epoch, retention_days_override, "
      "announcement_id, announcement_blob, announcement_sig, created_at_ms, "
      "slow_mode_max_msgs_per_min, mention_all_daily_limit_override, allow_guests_override, "
      "allow_media_upload, allow_member_invite, extra_policy_json, status, archived_at_ms, "
      "needs_epoch_rotation "
      "FROM chats" + where + " ORDER BY chat_id ASC LIMIT " + std::to_string(safe_limit);
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<std::vector<ChatRecord>>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  std::vector<ChatRecord> out;
  MYSQL_ROW row = nullptr;
  while (g.res && (row = mysql_fetch_row(g.res)) != nullptr) {
    auto* lens = mysql_fetch_lengths(g.res);
    ChatRecord c;
    c.chat_id = field_str(row, lens, 0);
    c.chat_type = field_str(row, lens, 1);
    c.title = field_str(row, lens, 2);
    c.current_epoch = field_u64(row, 3);
    if (row[4] != nullptr) c.retention_days_override = static_cast<uint32_t>(field_u64(row, 4));
    if (row[5] != nullptr) c.announcement_id = field_str(row, lens, 5);
    c.announcement_blob = field_blob(row, lens, 6);
    c.announcement_sig = field_blob(row, lens, 7);
    c.created_at_ms = field_i64(row, 8);
    c.slow_mode_max_msgs_per_min = static_cast<uint32_t>(field_u64(row, 9));
    if (row[10] != nullptr) {
      c.mention_all_daily_limit_override = static_cast<uint32_t>(field_u64(row, 10));
    }
    if (row[11] != nullptr) c.allow_guests_override = (field_u64(row, 11) != 0);
    c.allow_media_upload = (field_u64(row, 12) != 0);
    c.allow_member_invite = (field_u64(row, 13) != 0);
    c.extra_policy_json = field_str(row, lens, 14);
    if (c.extra_policy_json.empty()) c.extra_policy_json = "{}";
    c.status = field_str(row, lens, 15);
    if (c.status.empty()) c.status = "active";
    if (row[16] != nullptr) c.archived_at_ms = field_i64(row, 16);
    c.needs_epoch_rotation = (field_u64(row, 17) != 0);
    out.push_back(std::move(c));
  }
  return StorageResult<std::vector<ChatRecord>>::success(std::move(out));
}

// Transitions a chat between 'active' and 'archived' (soft-archive freezes retention pruning).
StorageStatus MysqlTrackAStore::set_chat_status(std::string_view chat_id,
                                                std::string_view status,
                                                std::optional<int64_t> archived_at_ms) {
  if (status != "active" && status != "archived") {
    return StorageStatus::error(ProtocolErrorCode::InvalidIdentifier,
                                "chat status must be 'active' or 'archived'");
  }
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, "not connected");
  }
  const std::string sql =
      "UPDATE chats SET status=" + quote_str_unlocked(status) + ", archived_at_ms=" +
      (archived_at_ms.has_value() ? std::to_string(*archived_at_ms) : "NULL") +
      " WHERE chat_id=" + quote_str_unlocked(chat_id);
  return exec_update_expect_found_unlocked(sql, "chat not found");
}

// Marks or clears the deferred epoch-rotation flag on a chat (e.g., after member eviction).
StorageStatus MysqlTrackAStore::set_chat_needs_epoch_rotation(std::string_view chat_id,
                                                              bool needs_rotation) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, "not connected");
  }
  const std::string sql =
      "UPDATE chats SET needs_epoch_rotation=" + std::string(needs_rotation ? "1" : "0") +
      " WHERE chat_id=" + quote_str_unlocked(chat_id);
  return exec_update_expect_found_unlocked(sql, "chat not found");
}

// ============================================================================
// Checkpoint Signing Key Rotations
// ============================================================================

// Appends a signed server checkpoint-key rotation certificate establishing key-version continuity.
StorageStatus MysqlTrackAStore::append_checkpoint_key_rotation(
    const shared::crypto::CheckpointKeyRotationCert& cert,
    int64_t created_at_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  const std::string sql =
      "INSERT INTO checkpoint_key_rotations (key_version, old_ed25519_pub, new_ed25519_pub, "
      "valid_from_ms, signed_by_old_key, created_at_ms) VALUES (" +
      std::to_string(cert.key_version) + "," +
      quote_blob(cert.old_ed25519_pub.data(), cert.old_ed25519_pub.size()) + "," +
      quote_blob(cert.new_ed25519_pub.data(), cert.new_ed25519_pub.size()) + "," +
      std::to_string(cert.valid_from_ms) + "," +
      quote_blob(cert.signed_by_old_key.data(), cert.signed_by_old_key.size()) + "," +
      std::to_string(created_at_ms) + ")";
  return exec_unlocked(sql);
}

// Lists all persisted checkpoint key rotation certificates in ascending key_version order.
StorageResult<std::vector<shared::crypto::CheckpointKeyRotationCert>>
MysqlTrackAStore::list_checkpoint_key_rotations() {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageResult<std::vector<shared::crypto::CheckpointKeyRotationCert>>::failure(
        ProtocolErrorCode::InternalError, "not connected");
  }
  const std::string sql =
      "SELECT key_version, old_ed25519_pub, new_ed25519_pub, valid_from_ms, signed_by_old_key "
      "FROM checkpoint_key_rotations ORDER BY key_version ASC";
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<std::vector<shared::crypto::CheckpointKeyRotationCert>>::failure(
        qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  std::vector<shared::crypto::CheckpointKeyRotationCert> out;
  while (MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr) {
    auto* lens = mysql_fetch_lengths(g.res);
    shared::crypto::CheckpointKeyRotationCert cert;
    cert.key_version = static_cast<uint32_t>(field_u64(row, 0));
    const auto old_b = field_blob(row, lens, 1);
    const auto new_b = field_blob(row, lens, 2);
    const auto sig_b = field_blob(row, lens, 4);
    if (old_b.size() == 32U) std::copy(old_b.begin(), old_b.end(), cert.old_ed25519_pub.begin());
    if (new_b.size() == 32U) std::copy(new_b.begin(), new_b.end(), cert.new_ed25519_pub.begin());
    cert.valid_from_ms = field_i64(row, 3);
    if (sig_b.size() == 64U) std::copy(sig_b.begin(), sig_b.end(), cert.signed_by_old_key.begin());
    out.push_back(cert);
  }
  return StorageResult<std::vector<shared::crypto::CheckpointKeyRotationCert>>::success(
      std::move(out));
}

// ============================================================================
// Hard Purge, Read Cursors & Chat Metadata Mutations
// ============================================================================

// Permanently deletes a chat and all dependent Track A rows in one InnoDB transaction
// (locking the chat row with SELECT ... FOR UPDATE first), ordered to satisfy foreign keys
// (`messages_retained` -> `recall_events` -> `chats`) and clearing `gc_eligible_after_ms` on
// attached media blobs so subsequent CAS GC reclaims exclusively owned files immediately.
StorageStatus MysqlTrackAStore::purge_chat_hard_atomic(std::string_view chat_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (auto st = exec_unlocked("START TRANSACTION"); !st.ok()) {
    return st;
  }
  const std::string q_cid = quote_str_unlocked(chat_id);
  const std::string chk = "SELECT 1 FROM chats WHERE chat_id=" + q_cid + " FOR UPDATE";
  if (auto qst = query_unlocked(chk); !qst.ok()) {
    (void)exec_unlocked("ROLLBACK");
    return qst;
  }
  {
    MysqlResGuard g{mysql_store_result(conn_)};
    if (!g.res || mysql_fetch_row(g.res) == nullptr) {
      (void)exec_unlocked("ROLLBACK");
      return StorageStatus::error(ProtocolErrorCode::NotFound, "chat not found");
    }
  }
  const std::vector<std::string> steps = {
      "UPDATE media_blobs b JOIN (SELECT DISTINCT sha256_hex FROM chat_media_refs WHERE chat_id=" +
          q_cid + ") r ON r.sha256_hex=b.sha256_hex SET b.gc_eligible_after_ms=NULL",
      "DELETE FROM messages_retained WHERE chat_id=" + q_cid,
      "DELETE FROM recall_events WHERE chat_id=" + q_cid,
      "DELETE FROM chat_media_refs WHERE chat_id=" + q_cid,
      "DELETE FROM pinned_messages WHERE chat_id=" + q_cid,
      "DELETE FROM message_reactions WHERE chat_id=" + q_cid,
      "DELETE FROM mention_all_daily_usage WHERE chat_id=" + q_cid,
      "DELETE FROM merkle_checkpoints WHERE chat_id=" + q_cid,
      "DELETE FROM messages WHERE chat_id=" + q_cid,
      "DELETE FROM chat_members WHERE chat_id=" + q_cid,
      "DELETE FROM chats WHERE chat_id=" + q_cid,
  };
  for (const auto& step_sql : steps) {
    if (auto st = exec_unlocked(step_sql); !st.ok()) {
      (void)exec_unlocked("ROLLBACK");
      return st;
    }
  }
  if (auto cst = exec_unlocked("COMMIT"); !cst.ok()) {
    (void)exec_unlocked("ROLLBACK");
    return cst;
  }
  return StorageStatus::success();
}

// Monotonically advances an active member's read cursor via `GREATEST(last_read_seq, ...)` so
// out-of-order client acks never regress unread tracking; falls back to an existence check on
// 0 affected rows and returns Forbidden when no active membership exists.
StorageStatus MysqlTrackAStore::update_member_read_cursor(std::string_view chat_id,
                                                          std::string_view principal_id,
                                                          uint64_t last_read_seq,
                                                          int64_t updated_at_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, "not connected");
  }
  const std::string sql =
      "UPDATE chat_members SET last_read_seq=GREATEST(last_read_seq," +
      std::to_string(last_read_seq) + "), updated_at_ms=" + std::to_string(updated_at_ms) +
      " WHERE chat_id=" + quote_str_unlocked(chat_id) +
      " AND principal_id=" + quote_str_unlocked(principal_id) + " AND join_state='active'";
  if (auto st = exec_unlocked(sql); !st.ok()) {
    return st;
  }
  if (last_affected_rows_ == 0) {
    // Check whether membership exists (GREATEST may leave value unchanged -> 0 affected rows).
    const std::string chk =
        "SELECT 1 FROM chat_members WHERE chat_id=" + quote_str_unlocked(chat_id) +
        " AND principal_id=" + quote_str_unlocked(principal_id) + " AND join_state='active'";
    if (auto qst = query_unlocked(chk); !qst.ok()) {
      return qst;
    }
    MysqlResGuard g{mysql_store_result(conn_)};
    if (!g.res || mysql_fetch_row(g.res) == nullptr) {
      return StorageStatus::error(ProtocolErrorCode::Forbidden, "active chat membership not found");
    }
  }
  return StorageStatus::success();
}

// Returns sender_id, created_at_ms, and chat_seq for a non-recalled (`is_recalled = 0`)
// message to validate self-recall windows and moderation permissions.
StorageResult<ActiveMessageMetadata> MysqlTrackAStore::find_message_sender(
    std::string_view chat_id,
    std::string_view message_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageResult<ActiveMessageMetadata>::failure(
        ProtocolErrorCode::InternalError, "not connected");
  }
  const std::string sql =
      "SELECT sender_id, created_at_ms, chat_seq FROM messages WHERE chat_id=" +
      quote_str_unlocked(chat_id) +
      " AND message_id=" + quote_str_unlocked(message_id) + " AND is_recalled=0";
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<ActiveMessageMetadata>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr;
  if (!row) {
    return StorageResult<ActiveMessageMetadata>::failure(
        ProtocolErrorCode::NotFound, "message not found");
  }
  auto* lens = mysql_fetch_lengths(g.res);
  ActiveMessageMetadata meta;
  meta.sender_id = field_str(row, lens, 0);
  meta.created_at_ms = field_i64(row, 1);
  meta.chat_seq = field_u64(row, 2);
  return StorageResult<ActiveMessageMetadata>::success(std::move(meta));
}

// Atomically increments chats.current_epoch in an InnoDB transaction and returns the new epoch.
StorageResult<uint64_t> MysqlTrackAStore::increment_chat_epoch(std::string_view chat_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (auto st = exec_unlocked("START TRANSACTION"); !st.ok()) {
    return StorageResult<uint64_t>::failure(st.code, st.message);
  }
  if (auto st = exec_unlocked("UPDATE chats SET current_epoch=current_epoch+1 WHERE chat_id=" +
                              quote_str_unlocked(chat_id));
      !st.ok()) {
    (void)exec_unlocked("ROLLBACK");
    return StorageResult<uint64_t>::failure(st.code, st.message);
  }
  const std::string q = "SELECT current_epoch FROM chats WHERE chat_id=" + quote_str_unlocked(chat_id);
  if (mysql_real_query(conn_, q.data(), static_cast<unsigned long>(q.size())) != 0) {
    (void)exec_unlocked("ROLLBACK");
    return StorageResult<uint64_t>::failure(ProtocolErrorCode::InternalError, mysql_error(conn_));
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr;
  if (!row) {
    (void)exec_unlocked("ROLLBACK");
    return StorageResult<uint64_t>::failure(ProtocolErrorCode::NotFound, "chat not found");
  }
  const uint64_t epoch = field_u64(row, 0);
  if (auto cst = exec_unlocked("COMMIT"); !cst.ok()) {
    (void)exec_unlocked("ROLLBACK");
    return StorageResult<uint64_t>::failure(cst.code, cst.message);
  }
  return StorageResult<uint64_t>::success(epoch);
}

// Updates or clears (NULL) a chat's per-chat retention_days_override.
StorageStatus MysqlTrackAStore::update_chat_retention_override(
    std::string_view chat_id,
    std::optional<uint32_t> retention_days) {
  std::lock_guard<std::mutex> lock(mutex_);
  const std::string val = retention_days.has_value() ? std::to_string(*retention_days) : "NULL";
  return exec_unlocked("UPDATE chats SET retention_days_override=" + val +
                       " WHERE chat_id=" + quote_str_unlocked(chat_id));
}

// Stores an announcement's identifier, ciphertext/metadata blob, and sender signature on the chat.
StorageStatus MysqlTrackAStore::set_chat_announcement(std::string_view chat_id,
                                                      std::string_view announcement_id,
                                                      const std::vector<uint8_t>& blob,
                                                      const std::vector<uint8_t>& sig) {
  std::lock_guard<std::mutex> lock(mutex_);
  return exec_unlocked("UPDATE chats SET announcement_id=" + quote_str_unlocked(announcement_id) +
                       ", announcement_blob=" + quote_blob(blob.data(), blob.size()) +
                       ", announcement_sig=" + quote_blob(sig.data(), sig.size()) +
                       " WHERE chat_id=" + quote_str_unlocked(chat_id));
}

// ============================================================================
// Messages, Quotas, Sync, Recall Tombstones, Pins & Retention Pruning
// ============================================================================

// Atomically allocates the next monotonic per-chat `chat_seq` inside an InnoDB transaction
// using `SELECT ... FOR UPDATE`, computes `MerkleHashTree::compute_leaf_hash` inline against
// the allocated sequence when the caller passed an all-zero placeholder, and inserts the row.
StorageResult<uint64_t> MysqlTrackAStore::append_message(const TrackAMessageRecord& msg) {
  // InnoDB transaction with SELECT ... FOR UPDATE locks the chat's max chat_seq row
  // so concurrent senders cannot allocate duplicate per-chat sequence numbers.
  std::lock_guard<std::mutex> lock(mutex_);
  if (auto st = exec_unlocked("START TRANSACTION"); !st.ok()) {
    return StorageResult<uint64_t>::failure(st.code, st.message);
  }
  const std::string q =
      "SELECT COALESCE(MAX(chat_seq), 0) + 1 FROM messages WHERE chat_id=" +
      quote_str_unlocked(msg.chat_id) + " FOR UPDATE";
  if (mysql_real_query(conn_, q.data(), static_cast<unsigned long>(q.size())) != 0) {
    (void)exec_unlocked("ROLLBACK");
    return StorageResult<uint64_t>::failure(ProtocolErrorCode::InternalError, mysql_error(conn_));
  }
  uint64_t next_seq = 1;
  {
    MysqlResGuard g{mysql_store_result(conn_)};
    if (MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr) {
      next_seq = field_u64(row, 0);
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

  std::string mentions_json = "[";
  for (size_t i = 0; i < msg.mentioned_principal_ids.size(); ++i) {
    if (i > 0) mentions_json.push_back(',');
    mentions_json.push_back('"');
    mentions_json.append(msg.mentioned_principal_ids[i]);
    mentions_json.push_back('"');
  }
  mentions_json.push_back(']');

  const std::string ins =
      "INSERT INTO messages (message_id, chat_id, chat_seq, sender_id, sender_device_id, epoch, "
      "created_at_ms, is_recalled, ciphertext, content_nonce, wrapped_dek_group, group_wrap_nonce, "
      "wrapped_dek_audit, audit_key_version, sig_sender, merkle_leaf_hash, "
      "reply_to_message_id, mentioned_principal_ids_json, mention_all) VALUES (" +
      quote_str_unlocked(msg.message_id) + "," + quote_str_unlocked(msg.chat_id) + "," +
      std::to_string(next_seq) + "," + quote_str_unlocked(msg.sender_id) + "," +
      (msg.sender_device_id.empty() ? "NULL" : quote_str_unlocked(msg.sender_device_id)) + "," +
      std::to_string(msg.epoch) + "," + std::to_string(msg.created_at_ms) + ",0," +
      quote_blob(msg.ciphertext.data(), msg.ciphertext.size()) + "," +
      quote_blob(msg.content_nonce.data(), msg.content_nonce.size()) + "," +
      quote_blob(msg.wrapped_dek_group.data(), msg.wrapped_dek_group.size()) + "," +
      quote_blob(msg.group_wrap_nonce.data(), msg.group_wrap_nonce.size()) + "," +
      quote_blob(msg.wrapped_dek_audit.data(), msg.wrapped_dek_audit.size()) + "," +
      std::to_string(msg.audit_key_version) + "," +
      quote_blob(msg.sig_sender.data(), msg.sig_sender.size()) + "," +
      quote_blob(leaf_hash.data(), leaf_hash.size()) + "," +
      ((msg.reply_to_message_id && !msg.reply_to_message_id->empty())
           ? quote_str_unlocked(*msg.reply_to_message_id)
           : "NULL") + "," +
      quote_str_unlocked(mentions_json) + "," +
      std::to_string(msg.mention_all ? 1 : 0) + ")";
  if (auto st = exec_unlocked(ins); !st.ok()) {
    (void)exec_unlocked("ROLLBACK");
    return StorageResult<uint64_t>::failure(st.code, st.message);
  }
  if (auto cst = exec_unlocked("COMMIT"); !cst.ok()) {
    (void)exec_unlocked("ROLLBACK");
    return StorageResult<uint64_t>::failure(cst.code, cst.message);
  }
  return StorageResult<uint64_t>::success(next_seq);
}

// Atomically checks and increments a sender's per-chat daily `@all` mention quota using
// `INSERT IGNORE` + conditional `UPDATE ... WHERE used_count < daily_limit`; returns Forbidden
// when disabled (`daily_limit == 0`) or RateLimited when exhausted.
StorageStatus MysqlTrackAStore::consume_mention_all_quota_atomic(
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
  if (!ensure_connected_unlocked()) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, "not connected");
  }
  const std::string ins =
      "INSERT IGNORE INTO mention_all_daily_usage "
      "(chat_id, sender_id, utc_day_index, used_count, updated_at_ms) VALUES (" +
      quote_str_unlocked(chat_id) + "," + quote_str_unlocked(sender_id) + "," +
      std::to_string(utc_day_index) + ",0," + std::to_string(now_ms) + ")";
  if (auto st = exec_unlocked(ins); !st.ok()) {
    return st;
  }
  const std::string upd =
      "UPDATE mention_all_daily_usage SET used_count = used_count + 1, updated_at_ms=" +
      std::to_string(now_ms) + " WHERE chat_id=" + quote_str_unlocked(chat_id) +
      " AND sender_id=" + quote_str_unlocked(sender_id) +
      " AND utc_day_index=" + std::to_string(utc_day_index) +
      " AND used_count < " + std::to_string(daily_limit);
  if (auto st = exec_unlocked(upd); !st.ok()) {
    return st;
  }
  if (last_affected_rows_ != 1) {
    return StorageStatus::error(ProtocolErrorCode::RateLimited,
                                "daily @all mention limit exceeded for this group");
  }
  return StorageStatus::success();
}

// Forward-paginated Track A sync (`chat_seq > after_chat_seq`, ascending order):
// - Rejects cursors older than effective_cutoff_ms with RetentionExpiredGone (410 Gone).
// - Enforces `m.epoch >= min_epoch` (member.joined_epoch) for forward secrecy and filters by
//   `m.created_at_ms >= effective_cutoff_ms`.
// - Uses LEFT JOIN recall_events for recall masking: recalled rows NEVER hydrate ciphertext
//   or wrapped DEKs and emit only the signed tombstone; also LEFT JOINs reply targets to flag
//   recalled/pruned parent messages.
// - Fetches `safe_limit + 1` rows to compute `has_more`, then batch-loads ACTIVE media refs
//   (`ref_id ASC`, preserving canonical signature order) and emoji reactions for live items.
StorageResult<SyncPageResult> MysqlTrackAStore::fetch_sync_page(std::string_view chat_id,
                                                                uint64_t after_chat_seq,
                                                                int64_t effective_cutoff_ms,
                                                                uint32_t limit,
                                                                uint64_t min_epoch) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) return StorageResult<SyncPageResult>::failure(ProtocolErrorCode::InternalError, "not connected");

  // Enforce retention horizon: if caller's cursor points to a message older than
  // effective_cutoff_ms, reject immediately with RetentionExpiredGone (410 Gone).
  if (after_chat_seq > 0) {
    const std::string chk = "SELECT created_at_ms FROM messages WHERE chat_id=" +
                            quote_str_unlocked(chat_id) + " AND chat_seq=" +
                            std::to_string(after_chat_seq);
    if (query_unlocked(chk).ok()) {
      MysqlResGuard g{mysql_store_result(conn_)};
      if (MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr) {
        if (field_i64(row, 0) < effective_cutoff_ms) {
          return StorageResult<SyncPageResult>::failure(
              ProtocolErrorCode::RetentionExpiredGone, "cursor outside retention window (410 Gone)");
        }
      }
    }
  }

  const uint32_t safe_limit = std::clamp<uint32_t>(limit, 1U, 500U);
  const std::string sql =
      "SELECT m.message_id, m.chat_id, m.chat_seq, m.sender_id, m.sender_device_id, m.epoch, "
      "m.created_at_ms, m.is_recalled, m.ciphertext, m.content_nonce, m.wrapped_dek_group, "
      "m.group_wrap_nonce, m.wrapped_dek_audit, m.audit_key_version, m.sig_sender, m.merkle_leaf_hash, "
      "r.recall_event_id, r.actor_id, r.actor_role, r.reason_code, r.recalled_at_ms, r.tombstone_sig, r.tombstone_leaf_hash, "
      "m.reply_to_message_id, m.mentioned_principal_ids_json, m.mention_all, "
      "CASE WHEN m.reply_to_message_id IS NOT NULL AND (p.message_id IS NULL OR p.is_recalled=1) THEN 1 ELSE 0 END, "
      "CASE WHEN m.reply_to_message_id IS NOT NULL AND p.message_id IS NOT NULL AND p.is_recalled=0 THEN p.chat_seq ELSE 0 END "
      "FROM messages m LEFT JOIN recall_events r ON r.target_message_id=m.message_id "
      "LEFT JOIN messages p ON p.message_id=m.reply_to_message_id "
      "WHERE m.chat_id=" + quote_str_unlocked(chat_id) + " AND m.chat_seq > " +
      std::to_string(after_chat_seq) + " AND m.created_at_ms >= " +
      std::to_string(effective_cutoff_ms) + " AND m.epoch >= " + std::to_string(min_epoch) +
      " ORDER BY m.chat_seq ASC LIMIT " +
      std::to_string(safe_limit + 1U);
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<SyncPageResult>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  SyncPageResult page;
  page.effective_cutoff_ms = effective_cutoff_ms;
  page.next_after_chat_seq = after_chat_seq;
  while (MYSQL_ROW row = mysql_fetch_row(g.res)) {
    if (page.items.size() == safe_limit) {
      page.has_more = true;
      break;
    }
    auto* lens = mysql_fetch_lengths(g.res);
    SyncItemRecord item;
    auto& m = item.message;
    m.message_id = field_str(row, lens, 0);
    m.chat_id = field_str(row, lens, 1);
    m.chat_seq = field_u64(row, 2);
    m.sender_id = field_str(row, lens, 3);
    m.sender_device_id = field_str(row, lens, 4);
    m.epoch = field_u64(row, 5);
    m.created_at_ms = field_i64(row, 6);
    m.is_recalled = field_i64(row, 7) != 0;
    m.audit_key_version = static_cast<uint32_t>(field_u64(row, 13));
    m.sig_sender = field_fixed<64>(row, lens, 14);
    m.merkle_leaf_hash = field_fixed<32>(row, lens, 15);
    if (row[23] != nullptr) {
      m.reply_to_message_id = field_str(row, lens, 23);
    }
    if (row[24] != nullptr) {
      const std::string mj = field_str(row, lens, 24);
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
    m.mention_all = field_i64(row, 25) != 0;
    m.reply_target_recalled = field_i64(row, 26) != 0;
    m.reply_to_chat_seq = field_u64(row, 27);
    if (!m.is_recalled) {
      m.ciphertext = field_blob(row, lens, 8);
      m.content_nonce = field_blob(row, lens, 9);
      m.wrapped_dek_group = field_blob(row, lens, 10);
      m.group_wrap_nonce = field_blob(row, lens, 11);
      m.wrapped_dek_audit = field_blob(row, lens, 12);
    } else if (row[16] != nullptr) {
      RecallEventRecord tomb;
      tomb.recall_event_id = field_str(row, lens, 16);
      tomb.chat_id = m.chat_id;
      tomb.target_message_id = m.message_id;
      tomb.actor_id = field_str(row, lens, 17);
      tomb.actor_role = field_str(row, lens, 18);
      tomb.reason_code = static_cast<uint32_t>(field_u64(row, 19));
      tomb.recalled_at_ms = field_i64(row, 20);
      tomb.tombstone_sig = field_fixed<64>(row, lens, 21);
      tomb.tombstone_leaf_hash = field_fixed<32>(row, lens, 22);
      item.recall_tombstone = std::move(tomb);
    }
    page.next_after_chat_seq = m.chat_seq;
    page.items.push_back(std::move(item));
  }

  // Batch-load ACTIVE media_sha256_refs in insertion order (`ref_id ASC`) for all
  // non-recalled messages on this page so synced items preserve attachment refs
  // and canonical `sig_sender` verification succeeds offline.
  std::unordered_map<std::string, size_t> active_msg_idx;
  std::string in_clause;
  for (size_t i = 0; i < page.items.size(); ++i) {
    if (!page.items[i].message.is_recalled) {
      active_msg_idx.emplace(page.items[i].message.message_id, i);
      if (!in_clause.empty()) in_clause += ',';
      in_clause += quote_str_unlocked(page.items[i].message.message_id);
    }
  }
  if (!in_clause.empty()) {
    const std::string msql =
        "SELECT message_id, sha256_hex FROM chat_media_refs WHERE chat_id=" +
        quote_str_unlocked(chat_id) + " AND visibility_state='ACTIVE' AND message_id IN (" +
        in_clause + ") ORDER BY ref_id ASC";
    if (mysql_real_query(conn_, msql.data(), static_cast<unsigned long>(msql.size())) == 0) {
      MysqlResGuard mg{mysql_store_result(conn_)};
      while (MYSQL_ROW mrow = mg.res ? mysql_fetch_row(mg.res) : nullptr) {
        auto* mlens = mysql_fetch_lengths(mg.res);
        const std::string mid = field_str(mrow, mlens, 0);
        const auto it = active_msg_idx.find(mid);
        if (it != active_msg_idx.end()) {
          page.items[it->second].message.media_sha256_refs.push_back(field_str(mrow, mlens, 1));
        }
      }
    }

    // Batch-load emoji reactions for all non-recalled messages on this page.
    const std::string rsql =
        "SELECT message_id, emoji, principal_id FROM message_reactions WHERE chat_id=" +
        quote_str_unlocked(chat_id) + " AND message_id IN (" + in_clause +
        ") ORDER BY created_at_ms ASC";
    if (mysql_real_query(conn_, rsql.data(), static_cast<unsigned long>(rsql.size())) == 0) {
      MysqlResGuard rg{mysql_store_result(conn_)};
      while (MYSQL_ROW rrow = rg.res ? mysql_fetch_row(rg.res) : nullptr) {
        auto* rlens = mysql_fetch_lengths(rg.res);
        const std::string mid = field_str(rrow, rlens, 0);
        const auto it = active_msg_idx.find(mid);
        if (it == active_msg_idx.end()) continue;
        const std::string emoji = field_str(rrow, rlens, 1);
        const std::string pid = field_str(rrow, rlens, 2);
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

// Five-step atomic InnoDB recall transaction (with full ROLLBACK on any failure):
//   1. Insert signed recall tombstone into recall_events.
//   2. Copy live ciphertext & wrapped DEKs (`is_recalled = 0`) into isolated messages_retained.
//   3. Strip live ciphertext/DEKs (set NULL) and mark `is_recalled = 1` in messages.
//   4. Transition ACTIVE chat_media_refs to RECALLED_RETAINED (blocks member downloads,
//      protects audit blobs from CAS GC).
//   5. Delete any pinned_messages entry so recalled items never linger in pin lists.
StorageStatus MysqlTrackAStore::recall_message_atomic(const RecallEventRecord& r) {
  // Five-step atomic InnoDB recall transaction:
  //   1. Insert signed tombstone into recall_events.
  //   2. Copy original ciphertext & wrapped DEKs into isolated messages_retained vault.
  //   3. Null out live ciphertext/DEKs and mark is_recalled=1 in messages.
  //   4. Mark ACTIVE chat_media_refs as RECALLED_RETAINED to block regular downloads while preserving audit blobs.
  //   5. Remove any pinned_messages entry for the recalled message.
  std::lock_guard<std::mutex> lock(mutex_);
  if (auto st = exec_unlocked("START TRANSACTION"); !st.ok()) return st;

  const std::string ins_r =
      "INSERT INTO recall_events (recall_event_id, chat_id, target_message_id, actor_id, "
      "actor_role, reason_code, recalled_at_ms, tombstone_sig, tombstone_leaf_hash) VALUES (" +
      quote_str_unlocked(r.recall_event_id) + "," + quote_str_unlocked(r.chat_id) + "," +
      quote_str_unlocked(r.target_message_id) + "," + quote_str_unlocked(r.actor_id) + "," +
      quote_str_unlocked(r.actor_role) + "," + std::to_string(r.reason_code) + "," +
      std::to_string(r.recalled_at_ms) + "," +
      quote_blob(r.tombstone_sig.data(), r.tombstone_sig.size()) + "," +
      quote_blob(r.tombstone_leaf_hash.data(), r.tombstone_leaf_hash.size()) + ")";
  if (auto st = exec_unlocked(ins_r); !st.ok()) {
    (void)exec_unlocked("ROLLBACK");
    return st;
  }

  const std::string copy_m =
      "INSERT INTO messages_retained (message_id, chat_id, recall_event_id, sender_id, epoch, "
      "original_created_at_ms, ciphertext, content_nonce, wrapped_dek_group, group_wrap_nonce, "
      "wrapped_dek_audit, audit_key_version, sig_sender, merkle_leaf_hash, retained_at_ms) "
      "SELECT message_id, chat_id, " + quote_str_unlocked(r.recall_event_id) +
      ", sender_id, epoch, created_at_ms, ciphertext, content_nonce, wrapped_dek_group, "
      "group_wrap_nonce, wrapped_dek_audit, audit_key_version, sig_sender, merkle_leaf_hash, " +
      std::to_string(r.recalled_at_ms) + " FROM messages WHERE message_id=" +
      quote_str_unlocked(r.target_message_id) + " AND chat_id=" + quote_str_unlocked(r.chat_id) +
      " AND is_recalled=0";
  if (auto st = exec_unlocked(copy_m); !st.ok() || last_affected_rows_ == 0) {
    (void)exec_unlocked("ROLLBACK");
    return StorageStatus::error(ProtocolErrorCode::NotFound, "message not found or already recalled");
  }

  const std::string blank_m =
      "UPDATE messages SET is_recalled=1, ciphertext=NULL, content_nonce=NULL, "
      "wrapped_dek_group=NULL, group_wrap_nonce=NULL, wrapped_dek_audit=NULL WHERE message_id=" +
      quote_str_unlocked(r.target_message_id) + " AND chat_id=" + quote_str_unlocked(r.chat_id);
  if (auto st = exec_unlocked(blank_m); !st.ok()) {
    (void)exec_unlocked("ROLLBACK");
    return st;
  }

  (void)exec_unlocked("UPDATE chat_media_refs SET visibility_state='RECALLED_RETAINED' WHERE message_id=" +
                      quote_str_unlocked(r.target_message_id) + " AND chat_id=" +
                      quote_str_unlocked(r.chat_id) + " AND visibility_state='ACTIVE'");
  // 5. Atomically remove any pinned_messages entry for the recalled message.
  (void)exec_unlocked("DELETE FROM pinned_messages WHERE chat_id=" + quote_str_unlocked(r.chat_id) +
                      " AND message_id=" + quote_str_unlocked(r.target_message_id));
  return exec_unlocked("COMMIT");
}

// Upserts a message's pinned state (`pinned_flag = 1` or `0`) in pinned_messages.
StorageStatus MysqlTrackAStore::set_pinned_flag(std::string_view chat_id,
                                                std::string_view message_id,
                                                std::string_view pinned_by,
                                                bool pinned_flag,
                                                int64_t pinned_at_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  return exec_unlocked(
      "INSERT INTO pinned_messages (chat_id, message_id, pinned_by, pinned_flag, pinned_at_ms) VALUES (" +
      quote_str_unlocked(chat_id) + "," + quote_str_unlocked(message_id) + "," +
      quote_str_unlocked(pinned_by) + "," + std::to_string(pinned_flag ? 1 : 0) + "," +
      std::to_string(pinned_at_ms) +
      ") ON DUPLICATE KEY UPDATE pinned_flag=VALUES(pinned_flag), pinned_at_ms=VALUES(pinned_at_ms)");
}

// Background retention sweep for a single chat in an InnoDB transaction:
// - Short-circuits with 0 deletions if `chats.status = 'archived'` (soft-archive freeze).
// - Marks expired ACTIVE media refs as PURGEABLE while leaving RECALLED_RETAINED untouched.
// - Deletes expired non-recalled messages (`is_recalled = 0`), preserving recall tombstones.
StorageResult<uint64_t> MysqlTrackAStore::prune_expired_messages(std::string_view chat_id,
                                                                 int64_t effective_cutoff_ms) {
  // Atomically mark expired ACTIVE media refs as PURGEABLE (preserving RECALLED_RETAINED
  // for offline audit) and delete expired non-recalled messages.
  // Hard boundary (ST-8): soft-archived chats MUST NEVER be pruned.
  std::lock_guard<std::mutex> lock(mutex_);
  if (auto st = exec_unlocked("START TRANSACTION"); !st.ok()) {
    return StorageResult<uint64_t>::failure(st.code, st.message);
  }
  {
    const std::string chk =
        "SELECT status FROM chats WHERE chat_id=" + quote_str_unlocked(chat_id);
    if (query_unlocked(chk).ok()) {
      MysqlResGuard g{mysql_store_result(conn_)};
      if (MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr) {
        auto* lens = mysql_fetch_lengths(g.res);
        if (field_str(row, lens, 0) == "archived") {
          (void)exec_unlocked("COMMIT");
          return StorageResult<uint64_t>::success(0U);
        }
      }
    }
  }
  (void)exec_unlocked("UPDATE chat_media_refs SET visibility_state='PURGEABLE' WHERE chat_id=" +
                      quote_str_unlocked(chat_id) + " AND created_at_ms < " +
                      std::to_string(effective_cutoff_ms) + " AND visibility_state='ACTIVE'");
  if (auto st = exec_unlocked("DELETE FROM messages WHERE chat_id=" + quote_str_unlocked(chat_id) +
                              " AND created_at_ms < " + std::to_string(effective_cutoff_ms) +
                              " AND is_recalled=0");
      !st.ok()) {
    (void)exec_unlocked("ROLLBACK");
    return StorageResult<uint64_t>::failure(st.code, st.message);
  }
  const uint64_t deleted = last_affected_rows_;
  if (auto cst = exec_unlocked("COMMIT"); !cst.ok()) {
    (void)exec_unlocked("ROLLBACK");
    return StorageResult<uint64_t>::failure(cst.code, cst.message);
  }
  return StorageResult<uint64_t>::success(deleted);
}

// Admin-only audit-vault retention sweep in an InnoDB transaction: clears upload grace timers
// on referenced blobs, transitions aged RECALLED_RETAINED media refs to PURGEABLE, and
// deletes messages_retained rows strictly older than retained_before_ms.
StorageResult<uint64_t> MysqlTrackAStore::prune_retained_messages_older_than(
    int64_t retained_before_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (auto st = exec_unlocked("START TRANSACTION"); !st.ok()) {
    return StorageResult<uint64_t>::failure(st.code, st.message);
  }
  const std::string cut = std::to_string(retained_before_ms);
  (void)exec_unlocked(
      "UPDATE media_blobs b JOIN ("
      "  SELECT DISTINCT r.sha256_hex FROM chat_media_refs r "
      "  JOIN messages_retained mr ON mr.message_id=r.message_id "
      "  WHERE r.visibility_state='RECALLED_RETAINED' AND mr.retained_at_ms < " +
      cut + ") t ON t.sha256_hex=b.sha256_hex SET b.gc_eligible_after_ms=NULL");
  if (auto st = exec_unlocked(
          "UPDATE chat_media_refs r JOIN messages_retained mr ON mr.message_id=r.message_id "
          "SET r.visibility_state='PURGEABLE' "
          "WHERE r.visibility_state='RECALLED_RETAINED' AND mr.retained_at_ms < " +
          cut);
      !st.ok()) {
    (void)exec_unlocked("ROLLBACK");
    return StorageResult<uint64_t>::failure(st.code, st.message);
  }
  if (auto st = exec_unlocked("DELETE FROM messages_retained WHERE retained_at_ms < " + cut);
      !st.ok()) {
    (void)exec_unlocked("ROLLBACK");
    return StorageResult<uint64_t>::failure(st.code, st.message);
  }
  const uint64_t deleted = last_affected_rows_;
  if (auto cst = exec_unlocked("COMMIT"); !cst.ok()) {
    (void)exec_unlocked("ROLLBACK");
    return StorageResult<uint64_t>::failure(cst.code, cst.message);
  }
  return StorageResult<uint64_t>::success(deleted);
}

// Reads an isolated recalled message from messages_retained for authorized offline audit
// decryption; never exposed to regular client sync endpoints.
StorageResult<RetainedMessageRecord> MysqlTrackAStore::fetch_retained_message(
    std::string_view chat_id,
    std::string_view message_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) return StorageResult<RetainedMessageRecord>::failure(ProtocolErrorCode::InternalError, "not connected");
  const std::string sql =
      "SELECT message_id, chat_id, recall_event_id, sender_id, epoch, original_created_at_ms, "
      "ciphertext, content_nonce, wrapped_dek_group, group_wrap_nonce, wrapped_dek_audit, "
      "audit_key_version, sig_sender, merkle_leaf_hash, retained_at_ms FROM messages_retained "
      "WHERE chat_id=" + quote_str_unlocked(chat_id) + " AND message_id=" + quote_str_unlocked(message_id);
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<RetainedMessageRecord>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr;
  if (!row) return StorageResult<RetainedMessageRecord>::failure(ProtocolErrorCode::NotFound, "not found");
  auto* lens = mysql_fetch_lengths(g.res);
  RetainedMessageRecord r;
  r.message_id = field_str(row, lens, 0);
  r.chat_id = field_str(row, lens, 1);
  r.recall_event_id = field_str(row, lens, 2);
  r.sender_id = field_str(row, lens, 3);
  r.epoch = field_u64(row, 4);
  r.original_created_at_ms = field_i64(row, 5);
  r.ciphertext = field_blob(row, lens, 6);
  r.content_nonce = field_blob(row, lens, 7);
  r.wrapped_dek_group = field_blob(row, lens, 8);
  r.group_wrap_nonce = field_blob(row, lens, 9);
  r.wrapped_dek_audit = field_blob(row, lens, 10);
  r.audit_key_version = static_cast<uint32_t>(field_u64(row, 11));
  r.sig_sender = field_fixed<64>(row, lens, 12);
  r.merkle_leaf_hash = field_fixed<32>(row, lens, 13);
  r.retained_at_ms = field_i64(row, 14);
  return StorageResult<RetainedMessageRecord>::success(std::move(r));
}

// ============================================================================
// CAS Media Blobs, Reference Authorization & Garbage Collection
// ============================================================================

// Registers a content-addressed media blob by SHA-256; duplicate re-uploads monotonically
// extend `gc_eligible_after_ms` via GREATEST without overwriting an existing uploader_user_id.
StorageStatus MysqlTrackAStore::register_media_blob(const MediaBlobRecord& b) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, "not connected");
  }
  return exec_unlocked(
      "INSERT INTO media_blobs (sha256_hex, size_bytes, storage_rel_path, mime_hint, "
      "created_at_ms, gc_eligible_after_ms, uploader_user_id) VALUES (" +
      quote_str_unlocked(b.sha256_hex) + "," + std::to_string(b.size_bytes) + "," +
      quote_str_unlocked(b.storage_rel_path) + "," + quote_str_unlocked(b.mime_hint) + "," +
      std::to_string(b.created_at_ms) + "," +
      (b.gc_eligible_after_ms.has_value() ? std::to_string(*b.gc_eligible_after_ms) : "NULL") + "," +
      quote_str_unlocked(b.uploader_user_id) +
      ") ON DUPLICATE KEY UPDATE "
      "gc_eligible_after_ms = CASE "
      "  WHEN VALUES(gc_eligible_after_ms) IS NULL THEN gc_eligible_after_ms "
      "  WHEN gc_eligible_after_ms IS NULL THEN VALUES(gc_eligible_after_ms) "
      "  ELSE GREATEST(gc_eligible_after_ms, VALUES(gc_eligible_after_ms)) END, "
      "uploader_user_id = CASE "
      "  WHEN uploader_user_id = '' THEN VALUES(uploader_user_id) "
      "  ELSE uploader_user_id END");
}

// Binds a registered CAS blob to a Track A message as an ACTIVE chat_media_refs entry and
// clears `media_blobs.gc_eligible_after_ms` so future retention expiry unlocks timely GC.
StorageStatus MysqlTrackAStore::attach_media_ref(std::string_view chat_id,
                                                 std::string_view message_id,
                                                 std::string_view sha256_hex,
                                                 uint64_t epoch,
                                                 int64_t created_at_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto st = exec_unlocked(
      "INSERT INTO chat_media_refs (chat_id, message_id, sha256_hex, epoch, visibility_state, created_at_ms) VALUES (" +
      quote_str_unlocked(chat_id) + "," + quote_str_unlocked(message_id) + "," +
      quote_str_unlocked(sha256_hex) + "," + std::to_string(epoch) + ",'ACTIVE'," +
      std::to_string(created_at_ms) + ")");
  if (st.ok()) {
    (void)exec_unlocked("UPDATE media_blobs SET gc_eligible_after_ms=NULL WHERE sha256_hex=" +
                        quote_str_unlocked(sha256_hex));
  }
  return st;
}

// Authorizes a member's media download in chat_id: prioritizes ACTIVE refs and newest epoch,
// then rejects non-ACTIVE refs (Forbidden), pre-join epochs (`ref_epoch < min_epoch`, Forbidden),
// and retention-expired refs (`ref_created < effective_cutoff_ms`, RetentionExpiredGone).
StorageResult<MediaBlobRecord> MysqlTrackAStore::resolve_authorized_media_download(
    std::string_view chat_id,
    std::string_view sha256_hex,
    int64_t effective_cutoff_ms,
    uint64_t min_epoch) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) return StorageResult<MediaBlobRecord>::failure(ProtocolErrorCode::InternalError, "not connected");
  const std::string sql =
      "SELECT b.sha256_hex, b.size_bytes, b.storage_rel_path, b.mime_hint, b.created_at_ms, "
      "r.visibility_state, r.created_at_ms, r.epoch FROM chat_media_refs r "
      "JOIN media_blobs b ON b.sha256_hex=r.sha256_hex WHERE r.chat_id=" +
      quote_str_unlocked(chat_id) + " AND r.sha256_hex=" + quote_str_unlocked(sha256_hex) +
      " ORDER BY (r.visibility_state='ACTIVE') DESC, r.epoch DESC, r.created_at_ms DESC LIMIT 1";
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<MediaBlobRecord>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr;
  if (!row) return StorageResult<MediaBlobRecord>::failure(ProtocolErrorCode::NotFound, "media ref not found");
  auto* lens = mysql_fetch_lengths(g.res);
  if (field_str(row, lens, 5) != "ACTIVE") {
    return StorageResult<MediaBlobRecord>::failure(ProtocolErrorCode::Forbidden, "media recalled or purgeable");
  }
  if (min_epoch > 0 && field_u64(row, 7) < min_epoch) {
    return StorageResult<MediaBlobRecord>::failure(
        ProtocolErrorCode::Forbidden, "media belongs to an epoch prior to member join");
  }
  if (field_i64(row, 6) < effective_cutoff_ms) {
    return StorageResult<MediaBlobRecord>::failure(ProtocolErrorCode::RetentionExpiredGone, "410 Gone");
  }
  MediaBlobRecord b;
  b.sha256_hex = field_str(row, lens, 0);
  b.size_bytes = field_u64(row, 1);
  b.storage_rel_path = field_str(row, lens, 2);
  b.mime_hint = field_str(row, lens, 3);
  b.created_at_ms = field_i64(row, 4);
  return StorageResult<MediaBlobRecord>::success(std::move(b));
}

// Direct metadata lookup by SHA-256 in media_blobs (used for upload dedup and audit export).
StorageResult<MediaBlobRecord> MysqlTrackAStore::find_media_blob(std::string_view sha256_hex) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageResult<MediaBlobRecord>::failure(ProtocolErrorCode::InternalError, "not connected");
  }
  const std::string sql =
      "SELECT sha256_hex, size_bytes, storage_rel_path, mime_hint, created_at_ms, "
      "gc_eligible_after_ms, uploader_user_id FROM media_blobs WHERE sha256_hex=" +
      quote_str_unlocked(sha256_hex);
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<MediaBlobRecord>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr;
  if (!row) {
    return StorageResult<MediaBlobRecord>::failure(ProtocolErrorCode::NotFound,
                                                   "media blob not found");
  }
  auto* lens = mysql_fetch_lengths(g.res);
  MediaBlobRecord b;
  b.sha256_hex = field_str(row, lens, 0);
  b.size_bytes = field_u64(row, 1);
  b.storage_rel_path = field_str(row, lens, 2);
  b.mime_hint = field_str(row, lens, 3);
  b.created_at_ms = field_i64(row, 4);
  if (row[5] != nullptr) b.gc_eligible_after_ms = field_i64(row, 5);
  b.uploader_user_id = field_str(row, lens, 6);
  return StorageResult<MediaBlobRecord>::success(std::move(b));
}

// Resolves a media blob ONLY if referenced by at least one `users.avatar_sha256` row,
// preventing arbitrary unreferenced or chat-private blob reads via the avatar endpoint.
StorageResult<MediaBlobRecord> MysqlTrackAStore::find_avatar_media_blob(
    std::string_view sha256_hex) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageResult<MediaBlobRecord>::failure(ProtocolErrorCode::InternalError, "not connected");
  }
  const std::string sql =
      "SELECT b.sha256_hex, b.size_bytes, b.storage_rel_path, b.mime_hint, b.created_at_ms, "
      "b.gc_eligible_after_ms, b.uploader_user_id FROM media_blobs b "
      "WHERE b.sha256_hex=" + quote_str_unlocked(sha256_hex) +
      " AND EXISTS (SELECT 1 FROM users u WHERE u.avatar_sha256=b.sha256_hex) LIMIT 1";
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<MediaBlobRecord>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr;
  if (!row) {
    return StorageResult<MediaBlobRecord>::failure(ProtocolErrorCode::NotFound,
                                                   "avatar media blob not found");
  }
  auto* lens = mysql_fetch_lengths(g.res);
  MediaBlobRecord b;
  b.sha256_hex = field_str(row, lens, 0);
  b.size_bytes = field_u64(row, 1);
  b.storage_rel_path = field_str(row, lens, 2);
  b.mime_hint = field_str(row, lens, 3);
  b.created_at_ms = field_i64(row, 4);
  if (row[5] != nullptr) b.gc_eligible_after_ms = field_i64(row, 5);
  b.uploader_user_id = field_str(row, lens, 6);
  return StorageResult<MediaBlobRecord>::success(std::move(b));
}

// Verifies whether principal_id may attach sha256_hex to a new message: allows the original
// uploader, any active member of an active chat holding an ACTIVE ref at `r.epoch >= joined_epoch`
// (zero-copy forwarding), or an unattributed legacy blob with zero prior chat_media_refs.
StorageResult<bool> MysqlTrackAStore::can_principal_reference_media(
    std::string_view principal_id,
    std::string_view sha256_hex) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageResult<bool>::failure(ProtocolErrorCode::InternalError, "not connected");
  }
  const std::string q_sha = quote_str_unlocked(sha256_hex);
  const std::string q_pid = quote_str_unlocked(principal_id);
  std::string uploader;
  {
    const std::string sql = "SELECT uploader_user_id FROM media_blobs WHERE sha256_hex=" + q_sha;
    if (auto qst = query_unlocked(sql); !qst.ok()) {
      return StorageResult<bool>::failure(qst.code, qst.message);
    }
    MysqlResGuard g{mysql_store_result(conn_)};
    MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr;
    if (!row) {
      return StorageResult<bool>::success(false);
    }
    auto* lens = mysql_fetch_lengths(g.res);
    uploader = field_str(row, lens, 0);
  }
  if (!uploader.empty() && uploader == principal_id) {
    return StorageResult<bool>::success(true);
  }
  {
    const std::string sql =
        "SELECT 1 FROM chat_media_refs r "
        "JOIN chat_members cm ON cm.chat_id=r.chat_id AND cm.principal_id=" + q_pid +
        " AND cm.join_state='active' "
        "JOIN chats c ON c.chat_id=r.chat_id AND c.status='active' "
        "WHERE r.sha256_hex=" + q_sha +
        " AND r.visibility_state='ACTIVE' AND r.epoch >= cm.joined_epoch LIMIT 1";
    if (auto qst = query_unlocked(sql); !qst.ok()) {
      return StorageResult<bool>::failure(qst.code, qst.message);
    }
    MysqlResGuard g{mysql_store_result(conn_)};
    if (g.res && mysql_fetch_row(g.res) != nullptr) {
      return StorageResult<bool>::success(true);
    }
  }
  if (uploader.empty()) {
    const std::string sql =
        "SELECT 1 FROM chat_media_refs WHERE sha256_hex=" + q_sha + " LIMIT 1";
    if (auto qst = query_unlocked(sql); !qst.ok()) {
      return StorageResult<bool>::failure(qst.code, qst.message);
    }
    MysqlResGuard g{mysql_store_result(conn_)};
    if (!g.res || mysql_fetch_row(g.res) == nullptr) {
      return StorageResult<bool>::success(true);
    }
  }
  return StorageResult<bool>::success(false);
}

// Sums stored media_blobs bytes attributed to uploader_user_id for per-user quota checks.
StorageResult<uint64_t> MysqlTrackAStore::get_media_storage_usage_bytes(
    std::string_view uploader_user_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageResult<uint64_t>::failure(ProtocolErrorCode::InternalError, "not connected");
  }
  const std::string sql =
      "SELECT COALESCE(SUM(size_bytes), 0) FROM media_blobs WHERE uploader_user_id=" +
      quote_str_unlocked(uploader_user_id);
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<uint64_t>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr;
  return StorageResult<uint64_t>::success(row ? field_u64(row, 0) : 0U);
}

// Sums total stored bytes across all media_blobs rows for server-wide storage cap checks.
StorageResult<uint64_t> MysqlTrackAStore::get_total_media_storage_usage_bytes() {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageResult<uint64_t>::failure(ProtocolErrorCode::InternalError, "not connected");
  }
  const std::string sql = "SELECT COALESCE(SUM(size_bytes), 0) FROM media_blobs";
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<uint64_t>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr;
  return StorageResult<uint64_t>::success(row ? field_u64(row, 0) : 0U);
}

// Atomic CAS GC sweep in an InnoDB transaction: selects up to batch_limit blobs whose upload
// grace window elapsed (`gc_eligible_after_ms IS NULL OR <= now_ms`) with ZERO ACTIVE /
// RECALLED_RETAINED refs and ZERO `users.avatar_sha256` references, deletes PURGEABLE refs
// and media_blobs rows, and returns the evicted records so caller can unlink disk files.
StorageResult<std::vector<MediaBlobRecord>> MysqlTrackAStore::collect_and_delete_unreferenced_blobs(
    uint32_t batch_limit,
    int64_t now_ms) {
  // CAS GC InnoDB transaction: collect media_blobs whose upload grace period elapsed (ST-2),
  // with zero ACTIVE/RECALLED_RETAINED chat_media_refs (BD-6) and not referenced by users.avatar_sha256 (ST-4).
  std::lock_guard<std::mutex> lock(mutex_);
  if (auto st = exec_unlocked("START TRANSACTION"); !st.ok()) {
    return StorageResult<std::vector<MediaBlobRecord>>::failure(st.code, st.message);
  }
  const std::string q =
      "SELECT b.sha256_hex, b.size_bytes, b.storage_rel_path, b.mime_hint, b.created_at_ms "
      "FROM media_blobs b "
      "WHERE (b.gc_eligible_after_ms IS NULL OR b.gc_eligible_after_ms <= " +
      std::to_string(now_ms) + ") "
      "AND NOT EXISTS ("
      "  SELECT 1 FROM chat_media_refs r WHERE r.sha256_hex=b.sha256_hex "
      "  AND r.visibility_state IN ('ACTIVE','RECALLED_RETAINED')"
      ") AND NOT EXISTS ("
      "  SELECT 1 FROM users u WHERE u.avatar_sha256=b.sha256_hex"
      ") LIMIT " +
      std::to_string(batch_limit);
  if (auto qst = query_unlocked(q); !qst.ok()) {
    (void)exec_unlocked("ROLLBACK");
    return StorageResult<std::vector<MediaBlobRecord>>::failure(qst.code, qst.message);
  }
  std::vector<MediaBlobRecord> out;
  {
    MysqlResGuard g{mysql_store_result(conn_)};
    while (MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr) {
      auto* lens = mysql_fetch_lengths(g.res);
      MediaBlobRecord b;
      b.sha256_hex = field_str(row, lens, 0);
      b.size_bytes = field_u64(row, 1);
      b.storage_rel_path = field_str(row, lens, 2);
      b.mime_hint = field_str(row, lens, 3);
      b.created_at_ms = field_i64(row, 4);
      out.push_back(std::move(b));
    }
  }
  for (const auto& b : out) {
    (void)exec_unlocked("DELETE FROM chat_media_refs WHERE sha256_hex=" +
                        quote_str_unlocked(b.sha256_hex) + " AND visibility_state='PURGEABLE'");
    (void)exec_unlocked("DELETE FROM media_blobs WHERE sha256_hex=" + quote_str_unlocked(b.sha256_hex));
  }
  if (auto cst = exec_unlocked("COMMIT"); !cst.ok()) {
    (void)exec_unlocked("ROLLBACK");
    return StorageResult<std::vector<MediaBlobRecord>>::failure(cst.code, cst.message);
  }
  return StorageResult<std::vector<MediaBlobRecord>>::success(std::move(out));
}

// ============================================================================
// Merkle Checkpoints & Tamper-Evident Audit Hash Chain
// ============================================================================

// Returns the highest-checkpoint_seq Merkle checkpoint for chat_id, or std::nullopt if none.
StorageResult<std::optional<MerkleCheckpointRecord>> MysqlTrackAStore::latest_checkpoint(
    std::string_view chat_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) return StorageResult<std::optional<MerkleCheckpointRecord>>::failure(ProtocolErrorCode::InternalError, "not connected");
  const std::string sql =
      "SELECT checkpoint_id, chat_id, checkpoint_seq, epoch, range_start_seq, range_end_seq, "
      "prev_checkpoint_hash, merkle_root, server_sig, created_at_ms FROM merkle_checkpoints "
      "WHERE chat_id=" + quote_str_unlocked(chat_id) + " ORDER BY checkpoint_seq DESC LIMIT 1";
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<std::optional<MerkleCheckpointRecord>>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr;
  if (!row) return StorageResult<std::optional<MerkleCheckpointRecord>>::success(std::nullopt);
  auto* lens = mysql_fetch_lengths(g.res);
  MerkleCheckpointRecord c;
  c.checkpoint_id = field_str(row, lens, 0);
  c.chat_id = field_str(row, lens, 1);
  c.checkpoint_seq = field_u64(row, 2);
  c.epoch = field_u64(row, 3);
  c.range_start_seq = field_u64(row, 4);
  c.range_end_seq = field_u64(row, 5);
  c.prev_checkpoint_hash = field_fixed<32>(row, lens, 6);
  c.merkle_root = field_fixed<32>(row, lens, 7);
  c.server_sig = field_fixed<64>(row, lens, 8);
  c.created_at_ms = field_i64(row, 9);
  return StorageResult<std::optional<MerkleCheckpointRecord>>::success(std::move(c));
}

// Appends a signed Merkle checkpoint row chaining prev_checkpoint_hash -> merkle_root.
StorageStatus MysqlTrackAStore::append_checkpoint(const MerkleCheckpointRecord& c) {
  std::lock_guard<std::mutex> lock(mutex_);
  return exec_unlocked(
      "INSERT INTO merkle_checkpoints (checkpoint_id, chat_id, checkpoint_seq, epoch, "
      "range_start_seq, range_end_seq, prev_checkpoint_hash, merkle_root, server_sig, created_at_ms) VALUES (" +
      quote_str_unlocked(c.checkpoint_id) + "," + quote_str_unlocked(c.chat_id) + "," +
      std::to_string(c.checkpoint_seq) + "," + std::to_string(c.epoch) + "," +
      std::to_string(c.range_start_seq) + "," + std::to_string(c.range_end_seq) + "," +
      quote_blob(c.prev_checkpoint_hash.data(), c.prev_checkpoint_hash.size()) + "," +
      quote_blob(c.merkle_root.data(), c.merkle_root.size()) + "," +
      quote_blob(c.server_sig.data(), c.server_sig.size()) + "," +
      std::to_string(c.created_at_ms) + ")");
}

// Appends an immutable entry to audit_logs storing both prev_log_hash and entry_hash to
// maintain the server's tamper-evident SHA-256 audit hash chain.
StorageStatus MysqlTrackAStore::append_audit_log(const AuditLogRecord& a) {
  std::lock_guard<std::mutex> lock(mutex_);
  return exec_unlocked(
      "INSERT INTO audit_logs (audit_id, actor_id, actor_kind, action_type, target_chat_id, "
      "target_entity_id, metadata_json, prev_log_hash, entry_hash, created_at_ms) VALUES (" +
      quote_str_unlocked(a.audit_id) + "," + quote_str_unlocked(a.actor_id) + "," +
      quote_str_unlocked(a.actor_kind) + "," + quote_str_unlocked(a.action_type) + "," +
      (a.target_chat_id ? quote_str_unlocked(*a.target_chat_id) : "NULL") + "," +
      (a.target_entity_id ? quote_str_unlocked(*a.target_entity_id) : "NULL") + "," +
      quote_str_unlocked(a.metadata_json) + "," +
      quote_blob(a.prev_log_hash.data(), a.prev_log_hash.size()) + "," +
      quote_blob(a.entry_hash.data(), a.entry_hash.size()) + "," +
      std::to_string(a.created_at_ms) + ")");
}

// Lists audit_logs newest-first with deterministic `(created_at_ms DESC, audit_id DESC)`
// tie-breaking so callers can inspect or reconstruct the tail of the audit hash chain.
StorageResult<std::vector<AuditLogRecord>> MysqlTrackAStore::list_audit_logs(uint32_t limit) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) return StorageResult<std::vector<AuditLogRecord>>::failure(ProtocolErrorCode::InternalError, "not connected");
  const std::string sql =
      "SELECT audit_id, actor_id, actor_kind, action_type, target_chat_id, target_entity_id, "
      "metadata_json, prev_log_hash, entry_hash, created_at_ms FROM audit_logs ORDER BY created_at_ms DESC, audit_id DESC LIMIT " +
      std::to_string(limit);
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<std::vector<AuditLogRecord>>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  std::vector<AuditLogRecord> out;
  while (MYSQL_ROW row = mysql_fetch_row(g.res)) {
    auto* lens = mysql_fetch_lengths(g.res);
    AuditLogRecord a;
    a.audit_id = field_str(row, lens, 0);
    a.actor_id = field_str(row, lens, 1);
    a.actor_kind = field_str(row, lens, 2);
    a.action_type = field_str(row, lens, 3);
    if (row[4] != nullptr) a.target_chat_id = field_str(row, lens, 4);
    if (row[5] != nullptr) a.target_entity_id = field_str(row, lens, 5);
    a.metadata_json = field_str(row, lens, 6);
    a.prev_log_hash = field_fixed<32>(row, lens, 7);
    a.entry_hash = field_fixed<32>(row, lens, 8);
    a.created_at_ms = field_i64(row, 9);
    out.push_back(std::move(a));
  }
  return StorageResult<std::vector<AuditLogRecord>>::success(std::move(out));
}

// ============================================================================
// Invite Tokens
// ============================================================================

// Persists a new registration invite token (only its SHA-256 digest is stored, never plaintext).
StorageStatus MysqlTrackAStore::create_invite_token(const InviteTokenRecord& invite) {
  std::lock_guard<std::mutex> lock(mutex_);
  return exec_unlocked(
      "INSERT INTO invite_tokens (invite_id, token_hash_sha256, created_by, max_uses, used_count, "
      "expires_at_ms, revoked_at_ms, note, created_at_ms) VALUES (" +
      quote_str_unlocked(invite.invite_id) + "," +
      quote_str_unlocked(invite.token_hash_sha256) + "," +
      quote_str_unlocked(invite.created_by) + "," +
      std::to_string(invite.max_uses) + "," +
      std::to_string(invite.used_count) + "," +
      std::to_string(invite.expires_at_ms) + "," +
      (invite.revoked_at_ms ? std::to_string(*invite.revoked_at_ms) : "NULL") + "," +
      quote_str_unlocked(invite.note) + "," +
      std::to_string(invite.created_at_ms) + ")");
}

// Atomically consumes one use of an invite token via a single conditional InnoDB UPDATE
// (`revoked_at_ms IS NULL`, `expires_at_ms > now_ms`, and `used_count < max_uses`) and fetches
// the updated token record; returns AuthenticationFailed if invalid, expired, revoked, or exhausted.
StorageResult<InviteTokenRecord> MysqlTrackAStore::consume_invite_token_atomic(
    std::string_view token_hash_sha256,
    int64_t now_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageResult<InviteTokenRecord>::failure(
        ProtocolErrorCode::InternalError, "not connected");
  }
  const std::string upd =
      "UPDATE invite_tokens SET used_count = used_count + 1 "
      "WHERE token_hash_sha256=" + quote_str_unlocked(token_hash_sha256) +
      " AND revoked_at_ms IS NULL AND expires_at_ms > " + std::to_string(now_ms) +
      " AND used_count < max_uses";
  if (auto st = exec_unlocked(upd); !st.ok()) {
    return StorageResult<InviteTokenRecord>::failure(st.code, st.message);
  }
  if (last_affected_rows_ != 1) {
    return StorageResult<InviteTokenRecord>::failure(
        ProtocolErrorCode::AuthenticationFailed, "invalid, expired, revoked, or exhausted invite token");
  }
  const std::string sel =
      "SELECT invite_id, token_hash_sha256, created_by, max_uses, used_count, "
      "expires_at_ms, revoked_at_ms, note, created_at_ms "
      "FROM invite_tokens WHERE token_hash_sha256=" + quote_str_unlocked(token_hash_sha256);
  if (auto qst = query_unlocked(sel); !qst.ok()) {
    return StorageResult<InviteTokenRecord>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  MYSQL_ROW row = mysql_fetch_row(g.res);
  if (row == nullptr) {
    return StorageResult<InviteTokenRecord>::failure(ProtocolErrorCode::NotFound, "invite not found");
  }
  auto* lens = mysql_fetch_lengths(g.res);
  InviteTokenRecord rec;
  rec.invite_id = field_str(row, lens, 0);
  rec.token_hash_sha256 = field_str(row, lens, 1);
  rec.created_by = field_str(row, lens, 2);
  rec.max_uses = static_cast<uint32_t>(field_u64(row, 3));
  rec.used_count = static_cast<uint32_t>(field_u64(row, 4));
  rec.expires_at_ms = field_i64(row, 5);
  if (row[6] != nullptr) rec.revoked_at_ms = field_i64(row, 6);
  rec.note = field_str(row, lens, 7);
  rec.created_at_ms = field_i64(row, 8);
  return StorageResult<InviteTokenRecord>::success(std::move(rec));
}

// Lists invite token metadata newest-first up to limit for administrative management.
StorageResult<std::vector<InviteTokenRecord>> MysqlTrackAStore::list_invite_tokens(uint32_t limit) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageResult<std::vector<InviteTokenRecord>>::failure(
        ProtocolErrorCode::InternalError, "not connected");
  }
  const std::string sql =
      "SELECT invite_id, token_hash_sha256, created_by, max_uses, used_count, "
      "expires_at_ms, revoked_at_ms, note, created_at_ms "
      "FROM invite_tokens ORDER BY created_at_ms DESC LIMIT " + std::to_string(limit);
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<std::vector<InviteTokenRecord>>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  std::vector<InviteTokenRecord> out;
  while (MYSQL_ROW row = mysql_fetch_row(g.res)) {
    auto* lens = mysql_fetch_lengths(g.res);
    InviteTokenRecord rec;
    rec.invite_id = field_str(row, lens, 0);
    rec.token_hash_sha256 = field_str(row, lens, 1);
    rec.created_by = field_str(row, lens, 2);
    rec.max_uses = static_cast<uint32_t>(field_u64(row, 3));
    rec.used_count = static_cast<uint32_t>(field_u64(row, 4));
    rec.expires_at_ms = field_i64(row, 5);
    if (row[6] != nullptr) rec.revoked_at_ms = field_i64(row, 6);
    rec.note = field_str(row, lens, 7);
    rec.created_at_ms = field_i64(row, 8);
    out.push_back(std::move(rec));
  }
  return StorageResult<std::vector<InviteTokenRecord>>::success(std::move(out));
}

// Revokes an invite token by stamping revoked_at_ms; returns NotFound if invite_id is unknown.
StorageStatus MysqlTrackAStore::revoke_invite_token(std::string_view invite_id,
                                                    int64_t revoked_at_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  return exec_update_expect_found_unlocked(
      "UPDATE invite_tokens SET revoked_at_ms=" + std::to_string(revoked_at_ms) +
          " WHERE invite_id=" + quote_str_unlocked(invite_id),
      "invite token not found");
}

// ============================================================================
// User Profiles, Chat Governance, Moderation & Reactions
// ============================================================================

// Updates a user's mutable profile fields (display_name, avatar_sha256, bio, and active
// GPG fingerprint/public-key summary); returns NotFound if user_id does not exist.
StorageStatus MysqlTrackAStore::update_user_profile(std::string_view user_id,
                                                    std::string_view display_name,
                                                    std::string_view avatar_sha256,
                                                    std::string_view bio,
                                                    std::string_view gpg_key_fingerprint,
                                                    std::string_view gpg_public_key_armored) {
  std::lock_guard<std::mutex> lock(mutex_);
  return exec_update_expect_found_unlocked(
      "UPDATE users SET display_name=" + quote_str_unlocked(display_name) +
          ", avatar_sha256=" + quote_str_unlocked(avatar_sha256) +
          ", bio=" + quote_str_unlocked(bio) +
          ", gpg_key_fingerprint=" + quote_str_unlocked(gpg_key_fingerprint) +
          ", gpg_public_key_armored=" + quote_str_unlocked(gpg_public_key_armored) +
          " WHERE user_id=" + quote_str_unlocked(user_id),
      "user not found");
}

// Updates a user's direct-message admission policy (`dm_policy`); returns NotFound if missing.
StorageStatus MysqlTrackAStore::set_user_dm_policy(std::string_view user_id,
                                                   std::string_view dm_policy) {
  std::lock_guard<std::mutex> lock(mutex_);
  return exec_update_expect_found_unlocked(
      "UPDATE users SET dm_policy=" + quote_str_unlocked(dm_policy) +
          " WHERE user_id=" + quote_str_unlocked(user_id),
      "user not found");
}

// Updates a chat's display title; returns NotFound if chat_id does not exist.
StorageStatus MysqlTrackAStore::rename_chat(std::string_view chat_id, std::string_view new_title) {
  std::lock_guard<std::mutex> lock(mutex_);
  return exec_update_expect_found_unlocked(
      "UPDATE chats SET title=" + quote_str_unlocked(new_title) +
          " WHERE chat_id=" + quote_str_unlocked(chat_id),
      "chat not found");
}

// Atomically transfers chat ownership in an InnoDB transaction: demotes from_owner_id (must be
// active owner, else Forbidden) to admin and promotes active target to_user_id (else NotFound)
// to owner, resetting both permission masks to role defaults.
StorageStatus MysqlTrackAStore::transfer_chat_ownership_atomic(std::string_view chat_id,
                                                               std::string_view from_owner_id,
                                                               std::string_view to_user_id,
                                                               int64_t now_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (auto st = exec_unlocked("START TRANSACTION"); !st.ok()) return st;
  const uint64_t admin_mask = shared::identity::default_permission_mask(ChatRole::Admin);
  const uint64_t owner_mask = shared::identity::default_permission_mask(ChatRole::Owner);
  const std::string demote =
      "UPDATE chat_members SET role='admin', permission_mask=" + std::to_string(admin_mask) +
      ", updated_at_ms=" + std::to_string(now_ms) +
      " WHERE chat_id=" + quote_str_unlocked(chat_id) +
      " AND principal_id=" + quote_str_unlocked(from_owner_id) +
      " AND role='owner' AND join_state='active'";
  if (auto st = exec_unlocked(demote); !st.ok() || last_affected_rows_ == 0) {
    (void)exec_unlocked("ROLLBACK");
    return st.ok() ? StorageStatus::error(ProtocolErrorCode::Forbidden, "caller is not an active chat owner") : st;
  }
  const std::string promote =
      "UPDATE chat_members SET role='owner', permission_mask=" + std::to_string(owner_mask) +
      ", updated_at_ms=" + std::to_string(now_ms) +
      " WHERE chat_id=" + quote_str_unlocked(chat_id) +
      " AND principal_id=" + quote_str_unlocked(to_user_id) +
      " AND join_state='active'";
  if (auto st = exec_unlocked(promote); !st.ok() || last_affected_rows_ == 0) {
    (void)exec_unlocked("ROLLBACK");
    return st.ok() ? StorageStatus::error(ProtocolErrorCode::NotFound, "target active member not found") : st;
  }
  return exec_unlocked("COMMIT");
}

// Sets or clears (0) a member's speaking mute deadline (`muted_until_ms`); requires active membership.
StorageStatus MysqlTrackAStore::set_member_muted_until(std::string_view chat_id,
                                                       std::string_view target_principal_id,
                                                       int64_t muted_until_ms,
                                                       int64_t now_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  return exec_update_expect_found_unlocked(
      "UPDATE chat_members SET muted_until_ms=" + std::to_string(muted_until_ms) +
          ", updated_at_ms=" + std::to_string(now_ms) +
          " WHERE chat_id=" + quote_str_unlocked(chat_id) +
          " AND principal_id=" + quote_str_unlocked(target_principal_id) +
          " AND join_state='active'",
      "active chat member not found");
}

// Sets or clears a member's personal notification-mute deadline (`notifications_muted_until_ms`).
StorageStatus MysqlTrackAStore::set_member_notifications_muted_until(
    std::string_view chat_id,
    std::string_view principal_id,
    int64_t muted_until_ms,
    int64_t now_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  return exec_update_expect_found_unlocked(
      "UPDATE chat_members SET notifications_muted_until_ms=" +
          std::to_string(muted_until_ms) +
          ", updated_at_ms=" + std::to_string(now_ms) +
          " WHERE chat_id=" + quote_str_unlocked(chat_id) +
          " AND principal_id=" + quote_str_unlocked(principal_id) +
          " AND join_state='active'",
      "active chat member not found");
}

// Updates a chat's per-sender slow-mode rate limit (`slow_mode_max_msgs_per_min`, 0 = disabled).
StorageStatus MysqlTrackAStore::update_chat_slow_mode(std::string_view chat_id,
                                                      uint32_t max_msgs_per_min) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, "not connected");
  }
  return exec_update_expect_found_unlocked(
      "UPDATE chats SET slow_mode_max_msgs_per_min=" + std::to_string(max_msgs_per_min) +
          " WHERE chat_id=" + quote_str_unlocked(chat_id),
      "chat not found");
}

// Applies per-chat policy overrides (retention, slow mode, @all limit, guest access, media
// upload, member invite, and extensible extra_policy_json); returns NotFound if missing.
StorageStatus MysqlTrackAStore::update_chat_policy(std::string_view chat_id,
                                                   const ChatPolicyRecord& policy) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageStatus::error(ProtocolErrorCode::InternalError, "not connected");
  }
  const std::string sql =
      "UPDATE chats SET retention_days_override=" +
      (policy.retention_days_override ? std::to_string(*policy.retention_days_override) : "NULL") +
      ", slow_mode_max_msgs_per_min=" + std::to_string(policy.slow_mode_max_msgs_per_min) +
      ", mention_all_daily_limit_override=" +
      (policy.mention_all_daily_limit_override
           ? std::to_string(*policy.mention_all_daily_limit_override)
           : "NULL") +
      ", allow_guests_override=" +
      (policy.allow_guests_override ? (*policy.allow_guests_override ? "1" : "0") : "NULL") +
      ", allow_media_upload=" + (policy.allow_media_upload ? "1" : "0") +
      ", allow_member_invite=" + (policy.allow_member_invite ? "1" : "0") +
      ", extra_policy_json=" +
      quote_str_unlocked(policy.extra_policy_json.empty() ? std::string_view("{}")
                                                          : policy.extra_policy_json) +
      " WHERE chat_id=" + quote_str_unlocked(chat_id);
  return exec_update_expect_found_unlocked(sql, "chat not found");
}

// Counts messages sent by sender_id in chat_id strictly after since_ms for slow-mode enforcement.
StorageResult<uint32_t> MysqlTrackAStore::count_recent_messages_by_sender(
    std::string_view chat_id,
    std::string_view sender_id,
    int64_t since_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageResult<uint32_t>::failure(ProtocolErrorCode::InternalError, "not connected");
  }
  const std::string sql = "SELECT COUNT(*) FROM messages WHERE chat_id=" +
                          quote_str_unlocked(chat_id) +
                          " AND sender_id=" + quote_str_unlocked(sender_id) +
                          " AND created_at_ms>" + std::to_string(since_ms);
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<uint32_t>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr;
  if (!row) return StorageResult<uint32_t>::success(0);
  return StorageResult<uint32_t>::success(static_cast<uint32_t>(field_u64(row, 0)));
}

// Idempotently adds (ON DUPLICATE KEY UPDATE) or removes a principal's emoji reaction.
StorageStatus MysqlTrackAStore::toggle_message_reaction(std::string_view chat_id,
                                                        std::string_view message_id,
                                                        std::string_view principal_id,
                                                        std::string_view emoji,
                                                        bool add,
                                                        int64_t now_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (add) {
    return exec_unlocked(
        "INSERT INTO message_reactions (chat_id, message_id, principal_id, emoji, created_at_ms) VALUES (" +
        quote_str_unlocked(chat_id) + "," + quote_str_unlocked(message_id) + "," +
        quote_str_unlocked(principal_id) + "," + quote_str_unlocked(emoji) + "," +
        std::to_string(now_ms) + ") ON DUPLICATE KEY UPDATE created_at_ms=VALUES(created_at_ms)");
  }
  return exec_unlocked("DELETE FROM message_reactions WHERE chat_id=" + quote_str_unlocked(chat_id) +
                       " AND message_id=" + quote_str_unlocked(message_id) +
                       " AND principal_id=" + quote_str_unlocked(principal_id) +
                       " AND emoji=" + quote_str_unlocked(emoji));
}

// ============================================================================
// User Blocks, Reverse Sync, Pinned Queries & Discovery
// ============================================================================

// Idempotently adds (`INSERT IGNORE`) or removes a directional block (`blocker -> blocked`).
StorageStatus MysqlTrackAStore::set_user_block(std::string_view blocker_user_id,
                                               std::string_view blocked_user_id,
                                               bool block,
                                               int64_t now_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (block) {
    return exec_unlocked(
        "INSERT IGNORE INTO user_blocks (blocker_user_id, blocked_user_id, created_at_ms) VALUES (" +
        quote_str_unlocked(blocker_user_id) + "," + quote_str_unlocked(blocked_user_id) + "," +
        std::to_string(now_ms) + ")");
  }
  return exec_unlocked("DELETE FROM user_blocks WHERE blocker_user_id=" +
                       quote_str_unlocked(blocker_user_id) +
                       " AND blocked_user_id=" + quote_str_unlocked(blocked_user_id));
}

// Returns true iff blocker_user_id currently blocks blocked_user_id.
StorageResult<bool> MysqlTrackAStore::is_user_blocked(std::string_view blocker_user_id,
                                                      std::string_view blocked_user_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageResult<bool>::failure(ProtocolErrorCode::InternalError, "not connected");
  }
  const std::string sql =
      "SELECT 1 FROM user_blocks WHERE blocker_user_id=" + quote_str_unlocked(blocker_user_id) +
      " AND blocked_user_id=" + quote_str_unlocked(blocked_user_id) + " LIMIT 1";
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<bool>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  return StorageResult<bool>::success(g.res && mysql_fetch_row(g.res) != nullptr);
}

// Lists all user IDs blocked by blocker_user_id ordered most-recently-blocked first.
StorageResult<std::vector<std::string>> MysqlTrackAStore::list_blocked_users(
    std::string_view blocker_user_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageResult<std::vector<std::string>>::failure(
        ProtocolErrorCode::InternalError, "not connected");
  }
  const std::string sql =
      "SELECT blocked_user_id FROM user_blocks WHERE blocker_user_id=" +
      quote_str_unlocked(blocker_user_id) + " ORDER BY created_at_ms DESC";
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<std::vector<std::string>>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  std::vector<std::string> out;
  while (MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr) {
    auto* lens = mysql_fetch_lengths(g.res);
    out.push_back(field_str(row, lens, 0));
  }
  return StorageResult<std::vector<std::string>>::success(std::move(out));
}

// Backward-paginated Track A history fetch (`chat_seq < before_chat_seq`):
// - Enforces `m.created_at_ms >= effective_cutoff_ms` and `m.epoch >= min_epoch` (joined_epoch).
// - Masks recalled rows identically to `fetch_sync_page` via LEFT JOIN recall_events.
// - Queries DESC with `safe_limit + 1` to compute `has_more`, then reverses items into
//   ascending chronological order and populates earliest/next sequence bounds.
StorageResult<SyncPageResult> MysqlTrackAStore::fetch_sync_page_before(
    std::string_view chat_id,
    uint64_t before_chat_seq,
    int64_t effective_cutoff_ms,
    uint32_t limit,
    uint64_t min_epoch) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageResult<SyncPageResult>::failure(ProtocolErrorCode::InternalError, "not connected");
  }
  const uint32_t safe_limit = std::clamp<uint32_t>(limit, 1U, 500U);
  const std::string sql =
      "SELECT m.message_id, m.chat_id, m.chat_seq, m.sender_id, m.sender_device_id, m.epoch, "
      "m.created_at_ms, m.is_recalled, m.ciphertext, m.content_nonce, m.wrapped_dek_group, "
      "m.group_wrap_nonce, m.wrapped_dek_audit, m.audit_key_version, m.sig_sender, m.merkle_leaf_hash, "
      "r.recall_event_id, r.actor_id, r.actor_role, r.reason_code, r.recalled_at_ms, r.tombstone_sig, r.tombstone_leaf_hash, "
      "m.reply_to_message_id, m.mentioned_principal_ids_json, m.mention_all, "
      "CASE WHEN m.reply_to_message_id IS NOT NULL AND (p.message_id IS NULL OR p.is_recalled=1) THEN 1 ELSE 0 END, "
      "CASE WHEN m.reply_to_message_id IS NOT NULL AND p.message_id IS NOT NULL AND p.is_recalled=0 THEN p.chat_seq ELSE 0 END "
      "FROM messages m LEFT JOIN recall_events r ON r.target_message_id=m.message_id "
      "LEFT JOIN messages p ON p.message_id=m.reply_to_message_id "
      "WHERE m.chat_id=" + quote_str_unlocked(chat_id) + " AND m.chat_seq < " +
      std::to_string(before_chat_seq) + " AND m.created_at_ms >= " +
      std::to_string(effective_cutoff_ms) + " AND m.epoch >= " + std::to_string(min_epoch) +
      " ORDER BY m.chat_seq DESC LIMIT " +
      std::to_string(safe_limit + 1U);
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<SyncPageResult>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  SyncPageResult page;
  page.effective_cutoff_ms = effective_cutoff_ms;
  while (MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr) {
    if (page.items.size() == safe_limit) {
      page.has_more = true;
      break;
    }
    auto* lens = mysql_fetch_lengths(g.res);
    SyncItemRecord item;
    auto& m = item.message;
    m.message_id = field_str(row, lens, 0);
    m.chat_id = field_str(row, lens, 1);
    m.chat_seq = field_u64(row, 2);
    m.sender_id = field_str(row, lens, 3);
    m.sender_device_id = field_str(row, lens, 4);
    m.epoch = field_u64(row, 5);
    m.created_at_ms = field_i64(row, 6);
    m.is_recalled = field_i64(row, 7) != 0;
    m.audit_key_version = static_cast<uint32_t>(field_u64(row, 13));
    m.sig_sender = field_fixed<64>(row, lens, 14);
    m.merkle_leaf_hash = field_fixed<32>(row, lens, 15);
    if (row[23] != nullptr) m.reply_to_message_id = field_str(row, lens, 23);
    if (row[24] != nullptr) {
      const std::string mj = field_str(row, lens, 24);
      size_t pos = 0;
      while ((pos = mj.find('"', pos)) != std::string::npos) {
        const size_t end = mj.find('"', pos + 1U);
        if (end == std::string::npos) break;
        if (end > pos + 1U) m.mentioned_principal_ids.push_back(mj.substr(pos + 1U, end - pos - 1U));
        pos = end + 1U;
      }
    }
    m.mention_all = field_i64(row, 25) != 0;
    m.reply_target_recalled = field_i64(row, 26) != 0;
    m.reply_to_chat_seq = field_u64(row, 27);
    if (!m.is_recalled) {
      m.ciphertext = field_blob(row, lens, 8);
      m.content_nonce = field_blob(row, lens, 9);
      m.wrapped_dek_group = field_blob(row, lens, 10);
      m.group_wrap_nonce = field_blob(row, lens, 11);
      m.wrapped_dek_audit = field_blob(row, lens, 12);
    } else if (row[16] != nullptr) {
      RecallEventRecord tomb;
      tomb.recall_event_id = field_str(row, lens, 16);
      tomb.chat_id = m.chat_id;
      tomb.target_message_id = m.message_id;
      tomb.actor_id = field_str(row, lens, 17);
      tomb.actor_role = field_str(row, lens, 18);
      tomb.reason_code = static_cast<uint32_t>(field_u64(row, 19));
      tomb.recalled_at_ms = field_i64(row, 20);
      tomb.tombstone_sig = field_fixed<64>(row, lens, 21);
      tomb.tombstone_leaf_hash = field_fixed<32>(row, lens, 22);
      item.recall_tombstone = std::move(tomb);
    }
    page.items.push_back(std::move(item));
  }

  std::reverse(page.items.begin(), page.items.end());
  if (!page.items.empty()) {
    page.earliest_chat_seq = page.items.front().message.chat_seq;
    page.next_after_chat_seq = page.items.back().message.chat_seq;
  }
  return StorageResult<SyncPageResult>::success(std::move(page));
}

// Lists pinned message IDs for chat_id newest-pinned-first, joining messages to exclude
// recalled rows (`m.is_recalled = 0`) defensively.
StorageResult<std::vector<std::string>> MysqlTrackAStore::list_pinned_message_ids(
    std::string_view chat_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageResult<std::vector<std::string>>::failure(
        ProtocolErrorCode::InternalError, "not connected");
  }
  const std::string sql =
      "SELECT p.message_id FROM pinned_messages p "
      "JOIN messages m ON m.message_id=p.message_id AND m.chat_id=p.chat_id "
      "WHERE p.chat_id=" + quote_str_unlocked(chat_id) +
      " AND p.pinned_flag=1 AND m.is_recalled=0 ORDER BY p.pinned_at_ms DESC";
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<std::vector<std::string>>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  std::vector<std::string> out;
  while (MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr) {
    auto* lens = mysql_fetch_lengths(g.res);
    out.push_back(field_str(row, lens, 0));
  }
  return StorageResult<std::vector<std::string>>::success(std::move(out));
}

// Counts unread non-recalled messages sent by others after last_read_seq within the retention
// window that either set `mention_all = 1` or match the quoted principal_id via MySQL LOCATE().
StorageResult<uint64_t> MysqlTrackAStore::count_unread_mentions(std::string_view chat_id,
                                                                std::string_view principal_id,
                                                                uint64_t last_read_seq,
                                                                int64_t effective_cutoff_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageResult<uint64_t>::failure(ProtocolErrorCode::InternalError, "not connected");
  }
  const std::string quoted_pid = "\"" + std::string(principal_id) + "\"";
  const std::string sql =
      "SELECT COUNT(*) FROM messages WHERE chat_id=" + quote_str_unlocked(chat_id) +
      " AND chat_seq > " + std::to_string(last_read_seq) +
      " AND created_at_ms >= " + std::to_string(effective_cutoff_ms) +
      " AND is_recalled=0 AND sender_id != " + quote_str_unlocked(principal_id) +
      " AND (mention_all=1 OR LOCATE(" + quote_str_unlocked(quoted_pid) +
      ", mentioned_principal_ids_json) > 0)";
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<uint64_t>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  uint64_t cnt = 0;
  if (MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr) {
    cnt = field_u64(row, 0);
  }
  return StorageResult<uint64_t>::success(cnt);
}

// Case-insensitive substring search over active users' username and display_name (capped at 20),
// escaping LIKE wildcards ('%', '_', and backslash) before quoting for MySQL LIKE evaluation.
StorageResult<std::vector<UserRecord>> MysqlTrackAStore::search_users(std::string_view query,
                                                                      uint32_t limit) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageResult<std::vector<UserRecord>>::failure(
        ProtocolErrorCode::InternalError, "not connected");
  }
  const uint32_t safe_limit = std::clamp<uint32_t>(limit, 1U, 20U);
  std::string like_pat = "%";
  for (char c : query) {
    if (c == '%' || c == '_' || c == '\\') like_pat.push_back('\\');
    like_pat.push_back(c);
  }
  like_pat.push_back('%');
  const std::string q_like = quote_str_unlocked(like_pat);
  const std::string sql =
      "SELECT user_id, username, display_name, avatar_sha256, bio, status FROM users "
      "WHERE status='active' AND (LOWER(username) LIKE LOWER(" + q_like +
      ") OR LOWER(display_name) LIKE LOWER(" + q_like + ")) ORDER BY username ASC LIMIT " +
      std::to_string(safe_limit);
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<std::vector<UserRecord>>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  std::vector<UserRecord> out;
  while (MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr) {
    auto* lens = mysql_fetch_lengths(g.res);
    UserRecord u;
    u.user_id = field_str(row, lens, 0);
    u.username = field_str(row, lens, 1);
    u.display_name = field_str(row, lens, 2);
    u.avatar_sha256 = field_str(row, lens, 3);
    u.bio = field_str(row, lens, 4);
    u.status = field_str(row, lens, 5);
    out.push_back(std::move(u));
  }
  return StorageResult<std::vector<UserRecord>>::success(std::move(out));
}

// Lists active `public_channel` chats with active member counts (capped at 50), optionally
// filtered by case-insensitive title substring with escaped LIKE wildcards.
StorageResult<std::vector<PublicChatSummaryRecord>> MysqlTrackAStore::list_public_chats(
    std::string_view query,
    uint32_t limit) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageResult<std::vector<PublicChatSummaryRecord>>::failure(
        ProtocolErrorCode::InternalError, "not connected");
  }
  const uint32_t safe_limit = std::clamp<uint32_t>(limit, 1U, 50U);
  std::string where_title;
  if (!query.empty()) {
    std::string like_pat = "%";
    for (char c : query) {
      if (c == '%' || c == '_' || c == '\\') like_pat.push_back('\\');
      like_pat.push_back(c);
    }
    like_pat.push_back('%');
    where_title = " AND LOWER(c.title) LIKE LOWER(" + quote_str_unlocked(like_pat) + ")";
  }
  const std::string sql =
      "SELECT c.chat_id, c.title, "
      "(SELECT COUNT(*) FROM chat_members cm WHERE cm.chat_id=c.chat_id AND cm.join_state='active') "
      "FROM chats c WHERE c.chat_type='public_channel' AND c.status='active'" + where_title +
      " ORDER BY c.created_at_ms DESC LIMIT " + std::to_string(safe_limit);
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<std::vector<PublicChatSummaryRecord>>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  std::vector<PublicChatSummaryRecord> out;
  while (MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr) {
    auto* lens = mysql_fetch_lengths(g.res);
    PublicChatSummaryRecord item;
    item.chat_id = field_str(row, lens, 0);
    item.title = field_str(row, lens, 1);
    item.member_count = field_u64(row, 2);
    out.push_back(std::move(item));
  }
  return StorageResult<std::vector<PublicChatSummaryRecord>>::success(std::move(out));
}

// ============================================================================
// Hosted User GPG Keys (Key Ring & Rotation Handover)
// ============================================================================

// Inserts or updates a user's hosted armored OpenPGP public key, lifecycle status, and
// optional cryptographic rotation handover signature from a predecessor fingerprint.
StorageStatus MysqlTrackAStore::upsert_user_gpg_key(const UserGpgKeyRecord& key) {
  std::lock_guard<std::mutex> lock(mutex_);
  const std::string ret_sql =
      key.retired_at_ms.has_value() ? std::to_string(*key.retired_at_ms) : "NULL";
  const std::string rev_sql =
      key.revoked_at_ms.has_value() ? std::to_string(*key.revoked_at_ms) : "NULL";
  const std::string sql =
      "INSERT INTO user_gpg_keys (user_id, fingerprint, public_key_armored, status, "
      "created_at_ms, retired_at_ms, revoked_at_ms, handover_from_fingerprint, "
      "handover_sig_armored) VALUES (" +
      quote_str_unlocked(key.user_id) + "," + quote_str_unlocked(key.fingerprint) + "," +
      quote_str_unlocked(key.public_key_armored) + "," + quote_str_unlocked(key.status) + "," +
      std::to_string(key.created_at_ms) + "," + ret_sql + "," + rev_sql + "," +
      quote_str_unlocked(key.handover_from_fingerprint) + "," +
      quote_str_unlocked(key.handover_sig_armored) +
      ") ON DUPLICATE KEY UPDATE public_key_armored=VALUES(public_key_armored), "
      "status=VALUES(status), retired_at_ms=VALUES(retired_at_ms), "
      "revoked_at_ms=VALUES(revoked_at_ms), "
      "handover_from_fingerprint=VALUES(handover_from_fingerprint), "
      "handover_sig_armored=VALUES(handover_sig_armored)";
  return exec_unlocked(sql);
}

// Lists all hosted GPG keys (active, retired, revoked) for user_id newest-first.
StorageResult<std::vector<UserGpgKeyRecord>> MysqlTrackAStore::list_user_gpg_keys(
    std::string_view user_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageResult<std::vector<UserGpgKeyRecord>>::failure(
        ProtocolErrorCode::InternalError, "not connected");
  }
  const std::string sql =
      "SELECT user_id, fingerprint, public_key_armored, status, created_at_ms, "
      "retired_at_ms, revoked_at_ms, handover_from_fingerprint, handover_sig_armored "
      "FROM user_gpg_keys WHERE user_id=" +
      quote_str_unlocked(user_id) + " ORDER BY created_at_ms DESC, fingerprint ASC";
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<std::vector<UserGpgKeyRecord>>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  std::vector<UserGpgKeyRecord> out;
  while (MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr) {
    auto* lens = mysql_fetch_lengths(g.res);
    UserGpgKeyRecord rec;
    rec.user_id = field_str(row, lens, 0);
    rec.fingerprint = field_str(row, lens, 1);
    rec.public_key_armored = field_str(row, lens, 2);
    rec.status = field_str(row, lens, 3);
    rec.created_at_ms = field_i64(row, 4);
    if (row[5] != nullptr) rec.retired_at_ms = field_i64(row, 5);
    if (row[6] != nullptr) rec.revoked_at_ms = field_i64(row, 6);
    rec.handover_from_fingerprint = field_str(row, lens, 7);
    rec.handover_sig_armored = field_str(row, lens, 8);
    out.push_back(std::move(rec));
  }
  return StorageResult<std::vector<UserGpgKeyRecord>>::success(std::move(out));
}

// Looks up a specific hosted GPG key by `(user_id, fingerprint)`; returns NotFound if absent.
StorageResult<UserGpgKeyRecord> MysqlTrackAStore::find_user_gpg_key(
    std::string_view user_id,
    std::string_view fingerprint) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (!ensure_connected_unlocked()) {
    return StorageResult<UserGpgKeyRecord>::failure(
        ProtocolErrorCode::InternalError, "not connected");
  }
  const std::string sql =
      "SELECT user_id, fingerprint, public_key_armored, status, created_at_ms, "
      "retired_at_ms, revoked_at_ms, handover_from_fingerprint, handover_sig_armored "
      "FROM user_gpg_keys WHERE user_id=" +
      quote_str_unlocked(user_id) + " AND fingerprint=" + quote_str_unlocked(fingerprint);
  if (auto qst = query_unlocked(sql); !qst.ok()) {
    return StorageResult<UserGpgKeyRecord>::failure(qst.code, qst.message);
  }
  MysqlResGuard g{mysql_store_result(conn_)};
  MYSQL_ROW row = g.res ? mysql_fetch_row(g.res) : nullptr;
  if (row == nullptr) {
    return StorageResult<UserGpgKeyRecord>::failure(
        ProtocolErrorCode::NotFound, "hosted GPG key not found");
  }
  auto* lens = mysql_fetch_lengths(g.res);
  UserGpgKeyRecord rec;
  rec.user_id = field_str(row, lens, 0);
  rec.fingerprint = field_str(row, lens, 1);
  rec.public_key_armored = field_str(row, lens, 2);
  rec.status = field_str(row, lens, 3);
  rec.created_at_ms = field_i64(row, 4);
  if (row[5] != nullptr) rec.retired_at_ms = field_i64(row, 5);
  if (row[6] != nullptr) rec.revoked_at_ms = field_i64(row, 6);
  rec.handover_from_fingerprint = field_str(row, lens, 7);
  rec.handover_sig_armored = field_str(row, lens, 8);
  return StorageResult<UserGpgKeyRecord>::success(std::move(rec));
}

// Marks all currently `active` hosted GPG keys for user_id as `retired` prior to activating a replacement.
StorageStatus MysqlTrackAStore::retire_active_user_gpg_keys(std::string_view user_id,
                                                            int64_t retired_at_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  return exec_unlocked(
      "UPDATE user_gpg_keys SET status='retired', retired_at_ms=" + std::to_string(retired_at_ms) +
      " WHERE user_id=" + quote_str_unlocked(user_id) + " AND status='active'");
}

// Transitions a single hosted GPG key's lifecycle status (`revoked`, `retired`, or reactivated)
// while stamping or clearing the corresponding lifecycle timestamps; returns NotFound if missing.
StorageStatus MysqlTrackAStore::update_user_gpg_key_status(std::string_view user_id,
                                                           std::string_view fingerprint,
                                                           std::string_view status,
                                                           int64_t updated_at_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  std::string set_clause;
  if (status == "revoked") {
    set_clause = "status='revoked', revoked_at_ms=" + std::to_string(updated_at_ms);
  } else if (status == "retired") {
    set_clause = "status='retired', retired_at_ms=" + std::to_string(updated_at_ms);
  } else {
    set_clause = "status=" + quote_str_unlocked(status) +
                 ", retired_at_ms=NULL, revoked_at_ms=NULL";
  }
  return exec_update_expect_found_unlocked(
      "UPDATE user_gpg_keys SET " + set_clause + " WHERE user_id=" + quote_str_unlocked(user_id) +
          " AND fingerprint=" + quote_str_unlocked(fingerprint),
      "hosted GPG key not found");
}

}  // namespace teleneko::server::storage

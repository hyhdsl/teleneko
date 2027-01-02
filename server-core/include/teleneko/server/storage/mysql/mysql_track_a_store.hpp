/**
 * @file mysql_track_a_store.hpp
 * @brief Thread-safe MySQL 8.0+ / MariaDB Connector/C implementation of `ITrackAStore`.
 *
 * Architectural role:
 *   Production client-server Track A storage backend compiled inside
 *   `teleneko_server_storage` (activated when `storage.mysql_host` is non-empty).
 *   Persists Track A (`c_<uuidv7>`) accounts, devices, chats, messages, recall
 *   tombstones, retained audit messages, CAS media references, Merkle checkpoints,
 *   and hash-chained audit logs using the InnoDB transactional engine with optional
 *   TLS/mTLS transport encryption and transparent non-transactional reconnect on
 *   transient `2006`/`2013` disconnects.
 *
 * Thread-safety:
 *   Internally serialized via `std::mutex mutex_` over a single `MYSQL*` connection
 *   handle (`CLIENT_FOUND_ROWS`, UTF-8mb4). Multi-step mutations run inside explicit
 *   `START TRANSACTION` / `COMMIT` / `ROLLBACK` blocks (`in_transaction_ == true`,
 *   which suppresses mid-transaction auto-reconnect to preserve atomicity).
 *
 * @security Track B (`s_<uuidv7>`) is structurally absent from this store.
 */
#pragma once

#include <mysql.h>

#include <cstdint>
#include <mutex>
#include <string>

#include "teleneko/server/storage/repository_interfaces.hpp"

namespace teleneko::server::storage {

/**
 * @brief Connection parameters for `MysqlTrackAStore`.
 */
struct MysqlConnectionConfig {
  std::string host = "127.0.0.1";     ///< MySQL server hostname or IP address.
  uint16_t port = 3306;               ///< MySQL TCP port.
  std::string user = "teleneko";      ///< Database login username.
  std::string password;               ///< Database login password.
  std::string database = "teleneko";  ///< Target MySQL database/schema name.
  bool require_tls = false;           ///< When true, enforces TLS for the MySQL client connection.
  std::string ssl_ca_pem;             ///< Optional PEM CA bundle path to verify the MySQL server certificate.
  std::string ssl_cert_pem;           ///< Optional PEM client certificate path for MySQL mTLS authentication.
  std::string ssl_key_pem;            ///< Optional PEM client private key path paired with `ssl_cert_pem`.
  bool ssl_verify_server_cert = true; ///< When true and `ssl_ca_pem` is set, verifies server certificate/hostname.
};

/**
 * @brief Thread-safe MySQL 8.0+ / MariaDB Connector/C (LGPL-2.1) implementation of `ITrackAStore`.
 *
 * Serializes access to the underlying `MYSQL*` handle via an internal `std::mutex`
 * and uses InnoDB transactions (`START TRANSACTION` / `COMMIT` / `ROLLBACK`) to
 * guarantee atomicity for sequence allocation, recall-to-retained migration,
 * audit-log hash chaining, and CAS garbage collection.
 *
 * @security Track B (`s_<uuidv7>`) is structurally absent from all tables and queries.
 */
class MysqlTrackAStore final : public ITrackAStore {
 public:
  /**
   * @brief Connects to the configured MySQL server and sets UTF-8mb4 session defaults.
   *
   * Check `is_connected()` and `last_connect_error()` after construction.
   *
   * @param cfg  MySQL host, credentials, database, and TLS settings.
   */
  explicit MysqlTrackAStore(const MysqlConnectionConfig& cfg);

  /**
   * @brief Closes the underlying `MYSQL*` connection handle.
   */
  ~MysqlTrackAStore() override;

  MysqlTrackAStore(const MysqlTrackAStore&) = delete;
  MysqlTrackAStore& operator=(const MysqlTrackAStore&) = delete;

  /// @brief Returns true if the MySQL connection was established successfully.
  bool is_connected() const noexcept { return conn_ != nullptr; }
  /// @brief Verifies connection liveness via `mysql_ping()` and reconnects if stale.
  bool ping_or_reconnect();
  /// @brief Returns the last connection error string if `is_connected()` is false.
  const std::string& last_connect_error() const noexcept { return connect_error_; }

  // ---------------------------------------------------------------------------
  // Schema Migrations
  // ---------------------------------------------------------------------------
  StorageStatus apply_migrations(std::string_view migration_sql) override;
  StorageStatus apply_versioned_migration(std::string_view version,
                                          std::string_view migration_sql,
                                          int64_t applied_at_ms) override;

  // ---------------------------------------------------------------------------
  // Server Policy (L1) & Audit Key History
  // ---------------------------------------------------------------------------
  StorageResult<ServerPolicyRecord> get_policy() override;
  StorageStatus upsert_policy(const ServerPolicyRecord& policy) override;
  StorageStatus record_audit_key_history(const AuditKeyHistoryRecord& record) override;
  StorageResult<AuditKeyHistoryRecord> find_audit_key_history(
      uint32_t audit_key_version) override;
  StorageResult<std::vector<AuditKeyHistoryRecord>> list_audit_key_history() override;

  // ---------------------------------------------------------------------------
  // Users, Credentials, TOTP, Enrolled Devices & Ephemeral Guest Leases
  // ---------------------------------------------------------------------------
  StorageStatus create_user(const UserRecord& user) override;
  StorageResult<UserRecord> find_user_by_id(std::string_view user_id) override;
  StorageResult<UserRecord> find_user_by_username(std::string_view username) override;
  StorageResult<std::vector<UserRecord>> list_users(uint32_t limit) override;
  StorageStatus update_user_status(std::string_view user_id, std::string_view status) override;
  StorageStatus update_user_password_hash(std::string_view user_id,
                                          std::string_view new_password_hash) override;
  StorageStatus update_user_totp_step(std::string_view user_id, int64_t last_step) override;
  StorageStatus update_user_totp_config(std::string_view user_id,
                                        const std::vector<uint8_t>& totp_secret_enc,
                                        bool totp_enabled,
                                        int64_t totp_last_step,
                                        std::string_view recovery_codes_hash_json) override;
  StorageStatus update_user_recovery_codes_json(
      std::string_view user_id,
      std::string_view recovery_codes_hash_json) override;
  StorageStatus compare_and_swap_user_recovery_codes_json(
      std::string_view user_id,
      std::string_view expected_old_json,
      std::string_view new_json) override;
  StorageStatus register_device(const DeviceRecord& device) override;
  StorageStatus revoke_device(std::string_view device_id, int64_t revoked_at_ms) override;
  StorageStatus set_device_endorsement(std::string_view user_id,
                                       std::string_view target_device_id,
                                       std::string_view endorsed_by_device_id,
                                       std::span<const uint8_t> endorsement_sig,
                                       int64_t endorsed_at_ms) override;
  StorageResult<std::vector<DeviceRecord>> list_active_devices(std::string_view user_id) override;
  StorageResult<std::vector<DeviceRecord>> list_all_devices(std::string_view user_id) override;
  StorageStatus upsert_guest_lease(const GuestLeaseRecord& lease) override;
  StorageResult<GuestLeaseRecord> find_valid_guest(std::string_view guest_id,
                                                   int64_t now_ms) override;
  StorageResult<std::vector<GuestLeaseRecord>> list_guest_leases(bool include_expired,
                                                                 int64_t now_ms,
                                                                 uint32_t limit) override;
  StorageStatus revoke_guest_lease(std::string_view guest_id, int64_t revoked_at_ms) override;
  StorageResult<uint64_t> prune_expired_guest_leases(int64_t now_ms) override;

  // ---------------------------------------------------------------------------
  // Track A Chats, Membership, Discovery, Epochs & Announcements
  // ---------------------------------------------------------------------------
  StorageStatus create_chat(const ChatRecord& chat) override;
  StorageResult<ChatRecord> find_chat(std::string_view chat_id) override;
  StorageStatus upsert_chat_member(const ChatMemberRecord& member) override;
  StorageResult<ChatMemberRecord> find_chat_member(std::string_view chat_id,
                                                   std::string_view principal_id) override;
  StorageResult<std::vector<ChatMemberRecord>> list_active_chat_members(
      std::string_view chat_id) override;
  StorageResult<std::vector<ChatSummaryRecord>> list_chats_for_principal(
      std::string_view principal_id) override;
  StorageResult<std::vector<ChatRecord>> list_all_chats(uint32_t limit) override;
  StorageResult<std::vector<ChatRecord>> list_all_chats_page(std::string_view after_chat_id,
                                                             uint32_t limit) override;
  StorageStatus set_chat_status(std::string_view chat_id,
                                std::string_view status,
                                std::optional<int64_t> archived_at_ms) override;
  StorageStatus set_chat_needs_epoch_rotation(std::string_view chat_id,
                                              bool needs_rotation) override;
  StorageStatus purge_chat_hard_atomic(std::string_view chat_id) override;
  StorageResult<std::vector<PublicChatSummaryRecord>> list_public_chats(
      std::string_view query,
      uint32_t limit) override;
  StorageResult<std::vector<UserRecord>> search_users(std::string_view query,
                                                      uint32_t limit) override;
  StorageStatus update_member_read_cursor(std::string_view chat_id,
                                          std::string_view principal_id,
                                          uint64_t last_read_seq,
                                          int64_t updated_at_ms) override;
  StorageResult<ActiveMessageMetadata> find_message_sender(
      std::string_view chat_id,
      std::string_view message_id) override;
  StorageResult<uint64_t> increment_chat_epoch(std::string_view chat_id) override;
  StorageStatus update_chat_retention_override(
      std::string_view chat_id,
      std::optional<uint32_t> retention_days) override;
  StorageStatus set_chat_announcement(std::string_view chat_id,
                                      std::string_view announcement_id,
                                      const std::vector<uint8_t>& blob,
                                      const std::vector<uint8_t>& sig) override;

  // ---------------------------------------------------------------------------
  // Active Messaging, Keyset Sync, Pins, Mentions, Atomic Recall & Retention Pruning
  // ---------------------------------------------------------------------------
  StorageResult<uint64_t> append_message(const TrackAMessageRecord& msg) override;
  StorageStatus consume_mention_all_quota_atomic(std::string_view chat_id,
                                                 std::string_view sender_id,
                                                 int64_t utc_day_index,
                                                 uint32_t daily_limit,
                                                 int64_t now_ms) override;
  StorageResult<SyncPageResult> fetch_sync_page(std::string_view chat_id,
                                                uint64_t after_chat_seq,
                                                int64_t effective_cutoff_ms,
                                                uint32_t limit,
                                                uint64_t min_epoch = 0) override;
  StorageResult<SyncPageResult> fetch_sync_page_before(std::string_view chat_id,
                                                       uint64_t before_chat_seq,
                                                       int64_t effective_cutoff_ms,
                                                       uint32_t limit,
                                                       uint64_t min_epoch = 0) override;
  StorageResult<std::vector<std::string>> list_pinned_message_ids(
      std::string_view chat_id) override;
  StorageResult<uint64_t> count_unread_mentions(std::string_view chat_id,
                                                std::string_view principal_id,
                                                uint64_t last_read_seq,
                                                int64_t effective_cutoff_ms) override;
  StorageStatus recall_message_atomic(const RecallEventRecord& recall) override;
  StorageStatus set_pinned_flag(std::string_view chat_id,
                                std::string_view message_id,
                                std::string_view pinned_by,
                                bool pinned_flag,
                                int64_t pinned_at_ms) override;
  StorageResult<uint64_t> prune_expired_messages(std::string_view chat_id,
                                                 int64_t effective_cutoff_ms) override;
  StorageResult<uint64_t> prune_retained_messages_older_than(
      int64_t retained_before_ms) override;

  // ---------------------------------------------------------------------------
  // Sealed Retained Messages (Controlled Review API Only — Excluded from Normal Sync)
  // ---------------------------------------------------------------------------
  StorageResult<RetainedMessageRecord> fetch_retained_message(
      std::string_view chat_id,
      std::string_view message_id) override;

  // ---------------------------------------------------------------------------
  // CAS Media Blobs, Reference Tracking, Quotas & Garbage Collection
  // ---------------------------------------------------------------------------
  StorageStatus register_media_blob(const MediaBlobRecord& blob) override;
  StorageStatus attach_media_ref(std::string_view chat_id,
                                 std::string_view message_id,
                                 std::string_view sha256_hex,
                                 uint64_t epoch,
                                 int64_t created_at_ms) override;
  StorageResult<MediaBlobRecord> resolve_authorized_media_download(
      std::string_view chat_id,
      std::string_view sha256_hex,
      int64_t effective_cutoff_ms,
      uint64_t min_epoch = 0) override;
  StorageResult<MediaBlobRecord> find_media_blob(std::string_view sha256_hex) override;
  StorageResult<MediaBlobRecord> find_avatar_media_blob(std::string_view sha256_hex) override;
  StorageResult<bool> can_principal_reference_media(std::string_view principal_id,
                                                    std::string_view sha256_hex) override;
  StorageResult<uint64_t> get_media_storage_usage_bytes(
      std::string_view uploader_user_id) override;
  StorageResult<uint64_t> get_total_media_storage_usage_bytes() override;
  StorageResult<std::vector<MediaBlobRecord>> collect_and_delete_unreferenced_blobs(
      uint32_t batch_limit,
      int64_t now_ms = std::numeric_limits<int64_t>::max()) override;

  // ---------------------------------------------------------------------------
  // Signed Merkle Checkpoints, Checkpoint Key Rotations & Tamper-Evident Audit Logs
  // ---------------------------------------------------------------------------
  StorageResult<std::optional<MerkleCheckpointRecord>> latest_checkpoint(
      std::string_view chat_id) override;
  StorageStatus append_checkpoint(const MerkleCheckpointRecord& ckpt) override;
  StorageStatus append_checkpoint_key_rotation(
      const shared::crypto::CheckpointKeyRotationCert& cert,
      int64_t created_at_ms) override;
  StorageResult<std::vector<shared::crypto::CheckpointKeyRotationCert>>
  list_checkpoint_key_rotations() override;
  StorageStatus append_audit_log(const AuditLogRecord& entry) override;
  StorageResult<std::vector<AuditLogRecord>> list_audit_logs(uint32_t limit) override;

  // ---------------------------------------------------------------------------
  // Invite Tokens (Hashed At-Rest, Atomic Consumption)
  // ---------------------------------------------------------------------------
  StorageStatus create_invite_token(const InviteTokenRecord& invite) override;
  StorageResult<InviteTokenRecord> consume_invite_token_atomic(
      std::string_view token_hash_sha256,
      int64_t now_ms) override;
  StorageResult<std::vector<InviteTokenRecord>> list_invite_tokens(uint32_t limit) override;
  StorageStatus revoke_invite_token(std::string_view invite_id, int64_t revoked_at_ms) override;

  // ---------------------------------------------------------------------------
  // User Profiles, Moderation, L2 Chat Policy, Reactions, Blocks & Hosted GPG Keys
  // ---------------------------------------------------------------------------
  StorageStatus update_user_profile(std::string_view user_id,
                                    std::string_view display_name,
                                    std::string_view avatar_sha256,
                                    std::string_view bio,
                                    std::string_view gpg_key_fingerprint,
                                    std::string_view gpg_public_key_armored) override;
  StorageStatus set_user_dm_policy(std::string_view user_id,
                                   std::string_view dm_policy) override;
  StorageStatus rename_chat(std::string_view chat_id, std::string_view new_title) override;
  StorageStatus transfer_chat_ownership_atomic(std::string_view chat_id,
                                               std::string_view from_owner_id,
                                               std::string_view to_user_id,
                                               int64_t now_ms) override;
  StorageStatus set_member_muted_until(std::string_view chat_id,
                                       std::string_view target_principal_id,
                                       int64_t muted_until_ms,
                                       int64_t now_ms) override;
  StorageStatus set_member_notifications_muted_until(std::string_view chat_id,
                                                     std::string_view principal_id,
                                                     int64_t muted_until_ms,
                                                     int64_t now_ms) override;
  StorageStatus update_chat_slow_mode(std::string_view chat_id,
                                      uint32_t max_msgs_per_min) override;
  StorageStatus update_chat_policy(std::string_view chat_id,
                                   const ChatPolicyRecord& policy) override;
  StorageResult<uint32_t> count_recent_messages_by_sender(std::string_view chat_id,
                                                          std::string_view sender_id,
                                                          int64_t since_ms) override;
  StorageStatus toggle_message_reaction(std::string_view chat_id,
                                        std::string_view message_id,
                                        std::string_view principal_id,
                                        std::string_view emoji,
                                        bool add,
                                        int64_t now_ms) override;
  StorageStatus set_user_block(std::string_view blocker_user_id,
                               std::string_view blocked_user_id,
                               bool block,
                               int64_t now_ms) override;
  StorageResult<bool> is_user_blocked(std::string_view blocker_user_id,
                                      std::string_view blocked_user_id) override;
  StorageResult<std::vector<std::string>> list_blocked_users(
      std::string_view blocker_user_id) override;
  StorageStatus upsert_user_gpg_key(const UserGpgKeyRecord& key) override;
  StorageResult<std::vector<UserGpgKeyRecord>> list_user_gpg_keys(
      std::string_view user_id) override;
  StorageResult<UserGpgKeyRecord> find_user_gpg_key(std::string_view user_id,
                                                    std::string_view fingerprint) override;
  StorageStatus retire_active_user_gpg_keys(std::string_view user_id,
                                            int64_t retired_at_ms) override;
  StorageStatus update_user_gpg_key_status(std::string_view user_id,
                                           std::string_view fingerprint,
                                           std::string_view status,
                                           int64_t updated_at_ms) override;

 private:
  /// @brief Opens (or re-opens) `conn_` using stored `cfg_` (caller must hold `mutex_`).
  bool connect_unlocked();
  /// @brief Verifies `conn_` is alive and transparently reconnects when outside a transaction.
  bool ensure_connected_unlocked();
  /// @brief Escapes and single-quotes a UTF-8 string using `mysql_real_escape_string` (caller must hold `mutex_`).
  std::string quote_str_unlocked(std::string_view s) const;
  /// @brief Encodes raw binary bytes as a MySQL hex literal (`X'...'` or `X''`).
  static std::string quote_blob(const uint8_t* ptr, size_t len);
  /// @brief Executes a single SQL statement while `mutex_` is held and returns a `StorageStatus`.
  StorageStatus exec_unlocked(const std::string& sql);
  /// @brief Executes a SELECT query with automatic liveness check & single reconnect retry on 2006/2013 outside transactions.
  StorageStatus query_unlocked(const std::string& sql);
  /// @brief Executes an UPDATE statement and returns `NotFound` if zero rows matched (`CLIENT_FOUND_ROWS`).
  StorageStatus exec_update_expect_found_unlocked(const std::string& sql, const char* not_found_msg);

  MysqlConnectionConfig cfg_; ///< Saved connection & TLS/mTLS parameters for automatic reconnect.
  std::mutex mutex_;          ///< Serializes all queries and transactions on `conn_`.
  MYSQL* conn_ = nullptr;     ///< Owned MariaDB/MySQL C client connection handle.
  bool in_transaction_ = false; ///< True between `START TRANSACTION` and `COMMIT`/`ROLLBACK`.
  uint64_t last_affected_rows_ = 0; ///< Affected/matched row count captured before draining results in `exec_unlocked()`.
  std::string connect_error_; ///< Diagnostic captured if `mysql_real_connect()` failed.
};

}  // namespace teleneko::server::storage

#pragma once

#include <mysql.h>

#include <cstdint>
#include <mutex>
#include <string>

#include "teleneko/server/storage/repository_interfaces.hpp"

namespace teleneko::server::storage {

struct MysqlConnectionConfig {
  std::string host = "127.0.0.1";
  uint16_t port = 3306;
  std::string user = "teleneko";
  std::string password;
  std::string database = "teleneko";
  bool require_tls = false;
};

// Thread-safe MySQL 8.0+ / MariaDB Connector/C (LGPL-2.1) implementation of ITrackAStore.
// Uses dedicated MySQL InnoDB dialect; Track B (s_<uuidv7>) is structurally absent.
class MysqlTrackAStore final : public ITrackAStore {
 public:
  explicit MysqlTrackAStore(const MysqlConnectionConfig& cfg);
  ~MysqlTrackAStore() override;

  MysqlTrackAStore(const MysqlTrackAStore&) = delete;
  MysqlTrackAStore& operator=(const MysqlTrackAStore&) = delete;

  bool is_connected() const noexcept { return conn_ != nullptr; }
  const std::string& last_connect_error() const noexcept { return connect_error_; }

  StorageStatus apply_migrations(std::string_view migration_sql) override;

  StorageResult<ServerPolicyRecord> get_policy() override;
  StorageStatus upsert_policy(const ServerPolicyRecord& policy) override;

  StorageStatus create_user(const UserRecord& user) override;
  StorageResult<UserRecord> find_user_by_id(std::string_view user_id) override;
  StorageResult<UserRecord> find_user_by_username(std::string_view username) override;
  StorageResult<std::vector<UserRecord>> list_users(uint32_t limit) override;
  StorageStatus update_user_status(std::string_view user_id, std::string_view status) override;
  StorageStatus update_user_totp_step(std::string_view user_id, int64_t last_step) override;
  StorageStatus update_user_recovery_codes_json(
      std::string_view user_id,
      std::string_view recovery_codes_hash_json) override;
  StorageStatus register_device(const DeviceRecord& device) override;
  StorageStatus revoke_device(std::string_view device_id, int64_t revoked_at_ms) override;
  StorageResult<std::vector<DeviceRecord>> list_active_devices(std::string_view user_id) override;
  StorageStatus upsert_guest_lease(const GuestLeaseRecord& lease) override;
  StorageResult<GuestLeaseRecord> find_valid_guest(std::string_view guest_id,
                                                   int64_t now_ms) override;

  StorageStatus create_chat(const ChatRecord& chat) override;
  StorageResult<ChatRecord> find_chat(std::string_view chat_id) override;
  StorageStatus upsert_chat_member(const ChatMemberRecord& member) override;
  StorageResult<ChatMemberRecord> find_chat_member(std::string_view chat_id,
                                                   std::string_view principal_id) override;
  StorageResult<std::vector<ChatMemberRecord>> list_active_chat_members(
      std::string_view chat_id) override;
  StorageResult<uint64_t> increment_chat_epoch(std::string_view chat_id) override;
  StorageStatus update_chat_retention_override(
      std::string_view chat_id,
      std::optional<uint32_t> retention_days) override;
  StorageStatus set_chat_announcement(std::string_view chat_id,
                                      std::string_view announcement_id,
                                      const std::vector<uint8_t>& blob,
                                      const std::vector<uint8_t>& sig) override;

  StorageResult<uint64_t> append_message(const TrackAMessageRecord& msg) override;
  StorageResult<SyncPageResult> fetch_sync_page(std::string_view chat_id,
                                                uint64_t after_chat_seq,
                                                int64_t effective_cutoff_ms,
                                                uint32_t limit) override;
  StorageStatus recall_message_atomic(const RecallEventRecord& recall) override;
  StorageStatus set_pinned_flag(std::string_view chat_id,
                                std::string_view message_id,
                                std::string_view pinned_by,
                                bool pinned_flag,
                                int64_t pinned_at_ms) override;
  StorageResult<uint64_t> prune_expired_messages(std::string_view chat_id,
                                                 int64_t effective_cutoff_ms) override;

  StorageResult<RetainedMessageRecord> fetch_retained_message(
      std::string_view chat_id,
      std::string_view message_id) override;

  StorageStatus register_media_blob(const MediaBlobRecord& blob) override;
  StorageStatus attach_media_ref(std::string_view chat_id,
                                 std::string_view message_id,
                                 std::string_view sha256_hex,
                                 uint64_t epoch,
                                 int64_t created_at_ms) override;
  StorageResult<MediaBlobRecord> resolve_authorized_media_download(
      std::string_view chat_id,
      std::string_view sha256_hex,
      int64_t effective_cutoff_ms) override;
  StorageResult<std::vector<MediaBlobRecord>> collect_and_delete_unreferenced_blobs(
      uint32_t batch_limit) override;

  StorageResult<std::optional<MerkleCheckpointRecord>> latest_checkpoint(
      std::string_view chat_id) override;
  StorageStatus append_checkpoint(const MerkleCheckpointRecord& ckpt) override;
  StorageStatus append_audit_log(const AuditLogRecord& entry) override;
  StorageResult<std::vector<AuditLogRecord>> list_audit_logs(uint32_t limit) override;

 private:
  std::string quote_str_unlocked(std::string_view s) const;
  static std::string quote_blob(const uint8_t* ptr, size_t len);
  StorageStatus exec_unlocked(const std::string& sql);

  std::mutex mutex_;
  MYSQL* conn_ = nullptr;
  std::string connect_error_;
};

}  // namespace teleneko::server::storage

#pragma once

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/identity/rbac_permission_mask.hpp"
#include "teleneko/shared/protocol/protocol_error_code.hpp"

namespace teleneko::server::storage {

struct StorageStatus {
  shared::protocol::ProtocolErrorCode code = shared::protocol::ProtocolErrorCode::Ok;
  std::string message;

  bool ok() const noexcept { return code == shared::protocol::ProtocolErrorCode::Ok; }
  static StorageStatus success() { return {}; }
  static StorageStatus error(shared::protocol::ProtocolErrorCode c, std::string msg) {
    return StorageStatus{c, std::move(msg)};
  }
};

template <typename T>
struct StorageResult {
  StorageStatus status;
  std::optional<T> value;

  bool ok() const noexcept { return status.ok() && value.has_value(); }
  static StorageResult<T> success(T v) { return StorageResult<T>{StorageStatus::success(), std::move(v)}; }
  static StorageResult<T> failure(shared::protocol::ProtocolErrorCode c, std::string msg) {
    return StorageResult<T>{StorageStatus::error(c, std::move(msg)), std::nullopt};
  }
};

struct ServerPolicyRecord {
  bool guest_enabled = false;
  uint32_t guest_ttl_sec = 3600;
  uint32_t default_retention_days = 90;
  uint32_t max_retention_days = 365;
  uint32_t active_audit_key_version = 1;
  std::array<uint8_t, 32> active_tak_pub{};
  int64_t updated_at_ms = 0;
};

struct UserRecord {
  std::string user_id;  // u_<uuidv7>
  std::string username;
  std::string password_hash;
  std::array<uint8_t, 32> identity_ed25519_pub{};
  std::vector<uint8_t> totp_secret_enc;
  bool totp_enabled = false;
  int64_t totp_last_step = 0;
  std::string recovery_codes_hash_json = "[]";
  std::string status = "active";
  int64_t created_at_ms = 0;
};

struct DeviceRecord {
  std::string device_id;  // d_<uuidv7>
  std::string user_id;    // u_<uuidv7>
  std::string device_name;
  std::array<uint8_t, 32> sign_ed25519_pub{};
  std::array<uint8_t, 32> dh_x25519_pub{};
  std::optional<int64_t> revoked_at_ms;
  int64_t last_seen_ms = 0;
  int64_t created_at_ms = 0;
};

struct GuestLeaseRecord {
  std::string guest_id;  // g_<uuidv7>
  std::string display_name;
  std::array<uint8_t, 32> ephemeral_ed25519_pub{};
  int64_t issued_at_ms = 0;
  int64_t expires_at_ms = 0;
  std::optional<int64_t> revoked_at_ms;
};

struct ChatRecord {
  std::string chat_id;    // c_<uuidv7>
  std::string chat_type;  // direct | group | public_channel | private_room
  std::string title;
  uint64_t current_epoch = 1;
  std::optional<uint32_t> retention_days_override;
  std::optional<std::string> announcement_id;
  std::vector<uint8_t> announcement_blob;
  std::vector<uint8_t> announcement_sig;
  int64_t created_at_ms = 0;
};

struct ChatMemberRecord {
  std::string chat_id;
  std::string principal_id;  // u_* or g_*
  shared::identity::ChatRole role = shared::identity::ChatRole::Member;
  uint64_t permission_mask = 0;
  uint64_t joined_epoch = 1;
  std::string join_state = "active";  // pending | active | kicked | left
  std::vector<uint8_t> wrapped_epoch_key_for_devices;
  int64_t updated_at_ms = 0;
};

struct TrackAMessageRecord {
  std::string message_id;  // m_<uuidv7>
  std::string chat_id;     // c_<uuidv7>
  uint64_t chat_seq = 0;
  std::string sender_id;
  std::string sender_device_id;
  uint64_t epoch = 1;
  int64_t created_at_ms = 0;
  bool is_recalled = false;
  std::vector<uint8_t> ciphertext;
  std::vector<uint8_t> content_nonce;
  std::vector<uint8_t> wrapped_dek_group;
  std::vector<uint8_t> group_wrap_nonce;
  std::vector<uint8_t> wrapped_dek_audit;
  uint32_t audit_key_version = 1;
  std::array<uint8_t, 64> sig_sender{};
  std::array<uint8_t, 32> merkle_leaf_hash{};
  std::vector<std::string> media_sha256_refs;
};

struct RecallEventRecord {
  std::string recall_event_id;    // r_<uuidv7>
  std::string chat_id;            // c_<uuidv7>
  std::string target_message_id;  // m_<uuidv7>
  std::string actor_id;           // u_<uuidv7>
  std::string actor_role;         // owner | admin | moderator
  uint32_t reason_code = 0;
  int64_t recalled_at_ms = 0;
  std::array<uint8_t, 64> tombstone_sig{};
  std::array<uint8_t, 32> tombstone_leaf_hash{};
};

struct RetainedMessageRecord {
  std::string message_id;
  std::string chat_id;
  std::string recall_event_id;
  std::string sender_id;
  uint64_t epoch = 1;
  int64_t original_created_at_ms = 0;
  std::vector<uint8_t> ciphertext;
  std::vector<uint8_t> content_nonce;
  std::vector<uint8_t> wrapped_dek_group;
  std::vector<uint8_t> group_wrap_nonce;
  std::vector<uint8_t> wrapped_dek_audit;
  uint32_t audit_key_version = 1;
  std::array<uint8_t, 64> sig_sender{};
  std::array<uint8_t, 32> merkle_leaf_hash{};
  int64_t retained_at_ms = 0;
};

struct SyncItemRecord {
  TrackAMessageRecord message;
  std::optional<RecallEventRecord> recall_tombstone;
};

struct SyncPageResult {
  std::vector<SyncItemRecord> items;
  uint64_t next_after_chat_seq = 0;
  bool has_more = false;
  int64_t effective_cutoff_ms = 0;
};

struct MerkleCheckpointRecord {
  std::string checkpoint_id;  // k_<uuidv7>
  std::string chat_id;
  uint64_t checkpoint_seq = 0;
  uint64_t epoch = 1;
  uint64_t range_start_seq = 0;
  uint64_t range_end_seq = 0;
  std::array<uint8_t, 32> prev_checkpoint_hash{};
  std::array<uint8_t, 32> merkle_root{};
  std::array<uint8_t, 64> server_sig{};
  int64_t created_at_ms = 0;
};

struct MediaBlobRecord {
  std::string sha256_hex;
  uint64_t size_bytes = 0;
  std::string storage_rel_path;
  std::string mime_hint = "application/octet-stream";
  int64_t created_at_ms = 0;
};

struct AuditLogRecord {
  std::string audit_id;  // a_<uuidv7>
  std::string actor_id;
  std::string actor_kind;  // user | admin | bot | mcp | cli | system
  std::string action_type;
  std::optional<std::string> target_chat_id;
  std::optional<std::string> target_entity_id;
  std::string metadata_json = "{}";
  std::array<uint8_t, 32> prev_log_hash{};
  std::array<uint8_t, 32> entry_hash{};
  int64_t created_at_ms = 0;
};

// Pure-virtual Track A persistence interface implemented independently for SQLite3 and MySQL 8.
// Structural invariant: ZERO Track B (s_<uuidv7>) methods exist in this interface.
class ITrackAStore {
 public:
  virtual ~ITrackAStore() = default;

  virtual StorageStatus apply_migrations(std::string_view migration_sql) = 0;

  // Policy
  virtual StorageResult<ServerPolicyRecord> get_policy() = 0;
  virtual StorageStatus upsert_policy(const ServerPolicyRecord& policy) = 0;

  // Users, devices, guests
  virtual StorageStatus create_user(const UserRecord& user) = 0;
  virtual StorageResult<UserRecord> find_user_by_id(std::string_view user_id) = 0;
  virtual StorageResult<UserRecord> find_user_by_username(std::string_view username) = 0;
  virtual StorageResult<std::vector<UserRecord>> list_users(uint32_t limit) = 0;
  virtual StorageStatus update_user_status(std::string_view user_id, std::string_view status) = 0;
  virtual StorageStatus update_user_totp_step(std::string_view user_id, int64_t last_step) = 0;
  virtual StorageStatus update_user_recovery_codes_json(
      std::string_view user_id,
      std::string_view recovery_codes_hash_json) = 0;
  virtual StorageStatus register_device(const DeviceRecord& device) = 0;
  virtual StorageStatus revoke_device(std::string_view device_id, int64_t revoked_at_ms) = 0;
  virtual StorageResult<std::vector<DeviceRecord>> list_active_devices(std::string_view user_id) = 0;
  virtual StorageStatus upsert_guest_lease(const GuestLeaseRecord& lease) = 0;
  virtual StorageResult<GuestLeaseRecord> find_valid_guest(std::string_view guest_id, int64_t now_ms) = 0;

  // Chats & members
  virtual StorageStatus create_chat(const ChatRecord& chat) = 0;
  virtual StorageResult<ChatRecord> find_chat(std::string_view chat_id) = 0;
  virtual StorageStatus upsert_chat_member(const ChatMemberRecord& member) = 0;
  virtual StorageResult<ChatMemberRecord> find_chat_member(std::string_view chat_id,
                                                           std::string_view principal_id) = 0;
  virtual StorageResult<std::vector<ChatMemberRecord>> list_active_chat_members(
      std::string_view chat_id) = 0;
  virtual StorageResult<uint64_t> increment_chat_epoch(std::string_view chat_id) = 0;
  virtual StorageStatus update_chat_retention_override(
      std::string_view chat_id,
      std::optional<uint32_t> retention_days) = 0;
  virtual StorageStatus set_chat_announcement(std::string_view chat_id,
                                              std::string_view announcement_id,
                                              const std::vector<uint8_t>& blob,
                                              const std::vector<uint8_t>& sig) = 0;

  // Messages, retention cutoff (410 Gone), atomic recall -> messages_retained, pins
  virtual StorageResult<uint64_t> append_message(const TrackAMessageRecord& msg) = 0;
  virtual StorageResult<SyncPageResult> fetch_sync_page(std::string_view chat_id,
                                                        uint64_t after_chat_seq,
                                                        int64_t effective_cutoff_ms,
                                                        uint32_t limit) = 0;
  virtual StorageStatus recall_message_atomic(const RecallEventRecord& recall) = 0;
  virtual StorageStatus set_pinned_flag(std::string_view chat_id,
                                        std::string_view message_id,
                                        std::string_view pinned_by,
                                        bool pinned_flag,
                                        int64_t pinned_at_ms) = 0;
  virtual StorageResult<uint64_t> prune_expired_messages(std::string_view chat_id,
                                                         int64_t effective_cutoff_ms) = 0;

  // Controlled Review API / Offline Audit ONLY (never called by regular sync/search/media APIs)
  virtual StorageResult<RetainedMessageRecord> fetch_retained_message(
      std::string_view chat_id,
      std::string_view message_id) = 0;

  // CAS Media blobs & refs
  virtual StorageStatus register_media_blob(const MediaBlobRecord& blob) = 0;
  virtual StorageStatus attach_media_ref(std::string_view chat_id,
                                         std::string_view message_id,
                                         std::string_view sha256_hex,
                                         uint64_t epoch,
                                         int64_t created_at_ms) = 0;
  virtual StorageResult<MediaBlobRecord> resolve_authorized_media_download(
      std::string_view chat_id,
      std::string_view sha256_hex,
      int64_t effective_cutoff_ms) = 0;
  virtual StorageResult<std::vector<MediaBlobRecord>> collect_and_delete_unreferenced_blobs(
      uint32_t batch_limit) = 0;

  // Merkle checkpoints & tamper-evident audit logs
  virtual StorageResult<std::optional<MerkleCheckpointRecord>> latest_checkpoint(
      std::string_view chat_id) = 0;
  virtual StorageStatus append_checkpoint(const MerkleCheckpointRecord& ckpt) = 0;
  virtual StorageStatus append_audit_log(const AuditLogRecord& entry) = 0;
  virtual StorageResult<std::vector<AuditLogRecord>> list_audit_logs(uint32_t limit) = 0;
};

}  // namespace teleneko::server::storage

/**
 * @file repository_interfaces.hpp
 * @brief Track A persistence domain records and pure-virtual `ITrackAStore` repository contract.
 *
 * Architectural role:
 *   Central backend-agnostic persistence contract for all Track A domain services
 *   (`AuthenticationService`, `TrackAChatService`, `CasMediaStorage`,
 *   `TrackAMaintenanceRunner`, `ReviewHttpApi`, `McpServerAdapter`, and `teleneko-server-cli`).
 *   Implemented identically by `SqliteTrackAStore` (SQLite3 WAL) and `MysqlTrackAStore`
 *   (MySQL 8 / MariaDB InnoDB).
 *
 * Thread-safety:
 *   All DTO structs are plain value types (thread-safe for concurrent reads, caller-synchronized
 *   for mutation). Implementations of `ITrackAStore` MUST be internally thread-safe across
 *   concurrent network, auth-pool, control-plane, and maintenance threads and MUST preserve
 *   transactional atomicity for all `*_atomic` methods, sequence allocation, audit chaining,
 *   and CAS garbage collection.
 *
 * @security Structural Track B Isolation Invariant: ZERO Track B (`s_<uuidv7>`)
 *           tables, record types, or repository methods exist anywhere in this
 *           interface. Track B lives strictly in volatile RAM.
 */
#pragma once

#include <array>
#include <cstdint>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "teleneko/shared/crypto/checkpoint_key_rotation.hpp"
#include "teleneko/shared/crypto/dual_key_envelope.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/identity/rbac_permission_mask.hpp"
#include "teleneko/shared/protocol/protocol_error_code.hpp"

namespace teleneko::server::storage {

/**
 * @brief Outcome status returned by Track A storage operations.
 */
struct [[nodiscard]] StorageStatus {
  shared::protocol::ProtocolErrorCode code = shared::protocol::ProtocolErrorCode::Ok;  ///< Canonical protocol/storage error code.
  std::string message;  ///< Human-readable diagnostic message (empty on success).

  /// @brief Returns true if `code == ProtocolErrorCode::Ok`.
  bool ok() const noexcept { return code == shared::protocol::ProtocolErrorCode::Ok; }
  /// @brief Constructs a successful `StorageStatus`.
  static StorageStatus success() { return {}; }
  /// @brief Constructs a failed `StorageStatus` with @p c and @p msg.
  static StorageStatus error(shared::protocol::ProtocolErrorCode c, std::string msg) {
    return StorageStatus{c, std::move(msg)};
  }
};

/**
 * @brief Result wrapper pairing a `StorageStatus` with an optional value payload.
 *
 * @tparam T  Domain record or scalar returned on success.
 */
template <typename T>
struct [[nodiscard]] StorageResult {
  StorageStatus status;     ///< Operation outcome status.
  std::optional<T> value;   ///< Populated value when `status.ok()` is true.

  /// @brief Returns true if the operation succeeded and `value` is engaged.
  bool ok() const noexcept { return status.ok() && value.has_value(); }
  /// @brief Constructs a successful `StorageResult` wrapping @p v.
  static StorageResult<T> success(T v) { return StorageResult<T>{StorageStatus::success(), std::move(v)}; }
  /// @brief Constructs a failed `StorageResult` with error code @p c and message @p msg.
  static StorageResult<T> failure(shared::protocol::ProtocolErrorCode c, std::string msg) {
    return StorageResult<T>{StorageStatus::error(c, std::move(msg)), std::nullopt};
  }
};

/**
 * @brief Singleton tenant-wide policy and active audit public key configuration.
 */
struct ServerPolicyRecord {
  bool guest_enabled = false;                ///< Whether Track A ephemeral guest leases may be issued.
  uint32_t guest_ttl_sec = 3600;             ///< Lifetime in seconds of newly issued guest leases.
  uint32_t default_retention_days = 90;      ///< Default Track A retention window (days).
  uint32_t max_retention_days = 365;         ///< Hard upper bound for per-chat retention overrides (days).
  uint32_t active_audit_key_version = 1;     ///< Version tag of the active Tenant Audit Key policy.
  std::array<uint8_t, 32> active_tak_pub{};  ///< Primary 32-byte X25519 `TAK_pub` (legacy compatibility / auditors[0]).
  int64_t updated_at_ms = 0;                 ///< Last policy update timestamp (UTC epoch ms).
  uint32_t mention_all_daily_limit = 3;      ///< Max `@all` mentions per user per group per UTC day (`0` = disabled).
  uint32_t self_recall_window_sec = 120;     ///< Max age (seconds) for normal member self-recall (`0` = disabled; mods unrestricted).
  /// Active offline audit sealing mode (`Single`, `AnyOfN`, or `AllOfN`).
  shared::crypto::AuditPolicyMode audit_policy_mode = shared::crypto::AuditPolicyMode::Single;
  /// Configured offline auditor public keys (empty implies single legacy `active_tak_pub`).
  std::vector<shared::crypto::AuditorPublicKey> active_audit_auditors = {};
  /// Independent L1 audit retention window for `messages_retained` & `RECALLED_RETAINED` media (`0` = permanent).
  uint32_t audit_retention_days = 0;

  /**
   * @brief Returns the effective @ref shared::crypto::AuditPolicyConfig for Track A sealing.
   *
   * Falls back to a single `"primary"` auditor backed by `active_tak_pub` when
   * `active_audit_auditors` is empty (backward compatibility with legacy single-TAK policies).
   */
  shared::crypto::AuditPolicyConfig effective_audit_policy() const {
    shared::crypto::AuditPolicyConfig cfg;
    cfg.mode = audit_policy_mode;
    if (!active_audit_auditors.empty()) {
      cfg.auditors = active_audit_auditors;
    } else {
      cfg.mode = shared::crypto::AuditPolicyMode::Single;
      cfg.auditors.push_back(shared::crypto::AuditorPublicKey{"primary", active_tak_pub});
    }
    return cfg;
  }
};

/**
 * @brief Historical snapshot of an offline Tenant Audit Key policy version (`audit_key_history` table).
 */
struct AuditKeyHistoryRecord {
  uint32_t audit_key_version = 1;  ///< Monotonic version tag matching `messages.audit_key_version`.
  shared::crypto::AuditPolicyMode mode = shared::crypto::AuditPolicyMode::Single; ///< Policy mode active in this version.
  std::vector<shared::crypto::AuditorPublicKey> auditors; ///< Auditor key roster active in this version.
  int64_t activated_at_ms = 0;     ///< UTC epoch ms when this version became active.
  std::optional<int64_t> retired_at_ms = std::nullopt; ///< UTC epoch ms when superseded by a newer version (`std::nullopt` if active).
};

/**
 * @brief Persistent registered user account record (`users` table).
 */
struct UserRecord {
  std::string user_id;                         ///< Prefixed UUIDv7 user identifier (`u_<uuidv7>`).
  std::string username;                        ///< Unique login handle.
  std::string password_hash;                   ///< libsodium Argon2id encoded password hash.
  std::array<uint8_t, 32> identity_ed25519_pub{}; ///< Long-term 32-byte Ed25519 identity public key.
  std::vector<uint8_t> totp_secret_enc;        ///< Stored TOTP shared secret bytes (empty if TOTP not configured).
  bool totp_enabled = false;                   ///< True when RFC 6238 TOTP 2FA is enforced on login.
  int64_t totp_last_step = 0;                  ///< Last accepted 30-second TOTP time step (prevents replay).
  std::string recovery_codes_hash_json = "[]"; ///< JSON array of remaining single-use Argon2id recovery code hashes.
  std::string status = "active";               ///< Account lifecycle state (`"active"`, `"disabled"`, etc.).
  int64_t created_at_ms = 0;                   ///< Account creation timestamp (UTC epoch ms).
  std::string display_name;                    ///< Optional public UTF-8 display nickname (<= 64 bytes).
  std::string avatar_sha256;                   ///< Optional 64-hex CAS media digest for user avatar.
  std::string bio;                             ///< Optional public UTF-8 user bio (<= 256 bytes).
  std::string gpg_key_fingerprint;             ///< Optional uppercase 40-hex or 64-hex OpenPGP fingerprint.
  std::string gpg_public_key_armored;          ///< Optional ASCII-armored PGP public key block (<= 32 KiB).
  std::string dm_policy = "everyone";          ///< Direct-message privacy policy (`"everyone"`, `"shared_chat_only"`, `"nobody"`).
};

/**
 * @brief Historical OpenPGP/GPG hosted public key record (`user_gpg_keys` table).
 */
struct UserGpgKeyRecord {
  std::string user_id;                          ///< Owning user ID (`u_<uuidv7>`).
  std::string fingerprint;                      ///< Uppercase 40-hex (v4) or 64-hex (v5/v6) primary fingerprint.
  std::string public_key_armored;               ///< ASCII-armored PGP public key block.
  std::string status = "active";                ///< Lifecycle state: `"active"`, `"retired"`, or `"revoked"`.
  int64_t created_at_ms = 0;                    ///< UTC epoch ms when bound.
  std::optional<int64_t> retired_at_ms = std::nullopt; ///< UTC epoch ms when rotated/retired.
  std::optional<int64_t> revoked_at_ms = std::nullopt; ///< UTC epoch ms when explicitly revoked.
  std::string handover_from_fingerprint = {};   ///< Optional prior fingerprint that signed `handover_sig_armored` (`GPG-4`).
  std::string handover_sig_armored = {};        ///< Optional detached PGP handover signature from prior key (`GPG-4`).
};

/**
 * @brief Enrolled client device key bundle (`devices` table).
 */
struct DeviceRecord {
  std::string device_id;                      ///< Prefixed UUIDv7 device identifier (`d_<uuidv7>`).
  std::string user_id;                        ///< Owning user identifier (`u_<uuidv7>`).
  std::string device_name;                    ///< Human-readable device label.
  std::array<uint8_t, 32> sign_ed25519_pub{}; ///< 32-byte Ed25519 device signing public key.
  std::array<uint8_t, 32> dh_x25519_pub{};    ///< 32-byte X25519 device key-agreement public key.
  std::optional<int64_t> revoked_at_ms;       ///< Revocation timestamp if revoked; `std::nullopt` while active.
  int64_t last_seen_ms = 0;                   ///< Last authentication/activity timestamp (UTC epoch ms).
  int64_t created_at_ms = 0;                  ///< Initial enrollment timestamp (UTC epoch ms).
  std::string endorsed_by_device_id = {};     ///< Optional existing own device that cross-signed this device (`KEY-2`).
  std::vector<uint8_t> endorsement_sig = {};  ///< Optional 64-byte Ed25519 cross-signature (`KEY-2`).
  int64_t endorsed_at_ms = 0;                 ///< UTC epoch ms when `endorsement_sig` was created.
};

/**
 * @brief Time-bounded Track A guest session lease (`guest_leases` table).
 */
struct GuestLeaseRecord {
  std::string guest_id;                             ///< Prefixed UUIDv7 guest identifier (`g_<uuidv7>`).
  std::string display_name;                         ///< Guest display name.
  std::array<uint8_t, 32> ephemeral_ed25519_pub{};  ///< 32-byte ephemeral Ed25519 public key bound to the lease.
  int64_t issued_at_ms = 0;                         ///< Lease issuance timestamp (UTC epoch ms).
  int64_t expires_at_ms = 0;                        ///< Lease expiration timestamp (UTC epoch ms).
  std::optional<int64_t> revoked_at_ms;             ///< Early revocation timestamp if explicitly revoked.
  std::optional<std::array<uint8_t, 32>> ephemeral_x25519_pub; ///< Optional 32-byte ephemeral X25519 pubkey for Track A epoch key sealing.
};

/**
 * @brief Admin-issued registration invite token metadata (`invite_tokens` table).
 *
 * Security invariant: Only the lowercase 64-char SHA-256 hex digest of the invite
 * token is stored; plaintext invite tokens are returned once at creation time.
 */
struct InviteTokenRecord {
  std::string invite_id;                ///< Prefixed UUIDv7 invite identifier (`i_<uuidv7>`).
  std::string token_hash_sha256;        ///< Lowercase 64-char SHA-256 hex digest of the raw invite token.
  std::string created_by;               ///< Creator label (`"cli"`, `"admin"`, or `u_<uuidv7>`).
  uint32_t max_uses = 1;                ///< Maximum permitted successful registrations.
  uint32_t used_count = 0;              ///< Number of registrations already completed with this token.
  int64_t expires_at_ms = 0;            ///< Expiration timestamp (UTC epoch ms).
  std::optional<int64_t> revoked_at_ms; ///< Optional revocation timestamp (UTC epoch ms).
  std::string note;                     ///< Optional operator note/label.
  int64_t created_at_ms = 0;            ///< Creation timestamp (UTC epoch ms).
};

/**
 * @brief Unified L2 per-chat policy configuration bounded by L1 tenant `ServerPolicyRecord` ceilings.
 *
 * Nullable (`std::optional`) fields inherit the tenant-wide L1 default when unset (`std::nullopt`).
 * All ceiling constraints (`L2 <= L1`) are enforced by `TrackAChatService::update_chat_policy()`.
 */
struct ChatPolicyRecord {
  std::optional<uint32_t> retention_days_override;           ///< Per-chat retention override in days (`<= L1 max_retention_days`).
  uint32_t slow_mode_max_msgs_per_min = 0;                   ///< Per-normal-member 60s send cap (`0` disables slow mode).
  std::optional<uint32_t> mention_all_daily_limit_override;  ///< Per-chat `@all` UTC daily cap (`0` disables; `<= L1 limit`).
  std::optional<bool> allow_guests_override;                 ///< Per-chat guest allowance (cannot be `true` when L1 `guest_enabled` is false).
  bool allow_media_upload = true;                            ///< When `false`, blocks messages with non-empty `media_sha256_refs`.
  bool allow_member_invite = false;                          ///< When `true`, active `Member` role may invite new `Member`s.
  std::string extra_policy_json = "{}";                      ///< Forward-compatible JSON object (`<= 4096` bytes) for custom L2 flags.
};

/**
 * @brief Partial-update patch applied to a Track A chat's L2 `ChatPolicyRecord`.
 *
 * Only populated `std::optional` fields or explicit `clear_*` flags are modified;
 * omitted fields retain their currently persisted values.
 */
struct ChatPolicyPatch {
  std::optional<uint32_t> retention_days_override;           ///< New per-chat retention override in days (`[1, L1.max_retention_days]`).
  bool clear_retention_days_override = false;                ///< When true, clears per-chat retention override to inherit L1 default.
  std::optional<uint32_t> slow_mode_max_msgs_per_min;        ///< New per-normal-member 60s send cap (`0` disables slow mode).
  std::optional<uint32_t> mention_all_daily_limit_override;  ///< New per-chat `@all` UTC daily cap (`<= L1.mention_all_daily_limit`).
  bool clear_mention_all_daily_limit_override = false;       ///< When true, clears per-chat `@all` cap to inherit L1 default.
  std::optional<bool> allow_guests_override;                 ///< New per-chat guest override (`true` requires L1 `guest_enabled == true`).
  bool clear_allow_guests_override = false;                  ///< When true, clears per-chat guest override to inherit L1 default.
  std::optional<bool> allow_media_upload;                    ///< New per-chat media attachment allowance flag.
  std::optional<bool> allow_member_invite;                   ///< New flag allowing regular `Member`s to invite peers.
  std::optional<std::string> extra_policy_json;              ///< Replacement JSON object (`<= 4096` bytes) for forward-compatible flags.
};

/**
 * @brief Persistent Track A chat room/channel metadata (`chats` table).
 */
struct ChatRecord {
  std::string chat_id;                          ///< Prefixed UUIDv7 Track A chat identifier (`c_<uuidv7>`).
  std::string chat_type;                        ///< Room kind: `"direct"`, `"group"`, `"public_channel"`, or `"private_room"`.
  std::string title;                            ///< Human-readable chat title.
  uint64_t current_epoch = 1;                   ///< Monotonically increasing group key epoch (incremented on member removal/rekey).
  std::optional<uint32_t> retention_days_override; ///< Optional per-chat retention window override (clamped by global max).
  std::optional<std::string> announcement_id;   ///< Latest announcement identifier, if set.
  std::vector<uint8_t> announcement_blob;       ///< Encrypted/serialized announcement payload.
  std::vector<uint8_t> announcement_sig;        ///< Ed25519 signature over the announcement payload.
  int64_t created_at_ms = 0;                    ///< Chat creation timestamp (UTC epoch ms).
  uint32_t slow_mode_max_msgs_per_min = 0;      ///< Per-chat slow mode cap (messages/min per normal member; 0 = disabled).
  std::optional<uint32_t> mention_all_daily_limit_override = std::nullopt; ///< Optional L2 `@all` daily cap (`<= L1 limit`; `0` disables).
  std::optional<bool> allow_guests_override = std::nullopt;    ///< Optional L2 guest toggle (cannot exceed L1 `guest_enabled`).
  bool allow_media_upload = true;               ///< Whether messages carrying media refs are permitted in this chat.
  bool allow_member_invite = false;             ///< Whether regular `Member`s (excluding guests) may invite peers.
  std::string extra_policy_json = "{}";         ///< Forward-compatible L2 JSON extension object (`<= 4 KiB`).
  std::string status = "active";                ///< Chat lifecycle state: `"active"` or `"archived"` (soft-archived; never hard-deleted).
  std::optional<int64_t> archived_at_ms = std::nullopt; ///< UTC epoch ms when soft-archived (`std::nullopt` while active).
  bool needs_epoch_rotation = false;            ///< True when a private chat awaits client-sealed epoch keys (`BD-4`).

  /** @brief Projects the L2 policy columns of this `ChatRecord` into a unified `ChatPolicyRecord`. */
  ChatPolicyRecord policy() const {
    return ChatPolicyRecord{
        retention_days_override,
        slow_mode_max_msgs_per_min,
        mention_all_daily_limit_override,
        allow_guests_override,
        allow_media_upload,
        allow_member_invite,
        extra_policy_json.empty() ? std::string("{}") : extra_policy_json,
    };
  }
};

/**
 * @brief Membership, RBAC role, and epoch key distribution state (`chat_members` table).
 */
struct ChatMemberRecord {
  std::string chat_id;        ///< Target Track A chat identifier (`c_<uuidv7>`).
  std::string principal_id;   ///< Member identifier (`u_<uuidv7>` or `g_<uuidv7>`).
  shared::identity::ChatRole role = shared::identity::ChatRole::Member; ///< Assigned RBAC role.
  uint64_t permission_mask = 0;         ///< Effective RBAC permission bitmask.
  uint64_t joined_epoch = 1;            ///< Group key epoch at which the member joined.
  std::string join_state = "active";    ///< Membership state: `"pending"`, `"active"`, `"kicked"`, or `"left"`.
  std::vector<uint8_t> wrapped_epoch_key_for_devices; ///< Epoch key wrapped for this member's active devices.
  int64_t updated_at_ms = 0;            ///< Last membership update timestamp (UTC epoch ms).
  uint64_t last_read_seq = 0;           ///< Monotonic per-member read cursor (`chat_seq`).
  int64_t muted_until_ms = 0;           ///< Administrative send-mute expiry in UTC ms (`0` = not muted).
  int64_t notifications_muted_until_ms = 0; ///< Member's own notification mute expiry (`0` = unmuted).
};

/**
 * @brief Summary of a Track A chat joined by a principal, including unread sequence cursor.
 */
struct ChatSummaryRecord {
  ChatRecord chat;              ///< Chat metadata, current epoch, and announcement.
  ChatMemberRecord membership;  ///< Caller's role, permissions, wrapped epoch key, and read cursor.
  uint64_t latest_chat_seq = 0; ///< Highest `chat_seq` currently persisted in this chat.
  std::vector<std::string> pinned_message_ids; ///< Currently pinned message IDs (newest pin first).
  uint64_t unread_mention_count = 0;           ///< Unread active messages mentioning caller or `@all`.
};

/**
 * @brief Lightweight public-channel discovery item returned by `list_public_chats()`.
 */
struct PublicChatSummaryRecord {
  std::string chat_id;          ///< Track A chat identifier (`c_<uuidv7>`).
  std::string title;            ///< Public channel display title.
  uint64_t member_count = 0;    ///< Active member count in this channel.
};

/**
 * @brief Aggregated emoji reaction bucket on a Track A message (`message_reactions` table).
 */
struct MessageReactionGroup {
  std::string emoji;                       ///< UTF-8 emoji token (<= 32 bytes).
  std::vector<std::string> principal_ids;  ///< Principals who reacted with `emoji`.
};

/**
 * @brief Active encrypted Track A message record (`messages` table).
 */
struct TrackAMessageRecord {
  std::string message_id;                 ///< Prefixed UUIDv7 message identifier (`m_<uuidv7>`).
  std::string chat_id;                    ///< Owning Track A chat identifier (`c_<uuidv7>`).
  uint64_t chat_seq = 0;                  ///< Monotonically increasing per-chat sequence number assigned on insert.
  std::string sender_id;                  ///< Sender principal identifier (`u_*` or `g_*`).
  std::string sender_device_id;           ///< Sending device identifier (`d_*`, empty for guests).
  uint64_t epoch = 1;                     ///< Chat key epoch under which the message DEK was wrapped.
  int64_t created_at_ms = 0;              ///< Message creation timestamp (UTC epoch ms).
  bool is_recalled = false;               ///< True once replaced by a recall tombstone (live ciphertext scrubbed).
  std::vector<uint8_t> ciphertext;        ///< AEAD-encrypted message payload (empty when recalled).
  std::vector<uint8_t> content_nonce;     ///< AEAD nonce used to encrypt `ciphertext`.
  std::vector<uint8_t> wrapped_dek_group; ///< Message DEK wrapped with the chat epoch key.
  std::vector<uint8_t> group_wrap_nonce;  ///< Nonce used to wrap `wrapped_dek_group`.
  std::vector<uint8_t> wrapped_dek_audit; ///< Message DEK sealed to offline `TAK_pub` (X25519 ephemeral + AEAD).
  uint32_t audit_key_version = 1;         ///< Version of `TAK_pub` used to produce `wrapped_dek_audit`.
  std::array<uint8_t, 64> sig_sender{};   ///< Sender Ed25519 signature authenticating the message envelope.
  std::array<uint8_t, 32> merkle_leaf_hash{}; ///< SHA-256 leaf hash committed into Track A Merkle checkpoints.
  std::vector<std::string> media_sha256_refs; ///< SHA-256 hex digests of CAS media blobs attached to this message.
  std::optional<std::string> reply_to_message_id;     ///< Optional quoted/replied-to `m_<uuidv7>` in the same chat.
  std::vector<std::string> mentioned_principal_ids;   ///< Optional `@` mentioned principals (group chats only).
  bool mention_all = false;                           ///< True for `@all` broadcast mention (group chats only).
  bool reply_target_recalled = false;                 ///< Derived on sync: true when `reply_to_message_id` was recalled or expired.
  uint64_t reply_to_chat_seq = 0;                     ///< Per-chat seq of active `reply_to_message_id` (0 when none, recalled, or pruned).
  std::vector<MessageReactionGroup> reactions;        ///< Aggregated emoji reactions loaded during sync.
};

/**
 * @brief Lightweight metadata for an active (non-recalled) Track A message.
 *
 * Used for self-recall authorization (sender + timestamp) and reply target
 * verification / O(1) quote-jump sequence resolution (`chat_seq`).
 */
struct ActiveMessageMetadata {
  std::string sender_id;    ///< Sender principal identifier (`u_*` or `g_*`).
  int64_t created_at_ms = 0;///< Message creation timestamp (UTC epoch ms).
  uint64_t chat_seq = 0;    ///< Monotonic per-chat sequence number for anchored window jumps.
};

/**
 * @brief Signed tombstone record emitted when a Track A message is recalled (`recall_events` table).
 */
struct RecallEventRecord {
  std::string recall_event_id;                  ///< Prefixed UUIDv7 recall event identifier (`r_<uuidv7>`).
  std::string chat_id;                          ///< Owning Track A chat identifier (`c_<uuidv7>`).
  std::string target_message_id;                ///< Recalled message identifier (`m_<uuidv7>`).
  std::string actor_id;                         ///< Principal who initiated the recall (`u_<uuidv7>`).
  std::string actor_role;                       ///< Role under which recall was authorized (`"owner"`, `"admin"`, `"moderator"`, or sender).
  uint32_t reason_code = 0;                     ///< Application-defined recall reason code.
  int64_t recalled_at_ms = 0;                   ///< Recall timestamp (UTC epoch ms).
  std::array<uint8_t, 64> tombstone_sig{};      ///< Ed25519 signature authenticating the tombstone.
  std::array<uint8_t, 32> tombstone_leaf_hash{};///< SHA-256 leaf hash committed into Track A Merkle checkpoints.
};

/**
 * @brief Sealed copy of a recalled Track A message preserved exclusively for offline audit (`messages_retained` table).
 *
 * Never returned by regular client sync, search, or media APIs; accessible only
 * through `ReviewHttpApi` (with mandatory `audit_logs` entry) and decrypted offline
 * via `decrypt_retained_message_offline()`.
 */
struct RetainedMessageRecord {
  std::string message_id;                 ///< Original message identifier (`m_<uuidv7>`).
  std::string chat_id;                    ///< Owning Track A chat identifier (`c_<uuidv7>`).
  std::string recall_event_id;            ///< Associated recall tombstone identifier (`r_<uuidv7>`).
  std::string sender_id;                  ///< Original message sender identifier.
  uint64_t epoch = 1;                     ///< Original chat key epoch.
  int64_t original_created_at_ms = 0;     ///< Original message creation timestamp (UTC epoch ms).
  std::vector<uint8_t> ciphertext;        ///< Original AEAD ciphertext preserved for offline audit.
  std::vector<uint8_t> content_nonce;     ///< Original AEAD content nonce.
  std::vector<uint8_t> wrapped_dek_group; ///< Original group-wrapped DEK.
  std::vector<uint8_t> group_wrap_nonce;  ///< Original group wrap nonce.
  std::vector<uint8_t> wrapped_dek_audit; ///< Audit-sealed DEK decryptable only with offline `TAK_priv`.
  uint32_t audit_key_version = 1;         ///< Version of `TAK_pub` used for `wrapped_dek_audit`.
  std::array<uint8_t, 64> sig_sender{};   ///< Original sender Ed25519 signature.
  std::array<uint8_t, 32> merkle_leaf_hash{}; ///< Original Merkle leaf hash.
  int64_t retained_at_ms = 0;             ///< Timestamp when moved into `messages_retained` (UTC epoch ms).
};

/**
 * @brief Single entry returned by Track A paginated sync, pairing a message with any recall tombstone.
 */
struct SyncItemRecord {
  TrackAMessageRecord message;                     ///< Message record (ciphertext empty if `is_recalled == true`).
  std::optional<RecallEventRecord> recall_tombstone; ///< Present when the message has been recalled.
};

/**
 * @brief Paginated result returned by `ITrackAStore::fetch_sync_page()`.
 */
struct SyncPageResult {
  std::vector<SyncItemRecord> items;  ///< Ordered slice of messages in ascending `chat_seq` display order.
  uint64_t next_after_chat_seq = 0;   ///< Highest `chat_seq` returned (cursor for forward sync).
  bool has_more = false;              ///< True if additional unexpired messages exist in the requested direction.
  int64_t effective_cutoff_ms = 0;    ///< Retention cutoff timestamp enforced while building this page.
  uint64_t earliest_chat_seq = 0;     ///< Lowest `chat_seq` returned (pass as `before_chat_seq` to scroll older history).
};

/**
 * @brief Signed hash-chained Merkle checkpoint anchoring a range of Track A messages (`merkle_checkpoints` table).
 */
struct MerkleCheckpointRecord {
  std::string checkpoint_id;                    ///< Prefixed UUIDv7 checkpoint identifier (`k_<uuidv7>`).
  std::string chat_id;                          ///< Owning Track A chat identifier (`c_<uuidv7>`).
  uint64_t checkpoint_seq = 0;                  ///< Monotonically increasing per-chat checkpoint sequence number.
  uint64_t epoch = 1;                           ///< Chat epoch active when the checkpoint was sealed.
  uint64_t range_start_seq = 0;                 ///< Inclusive start `chat_seq` covered by `merkle_root`.
  uint64_t range_end_seq = 0;                   ///< Inclusive end `chat_seq` covered by `merkle_root`.
  std::array<uint8_t, 32> prev_checkpoint_hash{}; ///< Hash of the preceding checkpoint (all zeros for genesis).
  std::array<uint8_t, 32> merkle_root{};        ///< SHA-256 Merkle root over message/tombstone leaf hashes.
  std::array<uint8_t, 64> server_sig{};         ///< Server Ed25519 signature binding the checkpoint.
  int64_t created_at_ms = 0;                    ///< Checkpoint creation timestamp (UTC epoch ms).
};

/**
 * @brief Metadata for a content-addressed encrypted media blob (`media_blobs` table).
 */
struct MediaBlobRecord {
  std::string sha256_hex;                       ///< Lowercase 64-char SHA-256 digest of the encrypted blob.
  uint64_t size_bytes = 0;                      ///< Byte length of the stored blob.
  std::string storage_rel_path;                 ///< Sharded relative path under `media_root` (e.g., `ab/cd/<sha256>`).
  std::string mime_hint = "application/octet-stream"; ///< Client-supplied MIME type hint.
  int64_t created_at_ms = 0;                    ///< First upload registration timestamp (UTC epoch ms).
  std::string uploader_user_id;                 ///< Registered uploading user (`u_<uuidv7>`, empty for legacy rows).
  std::optional<int64_t> gc_eligible_after_ms = std::nullopt;  ///< Earliest UTC epoch ms when zero-ref CAS GC may reclaim this blob.
};

/**
 * @brief Tamper-evident hash-chained audit log entry (`audit_logs` table).
 */
struct AuditLogRecord {
  std::string audit_id;                         ///< Prefixed UUIDv7 audit entry identifier (`a_<uuidv7>`).
  std::string actor_id;                         ///< Principal or operator who performed the action.
  std::string actor_kind;                       ///< Actor category: `"user"`, `"admin"`, `"bot"`, `"mcp"`, `"cli"`, or `"system"`.
  std::string action_type;                      ///< Machine-readable action name (e.g., `"review.get_retained"`, `"mcp.tools_call"`).
  std::optional<std::string> target_chat_id;    ///< Optional Track A chat ID affected (`c_*`; never `s_*`).
  std::optional<std::string> target_entity_id;  ///< Optional target message/user/device/checkpoint ID.
  std::string metadata_json = "{}";             ///< Compact JSON metadata describing the event.
  std::array<uint8_t, 32> prev_log_hash{};      ///< `entry_hash` of the preceding audit log row (hash chain).
  std::array<uint8_t, 32> entry_hash{};         ///< SHA-256 digest committing this entry and `prev_log_hash`.
  int64_t created_at_ms = 0;                    ///< Audit event timestamp (UTC epoch ms).
};

/**
 * @brief Pure-virtual Track A persistence interface implemented independently for SQLite3 and MySQL 8.
 *
 * Concurrency & Atomicity Contract:
 *   - Every method must be safe to call concurrently from multiple server threads.
 *   - Atomic methods (`append_message`, `recall_message_atomic`, `consume_invite_token_atomic`,
 *     `consume_mention_all_quota_atomic`, `compare_and_swap_user_recovery_codes_json`,
 *     `update_user_totp_step`, `transfer_chat_ownership_atomic`, `purge_chat_hard_atomic`,
 *     `collect_and_delete_unreferenced_blobs`, and `append_audit_log`) must execute within a
 *     database transaction (or atomic conditional UPDATE) so concurrent callers cannot race
 *     to double-spend invites/recovery codes/TOTP steps or fork sequence/audit chains.
 *
 * @security Structural Invariant: ZERO Track B (`s_<uuidv7>`) methods exist in this interface.
 */
class ITrackAStore {
 public:
  virtual ~ITrackAStore() = default;

  /**
   * @brief Applies raw DDL/migration SQL statements to initialize or upgrade the schema.
   * @param migration_sql  One or more semicolon-delimited SQL statements.
   * @return `StorageStatus::success()` on success, or an internal error status.
   */
  virtual StorageStatus apply_migrations(std::string_view migration_sql) = 0;

  /**
   * @brief Applies a versioned schema migration idempotently and records its SHA-256 checksum
   *        in `schema_migrations`.
   *
   * If @p version was already applied with an identical SHA-256 checksum, returns success without
   * re-executing DDL. If @p version was applied with a different checksum, fails with `InvalidSignature`.
   */
  virtual StorageStatus apply_versioned_migration(std::string_view version,
                                                  std::string_view migration_sql,
                                                  int64_t applied_at_ms) = 0;

  // ---------------------------------------------------------------------------
  // Policy
  // ---------------------------------------------------------------------------

  /// @brief Reads the singleton tenant `ServerPolicyRecord` (returns defaults if uninitialized).
  virtual StorageResult<ServerPolicyRecord> get_policy() = 0;
  /// @brief Inserts or updates the singleton tenant `ServerPolicyRecord` and archives `audit_key_history`.
  virtual StorageStatus upsert_policy(const ServerPolicyRecord& policy) = 0;
  /// @brief Inserts or updates an `audit_key_history` ledger row for an offline audit key version.
  virtual StorageStatus record_audit_key_history(const AuditKeyHistoryRecord& record) = 0;
  /// @brief Looks up the archived audit key roster and mode for @p audit_key_version.
  virtual StorageResult<AuditKeyHistoryRecord> find_audit_key_history(
      uint32_t audit_key_version) = 0;
  /// @brief Lists all archived audit key versions ordered by `audit_key_version ASC`.
  virtual StorageResult<std::vector<AuditKeyHistoryRecord>> list_audit_key_history() = 0;

  // ---------------------------------------------------------------------------
  // Users, devices, guests
  // ---------------------------------------------------------------------------

  /// @brief Inserts a new registered user record; fails with `Conflict` on duplicate ID/username.
  virtual StorageStatus create_user(const UserRecord& user) = 0;
  /// @brief Looks up a registered user by canonical `u_<uuidv7>` ID.
  virtual StorageResult<UserRecord> find_user_by_id(std::string_view user_id) = 0;
  /// @brief Looks up a registered user by unique username.
  virtual StorageResult<UserRecord> find_user_by_username(std::string_view username) = 0;
  /// @brief Lists up to @p limit registered users ordered by creation time.
  virtual StorageResult<std::vector<UserRecord>> list_users(uint32_t limit) = 0;
  /// @brief Updates a user's lifecycle status (e.g., `"active"`, `"disabled"`).
  virtual StorageStatus update_user_status(std::string_view user_id, std::string_view status) = 0;
  /// @brief Replaces a registered user's Argon2id password hash.
  virtual StorageStatus update_user_password_hash(std::string_view user_id,
                                                  std::string_view new_password_hash) = 0;
  /// @brief Atomically advances `totp_last_step` only if `totp_last_step < last_step` (replay protection).
  virtual StorageStatus update_user_totp_step(std::string_view user_id, int64_t last_step) = 0;
  /// @brief Atomically replaces a user's full TOTP configuration (secret, enabled flag, last step, recovery codes).
  virtual StorageStatus update_user_totp_config(std::string_view user_id,
                                                const std::vector<uint8_t>& totp_secret_enc,
                                                bool totp_enabled,
                                                int64_t totp_last_step,
                                                std::string_view recovery_codes_hash_json) = 0;
  /// @brief Replaces a user's JSON array of hashed single-use TOTP recovery codes.
  virtual StorageStatus update_user_recovery_codes_json(
      std::string_view user_id,
      std::string_view recovery_codes_hash_json) = 0;
  /// @brief Atomically compares and swaps `recovery_codes_hash_json` to prevent concurrent recovery-code replay.
  virtual StorageStatus compare_and_swap_user_recovery_codes_json(
      std::string_view user_id,
      std::string_view expected_old_json,
      std::string_view new_json) = 0;
  /// @brief Registers or updates an enrolled device key bundle for a user.
  virtual StorageStatus register_device(const DeviceRecord& device) = 0;
  /// @brief Marks a device as revoked at @p revoked_at_ms.
  virtual StorageStatus revoke_device(std::string_view device_id, int64_t revoked_at_ms) = 0;
  /// @brief Persists an existing own device's Ed25519 cross-signature endorsement onto @p target_device_id (`KEY-2`).
  virtual StorageStatus set_device_endorsement(std::string_view user_id,
                                               std::string_view target_device_id,
                                               std::string_view endorsed_by_device_id,
                                               std::span<const uint8_t> endorsement_sig,
                                               int64_t endorsed_at_ms) = 0;
  /// @brief Returns all non-revoked devices enrolled for @p user_id.
  virtual StorageResult<std::vector<DeviceRecord>> list_active_devices(std::string_view user_id) = 0;
  /// @brief Returns all devices (active and revoked) for @p user_id for historical signature verification.
  virtual StorageResult<std::vector<DeviceRecord>> list_all_devices(std::string_view user_id) = 0;
  /// @brief Inserts or updates a Track A ephemeral guest lease.
  virtual StorageStatus upsert_guest_lease(const GuestLeaseRecord& lease) = 0;
  /// @brief Resolves a guest lease if it exists, is not revoked, and `expires_at_ms > now_ms`.
  virtual StorageResult<GuestLeaseRecord> find_valid_guest(std::string_view guest_id, int64_t now_ms) = 0;
  /// @brief Lists Track A guest leases (active-only by default, or including expired/revoked).
  virtual StorageResult<std::vector<GuestLeaseRecord>> list_guest_leases(
      bool include_expired,
      int64_t now_ms,
      uint32_t limit) = 0;
  /// @brief Revokes a guest lease at @p revoked_at_ms and evicts the guest from active chats.
  virtual StorageStatus revoke_guest_lease(std::string_view guest_id, int64_t revoked_at_ms) = 0;
  /// @brief Evicts expired/revoked guests from active chats and deletes expired `guest_leases` rows.
  virtual StorageResult<uint64_t> prune_expired_guest_leases(int64_t now_ms) = 0;

  // ---------------------------------------------------------------------------
  // Chats & members
  // ---------------------------------------------------------------------------

  /// @brief Creates a new Track A chat (`c_<uuidv7>`).
  virtual StorageStatus create_chat(const ChatRecord& chat) = 0;
  /// @brief Fetches metadata for a Track A chat by ID.
  virtual StorageResult<ChatRecord> find_chat(std::string_view chat_id) = 0;
  /// @brief Inserts or updates a member's role, permission mask, join state, and wrapped epoch key.
  virtual StorageStatus upsert_chat_member(const ChatMemberRecord& member) = 0;
  /// @brief Looks up a specific principal's membership record in @p chat_id.
  virtual StorageResult<ChatMemberRecord> find_chat_member(std::string_view chat_id,
                                                           std::string_view principal_id) = 0;
  /// @brief Lists all members in @p chat_id with `join_state == "active"`.
  virtual StorageResult<std::vector<ChatMemberRecord>> list_active_chat_members(
      std::string_view chat_id) = 0;
  /// @brief Lists all active Track A chats joined by @p principal_id with latest sequence & read cursor.
  virtual StorageResult<std::vector<ChatSummaryRecord>> list_chats_for_principal(
      std::string_view principal_id) = 0;
  /// @brief Lists up to @p limit Track A chats (for background retention pruning & Merkle checkpoints).
  virtual StorageResult<std::vector<ChatRecord>> list_all_chats(uint32_t limit) = 0;
  /// @brief Keyset-paginated listing of Track A chats strictly ordered by `chat_id ASC`.
  virtual StorageResult<std::vector<ChatRecord>> list_all_chats_page(
      std::string_view after_chat_id,
      uint32_t limit) = 0;
  /// @brief Transitions a Track A chat between `"active"` and `"archived"` (soft-archive; never deletes data).
  virtual StorageStatus set_chat_status(std::string_view chat_id,
                                        std::string_view status,
                                        std::optional<int64_t> archived_at_ms) = 0;
  /// @brief Sets or clears the `needs_epoch_rotation` barrier on a Track A chat (`BD-4`).
  virtual StorageStatus set_chat_needs_epoch_rotation(std::string_view chat_id,
                                                      bool needs_rotation) = 0;
  /// @brief Hard-purges a Track A chat and all dependent rows in FK-safe order (CLI-only physical destruction).
  virtual StorageStatus purge_chat_hard_atomic(std::string_view chat_id) = 0;
  /// @brief Lists discoverable `public_channel` Track A chats matching optional title substring @p query.
  virtual StorageResult<std::vector<PublicChatSummaryRecord>> list_public_chats(
      std::string_view query,
      uint32_t limit) = 0;
  /// @brief Case-insensitive prefix/substring search over active registered users (capped at 20).
  virtual StorageResult<std::vector<UserRecord>> search_users(std::string_view query,
                                                              uint32_t limit) = 0;
  /// @brief Monotonically advances a member's `last_read_seq` read cursor in @p chat_id.
  virtual StorageStatus update_member_read_cursor(std::string_view chat_id,
                                                  std::string_view principal_id,
                                                  uint64_t last_read_seq,
                                                  int64_t updated_at_ms) = 0;
  /// @brief Returns `(sender_id, created_at_ms, chat_seq)` for an active (non-recalled) Track A
  ///        message in @p chat_id (used for self-recall authorization and reply target resolution).
  virtual StorageResult<ActiveMessageMetadata> find_message_sender(
      std::string_view chat_id,
      std::string_view message_id) = 0;
  /// @brief Atomically increments `chats.current_epoch` and returns the new epoch number.
  virtual StorageResult<uint64_t> increment_chat_epoch(std::string_view chat_id) = 0;
  /// @brief Sets or clears the per-chat retention override in days.
  virtual StorageStatus update_chat_retention_override(
      std::string_view chat_id,
      std::optional<uint32_t> retention_days) = 0;
  /// @brief Stores a signed chat announcement blob for @p chat_id.
  virtual StorageStatus set_chat_announcement(std::string_view chat_id,
                                              std::string_view announcement_id,
                                              const std::vector<uint8_t>& blob,
                                              const std::vector<uint8_t>& sig) = 0;

  // ---------------------------------------------------------------------------
  // Messages, retention cutoff (410 Gone), atomic recall -> messages_retained, pins
  // ---------------------------------------------------------------------------

  /// @brief Atomically allocates the next per-chat `chat_seq` and inserts a Track A message.
  /// @param msg  Message record to persist (caller-supplied `chat_seq` is ignored/assigned by store).
  /// @return Newly assigned monotonic `chat_seq` on success.
  virtual StorageResult<uint64_t> append_message(const TrackAMessageRecord& msg) = 0;

  /// @brief Atomically consumes one `@all` daily quota slot for `(chat_id, sender_id, utc_day_index)`.
  /// @return `Ok` if within `daily_limit`, or `RateLimited` (429) when exhausted.
  virtual StorageStatus consume_mention_all_quota_atomic(std::string_view chat_id,
                                                         std::string_view sender_id,
                                                         int64_t utc_day_index,
                                                         uint32_t daily_limit,
                                                         int64_t now_ms) = 0;

  /**
   * @brief Fetches a paginated slice of unexpired Track A messages and recall tombstones.
   * @param chat_id              Target Track A chat (`c_<uuidv7>`).
   * @param after_chat_seq       Exclusive lower sequence cursor.
   * @param effective_cutoff_ms  Minimum `created_at_ms`; older messages are excluded (410 Gone).
   * @param limit                Maximum number of items to return.
   * @param min_epoch            Minimum message epoch visible to caller (`0` = no epoch filter).
   * @return `SyncPageResult` with items, next cursor, and `has_more` flag.
   */
  virtual StorageResult<SyncPageResult> fetch_sync_page(std::string_view chat_id,
                                                        uint64_t after_chat_seq,
                                                        int64_t effective_cutoff_ms,
                                                        uint32_t limit,
                                                        uint64_t min_epoch = 0) = 0;
  /// @brief Fetches up to @p limit unexpired messages with `chat_seq < before_chat_seq`, returned in ascending order.
  virtual StorageResult<SyncPageResult> fetch_sync_page_before(std::string_view chat_id,
                                                               uint64_t before_chat_seq,
                                                               int64_t effective_cutoff_ms,
                                                               uint32_t limit,
                                                               uint64_t min_epoch = 0) = 0;
  /// @brief Lists currently pinned message IDs (`pinned_flag = 1`) for @p chat_id, newest pin first.
  virtual StorageResult<std::vector<std::string>> list_pinned_message_ids(
      std::string_view chat_id) = 0;
  /// @brief Counts unread active messages in @p chat_id mentioning @p principal_id or `@all`.
  virtual StorageResult<uint64_t> count_unread_mentions(std::string_view chat_id,
                                                        std::string_view principal_id,
                                                        uint64_t last_read_seq,
                                                        int64_t effective_cutoff_ms) = 0;

  /**
   * @brief Atomically recalls a Track A message within a single database transaction.
   *
   * Copies the original encrypted payload into `messages_retained`, scrubs live
   * ciphertext/nonces/DEKs in `messages` (`is_recalled = 1`), removes live media
   * references if appropriate, and inserts the signed `RecallEventRecord` tombstone.
   *
   * @param recall  Signed recall tombstone metadata.
   * @return `StorageStatus::success()` on commit, or `NotFound`/`Conflict`/error on failure.
   */
  virtual StorageStatus recall_message_atomic(const RecallEventRecord& recall) = 0;

  /// @brief Pins or unpins a message in a Track A chat.
  virtual StorageStatus set_pinned_flag(std::string_view chat_id,
                                        std::string_view message_id,
                                        std::string_view pinned_by,
                                        bool pinned_flag,
                                        int64_t pinned_at_ms) = 0;

  /// @brief Deletes Track A messages (and dependent refs) older than @p effective_cutoff_ms; skips archived chats.
  virtual StorageResult<uint64_t> prune_expired_messages(std::string_view chat_id,
                                                         int64_t effective_cutoff_ms) = 0;

  /// @brief Explicitly prunes `messages_retained` rows with `retained_at_ms < retained_before_ms`
  ///        and transitions their `RECALLED_RETAINED` media refs to `PURGEABLE` (admin CLI only).
  virtual StorageResult<uint64_t> prune_retained_messages_older_than(
      int64_t retained_before_ms) = 0;

  // ---------------------------------------------------------------------------
  // Controlled Review API / Offline Audit ONLY (never called by regular sync/search/media APIs)
  // ---------------------------------------------------------------------------

  /// @brief Retrieves a sealed `RetainedMessageRecord` from `messages_retained` for controlled audit review.
  virtual StorageResult<RetainedMessageRecord> fetch_retained_message(
      std::string_view chat_id,
      std::string_view message_id) = 0;

  // ---------------------------------------------------------------------------
  // CAS Media blobs & refs
  // ---------------------------------------------------------------------------

  /// @brief Idempotently registers a content-addressed media blob in `media_blobs`.
  virtual StorageStatus register_media_blob(const MediaBlobRecord& blob) = 0;
  /// @brief Attaches a reference from a Track A message to an existing CAS media blob.
  virtual StorageStatus attach_media_ref(std::string_view chat_id,
                                         std::string_view message_id,
                                         std::string_view sha256_hex,
                                         uint64_t epoch,
                                         int64_t created_at_ms) = 0;
  /**
   * @brief Authorizes a media download for @p chat_id if a non-recalled, unexpired reference exists.
   * @param min_epoch  Minimum permitted media reference epoch (`0` = no epoch filter).
   * @return `MediaBlobRecord` on success, `ExpiredGone` (410) if all refs expired, or `NotFound`/`Forbidden`.
   */
  virtual StorageResult<MediaBlobRecord> resolve_authorized_media_download(
      std::string_view chat_id,
      std::string_view sha256_hex,
      int64_t effective_cutoff_ms,
      uint64_t min_epoch = 0) = 0;
  /// @brief Looks up a `media_blobs` metadata row by its 64-char SHA-256 hex digest.
  virtual StorageResult<MediaBlobRecord> find_media_blob(std::string_view sha256_hex) = 0;
  /// @brief Authorizes an avatar CAS download when @p sha256_hex is referenced by `users.avatar_sha256`.
  virtual StorageResult<MediaBlobRecord> find_avatar_media_blob(std::string_view sha256_hex) = 0;
  /// @brief Verifies whether @p principal_id uploaded @p sha256_hex or holds an `ACTIVE` ref in another active chat.
  virtual StorageResult<bool> can_principal_reference_media(std::string_view principal_id,
                                                            std::string_view sha256_hex) = 0;
  /// @brief Returns total stored CAS bytes uploaded by @p uploader_user_id.
  virtual StorageResult<uint64_t> get_media_storage_usage_bytes(
      std::string_view uploader_user_id) = 0;
  /// @brief Returns total stored CAS bytes across the entire tenant `media_blobs` pool.
  virtual StorageResult<uint64_t> get_total_media_storage_usage_bytes() = 0;
  /**
   * @brief Atomically finds and deletes up to @p batch_limit unreferenced `media_blobs` rows
   *        whose `gc_eligible_after_ms <= now_ms` and which are not referenced by `chat_media_refs`
   *        (`ACTIVE` / `RECALLED_RETAINED`) or `users.avatar_sha256`.
   * @return Deleted `MediaBlobRecord` entries so the caller (`CasMediaStorage`) can unlink their disk files.
   */
  virtual StorageResult<std::vector<MediaBlobRecord>> collect_and_delete_unreferenced_blobs(
      uint32_t batch_limit,
      int64_t now_ms = std::numeric_limits<int64_t>::max()) = 0;

  // ---------------------------------------------------------------------------
  // Merkle checkpoints & tamper-evident audit logs
  // ---------------------------------------------------------------------------

  /// @brief Returns the latest `MerkleCheckpointRecord` for @p chat_id, or `std::nullopt` if none exist.
  virtual StorageResult<std::optional<MerkleCheckpointRecord>> latest_checkpoint(
      std::string_view chat_id) = 0;
  /// @brief Appends a newly signed `MerkleCheckpointRecord` for a Track A chat.
  virtual StorageStatus append_checkpoint(const MerkleCheckpointRecord& ckpt) = 0;
  /// @brief Persists a signed `CheckpointKeyRotationCert` delegating `checkpoint_ed25519.key` (`KEY-4`).
  virtual StorageStatus append_checkpoint_key_rotation(
      const shared::crypto::CheckpointKeyRotationCert& cert,
      int64_t created_at_ms) = 0;
  /// @brief Lists all persisted `CheckpointKeyRotationCert` records ordered by `key_version ASC`.
  virtual StorageResult<std::vector<shared::crypto::CheckpointKeyRotationCert>>
  list_checkpoint_key_rotations() = 0;
  /// @brief Atomically links `prev_log_hash` to the chain tip and appends a tamper-evident `AuditLogRecord`.
  virtual StorageStatus append_audit_log(const AuditLogRecord& entry) = 0;
  /// @brief Lists up to @p limit recent audit log entries in reverse chronological order.
  virtual StorageResult<std::vector<AuditLogRecord>> list_audit_logs(uint32_t limit) = 0;

  // ---------------------------------------------------------------------------
  // Registration invite tokens (SHA-256 hashed at rest; atomic consumption)
  // ---------------------------------------------------------------------------

  /// @brief Persists a new hashed registration invite token record.
  virtual StorageStatus create_invite_token(const InviteTokenRecord& invite) = 0;
  /// @brief Atomically increments `used_count` if the token exists, is unrevoked, unexpired, and has remaining uses.
  virtual StorageResult<InviteTokenRecord> consume_invite_token_atomic(
      std::string_view token_hash_sha256,
      int64_t now_ms) = 0;
  /// @brief Lists up to @p limit invite token metadata records (never plaintext tokens).
  virtual StorageResult<std::vector<InviteTokenRecord>> list_invite_tokens(uint32_t limit) = 0;
  /// @brief Revokes an active invite token by its `i_<uuidv7>` identifier.
  virtual StorageStatus revoke_invite_token(std::string_view invite_id, int64_t revoked_at_ms) = 0;

  // ---------------------------------------------------------------------------
  // User profiles, blocks, group management extensions, and message reactions
  // ---------------------------------------------------------------------------

  /// @brief Updates a registered user's public profile and optional hosted OpenPGP public key.
  virtual StorageStatus update_user_profile(std::string_view user_id,
                                            std::string_view display_name,
                                            std::string_view avatar_sha256,
                                            std::string_view bio,
                                            std::string_view gpg_key_fingerprint,
                                            std::string_view gpg_public_key_armored) = 0;
  /// @brief Updates a registered user's direct-message privacy policy (`"everyone"|"shared_chat_only"|"nobody"`).
  virtual StorageStatus set_user_dm_policy(std::string_view user_id,
                                           std::string_view dm_policy) = 0;
  /// @brief Renames an existing Track A chat (`chats.title`).
  virtual StorageStatus rename_chat(std::string_view chat_id, std::string_view new_title) = 0;
  /// @brief Atomically transfers Track A chat ownership from @p from_owner_id (demoted to Admin)
  ///        to @p to_user_id (promoted to Owner).
  virtual StorageStatus transfer_chat_ownership_atomic(std::string_view chat_id,
                                                       std::string_view from_owner_id,
                                                       std::string_view to_user_id,
                                                       int64_t now_ms) = 0;
  /// @brief Sets administrative send-mute expiry (`muted_until_ms`, `0` = unmute) on a chat member.
  virtual StorageStatus set_member_muted_until(std::string_view chat_id,
                                               std::string_view target_principal_id,
                                               int64_t muted_until_ms,
                                               int64_t now_ms) = 0;
  /// @brief Sets caller's per-chat notification mute expiry (`notifications_muted_until_ms`).
  virtual StorageStatus set_member_notifications_muted_until(std::string_view chat_id,
                                                             std::string_view principal_id,
                                                             int64_t muted_until_ms,
                                                             int64_t now_ms) = 0;
  /// @brief Updates a Track A chat's per-minute slow mode limit (`0` disables slow mode).
  virtual StorageStatus update_chat_slow_mode(std::string_view chat_id,
                                              uint32_t max_msgs_per_min) = 0;
  /// @brief Atomically persists all unified L2 `ChatPolicyRecord` columns on a Track A chat.
  virtual StorageStatus update_chat_policy(std::string_view chat_id,
                                           const ChatPolicyRecord& policy) = 0;
  /// @brief Counts messages sent by @p sender_id in @p chat_id with `created_at_ms > since_ms`.
  virtual StorageResult<uint32_t> count_recent_messages_by_sender(std::string_view chat_id,
                                                                  std::string_view sender_id,
                                                                  int64_t since_ms) = 0;
  /// @brief Idempotently adds (`add = true`) or removes (`add = false`) an emoji reaction.
  virtual StorageStatus toggle_message_reaction(std::string_view chat_id,
                                                std::string_view message_id,
                                                std::string_view principal_id,
                                                std::string_view emoji,
                                                bool add,
                                                int64_t now_ms) = 0;
  /// @brief Idempotently blocks (`block = true`) or unblocks (`block = false`) @p blocked_user_id.
  virtual StorageStatus set_user_block(std::string_view blocker_user_id,
                                       std::string_view blocked_user_id,
                                       bool block,
                                       int64_t now_ms) = 0;
  /// @brief Returns `true` if @p blocker_user_id has currently blocked @p blocked_user_id.
  virtual StorageResult<bool> is_user_blocked(std::string_view blocker_user_id,
                                              std::string_view blocked_user_id) = 0;
  /// @brief Lists all user IDs (`u_<uuidv7>`) currently blocked by @p blocker_user_id.
  virtual StorageResult<std::vector<std::string>> list_blocked_users(
      std::string_view blocker_user_id) = 0;

  // ---------------------------------------------------------------------------
  // Hosted GPG public key history (`user_gpg_keys` table)
  // ---------------------------------------------------------------------------

  /// @brief Inserts or updates a user's hosted OpenPGP public key history entry.
  virtual StorageStatus upsert_user_gpg_key(const UserGpgKeyRecord& key) = 0;
  /// @brief Lists all hosted OpenPGP keys (active, retired, revoked) for @p user_id, newest first.
  virtual StorageResult<std::vector<UserGpgKeyRecord>> list_user_gpg_keys(
      std::string_view user_id) = 0;
  /// @brief Looks up a specific hosted OpenPGP key by `(user_id, fingerprint)`.
  virtual StorageResult<UserGpgKeyRecord> find_user_gpg_key(std::string_view user_id,
                                                            std::string_view fingerprint) = 0;
  /// @brief Transitions all currently `"active"` hosted GPG keys for @p user_id to `"retired"`.
  virtual StorageStatus retire_active_user_gpg_keys(std::string_view user_id,
                                                    int64_t retired_at_ms) = 0;
  /// @brief Updates a specific hosted GPG key's status (`"active"|"retired"|"revoked"`) and timestamp.
  virtual StorageStatus update_user_gpg_key_status(std::string_view user_id,
                                                   std::string_view fingerprint,
                                                   std::string_view status,
                                                   int64_t updated_at_ms) = 0;
};

}  // namespace teleneko::server::storage

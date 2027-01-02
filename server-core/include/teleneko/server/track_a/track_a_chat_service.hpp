/**
 * @file track_a_chat_service.hpp
 * @brief Track A (`c_<uuidv7>`) domain service for messaging, sync, recall, RBAC, and Merkle checkpoints.
 *
 * Architectural role:
 *   Primary Track A business-logic orchestrator compiled inside `teleneko_server_track_a`
 *   (strictly isolated from Track B). Coordinates `ITrackAStore`, `RetentionPolicyEngine`,
 *   Ed25519 device signature verification, client-wrapped private-chat epoch keys (`BD-4`),
 *   atomic recall-to-retained isolation, L1/L2 chat policy enforcement, moderation/RBAC,
 *   segmented Ed25519-signed Merkle checkpoints, and tamper-evident SHA-256 hash-chained
 *   `audit_logs`.
 *
 * Thread-safety:
 *   Safe for concurrent invocations across network/API worker threads: delegates durable
 *   atomicity to thread-safe `ITrackAStore` and serializes in-memory audit-chain tip
 *   advancement and checkpoint key rotation under `audit_chain_mutex_`.
 */
#pragma once

#include <array>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "teleneko/server/storage/repository_interfaces.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"

namespace teleneko::server::track_a {

/**
 * @brief Orchestrates Track A (`c_<uuidv7>`) chat domain logic and security invariants.
 *
 * Enforced Invariants:
 * - Strict `c_<uuidv7>` chat ID validation (rejects Track B `s_<uuidv7>` with `CrossTrackViolation`).
 * - RBAC permission checks and guest lease restrictions on send/sync/recall/kick.
 * - Member kick/removal atomically rotates `current_epoch` (`epoch + 1`) to guarantee
 *   forward secrecy for subsequent group messages.
 * - Message recall atomically seals the original payload into `messages_retained`
 *   (invisible to normal sync/search) and appends an immutable `audit_logs` record.
 * - Retention policy enforcement computes `effective_cutoff_ms` per chat and hides
 *   expired records (HTTP 410 Gone).
 * - Segmented Merkle checkpoints are hash-chained and signed with the server's Ed25519 key.
 */
class TrackAChatService {
 public:
  /**
   * @brief Constructs the Track A chat service.
   *
   * @param store                  Track A persistent repository (must outlive service).
   * @param server_checkpoint_key  Server Ed25519 keypair used to sign Merkle checkpoints and recall tombstones.
   */
  TrackAChatService(storage::ITrackAStore& store,
                    shared::crypto::Ed25519KeyPair server_checkpoint_key);

  /**
   * @brief Validates membership, permissions, epoch, and Track A ID, then persists a message.
   *
   * Automatically computes and populates `merkle_leaf_hash` when not pre-populated,
   * persists the message, and attaches any referenced CAS media blobs (`msg.media_sha256_refs`).
   *
   * @param msg                   Encrypted Track A message envelope.
   * @param now_ms                Current wall-clock timestamp in UTC Unix epoch milliseconds.
   * @param out_leaf_hash         Optional output pointer receiving the persisted 32-byte Merkle leaf hash.
   * @param out_reply_to_chat_seq Optional output pointer receiving the active `chat_seq` of
   *                              `msg.reply_to_message_id` (or `0` when not a reply).
   * @return Newly assigned monotonic `chat_seq` on success, or an error status.
   */
  storage::StorageResult<uint64_t> send_message(
      const storage::TrackAMessageRecord& msg,
      int64_t now_ms,
      std::array<uint8_t, 32>* out_leaf_hash = nullptr,
      uint64_t* out_reply_to_chat_seq = nullptr);

  /**
   * @brief Returns a paginated slice of unexpired Track A messages for an active chat member.
   *
   * Computes `effective_cutoff_ms` from global policy + chat retention override so
   * expired messages are never served to clients. Supports forward catch-up
   * (`after_chat_seq`) and backward scrollback (`before_chat_seq > 0`).
   *
   * @param chat_id                 Target Track A chat (`c_<uuidv7>`).
   * @param requester_principal_id  Authenticated caller (`u_*` or `g_*`).
   * @param after_chat_seq          Exclusive lower sequence cursor for forward pagination.
   * @param limit                   Maximum number of items to return.
   * @param now_ms                  Current wall-clock timestamp (UTC epoch ms).
   * @param before_chat_seq         Optional exclusive upper sequence cursor for backward pagination (`0` = forward mode).
   * @return `SyncPageResult` on success, or `Forbidden`/`NotFound`/`TrackViolation`.
   */
  storage::StorageResult<storage::SyncPageResult> sync_messages(
      std::string_view chat_id,
      std::string_view requester_principal_id,
      uint64_t after_chat_seq,
      uint32_t limit,
      int64_t now_ms,
      uint64_t before_chat_seq = 0);

  /**
   * @brief Recalls a Track A message, moving its ciphertext to `messages_retained` and emitting a signed tombstone.
   *
   * Authorization rules:
   * - Actors with `RecallAnyMessage` (owner/admin/moderator) may recall any active message at any time.
   * - Normal members may self-recall their own active messages only within
   *   `server_policies.self_recall_window_sec` (default 120s; `0` disables member self-recall).
   *
   * Signs the tombstone with the server checkpoint key, executes `recall_message_atomic()`,
   * and appends an immutable `audit_logs` entry.
   *
   * @param chat_id            Target Track A chat (`c_<uuidv7>`).
   * @param target_message_id  Message ID (`m_<uuidv7>`) to recall.
   * @param actor_user_id      Registered user ID (`u_<uuidv7>`) initiating the recall.
   * @param reason_code        Application-defined recall reason code.
   * @param now_ms             Recall timestamp (UTC epoch ms).
   * @return Persisted `RecallEventRecord` tombstone on success.
   */
  storage::StorageResult<storage::RecallEventRecord> recall_message(
      std::string_view chat_id,
      std::string_view target_message_id,
      std::string_view actor_user_id,
      uint32_t reason_code,
      int64_t now_ms);

  /// @brief Opaque client-sealed epoch key bundles keyed by `principal_id` (`u_*` or `g_*`).
  using ClientWrappedEpochKeyMap = std::unordered_map<std::string, std::vector<uint8_t>>;

  /// @brief Returns `true` for private Track A chat types (`direct`, `group`, `private_room`)
  ///        where the server MUST NEVER generate or observe plaintext `K_epoch` (`BD-4`).
  static bool is_private_chat_type(std::string_view chat_type) noexcept {
    return chat_type == "direct" || chat_type == "group" || chat_type == "private_room";
  }

  /**
   * @brief Kicks a chat member and increments `current_epoch` to force group key rotation.
   *
   * Requires `KickMembers` on @p actor_user_id, marks @p target_principal_id as `"kicked"`,
   * increments `chats.current_epoch`, applies client-wrapped epoch keys (or flags
   * `needs_epoch_rotation` when `allow_lazy_rotation_for_offline_cli` is set on private chats),
   * and logs an `audit_logs` event.
   *
   * @param chat_id                           Target Track A chat (`c_<uuidv7>`).
   * @param actor_user_id                     Authorized moderator/admin/owner (`u_<uuidv7>`).
   * @param target_principal_id               Member to kick (`u_*` or `g_*`).
   * @param now_ms                            Action timestamp (UTC epoch ms).
   * @param client_wrapped_keys               Optional client-sealed new epoch keys for remaining members (`BD-4`).
   * @param allow_lazy_rotation_for_offline_cli Permits offline CLI kicks on private chats by setting `needs_epoch_rotation`.
   * @return New incremented chat epoch on success.
   */
  storage::StorageResult<uint64_t> kick_member_and_rotate_epoch(
      std::string_view chat_id,
      std::string_view actor_user_id,
      std::string_view target_principal_id,
      int64_t now_ms,
      const ClientWrappedEpochKeyMap* client_wrapped_keys = nullptr,
      bool allow_lazy_rotation_for_offline_cli = false);

  /**
   * @brief Immediately rotates `current_epoch = old_epoch + 1` on every active Track A chat
   *        belonging to @p user_id after revoking @p revoked_device_id (`BD-3`).
   *
   * Public channels are re-sealed for remaining active devices (excluding @p revoked_device_id);
   * private chats clear @p user_id's stale device bundle and set `needs_epoch_rotation = true`
   * to uphold the zero-plaintext server invariant (`BD-4`).
   */
  storage::StorageResult<std::vector<std::pair<std::string, uint64_t>>>
  rotate_epochs_after_device_revocation(std::string_view user_id,
                                        std::string_view revoked_device_id,
                                        int64_t now_ms);

  /**
   * @brief Smoothly rotates the server's Merkle checkpoint Ed25519 key by signing a
   *        `CheckpointKeyRotationCert` with the current key, persisting it, and activating @p new_keypair (`KEY-4`).
   */
  storage::StorageResult<shared::crypto::CheckpointKeyRotationCert>
  rotate_checkpoint_signing_key(shared::crypto::Ed25519KeyPair new_keypair,
                                uint32_t new_key_version,
                                int64_t now_ms);

  /**
   * @brief Verifies an Ed25519 signature against an active (non-revoked) registered device's signing key.
   *
   * @param user_id    Owner user identifier (`u_<uuidv7>`).
   * @param device_id  Claimed signing device identifier (`d_<uuidv7>`).
   * @param message    Canonical message bytes that were signed.
   * @param signature  64-byte Ed25519 signature.
   * @return `StorageStatus::success()` if the device is active and signature is valid.
   */
  storage::StorageStatus verify_device_signature(
      std::string_view user_id,
      std::string_view device_id,
      std::span<const uint8_t> message,
      std::span<const uint8_t> signature);

  /**
   * @brief Computes a Merkle root over @p leaf_hashes, chains it to the previous checkpoint, and signs it.
   *
   * @param chat_id          Target Track A chat (`c_<uuidv7>`).
   * @param range_start_seq  Inclusive starting `chat_seq` covered by the checkpoint.
   * @param range_end_seq    Inclusive ending `chat_seq` covered by the checkpoint.
   * @param leaf_hashes      Ordered 32-byte leaf hashes for the sequence range.
   * @param now_ms           Checkpoint creation timestamp (UTC epoch ms).
   * @return Persisted `MerkleCheckpointRecord` on success.
   */
  storage::StorageResult<storage::MerkleCheckpointRecord> create_signed_checkpoint(
      std::string_view chat_id,
      uint64_t range_start_seq,
      uint64_t range_end_seq,
      const std::vector<std::array<uint8_t, 32>>& leaf_hashes,
      int64_t now_ms);

  /**
   * @brief Verifies active membership in a Track A chat and returns its effective retention cutoff.
   *
   * @param chat_id                 Target Track A chat (`c_<uuidv7>`).
   * @param requester_principal_id  Authenticated caller (`u_*` or `g_*`).
   * @param now_ms                  Current wall-clock timestamp (UTC epoch ms).
   * @param out_min_epoch           Optional output receiving the member's minimum visible epoch
   *                                (`member.joined_epoch`, or `0` for public channels allowing history).
   * @return Effective retention cutoff timestamp (UTC epoch ms), or `TrackViolation`/`Forbidden`/`NotFound`.
   */
  storage::StorageResult<int64_t> authorize_active_member_and_cutoff(
      std::string_view chat_id,
      std::string_view requester_principal_id,
      int64_t now_ms,
      uint64_t* out_min_epoch = nullptr);

  /**
   * @brief Verifies active membership, `PermissionBit::UploadMedia`, and L2 `allow_media_upload`
   *        before permitting a Track A CAS media upload for @p chat_id.
   *
   * @param chat_id                 Target Track A chat (`c_<uuidv7>`).
   * @param requester_principal_id  Authenticated caller (`u_*`).
   * @param now_ms                  Current wall-clock timestamp (UTC epoch ms).
   * @return Effective retention cutoff timestamp (UTC epoch ms), or `TrackViolation`/`Forbidden`/`NotFound`.
   */
  storage::StorageResult<int64_t> authorize_media_upload(
      std::string_view chat_id,
      std::string_view requester_principal_id,
      int64_t now_ms);

  /**
   * @brief Fetches the latest signed Merkle checkpoint for an active member of a Track A chat.
   *
   * @param chat_id                 Target Track A chat (`c_<uuidv7>`).
   * @param requester_principal_id  Authenticated caller (`u_*` or `g_*`).
   * @return Latest `MerkleCheckpointRecord`, or `TrackViolation`/`Forbidden`/`NotFound`.
   */
  storage::StorageResult<storage::MerkleCheckpointRecord> fetch_latest_checkpoint(
      std::string_view chat_id,
      std::string_view requester_principal_id);

  /// @brief Lists all active Track A chats joined by @p principal_id with read cursors, pins, & unread mentions.
  storage::StorageResult<std::vector<storage::ChatSummaryRecord>> list_chats_for_principal(
      std::string_view principal_id,
      int64_t now_ms = 0);

  /// @brief Case-insensitive prefix/substring search over active registered users (capped at 20).
  storage::StorageResult<std::vector<storage::UserRecord>> search_users(
      std::string_view query,
      uint32_t limit);

  /// @brief Lists discoverable `public_channel` Track A chats matching optional title substring @p query.
  storage::StorageResult<std::vector<storage::PublicChatSummaryRecord>> list_public_chats(
      std::string_view query,
      uint32_t limit);

  /// @brief Self-service join into a `public_channel` Track A chat (enforcing L1/L2 guest policy).
  storage::StorageResult<storage::ChatSummaryRecord> join_public_chat(
      std::string_view chat_id,
      std::string_view principal_id,
      bool is_guest,
      int64_t now_ms);

  /// @brief Lists active members in @p chat_id if @p requester_principal_id is an active member.
  storage::StorageResult<std::vector<storage::ChatMemberRecord>> list_chat_members(
      std::string_view chat_id,
      std::string_view requester_principal_id);

  /// @brief Creates a new Track A chat online, assigns creator as Owner, and seals epoch 1 key.
  ///
  /// For `chat_type == "direct"` with a single peer, reuses an existing active 2-member direct
  /// chat between the same pair when present (setting `*out_already_existed = true`).
  storage::StorageResult<storage::ChatSummaryRecord> create_chat_online(
      std::string_view creator_user_id,
      std::string_view chat_type,
      std::string_view title,
      const std::vector<std::string>& initial_member_ids,
      int64_t now_ms,
      bool* out_already_existed = nullptr,
      std::string_view client_chat_id = {},
      const ClientWrappedEpochKeyMap* client_wrapped_keys = nullptr);

  /// @brief Allows an active member to leave @p chat_id voluntarily and rotates `current_epoch`.
  ///
  /// Rejects departure of the sole active `Owner` (`Forbidden`) to prevent orphaned chats.
  storage::StorageResult<uint64_t> leave_chat_and_rotate_epoch(
      std::string_view chat_id,
      std::string_view principal_id,
      int64_t now_ms);

  /// @brief Updates @p target_principal_id's RBAC role in @p chat_id (requires `ManageRoles`).
  ///
  /// Enforces principal-to-role invariants (guests cannot be promoted) and prevents
  /// demoting the sole active `Owner`.
  storage::StorageResult<storage::ChatMemberRecord> set_member_role(
      std::string_view chat_id,
      std::string_view actor_user_id,
      std::string_view target_principal_id,
      shared::identity::ChatRole new_role,
      int64_t now_ms);

  /// @brief Adds/invites a user or guest to @p chat_id (requires `InviteMembers` permission).
  storage::StorageResult<storage::ChatMemberRecord> invite_member(
      std::string_view chat_id,
      std::string_view actor_user_id,
      std::string_view target_principal_id,
      shared::identity::ChatRole role,
      int64_t now_ms,
      const ClientWrappedEpochKeyMap* client_wrapped_keys = nullptr);

  /// @brief Persists client-sealed opaque epoch key bundles for an existing chat epoch
  ///        (e.g., syncing newly enrolled own devices without server plaintext exposure).
  storage::StorageResult<uint32_t> distribute_epoch_keys(
      std::string_view chat_id,
      std::string_view actor_user_id,
      uint64_t epoch,
      const ClientWrappedEpochKeyMap& member_keys,
      int64_t now_ms);

  /// @brief Updates the signed chat announcement banner (requires `UpdateAnnouncement` permission).
  storage::StorageStatus set_announcement(
      std::string_view chat_id,
      std::string_view actor_user_id,
      std::string_view announcement_id,
      const std::vector<uint8_t>& blob,
      const std::vector<uint8_t>& sig,
      int64_t now_ms);

  /// @brief Pins or unpins a Track A message (requires `PinMessage` permission).
  storage::StorageStatus toggle_pin(
      std::string_view chat_id,
      std::string_view actor_user_id,
      std::string_view message_id,
      bool pinned,
      int64_t now_ms);

  /// @brief Monotonically advances caller's `last_read_seq` read cursor in @p chat_id.
  storage::StorageStatus update_read_cursor(
      std::string_view chat_id,
      std::string_view principal_id,
      uint64_t last_read_seq,
      int64_t now_ms);

  /// @brief Result payload returned by `lookup_user_devices()`.
  struct UserDeviceLookupResult {
    std::string user_id;                      ///< Canonical registered user ID (`u_<uuidv7>`).
    std::string username;                     ///< Account login name.
    std::vector<storage::DeviceRecord> devices; ///< Enrolled devices (active only unless `include_revoked` is true).
  };
  /// @brief Looks up a registered user's enrolled device public keys by `user_id` or `username`.
  storage::StorageResult<UserDeviceLookupResult> lookup_user_devices(
      std::string_view user_id,
      std::string_view username,
      bool include_revoked = false);

  /**
   * @brief Renames a Track A group/channel/room (`chats.title`).
   *
   * Requires `ManageChatProfile` RBAC permission (Admin/Owner) and forbids renaming `direct` chats.
   *
   * @param chat_id        Target Track A chat (`c_<uuidv7>`).
   * @param actor_user_id  Authenticated Admin/Owner (`u_<uuidv7>`).
   * @param new_title      Non-empty UTF-8 title (<= 128 bytes).
   * @param now_ms         Action timestamp (UTC epoch ms).
   */
  storage::StorageStatus rename_chat(std::string_view chat_id,
                                     std::string_view actor_user_id,
                                     std::string_view new_title,
                                     int64_t now_ms);

  /**
   * @brief Soft-archives a Track A chat (`status = "archived"`, freezes writes/uploads/pruning).
   *
   * Requires `PermissionBit::ArchiveChat` (Owner-only). NEVER deletes messages or CAS media.
   */
  storage::StorageStatus archive_chat(std::string_view chat_id,
                                      std::string_view actor_user_id,
                                      int64_t now_ms);

  /**
   * @brief Restores a soft-archived Track A chat back to `"active"` status.
   *
   * Requires `PermissionBit::ArchiveChat` (Owner-only).
   */
  storage::StorageStatus unarchive_chat(std::string_view chat_id,
                                        std::string_view actor_user_id,
                                        int64_t now_ms);

  /**
   * @brief Atomically transfers Track A chat ownership to another active registered member.
   *
   * Demotes @p current_owner_id to `Admin` and promotes @p new_owner_user_id to `Owner`.
   * Forbids `direct` chats, guest targets, and self-transfer.
   */
  storage::StorageStatus transfer_ownership(std::string_view chat_id,
                                            std::string_view current_owner_id,
                                            std::string_view new_owner_user_id,
                                            int64_t now_ms);

  /**
   * @brief Temporarily mutes (`muted_until_ms > now_ms`) or unmutes (`0`) a lower-privileged member.
   *
   * Requires `MuteMembers` permission (Moderator/Admin/Owner) and strictly enforces
   * `role_rank(actor.role) > role_rank(target.role)`.
   */
  storage::StorageStatus mute_member(std::string_view chat_id,
                                     std::string_view actor_user_id,
                                     std::string_view target_principal_id,
                                     int64_t muted_until_ms,
                                     int64_t now_ms);

  /**
   * @brief Updates the caller's own per-chat notification mute preference (`notifications_muted_until_ms`).
   */
  storage::StorageStatus set_chat_notifications_mute(std::string_view chat_id,
                                                     std::string_view principal_id,
                                                     int64_t muted_until_ms,
                                                     int64_t now_ms);

  /**
   * @brief Configures per-chat slow mode (`max_msgs_per_min` per normal member in a 60s window; `0` disables).
   *
   * Requires `ManageChatPolicy` RBAC permission (Admin/Owner) and forbids `direct` chats.
   * Moderators/Admins/Owners (`MuteMembers` or `KickMembers` permission) are exempt from slow mode throttling.
   */
  storage::StorageStatus set_chat_slow_mode(std::string_view chat_id,
                                            std::string_view actor_user_id,
                                            uint32_t max_msgs_per_min,
                                            int64_t now_ms);

  /**
   * @brief Atomically applies a partial L2 `ChatPolicyPatch` to a Track A chat under L1 tenant ceilings.
   *
   * Enforces:
   * - Track A chat (`c_<uuidv7>`) and non-`direct` chat type.
   * - Active `actor_user_id` with `ManageRetentionOverride` (for retention changes) and
   *   `ManageChatPolicy` (for all other L2 policy fields).
   * - Strict `L2 <= L1` ceilings against `ServerPolicyRecord`:
   *   - `retention_days_override` in `[1, L1.max_retention_days]`.
   *   - `mention_all_daily_limit_override <= L1.mention_all_daily_limit`.
   *   - `allow_guests_override == true` rejected when `L1.guest_enabled == false`.
   * - `extra_policy_json` must be a valid JSON object `<= 4096` bytes.
   * - Records `TRACK_A_CHAT_POLICY_UPDATED` in the tamper-evident `audit_logs` chain.
   *
   * @return The updated `ChatPolicyRecord` snapshot on success.
   */
  storage::StorageResult<storage::ChatPolicyRecord> update_chat_policy(
      std::string_view chat_id,
      std::string_view actor_user_id,
      const storage::ChatPolicyPatch& patch,
      int64_t now_ms);

  /**
   * @brief Adds or removes an emoji reaction on an active (non-recalled) Track A message.
   *
   * Enforces active chat membership, non-empty emoji (`<= 32` UTF-8 bytes), and verifies
   * the target message exists and has not been recalled.
   */
  storage::StorageStatus toggle_reaction(std::string_view chat_id,
                                         std::string_view message_id,
                                         std::string_view principal_id,
                                         std::string_view emoji,
                                         bool add,
                                         int64_t now_ms);

  /**
   * @brief Checks whether @p principal_id is allowed to emit a RAM-only typing indicator in @p chat_id.
   *
   * Performs zero database writes; rejects non-members, non-Track A IDs, and muted members.
   */
  storage::StorageStatus can_emit_typing(std::string_view chat_id,
                                         std::string_view principal_id,
                                         int64_t now_ms);

  /**
   * @brief Returns `true` if @p policy is one of `"everyone"`, `"shared_chat_only"`, or `"nobody"`.
   */
  static bool is_valid_dm_policy(std::string_view policy) noexcept;

  /**
   * @brief Checks whether @p initiator_user_id is allowed to initiate a new 1:1 direct message
   *        or Track B secret session with @p target_user_id.
   *
   * Enforces bidirectional user blocks and the target user's `dm_policy`
   * (`"everyone"`, `"shared_chat_only"`, or `"nobody"`). Self-initiated sessions are always allowed.
   */
  storage::StorageStatus check_direct_message_allowed(std::string_view initiator_user_id,
                                                      std::string_view target_user_id);

  /**
   * @brief Updates a registered user's direct-message privacy policy (`"everyone"|"shared_chat_only"|"nobody"`).
   */
  storage::StorageResult<storage::UserRecord> set_user_dm_policy(std::string_view user_id,
                                                                 std::string_view dm_policy,
                                                                 std::string_view actor_id,
                                                                 std::string_view actor_kind,
                                                                 int64_t now_ms);

  /**
   * @brief Updates a registered user's public profile and optional hosted OpenPGP public key.
   *
   * When @p gpg_key_fingerprint or @p gpg_public_key_armored is supplied, both must be valid
   * (or both empty to clear). Any change to the hosted GPG key appends a `USER_GPG_KEY_UPDATED`
   * entry to `audit_logs`. When @p dm_policy is non-empty, it must be a valid DM privacy policy
   * and changes append `USER_DM_POLICY_UPDATED` to `audit_logs`.
   */
  storage::StorageResult<storage::UserRecord> update_user_profile(
      std::string_view user_id,
      std::string_view display_name,
      std::string_view avatar_sha256,
      std::string_view bio,
      std::string_view gpg_key_fingerprint = {},
      std::string_view gpg_public_key_armored = {},
      int64_t now_ms = 0,
      std::string_view dm_policy = {});

  /**
   * @brief Retrieves a registered user's public profile by `user_id` or `username`.
   */
  storage::StorageResult<storage::UserRecord> get_user_profile(std::string_view user_id,
                                                               std::string_view username);

  /**
   * @brief Blocks or unblocks another registered user (`u_<uuidv7>`) for @p blocker_user_id.
   */
  storage::StorageStatus set_user_block(std::string_view blocker_user_id,
                                        std::string_view target_user_id,
                                        bool block,
                                        int64_t now_ms);

  /**
   * @brief Lists all `u_<uuidv7>` user IDs currently blocked by @p blocker_user_id.
   */
  storage::StorageResult<std::vector<std::string>> list_blocked_users(
      std::string_view blocker_user_id);

  /**
   * @brief Returns `true` if either @p user_a has blocked @p user_b or @p user_b has blocked @p user_a.
   *
   * Used to mask online presence and `last_seen_ms` across bidirectional block boundaries while
   * keeping shared-group cryptographic verification intact.
   */
  bool is_blocked_between(std::string_view user_a, std::string_view user_b);

  /**
   * @brief Appends a hash-chained tamper-evident entry to `audit_logs`.
   *
   * Rejects any `target_chat_id` referencing Track B (`s_*`) to preserve zero-trace isolation.
   *
   * @param actor_id          Acting principal or operator ID.
   * @param actor_kind        Category (`"user"`, `"admin"`, `"bot"`, `"mcp"`, `"cli"`, `"system"`).
   * @param action_type       Machine-readable action name.
   * @param target_chat_id    Optional Track A chat ID (`c_*`).
   * @param target_entity_id  Optional target entity ID.
   * @param metadata_json     Compact JSON metadata string.
   * @param now_ms            Event timestamp (UTC epoch ms).
   * @return `StorageStatus::success()` on commit.
   */
  storage::StorageStatus record_audit_event(std::string_view actor_id,
                                            std::string_view actor_kind,
                                            std::string_view action_type,
                                            std::optional<std::string> target_chat_id,
                                            std::optional<std::string> target_entity_id,
                                            std::string metadata_json,
                                            int64_t now_ms);

  /// @brief Returns the server's 32-byte Ed25519 public key used to verify checkpoints.
  const std::array<uint8_t, 32>& checkpoint_public_key() const noexcept {
    return server_checkpoint_key_.public_key;
  }

 private:
  /// @brief Generates a fresh 256-bit epoch key and seals it to every active member's devices/guest DH key.
  size_t seal_fresh_epoch_key_for_active_members(
      std::string_view chat_id,
      uint64_t epoch,
      int64_t now_ms,
      std::string_view capture_principal_id = {},
      std::vector<uint8_t>* captured_bundle = nullptr);

  /// @brief Persists client-sealed opaque epoch key bundles verbatim (server never sees plaintext epoch key).
  size_t apply_client_wrapped_epoch_keys(
      std::string_view chat_id,
      int64_t now_ms,
      const ClientWrappedEpochKeyMap& client_wrapped_keys,
      std::string_view capture_principal_id = {},
      std::vector<uint8_t>* captured_bundle = nullptr);

  storage::ITrackAStore& store_;                         ///< Track A persistence store.
  shared::crypto::Ed25519KeyPair server_checkpoint_key_; ///< Server signing keypair for checkpoints/tombstones.
  mutable std::mutex audit_chain_mutex_;                 ///< Serializes `last_audit_hash_` chaining across threads.
  std::array<uint8_t, 32> last_audit_hash_{};            ///< Cached tip hash for audit-log chaining.
  bool audit_chain_tip_loaded_ = false;                  ///< True once persisted chain tip has been seeded from `store_`.
};

}  // namespace teleneko::server::track_a

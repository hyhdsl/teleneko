/**
 * @file client_app_engine.hpp
 * @brief High-level, UI-agnostic client application engine for TUI, GUI, and bot frontends.
 *
 * Bridges `AsyncClientSession` (wire transport), `DualKeyEnvelope` / `EpochKeyDistributor`
 * (Track A E2EE + multi-auditor sealing), `EncryptedLocalVault` (at-rest key & draft storage),
 * and `LocalMessageSearchIndex` (decrypted message cache + full-text search) behind a single
 * thread-safe facade.
 *
 * Key responsibilities:
 * - Typed request/response RPC wrappers with `request_id` correlation and timeouts.
 * - Automatic extraction of `AuditPolicyConfig` (`Single`, `AnyOfN`, `AllOfN`) from login/register.
 * - Automatic unsealing of per-device `wrapped_epoch_key_for_devices` blobs on chat list/create.
 * - Automatic re-authentication and incremental message catch-up after a network drop/reconnect.
 * - Thread-safe `ClientUiSnapshot` + change callback for reactive FTXUI rendering.
 */

#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

#include "teleneko/client/config/client_runtime_config.hpp"
#include "teleneko/client/crypto/gpg_detached_signer.hpp"
#include "teleneko/client/crypto/track_b_double_ratchet.hpp"
#include "teleneko/client/session/async_client_session.hpp"
#include "teleneko/client/state/merkle_checkpoint_verifier.hpp"
#include "teleneko/client/storage/encrypted_local_vault.hpp"
#include "teleneko/client/storage/local_message_search_index.hpp"
#include "teleneko/shared/crypto/dual_key_envelope.hpp"
#include "teleneko/shared/crypto/secure_byte_buffer.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/protocol/frame_track_and_type.hpp"
#include "teleneko/shared/crypto/encrypted_announcement.hpp"
#include "teleneko/shared/protocol/message_content_codec.hpp"
#include "teleneko/shared/protocol/protocol_error_code.hpp"

namespace teleneko::client::session {

/**
 * @brief Typed result wrapper returned by all `ClientAppEngine` RPC operations.
 */
template <typename T>
struct EngineResult {
  bool ok = false;
  shared::protocol::ProtocolErrorCode code = shared::protocol::ProtocolErrorCode::Ok;
  std::string error;
  std::optional<T> value;

  static EngineResult<T> success(T val) {
    EngineResult<T> r;
    r.ok = true;
    r.code = shared::protocol::ProtocolErrorCode::Ok;
    r.value = std::move(val);
    return r;
  }

  static EngineResult<T> failure(shared::protocol::ProtocolErrorCode c, std::string msg) {
    EngineResult<T> r;
    r.ok = false;
    r.code = c;
    r.error = std::move(msg);
    return r;
  }
};

/**
 * @brief Empty payload marker for void-returning RPC operations.
 */
struct EmptyOk {};

/**
 * @brief Summary view of a Track A chat for UI sidebar rendering.
 */
struct ChatSummaryView {
  std::string chat_id;
  std::string chat_type;
  std::string title;
  uint64_t current_epoch = 1;
  uint64_t latest_chat_seq = 0;
  uint64_t last_read_seq = 0;
  uint64_t unread_count = 0;
  uint64_t unread_mention_count = 0;
  std::string my_role;
  uint64_t my_permission_mask = 0;
  std::vector<std::string> pinned_message_ids;
  std::string latest_announcement_id;
  std::vector<uint8_t> latest_announcement_blob;
  std::vector<uint8_t> latest_announcement_sig;
  int64_t notifications_muted_until_ms = 0;
  int64_t my_muted_until_ms = 0;
  uint32_t slow_mode_max_msgs_per_min = 0;
  bool has_epoch_key = false;  ///< True if this device holds the decrypted key for `current_epoch`.
  bool needs_epoch_rotation = false; ///< True when private chat awaits client-sealed epoch keys.
  std::string status = "active";     ///< `"active"` or `"archived"` (read-only soft archive, `BD-9`).
  bool is_archived = false;          ///< True when chat is soft-archived (`status == "archived"`, `BD-9`).
  int64_t archived_at_ms = 0;        ///< UTC epoch ms when archived (0 if active).
};

/**
 * @brief Public channel discovery entry returned by `list_public_chats()`.
 */
struct PublicChatView {
  std::string chat_id;
  std::string title;
  uint64_t member_count = 0;
};

/**
 * @brief User search hit returned by `search_users()`.
 */
struct UserSearchHit {
  std::string user_id;
  std::string username;
  std::string display_name;
  std::string avatar_sha256;
};

/**
 * @brief Public user profile view returned by `get_profile()`.
 */
struct UserProfileView {
  std::string user_id;
  std::string username;
  std::string display_name;
  std::string avatar_sha256;
  std::string bio;
  std::string gpg_key_fingerprint;
  std::string gpg_public_key_armored;
  std::string dm_policy = "everyone";  ///< `"everyone"|"shared_chat_only"|"nobody"`.
};

/**
 * @brief Chat member entry returned by `list_members()`.
 */
struct ChatMemberView {
  std::string principal_id;
  std::string role;
  uint64_t permission_mask = 0;
  uint64_t joined_epoch = 1;
  uint64_t last_read_seq = 0;
  int64_t muted_until_ms = 0;
};

/**
 * @brief Paginated history sync result returned by `sync_chat_*()`.
 */
struct SyncPageView {
  std::string chat_id;
  std::vector<storage::CachedTrackAMessage> items;
  uint64_t next_after_chat_seq = 0;
  uint64_t earliest_chat_seq = 0;
  bool has_more = false;
  int64_t effective_cutoff_ms = 0;
};

/**
 * @brief Send message acknowledgement returned by `send_track_a_message()`.
 */
struct SendMessageResult {
  std::string chat_id;
  std::string message_id;
  uint64_t chat_seq = 0;
};

/**
 * @brief Authentication result returned by `login()` or `register_with_invite()`.
 */
struct AuthSessionInfo {
  std::string user_id;
  std::string username;
  std::string device_id;
  std::string device_name;
  bool is_guest = false;
  int64_t guest_expires_at_ms = 0;
  uint32_t active_audit_key_version = 1;
  shared::crypto::AuditPolicyMode audit_policy_mode = shared::crypto::AuditPolicyMode::Single;
  size_t auditor_count = 1;
  bool audit_policy_pin_ok = true;           ///< True iff server audit policy matches Vault TOFU pin (`DB-1`).
  bool audit_policy_changed_warning = false; ///< True when server audit policy mutated without confirmation (`DB-1`).
};

/**
 * @brief Public device descriptor returned by `lookup_user_devices()`.
 */
struct UserDeviceView {
  std::string device_id;
  std::string device_name;
  std::array<uint8_t, 32> sign_ed25519_pub{};
  std::array<uint8_t, 32> dh_x25519_pub{};
  bool is_online = false;
  bool is_revoked = false;
  int64_t last_seen_ms = 0;
  int64_t created_at_ms = 0;
  std::string endorsed_by_device_id;     ///< Optional existing own device that cross-signed this device (`KEY-2`).
  std::vector<uint8_t> endorsement_sig;  ///< Optional 64-byte Ed25519 cross-signature (`KEY-2`).
  int64_t endorsed_at_ms = 0;            ///< UTC epoch ms of endorsement signature.
  bool trusted = true;                   ///< False when newly discovered peer device lacks endorsement/confirmation (`KEY-2`).
};

/**
 * @brief Registered user device directory returned by `lookup_user_devices()`.
 */
struct UserDeviceDirectoryView {
  std::string user_id;
  std::string username;
  std::vector<UserDeviceView> devices;
  bool unknown_new_device_warning = false;     ///< True when server returned unverified new peer device(s) (`KEY-2`).
  std::vector<std::string> untrusted_device_ids; ///< Device IDs excluded from automatic `K_epoch` sealing (`KEY-2`).
};

/**
 * @brief Peer hosted OpenPGP/GPG key TOFU verification state (`GPG-4`).
 */
enum class GpgTofuStatus : uint8_t {
  Unpinned = 0,       ///< Peer has no hosted GPG key.
  Trusted = 1,        ///< Matches persisted Vault TOFU pin (or newly pinned / validated handover).
  ChangedWarning = 2, ///< Fingerprint changed without valid old-key handover proof.
};

/**
 * @brief Outcome of checking a peer's hosted GPG key against local Vault TOFU pin (`GPG-4`).
 */
struct PeerGpgTofuCheckResult {
  GpgTofuStatus tofu_status = GpgTofuStatus::Unpinned;
  bool tofu_changed_warning = false;
  bool handover_verified = false;
  std::string pinned_fingerprint;
  std::string observed_fingerprint;
  std::string public_key_armored;
  std::string diagnostic;
};

/**
 * @brief Hosted OpenPGP/GPG public key history entry returned by `list_user_gpg_keys()`.
 */
struct UserGpgKeyHistoryItem {
  std::string fingerprint;
  std::string public_key_armored;
  std::string status;  ///< `"active"|"retired"|"revoked"`.
  int64_t created_at_ms = 0;
  int64_t retired_at_ms = 0;
  int64_t revoked_at_ms = 0;
  std::string handover_from_fingerprint;
  std::string handover_sig_armored;
};

/**
 * @brief Unified L2 per-chat policy snapshot.
 */
struct ChatPolicyView {
  std::optional<uint32_t> retention_days_override;
  uint32_t slow_mode_max_msgs_per_min = 0;
  std::optional<uint32_t> mention_all_daily_limit_override;
  std::optional<bool> allow_guests_override;
  bool allow_media_upload = true;
  bool allow_member_invite = false;
  std::string extra_policy_json;
};

/**
 * @brief Partial update parameters for `update_chat_policy()`.
 */
struct ChatPolicyUpdateInput {
  std::optional<uint32_t> retention_days_override;
  bool reset_retention_days_override = false;
  std::optional<uint32_t> slow_mode_max_msgs_per_min;
  std::optional<uint32_t> mention_all_daily_limit_override;
  bool reset_mention_all_daily_limit_override = false;
  std::optional<bool> allow_guests_override;
  bool reset_allow_guests_override = false;
  std::optional<bool> allow_media_upload;
  std::optional<bool> allow_member_invite;
  std::optional<std::string> extra_policy_json;
};

/**
 * @brief RAM-only summary of a Track B (`s_<uuidv7>`) secret session (never persisted).
 */
struct TrackBSessionSummaryView {
  std::string session_id;
  std::string peer_user_id;
  std::string peer_device_id;
  bool is_initiator = false;
  bool active = false;         ///< True once handshake completed and Double Ratchet is active.
  bool pending_accept = false; ///< True when an incoming offer awaits `accept_track_b_session()`.
  size_t unread_volatile_count = 0;
};

/**
 * @brief Metadata handle for an unread RAM-only Track B burn-after-read message (never plaintext).
 */
struct TrackBVolatileNotice {
  std::string session_id;
  uint64_t volatile_id = 0;
  uint32_t msg_num = 0;
  uint32_t burn_after_read_sec = 30;
  int64_t received_at_ms = 0;
};

/**
 * @brief RAM-only read-and-burn receipt pushed by the bound Track B peer (`TrackBBurnAck`).
 */
struct TrackBBurnAckNotice {
  std::string session_id;
  uint32_t msg_num = 0;
  int64_t burned_at_ms = 0;
};

/**
 * @brief Metadata handle for a completed RAM-only Track B ephemeral media payload.
 */
struct TrackBVolatileMediaNotice {
  std::string session_id;
  std::string stream_id;
  size_t total_bytes = 0;
  uint32_t burn_after_read_sec = 30;
  int64_t received_at_ms = 0;
};

/**
 * @brief Thread-safe point-in-time UI state snapshot consumed by FTXUI renderers.
 */
struct ClientUiSnapshot {
  bool connected = false;
  bool authenticated = false;
  bool is_guest = false;
  std::string user_id;
  std::string username;
  std::string device_id;
  std::string device_name;
  shared::crypto::AuditPolicyMode audit_policy_mode = shared::crypto::AuditPolicyMode::Single;
  uint32_t active_audit_key_version = 1;
  bool audit_policy_pin_ok = true;
  bool audit_policy_changed_warning = false;
  bool unknown_new_device_warning = false;
  uint64_t reconnect_recovery_count = 0;
  std::string last_status_message;
  std::vector<ChatSummaryView> chats;
  /// Map from `chat_id` to currently typing `sender_id` list (RAM-only).
  std::unordered_map<std::string, std::vector<std::string>> typing_users;
  /// Active and pending Track B (`s_<uuidv7>`) secret sessions (RAM-only).
  std::vector<TrackBSessionSummaryView> track_b_sessions;
  /// Unread Track B burn-after-read handles awaiting `read_and_burn_track_b_message()`.
  std::vector<TrackBVolatileNotice> track_b_unread_notices;
  /// Completed RAM-only Track B ephemeral media handles awaiting `read_and_burn_track_b_media()`.
  std::vector<TrackBVolatileMediaNotice> track_b_unread_media;
  /// RAM-only read-and-burn acknowledgements received from Track B peers (`TrackBBurnAck`).
  std::vector<TrackBBurnAckNotice> track_b_burn_acks;
};

/**
 * @brief High-level thread-safe client engine coordinating networking, E2EE, vault, and UI state.
 */
class ClientAppEngine {
 public:
  /// Callback invoked whenever UI-visible state changes (e.g., to wake FTXUI event loop).
  using StateChangeCallback = std::function<void()>;

  /// Default synchronous RPC wait timeout.
  static constexpr std::chrono::milliseconds kDefaultRpcTimeout{5000};

  /**
   * @brief Constructs a `ClientAppEngine` from a validated `ClientRuntimeConfig`.
   */
  explicit ClientAppEngine(config::ClientRuntimeConfig cfg);

  /**
   * @brief Disconnects cleanly, joins background recovery tasks, and zeroizes sensitive RAM state.
   */
  ~ClientAppEngine();

  ClientAppEngine(const ClientAppEngine&) = delete;
  ClientAppEngine& operator=(const ClientAppEngine&) = delete;

  /**
   * @brief Registers a callback notified whenever chats, messages, typing, or connection state updates.
   */
  void set_state_change_callback(StateChangeCallback cb);

  /**
   * @brief Starts the underlying TLS 1.3 transport and waits up to @p timeout for connection.
   */
  EngineResult<EmptyOk> connect(std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Cleanly disconnects from the server and clears in-memory auto-reauth credentials.
   */
  void disconnect();

  /**
   * @brief Loads device keys, Track A epoch keys, and drafts from an encrypted `"TKV1"` vault.
   */
  EngineResult<EmptyOk> load_vault(const std::filesystem::path& path,
                                   std::string_view passphrase);

  /**
   * @brief Persists current device keys, Track A epoch keys, sync cursors, and drafts to `"TKV1"`.
   */
  EngineResult<EmptyOk> save_vault(const std::filesystem::path& path,
                                   std::string_view passphrase) const;

  /**
   * @brief Authenticates a registered user and populates the active `AuditPolicyConfig`.
   *
   * If no device key pair has been loaded from a vault, generates fresh Ed25519 + X25519
   * device keys automatically. Retains credentials in RAM for automatic reconnect recovery
   * until `disconnect()` or destruction.
   */
  EngineResult<AuthSessionInfo> login(const std::string& username,
                                      const std::string& password,
                                      const std::string& totp_code = "",
                                      const std::string& device_name = "teleneko-tui",
                                      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Registers a new user via an admin-issued invite token and logs in immediately.
   */
  EngineResult<AuthSessionInfo> register_with_invite(
      const std::string& invite_token,
      const std::string& username,
      const std::string& password,
      const std::string& device_name = "teleneko-tui",
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Acquires an ephemeral Track A guest lease (`ControlGuestLeaseRequest`).
   */
  EngineResult<AuthSessionInfo> login_as_guest(
      const std::string& display_name,
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Queries enrolled devices and public keys for a registered user.
   *
   * When @p include_revoked is `true`, also returns revoked devices (`is_revoked == true`)
   * for read-only historical Ed25519 signature verification.
   */
  EngineResult<UserDeviceDirectoryView> lookup_user_devices(
      const std::string& user_id,
      const std::string& username = "",
      std::chrono::milliseconds timeout = kDefaultRpcTimeout,
      bool include_revoked = false);

  /**
   * @brief Explicitly clears the locally pinned server Merkle checkpoint Ed25519 public key
   *        so the client can re-pin after a deliberate operator key rotation.
   */
  void reset_pinned_server_checkpoint_key();

  /**
   * @brief Explicitly confirms a detected tenant `AuditPolicyConfig` / `TAK_pub` rotation (`DB-1`),
   *        updating the local Vault pin and unblocking Track A message sending.
   */
  EngineResult<EmptyOk> confirm_audit_policy_rotation();

  /// @brief Returns true if the active server audit policy matches the local Vault TOFU pin (`DB-1`).
  bool audit_policy_pin_ok() const;

  /// @brief Returns true if an unconfirmed server audit policy mutation was detected (`DB-1`).
  bool audit_policy_changed_warning() const;

  /**
   * @brief Verifies a candidate Merkle checkpoint against the persisted local Vault pin (`DB-2`),
   *        detecting root forks (equivocation) and sequence rollbacks even if the host & DB are compromised.
   */
  EngineResult<state::ClientCheckpointView> verify_checkpoint_against_pin(
      const state::ClientCheckpointView& candidate);

  /**
   * @brief Lists a registered user's hosted GPG key history (`ControlListUserGpgKeys`).
   */
  EngineResult<std::vector<UserGpgKeyHistoryItem>> list_user_gpg_keys(
      const std::string& user_id,
      const std::string& username = "",
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Checks a peer's active hosted GPG key against the persisted Vault TOFU pin (`GPG-4`),
   *        automatically verifying optional old-key handover signatures when present.
   */
  EngineResult<PeerGpgTofuCheckResult> check_peer_gpg_tofu(
      const std::string& user_id,
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Explicitly confirms and pins a peer's new GPG key fingerprint after out-of-band verification (`GPG-4`).
   */
  EngineResult<EmptyOk> confirm_peer_gpg_fingerprint(const std::string& user_id,
                                                     const std::string& new_fingerprint);

  /**
   * @brief Cross-signs another active own device (`target_device_id`) with this device's Ed25519 key
   *        and uploads the endorsement via `ControlEndorseDevice` (`KEY-2`).
   */
  EngineResult<EmptyOk> endorse_own_device(const std::string& target_device_id,
                                           const std::array<uint8_t, 32>& target_sign_ed25519_pub,
                                           const std::array<uint8_t, 32>& target_dh_x25519_pub,
                                           std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Explicitly marks a newly discovered peer device as trusted after Safety Number verification (`KEY-2`).
   */
  EngineResult<EmptyOk> trust_peer_device(const std::string& user_id,
                                          const std::string& device_id,
                                          const std::array<uint8_t, 32>& sign_ed25519_pub,
                                          const std::array<uint8_t, 32>& dh_x25519_pub);

  /**
   * @brief Returns true if any unverified new peer device was detected (optionally filtered to @p user_id) (`KEY-2`).
   */
  bool has_unknown_peer_device_warning(std::string_view user_id = "") const;

  /**
   * @brief End-to-end encrypts all locally held Track A (`c_*`) current & historical `K_epoch` keys
   *        into a signed `"TKS1"` migration bundle addressed to @p target_device_id (`KEY-3`).
   */
  EngineResult<std::vector<uint8_t>> export_historical_epoch_keys_for_device(
      const std::string& target_device_id,
      const std::array<uint8_t, 32>& target_dh_x25519_pub) const;

  /**
   * @brief Authenticates and decrypts a `"TKS1"` historical epoch key migration bundle from an own
   *        device and installs all recovered Track A epoch keys into local state (`KEY-3`).
   */
  EngineResult<size_t> import_historical_epoch_keys_bundle(
      std::span<const uint8_t> sealed_bundle,
      const std::array<uint8_t, 32>& sender_sign_ed25519_pub);

  /**
   * @brief Encrypts and relays all locally held Track A historical `K_epoch` keys to another online
   *        own device via `ControlSyncHistoricalKeys` (server relays opaque ciphertext only, `KEY-3`).
   */
  EngineResult<size_t> send_historical_epoch_keys_to_own_device(
      const std::string& target_device_id,
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Processes any queued incoming `ControlSyncHistoricalKeys` bundles whose sender device key
   *        was not yet cached at push arrival time (`KEY-3`).
   */
  EngineResult<size_t> process_pending_historical_key_bundles(
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Soft-archives or unarchives a Track A chat (`TrackAArchiveChat`, Owner-only, `BD-9`).
   */
  EngineResult<EmptyOk> archive_chat(const std::string& chat_id,
                                     bool archived,
                                     std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Returns the number of locally held epoch keys (current + historical) for @p chat_id.
   */
  size_t count_local_epoch_keys(std::string_view chat_id) const;

  /**
   * @brief Revokes one of the caller's enrolled devices (`ControlDeviceRevoke`).
   */
  EngineResult<EmptyOk> revoke_device(const std::string& target_device_id,
                                      const std::string& totp_code = "",
                                      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Changes the authenticated user's password online (`ControlChangePassword`).
   */
  EngineResult<EmptyOk> change_password(const std::string& current_password,
                                        const std::string& new_password,
                                        const std::string& totp_code = "",
                                        std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Fetches the caller's Track A chats and automatically unseals per-device epoch keys.
   */
  EngineResult<std::vector<ChatSummaryView>> refresh_chats(
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Creates a new Track A chat and installs its unsealed initial epoch key.
   */
  EngineResult<std::string> create_chat(const std::string& chat_type,
                                        const std::string& title,
                                        const std::vector<std::string>& initial_member_ids = {},
                                        std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Discovers `public_channel` Track A chats matching optional @p query.
   */
  EngineResult<std::vector<PublicChatView>> list_public_chats(
      const std::string& query = "",
      uint32_t limit = 20,
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Self-service joins a discoverable `public_channel` and refreshes chat state.
   */
  EngineResult<EmptyOk> join_public_chat(const std::string& chat_id,
                                         std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Lists active members in a Track A chat.
   */
  EngineResult<std::vector<ChatMemberView>> list_members(
      const std::string& chat_id,
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Invites a principal into a Track A chat.
   */
  EngineResult<EmptyOk> invite_member(const std::string& chat_id,
                                      const std::string& target_principal_id,
                                      const std::string& role = "member",
                                      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Kicks a member from a Track A chat (triggers epoch rotation).
   */
  EngineResult<EmptyOk> kick_member(const std::string& chat_id,
                                    const std::string& target_principal_id,
                                    std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Re-seals the locally held Track A current epoch key to all of caller's active devices
   *        and uploads the opaque bundle via `TrackADistributeEpochKeys` so newly enrolled devices
   *        can decrypt/send in existing chats without server-side plaintext key exposure.
   */
  EngineResult<uint32_t> sync_epoch_keys_to_own_devices(
      const std::string& chat_id,
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Leaves a Track A chat voluntarily.
   */
  EngineResult<EmptyOk> leave_chat(const std::string& chat_id,
                                   std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Renames a Track A group/channel/room.
   */
  EngineResult<EmptyOk> rename_chat(const std::string& chat_id,
                                    const std::string& new_title,
                                    std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Promotes or demotes a Track A chat member's RBAC role.
   */
  EngineResult<EmptyOk> set_member_role(const std::string& chat_id,
                                        const std::string& target_principal_id,
                                        const std::string& new_role,
                                        std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Atomically transfers Track A chat ownership to another active registered member.
   */
  EngineResult<EmptyOk> transfer_ownership(const std::string& chat_id,
                                           const std::string& target_user_id,
                                           std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Temporarily mutes or unmutes a lower-privileged member in a Track A chat.
   */
  EngineResult<EmptyOk> mute_member(const std::string& chat_id,
                                    const std::string& target_principal_id,
                                    int64_t muted_until_ms,
                                    std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Updates caller's personal notification mute preference for a Track A chat.
   */
  EngineResult<EmptyOk> set_chat_mute(const std::string& chat_id,
                                      int64_t muted_until_ms,
                                      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Configures per-chat slow mode (max messages per minute per normal member; 0 disables).
   */
  EngineResult<EmptyOk> set_slow_mode(const std::string& chat_id,
                                      uint32_t max_msgs_per_min,
                                      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Atomically updates unified L2 per-chat policy fields under L1 tenant ceilings.
   */
  EngineResult<ChatPolicyView> update_chat_policy(
      const std::string& chat_id,
      const ChatPolicyUpdateInput& update,
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Sets or replaces the announcement banner of a Track A chat (`TrackAAnnouncementSet`).
   */
  EngineResult<EmptyOk> set_announcement(const std::string& chat_id,
                                         const std::vector<uint8_t>& announcement_blob,
                                         const std::vector<uint8_t>& announcement_sig = {},
                                         std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Encrypts @p plaintext_body under the active chat Epoch key, signs with this device's
   *        Ed25519 key (and optional GPG key), and publishes via `TrackAAnnouncementSet` (`ST-6`).
   */
  EngineResult<EmptyOk> set_encrypted_announcement(
      const std::string& chat_id,
      std::string_view plaintext_body,
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Verifies Ed25519 signature and decrypts the latest announcement of @p chat_id (`ST-6`).
   */
  EngineResult<shared::crypto::OpenedAnnouncement> decrypt_chat_announcement(
      const std::string& chat_id,
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Forwards a cached decrypted Track A message into @p to_chat_id with sanitized provenance.
   */
  EngineResult<SendMessageResult> forward_track_a_message(
      const std::string& from_chat_id,
      const std::string& message_id,
      const std::string& to_chat_id,
      std::string_view origin_sender_hint = "",
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief End-to-end encrypts a file with a fresh XChaCha20-Poly1305 key and uploads it to Track A CAS.
   *
   * Returns a ready-to-embed `MediaAttachment` descriptor containing the ciphertext SHA-256 and
   * secret file decryption key/nonce (never visible to the server).
   */
  EngineResult<shared::protocol::MediaAttachment> upload_track_a_media(
      const std::string& chat_id,
      std::span<const uint8_t> plaintext_bytes,
      const std::string& filename,
      const std::string& mime_type = "application/octet-stream",
      uint32_t width = 0,
      uint32_t height = 0,
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Downloads an encrypted CAS media blob, verifies its SHA-256 digest, and decrypts it in RAM.
   */
  EngineResult<shared::crypto::SecureByteBuffer> download_track_a_media(
      const std::string& chat_id,
      const shared::protocol::MediaAttachment& attachment,
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Fetches and cryptographically verifies the latest Merkle checkpoint for @p chat_id.
   */
  EngineResult<state::ClientCheckpointView> verify_chat_checkpoint(
      const std::string& chat_id,
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Verifies a message's optional detached GPG signature against the sender's hosted public key.
   */
  EngineResult<crypto::GpgVerifyResult> verify_message_gpg_signature(
      const std::string& sender_user_id,
      const shared::protocol::StructuredMessageContent& content,
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  // =========================================================================
  // Track B (1:1 online-only, device-bound, RAM-only burn-after-read)
  // =========================================================================

  /**
   * @brief Initiates a 1:1 device-bound Track B Double Ratchet session (`TrackBSessionOffer`).
   * @return Newly generated canonical `s_<uuidv7>` session ID on success.
   */
  EngineResult<std::string> initiate_track_b_session(
      const std::string& peer_user_id,
      const std::string& peer_device_id,
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Accepts a pending incoming Track B session offer (`TrackBSessionAccept`).
   */
  EngineResult<EmptyOk> accept_track_b_session(
      const std::string& session_id,
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Encrypts and relays an ephemeral burn-after-read Track B message (`TrackBRatchetMessage`).
   */
  EngineResult<uint32_t> send_track_b_message(
      const std::string& session_id,
      std::span<const uint8_t> plaintext,
      uint32_t burn_after_read_sec = 30,
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Reads an unread Track B volatile message once, burns it from RAM, and sends `TrackBBurnAck`.
   */
  EngineResult<shared::crypto::SecureByteBuffer> read_and_burn_track_b_message(
      const std::string& session_id,
      uint64_t volatile_id);

  /**
   * @brief Encrypts and streams an ephemeral RAM-only media payload over Track B
   *        (`TrackBEphemeralMediaChunk`, <= 8 MiB total, 256 KiB chunks, never persisted).
   * @return Generated `stream_id` identifying this ephemeral media transfer.
   */
  EngineResult<std::string> send_track_b_ephemeral_media(
      const std::string& session_id,
      std::span<const uint8_t> plaintext_bytes,
      uint32_t burn_after_read_sec = 30,
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Reads a completed RAM-only Track B ephemeral media payload once, burns it from RAM,
   *        and sends a `TrackBBurnAck` receipt to the bound peer.
   */
  EngineResult<shared::crypto::SecureByteBuffer> read_and_burn_track_b_media(
      const std::string& session_id,
      const std::string& stream_id);

  /**
   * @brief Computes the symmetric 60-digit Safety Number for an active Track B session.
   *
   * Both participating devices independently derive the exact same Safety Number from their
   * pinned Ed25519 signing public keys and user/device identifiers for out-of-band MitM detection.
   */
  EngineResult<std::string> get_track_b_safety_number(const std::string& session_id) const;

  /**
   * @brief Pins a trusted peer device's Ed25519 signing public key in the local TOFU cache.
   */
  void register_trusted_device_sign_key(const std::string& user_id,
                                        const std::string& device_id,
                                        const std::array<uint8_t, 32>& sign_ed25519_pub);

  /**
   * @brief Sweeps and zeroes all expired Track B volatile messages across active sessions.
   */
  size_t sweep_expired_track_b_messages();

  /**
   * @brief Immediately zeroes and destroys all RAM-only Track B sessions and pending handshakes.
   */
  void wipe_all_track_b_sessions();

  /**
   * @brief Encrypts, signs, and sends a structured Track A message under the active audit policy.
   */
  EngineResult<SendMessageResult> send_track_a_message(
      const std::string& chat_id,
      shared::protocol::StructuredMessageContent content,
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Fetches the most recent page of messages in @p chat_id (`before_chat_seq = UINT64_MAX`),
   *        decrypts them, and populates the local search index.
   *
   * When @p enforce_auto_sync_window is `true`, items older than `cfg_.auto_sync_window_days`
   * are filtered out of the initial auto-sync window (older history remains fetchable on demand
   * via `sync_chat_older()`).
   */
  EngineResult<SyncPageView> sync_chat_latest(
      const std::string& chat_id,
      uint32_t limit = 0,
      bool enforce_auto_sync_window = true,
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Fetches older messages strictly before @p before_chat_seq (on-demand scrollback).
   */
  EngineResult<SyncPageView> sync_chat_older(
      const std::string& chat_id,
      uint64_t before_chat_seq,
      uint32_t limit = 0,
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Incrementally fetches messages strictly after @p after_chat_seq.
   */
  EngineResult<SyncPageView> sync_chat_incremental(
      const std::string& chat_id,
      uint64_t after_chat_seq,
      uint32_t limit = 0,
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Recalls a Track A message (`TrackARecallRequest`).
   */
  EngineResult<EmptyOk> recall_message(const std::string& chat_id,
                                       const std::string& target_message_id,
                                       uint32_t reason_code = 1,
                                       std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Adds or removes an emoji reaction on an active Track A message.
   */
  EngineResult<EmptyOk> toggle_reaction(const std::string& chat_id,
                                        const std::string& message_id,
                                        const std::string& emoji,
                                        bool add,
                                        std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Pins or unpins a Track A message.
   */
  EngineResult<EmptyOk> toggle_pin(const std::string& chat_id,
                                   const std::string& message_id,
                                   bool pinned,
                                   std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Advances caller's read cursor in @p chat_id (synced across caller's online devices).
   */
  EngineResult<EmptyOk> mark_read(const std::string& chat_id,
                                  uint64_t last_read_seq,
                                  std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Sends a RAM-only live typing indicator event to @p chat_id.
   */
  EngineResult<EmptyOk> send_typing(const std::string& chat_id, bool is_typing);

  /**
   * @brief Searches active registered users by prefix/substring (capped at 20).
   */
  EngineResult<std::vector<UserSearchHit>> search_users(
      const std::string& query,
      uint32_t limit = 20,
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Fetches a user's public profile by `user_id` or `username`.
   */
  EngineResult<UserProfileView> get_profile(
      const std::string& user_id,
      const std::string& username = "",
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Updates the authenticated user's public profile and optional DM privacy policy.
   */
  EngineResult<UserProfileView> update_profile(
      const std::string& display_name,
      const std::string& avatar_sha256 = "",
      const std::string& bio = "",
      const std::string& gpg_key_fingerprint = "",
      const std::string& gpg_public_key_armored = "",
      std::chrono::milliseconds timeout = kDefaultRpcTimeout,
      const std::string& dm_policy = "");

  /**
   * @brief Updates only the authenticated user's direct-message privacy policy
   *        (`"everyone"|"shared_chat_only"|"nobody"`), preserving existing profile fields.
   */
  EngineResult<UserProfileView> set_dm_policy(
      const std::string& dm_policy,
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Updates caller's RAM-only presence status (`"online"|"busy"|"away"|"invisible"`).
   */
  EngineResult<EmptyOk> update_presence(const std::string& status,
                                        std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Queries RAM-only presence status for a batch of user IDs.
   */
  EngineResult<std::unordered_map<std::string, std::string>> query_presence(
      const std::vector<std::string>& user_ids,
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Manages caller's user block list (`"block"|"unblock"|"list"`).
   */
  EngineResult<std::vector<std::string>> block_user(
      const std::string& action,
      const std::string& target_user_id = "",
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  /**
   * @brief Returns a thread-safe snapshot of all UI-relevant client state.
   */
  ClientUiSnapshot snapshot() const;

  /**
   * @brief Returns all cached decrypted messages for @p chat_id ordered by `chat_seq`.
   */
  std::vector<storage::CachedTrackAMessage> get_chat_messages(std::string_view chat_id) const;

  /**
   * @brief Searches decrypted local Track A messages by case-insensitive substring.
   */
  std::vector<storage::CachedTrackAMessage> search_local_messages(
      std::string_view query,
      std::optional<std::string_view> chat_id_filter = std::nullopt,
      size_t limit = 50) const;

  /**
   * @brief Stores or clears an unsent draft for a Track A chat (`c_<uuidv7>`).
   */
  bool set_draft(std::string_view chat_id, std::string text);

  /**
   * @brief Retrieves the unsent draft for @p chat_id.
   */
  std::string get_draft(std::string_view chat_id) const;

  /**
   * @brief Returns the active `ClientRuntimeConfig`.
   */
  const config::ClientRuntimeConfig& config() const noexcept { return cfg_; }

 private:
  struct PendingRpc {
    std::promise<EngineResult<EvtResponseFrame>> promise;
  };

  struct StoredCredentials {
    std::string username;
    std::string resume_token;  ///< Single-use rotating reconnect token (never retains plaintext password/TOTP).
    std::string device_name;
    bool valid = false;
  };

  struct PendingTrackBOffer {
    std::string session_id;
    std::string peer_user_id;
    std::string peer_device_id;
    std::array<uint8_t, 32> peer_sign_ed25519_pub{};
    shared::crypto::X25519KeyPair own_ephemeral;
  };

  struct IncomingTrackBOffer {
    std::string session_id;
    std::string initiator_user_id;
    std::string initiator_device_id;
    std::string peer_user_id;
    std::string peer_device_id;
    std::array<uint8_t, 32> initiator_ephemeral_pub{};
    std::array<uint8_t, 64> bind_sig{};
    int64_t created_at_ms = 0;
  };

  struct PendingTrackBMediaStream {
    uint32_t next_chunk_index = 0;
    uint32_t burn_after_read_sec = 30;
    shared::crypto::SecureByteBuffer stream_key;
    std::vector<uint8_t> assembled;
    int64_t started_at_ms = 0;
  };

  struct CompletedTrackBMedia {
    shared::crypto::SecureByteBuffer plaintext;
    uint32_t burn_after_read_sec = 30;
    int64_t received_at_ms = 0;
  };

  struct ActiveTrackBSessionEntry {
    std::string session_id;
    std::string peer_user_id;
    std::string peer_device_id;
    std::array<uint8_t, 32> peer_sign_ed25519_pub{};
    bool is_initiator = false;
    crypto::TrackBDoubleRatchetSession ratchet;
    std::vector<TrackBVolatileNotice> unread_notices;
    std::vector<TrackBBurnAckNotice> burn_acks;
    std::unordered_map<std::string, PendingTrackBMediaStream> pending_media_streams;
    std::unordered_map<std::string, CompletedTrackBMedia> completed_media;
  };

  void on_session_event(const ClientEvent& ev);
  void handle_server_push(const EvtServerPushFrame& push);
  void handle_track_b_push(const EvtServerPushFrame& push);
  void trigger_reconnect_recovery();
  void notify_ui();
  void ensure_device_keys_locked();
  void purge_chat_local_state_locked(const std::string& chat_id);
  bool apply_checkpoint_key_rotations_locked(
      const std::array<uint8_t, 32>& srv_ckpt,
      const std::vector<shared::crypto::CheckpointKeyRotationCert>& certs);
  void evaluate_audit_policy_pin_locked(const shared::crypto::AuditPolicyConfig& policy,
                                        uint32_t key_ver);
  bool install_wrapped_epoch_key_locked(const std::string& chat_id,
                                        uint64_t epoch,
                                        std::span<const uint8_t> wrapped_bundle);
  std::optional<std::array<uint8_t, 32>> lookup_epoch_key_locked(const std::string& chat_id,
                                                                 uint64_t epoch) const;
  storage::CachedTrackAMessage decode_sync_item_locked(const void* proto_sync_item) const;
  void prefetch_sender_device_keys(const std::vector<std::pair<std::string, std::string>>& pairs,
                                   std::chrono::milliseconds timeout);
  std::optional<std::unordered_map<std::string, std::vector<uint8_t>>> seal_epoch_key_for_users(
      const std::string& chat_id,
      uint64_t epoch,
      std::span<const uint8_t> epoch_key,
      const std::vector<std::string>& user_ids,
      std::chrono::milliseconds timeout,
      bool allow_unverified_own_devices = false);
  EngineResult<EvtResponseFrame> send_rpc_frame(
      shared::protocol::FrameTrack track,
      shared::protocol::FrameMsgType msg_type,
      std::vector<uint8_t> payload,
      std::chrono::milliseconds timeout,
      uint16_t flags = 0);
  EngineResult<EvtResponseFrame> send_command_rpc(ClientCommand cmd,
                                                  std::chrono::milliseconds timeout);
  void fail_all_pending_rpcs(shared::protocol::ProtocolErrorCode code, const std::string& reason);
  EngineResult<AuthSessionInfo> login_with_resume_token(
      const std::string& username,
      const std::string& resume_token,
      const std::string& device_name,
      std::chrono::milliseconds timeout = kDefaultRpcTimeout);

  config::ClientRuntimeConfig cfg_;
  std::unique_ptr<AsyncClientSession> session_;
  storage::LocalMessageSearchIndex message_index_;

  mutable std::mutex state_mutex_;
  bool connected_ = false;
  bool authenticated_ = false;
  bool is_guest_ = false;
  bool has_authenticated_once_ = false;
  std::string user_id_;
  std::string username_;
  std::string device_id_;
  std::string device_name_;
  bool device_keys_initialized_ = false;
  std::array<uint8_t, 32> device_sign_seed_{};
  std::array<uint8_t, 32> device_sign_pub_{};
  std::array<uint8_t, 32> device_dh_secret_{};
  std::array<uint8_t, 32> device_dh_pub_{};
  std::array<uint8_t, 32> server_checkpoint_pub_{};

  uint32_t active_audit_key_version_ = 1;
  shared::crypto::AuditPolicyConfig active_audit_policy_{};
  // DB-1: TOFU-pinned tenant AuditPolicyConfig persisted in Vault EXT3.
  std::optional<shared::crypto::AuditPolicyConfig> pinned_audit_policy_;
  uint32_t pinned_audit_key_version_ = 0;
  bool audit_policy_pin_ok_ = true;
  bool audit_policy_changed_warning_ = false;
  std::optional<shared::crypto::AuditPolicyConfig> pending_audit_policy_;
  uint32_t pending_audit_key_version_ = 0;

  /// GPG-4: Persisted peer GPG fingerprint TOFU pins (`user_id -> (fingerprint, pinned_at_ms)`).
  std::unordered_map<std::string, std::pair<std::string, int64_t>> pinned_gpg_keys_;

  struct TrustedPeerDeviceInfo {
    std::array<uint8_t, 32> sign_ed25519_pub{};
    std::array<uint8_t, 32> dh_x25519_pub{};
  };
  /// KEY-2: Persisted peer active device roster (`user_id -> (device_id -> keys)`).
  std::unordered_map<std::string, std::unordered_map<std::string, TrustedPeerDeviceInfo>>
      trusted_peer_devices_;
  /// KEY-2: Newly detected unendorsed peer devices (`user_id -> set<device_id>`).
  std::unordered_map<std::string, std::vector<std::string>> untrusted_peer_devices_;

  struct PendingHistoricalKeyBundle {
    std::string sender_device_id;
    std::vector<uint8_t> sealed_bundle;
  };
  /// KEY-3: Incoming opaque `"TKS1"` bundles awaiting sender device pubkey lookup.
  std::vector<PendingHistoricalKeyBundle> pending_historical_key_bundles_;

  /// Current + historical Track A epoch keys: `chat_id -> (epoch -> 32-byte key)`.
  std::unordered_map<std::string, std::unordered_map<uint64_t, std::array<uint8_t, 32>>>
      chat_epoch_keys_;
  /// Highest synced `chat_seq` per chat.
  std::unordered_map<std::string, uint64_t> chat_synced_seq_;
  /// Cached chat summaries for UI rendering.
  std::unordered_map<std::string, ChatSummaryView> chats_;
  /// RAM-only typing users: `chat_id -> (sender_id -> expires_at_ms)`.
  std::unordered_map<std::string, std::unordered_map<std::string, int64_t>> typing_state_;
  /// TOFU cache of known device Ed25519 signing public keys: `"user_id:device_id" -> pubkey`.
  std::unordered_map<std::string, std::array<uint8_t, 32>> known_device_sign_pubs_;
  /// Last verified Merkle checkpoint per Track A chat for hash-chain continuity.
  std::unordered_map<std::string, state::ClientCheckpointView> verified_checkpoints_;
  /// RAM-only Track B pending outgoing offers (wiped on disconnect/shutdown).
  std::unordered_map<std::string, PendingTrackBOffer> track_b_pending_offers_;
  /// RAM-only Track B pending incoming offers awaiting accept (wiped on disconnect/shutdown).
  std::unordered_map<std::string, IncomingTrackBOffer> track_b_incoming_offers_;
  /// RAM-only active Track B Double Ratchet sessions (wiped on disconnect/shutdown).
  std::unordered_map<std::string, ActiveTrackBSessionEntry> track_b_sessions_;
  std::string last_status_message_;
  uint64_t reconnect_recovery_count_ = 0;

  StoredCredentials stored_creds_;

  std::mutex connect_mutex_;
  std::condition_variable connect_cv_;
  bool connect_failed_ = false;
  std::string connect_error_;

  std::mutex rpc_mutex_;
  std::unordered_map<uint16_t, std::shared_ptr<PendingRpc>> pending_rpcs_;

  std::mutex cb_mutex_;
  StateChangeCallback state_cb_;

  std::mutex recovery_mutex_;
  std::atomic<bool> shutting_down_{false};
  std::atomic<bool> recovery_in_progress_{false};
  std::thread recovery_thread_;
};

}  // namespace teleneko::client::session

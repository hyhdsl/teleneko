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
#include "teleneko/client/session/async_client_session.hpp"
#include "teleneko/client/storage/encrypted_local_vault.hpp"
#include "teleneko/client/storage/local_message_search_index.hpp"
#include "teleneko/shared/crypto/dual_key_envelope.hpp"
#include "teleneko/shared/crypto/secure_byte_buffer.hpp"
#include "teleneko/shared/protocol/frame_track_and_type.hpp"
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
  int64_t notifications_muted_until_ms = 0;
  int64_t my_muted_until_ms = 0;
  uint32_t slow_mode_max_msgs_per_min = 0;
  bool has_epoch_key = false;  ///< True if this device holds the decrypted key for `current_epoch`.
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
  uint32_t active_audit_key_version = 1;
  shared::crypto::AuditPolicyMode audit_policy_mode = shared::crypto::AuditPolicyMode::Single;
  size_t auditor_count = 1;
};

/**
 * @brief Thread-safe point-in-time UI state snapshot consumed by FTXUI renderers.
 */
struct ClientUiSnapshot {
  bool connected = false;
  bool authenticated = false;
  std::string user_id;
  std::string username;
  std::string device_id;
  std::string device_name;
  shared::crypto::AuditPolicyMode audit_policy_mode = shared::crypto::AuditPolicyMode::Single;
  uint32_t active_audit_key_version = 1;
  uint64_t reconnect_recovery_count = 0;
  std::string last_status_message;
  std::vector<ChatSummaryView> chats;
  /// Map from `chat_id` to currently typing `sender_id` list (RAM-only).
  std::unordered_map<std::string, std::vector<std::string>> typing_users;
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
   * @brief Updates the authenticated user's public profile.
   */
  EngineResult<UserProfileView> update_profile(
      const std::string& display_name,
      const std::string& avatar_sha256 = "",
      const std::string& bio = "",
      const std::string& gpg_key_fingerprint = "",
      const std::string& gpg_public_key_armored = "",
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
    std::string password;
    std::string totp_code;
    std::string device_name;
    bool valid = false;
  };

  void on_session_event(const ClientEvent& ev);
  void handle_server_push(const EvtServerPushFrame& push);
  void trigger_reconnect_recovery();
  void notify_ui();
  void ensure_device_keys_locked();
  bool install_wrapped_epoch_key_locked(const std::string& chat_id,
                                        uint64_t epoch,
                                        std::span<const uint8_t> wrapped_bundle);
  std::optional<std::array<uint8_t, 32>> lookup_epoch_key_locked(const std::string& chat_id,
                                                                 uint64_t epoch) const;
  storage::CachedTrackAMessage decode_sync_item_locked(const void* proto_sync_item) const;
  EngineResult<EvtResponseFrame> send_rpc_frame(
      shared::protocol::FrameTrack track,
      shared::protocol::FrameMsgType msg_type,
      std::vector<uint8_t> payload,
      std::chrono::milliseconds timeout,
      uint16_t flags = 0);
  EngineResult<EvtResponseFrame> send_command_rpc(ClientCommand cmd,
                                                  std::chrono::milliseconds timeout);
  void fail_all_pending_rpcs(shared::protocol::ProtocolErrorCode code, const std::string& reason);

  config::ClientRuntimeConfig cfg_;
  std::unique_ptr<AsyncClientSession> session_;
  storage::LocalMessageSearchIndex message_index_;

  mutable std::mutex state_mutex_;
  bool connected_ = false;
  bool authenticated_ = false;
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

  /// Current + historical Track A epoch keys: `chat_id -> (epoch -> 32-byte key)`.
  std::unordered_map<std::string, std::unordered_map<uint64_t, std::array<uint8_t, 32>>>
      chat_epoch_keys_;
  /// Highest synced `chat_seq` per chat.
  std::unordered_map<std::string, uint64_t> chat_synced_seq_;
  /// Cached chat summaries for UI rendering.
  std::unordered_map<std::string, ChatSummaryView> chats_;
  /// RAM-only typing users: `chat_id -> (sender_id -> expires_at_ms)`.
  std::unordered_map<std::string, std::unordered_map<std::string, int64_t>> typing_state_;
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

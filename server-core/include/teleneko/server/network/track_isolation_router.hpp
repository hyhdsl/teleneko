/**
 * @file track_isolation_router.hpp
 * @brief Central dual-track isolation gate for decoded binary protocol frames.
 *
 * Architectural role:
 *   The single routing boundary inside `teleneko_server_network` that sees both
 *   Track A (`TrackAChatService`, `CasMediaStorage`) and Track B
 *   (`RamOnlyFrameForwarder`). Enforces strict track-to-opcode validation, guest
 *   exclusion from Track B, and zero cross-track fallback before invoking any
 *   service handler.
 *
 * Thread-safety:
 *   All callback setters (`set_*`) must be invoked during startup before the
 *   gateway starts dispatching frames. Once configured, `dispatch()` is re-entrant
 *   and delegates synchronization to the underlying thread-safe services and callbacks.
 */
#pragma once

#include <cstdint>
#include <functional>
#include <span>
#include <string_view>
#include <vector>

#include "teleneko/server/auth/authentication_service.hpp"
#include "teleneko/server/track_a/cas_media_storage.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"
#include "teleneko/server/track_b/ram_only_frame_forwarder.hpp"
#include "teleneko/shared/protocol/binary_frame_header.hpp"
#include "teleneko/shared/protocol/protocol_error_code.hpp"

namespace teleneko::server::network {

/**
 * @brief Response frame and connection-lifecycle directive returned by `TrackIsolationRouter::dispatch()`.
 */
struct RoutedFrameResponse {
  shared::protocol::FrameTrack track = shared::protocol::FrameTrack::Control;            ///< Outbound frame track.
  shared::protocol::FrameMsgType msg_type = shared::protocol::FrameMsgType::ControlError; ///< Outbound protocol message type.
  std::vector<uint8_t> payload;   ///< Serialized protobuf response payload.
  bool should_disconnect = false; ///< If true, the gateway closes the client connection after sending the response.
  bool has_response = true;       ///< If false, no response frame is written back to the sender.
};

/**
 * @brief Central dual-track isolation gate for decoded binary frames.
 *
 * Security & Isolation Invariants:
 * - Validates that `header.track` and `header.msg_type` belong to the exact same
 *   protocol track; any cross-track mismatch is rejected immediately with
 *   `ProtocolErrorCode::TrackViolation`.
 * - Rejects any Track B frame originating from a guest principal (`is_guest == true`)
 *   with `ProtocolErrorCode::TrackBGuestForbidden`.
 * - Routes Track A frames exclusively to `TrackAChatService` / `CasMediaStorage` and
 *   Track B frames exclusively to `RamOnlyFrameForwarder` so Track B payloads can
 *   never reach persistent storage.
 */
class TrackIsolationRouter {
 public:
  /**
   * @brief Callback invoked after a Track A message or recall is committed to fan out
   *        a live push frame to other online active members of the target `c_<uuidv7>` chat.
   */
  using TrackAPushFanoutFn = std::function<void(
      std::string_view chat_id,
      std::string_view exclude_principal_id,
      std::string_view exclude_device_id,
      shared::protocol::FrameMsgType msg_type,
      const std::vector<uint8_t>& payload)>;

  /**
   * @brief Callback invoked after a device is revoked online to force-disconnect
   *        any live TLS session bound to `(user_id, device_id)`.
   */
  using DeviceDisconnectFn = std::function<void(
      std::string_view user_id,
      std::string_view device_id)>;

  /**
   * @brief Callback querying whether `(user_id, device_id)` currently has a live TLS session.
   */
  using DeviceOnlineCheckFn = std::function<bool(
      std::string_view user_id,
      std::string_view device_id)>;

  /**
   * @brief Callback updating a registered user's RAM-only presence status.
   */
  using PresenceUpdateFn = std::function<void(
      std::string_view user_id,
      std::string_view status)>;

  /**
   * @brief Callback querying a registered user's RAM-only presence (`invisible` -> `"offline"`).
   */
  using PresenceQueryFn = std::function<std::string(std::string_view user_id)>;

  /**
   * @brief Callback pushing a Track A frame to all other online devices of a single principal
   *        (used for cross-device read-cursor sync without broadcasting to other chat members).
   */
  using SameUserOtherDevicesPushFn = std::function<void(
      std::string_view principal_id,
      std::string_view exclude_device_id,
      shared::protocol::FrameMsgType msg_type,
      const std::vector<uint8_t>& payload)>;

  /**
   * @brief Callback pushing an opaque Control frame to a specific online device of @p user_id
   *        (used for same-account E2EE historical key sync relay `KEY-3`).
   */
  using ControlDevicePushFn = std::function<bool(
      std::string_view user_id,
      std::string_view target_device_id,
      shared::protocol::FrameMsgType msg_type,
      const std::vector<uint8_t>& payload)>;

  /**
   * @brief Constructs the isolation router with Track A, Track B, and optional CAS media services.
   *
   * @param track_a    Track A persistent chat service (must outlive router).
   * @param track_b    Track B RAM-only frame forwarder (must outlive router).
   * @param cas_media  Optional Track A content-addressed media storage (nullptr disables media frames).
   */
  TrackIsolationRouter(track_a::TrackAChatService& track_a,
                       track_b::RamOnlyFrameForwarder& track_b,
                       track_a::CasMediaStorage* cas_media = nullptr);

  /**
   * @brief Validates track isolation and dispatches a single decoded client frame.
   *
   * @param principal  Authenticated user or guest identity for the current TLS session.
   * @param header     Validated binary frame header containing track and message type.
   * @param payload    Raw protobuf payload bytes for the frame.
   * @param now_ms     Current wall-clock timestamp in milliseconds since Unix epoch.
   * @return Response frame to send back (or silence/disconnect directive).
   */
  RoutedFrameResponse dispatch(const auth::AuthenticatedPrincipal& principal,
                               const shared::protocol::BinaryFrameHeader& header,
                               std::span<const uint8_t> payload,
                               int64_t now_ms);

  /**
   * @brief Builds a `ControlError` response frame carrying a protocol error code and message.
   *
   * @param code        Protocol error code to report to the client.
   * @param message     Human-readable diagnostic (must never leak Track B metadata).
   * @param disconnect  If true, instructs the gateway to close the connection after sending.
   * @param request_id  Optional client correlation ID copied from the triggering request header.
   * @return Populated `RoutedFrameResponse`.
   */
  static RoutedFrameResponse make_error(shared::protocol::ProtocolErrorCode code,
                                        std::string_view message,
                                        bool disconnect = false,
                                        uint16_t request_id = 0);

  /**
   * @brief Registers a Track A online fan-out callback (wired by `TlsFrameGateway`).
   *
   * When set, committed `TrackASendMessage` and `TrackARecallRequest` events are
   * pushed live to all other online active devices in the target `c_<uuidv7>` chat.
   */
  void set_track_a_push_fanout(TrackAPushFanoutFn fn);

  /**
   * @brief Binds the authentication service used for online `ControlDeviceRevoke` frames.
   */
  void set_auth_service(auth::AuthenticationService* auth_svc) noexcept;

  /**
   * @brief Registers a callback (wired by `TlsFrameGateway`) to immediately kick
   *        online TLS sessions belonging to a newly revoked device.
   */
  void set_device_disconnect_callback(DeviceDisconnectFn fn);

  /**
   * @brief Registers a callback (wired by `TlsFrameGateway`) to report device online status
   *        in `ControlLookupUserDevices` responses.
   */
  void set_device_online_check_callback(DeviceOnlineCheckFn fn);

  /**
   * @brief Registers RAM-only presence update and query callbacks (wired by `TlsFrameGateway`).
   */
  void set_presence_callbacks(PresenceUpdateFn update_fn, PresenceQueryFn query_fn);

  /**
   * @brief Registers a callback pushing Track A state updates (such as read cursors) to the
   *        caller's other online devices (wired by `TlsFrameGateway`).
   */
  void set_same_user_other_devices_push_callback(SameUserOtherDevicesPushFn fn);

  /**
   * @brief Registers a callback pushing an opaque Control frame to a specific online device
   *        of the same user (wired by `TlsFrameGateway`, used by `ControlSyncHistoricalKeys`).
   */
  void set_control_device_push_callback(ControlDevicePushFn fn);

 private:
  /**
   * @brief Dispatches validated Track A (`FrameTrack::TrackA`) chat and CAS media frames.
   *
   * Implemented in `track_a_frame_dispatch.cpp` to keep Track A message/membership/policy
   * protobuf routing cleanly separated from Control and Track B RAM-only isolation logic.
   */
  RoutedFrameResponse dispatch_track_a(const auth::AuthenticatedPrincipal& principal,
                                       const shared::protocol::BinaryFrameHeader& header,
                                       std::span<const uint8_t> payload,
                                       int64_t now_ms);

  track_a::TrackAChatService& track_a_;             ///< Track A chat service.
  track_b::RamOnlyFrameForwarder& track_b_;         ///< Track B RAM-only forwarder.
  track_a::CasMediaStorage* cas_media_ = nullptr;   ///< Optional Track A CAS media backend.
  auth::AuthenticationService* auth_svc_ = nullptr; ///< Optional auth service for online device revocation.
  TrackAPushFanoutFn track_a_push_fanout_;          ///< Optional live Track A online push callback.
  DeviceDisconnectFn device_disconnect_fn_;         ///< Optional live session kick callback on device revoke.
  DeviceOnlineCheckFn device_online_check_fn_;      ///< Optional online-device presence query callback.
  PresenceUpdateFn presence_update_fn_;             ///< Optional RAM-only presence setter.
  PresenceQueryFn presence_query_fn_;               ///< Optional RAM-only presence query callback.
  SameUserOtherDevicesPushFn same_user_push_fn_;    ///< Optional cross-device sync push for same principal.
  ControlDevicePushFn control_device_push_fn_;      ///< Optional targeted single-device Control push (KEY-3).
};

}  // namespace teleneko::server::network

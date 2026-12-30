/**
 * @file client_io_contract.hpp
 * @brief Unified frontend-agnostic command (input) and event (output) I/O contract for client-core.
 *
 * Decouples UI/frontend layers (TUI, GUI, CLI tools, bots) from TLS 1.3 socket
 * management and asynchronous wire framing. Frontends submit `ClientCommand` values
 * (receiving a `uint16_t request_id` for correlation) and consume `ClientEvent` values
 * via either a callback or a thread-safe polling queue.
 */

#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <variant>
#include <vector>

#include "teleneko/client/network/tls_binary_client.hpp"
#include "teleneko/shared/protocol/frame_track_and_type.hpp"
#include "teleneko/shared/protocol/protocol_error_code.hpp"

namespace teleneko::client::session {

/**
 * @brief Connection, heartbeat, and reconnect policy for `AsyncClientSession`.
 */
struct ClientSessionConfig {
  std::string host;                               ///< Target server hostname or IP literal.
  uint16_t port = 0;                              ///< Target server TLS 1.3 port.
  network::TlsClientConfig tls{};                 ///< CA bundle and peer verification settings.
  uint32_t heartbeat_interval_sec = 30;           ///< Periodic `ControlHeartbeat` interval (`0` disables).
  uint32_t heartbeat_timeout_sec = 15;            ///< Max seconds to await server response after heartbeat (`0` disables).
  uint32_t connect_timeout_sec = 10;              ///< Max seconds for DNS + TCP connect + TLS handshake (`0` disables).
  bool auto_reconnect = false;                    ///< Automatically reconnect with exponential backoff on drop.
  uint32_t reconnect_base_delay_ms = 500;         ///< Initial reconnect backoff delay in milliseconds.
  uint32_t reconnect_max_delay_ms = 15000;        ///< Maximum reconnect backoff delay in milliseconds.
};

// ============================================================================
// Frontend -> client-core Commands (Input)
// ============================================================================

/**
 * @brief Authenticate a registered user device over the active TLS 1.3 session.
 */
struct CmdAuthenticateLogin {
  std::string username;
  std::string password;
  std::string totp_code;
  std::string device_id;
  std::string device_name;
  std::array<uint8_t, 32> device_sign_pub{};
  std::array<uint8_t, 32> device_dh_pub{};
  std::string session_resume_token;
};

/**
 * @brief Self-register a new user account with an admin-issued invite token and enroll initial device.
 */
struct CmdRegisterWithInvite {
  std::string invite_token;
  std::string username;
  std::string password;
  std::string device_name;
  std::array<uint8_t, 32> device_sign_pub{};
  std::array<uint8_t, 32> device_dh_pub{};
};

/**
 * @brief Send any framed Control, Track A, or Track B wire payload with automatic `request_id`.
 */
struct CmdSendWireFrame {
  shared::protocol::FrameTrack track = shared::protocol::FrameTrack::Control;
  shared::protocol::FrameMsgType msg_type = shared::protocol::FrameMsgType::ControlHeartbeat;
  std::vector<uint8_t> payload;
  uint16_t flags = 0;
};

/**
 * @brief Gracefully close the active TLS session and stop automatic reconnection.
 */
struct CmdDisconnect {};

/**
 * @brief Unified input command union submitted by any frontend to `AsyncClientSession`.
 */
using ClientCommand = std::variant<CmdAuthenticateLogin,
                                   CmdRegisterWithInvite,
                                   CmdSendWireFrame,
                                   CmdDisconnect>;

// ============================================================================
// client-core -> Frontend Events (Output)
// ============================================================================

/**
 * @brief Emitted when the TLS 1.3 handshake to the server completes.
 */
struct EvtConnected {
  std::string host;
  uint16_t port = 0;
};

/**
 * @brief Emitted when the TLS 1.3 session disconnects or fails to connect.
 */
struct EvtDisconnected {
  std::string reason;
  bool will_reconnect = false;
};

/**
 * @brief Correlated response frame matching a previously submitted `request_id != 0`.
 */
struct EvtResponseFrame {
  uint16_t request_id = 0;
  shared::protocol::FrameTrack track = shared::protocol::FrameTrack::Control;
  shared::protocol::FrameMsgType msg_type = shared::protocol::FrameMsgType::ControlHeartbeat;
  uint16_t flags = 0;
  std::vector<uint8_t> payload;
};

/**
 * @brief Unsolicited server-initiated push frame (`request_id == 0`), such as
 *        `TrackAMessagePush`, `TrackAEpochRotate`, `TrackARecallTombstone`,
 *        `TrackBRatchetMessage`, or `TrackBShutdownWipe`.
 */
struct EvtServerPushFrame {
  shared::protocol::FrameTrack track = shared::protocol::FrameTrack::TrackA;
  shared::protocol::FrameMsgType msg_type = shared::protocol::FrameMsgType::TrackAMessagePush;
  uint16_t flags = 0;
  std::vector<uint8_t> payload;
};

/**
 * @brief Parsed `ControlError` frame returned by the server.
 */
struct EvtProtocolError {
  uint16_t request_id = 0;
  shared::protocol::ProtocolErrorCode code = shared::protocol::ProtocolErrorCode::InternalError;
  std::string message;
  std::string correlation_id;
};

/**
 * @brief Unified output event union emitted by `AsyncClientSession` to frontends.
 */
using ClientEvent = std::variant<EvtConnected,
                                 EvtDisconnected,
                                 EvtResponseFrame,
                                 EvtServerPushFrame,
                                 EvtProtocolError>;

}  // namespace teleneko::client::session

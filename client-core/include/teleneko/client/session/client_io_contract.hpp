/**
 * @file client_io_contract.hpp
 * @brief Unified frontend-agnostic command (input) and event (output) I/O contract for client-core.
 *
 * Decouples UI/frontend layers (TUI, GUI, CLI tools, bots) from TLS 1.3 socket
 * management and asynchronous wire framing. Frontends submit `ClientCommand` values
 * (receiving a `uint16_t request_id` for correlation) and consume `ClientEvent` values
 * via either a callback or a thread-safe polling queue.
 *
 * Thread safety & zeroization:
 * - All command and event structs are self-contained value types safely moved
 *   between frontend threads and the background `AsyncClientSession` I/O thread.
 * - `CmdAuthenticateLogin` and `CmdRegisterWithInvite` carry transient password
 *   proofs/tokens; callers should avoid logging or retaining them past `submit()`.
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
  std::string username;                     ///< Account username (empty when resuming by token only).
  std::string password;                     ///< Password proof string (empty when resuming by token).
  std::string totp_code;                    ///< Optional 6-digit TOTP code when MFA is enabled.
  std::string device_id;                    ///< Canonical device ID (`d_<uuidv7>`).
  std::string device_name;                  ///< Human-readable device label.
  std::array<uint8_t, 32> device_sign_pub{};///< 32-byte Ed25519 device signing public key.
  std::array<uint8_t, 32> device_dh_pub{};  ///< 32-byte X25519 device key-agreement public key.
  std::string session_resume_token;         ///< Optional short-lived resume token for passwordless reconnect.
};

/**
 * @brief Self-register a new user account with an admin-issued invite token and enroll initial device.
 */
struct CmdRegisterWithInvite {
  std::string invite_token;                 ///< One-time administrator-issued registration invite token.
  std::string username;                     ///< Desired account username.
  std::string password;                     ///< Account password proof.
  std::string device_name;                  ///< Human-readable label for the initial device.
  std::array<uint8_t, 32> device_sign_pub{};///< 32-byte Ed25519 initial device signing public key.
  std::array<uint8_t, 32> device_dh_pub{};  ///< 32-byte X25519 initial device DH public key.
};

/**
 * @brief Send any framed Control, Track A, or Track B wire payload with automatic `request_id`.
 */
struct CmdSendWireFrame {
  shared::protocol::FrameTrack track = shared::protocol::FrameTrack::Control; ///< Target logical track.
  shared::protocol::FrameMsgType msg_type = shared::protocol::FrameMsgType::ControlHeartbeat; ///< Frame opcode.
  std::vector<uint8_t> payload;             ///< Serialized protobuf/binary frame payload.
  uint16_t flags = 0;                       ///< Optional 16-bit frame header flags.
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
  std::string host;   ///< Connected server hostname or IP literal.
  uint16_t port = 0;  ///< Connected server TCP port.
};

/**
 * @brief Emitted when the TLS 1.3 session disconnects or fails to connect.
 */
struct EvtDisconnected {
  std::string reason;          ///< Human-readable diagnostic reason for the drop/failure.
  bool will_reconnect = false; ///< True if exponential-backoff auto-reconnect has been scheduled.
};

/**
 * @brief Correlated response frame matching a previously submitted `request_id != 0`.
 */
struct EvtResponseFrame {
  uint16_t request_id = 0;    ///< Non-zero correlation ID matching the caller's `submit()` return value.
  shared::protocol::FrameTrack track = shared::protocol::FrameTrack::Control; ///< Wire track.
  shared::protocol::FrameMsgType msg_type = shared::protocol::FrameMsgType::ControlHeartbeat; ///< Response opcode.
  uint16_t flags = 0;         ///< Header bit flags from the server frame.
  std::vector<uint8_t> payload; ///< Raw response protobuf/binary payload.
};

/**
 * @brief Unsolicited server-initiated push frame (`request_id == 0`), such as
 *        `TrackAMessagePush`, `TrackAEpochRotate`, `TrackARecallTombstone`,
 *        `TrackBRatchetMessage`, or `TrackBShutdownWipe`.
 */
struct EvtServerPushFrame {
  shared::protocol::FrameTrack track = shared::protocol::FrameTrack::TrackA; ///< Wire track.
  shared::protocol::FrameMsgType msg_type = shared::protocol::FrameMsgType::TrackAMessagePush; ///< Push opcode.
  uint16_t flags = 0;         ///< Header bit flags from the server frame.
  std::vector<uint8_t> payload; ///< Raw push protobuf/binary payload.
};

/**
 * @brief Parsed `ControlError` frame returned by the server.
 */
struct EvtProtocolError {
  uint16_t request_id = 0;    ///< Correlated client `request_id`, or `0` for session-level errors.
  shared::protocol::ProtocolErrorCode code = shared::protocol::ProtocolErrorCode::InternalError; ///< Wire error code.
  std::string message;        ///< Server-supplied diagnostic message.
  std::string correlation_id; ///< Server log correlation ID for support/debugging.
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

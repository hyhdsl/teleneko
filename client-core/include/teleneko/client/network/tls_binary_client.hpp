/**
 * @file tls_binary_client.hpp
 * @brief Cross-platform TLS 1.3-only binary frame transport client.
 *
 * Wraps standalone Asio + OpenSSL 3.x to enforce TLS 1.3 minimum protocol
 * version, SNI hostname propagation, strict certificate SAN/IP verification,
 * optional `KEY-6` multi-SPKI SHA-256 leaf pinning (Primary + Backup), optional
 * SOCKS5 / HTTP CONNECT pre-TLS tunneling, and framed binary protocol I/O for
 * Control, Track A, Track B, and Media frames.
 *
 * Thread safety:
 * - `create_tls13_client_context()`, `serialize_wire_frame()`, and
 *   `verify_peer_spki_sha256*()` are stateless and safe to call concurrently.
 * - `TlsBinaryClient::send_frame()` serializes writes via `write_mutex_`, while
 *   `connect()`, `read_frame()`, and `close()` should be coordinated externally.
 */

#pragma once

#include <asio.hpp>
#include <asio/ssl.hpp>
#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "control_frames.pb.h"
#include "teleneko/shared/protocol/binary_frame_header.hpp"

namespace teleneko::client::network {

/**
 * @brief TLS verification parameters for TlsBinaryClient.
 */
struct TlsClientConfig {
  std::string ca_bundle_pem_path;               ///< Optional PEM CA bundle path; empty uses OS default trust store.
  bool verify_peer = true;                      ///< Whether to enforce server certificate chain verification.
  std::string pinned_server_spki_sha256;        ///< Legacy single 64-hex SHA-256 leaf cert SPKI pin.
  std::vector<std::string> pinned_server_spki_sha256s; ///< Multi-SPKI TLS pin set (`[primary, backup, ...]`, `KEY-6`).
  std::string proxy_url;                        ///< Optional outbound proxy (`socks5h://`, `socks5://`, or `http://`).
  uint32_t connect_timeout_sec = 10;            ///< Max seconds for DNS resolve + TCP connect + TLS handshake (0 = none).
  uint32_t io_timeout_sec = 0;                  ///< Optional sync socket read/write timeout in seconds (0 = blocking).

  /// @brief Returns the deduplicated union of `pinned_server_spki_sha256` and `pinned_server_spki_sha256s`.
  std::vector<std::string> effective_pinned_spki_sha256s() const;
};

/**
 * @brief Verifies the negotiated TLS peer certificate's SubjectPublicKeyInfo (SPKI)
 *        SHA-256 fingerprint in constant time when @p expected_hex is non-empty.
 */
bool verify_peer_spki_sha256(SSL* ssl,
                             std::string_view expected_hex,
                             std::string* error_out = nullptr);

/**
 * @brief Verifies that the negotiated TLS peer certificate's SPKI SHA-256 matches at least one
 *        64-hex pin in @p allowed_hex_pins (supports Primary + Backup rotation pins, `KEY-6`).
 *
 * Returns `true` immediately when @p allowed_hex_pins is empty.
 */
bool verify_peer_spki_sha256_any(SSL* ssl,
                                 const std::vector<std::string>& allowed_hex_pins,
                                 std::string* error_out = nullptr);

/**
 * @brief Decoded wire frame returned by TlsBinaryClient::read_frame().
 */
struct ReceivedWireFrame {
  shared::protocol::BinaryFrameHeader header;  ///< Validated 16-byte binary frame header.
  std::vector<uint8_t> payload;                ///< Raw frame payload bytes (`header.payload_len` bytes).
};

/**
 * @brief Configures an OpenSSL 3.x TLS 1.3-only client SSL context.
 *
 * Explicitly disables SSLv2/SSLv3 and TLS 1.0–1.2, enforces `TLS1_3_VERSION`
 * via `SSL_CTX_set_min_proto_version`, and loads either `cfg.ca_bundle_pem_path`
 * or the system default trust store.
 *
 * @param cfg Client TLS verification configuration.
 * @return Configured `asio::ssl::context`.
 * @throws std::runtime_error If OpenSSL fails to enforce TLS 1.3 or load the CA bundle.
 */
asio::ssl::context create_tls13_client_context(const TlsClientConfig& cfg);

/**
 * @brief Packs a validated 16-byte BinaryFrameHeader and payload into a
 *        contiguous wire-ready byte buffer.
 *
 * @param track Logical frame track (Control, TrackA, TrackB, Media).
 * @param msg_type Protocol message type discriminator.
 * @param flags Frame-level bit flags.
 * @param payload Serialized protobuf or binary payload bytes.
 * @return Contiguous `[16-byte header | payload]` byte vector.
 */
std::vector<uint8_t> serialize_wire_frame(
    shared::protocol::FrameTrack track,
    shared::protocol::FrameMsgType msg_type,
    uint16_t flags,
    std::span<const uint8_t> payload,
    uint16_t request_id = 0);

/**
 * @brief Cross-platform (x86-64 Windows & Linux) TLS 1.3 binary frame client session.
 *
 * Thread safety: `send_frame()` serializes socket writes via `write_mutex_`;
 * callers should coordinate `connect()`, `read_frame()`, and `close()`.
 */
class TlsBinaryClient {
 public:
  /**
   * @brief Constructs a client with a TLS 1.3-only SSL context.
   * @param cfg TLS verification configuration.
   */
  explicit TlsBinaryClient(const TlsClientConfig& cfg);

  /** @brief Destructor; closes any active TLS/TCP socket. */
  ~TlsBinaryClient();

  TlsBinaryClient(const TlsBinaryClient&) = delete;
  TlsBinaryClient& operator=(const TlsBinaryClient&) = delete;

  /**
   * @brief Resolves `host:port`, opens a TCP socket, sets TLS SNI, and
   *        completes a TLS 1.3 client handshake.
   *
   * @param host Target server hostname or IP address (also used for TLS SNI).
   * @param port Target TCP port.
   * @param error_out Optional pointer receiving a diagnostic message on failure.
   * @return `true` if connected and handshake succeeded; `false` otherwise.
   */
  bool connect(std::string_view host, uint16_t port, std::string* error_out = nullptr);

  /** @brief Closes the underlying TCP socket and resets connection state. */
  void close() noexcept;

  /** @brief Returns `true` if the TLS session is currently open. */
  bool is_connected() const noexcept { return connected_.load(std::memory_order_acquire); }

  /**
   * @brief Sends a single validated binary frame over the active TLS 1.3 stream.
   *
   * @param track Logical frame track.
   * @param msg_type Message type identifier.
   * @param payload Frame payload bytes.
   * @param flags Optional frame flags (default 0).
   * @return `true` on complete write; `false` if disconnected or write fails.
   */
  bool send_frame(shared::protocol::FrameTrack track,
                  shared::protocol::FrameMsgType msg_type,
                  std::span<const uint8_t> payload,
                  uint16_t flags = 0,
                  uint16_t request_id = 0);

  /**
   * @brief Blocks until one validated binary frame is received from the server.
   *
   * Reads the fixed 16-byte header, validates magic/version/length via
   * BinaryFrameHeader::decode(), and then reads the exact `payload_len` bytes.
   *
   * @return Decoded ReceivedWireFrame, or `std::nullopt` on I/O or protocol error.
   */
  std::optional<ReceivedWireFrame> read_frame();

  /**
   * @brief Authenticates a registered user and binds device keys over TLS 1.3.
   *
   * Serializes a `ControlLoginRequest` frame, sends it over the Control track,
   * and awaits a matching `ControlLoginResponse` frame.
   *
   * @param username Account username.
   * @param password Password proof string.
   * @param totp_code Current 6-digit TOTP code (if MFA is enabled).
   * @param device_id Canonical device ID (`d_<uuidv7>`).
   * @param device_name Human-readable device label.
   * @param device_sign_pub 32-byte Ed25519 device signing public key.
   * @param device_dh_pub 32-byte X25519 device Diffie-Hellman public key.
   * @return Parsed LoginResponse protobuf, or `std::nullopt` on transport/parse failure.
   */
  std::optional<teleneko::proto::control::LoginResponse> login(
      std::string_view username,
      std::string_view password,
      std::string_view totp_code,
      std::string_view device_id,
      std::string_view device_name,
      const std::array<uint8_t, 32>& device_sign_pub,
      const std::array<uint8_t, 32>& device_dh_pub);

 private:
  asio::io_context io_ctx_;                                          ///< Asio I/O execution context.
  asio::ssl::context ssl_ctx_;                                       ///< TLS 1.3-only OpenSSL context.
  std::unique_ptr<asio::ssl::stream<asio::ip::tcp::socket>> stream_; ///< Active TLS-over-TCP stream.
  std::mutex write_mutex_;                                           ///< Serializes concurrent send_frame() calls.
  bool verify_peer_ = true;                                          ///< Enables strict peer cert & hostname/IP verification.
  std::vector<std::string> pinned_server_spki_sha256s_;              ///< Optional 64-hex SHA-256 leaf cert SPKI pin set (`KEY-6`).
  std::string proxy_url_;                                            ///< Optional outbound proxy URL (`socks5h://` / `http://`).
  uint32_t connect_timeout_sec_ = 10;                                ///< Timeout for connect + TLS handshake in seconds.
  uint32_t io_timeout_sec_ = 0;                                      ///< Optional socket read/write timeout in seconds.
  std::atomic<bool> connected_{false};                               ///< Thread-safe connection liveness flag.
};

}  // namespace teleneko::client::network

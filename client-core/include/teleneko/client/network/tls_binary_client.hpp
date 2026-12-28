#pragma once

#include <asio.hpp>
#include <asio/ssl.hpp>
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

struct TlsClientConfig {
  std::string ca_bundle_pem_path;
  bool verify_peer = true;
};

struct ReceivedWireFrame {
  shared::protocol::BinaryFrameHeader header;
  std::vector<uint8_t> payload;
};

// Configures an OpenSSL 3.x TLS 1.3-only client SSL context (disables TLS <= 1.2).
asio::ssl::context create_tls13_client_context(const TlsClientConfig& cfg);

// Packs a validated 16-byte BinaryFrameHeader + payload into a wire-ready byte buffer.
std::vector<uint8_t> serialize_wire_frame(
    shared::protocol::FrameTrack track,
    shared::protocol::FrameMsgType msg_type,
    uint16_t flags,
    std::span<const uint8_t> payload);

// Cross-platform (x86-64 Windows & Linux) TLS 1.3 binary frame client session.
class TlsBinaryClient {
 public:
  explicit TlsBinaryClient(const TlsClientConfig& cfg);
  ~TlsBinaryClient();

  TlsBinaryClient(const TlsBinaryClient&) = delete;
  TlsBinaryClient& operator=(const TlsBinaryClient&) = delete;

  // Connects TCP + performs TLS 1.3 handshake with SNI & peer certificate verification.
  bool connect(std::string_view host, uint16_t port, std::string* error_out = nullptr);
  void close() noexcept;
  bool is_connected() const noexcept { return connected_; }

  // Sends a single validated binary frame over TLS 1.3.
  bool send_frame(shared::protocol::FrameTrack track,
                  shared::protocol::FrameMsgType msg_type,
                  std::span<const uint8_t> payload,
                  uint16_t flags = 0);

  // Blocks until one validated binary frame is received from the server.
  std::optional<ReceivedWireFrame> read_frame();

  // Authenticates a registered user over the open TLS 1.3 connection.
  std::optional<teleneko::proto::control::LoginResponse> login(
      std::string_view username,
      std::string_view password,
      std::string_view totp_code,
      std::string_view device_id,
      std::string_view device_name,
      const std::array<uint8_t, 32>& device_sign_pub,
      const std::array<uint8_t, 32>& device_dh_pub);

 private:
  asio::io_context io_ctx_;
  asio::ssl::context ssl_ctx_;
  std::unique_ptr<asio::ssl::stream<asio::ip::tcp::socket>> stream_;
  std::mutex write_mutex_;
  bool connected_ = false;
};

}  // namespace teleneko::client::network

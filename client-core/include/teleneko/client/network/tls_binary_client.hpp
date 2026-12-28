#pragma once

#include <asio.hpp>
#include <asio/ssl.hpp>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "teleneko/shared/protocol/binary_frame_header.hpp"

namespace teleneko::client::network {

struct TlsClientConfig {
  std::string ca_bundle_pem_path;
  bool verify_peer = true;
};

// Configures an OpenSSL 3.x TLS 1.3-only client SSL context (disables TLS <= 1.2).
asio::ssl::context create_tls13_client_context(const TlsClientConfig& cfg);

// Packs a validated 16-byte BinaryFrameHeader + payload into a wire-ready byte buffer.
std::vector<uint8_t> serialize_wire_frame(
    shared::protocol::FrameTrack track,
    shared::protocol::FrameMsgType msg_type,
    uint16_t flags,
    std::span<const uint8_t> payload);

}  // namespace teleneko::client::network

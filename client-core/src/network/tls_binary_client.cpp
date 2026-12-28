#include "teleneko/client/network/tls_binary_client.hpp"

#include <openssl/ssl.h>

#include <stdexcept>

namespace teleneko::client::network {

asio::ssl::context create_tls13_client_context(const TlsClientConfig& cfg) {
  asio::ssl::context ctx(asio::ssl::context::tls_client);
  ctx.set_options(asio::ssl::context::default_workarounds | asio::ssl::context::no_sslv2 |
                  asio::ssl::context::no_sslv3 | asio::ssl::context::no_tlsv1 |
                  asio::ssl::context::no_tlsv1_1 | asio::ssl::context::no_tlsv1_2);

  if (SSL_CTX_set_min_proto_version(ctx.native_handle(), TLS1_3_VERSION) != 1) {
    throw std::runtime_error("failed to enforce TLS 1.3 minimum version on client");
  }

  if (!cfg.ca_bundle_pem_path.empty()) {
    ctx.load_verify_file(cfg.ca_bundle_pem_path);
  } else {
    ctx.set_default_verify_paths();
  }
  ctx.set_verify_mode(cfg.verify_peer ? asio::ssl::verify_peer : asio::ssl::verify_none);
  return ctx;
}

std::vector<uint8_t> serialize_wire_frame(shared::protocol::FrameTrack track,
                                          shared::protocol::FrameMsgType msg_type,
                                          uint16_t flags,
                                          std::span<const uint8_t> payload) {
  shared::protocol::BinaryFrameHeader hdr;
  hdr.track = track;
  hdr.msg_type = msg_type;
  hdr.flags = flags;
  hdr.payload_len = static_cast<uint32_t>(payload.size());
  const auto encoded_hdr = hdr.encode();

  std::vector<uint8_t> out;
  out.reserve(encoded_hdr.size() + payload.size());
  out.insert(out.end(), encoded_hdr.begin(), encoded_hdr.end());
  out.insert(out.end(), payload.begin(), payload.end());
  return out;
}

}  // namespace teleneko::client::network

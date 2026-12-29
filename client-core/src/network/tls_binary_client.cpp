/**
 * @file tls_binary_client.cpp
 * @brief Implementation of TLS 1.3 client context creation, binary frame
 *        serialization/deserialization, and control-plane login handshake.
 */

#include "teleneko/client/network/tls_binary_client.hpp"

#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <array>
#include <stdexcept>

namespace teleneko::client::network {

using shared::protocol::BinaryFrameHeader;
using shared::protocol::FrameMsgType;
using shared::protocol::FrameTrack;
using shared::protocol::ProtocolErrorCode;

asio::ssl::context create_tls13_client_context(const TlsClientConfig& cfg) {
  asio::ssl::context ctx(asio::ssl::context::tls_client);
  // Defense-in-depth: disable all legacy SSL/TLS protocol versions via option flags.
  ctx.set_options(asio::ssl::context::default_workarounds | asio::ssl::context::no_sslv2 |
                  asio::ssl::context::no_sslv3 | asio::ssl::context::no_tlsv1 |
                  asio::ssl::context::no_tlsv1_1 | asio::ssl::context::no_tlsv1_2);

  // Hard floor at TLS 1.3 so downgrade attempts fail during handshake.
  if (SSL_CTX_set_min_proto_version(ctx.native_handle(), TLS1_3_VERSION) != 1) {
    throw std::runtime_error("failed to enforce TLS 1.3 minimum version on client");
  }

  // Load explicit CA bundle when provided; otherwise fall back to system trust paths.
  if (!cfg.ca_bundle_pem_path.empty()) {
    ctx.load_verify_file(cfg.ca_bundle_pem_path);
  } else {
    ctx.set_default_verify_paths();
  }
  ctx.set_verify_mode(cfg.verify_peer ? asio::ssl::verify_peer : asio::ssl::verify_none);
  return ctx;
}

std::vector<uint8_t> serialize_wire_frame(FrameTrack track,
                                          FrameMsgType msg_type,
                                          uint16_t flags,
                                          std::span<const uint8_t> payload,
                                          uint16_t request_id) {
  BinaryFrameHeader hdr;
  hdr.track = track;
  hdr.msg_type = msg_type;
  hdr.flags = flags;
  hdr.request_id = request_id;
  hdr.payload_len = static_cast<uint32_t>(payload.size());
  const auto encoded_hdr = hdr.encode();

  std::vector<uint8_t> out;
  out.reserve(encoded_hdr.size() + payload.size());
  out.insert(out.end(), encoded_hdr.begin(), encoded_hdr.end());
  out.insert(out.end(), payload.begin(), payload.end());
  return out;
}

TlsBinaryClient::TlsBinaryClient(const TlsClientConfig& cfg)
    : ssl_ctx_(create_tls13_client_context(cfg)), verify_peer_(cfg.verify_peer) {}

TlsBinaryClient::~TlsBinaryClient() { close(); }

bool TlsBinaryClient::connect(std::string_view host, uint16_t port, std::string* error_out) {
  close();
  try {
    stream_ = std::make_unique<asio::ssl::stream<asio::ip::tcp::socket>>(io_ctx_, ssl_ctx_);
    const std::string host_str(host);
    // Set TLS Server Name Indication (SNI) for virtual-hosted or proxied servers.
    SSL_set_tlsext_host_name(stream_->native_handle(), host_str.c_str());

    // Enforce strict server certificate SAN/CN hostname or IP literal verification when verify_peer is enabled.
    if (verify_peer_) {
      X509_VERIFY_PARAM* param = SSL_get0_param(stream_->native_handle());
      asio::error_code ip_ec;
      (void)asio::ip::make_address(host_str, ip_ec);
      if (!ip_ec) {
        if (X509_VERIFY_PARAM_set1_ip_asc(param, host_str.c_str()) != 1) {
          throw std::runtime_error("failed to configure TLS IP literal verification");
        }
      } else {
        X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
        if (X509_VERIFY_PARAM_set1_host(param, host_str.c_str(), host_str.size()) != 1) {
          throw std::runtime_error("failed to configure TLS hostname verification");
        }
      }
    }

    // Resolve host/port, establish TCP connection, and complete TLS 1.3 handshake.
    asio::ip::tcp::resolver resolver(io_ctx_);
    const auto endpoints = resolver.resolve(host_str, std::to_string(port));
    asio::connect(stream_->lowest_layer(), endpoints);
    stream_->handshake(asio::ssl::stream_base::client);
    connected_ = true;
    return true;
  } catch (const std::exception& ex) {
    if (error_out != nullptr) {
      *error_out = ex.what();
    }
    close();
    return false;
  }
}

void TlsBinaryClient::close() noexcept {
  connected_ = false;
  if (stream_) {
    asio::error_code ec;
    stream_->lowest_layer().close(ec);
    stream_.reset();
  }
}

bool TlsBinaryClient::send_frame(FrameTrack track,
                                 FrameMsgType msg_type,
                                 std::span<const uint8_t> payload,
                                 uint16_t flags,
                                 uint16_t request_id) {
  if (!connected_ || !stream_) return false;
  const auto wire = serialize_wire_frame(track, msg_type, flags, payload, request_id);
  std::lock_guard<std::mutex> lock(write_mutex_);
  asio::error_code ec;
  asio::write(*stream_, asio::buffer(wire), ec);
  if (ec) {
    connected_ = false;
    return false;
  }
  return true;
}

std::optional<ReceivedWireFrame> TlsBinaryClient::read_frame() {
  if (!connected_ || !stream_) return std::nullopt;
  // Step 1: Read the fixed 16-byte binary frame header.
  std::array<uint8_t, BinaryFrameHeader::kEncodedSize> hdr_buf{};
  asio::error_code ec;
  asio::read(*stream_, asio::buffer(hdr_buf), ec);
  if (ec) {
    connected_ = false;
    return std::nullopt;
  }

  // Step 2: Validate header magic, protocol version, track, and payload bounds.
  ReceivedWireFrame out;
  if (BinaryFrameHeader::decode(hdr_buf, out.header) != ProtocolErrorCode::Ok) {
    connected_ = false;
    return std::nullopt;
  }
  // Step 3: Read the exact payload length declared in the validated header.
  out.payload.resize(out.header.payload_len);
  if (out.header.payload_len > 0) {
    asio::read(*stream_, asio::buffer(out.payload), ec);
    if (ec) {
      connected_ = false;
      return std::nullopt;
    }
  }
  return out;
}

std::optional<teleneko::proto::control::LoginResponse> TlsBinaryClient::login(
    std::string_view username,
    std::string_view password,
    std::string_view totp_code,
    std::string_view device_id,
    std::string_view device_name,
    const std::array<uint8_t, 32>& device_sign_pub,
    const std::array<uint8_t, 32>& device_dh_pub) {
  // Populate LoginRequest protobuf with credentials and device public keys.
  teleneko::proto::control::LoginRequest req;
  req.set_username(std::string(username));
  req.set_password_proof(std::string(password));
  req.set_totp_code(std::string(totp_code));
  req.set_device_id(std::string(device_id));
  req.set_device_name(std::string(device_name));
  req.set_device_sign_ed25519_pub(device_sign_pub.data(), device_sign_pub.size());
  req.set_device_dh_x25519_pub(device_dh_pub.data(), device_dh_pub.size());

  std::string wire;
  if (!req.SerializeToString(&wire)) return std::nullopt;
  if (!send_frame(FrameTrack::Control, FrameMsgType::ControlLoginRequest,
                  std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()),
                                           wire.size()))) {
    return std::nullopt;
  }

  // Await and validate that the server replies with a ControlLoginResponse frame.
  const auto resp_frame = read_frame();
  if (!resp_frame.has_value() ||
      resp_frame->header.track != FrameTrack::Control ||
      resp_frame->header.msg_type != FrameMsgType::ControlLoginResponse) {
    return std::nullopt;
  }

  teleneko::proto::control::LoginResponse resp;
  if (!resp.ParseFromArray(resp_frame->payload.data(),
                           static_cast<int>(resp_frame->payload.size()))) {
    return std::nullopt;
  }
  return resp;
}

}  // namespace teleneko::client::network

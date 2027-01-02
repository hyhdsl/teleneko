/**
 * @file tls_binary_client.cpp
 * @brief Implementation of TLS 1.3-only client context creation, SAN/IP hostname
 *        verification, constant-time `KEY-6` multi-SPKI SHA-256 leaf pinning,
 *        proxy-tunneled connect with bounded deadline, binary frame I/O, and
 *        control-plane login handshake.
 */

#include "teleneko/client/network/tls_binary_client.hpp"

#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <sodium.h>

#include <array>
#include <cctype>
#include <chrono>
#include <stdexcept>
#include <unordered_set>

#if defined(_WIN32)
#include <winsock2.h>
#else
#include <sys/socket.h>
#include <sys/time.h>
#endif

#include "teleneko/client/network/proxy_tunnel_dialer.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"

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

std::vector<std::string> TlsClientConfig::effective_pinned_spki_sha256s() const {
  std::vector<std::string> out;
  std::unordered_set<std::string> seen;
  auto push_unique = [&](const std::string& raw) {
    if (raw.empty()) return;
    std::string lower;
    lower.reserve(raw.size());
    for (char c : raw) {
      lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    if (seen.insert(lower).second) {
      out.push_back(std::move(lower));
    }
  };
  push_unique(pinned_server_spki_sha256);
  for (const auto& pin : pinned_server_spki_sha256s) {
    push_unique(pin);
  }
  return out;
}

bool verify_peer_spki_sha256_any(SSL* ssl,
                                 const std::vector<std::string>& allowed_hex_pins,
                                 std::string* error_out) {
  if (allowed_hex_pins.empty()) {
    return true;
  }
  std::vector<std::string> normalized_pins;
  normalized_pins.reserve(allowed_hex_pins.size());
  for (const auto& raw_pin : allowed_hex_pins) {
    if (raw_pin.size() != 64U) {
      if (error_out != nullptr) *error_out = "pinned_server_spki_sha256 must be 64 hex chars";
      return false;
    }
    std::string lower;
    lower.reserve(64U);
    for (char c : raw_pin) {
      const bool is_hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
      if (!is_hex) {
        if (error_out != nullptr) *error_out = "pinned_server_spki_sha256 must contain valid hex";
        return false;
      }
      lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    normalized_pins.push_back(std::move(lower));
  }
  if (ssl == nullptr) {
    if (error_out != nullptr) *error_out = "TLS handle is null for SPKI verification";
    return false;
  }
  X509* cert = SSL_get1_peer_certificate(ssl);
  if (cert == nullptr) {
    if (error_out != nullptr) *error_out = "peer presented no TLS certificate for SPKI pin check";
    return false;
  }
  struct X509Guard {
    X509* p;
    ~X509Guard() { X509_free(p); }
  } cert_guard{cert};

  // Extract DER-encoded SubjectPublicKeyInfo (SPKI) from the peer leaf certificate,
  // hash with SHA-256, and compare against every configured pin in constant time.
  const X509_PUBKEY* pubkey = X509_get_X509_PUBKEY(cert);
  if (pubkey == nullptr) {
    if (error_out != nullptr) *error_out = "failed to extract SPKI from peer certificate";
    return false;
  }
  const int der_len = i2d_X509_PUBKEY(const_cast<X509_PUBKEY*>(pubkey), nullptr);
  if (der_len <= 0) {
    if (error_out != nullptr) *error_out = "failed to measure peer SPKI DER length";
    return false;
  }
  std::vector<uint8_t> der(static_cast<size_t>(der_len));
  unsigned char* ptr = der.data();
  if (i2d_X509_PUBKEY(const_cast<X509_PUBKEY*>(pubkey), &ptr) != der_len) {
    if (error_out != nullptr) *error_out = "failed to serialize peer SPKI DER";
    return false;
  }
  const std::string actual_hex = shared::crypto::sha256_hex(der);
  for (const auto& expected_lower : normalized_pins) {
    // Constant-time comparison prevents timing side-channels on pin verification.
    if (sodium_memcmp(actual_hex.data(), expected_lower.data(), 64U) == 0) {
      return true;
    }
  }
  if (error_out != nullptr) {
    *error_out = "TLS server SPKI SHA-256 pin mismatch (got " + actual_hex +
                 ", did not match any of " + std::to_string(normalized_pins.size()) +
                 " configured pin(s))";
  }
  return false;
}

bool verify_peer_spki_sha256(SSL* ssl,
                             std::string_view expected_hex,
                             std::string* error_out) {
  if (expected_hex.empty()) {
    return true;
  }
  return verify_peer_spki_sha256_any(ssl, std::vector<std::string>{std::string(expected_hex)},
                                     error_out);
}

TlsBinaryClient::TlsBinaryClient(const TlsClientConfig& cfg)
    : ssl_ctx_(create_tls13_client_context(cfg)),
      verify_peer_(cfg.verify_peer),
      pinned_server_spki_sha256s_(cfg.effective_pinned_spki_sha256s()),
      proxy_url_(cfg.proxy_url),
      connect_timeout_sec_(cfg.connect_timeout_sec),
      io_timeout_sec_(cfg.io_timeout_sec) {}

TlsBinaryClient::~TlsBinaryClient() { close(); }

bool TlsBinaryClient::connect(std::string_view host, uint16_t port, std::string* error_out) {
  close();
  try {
    io_ctx_.restart();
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

    // Bounded async resolve + TCP connect + TLS 1.3 handshake to prevent indefinite hangs.
    asio::ip::tcp::resolver resolver(io_ctx_);
    asio::steady_timer deadline(io_ctx_);
    asio::error_code final_ec;
    std::string connect_err_detail;
    bool timed_out = false;
    bool completed = false;

    if (connect_timeout_sec_ > 0) {
      deadline.expires_after(std::chrono::seconds(connect_timeout_sec_));
      deadline.async_wait([&](const asio::error_code& tec) {
        if (tec == asio::error::operation_aborted) return;
        timed_out = true;
        resolver.cancel();
        asio::error_code cec;
        if (stream_) stream_->lowest_layer().close(cec);
      });
    }

    async_connect_tcp_or_proxy(
        stream_->next_layer(), resolver, host_str, port, proxy_url_,
        [&](const asio::error_code& conn_ec, const std::string& detail) {
          if (conn_ec) {
            final_ec = conn_ec;
            connect_err_detail = detail;
            completed = true;
            deadline.cancel();
            return;
          }
          stream_->async_handshake(asio::ssl::stream_base::client,
                                   [&](const asio::error_code& hs_ec) {
                                     final_ec = hs_ec;
                                     completed = true;
                                     deadline.cancel();
                                   });
        });

    io_ctx_.run();
    if (timed_out) {
      throw std::runtime_error("TLS connect/handshake timed out");
    }
    if (!completed || final_ec) {
      if (!connect_err_detail.empty()) {
        throw std::runtime_error(connect_err_detail);
      }
      throw std::runtime_error(final_ec ? final_ec.message() : "TLS connect failed");
    }

    // Optional constant-time leaf certificate SPKI SHA-256 pinning check (single or multi-pin set).
    if (!pinned_server_spki_sha256s_.empty()) {
      std::string pin_err;
      if (!verify_peer_spki_sha256_any(stream_->native_handle(), pinned_server_spki_sha256s_,
                                       &pin_err)) {
        throw std::runtime_error(pin_err);
      }
    }

    // Apply optional OS socket read/write timeouts for blocking send_frame/read_frame calls.
    if (io_timeout_sec_ > 0) {
      const auto native_fd = stream_->lowest_layer().native_handle();
#if defined(_WIN32)
      const DWORD ms = static_cast<DWORD>(io_timeout_sec_) * 1000U;
      (void)::setsockopt(native_fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&ms),
                         sizeof(ms));
      (void)::setsockopt(native_fd, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&ms),
                         sizeof(ms));
#else
      struct timeval tv{};
      tv.tv_sec = static_cast<long>(io_timeout_sec_);
      (void)::setsockopt(native_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
      (void)::setsockopt(native_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
    }

    connected_.store(true, std::memory_order_release);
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
  connected_.store(false, std::memory_order_release);
  std::lock_guard<std::mutex> lock(write_mutex_);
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
  if (!connected_.load(std::memory_order_acquire)) return false;
  const auto wire = serialize_wire_frame(track, msg_type, flags, payload, request_id);
  std::lock_guard<std::mutex> lock(write_mutex_);
  if (!connected_.load(std::memory_order_acquire) || !stream_) return false;
  asio::error_code ec;
  asio::write(*stream_, asio::buffer(wire), ec);
  if (ec) {
    connected_.store(false, std::memory_order_release);
    return false;
  }
  return true;
}

std::optional<ReceivedWireFrame> TlsBinaryClient::read_frame() {
  if (!connected_.load(std::memory_order_acquire) || !stream_) return std::nullopt;
  // Step 1: Read the fixed 16-byte binary frame header.
  std::array<uint8_t, BinaryFrameHeader::kEncodedSize> hdr_buf{};
  asio::error_code ec;
  asio::read(*stream_, asio::buffer(hdr_buf), ec);
  if (ec) {
    connected_.store(false, std::memory_order_release);
    return std::nullopt;
  }

  // Step 2: Validate header magic, protocol version, track, and payload bounds.
  ReceivedWireFrame out;
  if (BinaryFrameHeader::decode(hdr_buf, out.header) != ProtocolErrorCode::Ok) {
    connected_.store(false, std::memory_order_release);
    return std::nullopt;
  }
  // Step 3: Read the exact payload length declared in the validated header.
  out.payload.resize(out.header.payload_len);
  if (out.header.payload_len > 0) {
    asio::read(*stream_, asio::buffer(out.payload), ec);
    if (ec) {
      connected_.store(false, std::memory_order_release);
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

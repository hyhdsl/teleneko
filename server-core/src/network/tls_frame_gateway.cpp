/**
 * @file tls_frame_gateway.cpp
 * @brief Implementation of the TLS 1.3 binary frame gateway and strand-serialized client sessions.
 *
 * Enforces OpenSSL TLS 1.3 minimum protocol version, performs initial Control
 * authentication (user login or guest lease), registers registered-user devices in
 * `RamOnlyFrameForwarder` with strand-posted async push callbacks, and runs the
 * per-connection read/dispatch loop until disconnect or graceful shutdown.
 */
#include "teleneko/server/network/tls_frame_gateway.hpp"

#include <openssl/ssl.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <deque>
#include <stdexcept>
#include <vector>

#include "control_frames.pb.h"
#include "teleneko/shared/protocol/binary_frame_header.hpp"

namespace teleneko::server::network {

namespace {

using shared::protocol::BinaryFrameHeader;
using shared::protocol::FrameFlags;
using shared::protocol::FrameMsgType;
using shared::protocol::FrameTrack;
using shared::protocol::ProtocolErrorCode;

int64_t now_utc_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

// Serializes a 12-byte BinaryFrameHeader followed immediately by its protobuf payload.
std::vector<uint8_t> pack_wire_frame(FrameTrack track,
                                     FrameMsgType msg_type,
                                     uint16_t flags,
                                     const std::vector<uint8_t>& payload) {
  BinaryFrameHeader hdr;
  hdr.track = track;
  hdr.msg_type = msg_type;
  hdr.flags = flags;
  hdr.payload_len = static_cast<uint32_t>(payload.size());
  const auto enc = hdr.encode();
  std::vector<uint8_t> frame;
  frame.reserve(enc.size() + payload.size());
  frame.insert(frame.end(), enc.begin(), enc.end());
  frame.insert(frame.end(), payload.begin(), payload.end());
  return frame;
}

// Per-connection strand-serialized TLS 1.3 binary frame session.
// Serializing writes on a strand ensures async Track B push frames never interleave
// with synchronous request-response frames on the same TLS stream.
class TlsClientSession : public std::enable_shared_from_this<TlsClientSession> {
 public:
  TlsClientSession(asio::ip::tcp::socket socket,
                   asio::ssl::context& ssl_ctx,
                   storage::ITrackAStore& store,
                   auth::AuthenticationService& auth_svc,
                   track_a::TrackAChatService& track_a,
                   track_b::RamOnlyFrameForwarder& track_b,
                   TrackIsolationRouter& router)
      : strand_(asio::make_strand(socket.get_executor())),
        stream_(std::move(socket), ssl_ctx),
        store_(store),
        auth_svc_(auth_svc),
        track_a_(track_a),
        track_b_(track_b),
        router_(router) {}

  void start() {
    auto self = shared_from_this();
    asio::co_spawn(
        strand_,
        [self]() -> asio::awaitable<void> { co_await self->run(); },
        asio::detached);
  }

  // Thread-safe async push onto this session's TLS 1.3 stream (used by Track B relay).
  void enqueue_push(FrameTrack track, FrameMsgType msg_type, uint16_t flags,
                    std::vector<uint8_t> payload) {
    auto self = shared_from_this();
    auto wire = pack_wire_frame(track, msg_type, flags, payload);
    asio::post(strand_, [self, frame = std::move(wire)]() mutable {
      self->queue_write_on_strand(std::move(frame));
    });
  }

 private:
  // Appends a framed wire buffer onto the strand-owned write queue and starts write_loop() if idle.
  // Must only be called on strand_.
  void queue_write_on_strand(std::vector<uint8_t> wire_frame) {
    if (closed_) return;
    write_queue_.push_back(std::move(wire_frame));
    if (!writing_) {
      writing_ = true;
      auto self = shared_from_this();
      asio::co_spawn(
          strand_,
          [self]() -> asio::awaitable<void> { co_await self->write_loop(); },
          asio::detached);
    }
  }

  // Drains write_queue_ sequentially on strand_ so Asio async_write() calls never overlap.
  asio::awaitable<void> write_loop() {
    while (!write_queue_.empty() && !closed_) {
      auto frame = std::move(write_queue_.front());
      write_queue_.pop_front();
      asio::error_code ec;
      co_await asio::async_write(stream_, asio::buffer(frame),
                                 asio::redirect_error(asio::use_awaitable, ec));
      if (ec) {
        closed_ = true;
        break;
      }
    }
    writing_ = false;
  }

  // Reads a fixed-size BinaryFrameHeader, validates magic/version/length, and reads the payload.
  asio::awaitable<bool> read_frame(BinaryFrameHeader& out_hdr, std::vector<uint8_t>& out_payload) {
    std::array<uint8_t, BinaryFrameHeader::kEncodedSize> hdr_buf{};
    asio::error_code ec;
    co_await asio::async_read(stream_, asio::buffer(hdr_buf),
                              asio::redirect_error(asio::use_awaitable, ec));
    if (ec) {
      co_return false;
    }

    const auto decode_rc = BinaryFrameHeader::decode(hdr_buf, out_hdr);
    if (decode_rc != ProtocolErrorCode::Ok) {
      const auto err_resp = TrackIsolationRouter::make_error(
          decode_rc, shared::protocol::error_code_name(decode_rc), true);
      queue_write_on_strand(
          pack_wire_frame(err_resp.track, err_resp.msg_type, 0, err_resp.payload));
      co_return false;
    }

    out_payload.resize(out_hdr.payload_len);
    if (out_hdr.payload_len > 0) {
      co_await asio::async_read(stream_, asio::buffer(out_payload),
                                asio::redirect_error(asio::use_awaitable, ec));
      if (ec) {
        co_return false;
      }
    }
    co_return true;
  }

  // Enforces that the very first frame after TLS 1.3 handshake is a valid Control login or guest lease.
  asio::awaitable<bool> perform_authentication() {
    BinaryFrameHeader hdr;
    std::vector<uint8_t> payload;
    if (!(co_await read_frame(hdr, payload))) {
      co_return false;
    }

    if (hdr.track != FrameTrack::Control) {
      const auto err = TrackIsolationRouter::make_error(
          ProtocolErrorCode::AuthenticationFailed, "first frame must be Control login/guest", true);
      queue_write_on_strand(pack_wire_frame(err.track, err.msg_type, 0, err.payload));
      co_return false;
    }

    const int64_t now = now_utc_ms();

    if (hdr.msg_type == FrameMsgType::ControlLoginRequest) {
      teleneko::proto::control::LoginRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        co_return false;
      }
      std::array<uint8_t, 32> sign_pub{};
      std::array<uint8_t, 32> dh_pub{};
      if (req.device_sign_ed25519_pub().size() == 32) {
        std::copy_n(reinterpret_cast<const uint8_t*>(req.device_sign_ed25519_pub().data()), 32,
                    sign_pub.begin());
      }
      if (req.device_dh_x25519_pub().size() == 32) {
        std::copy_n(reinterpret_cast<const uint8_t*>(req.device_dh_x25519_pub().data()), 32,
                    dh_pub.begin());
      }

      const auto auth_res = auth_svc_.authenticate_user(
          req.username(), req.password_proof(), req.totp_code(), req.device_id(),
          req.device_name(), sign_pub, dh_pub, now);
      if (!auth_res.ok()) {
        const auto err = TrackIsolationRouter::make_error(auth_res.status.code, auth_res.status.message, true);
        queue_write_on_strand(pack_wire_frame(err.track, err.msg_type, 0, err.payload));
        co_return false;
      }

      principal_ = *auth_res.value;
      const auto pol = store_.get_policy();
      teleneko::proto::control::LoginResponse resp;
      resp.set_user_id(principal_.principal_id);
      resp.set_device_id(principal_.device_id);
      resp.set_totp_required(false);
      if (pol.ok()) {
        resp.set_active_audit_key_version(pol.value->active_audit_key_version);
        resp.set_active_tak_x25519_pub(pol.value->active_tak_pub.data(),
                                       pol.value->active_tak_pub.size());
      }
      const auto& ckpt_pub = track_a_.checkpoint_public_key();
      resp.set_server_checkpoint_ed25519_pub(ckpt_pub.data(), ckpt_pub.size());
      std::string wire;
      resp.SerializeToString(&wire);
      queue_write_on_strand(pack_wire_frame(FrameTrack::Control, FrameMsgType::ControlLoginResponse,
                                            0, std::vector<uint8_t>(wire.begin(), wire.end())));

      // Register online device in RAM-only Track B relay with live push callback.
      std::weak_ptr<TlsClientSession> weak_self = shared_from_this();
      registered_track_b_endpoint_ =
          track_b::DeviceEndpointKey{principal_.principal_id, principal_.device_id};
      (void)track_b_.register_online_device(
          *registered_track_b_endpoint_,
          [weak_self](FrameMsgType mt, std::vector<uint8_t> data) {
            if (auto locked = weak_self.lock()) {
              const uint16_t flags = (mt == FrameMsgType::TrackBShutdownWipe)
                                         ? static_cast<uint16_t>(FrameFlags::ShutdownWipe)
                                         : 0;
              locked->enqueue_push(FrameTrack::TrackB, mt, flags, std::move(data));
            }
          });
      co_return true;
    }

    if (hdr.msg_type == FrameMsgType::ControlGuestLeaseRequest) {
      teleneko::proto::control::GuestLeaseRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        co_return false;
      }
      std::array<uint8_t, 32> eph_pub{};
      if (req.ephemeral_ed25519_pub().size() == 32) {
        std::copy_n(reinterpret_cast<const uint8_t*>(req.ephemeral_ed25519_pub().data()), 32,
                    eph_pub.begin());
      }
      const auto lease_res = auth_svc_.issue_guest_lease(req.display_name(), eph_pub, now);
      if (!lease_res.ok()) {
        const auto err = TrackIsolationRouter::make_error(lease_res.status.code, lease_res.status.message, true);
        queue_write_on_strand(pack_wire_frame(err.track, err.msg_type, 0, err.payload));
        co_return false;
      }
      principal_ = auth::AuthenticatedPrincipal{lease_res.value->guest_id, {}, true};
      const auto pol = store_.get_policy();
      teleneko::proto::control::GuestLeaseResponse resp;
      resp.set_guest_id(lease_res.value->guest_id);
      resp.set_expires_at_ms(lease_res.value->expires_at_ms);
      if (pol.ok()) {
        resp.set_active_audit_key_version(pol.value->active_audit_key_version);
        resp.set_active_tak_x25519_pub(pol.value->active_tak_pub.data(),
                                       pol.value->active_tak_pub.size());
      }
      std::string wire;
      resp.SerializeToString(&wire);
      queue_write_on_strand(
          pack_wire_frame(FrameTrack::Control, FrameMsgType::ControlGuestLeaseResponse, 0,
                          std::vector<uint8_t>(wire.begin(), wire.end())));
      co_return true;
    }

    co_return false;
  }

  // Main session coroutine: TLS 1.3 handshake -> Control auth -> frame dispatch loop -> Track B cleanup.
  asio::awaitable<void> run() {
    asio::error_code ec;
    // 1. Complete mandatory TLS 1.3 server handshake before reading any protocol bytes.
    co_await stream_.async_handshake(asio::ssl::stream_base::server,
                                     asio::redirect_error(asio::use_awaitable, ec));
    if (ec) {
      co_return;
    }

    // 2. Authenticate principal, then enter main binary frame read/dispatch loop.
    if (co_await perform_authentication()) {
      while (!closed_) {
        BinaryFrameHeader hdr;
        std::vector<uint8_t> payload;
        if (!(co_await read_frame(hdr, payload))) {
          break;
        }
        const auto resp = router_.dispatch(principal_, hdr, payload, now_utc_ms());
        if (resp.has_response) {
          queue_write_on_strand(
              pack_wire_frame(resp.track, resp.msg_type, 0, resp.payload));
        }
        if (resp.should_disconnect) {
          break;
        }
      }
    }

    // Cleanup: immediately unregister from RAM-only Track B relay on disconnect.
    if (registered_track_b_endpoint_.has_value()) {
      track_b_.unregister_online_device(*registered_track_b_endpoint_);
      registered_track_b_endpoint_.reset();
    }
    closed_ = true;
    stream_.lowest_layer().close(ec);
  }

  asio::strand<asio::any_io_executor> strand_;
  asio::ssl::stream<asio::ip::tcp::socket> stream_;
  storage::ITrackAStore& store_;
  auth::AuthenticationService& auth_svc_;
  track_a::TrackAChatService& track_a_;
  track_b::RamOnlyFrameForwarder& track_b_;
  TrackIsolationRouter& router_;

  auth::AuthenticatedPrincipal principal_;
  std::optional<track_b::DeviceEndpointKey> registered_track_b_endpoint_;
  std::deque<std::vector<uint8_t>> write_queue_;
  bool writing_ = false;
  bool closed_ = false;
};

}  // namespace

asio::ssl::context create_tls13_server_context(const TlsGatewayConfig& cfg) {
  asio::ssl::context ctx(asio::ssl::context::tls_server);
  ctx.set_options(asio::ssl::context::default_workarounds | asio::ssl::context::no_sslv2 |
                  asio::ssl::context::no_sslv3 | asio::ssl::context::no_tlsv1 |
                  asio::ssl::context::no_tlsv1_1 | asio::ssl::context::no_tlsv1_2 |
                  asio::ssl::context::single_dh_use);

  // Enforce TLS 1.3 minimum protocol version at OpenSSL native handle level.
  if (SSL_CTX_set_min_proto_version(ctx.native_handle(), TLS1_3_VERSION) != 1) {
    throw std::runtime_error("failed to enforce TLS 1.3 minimum version");
  }

  if (!cfg.cert_chain_pem_path.empty()) {
    ctx.use_certificate_chain_file(cfg.cert_chain_pem_path);
  }
  if (!cfg.private_key_pem_path.empty()) {
    ctx.use_private_key_file(cfg.private_key_pem_path, asio::ssl::context::pem);
  }
  return ctx;
}

TlsFrameGateway::TlsFrameGateway(asio::io_context& io_ctx,
                                 const TlsGatewayConfig& cfg,
                                 storage::ITrackAStore& store,
                                 auth::AuthenticationService& auth_svc,
                                 track_a::TrackAChatService& track_a,
                                 track_b::RamOnlyFrameForwarder& track_b,
                                 TrackIsolationRouter& router)
    : io_ctx_(io_ctx),
      ssl_ctx_(create_tls13_server_context(cfg)),
      acceptor_(io_ctx_,
                asio::ip::tcp::endpoint(asio::ip::make_address(cfg.bind_address), cfg.port)),
      store_(store),
      auth_svc_(auth_svc),
      track_a_(track_a),
      track_b_(track_b),
      router_(router) {}

void TlsFrameGateway::start() {
  if (running_) return;
  running_ = true;
  asio::co_spawn(io_ctx_, accept_loop(), asio::detached);
}

void TlsFrameGateway::stop() {
  if (!running_) return;
  running_ = false;
  // Graceful shutdown: broadcast TrackBShutdownWipe so all clients zero RAM state immediately.
  track_b_.broadcast_shutdown_wipe(now_utc_ms(), "server_graceful_shutdown");
  asio::error_code ec;
  acceptor_.close(ec);
}

uint16_t TlsFrameGateway::bound_port() const { return acceptor_.local_endpoint().port(); }

asio::awaitable<void> TlsFrameGateway::accept_loop() {
  while (running_) {
    asio::error_code ec;
    asio::ip::tcp::socket sock = co_await acceptor_.async_accept(
        asio::redirect_error(asio::use_awaitable, ec));
    if (ec) {
      break;
    }
    auto session = std::make_shared<TlsClientSession>(
        std::move(sock), ssl_ctx_, store_, auth_svc_, track_a_, track_b_, router_);
    session->start();
  }
  co_return;
}

}  // namespace teleneko::server::network

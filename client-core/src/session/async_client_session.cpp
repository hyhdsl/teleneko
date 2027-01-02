/**
 * @file async_client_session.cpp
 * @brief Implementation of the full-duplex asynchronous TLS 1.3 client I/O bus,
 *        including proxy-aware connect, `KEY-6` multi-SPKI pinning, heartbeat
 *        liveness watchdog, bounded write queuing, and exponential-backoff reconnect.
 */

#include "teleneko/client/session/async_client_session.hpp"

#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <chrono>

#include "control_frames.pb.h"
#include "teleneko/client/network/proxy_tunnel_dialer.hpp"

namespace teleneko::client::session {

namespace {

using shared::protocol::BinaryFrameHeader;
using shared::protocol::FrameMsgType;
using shared::protocol::FrameTrack;
using shared::protocol::ProtocolErrorCode;

int64_t now_utc_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

}  // namespace

AsyncClientSession::AsyncClientSession(ClientSessionConfig cfg)
    : cfg_(std::move(cfg)),
      ssl_ctx_(network::create_tls13_client_context(cfg_.tls)),
      resolver_(io_ctx_),
      connect_timer_(io_ctx_),
      heartbeat_timer_(io_ctx_),
      heartbeat_timeout_timer_(io_ctx_),
      reconnect_timer_(io_ctx_) {}

AsyncClientSession::~AsyncClientSession() { stop(); }

void AsyncClientSession::set_event_callback(EventCallback cb) {
  std::lock_guard<std::mutex> lock(event_mutex_);
  event_cb_ = std::move(cb);
}

bool AsyncClientSession::start() {
  if (running_.exchange(true)) {
    return false;
  }
  stop_requested_.store(false, std::memory_order_release);
  io_ctx_.restart();
  work_guard_.emplace(asio::make_work_guard(io_ctx_));

  asio::post(io_ctx_, [this]() { begin_connect(); });
  io_thread_ = std::thread([this]() { io_ctx_.run(); });
  return true;
}

void AsyncClientSession::stop() {
  if (!running_.exchange(false)) {
    return;
  }
  stop_requested_.store(true, std::memory_order_release);
  asio::post(io_ctx_, [this]() {
    connect_timer_.cancel();
    heartbeat_timer_.cancel();
    heartbeat_timeout_timer_.cancel();
    reconnect_timer_.cancel();
    resolver_.cancel();
    close_stream_on_io_thread();
    work_guard_.reset();
  });
  if (io_thread_.joinable()) {
    io_thread_.join();
  }
  connected_.store(false, std::memory_order_release);
}

uint16_t AsyncClientSession::allocate_request_id() noexcept {
  // Reserve 0 exclusively for unsolicited server push frames; wrap directly past 0.
  uint16_t id = next_request_id_.fetch_add(1U, std::memory_order_relaxed);
  if (id == 0) {
    id = next_request_id_.fetch_add(1U, std::memory_order_relaxed);
    if (id == 0) id = 1U;
  }
  return id;
}

uint16_t AsyncClientSession::submit(ClientCommand cmd) {
  if (!running_.load(std::memory_order_acquire)) {
    return 0;
  }

  if (std::holds_alternative<CmdDisconnect>(cmd)) {
    stop_requested_.store(true, std::memory_order_release);
    asio::post(io_ctx_, [this]() {
      connect_timer_.cancel();
      heartbeat_timer_.cancel();
      heartbeat_timeout_timer_.cancel();
      reconnect_timer_.cancel();
      close_stream_on_io_thread();
      emit_event(EvtDisconnected{"client_requested_disconnect", false});
    });
    return 0;
  }

  const uint16_t req_id = allocate_request_id();
  std::vector<uint8_t> wire;

  if (const auto* login = std::get_if<CmdAuthenticateLogin>(&cmd)) {
    teleneko::proto::control::LoginRequest req;
    req.set_username(login->username);
    req.set_password_proof(login->password);
    req.set_totp_code(login->totp_code);
    req.set_session_resume_token(login->session_resume_token);
    req.set_device_id(login->device_id);
    req.set_device_name(login->device_name);
    req.set_device_sign_ed25519_pub(login->device_sign_pub.data(), login->device_sign_pub.size());
    req.set_device_dh_x25519_pub(login->device_dh_pub.data(), login->device_dh_pub.size());
    std::string serialized;
    if (!req.SerializeToString(&serialized)) return 0;
    wire = network::serialize_wire_frame(
        FrameTrack::Control, FrameMsgType::ControlLoginRequest, 0,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(serialized.data()),
                                 serialized.size()),
        req_id);
  } else if (const auto* reg = std::get_if<CmdRegisterWithInvite>(&cmd)) {
    teleneko::proto::control::RegisterWithInviteRequest req;
    req.set_invite_token(reg->invite_token);
    req.set_username(reg->username);
    req.set_password_proof(reg->password);
    req.set_device_name(reg->device_name);
    req.set_device_sign_ed25519_pub(reg->device_sign_pub.data(), reg->device_sign_pub.size());
    req.set_device_dh_x25519_pub(reg->device_dh_pub.data(), reg->device_dh_pub.size());
    std::string serialized;
    if (!req.SerializeToString(&serialized)) return 0;
    wire = network::serialize_wire_frame(
        FrameTrack::Control, FrameMsgType::ControlRegisterRequest, 0,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(serialized.data()),
                                 serialized.size()),
        req_id);
  } else if (const auto* raw = std::get_if<CmdSendWireFrame>(&cmd)) {
    wire = network::serialize_wire_frame(raw->track, raw->msg_type, raw->flags, raw->payload,
                                         req_id);
  }

  if (wire.empty()) {
    return 0;
  }

  asio::post(io_ctx_, [this, frame = std::move(wire)]() mutable {
    enqueue_wire_frame(std::move(frame));
  });
  return req_id;
}

void AsyncClientSession::emit_event(ClientEvent ev) {
  EventCallback cb_copy;
  {
    std::lock_guard<std::mutex> lock(event_mutex_);
    cb_copy = event_cb_;
    // Queue events for poll_events()/wait_for_event() only when no push callback is installed.
    if (!cb_copy) {
      event_queue_.push_back(std::move(ev));
      event_cv_.notify_one();
      return;
    }
  }
  // Invoke callback outside event_mutex_ so handlers can safely call submit() or set_event_callback().
  cb_copy(ev);
}

std::vector<ClientEvent> AsyncClientSession::poll_events() {
  std::lock_guard<std::mutex> lock(event_mutex_);
  std::vector<ClientEvent> out;
  out.reserve(event_queue_.size());
  while (!event_queue_.empty()) {
    out.push_back(std::move(event_queue_.front()));
    event_queue_.pop_front();
  }
  return out;
}

std::optional<ClientEvent> AsyncClientSession::wait_for_event(std::chrono::milliseconds timeout) {
  std::unique_lock<std::mutex> lock(event_mutex_);
  if (!event_cv_.wait_for(lock, timeout, [this]() { return !event_queue_.empty(); })) {
    return std::nullopt;
  }
  auto ev = std::move(event_queue_.front());
  event_queue_.pop_front();
  return ev;
}

void AsyncClientSession::close_stream_on_io_thread() {
  connected_.store(false, std::memory_order_release);
  write_queue_.clear();
  queued_write_bytes_ = 0;
  writing_ = false;
  if (stream_) {
    asio::error_code ec;
    stream_->lowest_layer().close(ec);
    stream_.reset();
  }
}

void AsyncClientSession::begin_connect() {
  if (stop_requested_.load(std::memory_order_acquire)) return;
  close_stream_on_io_thread();

  auto s = std::make_shared<asio::ssl::stream<asio::ip::tcp::socket>>(io_ctx_, ssl_ctx_);
  stream_ = s;
  SSL_set_tlsext_host_name(s->native_handle(), cfg_.host.c_str());

  if (cfg_.tls.verify_peer) {
    X509_VERIFY_PARAM* param = SSL_get0_param(s->native_handle());
    asio::error_code ip_ec;
    (void)asio::ip::make_address(cfg_.host, ip_ec);
    if (!ip_ec) {
      if (X509_VERIFY_PARAM_set1_ip_asc(param, cfg_.host.c_str()) != 1) {
        handle_transport_error("failed to configure TLS IP literal verification");
        return;
      }
    } else {
      X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
      if (X509_VERIFY_PARAM_set1_host(param, cfg_.host.c_str(), cfg_.host.size()) != 1) {
        handle_transport_error("failed to configure TLS hostname verification");
        return;
      }
    }
  }

  // Arm bounded connect/handshake timeout so blackholed peers never stall indefinitely.
  connect_timer_.cancel();
  if (cfg_.connect_timeout_sec > 0) {
    connect_timer_.expires_after(std::chrono::seconds(cfg_.connect_timeout_sec));
    connect_timer_.async_wait([this, s](const asio::error_code& tec) {
      if (tec == asio::error::operation_aborted) return;
      if (stop_requested_.load(std::memory_order_acquire) || stream_.get() != s.get()) return;
      resolver_.cancel();
      handle_transport_error("TLS connect/handshake timed out");
    });
  }

  // Step 1: Establish TCP tunnel (direct or via SOCKS5 / HTTP CONNECT), then run TLS 1.3 handshake.
  // Capturing `s` by shared_ptr and checking `stream_.get() != s.get()` ensures stale callbacks
  // from a superseded or closed connection never interfere with a newer reconnect attempt.
  network::async_connect_tcp_or_proxy(
      s->next_layer(), resolver_, cfg_.host, cfg_.port, cfg_.tls.proxy_url,
      [this, s](const asio::error_code& conn_ec, const std::string& err_detail) {
        if (stop_requested_.load(std::memory_order_acquire) || stream_.get() != s.get()) {
          return;
        }
        if (conn_ec) {
          handle_transport_error(
              err_detail.empty() ? ("TCP connect failed: " + conn_ec.message()) : err_detail);
          return;
        }
        s->async_handshake(
            asio::ssl::stream_base::client,
            [this, s](const asio::error_code& hs_ec) {
              if (stop_requested_.load(std::memory_order_acquire) ||
                  stream_.get() != s.get()) {
                return;
              }
              connect_timer_.cancel();
              if (hs_ec) {
                handle_transport_error("TLS 1.3 handshake failed: " + hs_ec.message());
                return;
              }
              // Enforce optional KEY-6 multi-SPKI SHA-256 leaf pin set before exposing the link.
              const auto effective_pins = cfg_.tls.effective_pinned_spki_sha256s();
              if (!effective_pins.empty()) {
                std::string pin_err;
                if (!network::verify_peer_spki_sha256_any(
                        s->native_handle(), effective_pins, &pin_err)) {
                  handle_transport_error(pin_err);
                  return;
                }
              }
              // Transition to full-duplex active state: reset backoff, arm heartbeat, start read loop.
              reconnect_attempt_ = 0;
              connected_.store(true, std::memory_order_release);
              emit_event(EvtConnected{cfg_.host, cfg_.port});
              arm_heartbeat_timer();
              start_read_header();
            });
      });
}

void AsyncClientSession::handle_transport_error(const std::string& reason) {
  connect_timer_.cancel();
  heartbeat_timer_.cancel();
  heartbeat_timeout_timer_.cancel();
  close_stream_on_io_thread();
  const bool will_reconnect =
      cfg_.auto_reconnect && !stop_requested_.load(std::memory_order_acquire);
  emit_event(EvtDisconnected{reason, will_reconnect});
  if (will_reconnect) {
    schedule_reconnect();
  }
}

void AsyncClientSession::schedule_reconnect() {
  // Exponential backoff capped at 2^6 * base_delay_ms and clamped to reconnect_max_delay_ms.
  const uint32_t shift = std::min<uint32_t>(reconnect_attempt_, 6U);
  const uint32_t delay_ms = std::min<uint32_t>(
      cfg_.reconnect_base_delay_ms << shift, cfg_.reconnect_max_delay_ms);
  ++reconnect_attempt_;
  reconnect_timer_.expires_after(std::chrono::milliseconds(delay_ms));
  reconnect_timer_.async_wait([this](const asio::error_code& ec) {
    if (ec || stop_requested_.load(std::memory_order_acquire)) return;
    begin_connect();
  });
}

void AsyncClientSession::arm_heartbeat_timer() {
  if (cfg_.heartbeat_interval_sec == 0 || !connected_.load(std::memory_order_acquire)) {
    return;
  }
  heartbeat_timer_.expires_after(std::chrono::seconds(cfg_.heartbeat_interval_sec));
  heartbeat_timer_.async_wait([this](const asio::error_code& ec) {
    if (ec || !connected_.load(std::memory_order_acquire)) return;
    teleneko::proto::control::Heartbeat hb;
    hb.set_client_time_ms(now_utc_ms());
    hb.set_seq(++heartbeat_seq_);
    std::string wire;
    if (hb.SerializeToString(&wire)) {
      enqueue_wire_frame(network::serialize_wire_frame(
          FrameTrack::Control, FrameMsgType::ControlHeartbeat, 0,
          std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(wire.data()), wire.size()),
          0));
      // Arm the liveness watchdog; cancelled on the next valid inbound frame in start_read_payload().
      if (cfg_.heartbeat_timeout_sec > 0 && stream_) {
        auto s = stream_;
        heartbeat_timeout_timer_.expires_after(std::chrono::seconds(cfg_.heartbeat_timeout_sec));
        heartbeat_timeout_timer_.async_wait([this, s](const asio::error_code& tec) {
          if (tec == asio::error::operation_aborted) return;
          if (stop_requested_.load(std::memory_order_acquire) || stream_.get() != s.get()) return;
          handle_transport_error("heartbeat liveness timeout");
        });
      }
    }
    arm_heartbeat_timer();
  });
}

void AsyncClientSession::enqueue_wire_frame(std::vector<uint8_t> wire_frame) {
  if (!connected_.load(std::memory_order_acquire) || !stream_) {
    return;
  }
  // Enforce hard frame-count and byte-volume caps to prevent OOM if peer stops reading.
  if (write_queue_.size() >= kMaxWriteQueueFrames ||
      queued_write_bytes_ + wire_frame.size() > kMaxWriteQueueBytes) {
    handle_transport_error("client outbound write queue overflow");
    return;
  }
  queued_write_bytes_ += wire_frame.size();
  write_queue_.push_back(std::move(wire_frame));
  if (!writing_) {
    pump_write_queue();
  }
}

void AsyncClientSession::pump_write_queue() {
  if (write_queue_.empty() || !connected_.load(std::memory_order_acquire) || !stream_) {
    writing_ = false;
    return;
  }
  writing_ = true;
  auto s = stream_;
  asio::async_write(
      *s, asio::buffer(write_queue_.front()),
      [this, s](const asio::error_code& ec, std::size_t) {
        if (stop_requested_.load(std::memory_order_acquire) || stream_.get() != s.get()) {
          return;
        }
        if (ec) {
          handle_transport_error("TLS write failed: " + ec.message());
          return;
        }
        if (!write_queue_.empty()) {
          const size_t sz = write_queue_.front().size();
          queued_write_bytes_ = (queued_write_bytes_ >= sz) ? (queued_write_bytes_ - sz) : 0;
          write_queue_.pop_front();
        }
        pump_write_queue();
      });
}

void AsyncClientSession::start_read_header() {
  if (!connected_.load(std::memory_order_acquire) || !stream_) return;
  auto s = stream_;
  asio::async_read(
      *s, asio::buffer(read_hdr_buf_),
      [this, s](const asio::error_code& ec, std::size_t) {
        if (stop_requested_.load(std::memory_order_acquire) || stream_.get() != s.get()) {
          return;
        }
        if (ec) {
          handle_transport_error("TLS read header failed: " + ec.message());
          return;
        }
        BinaryFrameHeader hdr;
        const auto rc = BinaryFrameHeader::decode(read_hdr_buf_, hdr);
        if (rc != ProtocolErrorCode::Ok) {
          handle_transport_error(
              std::string("invalid server frame header: ") +
              std::string(shared::protocol::error_code_name(rc)));
          return;
        }
        start_read_payload(hdr);
      });
}

void AsyncClientSession::start_read_payload(BinaryFrameHeader hdr) {
  if (!connected_.load(std::memory_order_acquire) || !stream_) return;
  read_payload_buf_.resize(hdr.payload_len);

  auto finish_frame = [this, hdr]() {
    // Any valid frame received from the server confirms transport liveness.
    heartbeat_timeout_timer_.cancel();
    // Route inbound frames into three mutually exclusive event categories:
    // 1. ControlError -> EvtProtocolError (with request_id correlation if non-zero)
    // 2. Non-zero request_id -> EvtResponseFrame (correlated RPC reply)
    // 3. Zero request_id -> EvtServerPushFrame (unsolicited server broadcast/push)
    if (hdr.track == FrameTrack::Control && hdr.msg_type == FrameMsgType::ControlError) {
      teleneko::proto::control::ErrorResponse err;
      if (err.ParseFromArray(read_payload_buf_.data(),
                             static_cast<int>(read_payload_buf_.size()))) {
        emit_event(EvtProtocolError{
            hdr.request_id,
            static_cast<ProtocolErrorCode>(err.error_code()),
            err.message(),
            err.correlation_id(),
        });
      } else {
        emit_event(EvtProtocolError{
            hdr.request_id,
            ProtocolErrorCode::BadFrameHeader,
            "malformed ControlError payload",
            "",
        });
      }
    } else if (hdr.request_id != 0) {
      emit_event(EvtResponseFrame{
          hdr.request_id,
          hdr.track,
          hdr.msg_type,
          hdr.flags,
          std::move(read_payload_buf_),
      });
    } else {
      emit_event(EvtServerPushFrame{
          hdr.track,
          hdr.msg_type,
          hdr.flags,
          std::move(read_payload_buf_),
      });
    }
    read_payload_buf_.clear();
    start_read_header();
  };

  if (hdr.payload_len == 0) {
    finish_frame();
    return;
  }

  auto s = stream_;
  asio::async_read(
      *s, asio::buffer(read_payload_buf_),
      [this, s, finish_frame = std::move(finish_frame)](const asio::error_code& ec,
                                                        std::size_t) mutable {
        if (stop_requested_.load(std::memory_order_acquire) || stream_.get() != s.get()) {
          return;
        }
        if (ec) {
          handle_transport_error("TLS read payload failed: " + ec.message());
          return;
        }
        finish_frame();
      });
}

}  // namespace teleneko::client::session

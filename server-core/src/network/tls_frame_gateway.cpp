/**
 * @file tls_frame_gateway.cpp
 * @brief TLS 1.3 binary frame gateway, strand-serialized client sessions, and online
 *        session registry / push fan-out infrastructure.
 *
 * Architectural role:
 *   Accepts inbound TCP connections, enforces global and per-IP connection limits before
 *   TLS handshake, upgrades connections to mandatory TLS 1.3 with zero session tickets,
 *   authenticates initial Control frames (login, guest lease, or invite registration)
 *   with Argon2id offloaded onto a bounded `asio::thread_pool`, and runs a per-session
 *   C++20 coroutine read/dispatch/write pipeline wired to `TrackIsolationRouter` and
 *   `RamOnlyFrameForwarder`.
 *
 * Concurrency and locking:
 *   - Every `TlsClientSession` executes all socket reads, sequential writes, timers,
 *     and write-queue mutations exclusively on its own `asio::strand`.
 *   - `OnlineSessionRegistry::mu`, `PerIpConnectionTracker::mu_`, `AuthRateLimiter::mu_`,
 *     and `PrincipalMessageRateLimiter::mu_` are leaf locks: callers collect `shared_ptr`
 *     snapshots under `OnlineSessionRegistry::mu` and release the lock BEFORE posting
 *     `enqueue_push()` or `force_disconnect()` onto target strands (zero lock inversion).
 *   - CPU-intensive Argon2id work is dispatched to `auth_worker_pool_` and resumes on the
 *     session's strand executor via `offload_to_worker_pool()`.
 *
 * Security and lifetime invariants:
 *   - OpenSSL enforces `TLS1_3_VERSION` minimum with `SSL_OP_NO_TICKET`, 0 tickets, and
 *     `SSL_SESS_CACHE_OFF` so every connection performs a fresh ephemeral ECDHE handshake.
 *   - Per-session outbound queues are strictly bounded (256 frames / 8 MiB) so slow
 *     readers cannot cause unbounded server RAM growth.
 *   - Terminal `ControlError` / `ControlAck` frames are flushed with a bounded 2s deadline
 *     before closing the TCP socket so clients observe structured errors rather than EOF.
 *   - Guest leases have zero grace period (enforced by timer, push gate, and read loop);
 *     duplicate `(user_id, device_id)` logins evict the older live session immediately.
 *   - C++20 coroutine safety (GCC 12): session coroutines hold `shared_from_this()` by
 *     value while timers/registries hold `weak_ptr` (breaking cycles), and offloaded
 *     work structs + awaitables are materialized in named locals before `co_await` to
 *     avoid GCC 12 temporary-destruction bugs across suspension points.
 */
#include "teleneko/server/network/tls_frame_gateway.hpp"

#include <openssl/ssl.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <deque>
#include <mutex>
#include <stdexcept>
#include <type_traits>
#include <unordered_set>
#include <utility>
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

/// Offloads a synchronous CPU-intensive callable (e.g., Argon2id verification) onto @p pool
/// without blocking the calling Asio I/O event loop, resuming on the caller's coroutine executor.
/// Both the callable and the completion handler are heap-boxed in `std::shared_ptr` so
/// move-only coroutine continuation handlers survive copy-requiring executor posts safely.
template <typename Fn>
auto offload_to_worker_pool(asio::thread_pool& pool, Fn fn) {
  using Result = std::invoke_result_t<Fn>;
  auto work_ptr = std::make_shared<Fn>(std::move(fn));
  return asio::async_initiate<decltype(asio::use_awaitable), void(Result)>(
      [&pool, work_ptr = std::move(work_ptr)](auto handler) mutable {
        auto caller_exec = asio::get_associated_executor(handler);
        auto h_ptr = std::make_shared<decltype(handler)>(std::move(handler));
        asio::post(pool,
                   [caller_exec = std::move(caller_exec), work_ptr = std::move(work_ptr),
                    h_ptr = std::move(h_ptr)]() mutable {
                     Result res = (*work_ptr)();
                     asio::post(caller_exec,
                                [h_ptr = std::move(h_ptr), res = std::move(res)]() mutable {
                                  std::move (*h_ptr)(std::move(res));
                                });
                   });
      },
      asio::use_awaitable);
}

// Serializes a 16-byte BinaryFrameHeader followed immediately by its protobuf payload.
std::vector<uint8_t> pack_wire_frame(FrameTrack track,
                                     FrameMsgType msg_type,
                                     uint16_t flags,
                                     const std::vector<uint8_t>& payload,
                                     uint16_t request_id = 0) {
  BinaryFrameHeader hdr;
  hdr.track = track;
  hdr.msg_type = msg_type;
  hdr.flags = flags;
  hdr.request_id = request_id;
  hdr.payload_len = static_cast<uint32_t>(payload.size());
  const auto enc = hdr.encode();
  std::vector<uint8_t> frame;
  frame.reserve(enc.size() + payload.size());
  frame.insert(frame.end(), enc.begin(), enc.end());
  frame.insert(frame.end(), payload.begin(), payload.end());
  return frame;
}

class TlsClientSession;

// Weak-referenced entry in OnlineSessionRegistry so the registry never keeps a closed
// TlsClientSession alive past its active coroutines.
struct OnlineSessionEntry {
  std::string principal_id;
  std::string device_id;
  std::weak_ptr<TlsClientSession> session;
};

// Thread-safe registry of live authenticated sessions and RAM-only presence overrides.
// All collect_* helpers lock `mu`, prune expired weak_ptrs, and return strong `shared_ptr`
// snapshots so callers can post pushes or disconnects AFTER releasing `mu`.
struct OnlineSessionRegistry {
  std::mutex mu;
  std::vector<OnlineSessionEntry> sessions;

  void add(std::string principal_id, std::string device_id,
           std::weak_ptr<TlsClientSession> session) {
    std::lock_guard<std::mutex> lock(mu);
    sessions.push_back(
        OnlineSessionEntry{std::move(principal_id), std::move(device_id), std::move(session)});
  }

  // Removes the closing session (and any expired entries) and clears RAM-only presence
  // overrides once a principal has zero remaining live sessions.
  void remove(const TlsClientSession* raw_ptr) {
    std::lock_guard<std::mutex> lock(mu);
    std::unordered_set<std::string> removed_principals;
    sessions.erase(std::remove_if(sessions.begin(), sessions.end(),
                                  [raw_ptr, &removed_principals](const OnlineSessionEntry& e) {
                                    auto sp = e.session.lock();
                                    if (!sp || sp.get() == raw_ptr) {
                                      removed_principals.insert(e.principal_id);
                                      return true;
                                    }
                                    return false;
                                  }),
                   sessions.end());
    // Clear RAM-only presence overrides once a user has zero remaining live sessions.
    for (const auto& pid : removed_principals) {
      bool still_online = false;
      for (const auto& e : sessions) {
        if (e.principal_id == pid && !e.session.expired()) {
          still_online = true;
          break;
        }
      }
      if (!still_online) {
        presence_overrides.erase(pid);
      }
    }
  }

  void set_presence(std::string_view user_id, std::string_view status) {
    std::lock_guard<std::mutex> lock(mu);
    presence_overrides[std::string(user_id)] = std::string(status);
  }

  std::string query_presence(std::string_view user_id) {
    std::lock_guard<std::mutex> lock(mu);
    bool online = false;
    for (const auto& entry : sessions) {
      if (entry.principal_id == user_id && !entry.session.expired()) {
        online = true;
        break;
      }
    }
    if (!online) {
      return "offline";
    }
    const auto it = presence_overrides.find(std::string(user_id));
    if (it == presence_overrides.end()) {
      return "online";
    }
    // Invisible status is strictly reported as "offline" to peers.
    if (it->second == "invisible") {
      return "offline";
    }
    return it->second;
  }

  std::unordered_map<std::string, std::string> presence_overrides;

  // Collects live sessions belonging to `allowed_principals` for Track A push fan-out,
  // excluding the originating `(exclude_principal_id, exclude_device_id)` session while
  // still delivering to the sender's other devices.
  std::vector<std::shared_ptr<TlsClientSession>> collect_for_principals(
      const std::unordered_set<std::string>& allowed_principals,
      std::string_view exclude_principal_id,
      std::string_view exclude_device_id) {
    std::vector<std::shared_ptr<TlsClientSession>> targets;
    std::lock_guard<std::mutex> lock(mu);
    sessions.erase(std::remove_if(sessions.begin(), sessions.end(),
                                  [](const OnlineSessionEntry& e) { return e.session.expired(); }),
                   sessions.end());
    for (const auto& entry : sessions) {
      if (allowed_principals.find(entry.principal_id) == allowed_principals.end()) {
        continue;
      }
      if (entry.principal_id == exclude_principal_id && entry.device_id == exclude_device_id) {
        continue;
      }
      if (auto sp = entry.session.lock()) {
        targets.push_back(std::move(sp));
      }
    }
    return targets;
  }

  // Collects live sessions matching `(user_id, device_id)` (optionally excluding `exclude_raw`)
  // for duplicate-device eviction, online revocation kick, and directed Control pushes.
  std::vector<std::shared_ptr<TlsClientSession>> collect_for_device(
      std::string_view user_id,
      std::string_view device_id,
      const TlsClientSession* exclude_raw = nullptr) {
    std::vector<std::shared_ptr<TlsClientSession>> targets;
    std::lock_guard<std::mutex> lock(mu);
    sessions.erase(std::remove_if(sessions.begin(), sessions.end(),
                                  [](const OnlineSessionEntry& e) { return e.session.expired(); }),
                   sessions.end());
    for (const auto& entry : sessions) {
      if (entry.principal_id == user_id && entry.device_id == device_id) {
        if (auto sp = entry.session.lock()) {
          if (sp.get() != exclude_raw) {
            targets.push_back(std::move(sp));
          }
        }
      }
    }
    return targets;
  }

  // Collects all live sessions of `user_id` except `exclude_raw` (used after password
  // rotation or admin session invalidation).
  std::vector<std::shared_ptr<TlsClientSession>> collect_for_user_excluding(
      std::string_view user_id,
      const TlsClientSession* exclude_raw) {
    std::vector<std::shared_ptr<TlsClientSession>> targets;
    std::lock_guard<std::mutex> lock(mu);
    sessions.erase(std::remove_if(sessions.begin(), sessions.end(),
                                  [](const OnlineSessionEntry& e) { return e.session.expired(); }),
                   sessions.end());
    for (const auto& entry : sessions) {
      if (entry.principal_id == user_id) {
        if (auto sp = entry.session.lock()) {
          if (sp.get() != exclude_raw) {
            targets.push_back(std::move(sp));
          }
        }
      }
    }
    return targets;
  }
};

// Bounded per-IP active TCP/TLS connection tracker to stop single-IP Slowloris slot exhaustion.
struct PerIpConnectionTracker {
  explicit PerIpConnectionTracker(uint32_t max_per_ip) : max_per_ip_(max_per_ip) {}

  bool try_acquire(const std::string& ip) {
    if (max_per_ip_ == 0 || ip.empty()) return true;
    std::lock_guard<std::mutex> lock(mu_);
    auto& count = counts_[ip];
    if (count >= max_per_ip_) return false;
    ++count;
    return true;
  }

  void release(const std::string& ip) noexcept {
    if (max_per_ip_ == 0 || ip.empty()) return;
    std::lock_guard<std::mutex> lock(mu_);
    if (auto it = counts_.find(ip); it != counts_.end()) {
      if (it->second <= 1U) {
        counts_.erase(it);
      } else {
        --it->second;
      }
    }
  }

 private:
  uint32_t max_per_ip_ = 64;
  std::mutex mu_;
  std::unordered_map<std::string, size_t> counts_;
};

// Thread-safe sliding-window (60s) per-principal rate limiter with bounded memory eviction.
struct PrincipalMessageRateLimiter {
  static constexpr size_t kMaxTrackedKeys = 65536U;

  explicit PrincipalMessageRateLimiter(uint32_t max_per_minute)
      : max_per_minute_(max_per_minute) {}

  bool allow(std::string_view principal_id, int64_t now_ms) {
    if (max_per_minute_ == 0) {
      return true;
    }
    std::lock_guard<std::mutex> lock(mu_);
    const int64_t cutoff = now_ms - 60'000LL;
    if (windows_.size() > 1024U) {
      for (auto it = windows_.begin(); it != windows_.end();) {
        if (it->second.empty() || it->second.back() <= cutoff) {
          it = windows_.erase(it);
        } else {
          ++it;
        }
      }
      if (windows_.size() >= kMaxTrackedKeys) {
        windows_.erase(windows_.begin());
      }
    }
    auto& q = windows_[std::string(principal_id)];
    while (!q.empty() && q.front() <= cutoff) {
      q.pop_front();
    }
    if (q.size() >= max_per_minute_) {
      return false;
    }
    q.push_back(now_ms);
    return true;
  }

 private:
  uint32_t max_per_minute_ = 120;
  std::mutex mu_;
  std::unordered_map<std::string, std::deque<int64_t>> windows_;
};

// Per-connection strand-serialized TLS 1.3 binary frame session.
// Serializing writes on a strand ensures async Track A/B push frames never interleave
// with synchronous request-response frames on the same TLS stream.
class TlsClientSession : public std::enable_shared_from_this<TlsClientSession> {
 public:
  static constexpr size_t kMaxWriteQueueFrames = 256;
  static constexpr size_t kMaxWriteQueueBytes = 8U * 1024U * 1024U;  // 8 MiB per-client backpressure cap

  TlsClientSession(asio::ip::tcp::socket socket,
                   asio::ssl::context& ssl_ctx,
                   storage::ITrackAStore& store,
                   auth::AuthenticationService& auth_svc,
                   track_a::TrackAChatService& track_a,
                   track_b::RamOnlyFrameForwarder& track_b,
                   TrackIsolationRouter& router,
                   std::shared_ptr<OnlineSessionRegistry> registry,
                   std::shared_ptr<AuthRateLimiter> rate_limiter,
                   std::shared_ptr<PrincipalMessageRateLimiter> msg_rate_limiter,
                   std::shared_ptr<PrincipalMessageRateLimiter> aux_rate_limiter,
                   std::shared_ptr<PerIpConnectionTracker> per_ip_tracker,
                   std::string remote_ip,
                   std::shared_ptr<std::atomic<size_t>> active_connections,
                   std::shared_ptr<asio::thread_pool> auth_worker_pool,
                   uint32_t auth_timeout_sec,
                   uint32_t idle_timeout_sec)
      : strand_(asio::make_strand(socket.get_executor())),
        stream_(std::move(socket), ssl_ctx),
        io_timer_(strand_),
        flush_wait_timer_(strand_),
        guest_expiry_timer_(strand_),
        store_(store),
        auth_svc_(auth_svc),
        track_a_(track_a),
        track_b_(track_b),
        router_(router),
        registry_(std::move(registry)),
        rate_limiter_(std::move(rate_limiter)),
        msg_rate_limiter_(std::move(msg_rate_limiter)),
        aux_rate_limiter_(std::move(aux_rate_limiter)),
        per_ip_tracker_(std::move(per_ip_tracker)),
        active_connections_(std::move(active_connections)),
        auth_worker_pool_(std::move(auth_worker_pool)),
        auth_timeout_sec_(auth_timeout_sec),
        idle_timeout_sec_(idle_timeout_sec),
        remote_ip_(std::move(remote_ip)) {}

  // Releases per-IP and global connection slots when the last coroutine/reference exits.
  ~TlsClientSession() {
    if (per_ip_tracker_) {
      per_ip_tracker_->release(remote_ip_);
    }
    if (active_connections_) {
      active_connections_->fetch_sub(1, std::memory_order_relaxed);
    }
  }

  // Spawns the session's root coroutine on `strand_`, capturing `shared_from_this()` by
  // value so the session stays alive for the entire lifetime of `run()`.
  void start() {
    auto self = shared_from_this();
    asio::co_spawn(
        strand_,
        [self]() -> asio::awaitable<void> { co_await self->run(); },
        asio::detached);
  }

  // Thread-safe async push onto this session's TLS 1.3 stream (used by Track A/B pushes).
  // Drops pushes immediately once a guest lease has expired (zero grace period).
  void enqueue_push(FrameTrack track, FrameMsgType msg_type, uint16_t flags,
                    const std::vector<uint8_t>& payload) {
    auto self = shared_from_this();
    auto wire = pack_wire_frame(track, msg_type, flags, payload);
    asio::post(strand_, [self, frame = std::move(wire)]() mutable {
      if (self->is_guest_expired_on_strand(now_utc_ms())) {
        self->evict_expired_guest_on_strand();
        return;
      }
      self->queue_write_on_strand(std::move(frame));
    });
  }

  // Thread-safe immediate termination (e.g. when this device is revoked online).
  void force_disconnect() {
    auto self = shared_from_this();
    asio::post(strand_, [self]() {
      self->closed_ = true;
      self->io_timer_.cancel();
      self->flush_wait_timer_.cancel();
      self->guest_expiry_timer_.cancel();
      self->write_queue_.clear();
      self->queued_bytes_ = 0;
      asio::error_code ec;
      self->stream_.lowest_layer().close(ec);
    });
  }

 private:
  bool is_guest_expired_on_strand(int64_t now_ms) const noexcept {
    return principal_.is_guest && guest_expires_at_ms_ > 0 && now_ms >= guest_expires_at_ms_;
  }

  // Hard-evicts an expired guest session on strand_ immediately (zero grace period).
  void evict_expired_guest_on_strand() {
    if (closed_) return;
    closed_ = true;
    io_timer_.cancel();
    flush_wait_timer_.cancel();
    guest_expiry_timer_.cancel();
    write_queue_.clear();
    queued_bytes_ = 0;
    if (registered_in_online_registry_ && registry_) {
      registry_->remove(this);
      registered_in_online_registry_ = false;
    }
    asio::error_code close_ec;
    stream_.lowest_layer().close(close_ec);
  }

  // Arms a one-shot timer for the remaining guest lease lifetime. Captures `weak_ptr`
  // so an already-closed session is not kept alive by a pending timer handler.
  void arm_guest_expiry_timer(int64_t remaining_ms) {
    const int64_t clamped_ms = std::max<int64_t>(0, remaining_ms);
    guest_expiry_timer_.expires_after(std::chrono::milliseconds(clamped_ms));
    std::weak_ptr<TlsClientSession> weak_self = shared_from_this();
    guest_expiry_timer_.async_wait([weak_self](const asio::error_code& ec) {
      if (ec == asio::error::operation_aborted) return;
      if (auto locked = weak_self.lock()) {
        locked->evict_expired_guest_on_strand();
      }
    });
  }
  // Arms a deadline timer on strand_ that closes the underlying socket if I/O stalls.
  void arm_read_timeout(uint32_t seconds) {
    if (seconds == 0) {
      io_timer_.cancel();
      return;
    }
    io_timer_.expires_after(std::chrono::seconds(seconds));
    std::weak_ptr<TlsClientSession> weak_self = shared_from_this();
    io_timer_.async_wait([weak_self](const asio::error_code& ec) {
      if (ec == asio::error::operation_aborted) return;
      if (auto locked = weak_self.lock()) {
        locked->closed_ = true;
        asio::error_code close_ec;
        locked->stream_.lowest_layer().close(close_ec);
      }
    });
  }

  void cancel_read_timeout() { io_timer_.cancel(); }
  // Appends a framed wire buffer onto the strand-owned write queue and starts write_loop() if idle.
  // Enforces bounded frame-count (256) and byte (8 MiB) caps so slow readers cannot exhaust
  // server RAM; breaching either cap closes the socket immediately.
  // Must only be called on strand_.
  void queue_write_on_strand(std::vector<uint8_t> wire_frame) {
    if (closed_) return;
    if (write_queue_.size() >= kMaxWriteQueueFrames ||
        queued_bytes_ + wire_frame.size() > kMaxWriteQueueBytes) {
      closed_ = true;
      write_queue_.clear();
      queued_bytes_ = 0;
      asio::error_code ec;
      stream_.lowest_layer().close(ec);
      return;
    }
    queued_bytes_ += wire_frame.size();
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
      queued_bytes_ = (queued_bytes_ >= frame.size()) ? (queued_bytes_ - frame.size()) : 0;
      asio::error_code ec;
      co_await asio::async_write(stream_, asio::buffer(frame),
                                 asio::redirect_error(asio::use_awaitable, ec));
      if (ec) {
        closed_ = true;
        break;
      }
    }
    writing_ = false;
    flush_wait_timer_.cancel();
  }

  // Awaits delivery of any queued terminal response (e.g., ControlError on auth failure or
  // ControlAck on self-revoke) with a bounded 2s deadline so clients receive the error frame
  // cleanly instead of an abrupt EOF.
  asio::awaitable<void> flush_writes_before_close() {
    if (closed_ || (!writing_ && write_queue_.empty())) {
      co_return;
    }
    arm_read_timeout(2);
    while (!closed_ && (writing_ || !write_queue_.empty())) {
      flush_wait_timer_.expires_after(std::chrono::seconds(2));
      asio::error_code wait_ec;
      co_await flush_wait_timer_.async_wait(
          asio::redirect_error(asio::use_awaitable, wait_ec));
      if (wait_ec != asio::error::operation_aborted) {
        break;
      }
    }
    cancel_read_timeout();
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
          ProtocolErrorCode::AuthenticationFailed, "first frame must be Control login/guest", true,
          hdr.request_id);
      queue_write_on_strand(
          pack_wire_frame(err.track, err.msg_type, 0, err.payload, hdr.request_id));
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

      const std::string ip_key = remote_ip_.empty() ? "" : ("ip:" + remote_ip_);
      const std::string user_key = req.username().empty() ? "" : ("user:" + req.username());
      if (rate_limiter_ &&
          (rate_limiter_->is_blocked(ip_key, now) || rate_limiter_->is_blocked(user_key, now))) {
        const auto err = TrackIsolationRouter::make_error(
            ProtocolErrorCode::RateLimited, "too many failed authentication attempts", true,
            hdr.request_id);
        queue_write_on_strand(
            pack_wire_frame(err.track, err.msg_type, 0, err.payload, hdr.request_id));
        co_return false;
      }

      // Fast-path: single-use rotating session resume token (no Argon2id/TOTP replay needed).
      // Otherwise offload CPU-heavy Argon2id password verification off the I/O event loop thread.
      // GCC 12 C++20 coroutine safety: heap-box request arguments in `work` and materialize the
      // awaitable in a named local (`aw`) before `co_await` so no temporary is destroyed across
      // the suspension point.
      storage::StorageResult<auth::AuthenticatedPrincipal> auth_res =
          storage::StorageResult<auth::AuthenticatedPrincipal>::failure(
              ProtocolErrorCode::InternalError, "uninitialized");
      if (!req.session_resume_token().empty()) {
        auth_res = auth_svc_.authenticate_with_resume_token(
            req.username(), req.device_id(), req.session_resume_token(), now);
      } else if (auth_worker_pool_) {
        struct LoginWork {
          auth::AuthenticationService* svc;
          std::string username;
          std::string pwd;
          std::string totp;
          std::string dev_id;
          std::string dev_name;
          std::array<uint8_t, 32> sign_pub;
          std::array<uint8_t, 32> dh_pub;
          int64_t now;
        };
        auto work = std::make_shared<LoginWork>(LoginWork{
            &auth_svc_, req.username(), req.password_proof(), req.totp_code(),
            req.device_id(), req.device_name(), sign_pub, dh_pub, now});
        auto fn = [work]() {
          return work->svc->authenticate_user(work->username, work->pwd, work->totp,
                                              work->dev_id, work->dev_name, work->sign_pub,
                                              work->dh_pub, work->now);
        };
        auto aw = offload_to_worker_pool(*auth_worker_pool_, std::move(fn));
        auth_res = co_await std::move(aw);
      } else {
        auth_res = auth_svc_.authenticate_user(req.username(), req.password_proof(),
                                               req.totp_code(), req.device_id(),
                                               req.device_name(), sign_pub, dh_pub, now);
      }
      if (!auth_res.ok()) {
        if (rate_limiter_) {
          rate_limiter_->record_failure(ip_key, now);
          rate_limiter_->record_failure(user_key, now);
        }
        const auto err = TrackIsolationRouter::make_error(
            auth_res.status.code, auth_res.status.message, true, hdr.request_id);
        queue_write_on_strand(
            pack_wire_frame(err.track, err.msg_type, 0, err.payload, hdr.request_id));
        co_return false;
      }
      if (rate_limiter_) {
        rate_limiter_->record_success(user_key);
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
        const auto eff = pol.value->effective_audit_policy();
        resp.set_audit_policy_mode(
            std::string(shared::crypto::audit_policy_mode_to_string(eff.mode)));
        for (const auto& auditor : eff.auditors) {
          auto* info = resp.add_active_audit_auditors();
          info->set_auditor_id(auditor.auditor_id);
          info->set_tak_x25519_pub(auditor.public_key.data(), auditor.public_key.size());
        }
      }
      const auto& ckpt_pub = track_a_.checkpoint_public_key();
      resp.set_server_checkpoint_ed25519_pub(ckpt_pub.data(), ckpt_pub.size());
      if (const auto rots = store_.list_checkpoint_key_rotations(); rots.ok()) {
        for (const auto& cert : *rots.value) {
          auto* rpb = resp.add_checkpoint_key_rotations();
          rpb->set_key_version(cert.key_version);
          rpb->set_old_ed25519_pub(cert.old_ed25519_pub.data(), cert.old_ed25519_pub.size());
          rpb->set_new_ed25519_pub(cert.new_ed25519_pub.data(), cert.new_ed25519_pub.size());
          rpb->set_valid_from_ms(cert.valid_from_ms);
          rpb->set_signed_by_old_key(cert.signed_by_old_key.data(), cert.signed_by_old_key.size());
        }
      }
      resp.set_session_resume_token(
          auth_svc_.issue_resume_token(principal_.principal_id, principal_.device_id, now));
      std::string wire;
      resp.SerializeToString(&wire);
      queue_write_on_strand(pack_wire_frame(FrameTrack::Control, FrameMsgType::ControlLoginResponse,
                                            0, std::vector<uint8_t>(wire.begin(), wire.end()),
                                            hdr.request_id));

      // Register online device in RAM-only Track B relay with live push callback.
      // Captures `weak_ptr` so the Track B relay map never extends session lifetime past close.
      std::weak_ptr<TlsClientSession> weak_self = shared_from_this();
      registered_track_b_endpoint_ =
          track_b::DeviceEndpointKey{principal_.principal_id, principal_.device_id};
      (void)track_b_.register_online_device(
          *registered_track_b_endpoint_,
          [weak_self](FrameMsgType mt, const std::vector<uint8_t>& data) {
            if (auto locked = weak_self.lock()) {
              const uint16_t flags = (mt == FrameMsgType::TrackBShutdownWipe)
                                         ? static_cast<uint16_t>(FrameFlags::ShutdownWipe)
                                         : 0;
              locked->enqueue_push(FrameTrack::TrackB, mt, flags, data);
            }
          });
      // Register online session for Track A live push fan-out (evicting any stale duplicate
      // session bound to the exact same (user_id, device_id) so no zombie connection persists).
      if (registry_) {
        const auto duplicates =
            registry_->collect_for_device(principal_.principal_id, principal_.device_id, this);
        for (const auto& dup : duplicates) {
          dup->force_disconnect();
        }
        registry_->add(principal_.principal_id, principal_.device_id, weak_self);
        registered_in_online_registry_ = true;
      }
      co_return true;
    }

    // Guest lease onboarding: rate-limited per remote IP, never registered in Track B,
    // and bound to a zero-grace-period expiry timer (`arm_guest_expiry_timer`).
    if (hdr.msg_type == FrameMsgType::ControlGuestLeaseRequest) {
      const std::string ip_key = remote_ip_.empty() ? "" : ("guest_ip:" + remote_ip_);
      if ((rate_limiter_ && rate_limiter_->is_blocked(ip_key, now)) ||
          (aux_rate_limiter_ && !ip_key.empty() && !aux_rate_limiter_->allow(ip_key, now))) {
        const auto err = TrackIsolationRouter::make_error(
            ProtocolErrorCode::RateLimited, "too many guest lease requests", true, hdr.request_id);
        queue_write_on_strand(
            pack_wire_frame(err.track, err.msg_type, 0, err.payload, hdr.request_id));
        co_return false;
      }
      teleneko::proto::control::GuestLeaseRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        co_return false;
      }
      std::array<uint8_t, 32> eph_pub{};
      if (req.ephemeral_ed25519_pub().size() == 32) {
        std::copy_n(reinterpret_cast<const uint8_t*>(req.ephemeral_ed25519_pub().data()), 32,
                    eph_pub.begin());
      }
      std::optional<std::array<uint8_t, 32>> eph_x25519_pub;
      if (req.ephemeral_x25519_pub().size() == 32) {
        std::array<uint8_t, 32> xpub{};
        std::copy_n(reinterpret_cast<const uint8_t*>(req.ephemeral_x25519_pub().data()), 32,
                    xpub.begin());
        eph_x25519_pub = xpub;
      }
      const auto lease_res =
          auth_svc_.issue_guest_lease(req.display_name(), eph_pub, now, eph_x25519_pub);
      if (!lease_res.ok()) {
        if (rate_limiter_) {
          rate_limiter_->record_failure(ip_key, now);
        }
        const auto err = TrackIsolationRouter::make_error(
            lease_res.status.code, lease_res.status.message, true, hdr.request_id);
        queue_write_on_strand(
            pack_wire_frame(err.track, err.msg_type, 0, err.payload, hdr.request_id));
        co_return false;
      }
      principal_ = auth::AuthenticatedPrincipal{lease_res.value->guest_id, {}, true};
      guest_expires_at_ms_ = lease_res.value->expires_at_ms;
      const auto pol = store_.get_policy();
      teleneko::proto::control::GuestLeaseResponse resp;
      resp.set_guest_id(lease_res.value->guest_id);
      resp.set_expires_at_ms(lease_res.value->expires_at_ms);
      if (pol.ok()) {
        resp.set_active_audit_key_version(pol.value->active_audit_key_version);
        resp.set_active_tak_x25519_pub(pol.value->active_tak_pub.data(),
                                       pol.value->active_tak_pub.size());
        const auto eff = pol.value->effective_audit_policy();
        resp.set_audit_policy_mode(
            std::string(shared::crypto::audit_policy_mode_to_string(eff.mode)));
        for (const auto& auditor : eff.auditors) {
          auto* info = resp.add_active_audit_auditors();
          info->set_auditor_id(auditor.auditor_id);
          info->set_tak_x25519_pub(auditor.public_key.data(), auditor.public_key.size());
        }
      }
      std::string wire;
      resp.SerializeToString(&wire);
      queue_write_on_strand(
          pack_wire_frame(FrameTrack::Control, FrameMsgType::ControlGuestLeaseResponse, 0,
                          std::vector<uint8_t>(wire.begin(), wire.end()), hdr.request_id));
      if (registry_) {
        registry_->add(principal_.principal_id, principal_.device_id, shared_from_this());
        registered_in_online_registry_ = true;
      }
      arm_guest_expiry_timer(guest_expires_at_ms_ - now);
      co_return true;
    }

    // Invite-based account registration: validates 32-byte Ed25519/X25519 device keys,
    // offloads Argon2id hashing to `auth_worker_pool_` (with named-local awaitable for
    // GCC 12 coroutine lifetime safety), records audit trail, and registers online relays.
    if (hdr.msg_type == FrameMsgType::ControlRegisterRequest) {
      teleneko::proto::control::RegisterWithInviteRequest req;
      if (!req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
        co_return false;
      }
      if (req.device_sign_ed25519_pub().size() != 32 || req.device_dh_x25519_pub().size() != 32) {
        const auto err = TrackIsolationRouter::make_error(
            ProtocolErrorCode::InvalidSignature,
            "registration requires 32-byte Ed25519 and X25519 device public keys",
            true, hdr.request_id);
        queue_write_on_strand(
            pack_wire_frame(err.track, err.msg_type, 0, err.payload, hdr.request_id));
        co_return false;
      }

      const std::string ip_key = remote_ip_.empty() ? "" : ("ip:" + remote_ip_);
      const std::string user_key = req.username().empty() ? "" : ("reg:" + req.username());
      if (rate_limiter_ &&
          (rate_limiter_->is_blocked(ip_key, now) || rate_limiter_->is_blocked(user_key, now))) {
        const auto err = TrackIsolationRouter::make_error(
            ProtocolErrorCode::RateLimited, "too many failed registration attempts", true,
            hdr.request_id);
        queue_write_on_strand(
            pack_wire_frame(err.track, err.msg_type, 0, err.payload, hdr.request_id));
        co_return false;
      }

      std::array<uint8_t, 32> sign_pub{};
      std::array<uint8_t, 32> dh_pub{};
      std::copy_n(reinterpret_cast<const uint8_t*>(req.device_sign_ed25519_pub().data()), 32,
                  sign_pub.begin());
      std::copy_n(reinterpret_cast<const uint8_t*>(req.device_dh_x25519_pub().data()), 32,
                  dh_pub.begin());

      std::string consumed_invite_id;
      storage::StorageResult<auth::AuthenticatedPrincipal> reg_res =
          storage::StorageResult<auth::AuthenticatedPrincipal>::failure(
              ProtocolErrorCode::InternalError, "uninitialized");
      if (auth_worker_pool_) {
        struct RegisterWork {
          auth::AuthenticationService* svc;
          std::string invite;
          std::string username;
          std::string pwd;
          std::string dev_name;
          std::array<uint8_t, 32> sign_pub;
          std::array<uint8_t, 32> dh_pub;
          int64_t now;
        };
        auto work = std::make_shared<RegisterWork>(RegisterWork{
            &auth_svc_, req.invite_token(), req.username(), req.password_proof(),
            req.device_name(), sign_pub, dh_pub, now});
        auto fn = [work]() {
          std::string cid;
          auto r = work->svc->register_user_with_invite(
              work->invite, work->username, work->pwd, work->dev_name, work->sign_pub,
              work->dh_pub, work->now, &cid);
          return std::make_pair(std::move(r), std::move(cid));
        };
        auto aw = offload_to_worker_pool(*auth_worker_pool_, std::move(fn));
        auto pair_res = co_await std::move(aw);
        reg_res = std::move(pair_res.first);
        consumed_invite_id = std::move(pair_res.second);
      } else {
        reg_res = auth_svc_.register_user_with_invite(
            req.invite_token(), req.username(), req.password_proof(), req.device_name(), sign_pub,
            dh_pub, now, &consumed_invite_id);
      }
      if (!reg_res.ok()) {
        if (rate_limiter_) {
          rate_limiter_->record_failure(ip_key, now);
          rate_limiter_->record_failure(user_key, now);
        }
        const auto err = TrackIsolationRouter::make_error(
            reg_res.status.code, reg_res.status.message, true, hdr.request_id);
        queue_write_on_strand(
            pack_wire_frame(err.track, err.msg_type, 0, err.payload, hdr.request_id));
        co_return false;
      }
      if (rate_limiter_) {
        rate_limiter_->record_success(user_key);
      }

      principal_ = *reg_res.value;
      if (auto audit_st = track_a_.record_audit_event(
              principal_.principal_id, "user", "USER_REGISTERED_WITH_INVITE",
              std::nullopt, consumed_invite_id,
              "{\"username\":\"" + req.username() + "\"}", now);
          !audit_st.ok()) {
        std::fprintf(stderr,
                     "[teleneko][warn] failed to record USER_REGISTERED_WITH_INVITE audit event: %s\n",
                     audit_st.message.c_str());
      }

      const auto pol = store_.get_policy();
      teleneko::proto::control::RegisterWithInviteResponse resp;
      resp.set_user_id(principal_.principal_id);
      resp.set_device_id(principal_.device_id);
      if (pol.ok()) {
        resp.set_active_audit_key_version(pol.value->active_audit_key_version);
        resp.set_active_tak_x25519_pub(pol.value->active_tak_pub.data(),
                                       pol.value->active_tak_pub.size());
        const auto eff = pol.value->effective_audit_policy();
        resp.set_audit_policy_mode(
            std::string(shared::crypto::audit_policy_mode_to_string(eff.mode)));
        for (const auto& auditor : eff.auditors) {
          auto* info = resp.add_active_audit_auditors();
          info->set_auditor_id(auditor.auditor_id);
          info->set_tak_x25519_pub(auditor.public_key.data(), auditor.public_key.size());
        }
      }
      const auto& ckpt_pub = track_a_.checkpoint_public_key();
      resp.set_server_checkpoint_ed25519_pub(ckpt_pub.data(), ckpt_pub.size());
      if (const auto rots = store_.list_checkpoint_key_rotations(); rots.ok()) {
        for (const auto& cert : *rots.value) {
          auto* rpb = resp.add_checkpoint_key_rotations();
          rpb->set_key_version(cert.key_version);
          rpb->set_old_ed25519_pub(cert.old_ed25519_pub.data(), cert.old_ed25519_pub.size());
          rpb->set_new_ed25519_pub(cert.new_ed25519_pub.data(), cert.new_ed25519_pub.size());
          rpb->set_valid_from_ms(cert.valid_from_ms);
          rpb->set_signed_by_old_key(cert.signed_by_old_key.data(), cert.signed_by_old_key.size());
        }
      }
      resp.set_session_resume_token(
          auth_svc_.issue_resume_token(principal_.principal_id, principal_.device_id, now));
      std::string wire;
      resp.SerializeToString(&wire);
      queue_write_on_strand(pack_wire_frame(
          FrameTrack::Control, FrameMsgType::ControlRegisterResponse, 0,
          std::vector<uint8_t>(wire.begin(), wire.end()), hdr.request_id));

      std::weak_ptr<TlsClientSession> weak_self = shared_from_this();
      registered_track_b_endpoint_ =
          track_b::DeviceEndpointKey{principal_.principal_id, principal_.device_id};
      (void)track_b_.register_online_device(
          *registered_track_b_endpoint_,
          [weak_self](FrameMsgType mt, const std::vector<uint8_t>& data) {
            if (auto locked = weak_self.lock()) {
              const uint16_t flags = (mt == FrameMsgType::TrackBShutdownWipe)
                                         ? static_cast<uint16_t>(FrameFlags::ShutdownWipe)
                                         : 0;
              locked->enqueue_push(FrameTrack::TrackB, mt, flags, data);
            }
          });
      if (registry_) {
        registry_->add(principal_.principal_id, principal_.device_id, weak_self);
        registered_in_online_registry_ = true;
      }
      co_return true;
    }

    co_return false;
  }

  // Main session coroutine: TLS 1.3 handshake -> Control auth -> frame dispatch loop -> Track B cleanup.
  asio::awaitable<void> run() {
    asio::error_code ec;
    // 1. Complete mandatory TLS 1.3 server handshake + initial Control auth within auth_timeout_sec_.
    arm_read_timeout(auth_timeout_sec_);
    co_await stream_.async_handshake(asio::ssl::stream_base::server,
                                     asio::redirect_error(asio::use_awaitable, ec));
    if (ec) {
      cancel_read_timeout();
      co_return;
    }

    // 2. Authenticate principal, then enter main binary frame read/dispatch loop.
    if (co_await perform_authentication()) {
      cancel_read_timeout();
      while (!closed_) {
        BinaryFrameHeader hdr;
        std::vector<uint8_t> payload;
        arm_read_timeout(idle_timeout_sec_);
        const bool ok = co_await read_frame(hdr, payload);
        cancel_read_timeout();
        if (!ok) {
          break;
        }
        const int64_t dispatch_now_ms = now_utc_ms();
        // Enforce hard zero-grace-period eviction for expired guest leases.
        if (is_guest_expired_on_strand(dispatch_now_ms)) {
          const auto err = TrackIsolationRouter::make_error(
              ProtocolErrorCode::GuestLeaseExpired, "guest lease expired", true, hdr.request_id);
          queue_write_on_strand(
              pack_wire_frame(err.track, err.msg_type, 0, err.payload, hdr.request_id));
          break;
        }
        // BD-1: Re-verify active user status & unrevoked device on every dispatched frame so
        // offline CLI `user set-status --status disabled` or `device revoke` takes effect immediately.
        if (!principal_.is_guest && !principal_.principal_id.empty()) {
          const auto user_chk = store_.find_user_by_id(principal_.principal_id);
          if (!user_chk.ok() || user_chk.value->status != "active") {
            auth_svc_.revoke_resume_tokens_for_user(principal_.principal_id);
            const auto err = TrackIsolationRouter::make_error(
                ProtocolErrorCode::Forbidden, "user account disabled or locked", true,
                hdr.request_id);
            queue_write_on_strand(
                pack_wire_frame(err.track, err.msg_type, 0, err.payload, hdr.request_id));
            break;
          }
          if (!principal_.device_id.empty()) {
            const auto active_devs = store_.list_active_devices(principal_.principal_id);
            bool dev_still_active = false;
            if (active_devs.ok()) {
              for (const auto& d : *active_devs.value) {
                if (d.device_id == principal_.device_id) {
                  dev_still_active = true;
                  break;
                }
              }
            }
            if (!dev_still_active) {
              auth_svc_.revoke_resume_tokens_for_device(principal_.device_id);
              const auto err = TrackIsolationRouter::make_error(
                  ProtocolErrorCode::DeviceRevoked, "device has been revoked", true,
                  hdr.request_id);
              queue_write_on_strand(
                  pack_wire_frame(err.track, err.msg_type, 0, err.payload, hdr.request_id));
              break;
            }
          }
        }
        // Enforce per-principal burst rate limit on Track A message sends and emoji reactions.
        if (msg_rate_limiter_ &&
            (hdr.msg_type == FrameMsgType::TrackASendMessage ||
             hdr.msg_type == FrameMsgType::TrackAToggleReaction) &&
            !msg_rate_limiter_->allow(principal_.principal_id, dispatch_now_ms)) {
          const auto err = TrackIsolationRouter::make_error(
              ProtocolErrorCode::RateLimited, "message rate limit exceeded", false,
              hdr.request_id);
          queue_write_on_strand(
              pack_wire_frame(err.track, err.msg_type, 0, err.payload, hdr.request_id));
          continue;
        }
        // Enforce secondary burst cap on high-bandwidth/directory frames (Track B relay,
        // CAS media chunk uploads/downloads, and directory lookups) to bound server resource usage.
        if (aux_rate_limiter_ &&
            (hdr.msg_type == FrameMsgType::TrackBRatchetMessage ||
             hdr.msg_type == FrameMsgType::TrackBEphemeralMediaChunk ||
             hdr.msg_type == FrameMsgType::TrackAMediaUploadChunk ||
             hdr.msg_type == FrameMsgType::TrackAMediaDownloadRequest ||
             hdr.msg_type == FrameMsgType::ControlLookupUserDevices ||
             hdr.msg_type == FrameMsgType::ControlSearchUsers) &&
            !aux_rate_limiter_->allow(principal_.principal_id, dispatch_now_ms)) {
          const auto err = TrackIsolationRouter::make_error(
              ProtocolErrorCode::RateLimited, "auxiliary frame rate limit exceeded", false,
              hdr.request_id);
          queue_write_on_strand(
              pack_wire_frame(err.track, err.msg_type, 0, err.payload, hdr.request_id));
          continue;
        }

        // Offload CPU-heavy ControlChangePassword (2x Argon2id) onto auth_worker_pool_ so
        // password changes never stall the Asio I/O loop, and force-disconnect other sessions.
        // Uses heap-boxed `ChangePwWork` and a named awaitable local for GCC 12 coroutine safety.
        if (hdr.track == FrameTrack::Control &&
            hdr.msg_type == FrameMsgType::ControlChangePassword) {
          if (principal_.is_guest) {
            const auto err = TrackIsolationRouter::make_error(
                ProtocolErrorCode::Forbidden, "password change requires registered user", false,
                hdr.request_id);
            queue_write_on_strand(
                pack_wire_frame(err.track, err.msg_type, 0, err.payload, hdr.request_id));
            continue;
          }
          teleneko::proto::control::ChangePasswordRequest cp_req;
          if (!cp_req.ParseFromArray(payload.data(), static_cast<int>(payload.size()))) {
            const auto err = TrackIsolationRouter::make_error(
                ProtocolErrorCode::BadFrameHeader, "malformed ChangePasswordRequest", false,
                hdr.request_id);
            queue_write_on_strand(
                pack_wire_frame(err.track, err.msg_type, 0, err.payload, hdr.request_id));
            continue;
          }
          storage::StorageStatus cp_st =
              storage::StorageStatus::error(ProtocolErrorCode::InternalError, "uninitialized");
          if (auth_worker_pool_) {
            struct ChangePwWork {
              auth::AuthenticationService* svc;
              std::string uid;
              std::string cur_pw;
              std::string new_pw;
              std::string totp;
              int64_t now;
            };
            auto work = std::make_shared<ChangePwWork>(ChangePwWork{
                &auth_svc_, principal_.principal_id, cp_req.current_password_proof(),
                cp_req.new_password_proof(), cp_req.totp_code(), dispatch_now_ms});
            auto aw = offload_to_worker_pool(*auth_worker_pool_, [work]() {
              return work->svc->change_user_password(
                  work->uid, work->cur_pw, work->new_pw, work->totp, work->now);
            });
            cp_st = co_await std::move(aw);
          } else {
            cp_st = auth_svc_.change_user_password(
                principal_.principal_id, cp_req.current_password_proof(),
                cp_req.new_password_proof(), cp_req.totp_code(), dispatch_now_ms);
          }
          if (!cp_st.ok()) {
            const auto err = TrackIsolationRouter::make_error(
                cp_st.code, cp_st.message, false, hdr.request_id);
            queue_write_on_strand(
                pack_wire_frame(err.track, err.msg_type, 0, err.payload, hdr.request_id));
            continue;
          }
          if (auto audit_st = track_a_.record_audit_event(
                  principal_.principal_id, "user", "USER_PASSWORD_CHANGED",
                  std::nullopt, principal_.principal_id, "{}", dispatch_now_ms);
              !audit_st.ok()) {
            std::fprintf(stderr,
                         "[teleneko][warn] failed to record USER_PASSWORD_CHANGED audit event: %s\n",
                         audit_st.message.c_str());
          }
          // Kick all other live sessions belonging to this account after password rotation.
          if (registry_) {
            const auto others =
                registry_->collect_for_user_excluding(principal_.principal_id, this);
            for (const auto& peer_sess : others) {
              peer_sess->force_disconnect();
            }
          }
          teleneko::proto::control::ChangePasswordResponse cp_resp;
          cp_resp.set_user_id(principal_.principal_id);
          cp_resp.set_updated_at_ms(dispatch_now_ms);
          std::string cp_wire;
          cp_resp.SerializeToString(&cp_wire);
          queue_write_on_strand(pack_wire_frame(
              FrameTrack::Control, FrameMsgType::ControlChangePassword, 0,
              std::vector<uint8_t>(cp_wire.begin(), cp_wire.end()), hdr.request_id));
          continue;
        }

        const auto resp = router_.dispatch(principal_, hdr, payload, dispatch_now_ms);
        if (resp.has_response) {
          queue_write_on_strand(
              pack_wire_frame(resp.track, resp.msg_type, 0, resp.payload, hdr.request_id));
        }
        if (resp.should_disconnect) {
          break;
        }
      }
    }
    cancel_read_timeout();
    guest_expiry_timer_.cancel();

    // Flush any queued terminal ControlError / ControlAck frame before closing the TLS stream.
    co_await flush_writes_before_close();

    // Cleanup: immediately unregister from Track A online registry and RAM-only Track B relay.
    if (registered_in_online_registry_ && registry_) {
      registry_->remove(this);
      registered_in_online_registry_ = false;
    }
    if (registered_track_b_endpoint_.has_value()) {
      track_b_.unregister_online_device(*registered_track_b_endpoint_);
      registered_track_b_endpoint_.reset();
    }
    closed_ = true;
    stream_.lowest_layer().close(ec);
  }

  asio::strand<asio::any_io_executor> strand_;
  asio::ssl::stream<asio::ip::tcp::socket> stream_;
  asio::steady_timer io_timer_;
  asio::steady_timer flush_wait_timer_;
  asio::steady_timer guest_expiry_timer_;
  storage::ITrackAStore& store_;
  auth::AuthenticationService& auth_svc_;
  track_a::TrackAChatService& track_a_;
  track_b::RamOnlyFrameForwarder& track_b_;
  TrackIsolationRouter& router_;
  std::shared_ptr<OnlineSessionRegistry> registry_;
  std::shared_ptr<AuthRateLimiter> rate_limiter_;
  std::shared_ptr<PrincipalMessageRateLimiter> msg_rate_limiter_;
  std::shared_ptr<PrincipalMessageRateLimiter> aux_rate_limiter_;
  std::shared_ptr<PerIpConnectionTracker> per_ip_tracker_;
  std::shared_ptr<std::atomic<size_t>> active_connections_;
  std::shared_ptr<asio::thread_pool> auth_worker_pool_;
  uint32_t auth_timeout_sec_ = 15;
  uint32_t idle_timeout_sec_ = 300;
  std::string remote_ip_;

  auth::AuthenticatedPrincipal principal_;
  int64_t guest_expires_at_ms_ = 0;
  std::optional<track_b::DeviceEndpointKey> registered_track_b_endpoint_;
  bool registered_in_online_registry_ = false;
  std::deque<std::vector<uint8_t>> write_queue_;
  size_t queued_bytes_ = 0;
  bool writing_ = false;
  bool closed_ = false;
};

}  // namespace

// Configures the OpenSSL server SSL_CTX with mandatory TLS 1.3 minimum protocol version,
// disabled legacy protocol fallbacks, zero TLS session tickets, and disabled server-side
// resumption cache for strict transport forward secrecy.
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
  // Disable TLS 1.3 session tickets & server-side resumption cache so every session
  // executes a fresh ephemeral ECDHE key exchange (strict transport forward secrecy).
  SSL_CTX_set_options(ctx.native_handle(), SSL_OP_NO_TICKET);
  SSL_CTX_set_num_tickets(ctx.native_handle(), 0);
  SSL_CTX_set_session_cache_mode(ctx.native_handle(), SSL_SESS_CACHE_OFF);

  if (!cfg.cert_chain_pem_path.empty()) {
    ctx.use_certificate_chain_file(cfg.cert_chain_pem_path);
  }
  if (!cfg.private_key_pem_path.empty()) {
    ctx.use_private_key_file(cfg.private_key_pem_path, asio::ssl::context::pem);
  }
  return ctx;
}

// Wires TLS 1.3 context, TCP acceptor, rate limiters, bounded auth worker pool, and
// all TrackIsolationRouter online push / disconnect / presence callbacks.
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
      router_(router),
      session_registry_(std::make_shared<OnlineSessionRegistry>()),
      message_rate_limiter_(
          std::make_shared<PrincipalMessageRateLimiter>(cfg.max_messages_per_minute)),
      aux_frame_rate_limiter_(std::make_shared<PrincipalMessageRateLimiter>(
          cfg.max_messages_per_minute == 0 ? 0U : std::max<uint32_t>(600U, cfg.max_messages_per_minute * 10U))),
      per_ip_conn_tracker_(std::make_shared<PerIpConnectionTracker>(cfg.max_connections_per_ip)),
      active_connections_(std::make_shared<std::atomic<size_t>>(0)),
      auth_rate_limiter_(std::make_shared<AuthRateLimiter>(cfg.auth_rate_limit)),
      auth_worker_pool_(std::make_shared<asio::thread_pool>(
          std::max<size_t>(1U, static_cast<size_t>(cfg.auth_worker_threads)))),
      auth_timeout_sec_(cfg.auth_timeout_sec),
      idle_timeout_sec_(cfg.idle_timeout_sec),
      max_connections_(cfg.max_connections) {
  auto reg = std::static_pointer_cast<OnlineSessionRegistry>(session_registry_);
  router_.set_track_a_push_fanout(
      [&store = store_, reg](std::string_view chat_id,
                             std::string_view exclude_principal_id,
                             std::string_view exclude_device_id,
                             FrameMsgType msg_type,
                             const std::vector<uint8_t>& payload) {
        const auto members_res = store.list_active_chat_members(chat_id);
        if (!members_res.ok()) {
          return;
        }
        std::unordered_set<std::string> allowed;
        allowed.reserve(members_res.value->size());
        for (const auto& m : *members_res.value) {
          allowed.insert(m.principal_id);
        }
        const auto targets = reg->collect_for_principals(
            allowed, exclude_principal_id, exclude_device_id);
        for (const auto& target : targets) {
          target->enqueue_push(FrameTrack::TrackA, msg_type, 0, payload);
        }
      });
  router_.set_auth_service(&auth_svc_);
  router_.set_device_disconnect_callback(
      [reg](std::string_view user_id, std::string_view device_id) {
        const auto targets = reg->collect_for_device(user_id, device_id);
        for (const auto& target : targets) {
          target->force_disconnect();
        }
      });
  router_.set_device_online_check_callback(
      [reg](std::string_view user_id, std::string_view device_id) -> bool {
        return !reg->collect_for_device(user_id, device_id).empty();
      });
  router_.set_presence_callbacks(
      [reg](std::string_view user_id, std::string_view status) {
        reg->set_presence(user_id, status);
      },
      [reg](std::string_view user_id) -> std::string {
        return reg->query_presence(user_id);
      });
  router_.set_same_user_other_devices_push_callback(
      [reg](std::string_view principal_id,
            std::string_view exclude_device_id,
            FrameMsgType msg_type,
            const std::vector<uint8_t>& payload) {
        std::unordered_set<std::string> self_only{std::string(principal_id)};
        const auto targets =
            reg->collect_for_principals(self_only, principal_id, exclude_device_id);
        for (const auto& target : targets) {
          target->enqueue_push(FrameTrack::TrackA, msg_type, 0, payload);
        }
      });
  router_.set_control_device_push_callback(
      [reg](std::string_view user_id,
            std::string_view target_device_id,
            FrameMsgType msg_type,
            const std::vector<uint8_t>& payload) -> bool {
        const auto targets = reg->collect_for_device(user_id, target_device_id);
        if (targets.empty()) return false;
        for (const auto& target : targets) {
          target->enqueue_push(FrameTrack::Control, msg_type, 0, payload);
        }
        return true;
      });
}

void TlsFrameGateway::start() {
  if (running_) return;
  running_ = true;
  asio::co_spawn(io_ctx_, accept_loop(), asio::detached);
}

TlsFrameGateway::~TlsFrameGateway() {
  stop();
  if (auth_worker_pool_) {
    auth_worker_pool_->join();
  }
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

size_t TlsFrameGateway::active_connection_count() const noexcept {
  return active_connections_ ? active_connections_->load(std::memory_order_relaxed) : 0;
}

// Immediately revokes resume tokens and force-disconnects matching live sessions
// (scoped by `(user_id, device_id)`, all sessions of `user_id`, or device across users).
size_t TlsFrameGateway::invalidate_sessions(std::string_view user_id, std::string_view device_id) {
  if (!device_id.empty()) {
    auth_svc_.revoke_resume_tokens_for_device(device_id);
  } else if (!user_id.empty()) {
    auth_svc_.revoke_resume_tokens_for_user(user_id);
  }
  auto reg = std::static_pointer_cast<OnlineSessionRegistry>(session_registry_);
  if (!reg) {
    return 0U;
  }
  std::vector<std::shared_ptr<TlsClientSession>> targets;
  if (!device_id.empty() && !user_id.empty()) {
    targets = reg->collect_for_device(user_id, device_id);
  } else if (!user_id.empty()) {
    targets = reg->collect_for_user_excluding(user_id, nullptr);
  } else if (!device_id.empty()) {
    const auto all_users = store_.list_users(10000U);
    if (all_users.ok()) {
      for (const auto& u : *all_users.value) {
        auto matched = reg->collect_for_device(u.user_id, device_id);
        targets.insert(targets.end(), matched.begin(), matched.end());
      }
    }
  }
  for (const auto& sess : targets) {
    sess->force_disconnect();
  }
  return targets.size();
}

// Asynchronous accept loop: enforces global `max_connections_` and per-IP caps BEFORE
// starting TLS handshakes to mitigate Slowloris/FD exhaustion, enables TCP_NODELAY for
// low-latency interactive framing, and spawns each `TlsClientSession` on its own strand.
asio::awaitable<void> TlsFrameGateway::accept_loop() {
  while (running_) {
    asio::error_code ec;
    asio::ip::tcp::socket sock = co_await acceptor_.async_accept(
        asio::redirect_error(asio::use_awaitable, ec));
    if (ec) {
      break;
    }
    // Enforce global and per-IP concurrent connection caps before TLS handshake.
    const size_t prev = active_connections_->fetch_add(1, std::memory_order_relaxed);
    if (max_connections_ > 0 && prev >= max_connections_) {
      active_connections_->fetch_sub(1, std::memory_order_relaxed);
      asio::error_code close_ec;
      sock.close(close_ec);
      continue;
    }
    asio::error_code ep_ec;
    const auto ep = sock.remote_endpoint(ep_ec);
    const std::string remote_ip = ep_ec ? std::string{} : ep.address().to_string();
    auto ip_tracker = std::static_pointer_cast<PerIpConnectionTracker>(per_ip_conn_tracker_);
    if (!ip_tracker->try_acquire(remote_ip)) {
      active_connections_->fetch_sub(1, std::memory_order_relaxed);
      asio::error_code close_ec;
      sock.close(close_ec);
      continue;
    }
    asio::error_code nodelay_ec;
    sock.set_option(asio::ip::tcp::no_delay(true), nodelay_ec);
    auto reg = std::static_pointer_cast<OnlineSessionRegistry>(session_registry_);
    auto msg_rl = std::static_pointer_cast<PrincipalMessageRateLimiter>(message_rate_limiter_);
    auto aux_rl = std::static_pointer_cast<PrincipalMessageRateLimiter>(aux_frame_rate_limiter_);
    auto session = std::make_shared<TlsClientSession>(
        std::move(sock), ssl_ctx_, store_, auth_svc_, track_a_, track_b_, router_, std::move(reg),
        auth_rate_limiter_, std::move(msg_rl), std::move(aux_rl), std::move(ip_tracker), remote_ip,
        active_connections_, auth_worker_pool_, auth_timeout_sec_, idle_timeout_sec_);
    session->start();
  }
  co_return;
}

}  // namespace teleneko::server::network

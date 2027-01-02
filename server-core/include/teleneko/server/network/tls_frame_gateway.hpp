/**
 * @file tls_frame_gateway.hpp
 * @brief Standalone Asio C++20 coroutine TLS 1.3 binary frame gateway.
 *
 * Architectural role:
 *   Primary binary protocol ingress for `teleneko-server` (`teleneko_server_network`).
 *   Accepts TLS 1.3-only client connections (no session tickets/resumption), enforces
 *   per-IP and global connection caps plus auth/idle deadlines, offloads CPU-intensive
 *   Argon2id login/registration onto a bounded `asio::thread_pool` so I/O stays
 *   responsive, registers live Track B device push callbacks serialized on per-session
 *   strands, and dispatches decoded frames through `TrackIsolationRouter`.
 *
 * Thread-safety:
 *   `start()` and `stop()` must be coordinated with the `asio::io_context` lifecycle.
 *   `active_connection_count()` is lock-free (`std::atomic`). `invalidate_sessions()`
 *   is thread-safe and may be invoked from the control-plane HTTP admin handler (`BD-1`).
 */
#pragma once

#include <asio.hpp>
#include <asio/ssl.hpp>
#include <atomic>
#include <cstdint>
#include <memory>
#include <string>

#include "teleneko/server/auth/authentication_service.hpp"
#include "teleneko/server/network/auth_rate_limiter.hpp"
#include "teleneko/server/network/track_isolation_router.hpp"
#include "teleneko/server/storage/repository_interfaces.hpp"
#include "teleneko/server/track_b/ram_only_frame_forwarder.hpp"

namespace teleneko::server::network {

/**
 * @brief Network and TLS certificate configuration for `TlsFrameGateway`.
 */
struct TlsGatewayConfig {
  std::string bind_address = "127.0.0.1";  ///< Local IP address to bind the TLS listener.
  uint16_t port = 0;                       ///< Listening TCP port; `0` requests an OS-assigned ephemeral port (ideal for tests).
  std::string cert_chain_pem_path;         ///< Filesystem path to the PEM-encoded server certificate chain.
  std::string private_key_pem_path;        ///< Filesystem path to the PEM-encoded server private key.
  uint32_t auth_timeout_sec = 15;          ///< Max seconds for TLS handshake + initial Control auth (anti-Slowloris).
  uint32_t idle_timeout_sec = 300;         ///< Max idle read seconds on an authenticated stream (0 disables).
  uint32_t max_connections = 4096;         ///< Max simultaneous active TCP/TLS sessions (`0` = unlimited).
  uint32_t max_connections_per_ip = 64;    ///< Max simultaneous active sessions from one IP (`0` = unlimited).
  uint32_t max_messages_per_minute = 120;  ///< Sliding 60s per-principal cap on sends/reactions (`0` = unlimited).
  uint32_t auth_worker_threads = 2;        ///< Bounded worker threads for offloading CPU-heavy Argon2id login/registration.
  AuthRateLimitConfig auth_rate_limit{};   ///< Sliding-window login/TOTP failure rate-limit thresholds.
};

/**
 * @brief Configures an OpenSSL 3.x TLS 1.3-only server SSL context.
 *
 * Explicitly sets `SSL_CTX_set_min_proto_version(TLS1_3_VERSION)` and disables
 * TLS 1.2 and older protocol versions.
 *
 * @param cfg  Gateway configuration supplying certificate chain and private key paths.
 * @return Configured `asio::ssl::context` ready for server handshakes.
 * @throws std::runtime_error If certificate/key loading or TLS 1.3 enforcement fails.
 */
asio::ssl::context create_tls13_server_context(const TlsGatewayConfig& cfg);

/**
 * @brief Standalone Asio C++20 coroutine TLS 1.3 binary frame gateway.
 *
 * Responsibilities:
 * - Mandatory TLS 1.3 handshake via `create_tls13_server_context()`.
 * - Initial `ControlLoginRequest` or `ControlGuestLeaseRequest` authentication
 *   before any Track A or Track B traffic is permitted.
 * - Live Track B device registration with per-connection `asio::strand` serialization
 *   for async push delivery (preventing concurrent `async_write` interleaving).
 * - Dual-track frame dispatch via `TrackIsolationRouter`.
 * - Graceful `stop()` that triggers `RamOnlyFrameForwarder::broadcast_shutdown_wipe()` to
 *   broadcast `TrackBShutdownWipe` and zeroize RAM-only Track B state.
 */
class TlsFrameGateway {
 public:
  /**
   * @brief Constructs the TLS gateway, initializes the TLS 1.3 context, and binds the acceptor.
   *
   * @param io_ctx    Asio execution context driving accept and session coroutines.
   * @param cfg       Bind endpoint and TLS certificate/key paths.
   * @param store     Track A persistent storage repository (must outlive gateway).
   * @param auth_svc  Authentication service for login and guest lease requests.
   * @param track_a   Track A chat service.
   * @param track_b   RAM-only Track B frame forwarder.
   * @param router    Dual-track isolation router.
   */
  TlsFrameGateway(asio::io_context& io_ctx,
                  const TlsGatewayConfig& cfg,
                  storage::ITrackAStore& store,
                  auth::AuthenticationService& auth_svc,
                  track_a::TrackAChatService& track_a,
                  track_b::RamOnlyFrameForwarder& track_b,
                  TrackIsolationRouter& router);

  /**
   * @brief Joins the bounded authentication worker pool cleanly on destruction.
   */
  ~TlsFrameGateway();

  /**
   * @brief Starts the asynchronous TLS accept loop (idempotent if already running).
   */
  void start();

  /**
   * @brief Stops accepting new connections and triggers Track B shutdown-wipe broadcast.
   */
  void stop();

  /**
   * @brief Returns the actual local TCP port bound by the TLS acceptor.
   *
   * @return Bound TCP port number in host byte order.
   */
  uint16_t bound_port() const;

  /**
   * @brief Returns the current number of active TCP/TLS client sessions.
   */
  size_t active_connection_count() const noexcept;

  /**
   * @brief Immediately invalidates resume tokens and forcefully disconnects active TLS sessions
   *        matching @p user_id and/or @p device_id (`BD-1`).
   * @return Number of active live TLS sessions signaled to disconnect.
   */
  size_t invalidate_sessions(std::string_view user_id, std::string_view device_id = {});

 private:
  /**
   * @brief Coroutine loop accepting TCP connections and spawning per-session TLS coroutines.
   */
  asio::awaitable<void> accept_loop();

  asio::io_context& io_ctx_;               ///< Execution context for async I/O.
  asio::ssl::context ssl_ctx_;             ///< OpenSSL TLS 1.3-only server context.
  asio::ip::tcp::acceptor acceptor_;       ///< Listening TCP acceptor.
  storage::ITrackAStore& store_;           ///< Track A repository (used for policy/device lookups).
  auth::AuthenticationService& auth_svc_;  ///< User/guest authentication service.
  track_a::TrackAChatService& track_a_;    ///< Track A chat service.
  track_b::RamOnlyFrameForwarder& track_b_;///< RAM-only Track B forwarder.
  TrackIsolationRouter& router_;           ///< Central dual-track isolation gate.
  std::shared_ptr<void> session_registry_; ///< Thread-safe registry of online sessions for Track A live push.
  std::shared_ptr<void> message_rate_limiter_; ///< Sliding-window per-principal message/reaction burst limiter.
  std::shared_ptr<void> aux_frame_rate_limiter_; ///< Sliding-window limiter for Track B, media chunks, guest leases, and lookups.
  std::shared_ptr<void> per_ip_conn_tracker_; ///< Per-IP concurrent connection tracker enforcing `max_connections_per_ip_`.
  std::shared_ptr<std::atomic<size_t>> active_connections_; ///< Live accepted connection counter for `max_connections_`.
  std::shared_ptr<AuthRateLimiter> auth_rate_limiter_; ///< Shared sliding-window auth rate limiter.
  std::shared_ptr<asio::thread_pool> auth_worker_pool_; ///< Bounded pool offloading Argon2id verification from `io_ctx_`.
  uint32_t auth_timeout_sec_ = 15;         ///< Handshake + initial authentication timeout in seconds.
  uint32_t idle_timeout_sec_ = 300;        ///< Authenticated stream idle read timeout in seconds.
  uint32_t max_connections_ = 4096;        ///< Maximum concurrent active TCP/TLS sessions (`0` = unlimited).
  bool running_ = false;                   ///< True while `accept_loop()` is active.
};

}  // namespace teleneko::server::network

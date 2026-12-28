#pragma once

#include <asio.hpp>
#include <asio/ssl.hpp>
#include <cstdint>
#include <memory>
#include <string>

#include "teleneko/server/auth/authentication_service.hpp"
#include "teleneko/server/network/track_isolation_router.hpp"
#include "teleneko/server/storage/repository_interfaces.hpp"
#include "teleneko/server/track_b/ram_only_frame_forwarder.hpp"

namespace teleneko::server::network {

struct TlsGatewayConfig {
  std::string bind_address = "127.0.0.1";
  uint16_t port = 0;  // 0 => OS-assigned ephemeral port (ideal for tests)
  std::string cert_chain_pem_path;
  std::string private_key_pem_path;
};

// Configures an OpenSSL 3.x TLS 1.3-only server SSL context (disables TLS <= 1.2).
// Throws std::runtime_error if certificate/key loading or TLS 1.3 enforcement fails.
asio::ssl::context create_tls13_server_context(const TlsGatewayConfig& cfg);

// Standalone Asio C++20 coroutine TLS 1.3 binary frame gateway.
// Handles:
//   - Mandatory TLS 1.3 handshake
//   - Initial ControlLoginRequest / ControlGuestLeaseRequest authentication
//   - Live Track B device registration & strand-serialized async push delivery
//   - Full Track A / Track B frame routing via TrackIsolationRouter
//   - Graceful stop() with TrackBShutdownWipe broadcast
class TlsFrameGateway {
 public:
  TlsFrameGateway(asio::io_context& io_ctx,
                  const TlsGatewayConfig& cfg,
                  storage::ITrackAStore& store,
                  auth::AuthenticationService& auth_svc,
                  track_a::TrackAChatService& track_a,
                  track_b::RamOnlyFrameForwarder& track_b,
                  TrackIsolationRouter& router);

  void start();
  void stop();
  uint16_t bound_port() const;

 private:
  asio::awaitable<void> accept_loop();

  asio::io_context& io_ctx_;
  asio::ssl::context ssl_ctx_;
  asio::ip::tcp::acceptor acceptor_;
  storage::ITrackAStore& store_;
  auth::AuthenticationService& auth_svc_;
  track_a::TrackAChatService& track_a_;
  track_b::RamOnlyFrameForwarder& track_b_;
  TrackIsolationRouter& router_;
  bool running_ = false;
};

}  // namespace teleneko::server::network

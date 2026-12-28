#pragma once

#include <asio.hpp>
#include <asio/ssl.hpp>
#include <cstdint>
#include <string>

namespace teleneko::server::network {

struct TlsGatewayConfig {
  std::string bind_address = "127.0.0.1";
  uint16_t port = 9443;
  std::string cert_chain_pem_path;
  std::string private_key_pem_path;
};

// Configures an OpenSSL 3.x TLS 1.3-only server SSL context (disables TLS <= 1.2).
// Throws std::runtime_error if certificate/key loading or TLS 1.3 enforcement fails.
asio::ssl::context create_tls13_server_context(const TlsGatewayConfig& cfg);

// Standalone Asio C++20 coroutine TLS 1.3 binary frame listener skeleton.
class TlsFrameGateway {
 public:
  TlsFrameGateway(asio::io_context& io_ctx, const TlsGatewayConfig& cfg);

  void start();
  void stop();
  uint16_t bound_port() const;

 private:
  asio::awaitable<void> accept_loop();

  asio::io_context& io_ctx_;
  asio::ssl::context ssl_ctx_;
  asio::ip::tcp::acceptor acceptor_;
  bool running_ = false;
};

}  // namespace teleneko::server::network

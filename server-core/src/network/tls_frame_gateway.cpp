#include "teleneko/server/network/tls_frame_gateway.hpp"

#include <openssl/ssl.h>

#include <stdexcept>

namespace teleneko::server::network {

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

TlsFrameGateway::TlsFrameGateway(asio::io_context& io_ctx, const TlsGatewayConfig& cfg)
    : io_ctx_(io_ctx),
      ssl_ctx_(create_tls13_server_context(cfg)),
      acceptor_(io_ctx_,
                asio::ip::tcp::endpoint(asio::ip::make_address(cfg.bind_address), cfg.port)) {}

void TlsFrameGateway::start() {
  if (running_) return;
  running_ = true;
  asio::co_spawn(io_ctx_, accept_loop(), asio::detached);
}

void TlsFrameGateway::stop() {
  running_ = false;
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
    // Per-connection TLS 1.3 handshake + binary frame dispatch session runs here.
    sock.close(ec);
  }
  co_return;
}

}  // namespace teleneko::server::network

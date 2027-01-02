/**
 * @file proxy_tunnel_dialer.hpp
 * @brief Pure-Asio zero-dependency RFC 1928/1929 SOCKS5 (`socks5h://`, `socks5://`)
 *        and HTTP/1.1 `CONNECT` (`http://`) TCP tunnel dialer for `client-core`.
 *
 * Establishes an authenticated or unauthenticated TCP tunnel to a target
 * `host:port` BEFORE OpenSSL TLS 1.3 handshake runs, preserving end-to-end
 * TLS 1.3 SNI, certificate SAN/IP verification, and SPKI SHA-256 pinning
 * through external proxies or pluggable transports (e.g., Xray REALITY, Tor).
 *
 * Thread safety & zeroization boundary:
 * - `parse_proxy_url()` is stateless and thread-safe.
 * - `async_connect_tcp_or_proxy()` must be driven on the caller's Asio executor
 *   that owns `socket` and `resolver`; internal `ProxyDialState` keeps async
 *   buffers alive via `std::enable_shared_from_this`.
 * - Proxy credentials are wiped with `sodium_memzero` + `OPENSSL_cleanse` on
 *   `ProxyEndpointConfig` destruction, immediately after sending auth frames,
 *   and on completion/failure; error diagnostics use `redacted_summary()` so
 *   credentials never appear in logs.
 */

#pragma once

#include <asio.hpp>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace teleneko::client::network {

/**
 * @brief Supported outbound proxy tunnel schemes.
 */
enum class ProxyScheme : uint8_t {
  Direct = 0,       ///< Direct TCP connection (no proxy).
  Socks5RemoteDns,  ///< `socks5h://` or `socks5://` (remote DNS via ATYP=0x03 for hostnames).
  HttpConnect,      ///< `http://` HTTP/1.1 CONNECT tunnel.
};

/**
 * @brief Parsed and validated proxy endpoint configuration.
 *
 * Wipes sensitive credentials from RAM on destruction.
 */
struct ProxyEndpointConfig {
  ProxyScheme scheme = ProxyScheme::Direct;  ///< Resolved dial mode (direct, SOCKS5, HTTP CONNECT).
  std::string host;                          ///< Proxy hostname or IP literal (without IPv6 brackets).
  uint16_t port = 0;                         ///< Proxy TCP port (`1..65535` when proxied).
  std::string username;                      ///< Percent-decoded proxy username (wiped on destruction).
  std::string password;                      ///< Percent-decoded proxy password (wiped on destruction).
  bool has_credentials = false;              ///< True when userinfo (`user[:pass]@`) was present in URL.

  ProxyEndpointConfig() = default;
  ProxyEndpointConfig(const ProxyEndpointConfig&) = default;
  ProxyEndpointConfig& operator=(const ProxyEndpointConfig&) = default;
  ProxyEndpointConfig(ProxyEndpointConfig&&) noexcept = default;
  ProxyEndpointConfig& operator=(ProxyEndpointConfig&&) noexcept = default;
  ~ProxyEndpointConfig();

  /// @brief Securely wipes `username` and `password` bytes in memory.
  void wipe_credentials() noexcept;

  /// @brief Returns a log-safe summary string that never includes credentials.
  std::string redacted_summary() const;
};

/**
 * @brief Parses and validates a proxy URL string.
 *
 * Supported formats:
 * - `""` (empty) -> `ProxyScheme::Direct`
 * - `socks5h://[user[:pass]@]host:port`
 * - `socks5://[user[:pass]@]host:port`
 * - `http://[user[:pass]@]host:port`
 *
 * Rejects unsupported schemes, missing/invalid ports, control/CR/LF bytes
 * (header injection prevention), invalid percent-encodings, and RFC 1929
 * credential lengths > 255 bytes.
 */
std::optional<ProxyEndpointConfig> parse_proxy_url(std::string_view raw_url,
                                                   std::string* error_out = nullptr);

/**
 * @brief Completion callback for `async_connect_tcp_or_proxy()`.
 *
 * On success, `ec` is clear and `socket` is connected end-to-end to the target
 * TCP endpoint (ready for OpenSSL TLS 1.3 handshake).
 * On failure, `ec` is non-zero and `error_detail` contains a redacted diagnostic.
 */
using ProxyConnectCallback =
    std::function<void(const asio::error_code& ec, const std::string& error_detail)>;

/**
 * @brief Connects `socket` to `target_host:target_port`, either directly (when
 *        `proxy_url` is empty) or through a validated SOCKS5 / HTTP CONNECT proxy.
 *
 * Caller cancellation: canceling `resolver` and closing `socket` aborts any
 * in-flight DNS resolution, TCP connect, or proxy handshake cleanly.
 */
void async_connect_tcp_or_proxy(asio::ip::tcp::socket& socket,
                                asio::ip::tcp::resolver& resolver,
                                std::string target_host,
                                uint16_t target_port,
                                std::string proxy_url,
                                ProxyConnectCallback on_done);

}  // namespace teleneko::client::network

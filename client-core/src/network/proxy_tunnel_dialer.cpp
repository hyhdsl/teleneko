/**
 * @file proxy_tunnel_dialer.cpp
 * @brief Pure-Asio RFC 1928/1929 SOCKS5 (`socks5h://` remote DNS ATYP `0x03`, `socks5://`)
 *        and HTTP/1.1 `CONNECT` tunnel dialer implementation with CRLF/NUL injection
 *        defenses, credential RAM zeroization, and redacted error reporting.
 */

#include "teleneko/client/network/proxy_tunnel_dialer.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <sodium.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <memory>
#include <vector>

namespace teleneko::client::network {

namespace {

/// Cap on HTTP/1.1 CONNECT proxy response headers to prevent unbounded memory growth.
constexpr size_t kMaxHttpConnectHeaderBytes = 8192U;

/// Defense-in-depth RAM wipe for credential strings (libsodium + OpenSSL cleanse).
void wipe_string_memory(std::string& s) noexcept {
  if (!s.empty()) {
    sodium_memzero(s.data(), s.size());
    OPENSSL_cleanse(s.data(), s.size());
    s.clear();
  }
}

/// Defense-in-depth RAM wipe for transient handshake wire buffers holding auth payloads.
void wipe_vector_memory(std::vector<uint8_t>& v) noexcept {
  if (!v.empty()) {
    sodium_memzero(v.data(), v.size());
    OPENSSL_cleanse(v.data(), v.size());
    v.clear();
  }
}

/// Rejects ASCII control characters (`<= 0x20`, `0x7F`) and whitespace in URLs/hostnames
/// to prevent HTTP request smuggling, header injection, and ambiguous authority parsing.
bool has_forbidden_ctrl_or_space(std::string_view sv) noexcept {
  for (const char c : sv) {
    const auto u = static_cast<unsigned char>(c);
    if (u <= 0x20U || u == 0x7FU) {
      return true;
    }
  }
  return false;
}

/// Rejects CR, LF, or NUL bytes inside percent-decoded proxy credentials so crafted
/// percent-encodings (e.g., `%0d%0a`) cannot inject extra HTTP CONNECT headers.
bool has_forbidden_crlf_or_nul(std::string_view sv) noexcept {
  for (const char c : sv) {
    if (c == '\r' || c == '\n' || c == '\0') {
      return true;
    }
  }
  return false;
}

/// Converts a single ASCII hex digit into `[0..15]`, or `-1` on invalid input.
int hex_nibble(char c) noexcept {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
  return -1;
}

/// RFC 3986 percent-decoder for proxy userinfo; fails closed on truncated/malformed `%XX`.
std::optional<std::string> percent_decode(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (size_t i = 0; i < input.size(); ++i) {
    if (input[i] == '%') {
      if (i + 2U >= input.size()) {
        return std::nullopt;
      }
      const int hi = hex_nibble(input[i + 1U]);
      const int lo = hex_nibble(input[i + 2U]);
      if (hi < 0 || lo < 0) {
        return std::nullopt;
      }
      out.push_back(static_cast<char>((hi << 4) | lo));
      i += 2U;
    } else {
      out.push_back(input[i]);
    }
  }
  return out;
}

std::string base64_encode_bytes(std::string_view input) {
  if (input.empty()) {
    return {};
  }
  const size_t out_len = 4U * ((input.size() + 2U) / 3U);
  std::string encoded(out_len + 1U, '\0');
  const int written =
      EVP_EncodeBlock(reinterpret_cast<unsigned char*>(encoded.data()),
                      reinterpret_cast<const unsigned char*>(input.data()),
                      static_cast<int>(input.size()));
  if (written < 0) {
    return {};
  }
  encoded.resize(static_cast<size_t>(written));
  return encoded;
}

std::string socks5_reply_name(uint8_t rep) {
  switch (rep) {
    case 0x00: return "succeeded";
    case 0x01: return "general SOCKS server failure";
    case 0x02: return "connection not allowed by ruleset";
    case 0x03: return "network unreachable";
    case 0x04: return "host unreachable";
    case 0x05: return "connection refused";
    case 0x06: return "TTL expired";
    case 0x07: return "command not supported";
    case 0x08: return "address type not supported";
    default:   return "unknown SOCKS5 error (code " + std::to_string(rep) + ")";
  }
}

/// Formats `host:port` for HTTP/1.1 CONNECT authority, enclosing bare IPv6 literals in `[...]`.
std::string format_http_authority(std::string_view host, uint16_t port) {
  if (host.find(':') != std::string_view::npos &&
      (host.empty() || host.front() != '[')) {
    return "[" + std::string(host) + "]:" + std::to_string(port);
  }
  return std::string(host) + ":" + std::to_string(port);
}

/**
 * @brief Self-retaining async state machine driving a single direct or proxied TCP dial.
 *
 * Guarantees `on_done` is invoked at most once (`finished` guard) and scrubs all
 * credential and auth-payload buffers before invoking the callback or destroying state.
 */
struct ProxyDialState : std::enable_shared_from_this<ProxyDialState> {
  asio::ip::tcp::socket& socket;
  asio::ip::tcp::resolver& resolver;
  std::string target_host;
  uint16_t target_port = 0;
  ProxyEndpointConfig proxy;
  ProxyConnectCallback on_done;

  // Scratch buffers kept alive across async reads/writes.
  std::vector<uint8_t> write_buf;
  std::array<uint8_t, 4> small_read_buf{};
  std::vector<uint8_t> drain_buf;
  std::string http_resp_buf;
  char http_byte = '\0';
  bool finished = false;

  ProxyDialState(asio::ip::tcp::socket& sock,
                 asio::ip::tcp::resolver& res,
                 std::string thost,
                 uint16_t tport,
                 ProxyEndpointConfig pcfg,
                 ProxyConnectCallback cb)
      : socket(sock),
        resolver(res),
        target_host(std::move(thost)),
        target_port(tport),
        proxy(std::move(pcfg)),
        on_done(std::move(cb)) {}

  ~ProxyDialState() {
    wipe_vector_memory(write_buf);
    proxy.wipe_credentials();
  }

  void complete_ok() {
    if (finished) return;
    finished = true;
    wipe_vector_memory(write_buf);
    proxy.wipe_credentials();
    if (on_done) {
      auto cb = std::move(on_done);
      cb(asio::error_code{}, std::string{});
    }
  }

  void complete_err(const asio::error_code& ec, const std::string& detail) {
    if (finished) return;
    finished = true;
    wipe_vector_memory(write_buf);
    proxy.wipe_credentials();
    const asio::error_code effective_ec =
        ec ? ec : asio::error::make_error_code(asio::error::connection_aborted);
    if (on_done) {
      auto cb = std::move(on_done);
      cb(effective_ec, detail);
    }
  }

  void start() {
    auto self = shared_from_this();
    if (proxy.scheme == ProxyScheme::Direct) {
      resolver.async_resolve(
          target_host, std::to_string(target_port),
          [self](const asio::error_code& ec,
                 const asio::ip::tcp::resolver::results_type& endpoints) {
            if (ec) {
              self->complete_err(ec, "DNS resolve failed: " + ec.message());
              return;
            }
            asio::async_connect(
                self->socket, endpoints,
                [self](const asio::error_code& conn_ec, const asio::ip::tcp::endpoint&) {
                  if (conn_ec) {
                    self->complete_err(conn_ec, "TCP connect failed: " + conn_ec.message());
                    return;
                  }
                  asio::error_code nodelay_ec;
                  self->socket.set_option(asio::ip::tcp::no_delay(true), nodelay_ec);
                  self->complete_ok();
                });
          });
      return;
    }

    // Validate target host before opening proxy tunnel.
    if (target_host.empty() || has_forbidden_ctrl_or_space(target_host)) {
      complete_err(asio::error::invalid_argument, "invalid target host for proxy tunnel");
      return;
    }
    if (proxy.scheme == ProxyScheme::Socks5RemoteDns) {
      asio::error_code ip_ec;
      (void)asio::ip::make_address(target_host, ip_ec);
      if (ip_ec && target_host.size() > 255U) {
        complete_err(asio::error::invalid_argument,
                     "target hostname exceeds 255-byte SOCKS5 domain limit");
        return;
      }
    }

    resolver.async_resolve(
        proxy.host, std::to_string(proxy.port),
        [self](const asio::error_code& ec,
               const asio::ip::tcp::resolver::results_type& endpoints) {
          if (ec) {
            self->complete_err(ec, "proxy DNS resolve failed (" + self->proxy.redacted_summary() +
                                       "): " + ec.message());
            return;
          }
          asio::async_connect(
              self->socket, endpoints,
              [self](const asio::error_code& conn_ec, const asio::ip::tcp::endpoint&) {
                if (conn_ec) {
                  self->complete_err(conn_ec, "proxy TCP connect failed (" +
                                                  self->proxy.redacted_summary() +
                                                  "): " + conn_ec.message());
                  return;
                }
                asio::error_code nodelay_ec;
                self->socket.set_option(asio::ip::tcp::no_delay(true), nodelay_ec);
                if (self->proxy.scheme == ProxyScheme::Socks5RemoteDns) {
                  self->start_socks5_greeting();
                } else {
                  self->start_http_connect();
                }
              });
        });
  }

  // ---- RFC 1928 / RFC 1929 SOCKS5 handshake ----

  /// Step 1 (RFC 1928): offer NO AUTH (`0x00`), plus USERNAME/PASSWORD (`0x02`) if configured.
  void start_socks5_greeting() {
    write_buf.clear();
    if (proxy.has_credentials) {
      write_buf = {0x05U, 0x02U, 0x00U, 0x02U};
    } else {
      write_buf = {0x05U, 0x01U, 0x00U};
    }
    auto self = shared_from_this();
    asio::async_write(
        socket, asio::buffer(write_buf),
        [self](const asio::error_code& ec, std::size_t) {
          if (ec) {
            self->complete_err(ec, "SOCKS5 greeting write failed: " + ec.message());
            return;
          }
          asio::async_read(
              self->socket, asio::buffer(self->small_read_buf.data(), 2U),
              [self](const asio::error_code& rec, std::size_t) {
                if (rec) {
                  self->complete_err(rec, "SOCKS5 method selection read failed: " + rec.message());
                  return;
                }
                const uint8_t ver = self->small_read_buf[0];
                const uint8_t method = self->small_read_buf[1];
                if (ver != 0x05U) {
                  self->complete_err(asio::error::invalid_argument,
                                     "SOCKS5 proxy returned unsupported protocol version");
                  return;
                }
                if (method == 0xFFU) {
                  self->complete_err(asio::error::access_denied,
                                     "SOCKS5 proxy rejected offered authentication methods");
                  return;
                }
                if (method == 0x00U) {
                  self->send_socks5_connect();
                  return;
                }
                if (method == 0x02U) {
                  if (!self->proxy.has_credentials) {
                    self->complete_err(asio::error::access_denied,
                                       "SOCKS5 proxy requires username/password authentication");
                    return;
                  }
                  self->send_socks5_userpass_auth();
                  return;
                }
                self->complete_err(asio::error::access_denied,
                                   "SOCKS5 proxy selected unsupported authentication method");
              });
        });
  }

  /// Step 2 (RFC 1929): send `[0x01, ulen, uname, plen, passwd]`, scrub `write_buf`
  /// immediately upon write completion, and expect `[0x01, 0x00]` status.
  void send_socks5_userpass_auth() {
    write_buf.clear();
    write_buf.reserve(3U + proxy.username.size() + proxy.password.size());
    write_buf.push_back(0x01U);  // RFC 1929 subnegotiation version
    write_buf.push_back(static_cast<uint8_t>(proxy.username.size()));
    write_buf.insert(write_buf.end(), proxy.username.begin(), proxy.username.end());
    write_buf.push_back(static_cast<uint8_t>(proxy.password.size()));
    write_buf.insert(write_buf.end(), proxy.password.begin(), proxy.password.end());

    auto self = shared_from_this();
    asio::async_write(
        socket, asio::buffer(write_buf),
        [self](const asio::error_code& ec, std::size_t) {
          wipe_vector_memory(self->write_buf);
          if (ec) {
            self->complete_err(ec, "SOCKS5 auth write failed: " + ec.message());
            return;
          }
          asio::async_read(
              self->socket, asio::buffer(self->small_read_buf.data(), 2U),
              [self](const asio::error_code& rec, std::size_t) {
                if (rec) {
                  self->complete_err(rec, "SOCKS5 auth reply read failed: " + rec.message());
                  return;
                }
                if (self->small_read_buf[0] != 0x01U || self->small_read_buf[1] != 0x00U) {
                  self->complete_err(asio::error::access_denied,
                                     "SOCKS5 username/password authentication failed");
                  return;
                }
                self->send_socks5_connect();
              });
        });
  }

  /// Step 3 (RFC 1928): issue `CMD=CONNECT (0x01)`. Uses `ATYP=0x01` (IPv4) or
  /// `ATYP=0x04` (IPv6) for IP literals, and `ATYP=0x03` (DOMAINNAME) for hostnames
  /// so DNS resolution occurs remotely at the proxy (preventing local DNS leaks).
  void send_socks5_connect() {
    write_buf.clear();
    write_buf.push_back(0x05U);  // VER
    write_buf.push_back(0x01U);  // CMD = CONNECT
    write_buf.push_back(0x00U);  // RSV

    asio::error_code ip_ec;
    const auto addr = asio::ip::make_address(target_host, ip_ec);
    if (!ip_ec && addr.is_v4()) {
      write_buf.push_back(0x01U);  // IPv4
      const auto bytes = addr.to_v4().to_bytes();
      write_buf.insert(write_buf.end(), bytes.begin(), bytes.end());
    } else if (!ip_ec && addr.is_v6()) {
      write_buf.push_back(0x04U);  // IPv6
      const auto bytes = addr.to_v6().to_bytes();
      write_buf.insert(write_buf.end(), bytes.begin(), bytes.end());
    } else {
      write_buf.push_back(0x03U);  // DOMAINNAME (remote DNS resolution)
      write_buf.push_back(static_cast<uint8_t>(target_host.size()));
      write_buf.insert(write_buf.end(), target_host.begin(), target_host.end());
    }
    write_buf.push_back(static_cast<uint8_t>((target_port >> 8U) & 0xFFU));
    write_buf.push_back(static_cast<uint8_t>(target_port & 0xFFU));

    auto self = shared_from_this();
    asio::async_write(
        socket, asio::buffer(write_buf),
        [self](const asio::error_code& ec, std::size_t) {
          if (ec) {
            self->complete_err(ec, "SOCKS5 CONNECT write failed: " + ec.message());
            return;
          }
          asio::async_read(
              self->socket, asio::buffer(self->small_read_buf.data(), 4U),
              [self](const asio::error_code& rec, std::size_t) {
                if (rec) {
                  self->complete_err(rec, "SOCKS5 CONNECT reply header read failed: " +
                                              rec.message());
                  return;
                }
                const uint8_t ver = self->small_read_buf[0];
                const uint8_t rep = self->small_read_buf[1];
                const uint8_t rsv = self->small_read_buf[2];
                const uint8_t atyp = self->small_read_buf[3];
                if (ver != 0x05U || rsv != 0x00U) {
                  self->complete_err(asio::error::invalid_argument,
                                     "malformed SOCKS5 CONNECT reply header");
                  return;
                }
                if (rep != 0x00U) {
                  self->complete_err(asio::error::connection_refused,
                                     "SOCKS5 CONNECT rejected: " + socks5_reply_name(rep));
                  return;
                }
                // Drain the remaining BND.ADDR + BND.PORT bytes so the TCP stream is
                // cleanly positioned at byte 0 of the upcoming TLS 1.3 handshake:
                // IPv4 (4+2=6B), IPv6 (16+2=18B), or Domain (1B len + len + 2B port).
                if (atyp == 0x01U) {
                  self->drain_socks5_tail(6U);
                } else if (atyp == 0x04U) {
                  self->drain_socks5_tail(18U);
                } else if (atyp == 0x03U) {
                  asio::async_read(
                      self->socket, asio::buffer(self->small_read_buf.data(), 1U),
                      [self](const asio::error_code& lec, std::size_t) {
                        if (lec) {
                          self->complete_err(
                              lec, "SOCKS5 CONNECT domain length read failed: " + lec.message());
                          return;
                        }
                        const size_t dom_len = static_cast<size_t>(self->small_read_buf[0]);
                        self->drain_socks5_tail(dom_len + 2U);
                      });
                } else {
                  self->complete_err(asio::error::invalid_argument,
                                     "SOCKS5 CONNECT reply returned unknown ATYP");
                }
              });
        });
  }

  void drain_socks5_tail(size_t nbytes) {
    drain_buf.resize(nbytes);
    auto self = shared_from_this();
    asio::async_read(
        socket, asio::buffer(drain_buf),
        [self](const asio::error_code& ec, std::size_t) {
          if (ec) {
            self->complete_err(ec, "SOCKS5 CONNECT bound address read failed: " + ec.message());
            return;
          }
          self->complete_ok();
        });
  }

  // ---- HTTP/1.1 CONNECT handshake ----

  /// Sends `CONNECT host:port HTTP/1.1` with optional `Proxy-Authorization: Basic`
  /// header, wiping all transient plaintext/Base64 credential buffers immediately.
  void start_http_connect() {
    const std::string authority = format_http_authority(target_host, target_port);
    std::string req;
    req.reserve(128U + authority.size() * 2U);
    req += "CONNECT ";
    req += authority;
    req += " HTTP/1.1\r\nHost: ";
    req += authority;
    req += "\r\nProxy-Connection: Keep-Alive\r\n";

    if (proxy.has_credentials) {
      std::string raw_creds = proxy.username + ":" + proxy.password;
      std::string b64 = base64_encode_bytes(raw_creds);
      wipe_string_memory(raw_creds);
      req += "Proxy-Authorization: Basic ";
      req += b64;
      req += "\r\n";
      wipe_string_memory(b64);
    }
    req += "\r\n";

    write_buf.assign(req.begin(), req.end());
    wipe_string_memory(req);

    auto self = shared_from_this();
    asio::async_write(
        socket, asio::buffer(write_buf),
        [self](const asio::error_code& ec, std::size_t) {
          // Scrub the wire request buffer (containing Basic auth) as soon as it leaves RAM.
          wipe_vector_memory(self->write_buf);
          if (ec) {
            self->complete_err(ec, "HTTP CONNECT request write failed: " + ec.message());
            return;
          }
          self->http_resp_buf.clear();
          self->http_resp_buf.reserve(256U);
          self->read_next_http_byte();
        });
  }

  /// Reads the proxy's HTTP response strictly 1 byte at a time until `\r\n\r\n`
  /// (bounded by `kMaxHttpConnectHeaderBytes`) so we NEVER over-read into the
  /// subsequent TLS 1.3 record stream on the underlying TCP socket.
  void read_next_http_byte() {
    auto self = shared_from_this();
    asio::async_read(
        socket, asio::buffer(&http_byte, 1U),
        [self](const asio::error_code& ec, std::size_t) {
          if (ec) {
            self->complete_err(ec, "HTTP CONNECT response read failed: " + ec.message());
            return;
          }
          self->http_resp_buf.push_back(self->http_byte);
          if (self->http_resp_buf.size() > kMaxHttpConnectHeaderBytes) {
            self->complete_err(asio::error::message_size,
                               "HTTP CONNECT proxy response header exceeded 8 KiB limit");
            return;
          }
          const size_t n = self->http_resp_buf.size();
          if (n >= 4U && self->http_resp_buf[n - 4U] == '\r' &&
              self->http_resp_buf[n - 3U] == '\n' && self->http_resp_buf[n - 2U] == '\r' &&
              self->http_resp_buf[n - 1U] == '\n') {
            self->evaluate_http_connect_response();
            return;
          }
          self->read_next_http_byte();
        });
  }

  void evaluate_http_connect_response() {
    const size_t line_end = http_resp_buf.find("\r\n");
    const std::string_view status_line =
        (line_end == std::string::npos)
            ? std::string_view(http_resp_buf)
            : std::string_view(http_resp_buf).substr(0, line_end);

    if (status_line.size() < 12U ||
        (!status_line.starts_with("HTTP/1.1 ") && !status_line.starts_with("HTTP/1.0 "))) {
      complete_err(asio::error::invalid_argument, "malformed HTTP CONNECT status line");
      return;
    }
    const std::string_view code_sv = status_line.substr(9U, 3U);
    int code = 0;
    const auto [ptr, parse_ec] =
        std::from_chars(code_sv.data(), code_sv.data() + code_sv.size(), code);
    if (parse_ec != std::errc{} || ptr != code_sv.data() + code_sv.size()) {
      complete_err(asio::error::invalid_argument, "invalid HTTP CONNECT status code");
      return;
    }
    if (status_line.size() > 12U && status_line[12U] != ' ') {
      complete_err(asio::error::invalid_argument, "malformed HTTP CONNECT status code delimiter");
      return;
    }
    if (code == 200) {
      complete_ok();
      return;
    }
    if (code == 407) {
      complete_err(asio::error::access_denied,
                   "HTTP CONNECT proxy authentication failed (407 Proxy Authentication Required)");
      return;
    }
    complete_err(asio::error::connection_refused,
                 "HTTP CONNECT proxy rejected tunnel (HTTP " + std::to_string(code) + ")");
  }
};

}  // namespace

ProxyEndpointConfig::~ProxyEndpointConfig() { wipe_credentials(); }

void ProxyEndpointConfig::wipe_credentials() noexcept {
  wipe_string_memory(username);
  wipe_string_memory(password);
  has_credentials = false;
}

std::string ProxyEndpointConfig::redacted_summary() const {
  if (scheme == ProxyScheme::Direct) {
    return "direct";
  }
  const char* prefix =
      (scheme == ProxyScheme::Socks5RemoteDns) ? "socks5h://" : "http://";
  return std::string(prefix) + format_http_authority(host, port);
}

std::optional<ProxyEndpointConfig> parse_proxy_url(std::string_view raw_url,
                                                   std::string* error_out) {
  auto fail = [&](std::string msg) -> std::optional<ProxyEndpointConfig> {
    if (error_out != nullptr) {
      *error_out = std::move(msg);
    }
    return std::nullopt;
  };

  if (raw_url.empty()) {
    return ProxyEndpointConfig{};
  }
  if (has_forbidden_ctrl_or_space(raw_url)) {
    return fail("proxy_url must not contain whitespace or control characters");
  }

  const size_t scheme_sep = raw_url.find("://");
  if (scheme_sep == std::string_view::npos || scheme_sep == 0U) {
    return fail("proxy_url must start with socks5h://, socks5://, or http://");
  }

  std::string scheme_lower;
  scheme_lower.reserve(scheme_sep);
  for (size_t i = 0; i < scheme_sep; ++i) {
    scheme_lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(raw_url[i]))));
  }

  ProxyEndpointConfig cfg;
  if (scheme_lower == "socks5h" || scheme_lower == "socks5") {
    cfg.scheme = ProxyScheme::Socks5RemoteDns;
  } else if (scheme_lower == "http") {
    cfg.scheme = ProxyScheme::HttpConnect;
  } else {
    return fail("unsupported proxy_url scheme (expected socks5h://, socks5://, or http://)");
  }

  std::string_view rest = raw_url.substr(scheme_sep + 3U);
  if (rest.empty()) {
    return fail("proxy_url missing host:port");
  }

  // Reject query, fragment, or non-root path components.
  const size_t slash_pos = rest.find('/');
  if (slash_pos != std::string_view::npos) {
    if (slash_pos != rest.size() - 1U) {
      return fail("proxy_url must not include a path");
    }
    rest = rest.substr(0, slash_pos);
  }
  if (rest.find('?') != std::string_view::npos || rest.find('#') != std::string_view::npos) {
    return fail("proxy_url must not include query or fragment components");
  }

  std::string_view hostport = rest;
  const size_t at_pos = rest.rfind('@');
  if (at_pos != std::string_view::npos) {
    const std::string_view userinfo = rest.substr(0, at_pos);
    hostport = rest.substr(at_pos + 1U);

    const size_t colon_pos = userinfo.find(':');
    const std::string_view raw_user =
        (colon_pos == std::string_view::npos) ? userinfo : userinfo.substr(0, colon_pos);
    const std::string_view raw_pass =
        (colon_pos == std::string_view::npos) ? std::string_view{} : userinfo.substr(colon_pos + 1U);

    auto dec_user = percent_decode(raw_user);
    auto dec_pass = percent_decode(raw_pass);
    if (!dec_user.has_value() || !dec_pass.has_value()) {
      return fail("proxy_url contains invalid percent-encoding in credentials");
    }
    if (has_forbidden_crlf_or_nul(*dec_user) || has_forbidden_crlf_or_nul(*dec_pass)) {
      wipe_string_memory(*dec_user);
      wipe_string_memory(*dec_pass);
      return fail("proxy_url credentials must not contain CR, LF, or NUL bytes");
    }
    if (cfg.scheme == ProxyScheme::Socks5RemoteDns &&
        (dec_user->size() > 255U || dec_pass->size() > 255U)) {
      wipe_string_memory(*dec_user);
      wipe_string_memory(*dec_pass);
      return fail("SOCKS5 proxy username and password must each be <= 255 bytes");
    }
    cfg.username = std::move(*dec_user);
    cfg.password = std::move(*dec_pass);
    cfg.has_credentials = true;
  }

  if (hostport.empty()) {
    return fail("proxy_url missing host:port");
  }

  std::string_view host_sv;
  std::string_view port_sv;
  if (hostport.front() == '[') {
    const size_t close_bracket = hostport.find(']');
    if (close_bracket == std::string_view::npos || close_bracket <= 1U) {
      return fail("proxy_url has malformed bracketed IPv6 host");
    }
    host_sv = hostport.substr(1U, close_bracket - 1U);
    if (close_bracket + 1U >= hostport.size() || hostport[close_bracket + 1U] != ':') {
      return fail("proxy_url missing explicit :port after IPv6 host");
    }
    port_sv = hostport.substr(close_bracket + 2U);
  } else {
    const size_t colon = hostport.rfind(':');
    if (colon == std::string_view::npos || colon == 0U) {
      return fail("proxy_url must include explicit host:port");
    }
    host_sv = hostport.substr(0, colon);
    if (host_sv.find(':') != std::string_view::npos) {
      return fail("IPv6 proxy host must be enclosed in brackets ([::1]:port)");
    }
    port_sv = hostport.substr(colon + 1U);
  }

  if (host_sv.empty() || port_sv.empty()) {
    return fail("proxy_url missing host or port");
  }
  uint32_t port_num = 0;
  const auto [ptr, port_ec] =
      std::from_chars(port_sv.data(), port_sv.data() + port_sv.size(), port_num);
  if (port_ec != std::errc{} || ptr != port_sv.data() + port_sv.size() || port_num == 0U ||
      port_num > 65535U) {
    return fail("proxy_url port must be an integer in range 1..65535");
  }

  cfg.host = std::string(host_sv);
  cfg.port = static_cast<uint16_t>(port_num);
  return cfg;
}

void async_connect_tcp_or_proxy(asio::ip::tcp::socket& socket,
                                asio::ip::tcp::resolver& resolver,
                                std::string target_host,
                                uint16_t target_port,
                                std::string proxy_url,
                                ProxyConnectCallback on_done) {
  // Parse proxy URL and immediately scrub the caller-copied URL string so any
  // embedded credentials only live inside the zeroizing ProxyEndpointConfig.
  std::string parse_err;
  auto parsed = parse_proxy_url(proxy_url, &parse_err);
  wipe_string_memory(proxy_url);
  if (!parsed.has_value()) {
    if (on_done) {
      on_done(asio::error::invalid_argument, parse_err);
    }
    return;
  }

  auto state = std::make_shared<ProxyDialState>(
      socket, resolver, std::move(target_host), target_port, std::move(*parsed),
      std::move(on_done));
  state->start();
}

}  // namespace teleneko::client::network

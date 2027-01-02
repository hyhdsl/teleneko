/**
 * @file proxy_tunnel_e2e_tests.cpp
 * @brief Batch 7.5 (TR-1) deterministic PASS/FAIL live E2E tests for client-core's
 *        RFC 1928/1929 SOCKS5 (`socks5h://`) and HTTP/1.1 `CONNECT` (`http://`)
 *        proxy tunnel dialer against a real TLS 1.3 `TlsFrameGateway`.
 */

#include <gtest/gtest.h>

#include <asio.hpp>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "teleneko/client/network/tls_binary_client.hpp"
#include "teleneko/client/session/client_app_engine.hpp"
#include "teleneko/server/auth/authentication_service.hpp"
#include "teleneko/server/network/tls_frame_gateway.hpp"
#include "teleneko/server/network/track_isolation_router.hpp"
#include "teleneko/server/storage/sqlite/sqlite_track_a_store.hpp"
#include "teleneko/server/track_a/cas_media_storage.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"
#include "teleneko/server/track_b/ram_only_frame_forwarder.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/totp_authenticator.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/protocol/binary_frame_header.hpp"

namespace {

using namespace teleneko::client::network;
using namespace teleneko::client::session;
using namespace teleneko::server::auth;
using namespace teleneko::server::network;
using namespace teleneko::server::storage;
using namespace teleneko::server::track_a;
using namespace teleneko::server::track_b;
using namespace teleneko::shared::crypto;
using namespace teleneko::shared::identity;
using namespace teleneko::shared::protocol;

struct TempDirGuard {
  std::filesystem::path dir;
  explicit TempDirGuard(std::string_view tag) {
    dir = std::filesystem::temp_directory_path() /
          ("teleneko_tr1_" + std::string(tag) + "_" +
           std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + "_" +
           std::to_string(static_cast<long>(::getpid())));
    std::filesystem::create_directories(dir);
  }
  ~TempDirGuard() {
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
  }
};

std::string load_sqlite_schema() {
  const std::filesystem::path p =
      std::filesystem::path(TELENEKO_SOURCE_DIR) / "migrations/sqlite/0001_initial_track_a_schema.sql";
  std::ifstream ifs(p);
  std::ostringstream oss;
  oss << ifs.rdbuf();
  return oss.str();
}

struct EphemeralPki {
  std::filesystem::path ca_cert_pem;
  std::filesystem::path server_cert_pem;
  std::filesystem::path server_key_pem;
  std::string server_spki_sha256;
};

bool generate_ephemeral_pki(const std::filesystem::path& dir, EphemeralPki& out) {
  auto gen_ec_key = []() -> EVP_PKEY* {
    EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
    if (!kctx) return nullptr;
    EVP_PKEY* pkey = nullptr;
    if (EVP_PKEY_keygen_init(kctx) == 1 &&
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(kctx, NID_X9_62_prime256v1) == 1) {
      EVP_PKEY_keygen(kctx, &pkey);
    }
    EVP_PKEY_CTX_free(kctx);
    return pkey;
  };
  auto add_ext = [](X509* cert, X509* issuer, int nid, const char* value) -> bool {
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, cert, nullptr, nullptr, 0);
    X509_EXTENSION* ex = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value);
    if (!ex) return false;
    const bool ok = (X509_add_ext(cert, ex, -1) == 1);
    X509_EXTENSION_free(ex);
    return ok;
  };

  EVP_PKEY* ca_key = gen_ec_key();
  EVP_PKEY* srv_key = gen_ec_key();
  if (!ca_key || !srv_key) {
    if (ca_key) EVP_PKEY_free(ca_key);
    if (srv_key) EVP_PKEY_free(srv_key);
    return false;
  }

  X509* ca_cert = X509_new();
  X509_set_version(ca_cert, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(ca_cert), 1);
  X509_gmtime_adj(X509_get_notBefore(ca_cert), -3600);
  X509_gmtime_adj(X509_get_notAfter(ca_cert), 86400);
  X509_set_pubkey(ca_cert, ca_key);
  X509_NAME* ca_name = X509_get_subject_name(ca_cert);
  X509_NAME_add_entry_by_txt(ca_name, "CN", MBSTRING_ASC,
                             reinterpret_cast<const unsigned char*>("teleneko-tr1-ca"), -1, -1, 0);
  X509_set_issuer_name(ca_cert, ca_name);
  add_ext(ca_cert, ca_cert, NID_basic_constraints, "critical,CA:TRUE");
  add_ext(ca_cert, ca_cert, NID_key_usage, "critical,keyCertSign,cRLSign");
  const bool ca_signed = (X509_sign(ca_cert, ca_key, EVP_sha256()) > 0);

  X509* srv_cert = X509_new();
  X509_set_version(srv_cert, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(srv_cert), 2);
  X509_gmtime_adj(X509_get_notBefore(srv_cert), -3600);
  X509_gmtime_adj(X509_get_notAfter(srv_cert), 86400);
  X509_set_pubkey(srv_cert, srv_key);
  X509_NAME* srv_name = X509_get_subject_name(srv_cert);
  X509_NAME_add_entry_by_txt(srv_name, "CN", MBSTRING_ASC,
                             reinterpret_cast<const unsigned char*>("127.0.0.1"), -1, -1, 0);
  X509_set_issuer_name(srv_cert, ca_name);
  add_ext(srv_cert, ca_cert, NID_basic_constraints, "critical,CA:FALSE");
  add_ext(srv_cert, ca_cert, NID_subject_alt_name, "IP:127.0.0.1,DNS:localhost");
  const bool srv_signed = (X509_sign(srv_cert, ca_key, EVP_sha256()) > 0);

  const X509_PUBKEY* pubkey = X509_get_X509_PUBKEY(srv_cert);
  const int der_len = i2d_X509_PUBKEY(const_cast<X509_PUBKEY*>(pubkey), nullptr);
  std::vector<uint8_t> spki_der(static_cast<size_t>(der_len));
  unsigned char* ptr = spki_der.data();
  (void)i2d_X509_PUBKEY(const_cast<X509_PUBKEY*>(pubkey), &ptr);
  out.server_spki_sha256 = sha256_hex(spki_der);

  out.ca_cert_pem = dir / "ca.pem";
  out.server_cert_pem = dir / "server.pem";
  out.server_key_pem = dir / "server.key";

  auto write_x509 = [](const std::filesystem::path& p, X509* x) {
    FILE* f = std::fopen(p.c_str(), "wb");
    if (!f) return false;
    const bool ok = (PEM_write_X509(f, x) == 1);
    std::fclose(f);
    return ok;
  };
  auto write_pkey = [](const std::filesystem::path& p, EVP_PKEY* k) {
    FILE* f = std::fopen(p.c_str(), "wb");
    if (!f) return false;
    const bool ok = (PEM_write_PrivateKey(f, k, nullptr, nullptr, 0, nullptr, nullptr) == 1);
    std::fclose(f);
    return ok;
  };

  const bool wrote = ca_signed && srv_signed && write_x509(out.ca_cert_pem, ca_cert) &&
                     write_x509(out.server_cert_pem, srv_cert) &&
                     write_pkey(out.server_key_pem, srv_key);

  X509_free(ca_cert);
  X509_free(srv_cert);
  EVP_PKEY_free(ca_key);
  EVP_PKEY_free(srv_key);
  return wrote;
}

std::string base64_encode_str(std::string_view input) {
  const size_t out_len = 4U * ((input.size() + 2U) / 3U);
  std::string out(out_len + 1U, '\0');
  const int n = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(out.data()),
                                reinterpret_cast<const unsigned char*>(input.data()),
                                static_cast<int>(input.size()));
  if (n < 0) return {};
  out.resize(static_cast<size_t>(n));
  return out;
}

// Minimal deterministic loopback SOCKS5 (RFC 1928/1929) & HTTP/1.1 CONNECT test proxy.
class LoopbackTestProxy {
 public:
  enum class Mode { Socks5, HttpConnect };

  LoopbackTestProxy(Mode mode, std::string expected_user, std::string expected_pass)
      : mode_(mode),
        expected_user_(std::move(expected_user)),
        expected_pass_(std::move(expected_pass)),
        acceptor_(io_ctx_, asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0)),
        port_(acceptor_.local_endpoint().port()) {
    start_accept();
    thread_ = std::thread([this]() { io_ctx_.run(); });
  }

  ~LoopbackTestProxy() { stop(); }

  void stop() {
    if (stopped_.exchange(true)) return;
    asio::post(io_ctx_, [this]() {
      asio::error_code ec;
      acceptor_.close(ec);
    });
    io_ctx_.stop();
    if (thread_.joinable()) {
      thread_.join();
    }
  }

  uint16_t port() const noexcept { return port_; }
  int accepted_connections() const noexcept { return accepted_.load(); }
  int tunnels_established() const noexcept { return established_.load(); }
  int auth_failures() const noexcept { return auth_failures_.load(); }

 private:
  struct RelaySession : std::enable_shared_from_this<RelaySession> {
    LoopbackTestProxy& owner;
    asio::ip::tcp::socket client_sock;
    asio::ip::tcp::socket upstream_sock;
    asio::ip::tcp::resolver resolver;
    std::array<uint8_t, 8192> c2u_buf{};
    std::array<uint8_t, 8192> u2c_buf{};
    std::string req_buf;
    char one_byte = '\0';

    RelaySession(LoopbackTestProxy& o, asio::ip::tcp::socket sock)
        : owner(o),
          client_sock(std::move(sock)),
          upstream_sock(o.io_ctx_),
          resolver(o.io_ctx_) {}

    void close_both() {
      asio::error_code ec;
      client_sock.close(ec);
      upstream_sock.close(ec);
    }

    void start_relay() {
      pump_c2u();
      pump_u2c();
    }

    void pump_c2u() {
      auto self = shared_from_this();
      client_sock.async_read_some(
          asio::buffer(c2u_buf),
          [self](const asio::error_code& ec, std::size_t n) {
            if (ec || n == 0) {
              self->close_both();
              return;
            }
            asio::async_write(
                self->upstream_sock, asio::buffer(self->c2u_buf.data(), n),
                [self](const asio::error_code& wec, std::size_t) {
                  if (wec) {
                    self->close_both();
                    return;
                  }
                  self->pump_c2u();
                });
          });
    }

    void pump_u2c() {
      auto self = shared_from_this();
      upstream_sock.async_read_some(
          asio::buffer(u2c_buf),
          [self](const asio::error_code& ec, std::size_t n) {
            if (ec || n == 0) {
              self->close_both();
              return;
            }
            asio::async_write(
                self->client_sock, asio::buffer(self->u2c_buf.data(), n),
                [self](const asio::error_code& wec, std::size_t) {
                  if (wec) {
                    self->close_both();
                    return;
                  }
                  self->pump_u2c();
                });
          });
    }

    void start() {
      if (owner.mode_ == Mode::Socks5) {
        handle_socks5();
      } else {
        handle_http_connect();
      }
    }

    void handle_socks5() {
      auto self = shared_from_this();
      auto hdr = std::make_shared<std::array<uint8_t, 2>>();
      asio::async_read(
          client_sock, asio::buffer(*hdr),
          [self, hdr](const asio::error_code& ec, std::size_t) {
            if (ec || (*hdr)[0] != 0x05U) {
              self->close_both();
              return;
            }
            const size_t nmethods = (*hdr)[1];
            auto methods = std::make_shared<std::vector<uint8_t>>(nmethods);
            asio::async_read(
                self->client_sock, asio::buffer(*methods),
                [self, methods](const asio::error_code& mec, std::size_t) {
                  if (mec) {
                    self->close_both();
                    return;
                  }
                  const bool need_auth = !self->owner.expected_user_.empty();
                  const uint8_t target_method = need_auth ? 0x02U : 0x00U;
                  const bool offered = std::find(methods->begin(), methods->end(),
                                                 target_method) != methods->end();
                  if (!offered) {
                    self->owner.auth_failures_.fetch_add(1);
                  }
                  auto reply = std::make_shared<std::array<uint8_t, 2>>(
                      std::array<uint8_t, 2>{0x05U,
                                             offered ? target_method : static_cast<uint8_t>(0xFFU)});
                  asio::async_write(
                      self->client_sock, asio::buffer(*reply),
                      [self, reply, offered, need_auth](const asio::error_code& wec, std::size_t) {
                        if (wec || !offered) {
                          self->close_both();
                          return;
                        }
                        if (need_auth) {
                          self->handle_socks5_auth();
                        } else {
                          self->handle_socks5_connect();
                        }
                      });
                });
          });
    }

    void handle_socks5_auth() {
      auto self = shared_from_this();
      auto hdr = std::make_shared<std::array<uint8_t, 2>>();
      asio::async_read(
          client_sock, asio::buffer(*hdr),
          [self, hdr](const asio::error_code& ec, std::size_t) {
            if (ec || (*hdr)[0] != 0x01U) {
              self->close_both();
              return;
            }
            const size_t ulen = (*hdr)[1];
            auto ubuf = std::make_shared<std::vector<uint8_t>>(ulen + 1U);
            asio::async_read(
                self->client_sock, asio::buffer(*ubuf),
                [self, ubuf, ulen](const asio::error_code& uec, std::size_t) {
                  if (uec) {
                    self->close_both();
                    return;
                  }
                  const std::string user(reinterpret_cast<const char*>(ubuf->data()), ulen);
                  const size_t plen = (*ubuf)[ulen];
                  auto pbuf = std::make_shared<std::vector<uint8_t>>(plen);
                  asio::async_read(
                      self->client_sock, asio::buffer(*pbuf),
                      [self, user, pbuf](const asio::error_code& pec, std::size_t) {
                        if (pec) {
                          self->close_both();
                          return;
                        }
                        const std::string pass(reinterpret_cast<const char*>(pbuf->data()),
                                               pbuf->size());
                        const bool ok = (user == self->owner.expected_user_ &&
                                         pass == self->owner.expected_pass_);
                        if (!ok) {
                          self->owner.auth_failures_.fetch_add(1);
                        }
                        auto resp = std::make_shared<std::array<uint8_t, 2>>(
                            std::array<uint8_t, 2>{0x01U, static_cast<uint8_t>(ok ? 0x00U : 0x01U)});
                        asio::async_write(
                            self->client_sock, asio::buffer(*resp),
                            [self, resp, ok](const asio::error_code& wec, std::size_t) {
                              if (wec || !ok) {
                                self->close_both();
                                return;
                              }
                              self->handle_socks5_connect();
                            });
                      });
                });
          });
    }

    void handle_socks5_connect() {
      auto self = shared_from_this();
      auto hdr = std::make_shared<std::array<uint8_t, 4>>();
      asio::async_read(
          client_sock, asio::buffer(*hdr),
          [self, hdr](const asio::error_code& ec, std::size_t) {
            if (ec || (*hdr)[0] != 0x05U || (*hdr)[1] != 0x01U) {
              self->close_both();
              return;
            }
            const uint8_t atyp = (*hdr)[3];
            if (atyp == 0x01U) {
              auto tail = std::make_shared<std::array<uint8_t, 6>>();
              asio::async_read(
                  self->client_sock, asio::buffer(*tail),
                  [self, tail](const asio::error_code& tec, std::size_t) {
                    if (tec) {
                      self->close_both();
                      return;
                    }
                    asio::ip::address_v4::bytes_type ipb{(*tail)[0], (*tail)[1], (*tail)[2],
                                                         (*tail)[3]};
                    const std::string host = asio::ip::address_v4(ipb).to_string();
                    const uint16_t port = static_cast<uint16_t>(
                        (static_cast<uint16_t>((*tail)[4]) << 8U) | (*tail)[5]);
                    self->dial_upstream_for_socks5(host, port);
                  });
            } else if (atyp == 0x03U) {
              auto lenb = std::make_shared<uint8_t>(0);
              asio::async_read(
                  self->client_sock, asio::buffer(lenb.get(), 1U),
                  [self, lenb](const asio::error_code& lec, std::size_t) {
                    if (lec) {
                      self->close_both();
                      return;
                    }
                    const size_t dlen = *lenb;
                    auto dbuf = std::make_shared<std::vector<uint8_t>>(dlen + 2U);
                    asio::async_read(
                        self->client_sock, asio::buffer(*dbuf),
                        [self, dbuf, dlen](const asio::error_code& dec, std::size_t) {
                          if (dec) {
                            self->close_both();
                            return;
                          }
                          const std::string host(reinterpret_cast<const char*>(dbuf->data()), dlen);
                          const uint16_t port = static_cast<uint16_t>(
                              (static_cast<uint16_t>((*dbuf)[dlen]) << 8U) | (*dbuf)[dlen + 1U]);
                          self->dial_upstream_for_socks5(host, port);
                        });
                  });
            } else {
              self->close_both();
            }
          });
    }

    void dial_upstream_for_socks5(const std::string& host, uint16_t port) {
      auto self = shared_from_this();
      resolver.async_resolve(
          host, std::to_string(port),
          [self](const asio::error_code& rec,
                 const asio::ip::tcp::resolver::results_type& eps) {
            if (rec) {
              self->close_both();
              return;
            }
            asio::async_connect(
                self->upstream_sock, eps,
                [self](const asio::error_code& cec, const asio::ip::tcp::endpoint&) {
                  if (!cec) {
                    self->owner.established_.fetch_add(1);
                  }
                  auto rep = std::make_shared<std::array<uint8_t, 10>>(
                      std::array<uint8_t, 10>{0x05U, static_cast<uint8_t>(cec ? 0x05U : 0x00U),
                                              0x00U, 0x01U, 127, 0, 0, 1, 0, 0});
                  asio::async_write(
                      self->client_sock, asio::buffer(*rep),
                      [self, rep, cec](const asio::error_code& wec, std::size_t) {
                        if (wec || cec) {
                          self->close_both();
                          return;
                        }
                        self->start_relay();
                      });
                });
          });
    }

    void handle_http_connect() {
      auto self = shared_from_this();
      asio::async_read(
          client_sock, asio::buffer(&one_byte, 1U),
          [self](const asio::error_code& ec, std::size_t) {
            if (ec) {
              self->close_both();
              return;
            }
            self->req_buf.push_back(self->one_byte);
            if (self->req_buf.size() > 8192U) {
              self->close_both();
              return;
            }
            const size_t n = self->req_buf.size();
            if (n >= 4U && self->req_buf[n - 4U] == '\r' && self->req_buf[n - 3U] == '\n' &&
                self->req_buf[n - 2U] == '\r' && self->req_buf[n - 1U] == '\n') {
              self->process_http_connect_request();
              return;
            }
            self->handle_http_connect();
          });
    }

    void process_http_connect_request() {
      auto self = shared_from_this();
      const size_t first_crlf = req_buf.find("\r\n");
      const std::string line = req_buf.substr(0, first_crlf);
      if (line.rfind("CONNECT ", 0) != 0) {
        close_both();
        return;
      }
      const size_t sp2 = line.find(' ', 8U);
      if (sp2 == std::string::npos) {
        close_both();
        return;
      }
      const std::string authority = line.substr(8U, sp2 - 8U);
      const size_t colon = authority.rfind(':');
      if (colon == std::string::npos) {
        close_both();
        return;
      }
      const std::string host = authority.substr(0, colon);
      const std::string port_str = authority.substr(colon + 1U);

      if (!owner.expected_user_.empty()) {
        const std::string expected_hdr =
            "Proxy-Authorization: Basic " +
            base64_encode_str(owner.expected_user_ + ":" + owner.expected_pass_);
        if (req_buf.find(expected_hdr) == std::string::npos) {
          owner.auth_failures_.fetch_add(1);
          auto resp = std::make_shared<std::string>(
              "HTTP/1.1 407 Proxy Authentication Required\r\n"
              "Proxy-Authenticate: Basic realm=\"teleneko-test\"\r\n\r\n");
          asio::async_write(client_sock, asio::buffer(*resp),
                            [self, resp](const asio::error_code&, std::size_t) {
                              self->close_both();
                            });
          return;
        }
      }

      resolver.async_resolve(
          host, port_str,
          [self](const asio::error_code& rec,
                 const asio::ip::tcp::resolver::results_type& eps) {
            if (rec) {
              self->close_both();
              return;
            }
            asio::async_connect(
                self->upstream_sock, eps,
                [self](const asio::error_code& cec, const asio::ip::tcp::endpoint&) {
                  if (cec) {
                    auto resp = std::make_shared<std::string>(
                        "HTTP/1.1 502 Bad Gateway\r\n\r\n");
                    asio::async_write(self->client_sock, asio::buffer(*resp),
                                      [self, resp](const asio::error_code&, std::size_t) {
                                        self->close_both();
                                      });
                    return;
                  }
                  self->owner.established_.fetch_add(1);
                  auto resp = std::make_shared<std::string>(
                      "HTTP/1.1 200 Connection Established\r\n\r\n");
                  asio::async_write(
                      self->client_sock, asio::buffer(*resp),
                      [self, resp](const asio::error_code& wec, std::size_t) {
                        if (wec) {
                          self->close_both();
                          return;
                        }
                        self->start_relay();
                      });
                });
          });
    }
  };

  void start_accept() {
    acceptor_.async_accept([this](const asio::error_code& ec, asio::ip::tcp::socket sock) {
      if (ec || stopped_.load()) return;
      accepted_.fetch_add(1);
      auto sess = std::make_shared<RelaySession>(*this, std::move(sock));
      sess->start();
      start_accept();
    });
  }

  Mode mode_;
  std::string expected_user_;
  std::string expected_pass_;
  asio::io_context io_ctx_;
  asio::ip::tcp::acceptor acceptor_;
  uint16_t port_ = 0;
  std::atomic<bool> stopped_{false};
  std::atomic<int> accepted_{0};
  std::atomic<int> established_{0};
  std::atomic<int> auth_failures_{0};
  std::thread thread_;
};

struct LiveGatewayFixture {
  TempDirGuard tmp;
  EphemeralPki pki;
  SqliteTrackAStore store;
  AuthenticationService auth;
  TrackAChatService track_a;
  RamOnlyFrameForwarder track_b;
  CasMediaStorage cas;
  TrackIsolationRouter router;
  std::unique_ptr<asio::io_context> io;
  std::unique_ptr<TlsFrameGateway> gateway;
  std::thread io_thread;
  uint16_t port = 0;

  static int64_t now_utc_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
  }

  explicit LiveGatewayFixture(std::string_view tag)
      : tmp(tag),
        store((tmp.dir / "track_a.db").string()),
        auth(store),
        track_a(store, Ed25519KeyPair::generate()),
        cas(tmp.dir / "media", store),
        router(track_a, track_b, &cas),
        io(std::make_unique<asio::io_context>()) {
    EXPECT_TRUE(generate_ephemeral_pki(tmp.dir, pki));
    EXPECT_TRUE(store.apply_migrations(load_sqlite_schema()).ok());
    const auto tak = X25519KeyPair::generate();
    ServerPolicyRecord pol;
    pol.default_retention_days = 30;
    pol.max_retention_days = 90;
    pol.self_recall_window_sec = 300;
    pol.guest_enabled = true;
    pol.active_audit_key_version = 1;
    pol.active_tak_pub = tak.public_key;
    pol.audit_policy_mode = AuditPolicyMode::Single;
    pol.active_audit_auditors = {AuditorPublicKey{"default", tak.public_key}};
    pol.updated_at_ms = now_utc_ms();
    EXPECT_TRUE(store.upsert_policy(pol).ok());
    router.set_auth_service(&auth);

    auto seed_user = [&](const std::string& uname, const std::string& pw) {
      UserRecord u;
      u.user_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
      u.username = uname;
      u.password_hash = *TotpAuthenticator::hash_secret_argon2id(pw);
      u.identity_ed25519_pub = Ed25519KeyPair::generate().public_key;
      u.status = "active";
      u.created_at_ms = now_utc_ms();
      EXPECT_TRUE(store.create_user(u).ok());
    };
    seed_user("alice", "AlicePass!1234");
    seed_user("bob", "BobPass!123456");

    TlsGatewayConfig gcfg;
    gcfg.bind_address = "127.0.0.1";
    gcfg.port = 0;
    gcfg.cert_chain_pem_path = pki.server_cert_pem.string();
    gcfg.private_key_pem_path = pki.server_key_pem.string();
    gateway = std::make_unique<TlsFrameGateway>(*io, gcfg, store, auth, track_a, track_b, router);
    gateway->start();
    port = gateway->bound_port();
    EXPECT_GT(port, 0U);
    io_thread = std::thread([this]() { io->run(); });
  }

  ~LiveGatewayFixture() {
    if (gateway) gateway->stop();
    if (io) io->stop();
    if (io_thread.joinable()) io_thread.join();
  }
};

uint16_t get_unused_loopback_port() {
  asio::io_context io;
  asio::ip::tcp::acceptor acc(io, asio::ip::tcp::endpoint(asio::ip::make_address("127.0.0.1"), 0));
  const uint16_t p = acc.local_endpoint().port();
  acc.close();
  return p;
}

TEST(ProxyTunnelE2ETest, Socks5AuthenticatedTunnelPreservesTls13SpkiTrackAAndTrackB) {
  LiveGatewayFixture fx("socks5_e2e");
  LoopbackTestProxy proxy(LoopbackTestProxy::Mode::Socks5, "teleneko", "s3cr3t@pw");

  auto make_engine = [&]() {
    teleneko::client::config::ClientRuntimeConfig cfg;
    cfg.server_host = "localhost";  // Forces SOCKS5 ATYP=0x03 remote domain resolution
    cfg.server_port = fx.port;
    cfg.ca_bundle_pem_path = fx.pki.ca_cert_pem.string();
    cfg.pinned_server_spki_sha256 = fx.pki.server_spki_sha256;
    cfg.proxy_url =
        "socks5h://teleneko:s3cr3t%40pw@127.0.0.1:" + std::to_string(proxy.port());
    cfg.verify_peer = true;
    cfg.auto_reconnect = false;
    return std::make_unique<ClientAppEngine>(std::move(cfg));
  };

  auto alice = make_engine();
  auto bob = make_engine();

  ASSERT_TRUE(alice->connect().ok);
  ASSERT_TRUE(bob->connect().ok);
  EXPECT_GE(proxy.tunnels_established(), 2);

  const auto a_login = alice->login("alice", "AlicePass!1234", "", "alice-socks5");
  ASSERT_TRUE(a_login.ok) << a_login.error;
  ASSERT_TRUE(a_login.value.has_value());
  const auto b_login = bob->login("bob", "BobPass!123456", "", "bob-socks5");
  ASSERT_TRUE(b_login.ok) << b_login.error;
  ASSERT_TRUE(b_login.value.has_value());

  // Verify full Track A E2EE chat over SOCKS5 tunnel.
  const auto chat = alice->create_chat("group", "Proxy Group", {b_login.value->user_id});
  ASSERT_TRUE(chat.ok) << chat.error;
  ASSERT_TRUE(chat.value.has_value());
  StructuredMessageContent msg_content;
  msg_content.kind = MessageContentKind::Text;
  msg_content.body = "hello via socks5h";
  const auto sent = alice->send_track_a_message(*chat.value, std::move(msg_content));
  ASSERT_TRUE(sent.ok) << sent.error;

  ASSERT_TRUE(bob->refresh_chats().ok);
  const auto synced = bob->sync_chat_latest(*chat.value, 20);
  ASSERT_TRUE(synced.ok) << synced.error;
  ASSERT_TRUE(synced.value.has_value());
  ASSERT_EQ(synced.value->items.size(), 1U);
  EXPECT_TRUE(synced.value->items[0].decrypted_ok);
  EXPECT_EQ(synced.value->items[0].content.body, "hello via socks5h");

  // Verify full Track B 1:1 Double Ratchet session over SOCKS5 tunnel.
  const auto offer =
      alice->initiate_track_b_session(b_login.value->user_id, b_login.value->device_id);
  ASSERT_TRUE(offer.ok) << offer.error;
  ASSERT_TRUE(offer.value.has_value());
  const std::string sid = *offer.value;

  bool bob_got_offer = false;
  for (int i = 0; i < 40 && !bob_got_offer; ++i) {
    const auto snap = bob->snapshot();
    for (const auto& s : snap.track_b_sessions) {
      if (s.session_id == sid && s.pending_accept) {
        bob_got_offer = true;
        break;
      }
    }
    if (!bob_got_offer) std::this_thread::sleep_for(std::chrono::milliseconds(25));
  }
  ASSERT_TRUE(bob_got_offer);
  ASSERT_TRUE(bob->accept_track_b_session(sid).ok);

  bool alice_active = false;
  for (int i = 0; i < 40 && !alice_active; ++i) {
    const auto snap = alice->snapshot();
    for (const auto& s : snap.track_b_sessions) {
      if (s.session_id == sid && s.active) {
        alice_active = true;
        break;
      }
    }
    if (!alice_active) std::this_thread::sleep_for(std::chrono::milliseconds(25));
  }
  ASSERT_TRUE(alice_active);

  const std::string secret_text = "ephemeral via socks5h";
  ASSERT_TRUE(alice
                  ->send_track_b_message(
                      sid,
                      std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(secret_text.data()),
                                               secret_text.size()),
                      30)
                  .ok);

  uint64_t volatile_id = 0;
  for (int i = 0; i < 40 && volatile_id == 0; ++i) {
    const auto snap = bob->snapshot();
    for (const auto& n : snap.track_b_unread_notices) {
      if (n.session_id == sid) {
        volatile_id = n.volatile_id;
        break;
      }
    }
    if (volatile_id == 0) std::this_thread::sleep_for(std::chrono::milliseconds(25));
  }
  ASSERT_NE(volatile_id, 0U);
  const auto burned = bob->read_and_burn_track_b_message(sid, volatile_id);
  ASSERT_TRUE(burned.ok) << burned.error;
  ASSERT_TRUE(burned.value.has_value());
  const std::string got_secret(reinterpret_cast<const char*>(burned.value->data()),
                               burned.value->size());
  EXPECT_EQ(got_secret, secret_text);

  alice->disconnect();
  bob->disconnect();
}

TEST(ProxyTunnelE2ETest, SpkiPinMismatchStillRejectedThroughSocks5Proxy) {
  LiveGatewayFixture fx("socks5_spki_mismatch");
  LoopbackTestProxy proxy(LoopbackTestProxy::Mode::Socks5, "", "");

  TlsClientConfig cfg;
  cfg.ca_bundle_pem_path = fx.pki.ca_cert_pem.string();
  cfg.pinned_server_spki_sha256 = std::string(64U, 'a');  // Deliberately wrong SPKI pin
  cfg.proxy_url = "socks5h://127.0.0.1:" + std::to_string(proxy.port());
  cfg.verify_peer = true;
  cfg.connect_timeout_sec = 5;

  TlsBinaryClient client(cfg);
  std::string err;
  EXPECT_FALSE(client.connect("127.0.0.1", fx.port, &err));
  EXPECT_NE(err.find("SPKI"), std::string::npos) << err;
  EXPECT_GE(proxy.tunnels_established(), 1);
}

TEST(ProxyTunnelE2ETest, HttpConnectAuthenticatedTunnelSucceedsAndPreservesSpki) {
  LiveGatewayFixture fx("http_connect_e2e");
  LoopbackTestProxy proxy(LoopbackTestProxy::Mode::HttpConnect, "proxyu", "proxyp");

  TlsClientConfig cfg;
  cfg.ca_bundle_pem_path = fx.pki.ca_cert_pem.string();
  cfg.pinned_server_spki_sha256 = fx.pki.server_spki_sha256;
  cfg.proxy_url = "http://proxyu:proxyp@127.0.0.1:" + std::to_string(proxy.port());
  cfg.verify_peer = true;
  cfg.connect_timeout_sec = 5;

  TlsBinaryClient client(cfg);
  std::string err;
  ASSERT_TRUE(client.connect("127.0.0.1", fx.port, &err)) << err;
  EXPECT_GE(proxy.tunnels_established(), 1);

  const auto sign_kp = Ed25519KeyPair::generate();
  const auto dh_kp = X25519KeyPair::generate();
  const auto resp = client.login(
      "alice", "AlicePass!1234", "", "", "http-connect-dev",
      sign_kp.public_key, dh_kp.public_key);
  ASSERT_TRUE(resp.has_value());
  EXPECT_FALSE(resp->user_id().empty());
  EXPECT_FALSE(resp->totp_required());
  client.close();
}

TEST(ProxyTunnelE2ETest, ProxyAuthFailuresAndUnreachableProxyReturnCleanErrors) {
  LiveGatewayFixture fx("proxy_errors");
  LoopbackTestProxy socks_proxy(LoopbackTestProxy::Mode::Socks5, "alice", "rightpass");
  LoopbackTestProxy http_proxy(LoopbackTestProxy::Mode::HttpConnect, "alice", "rightpass");

  // 1) Wrong SOCKS5 password -> strict failure.
  {
    TlsClientConfig cfg;
    cfg.ca_bundle_pem_path = fx.pki.ca_cert_pem.string();
    cfg.proxy_url = "socks5h://alice:wrongpass@127.0.0.1:" + std::to_string(socks_proxy.port());
    cfg.connect_timeout_sec = 5;
    TlsBinaryClient client(cfg);
    std::string err;
    EXPECT_FALSE(client.connect("127.0.0.1", fx.port, &err));
    EXPECT_NE(err.find("authentication"), std::string::npos) << err;
    EXPECT_GE(socks_proxy.auth_failures(), 1);
    EXPECT_EQ(socks_proxy.tunnels_established(), 0);
  }

  // 2) Wrong HTTP CONNECT password -> strict 407 failure.
  {
    TlsClientConfig cfg;
    cfg.ca_bundle_pem_path = fx.pki.ca_cert_pem.string();
    cfg.proxy_url = "http://alice:wrongpass@127.0.0.1:" + std::to_string(http_proxy.port());
    cfg.connect_timeout_sec = 5;
    TlsBinaryClient client(cfg);
    std::string err;
    EXPECT_FALSE(client.connect("127.0.0.1", fx.port, &err));
    EXPECT_NE(err.find("407"), std::string::npos) << err;
    EXPECT_GE(http_proxy.auth_failures(), 1);
    EXPECT_EQ(http_proxy.tunnels_established(), 0);
  }

  // 3) Unreachable proxy port -> fails cleanly with zero hang.
  {
    const uint16_t dead_port = get_unused_loopback_port();
    TlsClientConfig cfg;
    cfg.ca_bundle_pem_path = fx.pki.ca_cert_pem.string();
    cfg.proxy_url = "socks5h://127.0.0.1:" + std::to_string(dead_port);
    cfg.connect_timeout_sec = 3;
    TlsBinaryClient client(cfg);
    std::string err;
    EXPECT_FALSE(client.connect("127.0.0.1", fx.port, &err));
    EXPECT_FALSE(err.empty());
  }

  // 4) Empty proxy_url -> direct path works 100% unchanged and touches neither proxy.
  {
    TlsClientConfig cfg;
    cfg.ca_bundle_pem_path = fx.pki.ca_cert_pem.string();
    cfg.pinned_server_spki_sha256 = fx.pki.server_spki_sha256;
    cfg.proxy_url = "";
    cfg.connect_timeout_sec = 5;
    TlsBinaryClient client(cfg);
    std::string err;
    ASSERT_TRUE(client.connect("127.0.0.1", fx.port, &err)) << err;
    EXPECT_EQ(socks_proxy.tunnels_established(), 0);
    EXPECT_EQ(http_proxy.tunnels_established(), 0);
    client.close();
  }
}

}  // namespace

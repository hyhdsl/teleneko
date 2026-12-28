#include <CLI/CLI.hpp>
#include <asio.hpp>
#include <csignal>
#include <iostream>
#include <memory>
#include <string>

#include "teleneko/server/api/control_plane_http_server.hpp"
#include "teleneko/server/api/mcp_server_adapter.hpp"
#include "teleneko/server/api/review_http_api.hpp"
#include "teleneko/server/auth/authentication_service.hpp"
#include "teleneko/server/hardening/linux_process_hardening.hpp"
#include "teleneko/server/network/tls_frame_gateway.hpp"
#include "teleneko/server/network/track_isolation_router.hpp"
#include "teleneko/server/storage/mysql/mysql_track_a_store.hpp"
#include "teleneko/server/storage/sqlite/sqlite_track_a_store.hpp"
#include "teleneko/server/track_a/cas_media_storage.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"
#include "teleneko/server/track_b/ram_only_frame_forwarder.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"

int main(int argc, char** argv) {
  CLI::App app{"teleneko-server — C++20 Dual-Track Encrypted Chat Server (x86-64 Linux)"};

  std::string sqlite_db_path = "./data/track_a.db";
  std::string mysql_host;
  uint16_t mysql_port = 3306;
  std::string mysql_user = "teleneko";
  std::string mysql_password;
  std::string mysql_db = "teleneko";
  std::string media_root = "./data/media";

  std::string tls_bind = "0.0.0.0";
  uint16_t tls_port = 9443;
  std::string tls_cert_pem;
  std::string tls_key_pem;

  std::string control_bind = "127.0.0.1";
  uint16_t control_port = 8443;

  bool mcp_stdio_mode = false;
  bool allow_unhardened_dev = false;

  app.add_option("--db", sqlite_db_path, "SQLite Track A database path");
  app.add_option("--mysql-host", mysql_host, "MySQL 8.0 host (overrides SQLite when set)");
  app.add_option("--mysql-port", mysql_port, "MySQL 8.0 port");
  app.add_option("--mysql-user", mysql_user, "MySQL 8.0 user");
  app.add_option("--mysql-password", mysql_password, "MySQL 8.0 password");
  app.add_option("--mysql-db", mysql_db, "MySQL 8.0 database name");
  app.add_option("--media-root", media_root, "Track A CAS media root directory");
  app.add_option("--tls-bind", tls_bind, "TLS 1.3 binary gateway bind address");
  app.add_option("--tls-port", tls_port, "TLS 1.3 binary gateway port");
  app.add_option("--tls-cert", tls_cert_pem, "Server TLS certificate chain PEM path");
  app.add_option("--tls-key", tls_key_pem, "Server TLS private key PEM path");
  app.add_option("--control-bind", control_bind, "Control-plane HTTP (Review/MCP) bind address");
  app.add_option("--control-port", control_port, "Control-plane HTTP port");
  app.add_flag("--mcp-stdio", mcp_stdio_mode, "Run MCP JSON-RPC 2.0 adapter over stdio and exit");
  app.add_flag("--allow-unhardened-dev", allow_unhardened_dev,
               "Do not exit if Linux RLIMIT_CORE/PR_SET_DUMPABLE hardening fails");

  CLI11_PARSE(app, argc, argv);

  // Enforce Linux process hardening for RAM-only Track B zero-trace posture.
  const auto harden = teleneko::server::hardening::apply_linux_process_hardening(true);
  if ((!harden.core_dump_disabled || !harden.dumpable_cleared) && !allow_unhardened_dev) {
    std::cerr << "[FATAL] Linux process hardening failed: " << harden.diagnostic << "\n";
    return 1;
  }

  std::unique_ptr<teleneko::server::storage::ITrackAStore> store;
  if (!mysql_host.empty()) {
    teleneko::server::storage::MysqlConnectionConfig cfg;
    cfg.host = mysql_host;
    cfg.port = mysql_port;
    cfg.user = mysql_user;
    cfg.password = mysql_password;
    cfg.database = mysql_db;
    auto mysql_store = std::make_unique<teleneko::server::storage::MysqlTrackAStore>(cfg);
    if (!mysql_store->is_connected()) {
      std::cerr << "[FATAL] MySQL connection failed: " << mysql_store->last_connect_error() << "\n";
      return 1;
    }
    store = std::move(mysql_store);
  } else {
    auto sqlite_store = std::make_unique<teleneko::server::storage::SqliteTrackAStore>(sqlite_db_path);
    if (!sqlite_store->is_open()) {
      std::cerr << "[FATAL] Failed to open SQLite DB: " << sqlite_db_path << "\n";
      return 1;
    }
    store = std::move(sqlite_store);
  }

  teleneko::server::track_a::TrackAChatService track_a(
      *store, teleneko::shared::crypto::Ed25519KeyPair::generate());
  teleneko::server::api::McpServerAdapter mcp_adapter(*store, track_a);

  if (mcp_stdio_mode) {
    teleneko::server::api::run_mcp_stdio_loop(mcp_adapter, "mcp_stdio_client", std::cin, std::cout);
    return 0;
  }

  if (tls_cert_pem.empty() || tls_key_pem.empty()) {
    std::cerr << "[FATAL] --tls-cert and --tls-key are required for TLS 1.3 gateway mode\n";
    return 2;
  }

  teleneko::server::auth::AuthenticationService auth_svc(*store);
  teleneko::server::track_a::CasMediaStorage cas(media_root, *store);
  teleneko::server::track_b::RamOnlyFrameForwarder track_b;
  teleneko::server::network::TrackIsolationRouter router(track_a, track_b, &cas);
  teleneko::server::api::ReviewHttpApi review_api(*store, track_a);

  asio::io_context io_ctx;
  teleneko::server::network::TlsGatewayConfig gcfg{tls_bind, tls_port, tls_cert_pem, tls_key_pem};
  teleneko::server::network::TlsFrameGateway gateway(
      io_ctx, gcfg, *store, auth_svc, track_a, track_b, router);

  teleneko::server::api::ControlPlaneHttpConfig hcfg{control_bind, control_port};
  teleneko::server::api::ControlPlaneHttpServer control_http(io_ctx, hcfg, review_api, mcp_adapter);

  asio::signal_set signals(io_ctx, SIGINT, SIGTERM);
  signals.async_wait([&](const asio::error_code&, int) {
    gateway.stop();  // Broadcasts TrackBShutdownWipe to all online Track B peers
    control_http.stop();
    io_ctx.stop();
  });

  gateway.start();
  control_http.start();
  std::cout << "[INFO] teleneko-server listening: TLS 1.3 on " << tls_bind << ":"
            << gateway.bound_port() << ", Control HTTP on " << control_bind << ":"
            << control_http.bound_port() << "\n";
  io_ctx.run();
  return 0;
}

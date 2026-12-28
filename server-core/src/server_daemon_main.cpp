/**
 * @file server_daemon_main.cpp
 * @brief Entry point for the `teleneko-server` dual-track encrypted chat daemon.
 *
 * Parses CLI11 flags, loads TOML configuration and `TELENEKO_*` environment
 * overrides, applies Linux process hardening (`RLIMIT_CORE=0`, `PR_SET_DUMPABLE=0`,
 * best-effort `mlockall`), initializes SQLite or MySQL Track A storage, and runs
 * either the MCP stdio loop (`--mcp-stdio`) or the concurrent TLS 1.3 frame gateway
 * and HTTP/1.1 control-plane server with SIGINT/SIGTERM graceful Track B wipe.
 */
#include <CLI/CLI.hpp>
#include <asio.hpp>
#include <csignal>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <string>

#include "teleneko/server/api/control_plane_http_server.hpp"
#include "teleneko/server/api/mcp_server_adapter.hpp"
#include "teleneko/server/api/review_http_api.hpp"
#include "teleneko/server/auth/authentication_service.hpp"
#include "teleneko/server/config/server_toml_config.hpp"
#include "teleneko/server/hardening/linux_process_hardening.hpp"
#include "teleneko/server/logging/structured_jsonl_logger.hpp"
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

  std::string config_path;
  if (const char* env_cfg = std::getenv("TELENEKO_CONFIG"); env_cfg != nullptr) {
    config_path = env_cfg;
  }

  std::string cli_db_path;
  std::string cli_mysql_host;
  uint16_t cli_mysql_port = 3306;
  std::string cli_mysql_user;
  std::string cli_mysql_password;
  std::string cli_mysql_db;
  std::string cli_media_root;

  std::string cli_tls_bind;
  uint16_t cli_tls_port = 9443;
  std::string cli_tls_cert;
  std::string cli_tls_key;

  std::string cli_control_bind;
  uint16_t cli_control_port = 8443;

  std::string cli_log_format;
  std::string cli_log_level;
  std::string cli_log_file;

  bool mcp_stdio_mode = false;
  bool cli_allow_unhardened = false;

  app.add_option("-c,--config", config_path, "TOML configuration file path (env: TELENEKO_CONFIG)");
  auto* opt_db = app.add_option("--db", cli_db_path, "SQLite Track A database path");
  auto* opt_mhost = app.add_option("--mysql-host", cli_mysql_host, "MySQL 8.0 host (overrides SQLite)");
  auto* opt_mport = app.add_option("--mysql-port", cli_mysql_port, "MySQL 8.0 port");
  auto* opt_muser = app.add_option("--mysql-user", cli_mysql_user, "MySQL 8.0 user");
  auto* opt_mpass = app.add_option("--mysql-password", cli_mysql_password, "MySQL 8.0 password");
  auto* opt_mdb = app.add_option("--mysql-db", cli_mysql_db, "MySQL 8.0 database name");
  auto* opt_media = app.add_option("--media-root", cli_media_root, "Track A CAS media root directory");
  auto* opt_tbind = app.add_option("--tls-bind", cli_tls_bind, "TLS 1.3 binary gateway bind address");
  auto* opt_tport = app.add_option("--tls-port", cli_tls_port, "TLS 1.3 binary gateway port");
  auto* opt_tcert = app.add_option("--tls-cert", cli_tls_cert, "Server TLS certificate chain PEM path");
  auto* opt_tkey = app.add_option("--tls-key", cli_tls_key, "Server TLS private key PEM path");
  auto* opt_cbind = app.add_option("--control-bind", cli_control_bind, "Control-plane HTTP bind address");
  auto* opt_cport = app.add_option("--control-port", cli_control_port, "Control-plane HTTP port");
  auto* opt_lfmt = app.add_option("--log-format", cli_log_format, "Log format: jsonl (default) | text");
  auto* opt_llvl = app.add_option("--log-level", cli_log_level, "Log level: debug | info | warn | error");
  auto* opt_lfile = app.add_option("--log-file", cli_log_file, "Rotating log file path (default: stderr)");
  app.add_flag("--mcp-stdio", mcp_stdio_mode, "Run MCP JSON-RPC 2.0 adapter over stdio and exit");
  auto* opt_unh = app.add_flag("--allow-unhardened-dev", cli_allow_unhardened,
                               "Do not exit if Linux RLIMIT_CORE/PR_SET_DUMPABLE hardening fails");

  CLI11_PARSE(app, argc, argv);

  // Precedence: CLI flags > TELENEKO_* env vars > TOML config > defaults.
  teleneko::server::config::ServerRuntimeConfig cfg;
  if (!config_path.empty()) {
    std::string err;
    if (!teleneko::server::config::load_server_config_toml(config_path, cfg, &err)) {
      std::cerr << "{\"level\":\"fatal\",\"component\":\"config\",\"event\":\"toml_load_failed\",\"fields\":{\"error\":"
                << nlohmann::json(err).dump() << "}}\n";
      return 2;
    }
  }
  teleneko::server::config::apply_server_config_env(cfg);

  if (opt_db->count() > 0) cfg.sqlite_db_path = cli_db_path;
  if (opt_mhost->count() > 0) cfg.mysql_host = cli_mysql_host;
  if (opt_mport->count() > 0) cfg.mysql_port = cli_mysql_port;
  if (opt_muser->count() > 0) cfg.mysql_user = cli_mysql_user;
  if (opt_mpass->count() > 0) cfg.mysql_password = cli_mysql_password;
  if (opt_mdb->count() > 0) cfg.mysql_db = cli_mysql_db;
  if (opt_media->count() > 0) cfg.media_root = cli_media_root;
  if (opt_tbind->count() > 0) cfg.tls_bind = cli_tls_bind;
  if (opt_tport->count() > 0) cfg.tls_port = cli_tls_port;
  if (opt_tcert->count() > 0) cfg.tls_cert_pem = cli_tls_cert;
  if (opt_tkey->count() > 0) cfg.tls_key_pem = cli_tls_key;
  if (opt_cbind->count() > 0) cfg.control_bind = cli_control_bind;
  if (opt_cport->count() > 0) cfg.control_port = cli_control_port;
  if (opt_lfmt->count() > 0) {
    cfg.logging.format = teleneko::server::logging::StructuredJsonlLogger::parse_format(cli_log_format);
  }
  if (opt_llvl->count() > 0) {
    cfg.logging.level = teleneko::server::logging::StructuredJsonlLogger::parse_level(cli_log_level);
  }
  if (opt_lfile->count() > 0) cfg.logging.file_path = cli_log_file;
  if (opt_unh->count() > 0) cfg.allow_unhardened_dev = cli_allow_unhardened;

  teleneko::server::logging::StructuredJsonlLogger logger(cfg.logging);

  // Enforce Linux process hardening for RAM-only Track B zero-trace posture.
  const auto harden = teleneko::server::hardening::apply_linux_process_hardening(true);
  if ((!harden.core_dump_disabled || !harden.dumpable_cleared) && !cfg.allow_unhardened_dev) {
    logger.fatal("hardening", "linux_hardening_failed", {{"diagnostic", harden.diagnostic}});
    return 1;
  }
  logger.info("hardening", "linux_hardening_applied",
              {{"core_dump_disabled", harden.core_dump_disabled},
               {"dumpable_cleared", harden.dumpable_cleared}});

  // Initialize Track A persistent backend: MySQL 8.0+ when mysql_host is configured, else SQLite3.
  std::unique_ptr<teleneko::server::storage::ITrackAStore> store;
  if (!cfg.mysql_host.empty()) {
    teleneko::server::storage::MysqlConnectionConfig mcfg;
    mcfg.host = cfg.mysql_host;
    mcfg.port = cfg.mysql_port;
    mcfg.user = cfg.mysql_user;
    mcfg.password = cfg.mysql_password;
    mcfg.database = cfg.mysql_db;
    auto mysql_store = std::make_unique<teleneko::server::storage::MysqlTrackAStore>(mcfg);
    if (!mysql_store->is_connected()) {
      logger.fatal("storage", "mysql_connect_failed",
                   {{"host", cfg.mysql_host}, {"error", mysql_store->last_connect_error()}});
      return 1;
    }
    logger.info("storage", "mysql_connected",
                {{"host", cfg.mysql_host}, {"port", cfg.mysql_port}, {"database", cfg.mysql_db}});
    store = std::move(mysql_store);
  } else {
    auto sqlite_store = std::make_unique<teleneko::server::storage::SqliteTrackAStore>(cfg.sqlite_db_path);
    if (!sqlite_store->is_open()) {
      logger.fatal("storage", "sqlite_open_failed", {{"db_path", cfg.sqlite_db_path}});
      return 1;
    }
    logger.info("storage", "sqlite_opened", {{"db_path", cfg.sqlite_db_path}});
    store = std::move(sqlite_store);
  }

  teleneko::server::track_a::TrackAChatService track_a(
      *store, teleneko::shared::crypto::Ed25519KeyPair::generate());
  teleneko::server::api::McpServerAdapter mcp_adapter(*store, track_a);

  // Optional stdio-only mode for direct MCP client integration (no TLS/HTTP sockets opened).
  if (mcp_stdio_mode) {
    logger.info("mcp", "stdio_mode_started");
    teleneko::server::api::run_mcp_stdio_loop(mcp_adapter, "mcp_stdio_client", std::cin, std::cout);
    return 0;
  }

  if (cfg.tls_cert_pem.empty() || cfg.tls_key_pem.empty()) {
    logger.fatal("tls", "missing_tls_credentials",
                 {{"hint", "provide --tls-cert/--tls-key or [tls] in TOML config"}});
    return 2;
  }

  teleneko::server::auth::AuthenticationService auth_svc(*store);
  teleneko::server::track_a::CasMediaStorage cas(cfg.media_root, *store);
  teleneko::server::track_b::RamOnlyFrameForwarder track_b;
  teleneko::server::network::TrackIsolationRouter router(track_a, track_b, &cas);
  teleneko::server::api::ReviewHttpApi review_api(*store, track_a);

  asio::io_context io_ctx;
  teleneko::server::network::TlsGatewayConfig gcfg{
      cfg.tls_bind, cfg.tls_port, cfg.tls_cert_pem, cfg.tls_key_pem};
  teleneko::server::network::TlsFrameGateway gateway(
      io_ctx, gcfg, *store, auth_svc, track_a, track_b, router);

  teleneko::server::api::ControlPlaneHttpConfig hcfg{cfg.control_bind, cfg.control_port};
  teleneko::server::api::ControlPlaneHttpServer control_http(io_ctx, hcfg, review_api, mcp_adapter);

  // Wire SIGINT/SIGTERM handler to trigger graceful Track B shutdown-wipe before stopping io_ctx.
  asio::signal_set signals(io_ctx, SIGINT, SIGTERM);
  signals.async_wait([&](const asio::error_code&, int signo) {
    logger.info("daemon", "graceful_shutdown_started", {{"signal", signo}});
    gateway.stop();  // Broadcasts TrackBShutdownWipe to all online Track B peers
    control_http.stop();
    io_ctx.stop();
  });

  gateway.start();
  control_http.start();
  logger.info("daemon", "server_listening",
              {{"tls_bind", cfg.tls_bind},
               {"tls_port", gateway.bound_port()},
               {"control_bind", cfg.control_bind},
               {"control_port", control_http.bound_port()}});
  io_ctx.run();
  logger.info("daemon", "server_stopped");
  return 0;
}

/**
 * @file cli_commands.cpp
 * @brief Implementation of lifecycle commands (`init`, `backup`, `prune`),
 *        offline Track A audit decryption (`audit decrypt`), and the CLI11
 *        command-tree router (`run_cli_argv`).
 */

#include "cli_commands.hpp"

#include <CLI/CLI.hpp>
#include <sqlite3.h>
#include <sys/stat.h>

#include <fstream>
#include <nlohmann/json.hpp>
#include <vector>

#include "cli_admin_commands.hpp"
#include "teleneko/server/audit/offline_audit_decryptor.hpp"
#include "teleneko/server/policy/retention_policy_engine.hpp"
#include "teleneko/server/track_a/cas_media_storage.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"

namespace teleneko::cli {

namespace {

/**
 * @brief Merges legacy direct `db_path`/`media_root` struct fields into a
 *        StoreConnectionConfig and backfills unset values from `TELENEKO_*` env vars.
 */
StoreConnectionConfig merge_conn(StoreConnectionConfig base,
                                 const std::filesystem::path& legacy_db,
                                 const std::filesystem::path& legacy_media) {
  if (base.sqlite_db_path.empty() && !legacy_db.empty()) {
    base.sqlite_db_path = legacy_db;
  }
  if (base.media_root.empty() && !legacy_media.empty()) {
    base.media_root = legacy_media;
  }
  base.apply_env_defaults();
  return base;
}

}  // namespace

CliExitCode run_cmd_init(const InitOptions& opts,
                         const OutputStyle& style,
                         std::ostream& out,
                         std::ostream& err) {
  const auto conn = merge_conn(opts.conn, opts.db_path, opts.media_root);
  if ((!conn.uses_mysql() && conn.sqlite_db_path.empty()) || opts.offline_tak_priv_out.empty()) {
    err << style.err_tag() << "--db (or --mysql-host) and --tak-priv-out are required\n";
    return CliExitCode::InvalidArguments;
  }

  std::error_code ec;
  if (!conn.uses_mysql() && conn.sqlite_db_path.has_parent_path()) {
    std::filesystem::create_directories(conn.sqlite_db_path.parent_path(), ec);
  }
  if (!conn.media_root.empty()) {
    std::filesystem::create_directories(conn.media_root / "blobs", ec);
  }
  if (opts.offline_tak_priv_out.has_parent_path()) {
    std::filesystem::create_directories(opts.offline_tak_priv_out.parent_path(), ec);
  }

  // Load backend-specific initial Track A schema SQL and apply migrations.
  const std::filesystem::path mig_path =
      std::filesystem::path(TELENEKO_MIGRATIONS_DIR) /
      (conn.uses_mysql() ? "mysql/0001_initial_track_a_schema.sql"
                         : "sqlite/0001_initial_track_a_schema.sql");
  const std::string mig_sql = load_text_file(mig_path);
  if (mig_sql.empty()) {
    err << style.err_tag() << "failed to read migration SQL: " << mig_path.string() << "\n";
    return CliExitCode::RuntimeError;
  }

  std::string open_err;
  auto store = open_track_a_store(conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }
  if (auto st = store->apply_migrations(mig_sql); !st.ok()) {
    err << style.err_tag() << "migration failed: " << st.message << "\n";
    return CliExitCode::RuntimeError;
  }

  // Generate Tenant Audit Keypair: TAK_pub stored in server_policies; TAK_priv written offline (0600).
  const auto tak_kp = shared::crypto::X25519KeyPair::generate();
  {
    std::ofstream key_out(opts.offline_tak_priv_out, std::ios::trunc);
    if (!key_out) {
      err << style.err_tag() << "failed to write offline TAK_priv file\n";
      return CliExitCode::RuntimeError;
    }
    const std::string priv_hex = bytes_to_hex(tak_kp.secret_key.span());
    key_out << priv_hex << "\n";
    key_out.close();
    (void)chmod(opts.offline_tak_priv_out.c_str(), S_IRUSR | S_IWUSR);
  }

  server::storage::ServerPolicyRecord pol;
  pol.guest_enabled = opts.guest_enabled;
  pol.guest_ttl_sec = opts.guest_ttl_sec;
  pol.default_retention_days = opts.default_retention_days;
  pol.max_retention_days = opts.max_retention_days;
  pol.active_audit_key_version = 1;
  pol.active_tak_pub = tak_kp.public_key;
  pol.updated_at_ms = current_utc_ms();
  if (auto st = store->upsert_policy(pol); !st.ok()) {
    err << style.err_tag() << "failed to store initial server_policies: " << st.message << "\n";
    return CliExitCode::RuntimeError;
  }

  if (style.json_output) {
    out << nlohmann::json{
               {"backend", conn.uses_mysql() ? "mysql" : "sqlite"},
               {"target", conn.uses_mysql() ? conn.mysql_host : conn.sqlite_db_path.string()},
               {"audit_key_version", 1},
               {"tak_pub", bytes_to_hex(tak_kp.public_key)},
               {"tak_priv_path", opts.offline_tak_priv_out.string()},
           }
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Initialized Track A database ("
        << (conn.uses_mysql() ? ("mysql://" + conn.mysql_host + "/" + conn.mysql_db)
                              : conn.sqlite_db_path.string())
        << ")\n";
    out << style.ok_tag() << "TAK_pub (v1): " << bytes_to_hex(tak_kp.public_key) << "\n";
    out << style.warn_tag() << "Move offline TAK_priv (" << opts.offline_tak_priv_out.string()
        << ") to air-gapped storage before starting server-core.\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_backup(const BackupOptions& opts,
                           const OutputStyle& style,
                           std::ostream& out,
                           std::ostream& err) {
  const auto conn = merge_conn(opts.conn, opts.db_path, opts.media_root);
  if (conn.uses_mysql()) {
    err << style.err_tag()
        << "SQLite online backup does not apply to MySQL; use mysqldump --single-transaction + CAS sync\n";
    return CliExitCode::InvalidArguments;
  }
  if (conn.sqlite_db_path.empty() || opts.output_dir.empty()) {
    err << style.err_tag() << "--db and --out are required\n";
    return CliExitCode::InvalidArguments;
  }

  std::error_code ec;
  std::filesystem::create_directories(opts.output_dir, ec);
  const auto dst_db_path = opts.output_dir / "track_a_backup.db";

  sqlite3* src = nullptr;
  sqlite3* dst = nullptr;
  if (sqlite3_open_v2(conn.sqlite_db_path.c_str(), &src, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK) {
    err << style.err_tag() << "failed to open source DB\n";
    if (src) sqlite3_close(src);
    return CliExitCode::RuntimeError;
  }
  if (sqlite3_open_v2(dst_db_path.c_str(), &dst, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr) != SQLITE_OK) {
    err << style.err_tag() << "failed to open destination backup DB\n";
    sqlite3_close(src);
    if (dst) sqlite3_close(dst);
    return CliExitCode::RuntimeError;
  }

  // Execute a consistent hot backup using the SQLite Online Backup API so
  // concurrent readers/writers (WAL mode) do not corrupt the snapshot.
  sqlite3_backup* backup = sqlite3_backup_init(dst, "main", src, "main");
  if (backup == nullptr) {
    err << style.err_tag() << "sqlite3_backup_init failed\n";
    sqlite3_close(dst);
    sqlite3_close(src);
    return CliExitCode::RuntimeError;
  }
  const int step_rc = sqlite3_backup_step(backup, -1);
  (void)sqlite3_backup_finish(backup);
  sqlite3_close(dst);
  sqlite3_close(src);

  if (step_rc != SQLITE_DONE) {
    err << style.err_tag() << "SQLite online backup incomplete\n";
    return CliExitCode::RuntimeError;
  }

  if (!conn.media_root.empty() && std::filesystem::exists(conn.media_root / "blobs", ec)) {
    std::filesystem::copy(conn.media_root / "blobs",
                          opts.output_dir / "blobs",
                          std::filesystem::copy_options::recursive |
                              std::filesystem::copy_options::overwrite_existing,
                          ec);
    if (ec) {
      err << style.err_tag() << "CAS blobs copy failed: " << ec.message() << "\n";
      return CliExitCode::RuntimeError;
    }
  }

  if (style.json_output) {
    out << nlohmann::json{{"backup_dir", opts.output_dir.string()}, {"db_file", dst_db_path.string()}}
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Backup completed: " << opts.output_dir.string() << "\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_prune(const PruneOptions& opts,
                          const OutputStyle& style,
                          std::ostream& out,
                          std::ostream& err) {
  using shared::identity::EntityPrefix;
  using shared::identity::PrefixedUuidV7;

  // Track B invariant: ephemeral sessions have zero DB persistence and cannot be pruned.
  if (opts.chat_id.rfind("s_", 0) == 0) {
    err << style.err_tag() << "Track B sessions (s_*) have no persistent storage to prune\n";
    return CliExitCode::PolicyOrTrackViolation;
  }
  if (!PrefixedUuidV7::parse_expecting(opts.chat_id, EntityPrefix::ChatA).has_value()) {
    err << style.err_tag() << "invalid Track A --chat-id (expected c_<uuidv7>)\n";
    return CliExitCode::InvalidArguments;
  }

  const auto conn = merge_conn(opts.conn, opts.db_path, opts.media_root);
  std::string open_err;
  auto store = open_track_a_store(conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  const auto pol = store->get_policy();
  const auto chat = store->find_chat(opts.chat_id);
  if (!pol.ok() || !chat.ok()) {
    err << style.err_tag() << "policy or chat not found\n";
    return CliExitCode::RuntimeError;
  }

  const int64_t now_ms = (opts.now_ms > 0) ? opts.now_ms : current_utc_ms();
  const server::policy::RetentionPolicyConfig cfg{pol.value->default_retention_days,
                                                  pol.value->max_retention_days};
  const int64_t cutoff_ms = server::policy::RetentionPolicyEngine::compute_effective_cutoff_ms(
      now_ms, cfg, chat.value->retention_days_override);

  const auto pruned_msgs = store->prune_expired_messages(opts.chat_id, cutoff_ms);
  if (!pruned_msgs.ok()) {
    err << style.err_tag() << "prune messages failed: " << pruned_msgs.status.message << "\n";
    return CliExitCode::RuntimeError;
  }

  uint64_t reclaimed_blobs = 0;
  if (!conn.media_root.empty()) {
    server::track_a::CasMediaStorage cas(conn.media_root, *store);
    const auto gc = cas.prune_unreferenced_blobs();
    if (!gc.ok()) {
      err << style.err_tag() << "CAS GC failed: " << gc.status.message << "\n";
      return CliExitCode::RuntimeError;
    }
    reclaimed_blobs = *gc.value;
  }

  if (style.json_output) {
    out << nlohmann::json{{"chat_id", opts.chat_id},
                          {"pruned_messages", *pruned_msgs.value},
                          {"reclaimed_blobs", reclaimed_blobs}}
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Pruned " << *pruned_msgs.value << " expired messages and reclaimed "
        << reclaimed_blobs << " unreferenced CAS blobs\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_audit_decrypt(const AuditDecryptOptions& opts,
                                  const OutputStyle& style,
                                  std::ostream& out,
                                  std::ostream& err) {
  using shared::identity::EntityPrefix;
  using shared::identity::PrefixedUuidV7;

  // Track B invariant: refuse any attempt to run offline audit decryption on s_* sessions.
  if (opts.chat_id.rfind("s_", 0) == 0 ||
      PrefixedUuidV7::parse_expecting(opts.chat_id, EntityPrefix::SecretB).has_value()) {
    err << style.err_tag() << "Track B sessions (s_*) are excluded from audit decryption\n";
    return CliExitCode::PolicyOrTrackViolation;
  }
  if (!PrefixedUuidV7::parse_expecting(opts.chat_id, EntityPrefix::ChatA).has_value() ||
      !PrefixedUuidV7::parse_expecting(opts.message_id, EntityPrefix::Message).has_value()) {
    err << style.err_tag() << "invalid --chat-id or --message-id\n";
    return CliExitCode::InvalidArguments;
  }

  std::vector<std::filesystem::path> key_paths = opts.offline_tak_priv_paths;
  if (!opts.offline_tak_priv_path.empty()) {
    key_paths.push_back(opts.offline_tak_priv_path);
  }
  if (key_paths.empty()) {
    err << style.err_tag() << "at least one --tak-priv hex key file is required\n";
    return CliExitCode::InvalidArguments;
  }

  std::vector<shared::crypto::SecureByteBuffer> secret_keys;
  secret_keys.reserve(key_paths.size());
  for (const auto& kp : key_paths) {
    const std::string key_hex = load_text_file(kp);
    auto tak_priv = hex_to_secure_bytes(key_hex);
    if (!tak_priv.has_value() || tak_priv->size() != 32) {
      for (auto& sk : secret_keys) sk.wipe();
      err << style.err_tag() << "failed to load 32-byte offline TAK_priv hex key: "
          << kp.string() << "\n";
      return CliExitCode::RuntimeError;
    }
    secret_keys.push_back(std::move(*tak_priv));
  }

  const auto conn = merge_conn(opts.conn, opts.db_path, {});
  std::string open_err;
  auto store = open_track_a_store(conn, &open_err);
  if (!store) {
    for (auto& sk : secret_keys) sk.wipe();
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  const auto retained = store->fetch_retained_message(opts.chat_id, opts.message_id);
  if (!retained.ok()) {
    for (auto& sk : secret_keys) sk.wipe();
    err << style.err_tag() << "retained message not found\n";
    return CliExitCode::RuntimeError;
  }

  // Decrypt the retained Track A envelope offline (supports Single, AnyOfN, and AllOfN)
  // and immediately wipe all secret keys from RAM.
  auto plaintext = server::audit::decrypt_retained_message_multi_offline(*retained.value, secret_keys);
  for (auto& sk : secret_keys) sk.wipe();
  if (!plaintext.has_value()) {
    err << style.err_tag()
        << "offline audit decryption failed (wrong/insufficient keys or tampered envelope)\n";
    return CliExitCode::RuntimeError;
  }

  // Record a tamper-evident audit_logs entry documenting this offline decryption.
  server::track_a::TrackAChatService audit_recorder(*store, shared::crypto::Ed25519KeyPair::generate());
  (void)audit_recorder.record_audit_event(
      opts.operator_id, "cli", "CLI_AUDIT_DECRYPT_RETAINED",
      opts.chat_id, opts.message_id,
      "{\"recall_event_id\":\"" + retained.value->recall_event_id + "\"}",
      current_utc_ms());

  // Copy plaintext for output emission and wipe the SecureByteBuffer immediately.
  const std::string pt_str(reinterpret_cast<const char*>(plaintext->data()), plaintext->size());
  plaintext->wipe();
  if (style.json_output) {
    out << nlohmann::json{{"chat_id", opts.chat_id},
                          {"message_id", opts.message_id},
                          {"plaintext", pt_str}}
               .dump(2)
        << "\n";
  } else {
    out << pt_str << "\n";
  }
  return CliExitCode::Ok;
}

int run_cli_argv(int argc,
                 const char* const* argv,
                 const OutputStyle& base_style,
                 std::ostream& out,
                 std::ostream& err) {
  CLI::App app{"teleneko — production server operations & audit CLI"};
  app.set_version_flag("-V,--version", "teleneko 0.1.0");
  app.require_subcommand(1);
  app.fallthrough(true);

  auto* cmd_version = app.add_subcommand("version", "Print teleneko CLI version");
  cmd_version->fallthrough(true);

  StoreConnectionConfig global_conn;
  bool json_flag = base_style.json_output;
  app.add_option("-c,--config", global_conn.config_toml_path, "TOML configuration file path (env: TELENEKO_CONFIG)");
  app.add_option("--db", global_conn.sqlite_db_path, "SQLite Track A database path (env: TELENEKO_DB)");
  app.add_option("--mysql-host", global_conn.mysql_host, "MySQL 8.0 host (env: TELENEKO_MYSQL_HOST)");
  app.add_option("--mysql-port", global_conn.mysql_port, "MySQL 8.0 port (default: 3306)");
  app.add_option("--mysql-user", global_conn.mysql_user, "MySQL 8.0 user (default: teleneko)");
  app.add_option("--mysql-password", global_conn.mysql_password, "MySQL 8.0 password");
  app.add_option("--mysql-db", global_conn.mysql_db, "MySQL 8.0 database name (default: teleneko)");
  app.add_flag("--mysql-require-tls", global_conn.mysql_require_tls,
               "Enforce TLS for MySQL 8.0 transport (env: TELENEKO_MYSQL_REQUIRE_TLS)");
  app.add_option("--mysql-ssl-ca", global_conn.mysql_ssl_ca_pem,
                 "Optional PEM CA bundle for MySQL 8.0 server verification (env: TELENEKO_MYSQL_SSL_CA)");
  app.add_option("--mysql-ssl-cert", global_conn.mysql_ssl_cert_pem,
                 "Optional PEM client certificate for MySQL 8.0 mTLS (env: TELENEKO_MYSQL_SSL_CERT)");
  app.add_option("--mysql-ssl-key", global_conn.mysql_ssl_key_pem,
                 "Optional PEM client private key for MySQL 8.0 mTLS (env: TELENEKO_MYSQL_SSL_KEY)");
  app.add_option("--media-root", global_conn.media_root, "Track A CAS media root directory (env: TELENEKO_MEDIA_ROOT)");
  app.add_option("--totp-kek-file", global_conn.totp_kek_file, "Optional 32-byte hex TOTP at-rest KEK file (env: TELENEKO_TOTP_KEK_FILE)");
  app.add_flag("--require-totp-kek", global_conn.require_totp_kek, "Refuse plaintext TOTP secret writes when --totp-kek-file is omitted (env: TELENEKO_REQUIRE_TOTP_KEK)");
  app.add_flag("--json", json_flag, "Emit machine-readable JSON output");

  // --- Top-level lifecycle commands ---
  InitOptions init_opts;
  auto* cmd_init = app.add_subcommand("init", "Initialize Track A database and offline TAK keypair");
  cmd_init->fallthrough(true);
  cmd_init->add_option("--tak-priv-out", init_opts.offline_tak_priv_out, "Output path for offline TAK_priv")->required();
  cmd_init->add_flag("--guest-enabled", init_opts.guest_enabled, "Enable Track A guest leases");
  cmd_init->add_option("--guest-ttl", init_opts.guest_ttl_sec, "Guest lease TTL in seconds");
  cmd_init->add_option("--default-retention-days", init_opts.default_retention_days, "Default retention days");
  cmd_init->add_option("--max-retention-days", init_opts.max_retention_days, "Max retention days");

  BackupOptions backup_opts;
  auto* cmd_backup = app.add_subcommand("backup", "Consistent online backup of SQLite Track A DB and CAS media");
  cmd_backup->fallthrough(true);
  cmd_backup->add_option("--out", backup_opts.output_dir, "Backup output directory")->required();

  PruneOptions prune_opts;
  auto* cmd_prune = app.add_subcommand("prune", "Prune expired Track A messages and unreferenced CAS blobs");
  cmd_prune->fallthrough(true);
  cmd_prune->add_option("--chat-id", prune_opts.chat_id, "Target Track A chat ID (c_<uuidv7>)")->required();
  cmd_prune->add_option("--now-ms", prune_opts.now_ms, "Override UTC epoch ms (optional)");

  // --- user command tree ---
  auto* grp_user = app.add_subcommand("user", "Manage registered Track A/B user accounts");
  grp_user->require_subcommand(1);
  grp_user->fallthrough(true);

  UserCreateOptions user_create_opts;
  auto* cmd_user_create = grp_user->add_subcommand("create", "Create a registered user account");
  cmd_user_create->fallthrough(true);
  cmd_user_create->add_option("--username", user_create_opts.username, "Unique username")->required();
  cmd_user_create->add_option("--password", user_create_opts.password, "Account password")->required();
  cmd_user_create->add_flag("--enable-totp", user_create_opts.enable_totp, "Enable TOTP 2FA and generate recovery codes");
  cmd_user_create->add_option("--recovery-codes", user_create_opts.recovery_code_count, "Number of recovery codes to generate");

  UserListOptions user_list_opts;
  auto* cmd_user_list = grp_user->add_subcommand("list", "List registered users");
  cmd_user_list->fallthrough(true);
  cmd_user_list->add_option("--limit", user_list_opts.limit, "Maximum users to list");

  UserInfoOptions user_info_opts;
  auto* cmd_user_info = grp_user->add_subcommand("info", "Inspect a user account");
  cmd_user_info->fallthrough(true);
  cmd_user_info->add_option("--user-id", user_info_opts.user_id, "User ID (u_<uuidv7>)");
  cmd_user_info->add_option("--username", user_info_opts.username, "Username");

  UserSetStatusOptions user_status_opts;
  auto* cmd_user_status = grp_user->add_subcommand("set-status", "Enable or disable a user account");
  cmd_user_status->fallthrough(true);
  cmd_user_status->add_option("--user-id", user_status_opts.user_id, "User ID (u_<uuidv7>)")->required();
  cmd_user_status->add_option("--status", user_status_opts.status, "Account status (active|disabled)")->required();

  UserSetDmPolicyOptions user_dm_policy_opts;
  auto* cmd_user_dm_policy = grp_user->add_subcommand(
      "set-dm-policy", "Set a user or bot direct-message privacy policy");
  cmd_user_dm_policy->fallthrough(true);
  cmd_user_dm_policy->add_option("--user-id", user_dm_policy_opts.user_id, "User ID (u_<uuidv7>)")->required();
  cmd_user_dm_policy->add_option("--policy", user_dm_policy_opts.dm_policy,
                                 "DM policy (everyone|shared_chat_only|nobody)")->required();

  UserResetRecoveryCodesOptions user_reset_rc_opts;
  auto* cmd_user_reset_rc = grp_user->add_subcommand("reset-recovery-codes", "Regenerate single-use TOTP recovery codes");
  cmd_user_reset_rc->fallthrough(true);
  cmd_user_reset_rc->add_option("--user-id", user_reset_rc_opts.user_id, "User ID (u_<uuidv7>)")->required();
  cmd_user_reset_rc->add_option("--count", user_reset_rc_opts.count, "Number of recovery codes");
  cmd_user_reset_rc->add_option("--operator-id", user_reset_rc_opts.operator_id, "Operator ID recorded in audit_logs");

  UserTotpDisableOptions user_totp_disable_opts;
  auto* cmd_user_totp_disable = grp_user->add_subcommand("totp-disable", "Disable TOTP 2FA and zero all stored TOTP state");
  cmd_user_totp_disable->fallthrough(true);
  cmd_user_totp_disable->add_option("--user-id", user_totp_disable_opts.user_id, "User ID (u_<uuidv7>)")->required();
  cmd_user_totp_disable->add_option("--operator-id", user_totp_disable_opts.operator_id, "Operator ID recorded in audit_logs");

  UserTotpRotateKekOptions user_totp_rotate_kek_opts;
  auto* cmd_user_totp_rotate_kek = grp_user->add_subcommand("totp-rotate-kek", "Re-encrypt all at-rest TOTP secrets from old KEK to new KEK");
  cmd_user_totp_rotate_kek->fallthrough(true);
  cmd_user_totp_rotate_kek->add_option("--old-kek-file", user_totp_rotate_kek_opts.old_kek_file, "Current 32-byte hex TOTP KEK file")->required();
  cmd_user_totp_rotate_kek->add_option("--new-kek-file", user_totp_rotate_kek_opts.new_kek_file, "Replacement 32-byte hex TOTP KEK file")->required();
  cmd_user_totp_rotate_kek->add_flag("--allow-plaintext-migration", user_totp_rotate_kek_opts.allow_plaintext_migration, "Also encrypt legacy unencrypted TOTP secrets");
  cmd_user_totp_rotate_kek->add_option("--operator-id", user_totp_rotate_kek_opts.operator_id, "Operator ID recorded in audit_logs");

  UserResetPasswordOptions user_reset_pw_opts;
  auto* cmd_user_reset_pw = grp_user->add_subcommand("reset-password", "Reset a user's Argon2id password hash");
  cmd_user_reset_pw->fallthrough(true);
  cmd_user_reset_pw->add_option("--user-id", user_reset_pw_opts.user_id, "User ID (u_<uuidv7>)")->required();
  cmd_user_reset_pw->add_option("--password", user_reset_pw_opts.new_password, "New password (min 8 bytes)")->required();
  cmd_user_reset_pw->add_option("--operator-id", user_reset_pw_opts.operator_id, "Operator ID recorded in audit_logs");

  // --- device command tree ---
  auto* grp_device = app.add_subcommand("device", "Inspect and revoke user devices");
  grp_device->require_subcommand(1);
  grp_device->fallthrough(true);

  DeviceListOptions dev_list_opts;
  auto* cmd_dev_list = grp_device->add_subcommand("list", "List active devices for a user");
  cmd_dev_list->fallthrough(true);
  cmd_dev_list->add_option("--user-id", dev_list_opts.user_id, "User ID (u_<uuidv7>)");
  cmd_dev_list->add_option("--username", dev_list_opts.username, "Username");

  DeviceRevokeOptions dev_revoke_opts;
  auto* cmd_dev_revoke = grp_device->add_subcommand("revoke", "Revoke a single device");
  cmd_dev_revoke->fallthrough(true);
  cmd_dev_revoke->add_option("--user-id", dev_revoke_opts.user_id, "User ID (u_<uuidv7>)")->required();
  cmd_dev_revoke->add_option("--device-id", dev_revoke_opts.device_id, "Device ID (d_<uuidv7>)")->required();

  // --- chat command tree (Track A only; rejects s_*) ---
  auto* grp_chat = app.add_subcommand("chat", "Manage Track A chats, memberships, epochs, and retention");
  grp_chat->require_subcommand(1);
  grp_chat->fallthrough(true);

  ChatCreateOptions chat_create_opts;
  uint32_t chat_create_ret_val = 0;
  auto* cmd_chat_create = grp_chat->add_subcommand("create", "Create a Track A chat (c_<uuidv7>)");
  cmd_chat_create->fallthrough(true);
  cmd_chat_create->add_option("--type", chat_create_opts.chat_type, "Chat type (direct|group|public_channel|private_room)");
  cmd_chat_create->add_option("--title", chat_create_opts.title, "Chat title")->required();
  cmd_chat_create->add_option("--owner", chat_create_opts.owner_user_id, "Optional initial owner user ID (u_<uuidv7>)");
  auto* opt_chat_create_ret = cmd_chat_create->add_option("--retention-days", chat_create_ret_val, "Per-chat retention days override");

  ChatListOptions chat_list_opts;
  auto* cmd_chat_list = grp_chat->add_subcommand("list", "List Track A chats (c_<uuidv7>)");
  cmd_chat_list->fallthrough(true);
  cmd_chat_list->add_option("--limit", chat_list_opts.limit, "Maximum chats to display");

  ChatInfoOptions chat_info_opts;
  auto* cmd_chat_info = grp_chat->add_subcommand("info", "Inspect Track A chat metadata and epoch");
  cmd_chat_info->fallthrough(true);
  cmd_chat_info->add_option("--chat-id", chat_info_opts.chat_id, "Track A chat ID (c_<uuidv7>)")->required();

  ChatMembersOptions chat_members_opts;
  auto* cmd_chat_members = grp_chat->add_subcommand("members", "List active members in a Track A chat");
  cmd_chat_members->fallthrough(true);
  cmd_chat_members->add_option("--chat-id", chat_members_opts.chat_id, "Track A chat ID (c_<uuidv7>)")->required();

  ChatAddMemberOptions chat_add_opts;
  auto* cmd_chat_add = grp_chat->add_subcommand("add-member", "Add or update a Track A chat member");
  cmd_chat_add->fallthrough(true);
  cmd_chat_add->add_option("--chat-id", chat_add_opts.chat_id, "Track A chat ID (c_<uuidv7>)")->required();
  cmd_chat_add->add_option("--principal-id", chat_add_opts.principal_id, "User (u_*) or guest (g_*) ID")->required();
  cmd_chat_add->add_option("--role", chat_add_opts.role, "Role (owner|admin|moderator|member|guest)");

  ChatKickOptions chat_kick_opts;
  auto* cmd_chat_kick = grp_chat->add_subcommand("kick", "Kick member and rotate epoch + 1 with per-device X25519 sealing");
  cmd_chat_kick->fallthrough(true);
  cmd_chat_kick->add_option("--chat-id", chat_kick_opts.chat_id, "Track A chat ID (c_<uuidv7>)")->required();
  cmd_chat_kick->add_option("--actor", chat_kick_opts.actor_user_id, "Actor user ID with KickMembers permission")->required();
  cmd_chat_kick->add_option("--target", chat_kick_opts.target_principal_id, "Target principal ID to kick")->required();

  ChatSetRetentionOptions chat_ret_opts;
  uint32_t chat_ret_days_val = 0;
  auto* cmd_chat_ret = grp_chat->add_subcommand("set-retention", "Legacy alias for `chat policy set --retention-days`");
  cmd_chat_ret->group("");
  cmd_chat_ret->fallthrough(true);
  cmd_chat_ret->add_option("--chat-id", chat_ret_opts.chat_id, "Track A chat ID (c_<uuidv7>)")->required();
  auto* opt_chat_ret_days = cmd_chat_ret->add_option("--days", chat_ret_days_val, "Retention override in days");
  cmd_chat_ret->add_flag("--clear", chat_ret_opts.clear_override, "Clear override and inherit global policy");

  ChatRenameOptions chat_rename_opts;
  auto* cmd_chat_rename = grp_chat->add_subcommand("rename", "Rename a Track A group/channel/room (Admin/Owner)");
  cmd_chat_rename->fallthrough(true);
  cmd_chat_rename->add_option("--chat-id", chat_rename_opts.chat_id, "Track A chat ID (c_<uuidv7>)")->required();
  cmd_chat_rename->add_option("--actor", chat_rename_opts.actor_user_id, "Acting Admin/Owner user ID (u_<uuidv7>)")->required();
  cmd_chat_rename->add_option("--title", chat_rename_opts.title, "New UTF-8 chat title (<= 128 bytes)")->required();

  ChatTransferOwnerOptions chat_transfer_opts;
  auto* cmd_chat_transfer = grp_chat->add_subcommand("transfer-owner", "Atomically transfer Track A group ownership");
  cmd_chat_transfer->fallthrough(true);
  cmd_chat_transfer->add_option("--chat-id", chat_transfer_opts.chat_id, "Track A chat ID (c_<uuidv7>)")->required();
  cmd_chat_transfer->add_option("--actor", chat_transfer_opts.actor_user_id, "Current Owner user ID (u_<uuidv7>)")->required();
  cmd_chat_transfer->add_option("--new-owner", chat_transfer_opts.new_owner_user_id, "New Owner user ID (u_<uuidv7>)")->required();

  ChatMuteMemberOptions chat_mute_opts;
  uint64_t chat_mute_dur_val = 0;
  int64_t chat_mute_until_val = 0;
  auto* cmd_chat_mute = grp_chat->add_subcommand("mute-member", "Temporarily mute or unmute a lower-role Track A member");
  cmd_chat_mute->fallthrough(true);
  cmd_chat_mute->add_option("--chat-id", chat_mute_opts.chat_id, "Track A chat ID (c_<uuidv7>)")->required();
  cmd_chat_mute->add_option("--actor", chat_mute_opts.actor_user_id, "Acting Moderator/Admin/Owner user ID")->required();
  cmd_chat_mute->add_option("--target", chat_mute_opts.target_principal_id, "Target principal ID (u_* or g_*)")->required();
  auto* opt_chat_mute_dur = cmd_chat_mute->add_option("--duration-sec", chat_mute_dur_val, "Mute duration in seconds from now");
  auto* opt_chat_mute_until = cmd_chat_mute->add_option("--until-ms", chat_mute_until_val, "Absolute mute expiry (UTC epoch ms)");
  cmd_chat_mute->add_flag("--unmute", chat_mute_opts.unmute, "Clear active mute on target member");

  ChatSetSlowModeOptions chat_slow_opts;
  auto* cmd_chat_slow = grp_chat->add_subcommand(
      "set-slow-mode", "Legacy alias for `chat policy set --slow-mode`");
  cmd_chat_slow->group("");
  cmd_chat_slow->fallthrough(true);
  cmd_chat_slow->add_option("--chat-id", chat_slow_opts.chat_id, "Track A chat ID (c_<uuidv7>)")->required();
  cmd_chat_slow->add_option("--actor", chat_slow_opts.actor_user_id, "Acting Admin/Owner user ID")->required();
  cmd_chat_slow->add_option("--max-per-min", chat_slow_opts.max_msgs_per_min,
                            "Max messages per member per minute (0 disables)")->required();

  // Unified L2 per-chat policy command group: `chat policy show | set`
  auto* grp_chat_policy =
      grp_chat->add_subcommand("policy", "Inspect and update unified L2 per-chat policies");
  grp_chat_policy->require_subcommand(1);
  grp_chat_policy->fallthrough(true);

  ChatPolicyShowOptions chat_pol_show_opts;
  auto* cmd_chat_pol_show =
      grp_chat_policy->add_subcommand("show", "Show unified L2 per-chat policies");
  cmd_chat_pol_show->fallthrough(true);
  cmd_chat_pol_show->add_option("--chat-id", chat_pol_show_opts.chat_id, "Track A chat ID (c_<uuidv7>)")
      ->required();

  ChatPolicySetOptions chat_pol_set_opts;
  uint32_t cp_ret_days = 0;
  uint32_t cp_slow_mode = 0;
  uint32_t cp_mention_all = 0;
  bool cp_allow_guests = false;
  bool cp_deny_guests = false;
  bool cp_allow_media = false;
  bool cp_deny_media = false;
  bool cp_allow_mem_inv = false;
  bool cp_deny_mem_inv = false;
  std::string cp_extra_json;
  auto* cmd_chat_pol_set = grp_chat_policy->add_subcommand(
      "set", "Partially update L2 per-chat policies under L1 tenant ceilings");
  cmd_chat_pol_set->fallthrough(true);
  cmd_chat_pol_set->add_option("--chat-id", chat_pol_set_opts.chat_id, "Track A chat ID (c_<uuidv7>)")
      ->required();
  cmd_chat_pol_set->add_option("--actor", chat_pol_set_opts.actor_user_id, "Acting Admin/Owner user ID")
      ->required();
  auto* opt_cp_ret = cmd_chat_pol_set->add_option("--retention-days", cp_ret_days, "Per-chat retention days (<= L1 max)");
  cmd_chat_pol_set->add_flag("--clear-retention", chat_pol_set_opts.patch.clear_retention_days_override,
                             "Clear retention override to inherit L1 default");
  auto* opt_cp_slow = cmd_chat_pol_set->add_option("--slow-mode", cp_slow_mode, "Max msgs/min per normal member (0 disables)");
  auto* opt_cp_mall = cmd_chat_pol_set->add_option("--mention-all-limit", cp_mention_all, "Per-chat @all UTC daily limit (<= L1 limit; 0 disables)");
  cmd_chat_pol_set->add_flag("--clear-mention-all-limit", chat_pol_set_opts.patch.clear_mention_all_daily_limit_override,
                             "Clear @all override to inherit L1 default");
  cmd_chat_pol_set->add_flag("--allow-guests", cp_allow_guests, "Allow guests in this chat (requires L1 guest_enabled)");
  cmd_chat_pol_set->add_flag("--deny-guests", cp_deny_guests, "Disallow guests in this chat");
  cmd_chat_pol_set->add_flag("--inherit-guests", chat_pol_set_opts.patch.clear_allow_guests_override,
                             "Clear guest override to inherit L1 guest_enabled");
  cmd_chat_pol_set->add_flag("--allow-media", cp_allow_media, "Allow media attachments in this chat");
  cmd_chat_pol_set->add_flag("--deny-media", cp_deny_media, "Block messages carrying media attachments");
  cmd_chat_pol_set->add_flag("--allow-member-invite", cp_allow_mem_inv, "Allow regular Members to invite peers");
  cmd_chat_pol_set->add_flag("--deny-member-invite", cp_deny_mem_inv, "Restrict invites to Moderator/Admin/Owner");
  auto* opt_cp_extra = cmd_chat_pol_set->add_option("--extra-json", cp_extra_json, "Forward-compatible JSON object (<= 4 KiB)");

  ChatArchiveOptions chat_archive_opts;
  chat_archive_opts.archive = true;
  auto* cmd_chat_archive = grp_chat->add_subcommand(
      "archive", "Soft-archive (freeze) a Track A chat without deleting data (Owner-only)");
  cmd_chat_archive->fallthrough(true);
  cmd_chat_archive->add_option("--chat-id", chat_archive_opts.chat_id, "Track A chat ID (c_<uuidv7>)")->required();
  cmd_chat_archive->add_option("--actor", chat_archive_opts.actor_user_id, "Acting Owner user ID (u_<uuidv7>)")->required();

  ChatArchiveOptions chat_unarchive_opts;
  chat_unarchive_opts.archive = false;
  auto* cmd_chat_unarchive = grp_chat->add_subcommand(
      "unarchive", "Restore a soft-archived Track A chat back to active status (Owner-only)");
  cmd_chat_unarchive->fallthrough(true);
  cmd_chat_unarchive->add_option("--chat-id", chat_unarchive_opts.chat_id, "Track A chat ID (c_<uuidv7>)")->required();
  cmd_chat_unarchive->add_option("--actor", chat_unarchive_opts.actor_user_id, "Acting Owner user ID (u_<uuidv7>)")->required();

  ChatPurgeOptions chat_purge_opts;
  auto* cmd_chat_purge = grp_chat->add_subcommand(
      "purge", "Irreversibly hard-purge a Track A chat, dependent rows, and exclusive CAS blobs (CLI-only)");
  cmd_chat_purge->fallthrough(true);
  cmd_chat_purge->add_option("--chat-id", chat_purge_opts.chat_id, "Track A chat ID (c_<uuidv7>) to purge")->required();
  cmd_chat_purge->add_option("--confirm-chat-id", chat_purge_opts.confirm_chat_id,
                             "Repeat exact chat_id to confirm irreversible physical destruction")->required();
  cmd_chat_purge->add_option("--media-root", chat_purge_opts.media_root, "CAS media root directory");
  cmd_chat_purge->add_option("--operator-id", chat_purge_opts.operator_id, "Operator ID recorded in audit_logs");

  // --- policy command tree ---
  auto* grp_policy = app.add_subcommand("policy", "Inspect and update global server policies");
  grp_policy->require_subcommand(1);
  grp_policy->fallthrough(true);

  auto* cmd_policy_show = grp_policy->add_subcommand("show", "Show current server_policies");
  cmd_policy_show->fallthrough(true);

  PolicySetOptions policy_set_opts;
  bool pol_guest_on = false;
  bool pol_guest_off = false;
  uint32_t pol_guest_ttl = 0;
  uint32_t pol_def_ret = 0;
  uint32_t pol_max_ret = 0;
  auto* cmd_policy_set = grp_policy->add_subcommand("set", "Update global server_policies");
  cmd_policy_set->fallthrough(true);
  cmd_policy_set->add_flag("--guest-enabled", pol_guest_on, "Enable Track A guest leases");
  cmd_policy_set->add_flag("--guest-disabled", pol_guest_off, "Disable Track A guest leases");
  auto* opt_pol_ttl = cmd_policy_set->add_option("--guest-ttl", pol_guest_ttl, "Guest lease TTL in seconds");
  auto* opt_pol_def = cmd_policy_set->add_option("--default-retention-days", pol_def_ret, "Default retention days");
  auto* opt_pol_max = cmd_policy_set->add_option("--max-retention-days", pol_max_ret, "Max retention days");
  uint32_t pol_mention_all_limit = 3;
  auto* opt_pol_mention_all = cmd_policy_set->add_option(
      "--mention-all-daily-limit", pol_mention_all_limit,
      "Max @all mentions per user per group per UTC day (0 disables)");
  uint32_t pol_self_recall_sec = 120;
  auto* opt_pol_self_recall = cmd_policy_set->add_option(
      "--self-recall-window-sec", pol_self_recall_sec,
      "Max seconds for normal member self-recall (0 disables; default: 120)");
  uint32_t pol_audit_ret_days = 0;
  auto* opt_pol_audit_ret = cmd_policy_set->add_option(
      "--audit-retention-days", pol_audit_ret_days,
      "Independent retention window for messages_retained in days (0 = permanent)");

  // --- audit command tree ---
  auto* grp_audit = app.add_subcommand("audit", "Inspect tamper-evident audit logs and run offline audit decryption");
  grp_audit->require_subcommand(1);
  grp_audit->fallthrough(true);

  AuditListOptions audit_list_opts;
  auto* cmd_audit_list = grp_audit->add_subcommand("list", "List tamper-evident audit_logs entries");
  cmd_audit_list->fallthrough(true);
  cmd_audit_list->add_option("--limit", audit_list_opts.limit, "Maximum entries to display");

  AuditVerifyChainOptions audit_verify_opts;
  auto* cmd_audit_verify = grp_audit->add_subcommand("verify-chain", "Verify SHA-256 hash integrity of audit_logs");
  cmd_audit_verify->fallthrough(true);
  cmd_audit_verify->add_option("--limit", audit_verify_opts.limit, "Maximum entries to verify");

  AuditPruneRetainedOptions audit_prune_retained_opts;
  uint32_t audit_prune_days_val = 0;
  auto* cmd_audit_prune_retained = grp_audit->add_subcommand(
      "prune-retained", "Explicitly prune expired messages_retained & released RECALLED_RETAINED media");
  cmd_audit_prune_retained->fallthrough(true);
  auto* opt_audit_prune_days = cmd_audit_prune_retained->add_option(
      "--older-than-days", audit_prune_days_val,
      "Prune retained records older than N days (>=1; defaults to policy audit_retention_days)");
  cmd_audit_prune_retained->add_option("--media-root", audit_prune_retained_opts.media_root,
                                       "CAS media root directory");
  cmd_audit_prune_retained->add_option("--operator-id", audit_prune_retained_opts.operator_id,
                                       "Operator ID recorded in audit_logs");

  AuditDecryptOptions audit_decrypt_opts;
  auto* cmd_audit_decrypt_sub = grp_audit->add_subcommand("decrypt", "Offline decryption of retained Track A message (supports repeatable --tak-priv for AllOfN)");
  cmd_audit_decrypt_sub->fallthrough(true);
  cmd_audit_decrypt_sub->add_option("--tak-priv", audit_decrypt_opts.offline_tak_priv_paths, "Offline TAK_priv hex file (repeatable for multi-auditor AllOfN)")->required();
  cmd_audit_decrypt_sub->add_option("--chat-id", audit_decrypt_opts.chat_id, "Track A chat ID (c_<uuidv7>)")->required();
  cmd_audit_decrypt_sub->add_option("--message-id", audit_decrypt_opts.message_id, "Retained message ID (m_<uuidv7>)")->required();
  cmd_audit_decrypt_sub->add_option("--operator-id", audit_decrypt_opts.operator_id, "Operator ID recorded in audit_logs");

  AuditDecryptShareOptions audit_decrypt_share_opts;
  auto* cmd_audit_decrypt_share = grp_audit->add_subcommand(
      "decrypt-share", "Air-gapped single-auditor extraction of one DEK share (private key stays offline)");
  cmd_audit_decrypt_share->fallthrough(true);
  cmd_audit_decrypt_share->add_option("--tak-priv", audit_decrypt_share_opts.offline_tak_priv_path,
                                      "Offline TAK_priv hex file on this auditor's machine")->required();
  cmd_audit_decrypt_share->add_option("--chat-id", audit_decrypt_share_opts.chat_id,
                                      "Track A chat ID (c_<uuidv7>)")->required();
  cmd_audit_decrypt_share->add_option("--message-id", audit_decrypt_share_opts.message_id,
                                      "Retained message ID (m_<uuidv7>)")->required();
  cmd_audit_decrypt_share->add_option("--out", audit_decrypt_share_opts.out_share_path,
                                      "Optional 0600 JSON output file for the decrypted share");

  AuditCombineSharesOptions audit_combine_opts;
  auto* cmd_audit_combine_shares = grp_audit->add_subcommand(
      "combine-shares", "Combine collected air-gapped auditor shares (order-independent) to decrypt plaintext");
  cmd_audit_combine_shares->fallthrough(true);
  cmd_audit_combine_shares->add_option("--chat-id", audit_combine_opts.chat_id,
                                       "Track A chat ID (c_<uuidv7>)")->required();
  cmd_audit_combine_shares->add_option("--message-id", audit_combine_opts.message_id,
                                       "Retained message ID (m_<uuidv7>)")->required();
  cmd_audit_combine_shares->add_option("--share", audit_combine_opts.share_specs,
                                       "Share JSON file path or '<slot>:<total>:<mode>:<64-hex>' (repeatable)")->required();
  cmd_audit_combine_shares->add_option("--operator-id", audit_combine_opts.operator_id,
                                       "Operator ID recorded in audit_logs");

  AuditKeygenOptions audit_keygen_opts;
  auto* cmd_audit_keygen = grp_audit->add_subcommand(
      "keygen", "Generate an independent offline X25519 auditor keypair (zero master key)");
  cmd_audit_keygen->fallthrough(true);
  cmd_audit_keygen->add_option("--priv-out", audit_keygen_opts.priv_out_path,
                               "Output path for 0600 32-byte hex TAK_priv")->required();

  auto* grp_audit_policy = grp_audit->add_subcommand(
      "policy", "Manage multi-auditor fair audit policy (single | any_of_n | all_of_n)");
  grp_audit_policy->require_subcommand(1);
  grp_audit_policy->fallthrough(true);

  AuditPolicyShowOptions audit_policy_show_opts;
  auto* cmd_audit_policy_show = grp_audit_policy->add_subcommand(
      "show", "Show active single- or multi-auditor policy");
  cmd_audit_policy_show->fallthrough(true);

  AuditPolicySetOptions audit_policy_set_opts;
  auto* cmd_audit_policy_set = grp_audit_policy->add_subcommand(
      "set", "Configure active multi-auditor sealing policy in server_policies");
  cmd_audit_policy_set->fallthrough(true);
  cmd_audit_policy_set->add_option("--mode", audit_policy_set_opts.mode,
                                   "Audit policy mode: single | any_of_n | all_of_n")->required();
  cmd_audit_policy_set->add_option("--auditor", audit_policy_set_opts.auditor_specs,
                                   "Auditor spec '<auditor_id>:<64-hex-x25519-pub>' (repeatable)")->required();
  cmd_audit_policy_set->add_option("--version", audit_policy_set_opts.key_version,
                                   "Optional explicit audit_key_version (default: current + 1)");
  cmd_audit_policy_set->add_option("--operator-id", audit_policy_set_opts.operator_id,
                                   "Operator ID recorded in audit_logs");

  AuditDeriveSubkeyOptions audit_derive_opts;
  auto* cmd_audit_derive = grp_audit->add_subcommand(
      "derive-subkey", "Derive a hardened HKDF-SHA256 X25519 TAK subkey from an offline master seed");
  cmd_audit_derive->fallthrough(true);
  cmd_audit_derive->add_option("--master-seed", audit_derive_opts.master_seed_path,
                               "Path to offline 32-byte hex TAK_master_seed file")->required();
  cmd_audit_derive->add_flag("--generate-master-seed", audit_derive_opts.generate_master_seed,
                             "Generate a fresh 0600 TAK_master_seed file at --master-seed");
  cmd_audit_derive->add_option("--version", audit_derive_opts.key_version,
                               "Target audit_key_version (>= 1)")->required();
  cmd_audit_derive->add_option("--scope", audit_derive_opts.scope_label,
                               "Scope label (e.g. 2026-Q2 or c_<uuidv7>; default: default)");
  cmd_audit_derive->add_option("--subkey-priv-out", audit_derive_opts.subkey_priv_out,
                               "Optional 0600 output path for derived sub_tak_priv hex");
  cmd_audit_derive->add_flag("--apply-to-policy", audit_derive_opts.apply_to_policy,
                             "Rotate server_policies active_audit_key_version & active_tak_pub");
  cmd_audit_derive->add_option("--operator-id", audit_derive_opts.operator_id,
                               "Operator ID recorded in audit_logs when rotating policy");

  // --- invite command tree ---
  auto* grp_invite = app.add_subcommand("invite", "Manage self-service user registration invite tokens");
  grp_invite->require_subcommand(1);
  grp_invite->fallthrough(true);

  InviteCreateOptions invite_create_opts;
  auto* cmd_invite_create = grp_invite->add_subcommand("create", "Issue a new registration invite token");
  cmd_invite_create->fallthrough(true);
  cmd_invite_create->add_option("--max-uses", invite_create_opts.max_uses, "Maximum permitted registrations (default: 1)");
  cmd_invite_create->add_option("--ttl-sec", invite_create_opts.ttl_sec, "Token lifetime in seconds (default: 86400)");
  cmd_invite_create->add_option("--note", invite_create_opts.note, "Optional operator note");

  InviteListOptions invite_list_opts;
  auto* cmd_invite_list = grp_invite->add_subcommand("list", "List registration invite tokens (metadata only)");
  cmd_invite_list->fallthrough(true);
  cmd_invite_list->add_option("--limit", invite_list_opts.limit, "Maximum invites to display");

  InviteRevokeOptions invite_revoke_opts;
  auto* cmd_invite_revoke = grp_invite->add_subcommand("revoke", "Revoke an active registration invite token");
  cmd_invite_revoke->fallthrough(true);
  cmd_invite_revoke->add_option("--invite-id", invite_revoke_opts.invite_id, "Invite ID (i_<uuidv7>)")->required();

  // Hidden backward-compatible top-level alias `audit-decrypt`
  AuditDecryptOptions legacy_audit_opts;
  auto* cmd_audit_legacy = app.add_subcommand("audit-decrypt", "Legacy alias for `audit decrypt`");
  cmd_audit_legacy->group("");
  cmd_audit_legacy->fallthrough(true);
  cmd_audit_legacy->add_option("--tak-priv", legacy_audit_opts.offline_tak_priv_paths, "Offline TAK_priv hex file (repeatable)")->required();
  cmd_audit_legacy->add_option("--chat-id", legacy_audit_opts.chat_id, "Track A chat ID (c_<uuidv7>)")->required();
  cmd_audit_legacy->add_option("--message-id", legacy_audit_opts.message_id, "Retained message ID (m_<uuidv7>)")->required();
  cmd_audit_legacy->add_option("--operator-id", legacy_audit_opts.operator_id, "Operator ID recorded in audit_logs");

  try {
    app.parse(argc, argv);
  } catch (const CLI::ParseError& e) {
    const int rc = app.exit(e, out, err);
    return (rc == 0) ? 0 : static_cast<int>(CliExitCode::InvalidArguments);
  }

  // Resolve connection defaults with precedence: CLI flags > env vars > TOML > defaults.
  std::string cfg_err;
  if (!global_conn.apply_config_and_env_defaults(&cfg_err)) {
    err << base_style.err_tag() << cfg_err << "\n";
    return static_cast<int>(CliExitCode::InvalidArguments);
  }
  OutputStyle style = base_style;
  style.json_output = json_flag;

  if (cmd_version->parsed()) {
    if (style.json_output) {
      out << nlohmann::json{{"name", "teleneko"}, {"version", "0.1.0"}}.dump(2) << "\n";
    } else {
      out << "teleneko 0.1.0\n";
    }
    return 0;
  }
  if (cmd_init->parsed()) {
    init_opts.conn = global_conn;
    return static_cast<int>(run_cmd_init(init_opts, style, out, err));
  }
  if (cmd_backup->parsed()) {
    backup_opts.conn = global_conn;
    return static_cast<int>(run_cmd_backup(backup_opts, style, out, err));
  }
  if (cmd_prune->parsed()) {
    prune_opts.conn = global_conn;
    return static_cast<int>(run_cmd_prune(prune_opts, style, out, err));
  }
  if (cmd_audit_legacy->parsed()) {
    legacy_audit_opts.conn = global_conn;
    return static_cast<int>(run_cmd_audit_decrypt(legacy_audit_opts, style, out, err));
  }
  if (cmd_user_create->parsed()) {
    user_create_opts.conn = global_conn;
    return static_cast<int>(run_cmd_user_create(user_create_opts, style, out, err));
  }
  if (cmd_user_list->parsed()) {
    user_list_opts.conn = global_conn;
    return static_cast<int>(run_cmd_user_list(user_list_opts, style, out, err));
  }
  if (cmd_user_info->parsed()) {
    user_info_opts.conn = global_conn;
    return static_cast<int>(run_cmd_user_info(user_info_opts, style, out, err));
  }
  if (cmd_user_status->parsed()) {
    user_status_opts.conn = global_conn;
    return static_cast<int>(run_cmd_user_set_status(user_status_opts, style, out, err));
  }
  if (cmd_user_dm_policy->parsed()) {
    user_dm_policy_opts.conn = global_conn;
    return static_cast<int>(run_cmd_user_set_dm_policy(user_dm_policy_opts, style, out, err));
  }
  if (cmd_user_reset_rc->parsed()) {
    user_reset_rc_opts.conn = global_conn;
    return static_cast<int>(run_cmd_user_reset_recovery_codes(user_reset_rc_opts, style, out, err));
  }
  if (cmd_user_totp_disable->parsed()) {
    user_totp_disable_opts.conn = global_conn;
    return static_cast<int>(run_cmd_user_totp_disable(user_totp_disable_opts, style, out, err));
  }
  if (cmd_user_totp_rotate_kek->parsed()) {
    user_totp_rotate_kek_opts.conn = global_conn;
    return static_cast<int>(run_cmd_user_totp_rotate_kek(user_totp_rotate_kek_opts, style, out, err));
  }
  if (cmd_user_reset_pw->parsed()) {
    user_reset_pw_opts.conn = global_conn;
    return static_cast<int>(run_cmd_user_reset_password(user_reset_pw_opts, style, out, err));
  }
  if (cmd_dev_list->parsed()) {
    dev_list_opts.conn = global_conn;
    return static_cast<int>(run_cmd_device_list(dev_list_opts, style, out, err));
  }
  if (cmd_dev_revoke->parsed()) {
    dev_revoke_opts.conn = global_conn;
    return static_cast<int>(run_cmd_device_revoke(dev_revoke_opts, style, out, err));
  }
  if (cmd_chat_create->parsed()) {
    chat_create_opts.conn = global_conn;
    if (opt_chat_create_ret->count() > 0) chat_create_opts.retention_days_override = chat_create_ret_val;
    return static_cast<int>(run_cmd_chat_create(chat_create_opts, style, out, err));
  }
  if (cmd_chat_list->parsed()) {
    chat_list_opts.conn = global_conn;
    return static_cast<int>(run_cmd_chat_list(chat_list_opts, style, out, err));
  }
  if (cmd_chat_info->parsed()) {
    chat_info_opts.conn = global_conn;
    return static_cast<int>(run_cmd_chat_info(chat_info_opts, style, out, err));
  }
  if (cmd_chat_members->parsed()) {
    chat_members_opts.conn = global_conn;
    return static_cast<int>(run_cmd_chat_members(chat_members_opts, style, out, err));
  }
  if (cmd_chat_add->parsed()) {
    chat_add_opts.conn = global_conn;
    return static_cast<int>(run_cmd_chat_add_member(chat_add_opts, style, out, err));
  }
  if (cmd_chat_kick->parsed()) {
    chat_kick_opts.conn = global_conn;
    return static_cast<int>(run_cmd_chat_kick(chat_kick_opts, style, out, err));
  }
  if (cmd_chat_ret->parsed()) {
    chat_ret_opts.conn = global_conn;
    if (opt_chat_ret_days->count() > 0) chat_ret_opts.retention_days = chat_ret_days_val;
    return static_cast<int>(run_cmd_chat_set_retention(chat_ret_opts, style, out, err));
  }
  if (cmd_chat_rename->parsed()) {
    chat_rename_opts.conn = global_conn;
    return static_cast<int>(run_cmd_chat_rename(chat_rename_opts, style, out, err));
  }
  if (cmd_chat_transfer->parsed()) {
    chat_transfer_opts.conn = global_conn;
    return static_cast<int>(run_cmd_chat_transfer_owner(chat_transfer_opts, style, out, err));
  }
  if (cmd_chat_mute->parsed()) {
    chat_mute_opts.conn = global_conn;
    if (opt_chat_mute_dur->count() > 0) chat_mute_opts.duration_sec = chat_mute_dur_val;
    if (opt_chat_mute_until->count() > 0) chat_mute_opts.until_ms = chat_mute_until_val;
    return static_cast<int>(run_cmd_chat_mute_member(chat_mute_opts, style, out, err));
  }
  if (cmd_chat_slow->parsed()) {
    chat_slow_opts.conn = global_conn;
    return static_cast<int>(run_cmd_chat_set_slow_mode(chat_slow_opts, style, out, err));
  }
  if (cmd_chat_pol_show->parsed()) {
    chat_pol_show_opts.conn = global_conn;
    return static_cast<int>(run_cmd_chat_policy_show(chat_pol_show_opts, style, out, err));
  }
  if (cmd_chat_pol_set->parsed()) {
    chat_pol_set_opts.conn = global_conn;
    if ((cp_allow_guests && cp_deny_guests) || (cp_allow_media && cp_deny_media) ||
        (cp_allow_mem_inv && cp_deny_mem_inv)) {
      err << style.err_tag() << "conflicting allow/deny flags specified\n";
      return static_cast<int>(CliExitCode::InvalidArguments);
    }
    if (opt_cp_ret->count() > 0) chat_pol_set_opts.patch.retention_days_override = cp_ret_days;
    if (opt_cp_slow->count() > 0) chat_pol_set_opts.patch.slow_mode_max_msgs_per_min = cp_slow_mode;
    if (opt_cp_mall->count() > 0) chat_pol_set_opts.patch.mention_all_daily_limit_override = cp_mention_all;
    if (cp_allow_guests) chat_pol_set_opts.patch.allow_guests_override = true;
    if (cp_deny_guests) chat_pol_set_opts.patch.allow_guests_override = false;
    if (cp_allow_media) chat_pol_set_opts.patch.allow_media_upload = true;
    if (cp_deny_media) chat_pol_set_opts.patch.allow_media_upload = false;
    if (cp_allow_mem_inv) chat_pol_set_opts.patch.allow_member_invite = true;
    if (cp_deny_mem_inv) chat_pol_set_opts.patch.allow_member_invite = false;
    if (opt_cp_extra->count() > 0) chat_pol_set_opts.patch.extra_policy_json = cp_extra_json;
    return static_cast<int>(run_cmd_chat_policy_set(chat_pol_set_opts, style, out, err));
  }
  if (cmd_chat_archive->parsed()) {
    chat_archive_opts.conn = global_conn;
    return static_cast<int>(run_cmd_chat_archive(chat_archive_opts, style, out, err));
  }
  if (cmd_chat_unarchive->parsed()) {
    chat_unarchive_opts.conn = global_conn;
    return static_cast<int>(run_cmd_chat_archive(chat_unarchive_opts, style, out, err));
  }
  if (cmd_chat_purge->parsed()) {
    chat_purge_opts.conn = global_conn;
    return static_cast<int>(run_cmd_chat_purge(chat_purge_opts, style, out, err));
  }
  if (cmd_policy_show->parsed()) {
    return static_cast<int>(run_cmd_policy_show(PolicyShowOptions{global_conn}, style, out, err));
  }
  if (cmd_policy_set->parsed()) {
    policy_set_opts.conn = global_conn;
    if (pol_guest_on && pol_guest_off) {
      err << style.err_tag() << "cannot specify both --guest-enabled and --guest-disabled\n";
      return static_cast<int>(CliExitCode::InvalidArguments);
    }
    if (pol_guest_on) policy_set_opts.guest_enabled = true;
    if (pol_guest_off) policy_set_opts.guest_enabled = false;
    if (opt_pol_ttl->count() > 0) policy_set_opts.guest_ttl_sec = pol_guest_ttl;
    if (opt_pol_def->count() > 0) policy_set_opts.default_retention_days = pol_def_ret;
    if (opt_pol_max->count() > 0) policy_set_opts.max_retention_days = pol_max_ret;
    if (opt_pol_mention_all->count() > 0) {
      policy_set_opts.mention_all_daily_limit = pol_mention_all_limit;
    }
    if (opt_pol_self_recall->count() > 0) {
      policy_set_opts.self_recall_window_sec = pol_self_recall_sec;
    }
    if (opt_pol_audit_ret->count() > 0) {
      policy_set_opts.audit_retention_days = pol_audit_ret_days;
    }
    return static_cast<int>(run_cmd_policy_set(policy_set_opts, style, out, err));
  }
  if (cmd_audit_list->parsed()) {
    audit_list_opts.conn = global_conn;
    return static_cast<int>(run_cmd_audit_list(audit_list_opts, style, out, err));
  }
  if (cmd_audit_verify->parsed()) {
    audit_verify_opts.conn = global_conn;
    return static_cast<int>(run_cmd_audit_verify_chain(audit_verify_opts, style, out, err));
  }
  if (cmd_audit_prune_retained->parsed()) {
    audit_prune_retained_opts.conn = global_conn;
    if (opt_audit_prune_days->count() > 0) {
      audit_prune_retained_opts.older_than_days = audit_prune_days_val;
    }
    return static_cast<int>(run_cmd_audit_prune_retained(audit_prune_retained_opts, style, out, err));
  }
  if (cmd_audit_decrypt_sub->parsed()) {
    audit_decrypt_opts.conn = global_conn;
    return static_cast<int>(run_cmd_audit_decrypt(audit_decrypt_opts, style, out, err));
  }
  if (cmd_audit_decrypt_share->parsed()) {
    audit_decrypt_share_opts.conn = global_conn;
    return static_cast<int>(run_cmd_audit_decrypt_share(audit_decrypt_share_opts, style, out, err));
  }
  if (cmd_audit_combine_shares->parsed()) {
    audit_combine_opts.conn = global_conn;
    return static_cast<int>(run_cmd_audit_combine_shares(audit_combine_opts, style, out, err));
  }
  if (cmd_audit_keygen->parsed()) {
    return static_cast<int>(run_cmd_audit_keygen(audit_keygen_opts, style, out, err));
  }
  if (cmd_audit_policy_show->parsed()) {
    audit_policy_show_opts.conn = global_conn;
    return static_cast<int>(run_cmd_audit_policy_show(audit_policy_show_opts, style, out, err));
  }
  if (cmd_audit_policy_set->parsed()) {
    audit_policy_set_opts.conn = global_conn;
    return static_cast<int>(run_cmd_audit_policy_set(audit_policy_set_opts, style, out, err));
  }
  if (cmd_audit_derive->parsed()) {
    audit_derive_opts.conn = global_conn;
    return static_cast<int>(run_cmd_audit_derive_subkey(audit_derive_opts, style, out, err));
  }
  if (cmd_invite_create->parsed()) {
    invite_create_opts.conn = global_conn;
    return static_cast<int>(run_cmd_invite_create(invite_create_opts, style, out, err));
  }
  if (cmd_invite_list->parsed()) {
    invite_list_opts.conn = global_conn;
    return static_cast<int>(run_cmd_invite_list(invite_list_opts, style, out, err));
  }
  if (cmd_invite_revoke->parsed()) {
    invite_revoke_opts.conn = global_conn;
    return static_cast<int>(run_cmd_invite_revoke(invite_revoke_opts, style, out, err));
  }
  return static_cast<int>(CliExitCode::InvalidArguments);
}

}  // namespace teleneko::cli

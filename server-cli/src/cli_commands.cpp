#include "cli_commands.hpp"

#include <CLI/CLI.hpp>
#include <sqlite3.h>
#include <sys/stat.h>
#include <unistd.h>

#include <chrono>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <vector>

#include "teleneko/server/audit/offline_audit_decryptor.hpp"
#include "teleneko/server/policy/retention_policy_engine.hpp"
#include "teleneko/server/storage/sqlite/sqlite_track_a_store.hpp"
#include "teleneko/server/track_a/cas_media_storage.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/secure_byte_buffer.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"

namespace teleneko::cli {

namespace {

int64_t current_utc_ms() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

std::string load_text_file(const std::filesystem::path& path) {
  std::ifstream ifs(path);
  if (!ifs) return {};
  std::ostringstream oss;
  oss << ifs.rdbuf();
  return oss.str();
}

std::string bytes_to_hex(std::span<const uint8_t> data) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(data.size() * 2);
  for (uint8_t b : data) {
    out.push_back(kHex[(b >> 4U) & 0x0FU]);
    out.push_back(kHex[b & 0x0FU]);
  }
  return out;
}

std::optional<shared::crypto::SecureByteBuffer> hex_to_secure_bytes(std::string_view hex) {
  // Trim trailing whitespace/newlines
  while (!hex.empty() && (hex.back() == '\n' || hex.back() == '\r' || hex.back() == ' ')) {
    hex.remove_suffix(1);
  }
  if ((hex.size() % 2) != 0 || hex.empty()) return std::nullopt;
  shared::crypto::SecureByteBuffer buf(hex.size() / 2);
  auto nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
  };
  for (size_t i = 0; i < buf.size(); ++i) {
    const int hi = nibble(hex[2 * i]);
    const int lo = nibble(hex[2 * i + 1]);
    if (hi < 0 || lo < 0) return std::nullopt;
    buf.data()[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  return buf;
}

}  // namespace

bool detect_ansi_enabled() noexcept {
  if (std::getenv("NO_COLOR") != nullptr) {
    return false;
  }
  return isatty(STDOUT_FILENO) == 1;
}

CliExitCode run_cmd_init(const InitOptions& opts,
                         const OutputStyle& style,
                         std::ostream& out,
                         std::ostream& err) {
  if (opts.db_path.empty() || opts.offline_tak_priv_out.empty()) {
    err << style.err_tag() << "--db and --tak-priv-out are required\n";
    return CliExitCode::InvalidArguments;
  }

  std::error_code ec;
  if (opts.db_path.has_parent_path()) {
    std::filesystem::create_directories(opts.db_path.parent_path(), ec);
  }
  if (!opts.media_root.empty()) {
    std::filesystem::create_directories(opts.media_root / "blobs", ec);
  }
  if (opts.offline_tak_priv_out.has_parent_path()) {
    std::filesystem::create_directories(opts.offline_tak_priv_out.parent_path(), ec);
  }

  const std::filesystem::path mig_path =
      std::filesystem::path(TELENEKO_MIGRATIONS_DIR) / "sqlite/0001_initial_track_a_schema.sql";
  const std::string mig_sql = load_text_file(mig_path);
  if (mig_sql.empty()) {
    err << style.err_tag() << "failed to read migration SQL: " << mig_path.string() << "\n";
    return CliExitCode::RuntimeError;
  }

  server::storage::SqliteTrackAStore store(opts.db_path.string());
  if (!store.is_open()) {
    err << style.err_tag() << "failed to open SQLite database: " << opts.db_path.string() << "\n";
    return CliExitCode::RuntimeError;
  }
  if (auto st = store.apply_migrations(mig_sql); !st.ok()) {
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
  if (auto st = store.upsert_policy(pol); !st.ok()) {
    err << style.err_tag() << "failed to store initial server_policies: " << st.message << "\n";
    return CliExitCode::RuntimeError;
  }

  out << style.ok_tag() << "Initialized Track A database at " << opts.db_path.string() << "\n";
  out << style.ok_tag() << "TAK_pub (v1): " << bytes_to_hex(tak_kp.public_key) << "\n";
  out << style.warn_tag() << "Move offline TAK_priv (" << opts.offline_tak_priv_out.string()
      << ") to air-gapped storage before starting server-core.\n";
  return CliExitCode::Ok;
}

CliExitCode run_cmd_backup(const BackupOptions& opts,
                           const OutputStyle& style,
                           std::ostream& out,
                           std::ostream& err) {
  if (opts.db_path.empty() || opts.output_dir.empty()) {
    err << style.err_tag() << "--db and --out are required\n";
    return CliExitCode::InvalidArguments;
  }

  std::error_code ec;
  std::filesystem::create_directories(opts.output_dir, ec);
  const auto dst_db_path = opts.output_dir / "track_a_backup.db";

  sqlite3* src = nullptr;
  sqlite3* dst = nullptr;
  if (sqlite3_open_v2(opts.db_path.c_str(), &src, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK) {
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

  // Consistent snapshot via SQLite Online Backup API.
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

  if (!opts.media_root.empty() && std::filesystem::exists(opts.media_root / "blobs", ec)) {
    std::filesystem::copy(opts.media_root / "blobs",
                          opts.output_dir / "blobs",
                          std::filesystem::copy_options::recursive |
                              std::filesystem::copy_options::overwrite_existing,
                          ec);
    if (ec) {
      err << style.err_tag() << "CAS blobs copy failed: " << ec.message() << "\n";
      return CliExitCode::RuntimeError;
    }
  }

  out << style.ok_tag() << "Backup completed: " << opts.output_dir.string() << "\n";
  return CliExitCode::Ok;
}

CliExitCode run_cmd_prune(const PruneOptions& opts,
                          const OutputStyle& style,
                          std::ostream& out,
                          std::ostream& err) {
  using shared::identity::EntityPrefix;
  using shared::identity::PrefixedUuidV7;

  if (opts.chat_id.rfind("s_", 0) == 0) {
    err << style.err_tag() << "Track B sessions (s_*) have no persistent storage to prune\n";
    return CliExitCode::PolicyOrTrackViolation;
  }
  if (!PrefixedUuidV7::parse_expecting(opts.chat_id, EntityPrefix::ChatA).has_value()) {
    err << style.err_tag() << "invalid Track A --chat-id (expected c_<uuidv7>)\n";
    return CliExitCode::InvalidArguments;
  }

  server::storage::SqliteTrackAStore store(opts.db_path.string());
  if (!store.is_open()) {
    err << style.err_tag() << "failed to open DB\n";
    return CliExitCode::RuntimeError;
  }
  const auto pol = store.get_policy();
  const auto chat = store.find_chat(opts.chat_id);
  if (!pol.ok() || !chat.ok()) {
    err << style.err_tag() << "policy or chat not found\n";
    return CliExitCode::RuntimeError;
  }

  const int64_t now_ms = (opts.now_ms > 0) ? opts.now_ms : current_utc_ms();
  const server::policy::RetentionPolicyConfig cfg{pol.value->default_retention_days,
                                                  pol.value->max_retention_days};
  const int64_t cutoff_ms = server::policy::RetentionPolicyEngine::compute_effective_cutoff_ms(
      now_ms, cfg, chat.value->retention_days_override);

  const auto pruned_msgs = store.prune_expired_messages(opts.chat_id, cutoff_ms);
  if (!pruned_msgs.ok()) {
    err << style.err_tag() << "prune messages failed: " << pruned_msgs.status.message << "\n";
    return CliExitCode::RuntimeError;
  }

  uint64_t reclaimed_blobs = 0;
  if (!opts.media_root.empty()) {
    server::track_a::CasMediaStorage cas(opts.media_root, store);
    const auto gc = cas.prune_unreferenced_blobs();
    if (!gc.ok()) {
      err << style.err_tag() << "CAS GC failed: " << gc.status.message << "\n";
      return CliExitCode::RuntimeError;
    }
    reclaimed_blobs = *gc.value;
  }

  out << style.ok_tag() << "Pruned " << *pruned_msgs.value << " expired messages and reclaimed "
      << reclaimed_blobs << " unreferenced CAS blobs\n";
  return CliExitCode::Ok;
}

CliExitCode run_cmd_audit_decrypt(const AuditDecryptOptions& opts,
                                  const OutputStyle& style,
                                  std::ostream& out,
                                  std::ostream& err) {
  using shared::identity::EntityPrefix;
  using shared::identity::PrefixedUuidV7;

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

  const std::string key_hex = load_text_file(opts.offline_tak_priv_path);
  auto tak_priv = hex_to_secure_bytes(key_hex);
  if (!tak_priv.has_value() || tak_priv->size() != 32) {
    err << style.err_tag() << "failed to load 32-byte offline TAK_priv hex key\n";
    return CliExitCode::RuntimeError;
  }

  server::storage::SqliteTrackAStore store(opts.db_path.string());
  if (!store.is_open()) {
    err << style.err_tag() << "failed to open DB\n";
    return CliExitCode::RuntimeError;
  }

  const auto retained = store.fetch_retained_message(opts.chat_id, opts.message_id);
  if (!retained.ok()) {
    err << style.err_tag() << "retained message not found\n";
    return CliExitCode::RuntimeError;
  }

  auto plaintext = server::audit::decrypt_retained_message_offline(*retained.value, *tak_priv);
  tak_priv->wipe();
  if (!plaintext.has_value()) {
    err << style.err_tag() << "offline audit decryption failed (wrong key or tampered envelope)\n";
    return CliExitCode::RuntimeError;
  }

  server::track_a::TrackAChatService audit_recorder(store, shared::crypto::Ed25519KeyPair::generate());
  (void)audit_recorder.record_audit_event(
      opts.operator_id, "cli", "CLI_AUDIT_DECRYPT_RETAINED",
      opts.chat_id, opts.message_id,
      "{\"recall_event_id\":\"" + retained.value->recall_event_id + "\"}",
      current_utc_ms());

  out << std::string_view(reinterpret_cast<const char*>(plaintext->data()), plaintext->size())
      << "\n";
  plaintext->wipe();
  return CliExitCode::Ok;
}

int run_cli_argv(int argc,
                 const char* const* argv,
                 const OutputStyle& style,
                 std::ostream& out,
                 std::ostream& err) {
  CLI::App app{"teleneko server administration CLI"};
  app.require_subcommand(1);

  InitOptions init_opts;
  auto* cmd_init = app.add_subcommand("init", "Initialize Track A database and offline TAK keypair");
  cmd_init->add_option("--db", init_opts.db_path, "SQLite database path")->required();
  cmd_init->add_option("--media-root", init_opts.media_root, "CAS media root directory");
  cmd_init->add_option("--tak-priv-out", init_opts.offline_tak_priv_out, "Output path for offline TAK_priv")->required();
  cmd_init->add_flag("--guest-enabled", init_opts.guest_enabled, "Enable Track A guest leases");
  cmd_init->add_option("--default-retention-days", init_opts.default_retention_days, "Default retention days");
  cmd_init->add_option("--max-retention-days", init_opts.max_retention_days, "Max retention days");

  BackupOptions backup_opts;
  auto* cmd_backup = app.add_subcommand("backup", "Consistent online backup of Track A DB and CAS media");
  cmd_backup->add_option("--db", backup_opts.db_path, "Source SQLite DB path")->required();
  cmd_backup->add_option("--media-root", backup_opts.media_root, "CAS media root directory");
  cmd_backup->add_option("--out", backup_opts.output_dir, "Backup output directory")->required();

  PruneOptions prune_opts;
  auto* cmd_prune = app.add_subcommand("prune", "Prune expired Track A messages and unreferenced CAS blobs");
  cmd_prune->add_option("--db", prune_opts.db_path, "SQLite DB path")->required();
  cmd_prune->add_option("--media-root", prune_opts.media_root, "CAS media root directory");
  cmd_prune->add_option("--chat-id", prune_opts.chat_id, "Target Track A chat ID (c_<uuidv7>)")->required();
  cmd_prune->add_option("--now-ms", prune_opts.now_ms, "Override UTC epoch ms (optional)");

  AuditDecryptOptions audit_opts;
  auto* cmd_audit = app.add_subcommand("audit-decrypt", "Offline decryption of retained Track A message");
  cmd_audit->add_option("--db", audit_opts.db_path, "SQLite DB path")->required();
  cmd_audit->add_option("--tak-priv", audit_opts.offline_tak_priv_path, "Offline TAK_priv hex file")->required();
  cmd_audit->add_option("--chat-id", audit_opts.chat_id, "Track A chat ID (c_<uuidv7>)")->required();
  cmd_audit->add_option("--message-id", audit_opts.message_id, "Retained message ID (m_<uuidv7>)")->required();
  cmd_audit->add_option("--operator-id", audit_opts.operator_id, "Operator ID recorded in audit_logs");

  try {
    app.parse(argc, argv);
  } catch (const CLI::ParseError& e) {
    const int rc = app.exit(e, out, err);
    return (rc == 0) ? 0 : static_cast<int>(CliExitCode::InvalidArguments);
  }

  if (cmd_init->parsed()) {
    return static_cast<int>(run_cmd_init(init_opts, style, out, err));
  }
  if (cmd_backup->parsed()) {
    return static_cast<int>(run_cmd_backup(backup_opts, style, out, err));
  }
  if (cmd_prune->parsed()) {
    return static_cast<int>(run_cmd_prune(prune_opts, style, out, err));
  }
  if (cmd_audit->parsed()) {
    return static_cast<int>(run_cmd_audit_decrypt(audit_opts, style, out, err));
  }
  return static_cast<int>(CliExitCode::InvalidArguments);
}

}  // namespace teleneko::cli

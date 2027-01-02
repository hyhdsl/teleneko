/**
 * @file cli_keys_ops_commands.cpp
 * @brief Administrative CLI handlers for `guest` lease management, verified
 *        `restore`, offline `doctor` diagnostics, and physically separated
 *        encrypted key backups (`keys export-encrypted` / `keys import-encrypted`).
 *
 * Security & operational architecture:
 * - **Physical separation of data backups vs key backups**:
 *   `teleneko backup` / `teleneko restore` handle ONLY SQLite Track A DB and
 *   CAS media blobs (manifest enforces `contains_keys == false` and exact
 *   SHA-256 verification of every listed file while rejecting stray files).
 *   Server secrets (`totp_kek.key`, `checkpoint_ed25519.key`) are exported and
 *   restored independently via `TKB1` containers protected by Argon2id13 +
 *   XChaCha20-Poly1305 AEAD, written atomically with `0600` permissions, and
 *   wiped from memory (`SecureByteBuffer::wipe()` / `sodium_memzero()`) immediately
 *   after use.
 * - **Guest lease revocation**: `guest revoke` updates Track A storage, logs
 *   `CLI_GUEST_REVOKED`, and optionally calls `notify_control_plane_invalidate_session()`
 *   (`BD-1`) to drop live guest sessions immediately.
 */

#include "cli_admin_commands.hpp"

#include <sodium.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <fstream>
#include <nlohmann/json.hpp>
#include <unordered_map>
#include <vector>

#include "teleneko/server/track_a/track_a_chat_service.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/totp_authenticator.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/protocol/canonical_serializer.hpp"

namespace teleneko::cli {

namespace {

using shared::crypto::Ed25519KeyPair;
using shared::crypto::SecureByteBuffer;
using shared::identity::EntityPrefix;
using shared::identity::PrefixedUuidV7;

// TKB1 binary container header layout (61 bytes total, authenticated as AEAD AAD):
//   [0..3]   magic     = "TKB1"
//   [4]      version   = 1
//   [5..20]  salt      = 16-byte random Argon2id salt
//   [21..28] opslimit  = uint64_t little-endian Argon2id opslimit
//   [29..36] memlimit  = uint64_t little-endian Argon2id memlimit (bytes)
//   [37..60] nonce     = 24-byte random XChaCha20-Poly1305 nonce
// Followed by AEAD ciphertext + 16-byte Poly1305 authentication tag.
constexpr std::array<uint8_t, 4> kKeyBackupMagic{'T', 'K', 'B', '1'};
constexpr uint8_t kKeyBackupVersion = 1;
constexpr size_t kKeyBackupHeaderBytes =
    4 + 1 + crypto_pwhash_SALTBYTES + 8 + 8 + crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;

/** @brief Encodes a 64-bit unsigned integer in little-endian byte order. */
void write_u64_le(uint8_t* dst, uint64_t v) noexcept {
  for (size_t i = 0; i < 8; ++i) {
    dst[i] = static_cast<uint8_t>((v >> (i * 8U)) & 0xFFU);
  }
}

/** @brief Decodes a 64-bit unsigned integer from little-endian byte order. */
uint64_t read_u64_le(const uint8_t* src) noexcept {
  uint64_t v = 0;
  for (size_t i = 0; i < 8; ++i) {
    v |= (static_cast<uint64_t>(src[i]) << (i * 8U));
  }
  return v;
}

/**
 * @brief Recomputes the domain-separated SHA-256 manifest digest matching
 *        `run_cmd_backup()` (`"teleneko.v1.backup.manifest"`).
 *
 * Binds `schema_version`, `created_at_ms`, `db_file`, `contains_keys`, and the
 * ordered `(rel_path, size_bytes, sha256)` tuple list so any manifest edit or
 * file substitution causes verification failure during `restore`.
 */
std::string compute_backup_manifest_digest(uint32_t schema_version,
                                           int64_t created_at_ms,
                                           std::string_view db_file,
                                           bool contains_keys,
                                           const std::vector<std::tuple<std::string, uint64_t, std::string>>& files) {
  shared::protocol::CanonicalSerializer ser("teleneko.v1.backup.manifest");
  ser.write_u32(schema_version);
  ser.write_i64(created_at_ms);
  ser.write_string(db_file);
  ser.write_u8(contains_keys ? 1U : 0U);
  ser.write_u64(static_cast<uint64_t>(files.size()));
  for (const auto& [rel_path, size_bytes, sha_hex] : files) {
    ser.write_string(rel_path);
    ser.write_u64(size_bytes);
    ser.write_string(sha_hex);
  }
  return bytes_to_hex(shared::crypto::sha256_digest(ser.span()));
}

/**
 * @brief Rejects absolute paths or `..` traversal components in untrusted
 *        backup manifest file entries before joining with `input_dir` or `media_root`.
 */
bool is_safe_relative_backup_path(const std::string& rel) {
  if (rel.empty() || rel[0] == '/' || rel[0] == '\\') return false;
  if (rel.find("..") != std::string::npos) return false;
  std::filesystem::path p(rel);
  if (p.is_absolute()) return false;
  for (const auto& part : p) {
    if (part == "..") return false;
  }
  return true;
}

/**
 * @brief Returns `true` iff @p path exists and grants zero group/other bits
 *        (`(mode & 0077) == 0`, i.e., `0600` or stricter).
 */
bool is_file_mode_owner_only(const std::filesystem::path& path, unsigned* mode_out = nullptr) {
  struct stat st{};
  if (::stat(path.c_str(), &st) != 0) {
    return false;
  }
  const unsigned mode = static_cast<unsigned>(st.st_mode & 0777);
  if (mode_out) *mode_out = mode;
  return (mode & 0077U) == 0U;
}

}  // namespace

// ---------------------------------------------------------------------------
// guest subcommands (CLI-2 & CLI-3)
// ---------------------------------------------------------------------------

CliExitCode run_cmd_guest_list(const GuestListOptions& opts,
                               const OutputStyle& style,
                               std::ostream& out,
                               std::ostream& err) {
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }
  const int64_t now_ms = (opts.now_ms > 0) ? opts.now_ms : current_utc_ms();
  const auto res = store->list_guest_leases(opts.include_expired, now_ms, opts.limit);
  if (!res.ok()) {
    err << style.err_tag() << "list guest leases failed: " << res.status.message << "\n";
    return CliExitCode::RuntimeError;
  }

  if (style.json_output) {
    nlohmann::json arr = nlohmann::json::array();
    for (const auto& g : *res.value) {
      const bool expired = g.expires_at_ms <= now_ms;
      const bool revoked = g.revoked_at_ms.has_value();
      nlohmann::json item = {
          {"guest_id", g.guest_id},
          {"display_name", g.display_name},
          {"issued_at_ms", g.issued_at_ms},
          {"expires_at_ms", g.expires_at_ms},
          {"expired", expired},
          {"revoked", revoked},
      };
      if (g.revoked_at_ms.has_value()) item["revoked_at_ms"] = *g.revoked_at_ms;
      else item["revoked_at_ms"] = nullptr;
      arr.push_back(std::move(item));
    }
    out << arr.dump(2) << "\n";
  } else {
    out << "GUEST_ID\tDISPLAY_NAME\tSTATUS\tEXPIRES_AT_MS\n";
    for (const auto& g : *res.value) {
      const char* status = g.revoked_at_ms.has_value()
                               ? "revoked"
                               : (g.expires_at_ms <= now_ms ? "expired" : "active");
      out << g.guest_id << "\t" << g.display_name << "\t" << status << "\t" << g.expires_at_ms
          << "\n";
    }
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_guest_revoke(const GuestRevokeOptions& opts,
                                 const OutputStyle& style,
                                 std::ostream& out,
                                 std::ostream& err) {
  if (!PrefixedUuidV7::parse_expecting(opts.guest_id, EntityPrefix::Guest).has_value()) {
    err << style.err_tag() << "invalid --guest-id (expected g_<uuidv7>)\n";
    return CliExitCode::InvalidArguments;
  }
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }
  const int64_t now = current_utc_ms();
  if (auto st = store->revoke_guest_lease(opts.guest_id, now); !st.ok()) {
    err << style.err_tag() << "revoke guest lease failed: " << st.message << "\n";
    return CliExitCode::RuntimeError;
  }

  server::track_a::TrackAChatService audit_recorder(*store, Ed25519KeyPair::generate());
  (void)audit_recorder.record_audit_event(
      opts.operator_id, "cli", "CLI_GUEST_REVOKED", std::nullopt, opts.guest_id, "{}", now);

  // BD-1 online invalidation: immediately disconnect live sessions for this guest if daemon URL is configured.
  size_t invalidated_sessions = 0;
  if (!opts.conn.control_url.empty()) {
    std::string ctrl_err;
    if (!notify_control_plane_invalidate_session(
            opts.conn, opts.guest_id, "", &invalidated_sessions, &ctrl_err)) {
      err << style.err_tag() << "live session invalidation failed: " << ctrl_err << "\n";
      return CliExitCode::RuntimeError;
    }
  }

  if (style.json_output) {
    out << nlohmann::json{{"guest_id", opts.guest_id},
                          {"revoked", true},
                          {"revoked_at_ms", now},
                          {"invalidated_sessions", invalidated_sessions}}
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Revoked guest lease " << opts.guest_id << "\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_guest_prune(const GuestPruneOptions& opts,
                                const OutputStyle& style,
                                std::ostream& out,
                                std::ostream& err) {
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }
  const int64_t now_ms = (opts.now_ms > 0) ? opts.now_ms : current_utc_ms();
  const auto pruned = store->prune_expired_guest_leases(now_ms);
  if (!pruned.ok()) {
    err << style.err_tag() << "prune guest leases failed: " << pruned.status.message << "\n";
    return CliExitCode::RuntimeError;
  }

  server::track_a::TrackAChatService audit_recorder(*store, Ed25519KeyPair::generate());
  (void)audit_recorder.record_audit_event(
      opts.operator_id, "cli", "CLI_GUEST_PRUNED", std::nullopt, std::nullopt,
      nlohmann::json{{"pruned_guest_leases", *pruned.value}, {"now_ms", now_ms}}.dump(), now_ms);

  if (style.json_output) {
    out << nlohmann::json{{"pruned_guest_leases", *pruned.value}, {"now_ms", now_ms}}.dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Pruned " << *pruned.value
        << " expired or revoked guest lease(s)\n";
  }
  return CliExitCode::Ok;
}

// ---------------------------------------------------------------------------
// restore & doctor (CLI-2)
// ---------------------------------------------------------------------------

CliExitCode run_cmd_restore(const RestoreOptions& opts,
                            const OutputStyle& style,
                            std::ostream& out,
                            std::ostream& err) {
  if (opts.conn.uses_mysql()) {
    err << style.err_tag()
        << "SQLite restore does not apply to MySQL; restore via mysql CLI + CAS sync\n";
    return CliExitCode::InvalidArguments;
  }
  if (opts.input_dir.empty() || opts.conn.sqlite_db_path.empty()) {
    err << style.err_tag() << "--in and --db are required\n";
    return CliExitCode::InvalidArguments;
  }

  const auto manifest_path = opts.input_dir / "manifest.json";
  if (!std::filesystem::is_regular_file(manifest_path)) {
    err << style.err_tag() << "backup manifest.json not found in " << opts.input_dir.string()
        << "\n";
    return CliExitCode::PolicyOrTrackViolation;
  }

  const std::string manifest_raw = load_text_file(manifest_path);
  const auto manifest = nlohmann::json::parse(manifest_raw, nullptr, false);
  if (!manifest.is_object() || !manifest.contains("schema_version") ||
      !manifest["schema_version"].is_number_unsigned() ||
      manifest["schema_version"].get<uint32_t>() != 1U || !manifest.contains("created_at_ms") ||
      !manifest["created_at_ms"].is_number_integer() || !manifest.contains("db_file") ||
      !manifest["db_file"].is_string() || !manifest.contains("contains_keys") ||
      !manifest["contains_keys"].is_boolean() || !manifest.contains("manifest_sha256") ||
      !manifest["manifest_sha256"].is_string() || !manifest.contains("files") ||
      !manifest["files"].is_array()) {
    err << style.err_tag() << "backup manifest.json is malformed or tampered\n";
    return CliExitCode::PolicyOrTrackViolation;
  }

  // Enforce physical separation: data backups must never carry key material.
  if (manifest["contains_keys"].get<bool>()) {
    err << style.err_tag() << "refusing to restore backup marked as containing key material\n";
    return CliExitCode::PolicyOrTrackViolation;
  }

  const uint32_t schema_version = manifest["schema_version"].get<uint32_t>();
  const int64_t created_at_ms = manifest["created_at_ms"].get<int64_t>();
  const std::string db_file = manifest["db_file"].get<std::string>();
  const std::string declared_manifest_sha = manifest["manifest_sha256"].get<std::string>();
  if (!is_safe_relative_backup_path(db_file)) {
    err << style.err_tag() << "unsafe db_file path in manifest.json\n";
    return CliExitCode::PolicyOrTrackViolation;
  }

  std::vector<std::tuple<std::string, uint64_t, std::string>> manifest_files;
  std::unordered_map<std::string, std::pair<uint64_t, std::string>> expected_map;
  for (const auto& entry : manifest["files"]) {
    if (!entry.is_object() || !entry.contains("path") || !entry["path"].is_string() ||
        !entry.contains("size") || !entry["size"].is_number_unsigned() ||
        !entry.contains("sha256") || !entry["sha256"].is_string()) {
      err << style.err_tag() << "malformed file entry in manifest.json\n";
      return CliExitCode::PolicyOrTrackViolation;
    }
    const std::string rel = entry["path"].get<std::string>();
    const uint64_t sz = entry["size"].get<uint64_t>();
    const std::string sha = entry["sha256"].get<std::string>();
    if (!is_safe_relative_backup_path(rel) || sha.size() != 64U) {
      err << style.err_tag() << "invalid file path or sha256 digest in manifest.json: " << rel
          << "\n";
      return CliExitCode::PolicyOrTrackViolation;
    }
    manifest_files.emplace_back(rel, sz, sha);
    expected_map.emplace(rel, std::make_pair(sz, sha));
  }

  // Recompute the canonical manifest SHA-256 digest before touching any destination files.
  const std::string recomputed_manifest_sha = compute_backup_manifest_digest(
      schema_version, created_at_ms, db_file, false, manifest_files);
  if (recomputed_manifest_sha != declared_manifest_sha) {
    err << style.err_tag() << "manifest.json integrity digest mismatch (tampered manifest)\n";
    return CliExitCode::PolicyOrTrackViolation;
  }

  if (expected_map.find(db_file) == expected_map.end()) {
    err << style.err_tag() << "manifest.json missing db_file entry: " << db_file << "\n";
    return CliExitCode::PolicyOrTrackViolation;
  }

  // Verify every single file in manifest exists and matches exact byte size & SHA-256.
  for (const auto& [rel, expected_size, expected_sha] : manifest_files) {
    const auto full_path = opts.input_dir / rel;
    uint64_t actual_size = 0;
    std::string sha_err;
    const auto actual_sha = sha256_file_hex(full_path, &actual_size, &sha_err);
    if (!actual_sha.has_value() || actual_size != expected_size || *actual_sha != expected_sha) {
      err << style.err_tag() << "backup file checksum/size mismatch: " << rel << "\n";
      return CliExitCode::PolicyOrTrackViolation;
    }
  }

  // Also reject unexpected extra files present in the backup directory (excluding manifest.json).
  std::error_code ec;
  for (const auto& entry : std::filesystem::recursive_directory_iterator(opts.input_dir, ec)) {
    if (ec) {
      err << style.err_tag() << "failed to scan backup directory: " << ec.message() << "\n";
      return CliExitCode::RuntimeError;
    }
    if (!entry.is_regular_file()) continue;
    const std::string rel = std::filesystem::relative(entry.path(), opts.input_dir, ec).generic_string();
    if (rel == "manifest.json") continue;
    if (expected_map.find(rel) == expected_map.end()) {
      err << style.err_tag() << "unlisted file in backup directory: " << rel << "\n";
      return CliExitCode::PolicyOrTrackViolation;
    }
  }

  // Atomically restore SQLite database file (stage temp -> remove stale WAL/SHM -> rename)
  // so no pre-restore WAL tail can replay over the restored snapshot.
  if (opts.conn.sqlite_db_path.has_parent_path()) {
    std::filesystem::create_directories(opts.conn.sqlite_db_path.parent_path(), ec);
  }
  const auto src_db = opts.input_dir / db_file;
  const std::filesystem::path tmp_db =
      opts.conn.sqlite_db_path.string() + ".restore.tmp." +
      std::to_string(static_cast<long>(::getpid()));
  std::filesystem::copy_file(src_db, tmp_db, std::filesystem::copy_options::overwrite_existing, ec);
  if (ec) {
    err << style.err_tag() << "failed to stage restored DB: " << ec.message() << "\n";
    return CliExitCode::RuntimeError;
  }
  std::filesystem::remove(opts.conn.sqlite_db_path.string() + "-wal", ec);
  std::filesystem::remove(opts.conn.sqlite_db_path.string() + "-shm", ec);
  std::filesystem::rename(tmp_db, opts.conn.sqlite_db_path, ec);
  if (ec) {
    std::filesystem::remove(tmp_db, ec);
    err << style.err_tag() << "atomic DB restore rename failed: " << ec.message() << "\n";
    return CliExitCode::RuntimeError;
  }

  // Restore CAS media blobs if present and --media-root is configured.
  size_t restored_blobs = 0;
  if (!opts.conn.media_root.empty()) {
    for (const auto& [rel, sz, sha] : manifest_files) {
      if (rel.rfind("blobs/", 0) != 0) continue;
      const auto src_blob = opts.input_dir / rel;
      const auto dst_blob = opts.conn.media_root / rel;
      if (dst_blob.has_parent_path()) {
        std::filesystem::create_directories(dst_blob.parent_path(), ec);
      }
      const std::filesystem::path tmp_blob =
          dst_blob.string() + ".restore.tmp." + std::to_string(static_cast<long>(::getpid()));
      std::filesystem::copy_file(src_blob, tmp_blob,
                                 std::filesystem::copy_options::overwrite_existing, ec);
      if (ec) {
        err << style.err_tag() << "failed to restore CAS blob " << rel << ": " << ec.message()
            << "\n";
        return CliExitCode::RuntimeError;
      }
      std::filesystem::rename(tmp_blob, dst_blob, ec);
      if (ec) {
        std::filesystem::remove(tmp_blob, ec);
        err << style.err_tag() << "atomic CAS blob restore failed for " << rel << ": "
            << ec.message() << "\n";
        return CliExitCode::RuntimeError;
      }
      ++restored_blobs;
    }
  }

  if (style.json_output) {
    out << nlohmann::json{{"restored", true},
                          {"db_path", opts.conn.sqlite_db_path.string()},
                          {"verified_files", manifest_files.size()},
                          {"restored_blobs", restored_blobs}}
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Verified " << manifest_files.size()
        << " backup file(s) and atomically restored " << opts.conn.sqlite_db_path.string()
        << " (blobs=" << restored_blobs << ")\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_doctor(const DoctorOptions& opts,
                           const OutputStyle& style,
                           std::ostream& out,
                           std::ostream& err) {
  nlohmann::json checks = nlohmann::json::array();
  bool all_ok = true;

  auto record_check = [&](std::string name, bool ok, std::string detail) {
    if (!ok) all_ok = false;
    checks.push_back({{"check", std::move(name)}, {"ok", ok}, {"detail", std::move(detail)}});
  };

  // 1. Storage connectivity & server_policies check.
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    record_check("storage_connect", false, open_err);
  } else {
    record_check("storage_connect", true, opts.conn.uses_mysql() ? "mysql connected" : "sqlite open");
    const auto pol = store->get_policy();
    if (!pol.ok()) {
      record_check("server_policies", false, "policy missing (run `teleneko init`)");
    } else {
      const bool ret_ok = pol.value->default_retention_days <= pol.value->max_retention_days;
      record_check("server_policies", ret_ok,
                   ret_ok ? ("audit_key_version=" + std::to_string(pol.value->active_audit_key_version))
                          : "default_retention_days exceeds max_retention_days");
    }

    // 2. Audit log hash-chain verification.
    std::ostringstream dummy_out, dummy_err;
    AuditVerifyChainOptions vopts;
    vopts.conn = opts.conn;
    vopts.limit = 100000;
    const auto vrc = run_cmd_audit_verify_chain(vopts, OutputStyle{false, true}, dummy_out, dummy_err);
    record_check("audit_log_chain", vrc == CliExitCode::Ok,
                 vrc == CliExitCode::Ok ? "hash chain intact" : "hash chain verification failed");
  }

  // 3. CAS media directory check (if configured).
  if (!opts.conn.media_root.empty()) {
    std::error_code ec;
    const bool exists = std::filesystem::is_directory(opts.conn.media_root, ec);
    record_check("media_root", exists,
                 exists ? opts.conn.media_root.string() : "media_root directory missing");
  }

  // 4. Optional TOTP KEK file hygiene check.
  if (!opts.conn.totp_kek_file.empty()) {
    unsigned mode = 0;
    const auto raw = hex_to_secure_bytes(load_text_file(opts.conn.totp_kek_file));
    const bool valid_key = raw.has_value() && raw->size() == 32U;
    const bool perm_ok = is_file_mode_owner_only(opts.conn.totp_kek_file, &mode);
    record_check("totp_kek_file", valid_key && perm_ok,
                 !valid_key ? "missing or invalid 32-byte hex KEK"
                            : (perm_ok ? "valid 32-byte key (0600)" : "permissions too broad (expected 0600)"));
  }

  // 5. Optional checkpoint Ed25519 key file hygiene check.
  if (!opts.checkpoint_key_file.empty()) {
    unsigned mode = 0;
    const auto raw = hex_to_secure_bytes(load_text_file(opts.checkpoint_key_file));
    const bool valid_key = raw.has_value() && raw->size() == 64U;
    const bool perm_ok = is_file_mode_owner_only(opts.checkpoint_key_file, &mode);
    record_check("checkpoint_key_file", valid_key && perm_ok,
                 !valid_key ? "missing or invalid 64-byte hex Ed25519 key"
                            : (perm_ok ? "valid 64-byte key (0600)" : "permissions too broad (expected 0600)"));
  }

  if (style.json_output) {
    out << nlohmann::json{{"healthy", all_ok}, {"checks", checks}}.dump(2) << "\n";
  } else {
    for (const auto& c : checks) {
      out << (c["ok"].get<bool>() ? style.ok_tag() : style.err_tag())
          << c["check"].get<std::string>() << ": " << c["detail"].get<std::string>() << "\n";
    }
  }
  if (!all_ok) {
    err << style.err_tag() << "doctor detected one or more failed checks\n";
    return CliExitCode::RuntimeError;
  }
  return CliExitCode::Ok;
}

// ---------------------------------------------------------------------------
// Independent encrypted key backup (`keys export-encrypted` / `import-encrypted`, KEY-1)
// ---------------------------------------------------------------------------

CliExitCode run_cmd_keys_export_encrypted(const KeysExportEncryptedOptions& opts,
                                          const OutputStyle& style,
                                          std::ostream& out,
                                          std::ostream& err) {
  if (opts.out_file.empty()) {
    err << style.err_tag() << "--out is required\n";
    return CliExitCode::InvalidArguments;
  }
  if (opts.totp_kek_file.empty() && opts.checkpoint_key_file.empty()) {
    err << style.err_tag()
        << "at least one of --totp-kek-file or --checkpoint-key-file is required\n";
    return CliExitCode::InvalidArguments;
  }
  if (opts.passphrase.size() < 8U) {
    err << style.err_tag() << "backup passphrase must be at least 8 bytes\n";
    return CliExitCode::InvalidArguments;
  }
  if (sodium_init() < 0) {
    err << style.err_tag() << "libsodium initialization failed\n";
    return CliExitCode::RuntimeError;
  }

  // Validate and stage raw key material into an ephemeral JSON envelope, wiping
  // each `SecureByteBuffer` immediately after hex encoding.
  nlohmann::json keys_obj = nlohmann::json::object();
  std::vector<std::string> exported_names;
  if (!opts.totp_kek_file.empty()) {
    auto raw = hex_to_secure_bytes(load_text_file(opts.totp_kek_file));
    if (!raw.has_value() || raw->size() != 32U) {
      err << style.err_tag() << "invalid 32-byte hex --totp-kek-file: "
          << opts.totp_kek_file.string() << "\n";
      return CliExitCode::RuntimeError;
    }
    keys_obj["totp_kek"] = bytes_to_hex(raw->span());
    raw->wipe();
    exported_names.emplace_back("totp_kek");
  }
  if (!opts.checkpoint_key_file.empty()) {
    auto raw = hex_to_secure_bytes(load_text_file(opts.checkpoint_key_file));
    if (!raw.has_value() || raw->size() != 64U) {
      err << style.err_tag() << "invalid 64-byte hex --checkpoint-key-file: "
          << opts.checkpoint_key_file.string() << "\n";
      return CliExitCode::RuntimeError;
    }
    keys_obj["checkpoint_ed25519"] = bytes_to_hex(raw->span());
    raw->wipe();
    exported_names.emplace_back("checkpoint_ed25519");
  }

  std::string plaintext_json = nlohmann::json{
      {"format", "TKB1"},
      {"created_at_ms", current_utc_ms()},
      {"keys", std::move(keys_obj)},
  }.dump();

  // Explicitly zeroize heap string buffers containing serialized key hex via libsodium.
  auto wipe_string = [](std::string& s) {
    if (!s.empty()) sodium_memzero(s.data(), s.size());
    s.clear();
  };

  // Build authenticated header: magic(4) | version(1) | salt(16) | opslimit(8) | memlimit(8) | nonce(24).
  // The full 61-byte header is passed as AEAD Additional Authenticated Data (AAD)
  // so KDF parameters, version, and salt are integrity-protected by Poly1305.
  std::array<uint8_t, kKeyBackupHeaderBytes> header{};
  std::copy(kKeyBackupMagic.begin(), kKeyBackupMagic.end(), header.begin());
  header[4] = kKeyBackupVersion;
  uint8_t* salt_ptr = header.data() + 5;
  randombytes_buf(salt_ptr, crypto_pwhash_SALTBYTES);

  const uint64_t opslimit = crypto_pwhash_OPSLIMIT_INTERACTIVE;
  const uint64_t memlimit = crypto_pwhash_MEMLIMIT_INTERACTIVE;
  write_u64_le(header.data() + 5 + crypto_pwhash_SALTBYTES, opslimit);
  write_u64_le(header.data() + 5 + crypto_pwhash_SALTBYTES + 8, memlimit);

  uint8_t* nonce_ptr = header.data() + 5 + crypto_pwhash_SALTBYTES + 16;
  randombytes_buf(nonce_ptr, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);

  // Derive 32-byte XChaCha20-Poly1305 key from passphrase + random salt using Argon2id v1.3.
  SecureByteBuffer derived_key(crypto_aead_xchacha20poly1305_ietf_KEYBYTES);
  if (crypto_pwhash(derived_key.data(), derived_key.size(), opts.passphrase.data(),
                    opts.passphrase.size(), salt_ptr, opslimit, static_cast<size_t>(memlimit),
                    crypto_pwhash_ALG_ARGON2ID13) != 0) {
    wipe_string(plaintext_json);
    err << style.err_tag() << "Argon2id key derivation failed\n";
    return CliExitCode::RuntimeError;
  }

  std::vector<uint8_t> container(
      kKeyBackupHeaderBytes + plaintext_json.size() + crypto_aead_xchacha20poly1305_ietf_ABYTES);
  std::copy(header.begin(), header.end(), container.begin());

  // Encrypt & authenticate JSON bundle, then immediately wipe derived key and plaintext from RAM.
  unsigned long long clen = 0;
  const int enc_rc = crypto_aead_xchacha20poly1305_ietf_encrypt(
      container.data() + kKeyBackupHeaderBytes, &clen,
      reinterpret_cast<const uint8_t*>(plaintext_json.data()), plaintext_json.size(),
      header.data(), header.size(), nullptr, nonce_ptr, derived_key.data());
  derived_key.wipe();
  wipe_string(plaintext_json);
  if (enc_rc != 0) {
    err << style.err_tag() << "XChaCha20-Poly1305 encryption failed\n";
    return CliExitCode::RuntimeError;
  }
  container.resize(kKeyBackupHeaderBytes + static_cast<size_t>(clen));

  // Persist container atomically with mode 0600 (`fsync` + `rename`).
  std::string write_err;
  if (!write_bytes_atomic_0600(opts.out_file, container, &write_err)) {
    err << style.err_tag() << write_err << "\n";
    return CliExitCode::RuntimeError;
  }

  if (style.json_output) {
    out << nlohmann::json{{"format", "TKB1"},
                          {"out_file", opts.out_file.string()},
                          {"exported_keys", exported_names},
                          {"bytes", container.size()}}
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Exported " << exported_names.size()
        << " server key(s) into encrypted TKB1 bundle " << opts.out_file.string() << " (0600)\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_keys_import_encrypted(const KeysImportEncryptedOptions& opts,
                                          const OutputStyle& style,
                                          std::ostream& out,
                                          std::ostream& err) {
  if (opts.in_file.empty()) {
    err << style.err_tag() << "--in is required\n";
    return CliExitCode::InvalidArguments;
  }
  if (opts.totp_kek_out.empty() && opts.checkpoint_key_out.empty()) {
    err << style.err_tag()
        << "at least one of --totp-kek-out or --checkpoint-key-out is required\n";
    return CliExitCode::InvalidArguments;
  }
  if (opts.passphrase.empty()) {
    err << style.err_tag() << "backup passphrase is required\n";
    return CliExitCode::InvalidArguments;
  }
  if (sodium_init() < 0) {
    err << style.err_tag() << "libsodium initialization failed\n";
    return CliExitCode::RuntimeError;
  }

  std::ifstream ifs(opts.in_file, std::ios::binary);
  if (!ifs) {
    err << style.err_tag() << "failed to open encrypted key bundle: " << opts.in_file.string()
        << "\n";
    return CliExitCode::RuntimeError;
  }
  std::vector<uint8_t> container((std::istreambuf_iterator<char>(ifs)),
                                 std::istreambuf_iterator<char>());
  if (container.size() < kKeyBackupHeaderBytes + crypto_aead_xchacha20poly1305_ietf_ABYTES) {
    err << style.err_tag() << "encrypted key bundle is truncated or invalid\n";
    return CliExitCode::PolicyOrTrackViolation;
  }

  if (!std::equal(kKeyBackupMagic.begin(), kKeyBackupMagic.end(), container.begin()) ||
      container[4] != kKeyBackupVersion) {
    err << style.err_tag() << "unrecognized key backup header (expected TKB1 v1)\n";
    return CliExitCode::PolicyOrTrackViolation;
  }

  const uint8_t* salt_ptr = container.data() + 5;
  const uint64_t opslimit = read_u64_le(container.data() + 5 + crypto_pwhash_SALTBYTES);
  const uint64_t memlimit = read_u64_le(container.data() + 5 + crypto_pwhash_SALTBYTES + 8);
  const uint8_t* nonce_ptr = container.data() + 5 + crypto_pwhash_SALTBYTES + 16;

  // Reject unreasonable Argon2id DoS parameters (> 1 GiB or 0).
  if (opslimit == 0U || memlimit == 0U || memlimit > (1024ULL * 1024ULL * 1024ULL)) {
    err << style.err_tag() << "invalid Argon2id KDF parameters in TKB1 header\n";
    return CliExitCode::PolicyOrTrackViolation;
  }

  SecureByteBuffer derived_key(crypto_aead_xchacha20poly1305_ietf_KEYBYTES);
  if (crypto_pwhash(derived_key.data(), derived_key.size(), opts.passphrase.data(),
                    opts.passphrase.size(), salt_ptr, opslimit, static_cast<size_t>(memlimit),
                    crypto_pwhash_ALG_ARGON2ID13) != 0) {
    err << style.err_tag() << "Argon2id key derivation failed\n";
    return CliExitCode::RuntimeError;
  }

  // Verify Poly1305 authentication tag over ciphertext + 61-byte header AAD,
  // wiping both derived key and raw plaintext buffer immediately after JSON parse.
  const size_t cipher_len = container.size() - kKeyBackupHeaderBytes;
  SecureByteBuffer plaintext(cipher_len - crypto_aead_xchacha20poly1305_ietf_ABYTES);
  unsigned long long plen = 0;
  const int dec_rc = crypto_aead_xchacha20poly1305_ietf_decrypt(
      plaintext.data(), &plen, nullptr, container.data() + kKeyBackupHeaderBytes, cipher_len,
      container.data(), kKeyBackupHeaderBytes, nonce_ptr, derived_key.data());
  derived_key.wipe();
  if (dec_rc != 0) {
    plaintext.wipe();
    err << style.err_tag()
        << "key bundle decryption failed (wrong passphrase or tampered TKB1 file)\n";
    return CliExitCode::PolicyOrTrackViolation;
  }

  const std::string_view pt_view(reinterpret_cast<const char*>(plaintext.data()),
                                 static_cast<size_t>(plen));
  const auto doc = nlohmann::json::parse(pt_view, nullptr, false);
  plaintext.wipe();
  if (!doc.is_object() || !doc.contains("keys") || !doc["keys"].is_object()) {
    err << style.err_tag() << "decrypted TKB1 payload is malformed\n";
    return CliExitCode::PolicyOrTrackViolation;
  }

  // Guard against accidental clobbering of active server keys unless `--overwrite` is explicit.
  const auto& keys_obj = doc["keys"];
  if (!opts.totp_kek_out.empty() && !opts.overwrite && std::filesystem::exists(opts.totp_kek_out)) {
    err << style.err_tag() << "refusing to overwrite existing TOTP KEK file (pass --overwrite): "
        << opts.totp_kek_out.string() << "\n";
    return CliExitCode::RuntimeError;
  }
  if (!opts.checkpoint_key_out.empty() && !opts.overwrite &&
      std::filesystem::exists(opts.checkpoint_key_out)) {
    err << style.err_tag()
        << "refusing to overwrite existing checkpoint key file (pass --overwrite): "
        << opts.checkpoint_key_out.string() << "\n";
    return CliExitCode::RuntimeError;
  }

  // Validate exact decoded key length (32B TOTP KEK, 64B Ed25519 checkpoint key),
  // write atomically with `0600`, and zeroize temporary hex string buffers.
  std::vector<std::string> restored_names;
  if (!opts.totp_kek_out.empty()) {
    if (!keys_obj.contains("totp_kek") || !keys_obj["totp_kek"].is_string()) {
      err << style.err_tag() << "TKB1 bundle does not contain totp_kek\n";
      return CliExitCode::RuntimeError;
    }
    const std::string hex = keys_obj["totp_kek"].get<std::string>();
    auto raw = hex_to_secure_bytes(hex);
    if (!raw.has_value() || raw->size() != 32U) {
      err << style.err_tag() << "invalid 32-byte totp_kek inside TKB1 bundle\n";
      return CliExitCode::PolicyOrTrackViolation;
    }
    raw->wipe();
    std::string content = hex + "\n";
    std::string write_err;
    const bool ok = write_bytes_atomic_0600(
        opts.totp_kek_out,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(content.data()), content.size()),
        &write_err);
    sodium_memzero(content.data(), content.size());
    if (!ok) {
      err << style.err_tag() << write_err << "\n";
      return CliExitCode::RuntimeError;
    }
    restored_names.emplace_back("totp_kek");
  }

  if (!opts.checkpoint_key_out.empty()) {
    if (!keys_obj.contains("checkpoint_ed25519") || !keys_obj["checkpoint_ed25519"].is_string()) {
      err << style.err_tag() << "TKB1 bundle does not contain checkpoint_ed25519\n";
      return CliExitCode::RuntimeError;
    }
    const std::string hex = keys_obj["checkpoint_ed25519"].get<std::string>();
    auto raw = hex_to_secure_bytes(hex);
    if (!raw.has_value() || raw->size() != 64U) {
      err << style.err_tag() << "invalid 64-byte checkpoint_ed25519 inside TKB1 bundle\n";
      return CliExitCode::PolicyOrTrackViolation;
    }
    raw->wipe();
    std::string content = hex + "\n";
    std::string write_err;
    const bool ok = write_bytes_atomic_0600(
        opts.checkpoint_key_out,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(content.data()), content.size()),
        &write_err);
    sodium_memzero(content.data(), content.size());
    if (!ok) {
      err << style.err_tag() << write_err << "\n";
      return CliExitCode::RuntimeError;
    }
    restored_names.emplace_back("checkpoint_ed25519");
  }

  if (style.json_output) {
    out << nlohmann::json{{"restored", true},
                          {"in_file", opts.in_file.string()},
                          {"restored_keys", restored_names}}
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Restored " << restored_names.size()
        << " server key(s) from encrypted TKB1 bundle (0600)\n";
  }
  return CliExitCode::Ok;
}

}  // namespace teleneko::cli

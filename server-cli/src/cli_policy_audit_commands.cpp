/**
 * @file cli_policy_audit_commands.cpp
 * @brief Administrative CLI handlers for L1 global `policy` management and
 *        the complete `audit` command tree.
 *
 * Subsystems covered:
 * - **L1 global policy (`policy show` / `policy set`)**: Mutates tenant-wide
 *   `server_policies` (guest leases, default/max retention bounds, `@all` cap,
 *   self-recall window, independent `audit_retention_days`) with audit logging.
 * - **Tamper-evident audit logs (`audit list` / `audit verify-chain`)**:
 *   Verifies chronological UUIDv7 `prev_log_hash` linkage and canonical SHA-256
 *   `entry_hash` digests, plus external `--anchor` / `--anchor-file` checks
 *   (`DB-3`) to detect full-chain database rewrites.
 * - **Retained audit cleanup (`audit prune-retained`)**: Explicitly prunes
 *   expired `messages_retained` rows and drains released CAS media blobs.
 * - **Multi-auditor & subkey cryptography (`audit keygen`, `audit policy show|set`,
 *   `audit decrypt-share`, `audit combine-shares`, `audit derive-subkey`)**:
 *   Supports `SINGLE`, `ANY_OF_N`, and `ALL_OF_N` policies, archives rotated
 *   key metadata via `store->upsert_policy()` (`audit_key_history`), extracts
 *   DEK shares offline without moving private keys off air-gapped hosts, and
 *   wipes all secret key, share, and plaintext buffers immediately after use.
 */

#include "cli_admin_commands.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <fstream>
#include <nlohmann/json.hpp>
#include <unordered_map>
#include <unordered_set>

#include "teleneko/server/audit/offline_audit_decryptor.hpp"
#include "teleneko/server/track_a/cas_media_storage.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"
#include "teleneko/shared/crypto/audit_subkey_deriver.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/crypto/x25519_key_exchange.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/protocol/canonical_serializer.hpp"

namespace teleneko::cli {

namespace {

using shared::crypto::Ed25519KeyPair;
using shared::identity::EntityPrefix;
using shared::identity::PrefixedUuidV7;

}  // namespace

CliExitCode run_cmd_policy_show(const PolicyShowOptions& opts,
                                const OutputStyle& style,
                                std::ostream& out,
                                std::ostream& err) {
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  const auto pol = store->get_policy();
  if (!pol.ok()) {
    err << style.err_tag() << "policy not found: " << pol.status.message << "\n";
    return CliExitCode::RuntimeError;
  }

  const auto& p = *pol.value;
  const auto eff = p.effective_audit_policy();
  const std::string audit_mode_str(shared::crypto::audit_policy_mode_to_string(eff.mode));
  if (style.json_output) {
    nlohmann::json auditors_json = nlohmann::json::array();
    for (const auto& a : eff.auditors) {
      auditors_json.push_back({{"auditor_id", a.auditor_id},
                               {"tak_pub_hex", bytes_to_hex(a.public_key)}});
    }
    out << nlohmann::json{
               {"guest_enabled", p.guest_enabled},
               {"guest_ttl_sec", p.guest_ttl_sec},
               {"default_retention_days", p.default_retention_days},
               {"max_retention_days", p.max_retention_days},
               {"active_audit_key_version", p.active_audit_key_version},
               {"active_tak_pub", bytes_to_hex(p.active_tak_pub)},
               {"audit_policy_mode", audit_mode_str},
               {"active_audit_auditors", std::move(auditors_json)},
               {"mention_all_daily_limit", p.mention_all_daily_limit},
               {"self_recall_window_sec", p.self_recall_window_sec},
               {"audit_retention_days", p.audit_retention_days},
               {"updated_at_ms", p.updated_at_ms},
           }
               .dump(2)
        << "\n";
  } else {
    out << "guest_enabled: " << (p.guest_enabled ? "true" : "false") << "\n"
        << "guest_ttl_sec: " << p.guest_ttl_sec << "\n"
        << "default_retention_days: " << p.default_retention_days << "\n"
        << "max_retention_days: " << p.max_retention_days << "\n"
        << "audit_retention_days: " << p.audit_retention_days
        << (p.audit_retention_days == 0 ? " (permanent)" : " days") << "\n"
        << "mention_all_daily_limit: " << p.mention_all_daily_limit << "\n"
        << "self_recall_window_sec: " << p.self_recall_window_sec << "\n"
        << "active_audit_key_version: " << p.active_audit_key_version << "\n"
        << "audit_policy_mode: " << audit_mode_str << "\n"
        << "active_tak_pub: " << bytes_to_hex(p.active_tak_pub) << "\n";
    for (const auto& a : eff.auditors) {
      out << "auditor[" << a.auditor_id << "]: " << bytes_to_hex(a.public_key) << "\n";
    }
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_policy_set(const PolicySetOptions& opts,
                               const OutputStyle& style,
                               std::ostream& out,
                               std::ostream& err) {
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  auto pol = store->get_policy();
  if (!pol.ok()) {
    err << style.err_tag() << "policy not initialized (run `teleneko init` first)\n";
    return CliExitCode::RuntimeError;
  }

  auto p = *pol.value;
  if (opts.guest_enabled.has_value()) p.guest_enabled = *opts.guest_enabled;
  if (opts.guest_ttl_sec.has_value()) p.guest_ttl_sec = *opts.guest_ttl_sec;
  if (opts.default_retention_days.has_value()) p.default_retention_days = *opts.default_retention_days;
  if (opts.max_retention_days.has_value()) p.max_retention_days = *opts.max_retention_days;
  if (opts.mention_all_daily_limit.has_value()) {
    p.mention_all_daily_limit = *opts.mention_all_daily_limit;
  }
  if (opts.self_recall_window_sec.has_value()) {
    p.self_recall_window_sec = *opts.self_recall_window_sec;
  }
  if (opts.audit_retention_days.has_value()) {
    p.audit_retention_days = *opts.audit_retention_days;
  }
  // Enforce L1 retention ordering invariant before persisting global policy.
  if (p.default_retention_days > p.max_retention_days) {
    err << style.err_tag() << "default_retention_days cannot exceed max_retention_days\n";
    return CliExitCode::InvalidArguments;
  }
  p.updated_at_ms = current_utc_ms();

  if (auto st = store->upsert_policy(p); !st.ok()) {
    err << style.err_tag() << "update policy failed: " << st.message << "\n";
    return CliExitCode::RuntimeError;
  }

  server::track_a::TrackAChatService audit_recorder(*store, Ed25519KeyPair::generate());
  (void)audit_recorder.record_audit_event(
      opts.operator_id, "cli", "CLI_POLICY_UPDATED", std::nullopt, std::nullopt,
      nlohmann::json{{"guest_enabled", p.guest_enabled},
                     {"guest_ttl_sec", p.guest_ttl_sec},
                     {"default_retention_days", p.default_retention_days},
                     {"max_retention_days", p.max_retention_days},
                     {"audit_retention_days", p.audit_retention_days}}
          .dump(),
      p.updated_at_ms);

  if (style.json_output) {
    out << nlohmann::json{
               {"guest_enabled", p.guest_enabled},
               {"guest_ttl_sec", p.guest_ttl_sec},
               {"default_retention_days", p.default_retention_days},
               {"max_retention_days", p.max_retention_days},
               {"mention_all_daily_limit", p.mention_all_daily_limit},
               {"self_recall_window_sec", p.self_recall_window_sec},
               {"audit_retention_days", p.audit_retention_days},
               {"updated_at_ms", p.updated_at_ms},
           }
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Updated server policy (guest=" << (p.guest_enabled ? "on" : "off")
        << ", retention=" << p.default_retention_days << "/" << p.max_retention_days
        << "d, mention_all_daily_limit=" << p.mention_all_daily_limit
        << ", self_recall_window_sec=" << p.self_recall_window_sec << "s)\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_audit_list(const AuditListOptions& opts,
                               const OutputStyle& style,
                               std::ostream& out,
                               std::ostream& err) {
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  // Over-fetch when client-side attribute filters are set so the returned slice
  // can still satisfy `--limit` without requiring ad-hoc SQL index combinations.
  const bool has_filters = !opts.action_filter.empty() || !opts.actor_id_filter.empty() ||
                           !opts.chat_id_filter.empty();
  const uint32_t fetch_limit =
      has_filters ? std::max<uint32_t>(opts.limit * 20U, 10000U) : opts.limit;
  const auto logs = store->list_audit_logs(fetch_limit);
  if (!logs.ok()) {
    err << style.err_tag() << "list audit logs failed: " << logs.status.message << "\n";
    return CliExitCode::RuntimeError;
  }

  std::vector<server::storage::AuditLogRecord> filtered;
  filtered.reserve(std::min<size_t>(logs.value->size(), opts.limit));
  for (const auto& l : *logs.value) {
    if (!opts.action_filter.empty() && l.action_type != opts.action_filter) continue;
    if (!opts.actor_id_filter.empty() && l.actor_id != opts.actor_id_filter) continue;
    if (!opts.chat_id_filter.empty() && l.target_chat_id.value_or("") != opts.chat_id_filter) {
      continue;
    }
    filtered.push_back(l);
    if (filtered.size() >= opts.limit) break;
  }

  if (style.json_output) {
    nlohmann::json arr = nlohmann::json::array();
    for (const auto& l : filtered) {
      arr.push_back({
          {"audit_id", l.audit_id},
          {"actor_id", l.actor_id},
          {"actor_kind", l.actor_kind},
          {"action_type", l.action_type},
          {"target_chat_id", l.target_chat_id.value_or("")},
          {"target_entity_id", l.target_entity_id.value_or("")},
          {"entry_hash", bytes_to_hex(l.entry_hash)},
          {"created_at_ms", l.created_at_ms},
      });
    }
    out << arr.dump(2) << "\n";
  } else {
    out << "AUDIT_ID\tACTOR_KIND\tACTOR_ID\tACTION\tTARGET_CHAT\tCREATED_AT_MS\n";
    for (const auto& l : filtered) {
      out << l.audit_id << "\t" << l.actor_kind << "\t" << l.actor_id << "\t" << l.action_type
          << "\t" << l.target_chat_id.value_or("-") << "\t" << l.created_at_ms << "\n";
    }
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_audit_verify_chain(const AuditVerifyChainOptions& opts,
                                       const OutputStyle& style,
                                       std::ostream& out,
                                       std::ostream& err) {
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }

  const auto logs = store->list_audit_logs(opts.limit);
  if (!logs.ok()) {
    err << style.err_tag() << "failed to read audit logs: " << logs.status.message << "\n";
    return CliExitCode::RuntimeError;
  }

  // Sort chronologically by monotonic UUIDv7 `audit_id` ASC so causal chain order
  // is verified cleanly even if wall-clock timestamps had sub-ms or NTP jitter.
  std::vector<server::storage::AuditLogRecord> ordered(logs.value->begin(), logs.value->end());
  std::sort(ordered.begin(), ordered.end(),
            [](const auto& a, const auto& b) { return a.audit_id < b.audit_id; });
  std::unordered_set<std::string> verified_hashes;
  std::unordered_map<std::string, std::string> id_to_hash;
  verified_hashes.reserve(ordered.size());
  id_to_hash.reserve(ordered.size());

  size_t verified = 0;
  for (size_t i = 0; i < ordered.size(); ++i) {
    const auto& rec = ordered[i];
    // Verify hash-chain continuity: each entry's `prev_log_hash` must match its predecessor's `entry_hash`.
    if (i > 0 && rec.prev_log_hash != ordered[i - 1].entry_hash) {
      if (style.json_output) {
        out << nlohmann::json{{"valid", false},
                              {"reason", "prev_log_hash_chain_break"},
                              {"tampered_audit_id", rec.audit_id}}
                   .dump(2)
            << "\n";
      } else {
        err << style.err_tag() << "Audit log hash-chain link break detected at " << rec.audit_id
            << "\n";
      }
      return CliExitCode::PolicyOrTrackViolation;
    }

    // Recompute domain-separated SHA-256 over all canonical audit record fields.
    shared::protocol::CanonicalSerializer ser("teleneko.v1.audit.log");
    ser.write_string(rec.audit_id);
    ser.write_string(rec.actor_id);
    ser.write_string(rec.actor_kind);
    ser.write_string(rec.action_type);
    ser.write_string(rec.target_chat_id.value_or(""));
    ser.write_string(rec.target_entity_id.value_or(""));
    ser.write_string(rec.metadata_json);
    ser.write_fixed_bytes(rec.prev_log_hash);
    ser.write_i64(rec.created_at_ms);
    const auto expected = shared::crypto::sha256_digest(ser.span());
    if (expected != rec.entry_hash) {
      if (style.json_output) {
        out << nlohmann::json{{"valid", false},
                              {"reason", "entry_hash_mismatch"},
                              {"tampered_audit_id", rec.audit_id}}
                   .dump(2)
            << "\n";
      } else {
        err << style.err_tag() << "Audit log hash mismatch detected at " << rec.audit_id << "\n";
      }
      return CliExitCode::PolicyOrTrackViolation;
    }
    const std::string hex_hash = bytes_to_hex(rec.entry_hash);
    verified_hashes.insert(hex_hash);
    id_to_hash.emplace(rec.audit_id, hex_hash);
    ++verified;
  }

  auto normalize_hex = [](std::string s) {
    while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) s.pop_back();
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
      return static_cast<char>(std::tolower(c));
    });
    return s;
  };

  // DB-3 external anchor verification: defeats full-chain DBA rewrite & recomputation.
  if (!opts.anchor_hash.empty()) {
    const std::string expected_anchor = normalize_hex(opts.anchor_hash);
    if (expected_anchor.size() != 64U || verified_hashes.find(expected_anchor) == verified_hashes.end()) {
      if (style.json_output) {
        out << nlohmann::json{{"valid", false},
                              {"reason", "external_anchor_mismatch"},
                              {"anchor", expected_anchor},
                              {"verified_entries", verified}}
                   .dump(2)
            << "\n";
      } else {
        err << style.err_tag() << "External audit anchor NOT found in verified chain: "
            << expected_anchor << " (possible full-chain rewrite)\n";
      }
      return CliExitCode::PolicyOrTrackViolation;
    }
  }

  size_t anchors_checked = 0;
  if (!opts.anchor_file.empty()) {
    std::ifstream ifs(opts.anchor_file);
    if (!ifs) {
      err << style.err_tag() << "failed to open --anchor-file: " << opts.anchor_file.string()
          << "\n";
      return CliExitCode::RuntimeError;
    }
    std::string line;
    while (std::getline(ifs, line)) {
      if (line.empty()) continue;
      const auto j = nlohmann::json::parse(line, nullptr, false);
      if (!j.is_object() || !j.contains("entry_hash") || !j["entry_hash"].is_string()) {
        err << style.err_tag() << "malformed JSONL anchor line in " << opts.anchor_file.string()
            << "\n";
        return CliExitCode::InvalidArguments;
      }
      const std::string expected_hash = normalize_hex(j["entry_hash"].get<std::string>());
      const bool has_id = j.contains("audit_id") && j["audit_id"].is_string();
      bool matched = false;
      if (has_id) {
        const auto it = id_to_hash.find(j["audit_id"].get<std::string>());
        matched = (it != id_to_hash.end() && it->second == expected_hash);
      } else {
        matched = (verified_hashes.find(expected_hash) != verified_hashes.end());
      }
      if (!matched) {
        if (style.json_output) {
          out << nlohmann::json{{"valid", false},
                                {"reason", "external_anchor_file_mismatch"},
                                {"anchor", expected_hash}}
                     .dump(2)
              << "\n";
        } else {
          err << style.err_tag() << "External anchor file mismatch for hash " << expected_hash
              << "\n";
        }
        return CliExitCode::PolicyOrTrackViolation;
      }
      ++anchors_checked;
    }
  }

  if (style.json_output) {
    nlohmann::json resp = {{"valid", true}, {"verified_entries", verified}};
    if (!opts.anchor_hash.empty()) resp["anchor_verified"] = true;
    if (!opts.anchor_file.empty()) resp["anchors_checked"] = anchors_checked;
    out << resp.dump(2) << "\n";
  } else {
    out << style.ok_tag() << "Verified " << verified << " audit log entries (intact";
    if (!opts.anchor_hash.empty()) out << ", external anchor matched";
    if (!opts.anchor_file.empty()) {
      out << ", " << anchors_checked << " file anchor(s) matched";
    }
    out << ")\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_audit_prune_retained(const AuditPruneRetainedOptions& opts,
                                         const OutputStyle& style,
                                         std::ostream& out,
                                         std::ostream& err) {
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }
  uint32_t days = 0;
  if (opts.older_than_days.has_value()) {
    days = *opts.older_than_days;
  } else {
    const auto pol = store->get_policy();
    if (!pol.ok()) {
      err << style.err_tag() << "failed to read server_policies: " << pol.status.message << "\n";
      return CliExitCode::RuntimeError;
    }
    days = pol.value->audit_retention_days;
  }
  // Guard against accidental deletion when tenant policy configures permanent retention (0).
  if (days == 0U) {
    err << style.err_tag()
        << "audit_retention_days is 0 (permanent); pass --older-than-days <N> (>=1) explicitly\n";
    return CliExitCode::InvalidArguments;
  }

  // Delete retained envelopes older than cutoff, then drain CAS GC for blobs whose
  // `RECALLED_RETAINED` hold just dropped to zero references.
  const int64_t now_ms = current_utc_ms();
  const int64_t cutoff_ms = now_ms - static_cast<int64_t>(days) * 86'400'000LL;
  const auto pruned = store->prune_retained_messages_older_than(cutoff_ms);
  if (!pruned.ok()) {
    err << style.err_tag() << "prune retained failed: " << pruned.status.message << "\n";
    return CliExitCode::RuntimeError;
  }

  server::track_a::CasMediaStorage cas(opts.media_root, *store);
  uint64_t total_reclaimed = 0;
  while (true) {
    const auto gc = cas.prune_unreferenced_blobs(256, now_ms);
    if (!gc.ok() || *gc.value == 0U) {
      break;
    }
    total_reclaimed += *gc.value;
  }

  server::track_a::TrackAChatService audit_recorder(*store, Ed25519KeyPair::generate());
  (void)audit_recorder.record_audit_event(
      opts.operator_id, "cli", "CLI_AUDIT_RETAINED_PRUNED", std::nullopt, std::nullopt,
      nlohmann::json{{"older_than_days", days},
                     {"cutoff_ms", cutoff_ms},
                     {"pruned_retained_messages", *pruned.value},
                     {"reclaimed_media_blobs", total_reclaimed}}
          .dump(),
      now_ms);

  if (style.json_output) {
    out << nlohmann::json{{"older_than_days", days},
                          {"cutoff_ms", cutoff_ms},
                          {"pruned_retained_messages", *pruned.value},
                          {"reclaimed_media_blobs", total_reclaimed}}
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Pruned " << *pruned.value
        << " expired retained audit messages (older than " << days
        << "d; reclaimed " << total_reclaimed << " CAS blobs)\n";
  }
  return CliExitCode::Ok;
}

namespace {

/** @brief Writes text to @p path with strict POSIX `0600` mode (`fchmod` + `fsync`). */
bool write_text_0600(const std::filesystem::path& path, std::string_view content) {
  std::error_code ec;
  if (path.has_parent_path()) {
    std::filesystem::create_directories(path.parent_path(), ec);
  }
  const int fd = ::open(path.c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0600);
  if (fd < 0) return false;
  (void)::fchmod(fd, 0600);
  const ssize_t n = ::write(fd, content.data(), content.size());
  const bool ok = (n == static_cast<ssize_t>(content.size())) && (::fsync(fd) == 0);
  ::close(fd);
  return ok;
}

/** @brief Encodes raw secret bytes as lowercase hex + newline and writes with mode `0600`. */
bool write_secret_hex_0600(const std::filesystem::path& path, std::span<const uint8_t> secret) {
  const std::string hex = bytes_to_hex(secret) + "\n";
  return write_text_0600(path, hex);
}

}  // namespace

CliExitCode run_cmd_audit_keygen(const AuditKeygenOptions& opts,
                                 const OutputStyle& style,
                                 std::ostream& out,
                                 std::ostream& err) {
  if (opts.priv_out_path.empty()) {
    err << style.err_tag() << "--priv-out is required\n";
    return CliExitCode::InvalidArguments;
  }
  // Refuse to clobber an existing offline auditor private key file.
  if (std::filesystem::exists(opts.priv_out_path)) {
    err << style.err_tag() << "output key file already exists (refusing to overwrite): "
        << opts.priv_out_path.string() << "\n";
    return CliExitCode::RuntimeError;
  }
  // Generate an independent X25519 keypair (no shared master seed) and wipe secret immediately.
  auto kp = shared::crypto::X25519KeyPair::generate();
  const bool wrote = write_secret_hex_0600(opts.priv_out_path, kp.secret_key.span());
  kp.secret_key.wipe();
  if (!wrote) {
    err << style.err_tag() << "failed to write 0600 auditor private key file\n";
    return CliExitCode::RuntimeError;
  }

  const std::string pub_hex = bytes_to_hex(kp.public_key);
  if (style.json_output) {
    out << nlohmann::json{{"tak_pub_hex", pub_hex},
                          {"priv_out", opts.priv_out_path.string()}}
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Generated independent offline X25519 auditor keypair\n"
        << "  tak_pub_hex: " << pub_hex << "\n"
        << "  priv_out:    " << opts.priv_out_path.string() << " (0600)\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_audit_policy_show(const AuditPolicyShowOptions& opts,
                                      const OutputStyle& style,
                                      std::ostream& out,
                                      std::ostream& err) {
  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }
  const auto pol = store->get_policy();
  if (!pol.ok()) {
    err << style.err_tag() << "policy not found: " << pol.status.message << "\n";
    return CliExitCode::RuntimeError;
  }
  const auto& p = *pol.value;
  const auto eff = p.effective_audit_policy();
  const std::string mode_str(shared::crypto::audit_policy_mode_to_string(eff.mode));
  nlohmann::json auditors_json = nlohmann::json::array();
  for (const auto& a : eff.auditors) {
    auditors_json.push_back({{"auditor_id", a.auditor_id},
                             {"tak_pub_hex", bytes_to_hex(a.public_key)}});
  }
  if (style.json_output) {
    out << nlohmann::json{{"active_audit_key_version", p.active_audit_key_version},
                          {"audit_policy_mode", mode_str},
                          {"active_tak_pub", bytes_to_hex(p.active_tak_pub)},
                          {"active_audit_auditors", std::move(auditors_json)},
                          {"updated_at_ms", p.updated_at_ms}}
               .dump(2)
        << "\n";
  } else {
    out << "active_audit_key_version: " << p.active_audit_key_version << "\n"
        << "audit_policy_mode: " << mode_str << "\n"
        << "active_tak_pub: " << bytes_to_hex(p.active_tak_pub) << "\n";
    for (const auto& a : eff.auditors) {
      out << "auditor[" << a.auditor_id << "]: " << bytes_to_hex(a.public_key) << "\n";
    }
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_audit_policy_set(const AuditPolicySetOptions& opts,
                                     const OutputStyle& style,
                                     std::ostream& out,
                                     std::ostream& err) {
  const auto parsed_mode = shared::crypto::parse_audit_policy_mode(opts.mode);
  if (!parsed_mode.has_value()) {
    err << style.err_tag() << "invalid --mode (expected: single | any_of_n | all_of_n)\n";
    return CliExitCode::InvalidArguments;
  }
  if (opts.auditor_specs.empty()) {
    err << style.err_tag() << "at least one --auditor <id>:<64-hex-pub> is required\n";
    return CliExitCode::InvalidArguments;
  }

  shared::crypto::AuditPolicyConfig cfg;
  cfg.mode = *parsed_mode;
  for (const auto& spec : opts.auditor_specs) {
    const auto sep = spec.find(':');
    if (sep == std::string::npos || sep == 0 || sep + 1 >= spec.size()) {
      err << style.err_tag() << "invalid --auditor spec '" << spec
          << "' (expected '<auditor_id>:<64-hex-x25519-pub>')\n";
      return CliExitCode::InvalidArguments;
    }
    const std::string auditor_id = spec.substr(0, sep);
    const std::string pub_hex = spec.substr(sep + 1);
    auto pub_bytes = hex_to_secure_bytes(pub_hex);
    if (!pub_bytes.has_value() || pub_bytes->size() != 32) {
      err << style.err_tag() << "invalid 32-byte hex public key for auditor '" << auditor_id << "'\n";
      return CliExitCode::InvalidArguments;
    }
    shared::crypto::AuditorPublicKey entry;
    entry.auditor_id = auditor_id;
    std::copy_n(pub_bytes->data(), 32, entry.public_key.begin());
    cfg.auditors.push_back(std::move(entry));
  }

  std::string val_err;
  if (!shared::crypto::validate_audit_policy_config(cfg, &val_err)) {
    err << style.err_tag() << "invalid audit policy: " << val_err << "\n";
    return CliExitCode::InvalidArguments;
  }

  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }
  auto pol_res = store->get_policy();
  if (!pol_res.ok()) {
    err << style.err_tag() << "failed to load server policy: " << pol_res.status.message << "\n";
    return CliExitCode::RuntimeError;
  }

  // Rotate to the new multi-auditor policy; `upsert_policy()` automatically archives
  // the outgoing key version into `audit_key_history` so historical retained envelopes
  // remain auditable alongside the active version.
  auto pol = *pol_res.value;
  const uint32_t next_ver =
      opts.key_version.value_or(pol.active_audit_key_version + 1U);
  if (next_ver == 0) {
    err << style.err_tag() << "--version must be >= 1\n";
    return CliExitCode::InvalidArguments;
  }
  pol.active_audit_key_version = next_ver;
  pol.audit_policy_mode = cfg.mode;
  pol.active_audit_auditors = cfg.auditors;
  pol.active_tak_pub = cfg.auditors[0].public_key;
  pol.updated_at_ms = current_utc_ms();

  if (auto st = store->upsert_policy(pol); !st.ok()) {
    err << style.err_tag() << "failed to update server policy: " << st.message << "\n";
    return CliExitCode::RuntimeError;
  }

  nlohmann::json auditors_json = nlohmann::json::array();
  for (const auto& a : cfg.auditors) {
    auditors_json.push_back({{"auditor_id", a.auditor_id},
                             {"tak_pub_hex", bytes_to_hex(a.public_key)}});
  }
  const std::string mode_str(shared::crypto::audit_policy_mode_to_string(cfg.mode));
  server::track_a::TrackAChatService audit_recorder(*store, Ed25519KeyPair::generate());
  (void)audit_recorder.record_audit_event(
      opts.operator_id, "cli", "CLI_AUDIT_POLICY_UPDATED", std::nullopt, std::nullopt,
      nlohmann::json{{"audit_key_version", next_ver},
                     {"audit_policy_mode", mode_str},
                     {"auditors", auditors_json}}
          .dump(),
      pol.updated_at_ms);

  if (style.json_output) {
    out << nlohmann::json{{"active_audit_key_version", next_ver},
                          {"audit_policy_mode", mode_str},
                          {"active_audit_auditors", auditors_json},
                          {"updated_at_ms", pol.updated_at_ms}}
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Updated audit policy to mode=" << mode_str
        << " (v" << next_ver << ", auditors=" << cfg.auditors.size() << ")\n";
  }
  return CliExitCode::Ok;
}

CliExitCode run_cmd_audit_decrypt_share(const AuditDecryptShareOptions& opts,
                                        const OutputStyle& style,
                                        std::ostream& out,
                                        std::ostream& err) {
  // Track B invariant: refuse offline DEK share extraction for RAM-only s_* sessions.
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

  auto tak_priv = hex_to_secure_bytes(load_text_file(opts.offline_tak_priv_path));
  if (!tak_priv.has_value() || tak_priv->size() != 32) {
    err << style.err_tag() << "failed to load 32-byte offline TAK_priv hex key\n";
    return CliExitCode::RuntimeError;
  }

  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    tak_priv->wipe();
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }
  const auto retained = store->fetch_retained_message(opts.chat_id, opts.message_id);
  if (!retained.ok()) {
    tak_priv->wipe();
    err << style.err_tag() << "retained message not found\n";
    return CliExitCode::RuntimeError;
  }

  // Unwrap only the slot sealed to this auditor's X25519 private key, then immediately
  // wipe `tak_priv` and raw `share_bytes` from RAM.
  auto share = server::audit::decrypt_retained_audit_share_offline(*retained.value, *tak_priv);
  tak_priv->wipe();
  if (!share.has_value()) {
    err << style.err_tag() << "failed to decrypt audit DEK share (wrong key or tampered envelope)\n";
    return CliExitCode::RuntimeError;
  }

  const std::string mode_str(shared::crypto::audit_policy_mode_to_string(share->mode));
  const std::string share_hex = bytes_to_hex(share->share_bytes.span());
  share->share_bytes.wipe();

  const nlohmann::json share_doc{
      {"chat_id", opts.chat_id},
      {"message_id", opts.message_id},
      {"slot_index", share->slot_index},
      {"total_slots", share->total_slots},
      {"mode", mode_str},
      {"share_hex", share_hex},
  };

  if (!opts.out_share_path.empty()) {
    if (!write_text_0600(opts.out_share_path, share_doc.dump(2) + "\n")) {
      err << style.err_tag() << "failed to write 0600 share file: "
          << opts.out_share_path.string() << "\n";
      return CliExitCode::RuntimeError;
    }
    if (style.json_output) {
      out << nlohmann::json{{"chat_id", opts.chat_id},
                            {"message_id", opts.message_id},
                            {"slot_index", share->slot_index},
                            {"total_slots", share->total_slots},
                            {"mode", mode_str},
                            {"out_path", opts.out_share_path.string()}}
                 .dump(2)
          << "\n";
    } else {
      out << style.ok_tag() << "Wrote decrypted audit share (slot "
          << static_cast<unsigned>(share->slot_index) << "/"
          << static_cast<unsigned>(share->total_slots) << ", mode=" << mode_str << ") to "
          << opts.out_share_path.string() << " (0600)\n";
    }
    return CliExitCode::Ok;
  }

  out << share_doc.dump(2) << "\n";
  return CliExitCode::Ok;
}

CliExitCode run_cmd_audit_combine_shares(const AuditCombineSharesOptions& opts,
                                         const OutputStyle& style,
                                         std::ostream& out,
                                         std::ostream& err) {
  // Track B invariant: refuse share combination for RAM-only s_* sessions.
  if (opts.chat_id.rfind("s_", 0) == 0 ||
      PrefixedUuidV7::parse_expecting(opts.chat_id, EntityPrefix::SecretB).has_value()) {
    err << style.err_tag() << "Track B sessions (s_*) are excluded from audit decryption\n";
    return CliExitCode::PolicyOrTrackViolation;
  }
  if (!PrefixedUuidV7::parse_expecting(opts.chat_id, EntityPrefix::ChatA).has_value() ||
      !PrefixedUuidV7::parse_expecting(opts.message_id, EntityPrefix::Message).has_value() ||
      opts.share_specs.empty()) {
    err << style.err_tag() << "valid --chat-id, --message-id, and at least one --share are required\n";
    return CliExitCode::InvalidArguments;
  }

  std::vector<shared::crypto::AuditDecryptedShare> shares;
  shares.reserve(opts.share_specs.size());
  auto wipe_all = [&]() {
    for (auto& s : shares) s.share_bytes.wipe();
  };

  for (const auto& spec : opts.share_specs) {
    shared::crypto::AuditDecryptedShare item;
    if (std::filesystem::exists(spec)) {
      const auto raw = load_text_file(spec);
      const auto j = nlohmann::json::parse(raw, nullptr, false);
      if (!j.is_object() || !j.contains("slot_index") || !j.contains("total_slots") ||
          !j.contains("mode") || !j.contains("share_hex")) {
        wipe_all();
        err << style.err_tag() << "malformed share JSON file: " << spec << "\n";
        return CliExitCode::InvalidArguments;
      }
      if (j.contains("chat_id") && j["chat_id"].is_string() &&
          j["chat_id"].get<std::string>() != opts.chat_id) {
        wipe_all();
        err << style.err_tag() << "share file chat_id mismatch: " << spec << "\n";
        return CliExitCode::InvalidArguments;
      }
      if (j.contains("message_id") && j["message_id"].is_string() &&
          j["message_id"].get<std::string>() != opts.message_id) {
        wipe_all();
        err << style.err_tag() << "share file message_id mismatch: " << spec << "\n";
        return CliExitCode::InvalidArguments;
      }
      const auto mode_opt = shared::crypto::parse_audit_policy_mode(j["mode"].get<std::string>());
      auto bytes_opt = hex_to_secure_bytes(j["share_hex"].get<std::string>());
      if (!mode_opt.has_value() || !bytes_opt.has_value() || bytes_opt->size() != 32) {
        wipe_all();
        err << style.err_tag() << "invalid mode or 32-byte share_hex in: " << spec << "\n";
        return CliExitCode::InvalidArguments;
      }
      item.slot_index = static_cast<uint8_t>(j["slot_index"].get<unsigned>());
      item.total_slots = static_cast<uint8_t>(j["total_slots"].get<unsigned>());
      item.mode = *mode_opt;
      item.share_bytes = std::move(*bytes_opt);
    } else {
      // Inline format: "<slot_index>:<total_slots>:<mode>:<64-hex>"
      const auto p1 = spec.find(':');
      const auto p2 = (p1 == std::string::npos) ? std::string::npos : spec.find(':', p1 + 1);
      const auto p3 = (p2 == std::string::npos) ? std::string::npos : spec.find(':', p2 + 1);
      if (p3 == std::string::npos) {
        wipe_all();
        err << style.err_tag() << "share not found as file and invalid inline spec: " << spec << "\n";
        return CliExitCode::InvalidArguments;
      }
      try {
        item.slot_index = static_cast<uint8_t>(std::stoul(spec.substr(0, p1)));
        item.total_slots = static_cast<uint8_t>(std::stoul(spec.substr(p1 + 1, p2 - p1 - 1)));
      } catch (...) {
        wipe_all();
        err << style.err_tag() << "invalid slot indices in inline share spec\n";
        return CliExitCode::InvalidArguments;
      }
      const auto mode_opt = shared::crypto::parse_audit_policy_mode(spec.substr(p2 + 1, p3 - p2 - 1));
      auto bytes_opt = hex_to_secure_bytes(spec.substr(p3 + 1));
      if (!mode_opt.has_value() || !bytes_opt.has_value() || bytes_opt->size() != 32) {
        wipe_all();
        err << style.err_tag() << "invalid mode or 32-byte hex in inline share spec\n";
        return CliExitCode::InvalidArguments;
      }
      item.mode = *mode_opt;
      item.share_bytes = std::move(*bytes_opt);
    }
    shares.push_back(std::move(item));
  }

  std::string open_err;
  auto store = open_track_a_store(opts.conn, &open_err);
  if (!store) {
    wipe_all();
    err << style.err_tag() << open_err << "\n";
    return CliExitCode::RuntimeError;
  }
  const auto retained = store->fetch_retained_message(opts.chat_id, opts.message_id);
  if (!retained.ok()) {
    wipe_all();
    err << style.err_tag() << "retained message not found\n";
    return CliExitCode::RuntimeError;
  }

  // Combine shares (order-independent XOR for ALL_OF_N; direct DEK for SINGLE/ANY_OF_N),
  // wiping all share buffers immediately afterward regardless of success or failure.
  auto plaintext = server::audit::decrypt_retained_message_from_shares_offline(*retained.value, shares);
  wipe_all();
  if (!plaintext.has_value()) {
    err << style.err_tag()
        << "combining audit shares failed (incomplete/duplicate shares or tampered envelope)\n";
    return CliExitCode::RuntimeError;
  }

  // Record tamper-evident audit entry documenting multi-auditor share combination.
  server::track_a::TrackAChatService audit_recorder(*store, Ed25519KeyPair::generate());
  (void)audit_recorder.record_audit_event(
      opts.operator_id, "cli", "CLI_AUDIT_COMBINE_SHARES_DECRYPT",
      opts.chat_id, opts.message_id,
      nlohmann::json{{"recall_event_id", retained.value->recall_event_id},
                     {"shares_combined", shares.size()}}
          .dump(),
      current_utc_ms());

  // Emit decrypted plaintext and immediately zeroize the SecureByteBuffer.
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

CliExitCode run_cmd_audit_derive_subkey(const AuditDeriveSubkeyOptions& opts,
                                        const OutputStyle& style,
                                        std::ostream& out,
                                        std::ostream& err) {
  if (opts.master_seed_path.empty() || opts.key_version == 0 || opts.scope_label.empty()) {
    err << style.err_tag() << "--master-seed, --version (>=1), and non-empty --scope are required\n";
    return CliExitCode::InvalidArguments;
  }

  std::optional<shared::crypto::SecureByteBuffer> master_seed;
  if (opts.generate_master_seed) {
    if (std::filesystem::exists(opts.master_seed_path)) {
      err << style.err_tag() << "master seed file already exists (refusing to overwrite): "
          << opts.master_seed_path.string() << "\n";
      return CliExitCode::RuntimeError;
    }
    master_seed = shared::crypto::AuditSubkeyDeriver::generate_master_seed();
    if (!write_secret_hex_0600(opts.master_seed_path, master_seed->span())) {
      err << style.err_tag() << "failed to write master seed with 0600 permissions\n";
      return CliExitCode::RuntimeError;
    }
  } else {
    master_seed = hex_to_secure_bytes(load_text_file(opts.master_seed_path));
    if (!master_seed.has_value() ||
        master_seed->size() != shared::crypto::AuditSubkeyDeriver::kMasterSeedBytes) {
      err << style.err_tag() << "invalid or missing 32-byte hex TAK_master_seed file: "
          << opts.master_seed_path.string() << "\n";
      return CliExitCode::RuntimeError;
    }
  }

  // Derive domain-separated HKDF-SHA256 X25519 subkey bound to (key_version, scope_label),
  // wiping the offline master seed immediately afterward so it stays minimally resident in RAM.
  auto derived = shared::crypto::AuditSubkeyDeriver::derive_subkey(
      master_seed->span(), opts.key_version, opts.scope_label);
  master_seed->wipe();
  if (!derived.has_value()) {
    err << style.err_tag() << "failed to derive HKDF-SHA256 audit subkey\n";
    return CliExitCode::RuntimeError;
  }

  bool priv_written = false;
  if (!opts.subkey_priv_out.empty()) {
    if (!write_secret_hex_0600(opts.subkey_priv_out, derived->keypair.secret_key.span())) {
      err << style.err_tag() << "failed to write derived subkey private file: "
          << opts.subkey_priv_out.string() << "\n";
      return CliExitCode::RuntimeError;
    }
    priv_written = true;
  }
  derived->keypair.secret_key.wipe();

  // Optionally rotate `server_policies` to the derived public key (archiving the prior
  // version in `audit_key_history` via `upsert_policy()`) and log `CLI_TAK_SUBKEY_ROTATED`.
  bool policy_updated = false;
  if (opts.apply_to_policy) {
    std::string open_err;
    auto store = open_track_a_store(opts.conn, &open_err);
    if (!store) {
      err << style.err_tag() << open_err << "\n";
      return CliExitCode::RuntimeError;
    }
    auto pol_res = store->get_policy();
    if (!pol_res.ok()) {
      err << style.err_tag() << "failed to load server policy: " << pol_res.status.message << "\n";
      return CliExitCode::RuntimeError;
    }
    auto pol = *pol_res.value;
    pol.active_audit_key_version = derived->key_version;
    pol.active_tak_pub = derived->keypair.public_key;
    pol.updated_at_ms = current_utc_ms();
    if (auto st = store->upsert_policy(pol); !st.ok()) {
      err << style.err_tag() << "failed to update server policy: " << st.message << "\n";
      return CliExitCode::RuntimeError;
    }
    server::track_a::TrackAChatService audit_recorder(*store, Ed25519KeyPair::generate());
    (void)audit_recorder.record_audit_event(
        opts.operator_id, "cli", "CLI_TAK_SUBKEY_ROTATED", std::nullopt, std::nullopt,
        nlohmann::json{{"key_version", derived->key_version},
                       {"scope", derived->scope_label},
                       {"tak_pub_hex", bytes_to_hex(derived->keypair.public_key)}}
            .dump(),
        pol.updated_at_ms);
    policy_updated = true;
  }

  const std::string pub_hex = bytes_to_hex(derived->keypair.public_key);
  if (style.json_output) {
    out << nlohmann::json{{"key_version", derived->key_version},
                          {"scope", derived->scope_label},
                          {"subkey_public_hex", pub_hex},
                          {"subkey_priv_written", priv_written},
                          {"policy_updated", policy_updated}}
               .dump(2)
        << "\n";
  } else {
    out << style.ok_tag() << "Derived TAK subkey v" << derived->key_version << " (scope: "
        << derived->scope_label << ")\n"
        << "  public_hex:      " << pub_hex << "\n"
        << "  priv_written:    " << (priv_written ? opts.subkey_priv_out.string() : "(not written)") << "\n"
        << "  policy_updated:  " << (policy_updated ? "true" : "false") << "\n";
  }
  return CliExitCode::Ok;
}

}  // namespace teleneko::cli
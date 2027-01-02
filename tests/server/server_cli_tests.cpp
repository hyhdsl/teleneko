#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>
#include <sstream>
#include <string>
#include <vector>

#include "cli_commands.hpp"
#include "interactive_shell_repl.hpp"
#include "teleneko/server/storage/sqlite/sqlite_track_a_store.hpp"
#include "teleneko/server/track_a/cas_media_storage.hpp"
#include "teleneko/server/track_a/track_a_chat_service.hpp"
#include "teleneko/shared/crypto/dual_key_envelope.hpp"
#include "teleneko/shared/crypto/ed25519_signature.hpp"
#include "teleneko/shared/identity/prefixed_uuidv7.hpp"
#include "teleneko/shared/identity/rbac_permission_mask.hpp"

namespace {

using namespace teleneko::cli;
using namespace teleneko::shared::identity;
using namespace teleneko::shared::crypto;
using namespace teleneko::server::storage;
using namespace teleneko::server::track_a;

int invoke_argv(const std::vector<std::string>& args,
                std::ostringstream& out,
                std::ostringstream& err) {
  std::vector<const char*> ptrs;
  ptrs.reserve(args.size());
  for (const auto& a : args) ptrs.push_back(a.c_str());
  const OutputStyle plain_style{false};
  return run_cli_argv(static_cast<int>(ptrs.size()), ptrs.data(), plain_style, out, err);
}

TEST(ServerCliTest, InitBackupPruneAuditDecryptAndReplWorkflow) {
  const auto tmp = std::filesystem::temp_directory_path() /
                   ("teleneko_cli_test_" + PrefixedUuidV7::generate(EntityPrefix::ChatA).str());
  const auto db_path = tmp / "track_a.db";
  const auto media_root = tmp / "media";
  const auto tak_priv_path = tmp / "offline_tak.key";
  const auto backup_dir = tmp / "backup_out";

  // 1. One-shot `init` (non-ANSI mode)
  {
    std::ostringstream out, err;
    const int rc = invoke_argv(
        {"teleneko", "init", "--db", db_path.string(), "--media-root", media_root.string(),
         "--tak-priv-out", tak_priv_path.string(), "--default-retention-days", "7",
         "--max-retention-days", "30"},
        out, err);
    ASSERT_EQ(rc, 0) << err.str();
    EXPECT_EQ(out.str().find("\x1b["), std::string::npos);  // No ANSI escapes when piped/non-TTY
    EXPECT_TRUE(std::filesystem::exists(db_path));
    EXPECT_TRUE(std::filesystem::exists(tak_priv_path));
  }

  // 2. Populate Track A chat, send + recall a dual-key encrypted message, and add an expired message
  const std::string admin_id = PrefixedUuidV7::generate(EntityPrefix::User).str();
  const std::string chat_id = PrefixedUuidV7::generate(EntityPrefix::ChatA).str();
  const std::string recalled_msg_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  const std::string old_msg_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
  const int64_t t0 = 1'700'000'000'000LL;
  const std::string secret_plaintext = "Audit-decrypted confidential message via server-cli!";

  {
    SqliteTrackAStore store(db_path.string());
    ASSERT_TRUE(store.is_open());
    const auto pol = store.get_policy();
    ASSERT_TRUE(pol.ok());

    const auto admin_sign_kp = Ed25519KeyPair::generate();
    UserRecord admin_user;
    admin_user.user_id = admin_id;
    admin_user.username = "cli_admin";
    admin_user.password_hash = "unused";
    admin_user.identity_ed25519_pub = admin_sign_kp.public_key;
    admin_user.created_at_ms = t0;
    ASSERT_TRUE(store.create_user(admin_user).ok());

    ASSERT_TRUE(store.create_chat(ChatRecord{chat_id, "group", "Ops", 1, std::nullopt, std::nullopt, {}, {}, t0}).ok());
    ASSERT_TRUE(store.upsert_chat_member(ChatMemberRecord{
                    chat_id, admin_id, ChatRole::Admin, default_permission_mask(ChatRole::Admin),
                    1, "active", {}, t0})
                    .ok());

    TrackAChatService svc(store, Ed25519KeyPair::generate());
    CasMediaStorage cas(media_root, store);

    const auto group_key = SecureByteBuffer::random(32);
    const auto env = seal_dual_key_envelope(
        DualKeyEnvelopeContext{chat_id, recalled_msg_id, 1, 1},
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(secret_plaintext.data()),
                                 secret_plaintext.size()),
        group_key.span(),
        pol.value->active_tak_pub);
    ASSERT_TRUE(env.has_value());

    TrackAMessageRecord m1;
    m1.message_id = recalled_msg_id;
    m1.chat_id = chat_id;
    m1.sender_id = admin_id;
    m1.epoch = 1;
    m1.created_at_ms = t0;
    m1.ciphertext = env->ciphertext;
    m1.content_nonce.assign(env->content_nonce.begin(), env->content_nonce.end());
    m1.wrapped_dek_group = env->wrapped_dek_group;
    m1.group_wrap_nonce.assign(env->group_wrap_nonce.begin(), env->group_wrap_nonce.end());
    m1.wrapped_dek_audit = env->wrapped_dek_audit;
    m1.audit_key_version = 1;
    {
      const auto pre = teleneko::shared::crypto::canonical_track_a_message_payload(
          m1.chat_id, m1.message_id, m1.sender_id, m1.sender_device_id, m1.epoch, m1.created_at_ms,
          m1.ciphertext, m1.content_nonce, m1.wrapped_dek_group, m1.group_wrap_nonce,
          m1.wrapped_dek_audit, m1.audit_key_version, m1.media_sha256_refs);
      m1.sig_sender = *teleneko::shared::crypto::ed25519_sign(pre, admin_sign_kp.secret_key);
    }
    ASSERT_TRUE(svc.send_message(m1, t0).ok());
    ASSERT_TRUE(svc.recall_message(chat_id, recalled_msg_id, admin_id, 2, t0 + 1000).ok());

    const auto blob = cas.store_encrypted_blob(std::vector<uint8_t>{9, 8, 7}, "application/octet-stream", t0);
    ASSERT_TRUE(blob.ok());
    TrackAMessageRecord m2 = m1;
    m2.message_id = old_msg_id;
    m2.media_sha256_refs = {blob.value->sha256_hex};
    {
      const auto pre = teleneko::shared::crypto::canonical_track_a_message_payload(
          m2.chat_id, m2.message_id, m2.sender_id, m2.sender_device_id, m2.epoch, m2.created_at_ms,
          m2.ciphertext, m2.content_nonce, m2.wrapped_dek_group, m2.group_wrap_nonce,
          m2.wrapped_dek_audit, m2.audit_key_version, m2.media_sha256_refs);
      m2.sig_sender = *teleneko::shared::crypto::ed25519_sign(pre, admin_sign_kp.secret_key);
    }
    ASSERT_TRUE(svc.send_message(m2, t0).ok());
  }

  // 3. One-shot `audit decrypt` recovers plaintext & rejects Track B s_* with exit code 3
  {
    std::ostringstream out, err;
    const int rc = invoke_argv(
        {"teleneko", "audit", "decrypt", "--db", db_path.string(), "--tak-priv",
         tak_priv_path.string(), "--chat-id", chat_id, "--message-id", recalled_msg_id},
        out, err);
    ASSERT_EQ(rc, 0) << err.str();
    EXPECT_EQ(out.str(), secret_plaintext + "\n");

    std::ostringstream out_b, err_b;
    const std::string secret_b = PrefixedUuidV7::generate(EntityPrefix::SecretB).str();
    const int rc_b = invoke_argv(
        {"teleneko", "audit", "decrypt", "--db", db_path.string(), "--tak-priv",
         tak_priv_path.string(), "--chat-id", secret_b, "--message-id", recalled_msg_id},
        out_b, err_b);
    EXPECT_EQ(rc_b, static_cast<int>(CliExitCode::PolicyOrTrackViolation));
  }

  // 4. One-shot `backup` creates consistent SQLite snapshot + CAS blobs copy
  {
    std::ostringstream out, err;
    const int rc = invoke_argv(
        {"teleneko", "backup", "--db", db_path.string(), "--media-root", media_root.string(),
         "--out", backup_dir.string()},
        out, err);
    ASSERT_EQ(rc, 0) << err.str();
    EXPECT_TRUE(std::filesystem::exists(backup_dir / "track_a_backup.db"));
  }

  // 5. Interactive `teleneko> ` shell runs `help`, `prune`, and `exit` without ANSI escapes
  {
    const int64_t future_ms = t0 + (30LL * 86'400'000LL);
    std::istringstream in("help\nprune --db \"" + db_path.string() + "\" --media-root \"" +
                          media_root.string() + "\" --chat-id " + chat_id + " --now-ms " +
                          std::to_string(future_ms) + "\nexit\n");
    std::ostringstream out, err;
    const int rc = run_interactive_shell(in, out, err, OutputStyle{false});
    ASSERT_EQ(rc, 0) << err.str();
    EXPECT_NE(out.str().find("teleneko> "), std::string::npos);
    EXPECT_NE(out.str().find("Pruned 1 expired messages and reclaimed 1 unreferenced CAS blobs"),
              std::string::npos);
    EXPECT_EQ(out.str().find("\x1b["), std::string::npos);
  }

  std::error_code ec;
  std::filesystem::remove_all(tmp, ec);
}

TEST(ServerCliOpsTreeTest, FullUserDeviceChatPolicyAuditTreeAndSessionRepl) {
  const auto tmp = std::filesystem::temp_directory_path() /
                   ("teleneko_ops_cli_" + PrefixedUuidV7::generate(EntityPrefix::ChatA).str());
  std::filesystem::create_directories(tmp);
  const auto db_path = tmp / "ops.db";
  const auto tak_priv_path = tmp / "tak.hex";

  // 1. init --json
  {
    std::ostringstream out, err;
    ASSERT_EQ(invoke_argv({"teleneko", "--json", "init", "--db", db_path.string(),
                           "--tak-priv-out", tak_priv_path.string()},
                          out, err),
              0)
        << err.str();
    const auto j = nlohmann::json::parse(out.str());
    EXPECT_EQ(j["backend"], "sqlite");
    EXPECT_EQ(j["audit_key_version"], 1);
  }

  // 2. policy show & policy set
  {
    std::ostringstream out, err;
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "policy", "set",
                           "--guest-enabled", "--guest-ttl", "7200",
                           "--default-retention-days", "30", "--max-retention-days", "180"},
                          out, err),
              0)
        << err.str();
    const auto j = nlohmann::json::parse(out.str());
    EXPECT_TRUE(j["guest_enabled"].get<bool>());
    EXPECT_EQ(j["guest_ttl_sec"], 7200);
    EXPECT_EQ(j["default_retention_days"], 30);
    EXPECT_EQ(j["max_retention_days"], 180);
  }

  // 3. user create (with TOTP + recovery codes), list, info, set-status, reset-recovery-codes
  std::string alice_id;
  std::string bob_id;
  {
    std::ostringstream out, err;
    ASSERT_EQ(invoke_argv({"teleneko", "user", "create", "--db", db_path.string(), "--json",
                           "--username", "alice", "--password", "Pass#1234",
                           "--enable-totp", "--recovery-codes", "4"},
                          out, err),
              0)
        << err.str();
    const auto j = nlohmann::json::parse(out.str());
    alice_id = j["user_id"].get<std::string>();
    EXPECT_TRUE(j["totp_enabled"].get<bool>());
    EXPECT_EQ(j["recovery_codes"].size(), 4U);
  }
  {
    std::ostringstream out, err;
    ASSERT_EQ(invoke_argv({"teleneko", "user", "create", "--db", db_path.string(), "--json",
                           "--username", "bob", "--password", "BobPass#1234"},
                          out, err),
              0)
        << err.str();
    bob_id = nlohmann::json::parse(out.str())["user_id"].get<std::string>();
  }
  {
    std::ostringstream out, err;
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "user", "list"}, out, err), 0)
        << err.str();
    EXPECT_EQ(nlohmann::json::parse(out.str()).size(), 2U);
  }
  {
    std::ostringstream out, err;
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "user", "set-status",
                           "--user-id", bob_id, "--status", "disabled"},
                          out, err),
              0)
        << err.str();
    EXPECT_EQ(nlohmann::json::parse(out.str())["status"], "disabled");

    out.str("");
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "user", "set-status",
                           "--user-id", bob_id, "--status", "active"},
                          out, err),
              0)
        << err.str();
  }
  {
    std::ostringstream out, err;
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "user",
                           "reset-recovery-codes", "--user-id", alice_id, "--count", "6"},
                          out, err),
              0)
        << err.str();
    EXPECT_EQ(nlohmann::json::parse(out.str())["recovery_codes"].size(), 6U);
  }

  // 4. device list & revoke
  std::string alice_dev_id = PrefixedUuidV7::generate(EntityPrefix::Device).str();
  {
    SqliteTrackAStore store(db_path.string());
    ASSERT_TRUE(store.register_device(DeviceRecord{
                    alice_dev_id, alice_id, "ops-laptop", {}, {}, std::nullopt, 1000, 1000}).ok());
  }
  {
    std::ostringstream out, err;
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "device", "list",
                           "--username", "alice"},
                          out, err),
              0)
        << err.str();
    ASSERT_EQ(nlohmann::json::parse(out.str()).size(), 1U);

    out.str("");
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "device", "revoke",
                           "--user-id", alice_id, "--device-id", alice_dev_id},
                          out, err),
              0)
        << err.str();
    EXPECT_TRUE(nlohmann::json::parse(out.str())["revoked"].get<bool>());
  }

  // 5. chat create, info, add-member, members, kick (epoch+1), set-retention, Track B rejection
  std::string chat_id;
  {
    std::ostringstream out, err;
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "chat", "create",
                           "--type", "group", "--title", "SRE-Ops", "--owner", alice_id,
                           "--retention-days", "14"},
                          out, err),
              0)
        << err.str();
    const auto j = nlohmann::json::parse(out.str());
    chat_id = j["chat_id"].get<std::string>();
    EXPECT_EQ(j["retention_days_override"], 14);
  }
  {
    std::ostringstream out, err;
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "chat", "add-member",
                           "--chat-id", chat_id, "--principal-id", bob_id, "--role", "member"},
                          out, err),
              0)
        << err.str();
    out.str("");
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "chat", "members",
                           "--chat-id", chat_id},
                          out, err),
              0)
        << err.str();
    EXPECT_EQ(nlohmann::json::parse(out.str()).size(), 2U);

    out.str("");
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "chat", "kick",
                           "--chat-id", chat_id, "--actor", alice_id, "--target", bob_id},
                          out, err),
              0)
        << err.str();
    EXPECT_EQ(nlohmann::json::parse(out.str())["new_epoch"], 2);

    out.str("");
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "chat", "policy", "set",
                           "--chat-id", chat_id, "--actor", alice_id, "--clear-retention"},
                          out, err),
              0)
        << err.str();
    EXPECT_TRUE(nlohmann::json::parse(out.str())["retention_days_override"].is_null());

    // Track B s_* MUST be rejected with exit code 3
    const std::string secret_b = PrefixedUuidV7::generate(EntityPrefix::SecretB).str();
    EXPECT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "chat", "info",
                           "--chat-id", secret_b},
                          out, err),
              static_cast<int>(CliExitCode::PolicyOrTrackViolation));

    // Re-add Bob and test chat rename, mute-member (mute + unmute), and transfer-owner
    out.str("");
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "chat", "add-member",
                           "--chat-id", chat_id, "--principal-id", bob_id, "--role", "member"},
                          out, err),
              0)
        << err.str();

    out.str("");
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "chat", "rename",
                           "--chat-id", chat_id, "--actor", alice_id, "--title", "SRE-Core"},
                          out, err),
              0)
        << err.str();
    EXPECT_EQ(nlohmann::json::parse(out.str())["title"], "SRE-Core");

    out.str("");
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "chat", "mute-member",
                           "--chat-id", chat_id, "--actor", alice_id, "--target", bob_id,
                           "--duration-sec", "600"},
                          out, err),
              0)
        << err.str();
    EXPECT_TRUE(nlohmann::json::parse(out.str())["muted"].get<bool>());

    out.str("");
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "chat", "mute-member",
                           "--chat-id", chat_id, "--actor", alice_id, "--target", bob_id,
                           "--unmute"},
                          out, err),
              0)
        << err.str();
    EXPECT_FALSE(nlohmann::json::parse(out.str())["muted"].get<bool>());

    out.str("");
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "chat", "transfer-owner",
                           "--chat-id", chat_id, "--actor", alice_id, "--new-owner", bob_id},
                          out, err),
              0)
        << err.str();
    EXPECT_EQ(nlohmann::json::parse(out.str())["new_owner"], bob_id);

    out.str("");
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "chat", "policy", "set",
                           "--chat-id", chat_id, "--actor", bob_id, "--slow-mode", "5"},
                          out, err),
              0)
        << err.str();
    EXPECT_EQ(nlohmann::json::parse(out.str())["slow_mode_max_msgs_per_min"], 5U);

    out.str("");
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "chat", "info",
                           "--chat-id", chat_id},
                          out, err),
              0)
        << err.str();
    EXPECT_EQ(nlohmann::json::parse(out.str())["slow_mode_max_msgs_per_min"], 5U);

    // Unified L2 `chat policy set` & `chat policy show`
    out.str("");
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "chat", "policy", "set",
                           "--chat-id", chat_id, "--actor", bob_id,
                           "--retention-days", "10", "--slow-mode", "3",
                           "--mention-all-limit", "1", "--deny-guests",
                           "--deny-media", "--allow-member-invite",
                           "--extra-json", "{\"tag\":\"ops\"}"},
                          out, err),
              0)
        << err.str();
    {
      const auto pj = nlohmann::json::parse(out.str());
      EXPECT_EQ(pj["retention_days_override"], 10U);
      EXPECT_EQ(pj["slow_mode_max_msgs_per_min"], 3U);
      EXPECT_EQ(pj["mention_all_daily_limit_override"], 1U);
      EXPECT_FALSE(pj["allow_guests_override"].get<bool>());
      EXPECT_FALSE(pj["allow_media_upload"].get<bool>());
      EXPECT_TRUE(pj["allow_member_invite"].get<bool>());
      EXPECT_EQ(pj["extra_policy_json"], "{\"tag\":\"ops\"}");
    }
    out.str("");
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "chat", "policy", "show",
                           "--chat-id", chat_id},
                          out, err),
              0)
        << err.str();
    EXPECT_EQ(nlohmann::json::parse(out.str())["slow_mode_max_msgs_per_min"], 3U);

    // Exceeding L1 ceiling via CLI MUST return PolicyOrTrackViolation (exit code 3)
    EXPECT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "chat", "policy", "set",
                           "--chat-id", chat_id, "--actor", bob_id, "--retention-days", "9999"},
                          out, err),
              static_cast<int>(CliExitCode::PolicyOrTrackViolation));

    EXPECT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "chat", "rename",
                           "--chat-id", secret_b, "--actor", alice_id, "--title", "Nope"},
                          out, err),
              static_cast<int>(CliExitCode::PolicyOrTrackViolation));
  }

  // 6. audit list & verify-chain
  {
    std::ostringstream out, err;
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "audit", "list"}, out, err), 0)
        << err.str();
    EXPECT_GE(nlohmann::json::parse(out.str()).size(), 1U);

    out.str("");
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "audit", "verify-chain"},
                          out, err),
              0)
        << err.str();
    const auto j = nlohmann::json::parse(out.str());
    EXPECT_TRUE(j["valid"].get<bool>());
    EXPECT_GE(j["verified_entries"].get<size_t>(), 1U);
  }

  // 7. --config TOML loads [storage] automatically
  {
    const auto toml_path = tmp / "server.toml";
    {
      std::ofstream ofs(toml_path);
      ofs << "[storage]\ndb_path = \"" << db_path.string() << "\"\n";
    }
    std::ostringstream out, err;
    ASSERT_EQ(invoke_argv({"teleneko", "--config", toml_path.string(), "--json", "policy", "show"},
                          out, err),
              0)
        << err.str();
    EXPECT_EQ(nlohmann::json::parse(out.str())["guest_ttl_sec"], 7200);
  }

  // 7b. Explicit CLI --db MUST NOT be silently overridden by TELENEKO_MYSQL_HOST
  {
    setenv("TELENEKO_MYSQL_HOST", "nonexistent-mysql-host.invalid", 1);
    std::ostringstream out, err;
    const int rc = invoke_argv({"teleneko", "--db", db_path.string(), "--json", "policy", "show"},
                               out, err);
    unsetenv("TELENEKO_MYSQL_HOST");
    ASSERT_EQ(rc, 0) << err.str();
    EXPECT_EQ(nlohmann::json::parse(out.str())["guest_ttl_sec"], 7200);
  }

  // 7c. audit derive-subkey: generate offline master seed, derive v2 scoped subkey, and rotate policy
  {
    const auto master_seed_file = tmp / "tak_master.seed";
    const auto subkey_v2_priv = tmp / "tak_v2_2026Q2.priv";
    std::ostringstream out, err;
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json",
                           "audit", "derive-subkey",
                           "--master-seed", master_seed_file.string(),
                           "--generate-master-seed",
                           "--version", "2",
                           "--scope", "2026-Q2",
                           "--subkey-priv-out", subkey_v2_priv.string(),
                           "--apply-to-policy"},
                          out, err),
              0)
        << err.str();
    const auto j = nlohmann::json::parse(out.str());
    EXPECT_EQ(j["key_version"], 2);
    EXPECT_EQ(j["scope"], "2026-Q2");
    EXPECT_TRUE(j["subkey_priv_written"].get<bool>());
    EXPECT_TRUE(j["policy_updated"].get<bool>());
    EXPECT_TRUE(std::filesystem::exists(master_seed_file));
    EXPECT_TRUE(std::filesystem::exists(subkey_v2_priv));

    // Confirm policy show reflects active_audit_key_version == 2
    std::ostringstream out2, err2;
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "policy", "show"},
                          out2, err2),
              0)
        << err2.str();
    EXPECT_EQ(nlohmann::json::parse(out2.str())["active_audit_key_version"], 2);
  }

  // 7c. Multi-auditor fair audit: `audit keygen` + `audit policy set --mode all_of_n` + `audit decrypt`
  {
    const auto key_a = tmp / "auditor_a.key";
    const auto key_b = tmp / "auditor_b.key";
    std::ostringstream out_a, err_a, out_b, err_b;
    ASSERT_EQ(invoke_argv({"teleneko", "--json", "audit", "keygen", "--priv-out", key_a.string()},
                          out_a, err_a),
              0)
        << err_a.str();
    ASSERT_EQ(invoke_argv({"teleneko", "--json", "audit", "keygen", "--priv-out", key_b.string()},
                          out_b, err_b),
              0)
        << err_b.str();
    const std::string pub_a_hex = nlohmann::json::parse(out_a.str())["tak_pub_hex"].get<std::string>();
    const std::string pub_b_hex = nlohmann::json::parse(out_b.str())["tak_pub_hex"].get<std::string>();

    std::ostringstream out_pol, err_pol;
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "audit", "policy", "set",
                           "--mode", "all_of_n",
                           "--auditor", "party-a:" + pub_a_hex,
                           "--auditor", "party-b:" + pub_b_hex},
                          out_pol, err_pol),
              0)
        << err_pol.str();
    const auto j_pol = nlohmann::json::parse(out_pol.str());
    EXPECT_EQ(j_pol["audit_policy_mode"], "all_of_n");
    EXPECT_EQ(j_pol["active_audit_key_version"], 3);
    ASSERT_EQ(j_pol["active_audit_auditors"].size(), 2U);

    // Confirm `policy show` exposes multi-auditor fields
    std::ostringstream out_show, err_show;
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "policy", "show"},
                          out_show, err_show),
              0)
        << err_show.str();
    const auto j_show = nlohmann::json::parse(out_show.str());
    EXPECT_EQ(j_show["audit_policy_mode"], "all_of_n");
    ASSERT_EQ(j_show["active_audit_auditors"].size(), 2U);

    // Seal a 2-of-2 message, retain it, and verify 1 key fails while 2 keys succeed via `audit decrypt`
    const std::string msg_id = PrefixedUuidV7::generate(EntityPrefix::Message).str();
    const std::string secret_pt = "CLI 2-of-2 joint fair audit secret";
    {
      SqliteTrackAStore store(db_path.string());
      const auto pol = store.get_policy();
      ASSERT_TRUE(pol.ok());
      const auto group_key = SecureByteBuffer::random(32);
      const auto env = seal_dual_key_envelope(
          DualKeyEnvelopeContext{chat_id, msg_id, 2, 3},
          std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(secret_pt.data()),
                                   secret_pt.size()),
          group_key.span(),
          pol.value->effective_audit_policy());
      ASSERT_TRUE(env.has_value());

      // Insert parent message + atomically recall into messages_retained
      TrackAMessageRecord m;
      m.message_id = msg_id;
      m.chat_id = chat_id;
      m.sender_id = alice_id;
      m.epoch = 2;
      m.created_at_ms = 5000;
      m.ciphertext = env->ciphertext;
      m.content_nonce.assign(env->content_nonce.begin(), env->content_nonce.end());
      m.wrapped_dek_group = env->wrapped_dek_group;
      m.group_wrap_nonce.assign(env->group_wrap_nonce.begin(), env->group_wrap_nonce.end());
      m.wrapped_dek_audit = env->wrapped_dek_audit;
      m.audit_key_version = 3;
      ASSERT_TRUE(store.append_message(m).ok());
      RecallEventRecord re;
      re.recall_event_id = PrefixedUuidV7::generate(EntityPrefix::Recall).str();
      re.chat_id = chat_id;
      re.target_message_id = msg_id;
      re.actor_id = alice_id;
      re.actor_role = "owner";
      re.recalled_at_ms = 5100;
      ASSERT_TRUE(store.recall_message_atomic(re).ok());
    }

    // Single key MUST fail on AllOfN
    std::ostringstream out_one, err_one;
    EXPECT_NE(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "audit", "decrypt",
                           "--tak-priv", key_a.string(),
                           "--chat-id", chat_id, "--message-id", msg_id},
                          out_one, err_one),
              0);

    // Both keys MUST succeed on AllOfN
    std::ostringstream out_both, err_both;
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "audit", "decrypt",
                           "--tak-priv", key_a.string(),
                           "--tak-priv", key_b.string(),
                           "--chat-id", chat_id, "--message-id", msg_id},
                          out_both, err_both),
              0)
        << err_both.str();
    EXPECT_EQ(nlohmann::json::parse(out_both.str())["plaintext"], secret_pt);

    // Air-gapped flow: `audit policy show`, `audit decrypt-share`, and `audit combine-shares`
    std::ostringstream out_ap, err_ap;
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "audit", "policy", "show"},
                          out_ap, err_ap),
              0)
        << err_ap.str();
    EXPECT_EQ(nlohmann::json::parse(out_ap.str())["audit_policy_mode"], "all_of_n");
    EXPECT_EQ(nlohmann::json::parse(out_ap.str())["active_audit_auditors"].size(), 2U);

    const auto share_a_file = tmp / "share_a.json";
    const auto share_b_file = tmp / "share_b.json";
    std::ostringstream out_sa, err_sa, out_sb, err_sb;
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "audit", "decrypt-share",
                           "--tak-priv", key_a.string(), "--chat-id", chat_id,
                           "--message-id", msg_id, "--out", share_a_file.string()},
                          out_sa, err_sa),
              0)
        << err_sa.str();
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "audit", "decrypt-share",
                           "--tak-priv", key_b.string(), "--chat-id", chat_id,
                           "--message-id", msg_id, "--out", share_b_file.string()},
                          out_sb, err_sb),
              0)
        << err_sb.str();

    // Combine shares in reverse order (B then A) without touching private keys
    std::ostringstream out_comb, err_comb;
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "audit", "combine-shares",
                           "--chat-id", chat_id, "--message-id", msg_id,
                           "--share", share_b_file.string(), "--share", share_a_file.string()},
                          out_comb, err_comb),
              0)
        << err_comb.str();
    EXPECT_EQ(nlohmann::json::parse(out_comb.str())["plaintext"], secret_pt);

    // Verify `chat list`, `user reset-password`, and `version`
    std::ostringstream out_cl, err_cl;
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "chat", "list"},
                          out_cl, err_cl),
              0)
        << err_cl.str();
    ASSERT_GE(nlohmann::json::parse(out_cl.str()).size(), 1U);

    std::ostringstream out_pw, err_pw;
    ASSERT_EQ(invoke_argv({"teleneko", "--db", db_path.string(), "--json", "user", "reset-password",
                           "--user-id", bob_id, "--password", "NewStrongPass99!"},
                          out_pw, err_pw),
              0)
        << err_pw.str();
    EXPECT_TRUE(nlohmann::json::parse(out_pw.str())["password_reset"].get<bool>());

    std::ostringstream out_ver, err_ver;
    ASSERT_EQ(invoke_argv({"teleneko", "--json", "version"}, out_ver, err_ver), 0) << err_ver.str();
    EXPECT_EQ(nlohmann::json::parse(out_ver.str())["version"], "0.1.0");
  }

  // 8. Interactive REPL with session-scoped `use-config`, `use-db`, `help`, & `json on`
  {
    // Populate profile + GPG metadata on Alice to verify `user info` outputs them
    {
      SqliteTrackAStore store(db_path.string());
      ASSERT_TRUE(store.update_user_profile(
                      alice_id, "Alice Ops", std::string(64, 'a'), "SRE lead",
                      "0123456789ABCDEF0123456789ABCDEF01234567",
                      "-----BEGIN PGP PUBLIC KEY BLOCK-----\ntest\n-----END PGP PUBLIC KEY BLOCK-----")
                      .ok());
    }
    const auto toml_path = tmp / "server.toml";
    std::istringstream in("help\nuse-config \"" + toml_path.string() +
                          "\"\njson on\nstatus\npolicy show\nuser info --username alice\nexit\n");
    std::ostringstream out, err;
    ASSERT_EQ(run_interactive_shell(in, out, err, OutputStyle{false}), 0) << err.str();
    EXPECT_NE(out.str().find("invite create"), std::string::npos);
    EXPECT_NE(out.str().find("audit derive-subkey"), std::string::npos);
    EXPECT_NE(out.str().find("chat rename"), std::string::npos);
    EXPECT_NE(out.str().find("Session config set to"), std::string::npos);
    EXPECT_NE(out.str().find("\"guest_ttl_sec\": 7200"), std::string::npos);
    EXPECT_NE(out.str().find("\"remaining_recovery_codes\": 6"), std::string::npos);
    EXPECT_NE(out.str().find("\"display_name\": \"Alice Ops\""), std::string::npos);
    EXPECT_NE(out.str().find("\"gpg_key_fingerprint\": \"0123456789ABCDEF0123456789ABCDEF01234567\""),
              std::string::npos);
    EXPECT_NE(out.str().find("\"has_gpg_public_key\": true"), std::string::npos);
    EXPECT_NE(out.str().find("\"dm_policy\": \"everyone\""), std::string::npos);
  }

  // 9. CLI `user set-dm-policy` (for users and future bots) + JSON verification
  {
    std::ostringstream out_bad, err_bad;
    EXPECT_NE(invoke_argv({"teleneko", "--db", db_path.string(), "user", "set-dm-policy",
                           "--user-id", alice_id, "--policy", "invalid_mode"},
                          out_bad, err_bad),
              0);

    std::ostringstream out_set, err_set;
    ASSERT_EQ(invoke_argv({"teleneko", "--json", "--db", db_path.string(), "user", "set-dm-policy",
                           "--user-id", alice_id, "--policy", "nobody"},
                          out_set, err_set),
              0)
        << err_set.str();
    const auto j_set = nlohmann::json::parse(out_set.str());
    EXPECT_EQ(j_set["user_id"], alice_id);
    EXPECT_EQ(j_set["dm_policy"], "nobody");

    std::ostringstream out_info, err_info;
    ASSERT_EQ(invoke_argv({"teleneko", "--json", "--db", db_path.string(), "user", "info",
                           "--user-id", alice_id},
                          out_info, err_info),
              0)
        << err_info.str();
    EXPECT_EQ(nlohmann::json::parse(out_info.str())["dm_policy"], "nobody");
  }

  std::error_code ec;
  std::filesystem::remove_all(tmp, ec);
}

}  // namespace
